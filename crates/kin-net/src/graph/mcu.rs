//! A graph node for microcontrollers (`docs/spec/graph.md` §15): no heap, fixed tables.
//!
//! - **Catalog:** fixed, given once (usually a `static` built into the firmware); its hash is
//!   computed once, at start.
//! - **Control stream:** answers `CATALOG_GET`, `LOCAL_GET` (with no local path),
//!   `SUBSCRIBE` and `UNSUBSCRIBE`.
//! - **Publishing:** to at most `SUBS` subscribers, each value its own message: "latest only"
//!   subscribers get it superseding the previous one, "every value" subscribers in order. A
//!   rate limit, deadline and urgency granted to a subscriber apply to what it gets.
//! - **Services:** calls answered from fixed buffers, by a function the firmware passes in.
//!
//! Not here: history (a subscriber gets values from when it subscribed), sealed topics,
//! repeaters and actions. A subscription that needs one of them is refused. Grants (§12) aren't
//! checked: a subscription or call that carries one is served as one without.
//!
//! The firmware feeds every [`Event`] of its [`Node`] to [`McuGraph::handle`], and publishes
//! with [`McuGraph::publish`]. It announces the `kin.graph` destination with
//! [`McuGraph::app_data`].
//!
//! **Streams.** Peers open the control stream and one bidirectional stream per call; values
//! are unidirectional streams the node opens. Give peers `1 + CALLS` bidirectional streams and
//! no unidirectional ones (`NodeConfig::transport.max_streams_bidi = Some(1 + CALLS)`,
//! `max_streams_uni = Some(0)`), so the rest of each session's stream slots carry values. With
//! the default split (a quarter of the slots for the peer's bidirectional streams), a node with
//! 4 slots per session leaves no room for calls.

use crate::graph::catalog::{self, Catalog, Delivery, Entry, Reliability, grant};
use crate::graph::codec::Error;
use crate::graph::control::{self, Control, Subscribed, ValueHead, reason};
use crate::graph::service;
use crate::identity::Address;
use crate::node::{Event, Node, SessionId, TransportFactory};
use crate::rng::Rng;
use crate::stream::{MessageOpts, is_uni};
use crate::time::Instant;

/// A subscription.
#[derive(Debug, Clone, Copy)]
struct Sub {
    session: SessionId,
    topic_id: u64,
    latest: bool,
    /// The least time between two values (from the granted rate), µs.
    min_gap: u64,
    last: Option<Instant>,
    deadline_ms: Option<u64>,
    urgency: Option<u8>,
}

/// A session's control stream, with its partly read input and unsent output.
#[derive(Debug)]
struct Ctl<const BUF: usize> {
    session: SessionId,
    stream: u64,
    input: [u8; BUF],
    in_len: usize,
    out: [u8; BUF],
    out_len: usize,
}

/// A service call being read.
#[derive(Debug)]
struct Call<const BUF: usize> {
    session: SessionId,
    stream: u64,
    buf: [u8; BUF],
    len: usize,
}

/// A graph node with `TOPICS` topics, `SUBS` subscriptions, `SESSIONS` control streams and
/// `CALLS` calls at a time, and buffers of `BUF` bytes (the largest control message, value or
/// call). RAM: about `(2 * SESSIONS + CALLS) * BUF` bytes.
#[derive(Debug)]
pub struct McuGraph<
    'c,
    const TOPICS: usize,
    const SUBS: usize,
    const SESSIONS: usize,
    const CALLS: usize,
    const BUF: usize,
> {
    catalog: Catalog<'c>,
    bytes: &'c [u8],
    hash: [u8; 16],
    /// The `kin.graph` destination: sessions to the node's other destinations are not ours.
    address: Address,
    /// Topic ID and next sequence number.
    seqs: [(u64, u64); TOPICS],
    topics: usize,
    subs: [Option<Sub>; SUBS],
    ctls: [Option<Ctl<BUF>>; SESSIONS],
    calls: [Option<Call<BUF>>; CALLS],
    scratch: [u8; BUF],
}

/// Why [`McuGraph::new`] refused a catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogError {
    /// It doesn't parse (or is over 65 536 bytes).
    Invalid(Error),
    /// More topics than `TOPICS`.
    TooManyTopics,
    /// The `CATALOG` message doesn't fit `BUF`.
    TooLarge,
}

impl<
    'c,
    const TOPICS: usize,
    const SUBS: usize,
    const SESSIONS: usize,
    const CALLS: usize,
    const BUF: usize,
> McuGraph<'c, TOPICS, SUBS, SESSIONS, CALLS, BUF>
{
    /// A node offering `catalog` at `address`, the node's `kin.graph` destination.
    pub fn new(catalog: &'c [u8], address: Address) -> Result<Self, CatalogError> {
        let cat = Catalog::parse(catalog).map_err(CatalogError::Invalid)?;
        let mut seqs = [(0, 0); TOPICS];
        let mut topics = 0;
        for t in cat.topics() {
            *seqs.get_mut(topics).ok_or(CatalogError::TooManyTopics)? = (t.topic_id, 0);
            topics += 1;
        }
        // type, a length of up to 3 bytes, the catalog.
        if catalog.len() + 4 > BUF {
            return Err(CatalogError::TooLarge);
        }
        Ok(McuGraph {
            hash: cat.hash(),
            address,
            catalog: cat,
            bytes: catalog,
            seqs,
            topics,
            subs: [None; SUBS],
            ctls: core::array::from_fn(|_| None),
            calls: core::array::from_fn(|_| None),
            scratch: [0; BUF],
        })
    }

    /// The catalog's hash.
    pub fn hash(&self) -> [u8; 16] {
        self.hash
    }

    /// The app data of the `kin.graph` announces (§5): the catalog hash.
    pub fn app_data(&self) -> [u8; 17] {
        catalog::app_data(&self.hash)
    }

    /// The catalog.
    pub fn catalog(&self) -> &'c [u8] {
        self.bytes
    }

    /// How many subscribers `topic_id` has.
    pub fn subscribers(&self, topic_id: u64) -> usize {
        self.subs
            .iter()
            .flatten()
            .filter(|s| s.topic_id == topic_id)
            .count()
    }

    /// Handles one of the node's events (events of sessions to other destinations are left
    /// alone): control streams, calls (answered by `serve`:
    /// `service_id`, the request, the reply buffer; it returns the reply's length or a
    /// [`service::status`] other than `OK`), and closed sessions.
    pub fn handle<
        F: TransportFactory,
        G: Rng,
        const W: usize,
        const S: usize,
        const D: usize,
        const A: usize,
    >(
        &mut self,
        node: &mut Node<F, G, W, S, D, A>,
        event: &Event,
        serve: &mut impl FnMut(u64, &[u8], &mut [u8]) -> Result<usize, u8>,
    ) {
        let ours = |node: &Node<F, G, W, S, D, A>, s: SessionId| {
            node.session_info(s)
                .is_some_and(|i| !i.initiator && i.address == self.address)
        };
        match *event {
            Event::StreamOpened(session, _) | Event::StreamReadable(session)
                if !ours(node, session) => {}
            Event::StreamOpened(session, stream) if !is_uni(stream) => {
                if stream >> 2 == 0 {
                    if let Some(slot) = self.ctls.iter_mut().find(|c| c.is_none()) {
                        *slot = Some(Ctl {
                            session,
                            stream,
                            input: [0; BUF],
                            in_len: 0,
                            out: [0; BUF],
                            out_len: 0,
                        });
                    } else {
                        let _ = node.close(session);
                        return;
                    }
                } else if let Some(slot) = self.calls.iter_mut().find(|c| c.is_none()) {
                    *slot = Some(Call {
                        session,
                        stream,
                        buf: [0; BUF],
                        len: 0,
                    });
                } else {
                    // Too many calls at once: refuse this one.
                    let _ = node.reset_stream(session, stream, 0);
                    return;
                }
                self.readable(node, session, serve);
            }
            Event::StreamReadable(session) => self.readable(node, session, serve),
            Event::SessionClosed(session, _) => self.forget(session),
            _ => {}
        }
        self.flush(node);
    }

    fn forget(&mut self, session: SessionId) {
        for s in &mut self.subs {
            if s.is_some_and(|s| s.session == session) {
                *s = None;
            }
        }
        for c in &mut self.ctls {
            if c.as_ref().is_some_and(|c| c.session == session) {
                *c = None;
            }
        }
        for c in &mut self.calls {
            if c.as_ref().is_some_and(|c| c.session == session) {
                *c = None;
            }
        }
    }

    fn readable<
        F: TransportFactory,
        G: Rng,
        const W: usize,
        const S: usize,
        const D: usize,
        const A: usize,
    >(
        &mut self,
        node: &mut Node<F, G, W, S, D, A>,
        session: SessionId,
        serve: &mut impl FnMut(u64, &[u8], &mut [u8]) -> Result<usize, u8>,
    ) {
        // Control stream.
        if let Some(i) = self
            .ctls
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.session == session))
        {
            while let Some(c) = self.ctls[i].as_mut() {
                if c.in_len == BUF {
                    // A message larger than we take: give up on this session.
                    let _ = node.close(session);
                    self.forget(session);
                    return;
                }
                let r = node.stream_read(session, c.stream, &mut c.input[c.in_len..]);
                let Ok(r) = r else { break };
                c.in_len += r.len;
                self.control(node, i);
                if r.len == 0 || r.fin {
                    break;
                }
            }
        }
        // Calls: read each to its end, then answer.
        for i in 0..CALLS {
            let Some(c) = self.calls[i].as_mut().filter(|c| c.session == session) else {
                continue;
            };
            let mut fin = false;
            while c.len < BUF {
                match node.stream_read(session, c.stream, &mut c.buf[c.len..]) {
                    Ok(r) => {
                        c.len += r.len;
                        if r.fin {
                            fin = true;
                            break;
                        }
                        if r.len == 0 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if !fin && c.len < BUF {
                continue;
            }
            let (stream, len) = (c.stream, c.len);
            let reply = &mut self.scratch;
            let n = match service::parse_request(&c.buf[..len]) {
                Ok(req)
                    if fin
                        && self.catalog.entries().any(
                            |e| matches!(e, Entry::Service(s) if s.service_id == req.service_id),
                        ) =>
                {
                    match serve(req.service_id, req.body, &mut reply[1..]) {
                        Ok(n) => {
                            reply[0] = service::status::OK;
                            1 + n
                        }
                        Err(st) => {
                            reply[0] = st;
                            1
                        }
                    }
                }
                Ok(_) if fin => {
                    reply[0] = service::status::UNKNOWN;
                    1
                }
                // Not whole, or larger than BUF.
                _ => {
                    reply[0] = service::status::BAD_REQUEST;
                    1
                }
            };
            // The reply is short (BUF at most); a stream buffer that can't take it is too small.
            let _ = node.stream_write(session, stream, &reply[..n]);
            let _ = node.stream_finish(session, stream);
            self.calls[i] = None;
        }
    }

    /// Handles every whole message in control stream `i`'s input.
    fn control<
        F: TransportFactory,
        G: Rng,
        const W: usize,
        const S: usize,
        const D: usize,
        const A: usize,
    >(
        &mut self,
        node: &mut Node<F, G, W, S, D, A>,
        i: usize,
    ) {
        loop {
            let Some(c) = self.ctls[i].as_mut() else {
                return;
            };
            let session = c.session;
            let (msg, used) = match control::parse(&c.input[..c.in_len]) {
                Ok(Some(m)) => m,
                Ok(None) => return,
                Err(_) => {
                    let _ = node.close(session);
                    self.forget(session);
                    return;
                }
            };
            // Answer into `scratch`, then queue it.
            let n = match msg {
                Control::CatalogGet => control::catalog(&mut self.scratch, &self.catalog).ok(),
                Control::LocalGet => control::local(&mut self.scratch, None).ok(),
                Control::Subscribe {
                    topic_id,
                    request,
                    mode,
                    from_seq,
                    ..
                } => Some(self.subscribe(session, topic_id, &request, mode, from_seq)),
                Control::Unsubscribe { topic_id } => {
                    for s in &mut self.subs {
                        if s.is_some_and(|s| s.session == session && s.topic_id == topic_id) {
                            *s = None;
                        }
                    }
                    None
                }
                _ => None,
            };
            let Some(c) = self.ctls[i].as_mut() else {
                return;
            };
            c.input.copy_within(used..c.in_len, 0);
            c.in_len -= used;
            if let Some(n) = n {
                if c.out_len + n > BUF {
                    // The peer doesn't read its answers: give up on it.
                    let _ = node.close(session);
                    self.forget(session);
                    return;
                }
                c.out[c.out_len..c.out_len + n].copy_from_slice(&self.scratch[..n]);
                c.out_len += n;
            }
        }
    }

    /// Takes a subscription; writes `SUBSCRIBED` or `REFUSED` into `scratch`, returns its length.
    fn subscribe(
        &mut self,
        session: SessionId,
        topic_id: u64,
        request: &Delivery,
        mode: u64,
        from_seq: Option<u64>,
    ) -> usize {
        let refuse = |buf: &mut [u8], why| control::refused(buf, topic_id, why).unwrap_or(0);
        let Some(t) = self.catalog.topics().find(|t| t.topic_id == topic_id) else {
            return refuse(&mut self.scratch, reason::UNKNOWN);
        };
        // No sealing, repeating or stored values here.
        if t.seal != 0 || mode != control::mode::VALUES || from_seq.is_some() {
            return refuse(&mut self.scratch, reason::DELIVERY);
        }
        let Some(mut granted) = grant(&t.offer, request) else {
            return refuse(&mut self.scratch, reason::DELIVERY);
        };
        granted.history = None;
        let sub = Sub {
            session,
            topic_id,
            latest: granted.reliability == Some(Reliability::Latest),
            min_gap: granted.rate.filter(|r| *r > 0).map_or(0, |r| 1_000_000 / r),
            last: None,
            deadline_ms: granted.deadline_ms,
            urgency: granted.urgency,
        };
        // A second SUBSCRIBE to the same topic replaces the first.
        let slot = self
            .subs
            .iter()
            .position(|s| s.is_some_and(|s| s.session == session && s.topic_id == topic_id))
            .or_else(|| self.subs.iter().position(Option::is_none));
        let Some(slot) = slot else {
            return refuse(&mut self.scratch, reason::TOO_MANY);
        };
        self.subs[slot] = Some(sub);
        let th = t.type_hash;
        control::subscribed(
            &mut self.scratch,
            &Subscribed {
                topic_id,
                granted,
                type_hash: Some(&th),
                ..Subscribed::default()
            },
        )
        .unwrap_or(0)
    }

    /// Sends what the control streams have queued (as much as the streams take).
    pub fn flush<
        F: TransportFactory,
        G: Rng,
        const W: usize,
        const S: usize,
        const D: usize,
        const A: usize,
    >(
        &mut self,
        node: &mut Node<F, G, W, S, D, A>,
    ) {
        for c in self.ctls.iter_mut().flatten() {
            if c.out_len == 0 {
                continue;
            }
            if let Ok(n) = node.stream_write(c.session, c.stream, &c.out[..c.out_len]) {
                c.out.copy_within(n..c.out_len, 0);
                c.out_len -= n;
            }
        }
    }

    /// Publishes `value` on `topic_id` with `stamp` (nanoseconds of site time) to every
    /// subscriber whose rate allows it now. Returns its sequence number, or `None` for a topic
    /// not in the catalog or a value too large for `BUF`. A subscriber whose session can't take
    /// an "every value" value is dropped with `REFUSED` (fell behind).
    pub fn publish<
        F: TransportFactory,
        G: Rng,
        const W: usize,
        const S: usize,
        const D: usize,
        const A: usize,
    >(
        &mut self,
        node: &mut Node<F, G, W, S, D, A>,
        now: Instant,
        topic_id: u64,
        stamp: i64,
        value: &[u8],
    ) -> Option<u64> {
        let k = self.seqs[..self.topics]
            .iter()
            .position(|(id, _)| *id == topic_id)?;
        let seq = self.seqs[k].1;
        let head = ValueHead {
            topic_id,
            seq,
            stamp,
        };
        let h = head.write(&mut self.scratch).ok()?;
        if h + value.len() > BUF {
            return None;
        }
        self.scratch[h..h + value.len()].copy_from_slice(value);
        self.seqs[k].1 += 1;
        let msg = &self.scratch[..h + value.len()];
        let mut behind = [None::<SessionId>; SUBS];
        for (j, slot) in self.subs.iter_mut().enumerate() {
            let Some(s) = slot.as_mut().filter(|s| s.topic_id == topic_id) else {
                continue;
            };
            if s.last
                .is_some_and(|l| now.0.saturating_sub(l.0) < s.min_gap)
            {
                continue;
            }
            let opts = MessageOpts {
                urgency: s.urgency.unwrap_or(MessageOpts::default().urgency),
                deadline: s
                    .deadline_ms
                    .map(|ms| Instant(now.0.saturating_add(ms.saturating_mul(1000)))),
            };
            let r = if s.latest {
                node.send_latest_message(s.session, msg, opts, topic_id)
            } else {
                node.send_message(s.session, msg, opts)
            };
            match r {
                Ok(_) => s.last = Some(now),
                Err(_) if !s.latest => {
                    behind[j] = Some(s.session);
                    *slot = None;
                }
                Err(_) => {}
            }
        }
        // Tell the ones dropped.
        for session in behind.into_iter().flatten() {
            if let Ok(n) = control::refused(&mut self.scratch, topic_id, reason::BEHIND)
                && let Some(c) = self
                    .ctls
                    .iter_mut()
                    .flatten()
                    .find(|c| c.session == session)
                && c.out_len + n <= BUF
            {
                c.out[c.out_len..c.out_len + n].copy_from_slice(&self.scratch[..n]);
                c.out_len += n;
            }
        }
        self.flush(node);
        Some(seq)
    }
}
