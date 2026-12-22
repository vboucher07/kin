//! The driver side of [`super::Endpoint`]: one loop per node shard.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant as StdInstant};

use kin_net::node::{CloseReason, DestinationId, Error as NodeError, Event, SessionId};
use kin_net::stream::{DatagramError, MessageOpts as CoreOpts, StreamError, reset_code};
use kin_net::time::Instant;

use super::{
    Announce, AppData, Cmd, ConnShared, ConnectionInfo, DGRAM_IN_CAP, EpShared, HEARD_CAP,
    MSG_IN_CAP, Message, MessageOpts, RECV_BULK_GAP, RECV_CAP, RECV_FLUSH, SEND_CAP, ShardLink,
    StreamState,
};
use crate::driver::Driver;

/// Longest `run_once` wait when nothing is scheduled.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// A destination announced periodically.
#[derive(Debug)]
struct Announcer {
    dest: DestinationId,
    data: Vec<u8>,
    every: Duration,
    next: StdInstant,
}

/// What a shard keeps besides its [`Driver`].
#[derive(Debug)]
pub(crate) struct ShardState {
    conns: HashMap<SessionId, Arc<ConnShared>>,
    /// Connections with data the node couldn't take yet: serviced after every `run_once`.
    retry: Vec<Arc<ConnShared>>,
    /// Connections holding stream bytes below a bulk reader's low-water mark until a flush deadline.
    recv_flushes: Vec<(Arc<ConnShared>, StdInstant)>,
    announcers: Vec<Announcer>,
    scratch: Vec<u8>,
}

impl ShardState {
    pub(crate) fn sessions(&self) -> usize {
        self.conns.len()
    }
}

/// What a [`Cmd::Call`] closure gets.
pub(crate) struct Ctx<'a, 'd> {
    pub(crate) d: &'a mut Driver<'d>,
    pub(crate) sh: &'a mut ShardState,
    pub(crate) ep: &'a Arc<EpShared>,
    pub(crate) shard: usize,
}

impl Ctx<'_, '_> {
    /// Registers an outgoing session.
    pub(crate) fn add_conn(&mut self, id: SessionId) -> Arc<ConnShared> {
        let c = ConnShared::new(self.ep, self.shard, id);
        self.sh.conns.insert(id, c.clone());
        c
    }

    /// Announces now and (re)sets the interval.
    pub(crate) fn announce(
        &mut self,
        dest: DestinationId,
        data: &[u8],
        every: Option<Duration>,
    ) -> Result<(), NodeError> {
        let now = self.d.now();
        self.d.node.announce(now, dest, data)?;
        self.sh.announcers.retain(|a| a.dest != dest);
        if let Some(every) = every {
            self.sh.announcers.push(Announcer {
                dest,
                data: data.to_vec(),
                every,
                next: StdInstant::now() + every,
            });
        }
        Ok(())
    }

    /// Stops announcing `dest` and removes it from the node.
    pub(crate) fn remove_destination(&mut self, dest: DestinationId) -> Result<(), NodeError> {
        self.sh.announcers.retain(|a| a.dest != dest);
        self.d.node.remove_destination(dest)
    }

    pub(crate) fn announces(&self) -> Vec<Announce> {
        let now = self.d.now();
        self.d
            .node
            .announces()
            .map(|e| Announce {
                address: e.address,
                name_hash: e.name_hash,
                public_key: e.public_key,
                from: self.d.peer_addr(e.iface, e.peer),
                age: Duration::from_micros(now.since_us(e.last_heard)),
                pq_id: e.pq_id(),
                app_data: AppData::new(e.app_data().unwrap_or_default()),
            })
            .collect()
    }
}

/// One shard: registers its command channel with `bind`, then loops until shut down.
pub(crate) fn run(
    d: &mut Driver<'_>,
    ep: &Arc<EpShared>,
    setup: &Sender<(usize, io::Result<ShardLink>)>,
) -> io::Result<()> {
    let k = d.shard();
    let (tx, rx) = mpsc::channel();
    match d.waker() {
        Ok(waker) => {
            let _ = setup.send((k, Ok(ShardLink { tx, waker })));
        }
        Err(e) => {
            let _ = setup.send((k, Err(e)));
            return Ok(());
        }
    }
    let mut sh = ShardState {
        conns: HashMap::new(),
        retry: Vec::new(),
        recv_flushes: Vec::new(),
        announcers: Vec::new(),
        scratch: vec![0u8; 65_536],
    };
    let r = main_loop(d, ep, &mut sh, k, &rx);
    if let Err(e) = &r {
        let mut st = super::lock(&ep.state);
        st.error.get_or_insert(e.to_string());
        ep.notify(&st);
    }
    for id in sh.conns.keys() {
        let _ = d.node.close(*id);
    }
    let _ = d.flush();
    let reason = if r.is_err() {
        CloseReason::Error
    } else {
        CloseReason::Local(0)
    };
    for (_, c) in sh.conns.drain() {
        c.set_closed(reason);
    }
    sh.retry.clear();
    sh.recv_flushes.clear();
    r
}

fn main_loop(
    d: &mut Driver<'_>,
    ep: &Arc<EpShared>,
    sh: &mut ShardState,
    shard: usize,
    rx: &Receiver<Cmd>,
) -> io::Result<()> {
    loop {
        loop {
            match rx.try_recv() {
                Ok(Cmd::Kick(c)) => service_and_track(d, sh, c),
                Ok(Cmd::Call(f)) => f(&mut Ctx {
                    d: &mut *d,
                    sh: &mut *sh,
                    ep,
                    shard,
                }),
                Ok(Cmd::Shutdown) | Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) => break,
            }
        }
        let mut wait = IDLE_WAIT;
        let now = StdInstant::now();
        for a in &mut sh.announcers {
            if a.next <= now {
                let t = d.now();
                let _ = d.node.announce(t, a.dest, &a.data);
                a.next = now + a.every;
            }
            wait = wait.min(a.next.saturating_duration_since(now));
        }
        sh.recv_flushes.retain_mut(|(c, at)| {
            if *at <= now {
                match flush_recv_waiters(c, now) {
                    Some(next) => {
                        *at = next;
                        wait = wait.min(next.saturating_duration_since(now));
                        true
                    }
                    None => false,
                }
            } else {
                wait = wait.min(at.saturating_duration_since(now));
                true
            }
        });
        d.run_once(wait)?;
        while let Some(e) = d.node.poll_event() {
            handle_event(d, ep, sh, shard, e);
        }
        for c in std::mem::take(&mut sh.retry) {
            service_and_track(d, sh, c);
        }
    }
}

fn handle_event(
    d: &mut Driver<'_>,
    ep: &Arc<EpShared>,
    sh: &mut ShardState,
    shard: usize,
    e: Event,
) {
    #[allow(unreachable_patterns)] // New core events are ignored until handled here.
    match e {
        Event::AnnounceHeard {
            address,
            name_hash,
            iface,
            peer,
            ..
        } => {
            let mut st = super::lock(&ep.state);
            st.heard_gen += 1;
            if shard == 0 {
                let found = d.node.announces().find(|a| a.address == address).map(|a| {
                    let app = AppData::new(a.app_data().unwrap_or_default());
                    (a.public_key, a.pq_id(), app)
                });
                if let Some((public_key, pq_id, app_data)) = found {
                    if st.heard.len() >= HEARD_CAP {
                        st.heard.pop_front();
                    }
                    st.heard.push_back(Announce {
                        address,
                        name_hash,
                        public_key,
                        from: d.peer_addr(iface, peer),
                        age: Duration::ZERO,
                        pq_id,
                        app_data,
                    });
                }
            }
            ep.notify(&st);
        }
        Event::SessionUp(id) => {
            let Some(i) = d.node.session_info(id) else {
                return;
            };
            let info = ConnectionInfo {
                initiator: i.initiator,
                address: i.address,
                peer_static: i.peer_static,
                peer_pq: i.peer_pq,
                remote: d.peer_addr(i.iface, i.peer),
            };
            let (c, new) = match sh.conns.get(&id) {
                Some(c) => (c.clone(), false),
                None => {
                    let c = ConnShared::new(ep, shard, id);
                    sh.conns.insert(id, c.clone());
                    (c, true)
                }
            };
            let _ = c.info.set(info);
            {
                let mut st = c.lock();
                st.up = true;
                c.notify(&st);
            }
            if new {
                let mut st = super::lock(&ep.state);
                st.accept.push_back(c);
                ep.notify(&st);
            }
        }
        Event::PathRepairing(id) => {
            // A peer configured by name may have moved: look it up again.
            ep.resolve_now
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(c) = sh.conns.get(&id) {
                c.set_path(|p| p.repairing = true);
            }
        }
        Event::PathHint(id) => {
            // The peer told us its public address: try to reach it directly (Q7).
            d.punch(id);
        }
        Event::PathRepaired(id) => {
            let remote = d
                .node
                .session_info(id)
                .and_then(|i| d.peer_addr(i.iface, i.peer));
            if let Some(c) = sh.conns.get(&id) {
                c.set_path(|p| {
                    p.repairing = false;
                    p.repairs += 1;
                    p.remote = remote.or(p.remote);
                });
            }
        }
        Event::SessionClosed(id, r) => {
            if let Some(c) = sh.conns.remove(&id) {
                sh.retry.retain(|x| !Arc::ptr_eq(x, &c));
                c.set_closed(r);
            }
        }
        Event::StreamOpened(id, sid) => {
            if let Some(c) = sh.conns.get(&id).cloned() {
                {
                    let mut st = c.lock();
                    st.streams.entry(sid).or_insert_with(StreamState::default);
                    st.incoming.push_back(sid);
                    // `service` below only wakes stream readers for the data; this wakes
                    // `accept_stream`.
                    c.notify(&st);
                }
                service_and_track(d, sh, c);
            }
        }
        Event::Message {
            session,
            stream,
            len,
        } => match sh.conns.get(&session).cloned() {
            Some(c) => {
                c.lock().msg_pending.push_back((stream, Ok(len)));
                service_and_track(d, sh, c);
            }
            None => {
                let _ = d.node.refuse_message(session, stream);
            }
        },
        Event::MessageDropped {
            session,
            stream,
            error_code,
        } => {
            if let Some(c) = sh.conns.get(&session).cloned() {
                c.lock().msg_pending.push_back((stream, Err(error_code)));
                service_and_track(d, sh, c);
            }
        }
        Event::Group => {
            let mut st = super::lock(&ep.state);
            while let Some((iface, group, payload)) = d.node.recv_group() {
                let Some(rx) = st.groups.get_mut(&group) else {
                    continue; // left meanwhile
                };
                for (_, q) in rx.iter_mut() {
                    if q.len() >= super::GROUPS_CAP {
                        q.pop_front();
                    }
                    q.push_back(super::GroupValue {
                        iface,
                        group,
                        payload: payload.clone(),
                    });
                }
            }
            ep.notify(&st);
        }
        // A reset stream fails its next read: let the service pass find out.
        Event::StreamReset { session: id, .. }
        | Event::StreamReadable(id)
        | Event::Datagram(id) => {
            if let Some(c) = sh.conns.get(&id).cloned() {
                service_and_track(d, sh, c);
            }
        }
        _ => {}
    }
}

fn flush_recv_waiters(c: &Arc<ConnShared>, now: StdInstant) -> Option<StdInstant> {
    let mut guard = c.lock();
    let st = &mut *guard;
    let mut wake = false;
    let mut next: Option<StdInstant> = None;
    for s in st.streams.values_mut() {
        if let Some(at) = s.recv_flush_at {
            if at <= now {
                s.recv_flush_at = None;
                if !s.recv.is_empty() {
                    s.recv_last_wake = Some(now);
                    wake = true;
                }
            } else {
                next = Some(next.map_or(at, |m| m.min(at)));
            }
        }
    }
    if wake {
        let w = super::Wake::data(st);
        drop(guard);
        c.notify_unlocked(w);
    }
    next
}

fn service_and_track(d: &mut Driver<'_>, sh: &mut ShardState, c: Arc<ConnShared>) {
    let (retry, flush_at) = service(d, &mut sh.scratch, &c);
    if let Some(at) = flush_at {
        if let Some((_, cur)) = sh.recv_flushes.iter_mut().find(|(x, _)| Arc::ptr_eq(x, &c)) {
            *cur = (*cur).min(at);
        } else {
            sh.recv_flushes.push((c.clone(), at));
        }
    } else {
        sh.recv_flushes.retain(|(x, _)| !Arc::ptr_eq(x, &c));
    }
    if retry && !sh.retry.iter().any(|x| Arc::ptr_eq(x, &c)) {
        sh.retry.push(c);
    }
}

/// Moves data between the connection's queues and the node. Returns whether some of it has
/// to wait for the node (the connection then stays scheduled) and the earliest deferred reader
/// flush deadline on this connection, if any.
fn service(
    d: &mut Driver<'_>,
    scratch: &mut [u8],
    c: &Arc<ConnShared>,
) -> (bool, Option<StdInstant>) {
    let id = c.id;
    let mut guard = c.lock();
    let st = &mut *guard;
    st.scheduled = false;
    if st.closed.is_some() {
        return (false, None);
    }
    let mut retry = false;
    // Stream data changes wake only stream readers and writers; anything else wakes all.
    let mut changed = false;
    let mut changed_data = false;
    let mut flush_at: Option<StdInstant> = None;
    let mut now_cached: Option<StdInstant> = None;
    let mut done = Vec::new();
    for (&sid, s) in &mut st.streams {
        // Send side.
        let before = s.send.len();
        while !s.send.is_empty() && s.error.is_none() {
            match d.node.stream_write(id, sid, s.send.front()) {
                Ok(0) => {
                    retry = true;
                    break;
                }
                Ok(n) => s.send.consume(n),
                Err(e) => {
                    s.error = Some(stream_error(e));
                    s.send.clear();
                    changed_data = true;
                }
            }
        }
        if s.send.len() < before && s.send.len() <= SEND_CAP / 2 {
            changed_data = true;
        }
        if s.send.is_empty() && s.fin_requested && !s.fin_sent && s.error.is_none() {
            match d.node.stream_finish(id, sid) {
                Ok(()) => s.fin_sent = true,
                Err(e) => s.error = Some(stream_error(e)),
            }
            changed_data = true;
        }
        // Receive side.
        let mut recv_pulled = 0usize;
        let mut recv_ended = false;
        while !s.recv_fin && s.error.is_none() {
            let room = if s.recv_discard {
                RECV_CAP
            } else {
                RECV_CAP.saturating_sub(s.recv.len())
            };
            if room == 0 {
                s.recv_full = true;
                break;
            }
            let mut fin = false;
            let mut err = None;
            let n = s
                .recv
                .fill_with(room, |buf| match d.node.stream_read(id, sid, buf) {
                    Ok(r) => {
                        fin = r.fin;
                        r.len
                    }
                    Err(e) => {
                        err = Some(e);
                        0
                    }
                });
            if s.recv_discard {
                s.recv.clear();
            }
            recv_pulled += n;
            if fin {
                s.recv_fin = true;
                recv_ended = true;
            }
            if let Some(e) = err {
                s.error = Some(stream_error(e));
                recv_ended = true;
            }
            if n == 0 {
                break;
            }
        }
        if recv_ended {
            changed_data = true;
            s.recv_flush_at = None;
        } else if recv_pulled > 0 && !s.recv_discard {
            let now = *now_cached.get_or_insert_with(StdInstant::now);
            let want = s.recv_want;
            let bulk = s
                .recv_last_wake
                .is_some_and(|t| now.saturating_duration_since(t) < RECV_BULK_GAP);
            let ready_now = s.recv_full
                || c.ready_armed()
                || want == 0
                || !bulk
                || s.recv.len() >= want
                || s.recv_flush_at.is_some_and(|t| now >= t);
            if ready_now {
                changed_data = true;
                s.recv_flush_at = None;
                s.recv_last_wake = Some(now);
            } else {
                let at = *s.recv_flush_at.get_or_insert(now + RECV_FLUSH);
                flush_at = Some(flush_at.map_or(at, |m| m.min(at)));
            }
        } else if let Some(at) = s.recv_flush_at {
            flush_at = Some(flush_at.map_or(at, |m| m.min(at)));
        }
        if s.handles == 0 && s.recv_discard && (s.fin_sent || s.error.is_some()) {
            if s.recv_fin || s.error.is_some() {
                done.push(sid);
            } else {
                // Keep draining what the peer still sends.
            }
        }
    }
    // A removed stream frees a slot `open_stream` may be waiting for.
    changed |= !done.is_empty();
    for sid in done {
        st.streams.remove(&sid);
    }
    // Messages out, in order.
    while let Some(m) = st.msg_out.front() {
        let r = match core_opts(d, m.opts) {
            Some(opts) => match m.latest {
                Some(key) => d.node.send_latest_message(id, &m.data, opts, key),
                None => d.node.send_message(id, &m.data, opts),
            }
            .map(|_| ()),
            None => {
                st.messages_expired += 1;
                Ok(())
            }
        };
        match r {
            Ok(()) => {}
            Err(NodeError::Stream(StreamError::NoSlot | StreamError::NoBuffer)) => {
                retry = true;
                break;
            }
            Err(_) => st.messages_failed += 1,
        }
        let len = m.data.len();
        st.msg_out.pop_front();
        st.msg_out_bytes -= len;
        changed = true;
    }
    // Messages in, while there's room (a dropped notice always fits).
    while let Some(&(sid, r)) = st.msg_pending.front() {
        let m = match r {
            Err(error_code) => Message::Dropped {
                stream: sid,
                error_code,
            },
            Ok(len) => {
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if st.msg_in_bytes > 0 && st.msg_in_bytes.saturating_add(len) > MSG_IN_CAP {
                    break;
                }
                let mut data = vec![0u8; len];
                match d.node.read_message(id, sid, &mut data) {
                    Ok(n) => {
                        data.truncate(n);
                        st.msg_in_bytes += n;
                        Message::Data { stream: sid, data }
                    }
                    Err(_) => Message::Dropped {
                        stream: sid,
                        error_code: reset_code::REFUSED,
                    },
                }
            }
        };
        st.msg_pending.pop_front();
        st.msg_in.push_back(m);
        changed = true;
    }
    // Datagrams out.
    let dg_before = st.dgram_out.len();
    while let Some(dg) = st.dgram_out.front() {
        let r = match core_opts(d, dg.opts) {
            Some(opts) => d.node.send_datagram_with(id, &dg.data, opts),
            None => Err(NodeError::Datagram(DatagramError::TooLarge)),
        };
        match r {
            Ok(()) => {}
            Err(NodeError::Datagram(DatagramError::QueueFull)) => {
                retry = true;
                break;
            }
            Err(_) => st.datagrams_dropped += 1,
        }
        st.dgram_out.pop_front();
    }
    if st.dgram_out.len() < dg_before {
        changed = true;
    }
    // Datagrams in.
    while let Some(n) = d.node.recv_datagram(id, scratch) {
        if st.dgram_in.len() >= DGRAM_IN_CAP {
            st.dgram_in.pop_front();
            st.datagrams_dropped += 1;
        }
        st.dgram_in.push_back(scratch[..n].to_vec());
        changed = true;
    }
    if retry {
        st.scheduled = true;
    }
    if changed || changed_data {
        // Wake after unlocking, so woken threads don't block on the mutex right away.
        let w = if changed {
            super::Wake::all(st)
        } else {
            super::Wake::data(st)
        };
        drop(guard);
        c.notify_unlocked(w);
    }
    (retry, flush_at)
}

/// `opts` with its deadline on the node's clock; `None` if the deadline has passed.
fn core_opts(d: &Driver<'_>, opts: MessageOpts) -> Option<CoreOpts> {
    let deadline = match opts.deadline {
        None => None,
        Some(t) => {
            let left = t.checked_duration_since(StdInstant::now())?;
            if left.is_zero() {
                return None;
            }
            let us = u64::try_from(left.as_micros()).unwrap_or(u64::MAX);
            Some(Instant::add_us(d.now(), us))
        }
    };
    Some({
        let mut v = CoreOpts::default();
        v.urgency = opts.urgency;
        v.deadline = deadline;
        v
    })
}

fn stream_error(e: NodeError) -> kin_net::stream::StreamError {
    match e {
        NodeError::Stream(s) => s,
        _ => kin_net::stream::StreamError::Closed,
    }
}
