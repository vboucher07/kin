//! Graph nodes and their catalogs over sessions (`docs/spec/graph.md` §4, §6).
//!
//! - [`GraphNode`] hosts a node's `kin.graph` destination: it announces the catalog's hash as
//!   the destination's app data and answers sessions on their control stream (`CATALOG_GET`,
//!   and `CATALOG_CHANGED` when [`GraphNode::set_catalog`] replaces the catalog).
//! - [`Publisher`] publishes one topic of a node: each value goes to every subscriber as one
//!   message (a value stream, §6), sent as the subscription's delivery settings say (§7).
//! - [`GraphClient`] is one session to a graph node: it fetches the catalog, hears when it
//!   changes, subscribes to topics and receives their values ([`GraphClient::recv`]).
//! - [`CatalogCache`] keeps catalogs by hash, in memory and optionally on disk, so a peer
//!   fetches a catalog only when the announced hash is new to it.
//!
//! The formats are `kin_net::graph`'s; this module only moves them over Kin sessions.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{self, Catalog, Delivery, Entry, Reliability};
use kin_net::graph::codec::{self, Message as TypedMessage};
use kin_net::graph::control::{self, Control, ValueHead, reason};
use kin_net::identity::Address;

use crate::endpoint::{Connection, Destination, Endpoint, Message, MessageOpts, Stream};

/// How often a graph node announces itself.
pub const ANNOUNCE_EVERY: Duration = Duration::from_secs(300);
/// How long a node waits for a new session's control stream.
const CONTROL_WAIT: Duration = Duration::from_secs(30);
/// How often a served control stream checks for a changed catalog while idle.
const POLL: Duration = Duration::from_millis(200);
/// Subscribers a topic takes; more are refused with [`reason::TOO_MANY`].
pub const MAX_SUBSCRIBERS: usize = 64;
/// Values of an "every value" topic a subscriber may have queued and not yet taken by the
/// transport; past it the subscriber is dropped with [`reason::BEHIND`] (§7.2).
pub const MAX_BEHIND: usize = 1024;
/// Largest value, in bytes (a value is one message).
pub const MAX_VALUE: usize = 1 << 20;
/// How often [`GraphClient::recv`] looks at the control stream while waiting for values.
const CONTROL_CHECK: Duration = Duration::from_millis(20);

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn check(bytes: &[u8]) -> io::Result<[u8; 16]> {
    Catalog::parse(bytes).map(|c| c.hash()).map_err(bad)
}

/// A control-message reader over a stream: bytes received so far, parsed as they complete.
struct ControlReader {
    buf: Vec<u8>,
}

impl ControlReader {
    fn new() -> Self {
        ControlReader { buf: Vec::new() }
    }

    /// The next complete message: `Ok(None)` when the read timed out first.
    fn next(&mut self, s: &mut Stream) -> io::Result<Option<OwnedControl>> {
        loop {
            if let Some((msg, used)) = control::parse(&self.buf).map_err(bad)? {
                let owned = OwnedControl::from(msg);
                self.buf.drain(..used);
                return Ok(Some(owned));
            }
            let mut chunk = [0u8; 4096];
            match s.read(&mut chunk) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// A control message, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnedControl {
    CatalogGet,
    Catalog(Vec<u8>),
    CatalogChanged([u8; 16]),
    Subscribe {
        topic_id: u64,
        request: Delivery,
        from_seq: Option<u64>,
    },
    Subscribed {
        topic_id: u64,
        granted: Delivery,
    },
    Unsubscribe(u64),
    Refused {
        id: u64,
        reason: u64,
    },
    Other,
}

impl From<Control<'_>> for OwnedControl {
    fn from(c: Control<'_>) -> Self {
        match c {
            Control::CatalogGet => OwnedControl::CatalogGet,
            Control::Catalog(c) => OwnedControl::Catalog(c.bytes().to_vec()),
            Control::CatalogChanged(h) => OwnedControl::CatalogChanged(h),
            // Tokens aren't checked yet (capability tokens, §12).
            Control::Subscribe {
                topic_id,
                request,
                from_seq,
                ..
            } => OwnedControl::Subscribe {
                topic_id,
                request,
                from_seq,
            },
            // Topic keys belong to sealed topics (§8), not served yet.
            Control::Subscribed {
                topic_id, granted, ..
            } => OwnedControl::Subscribed { topic_id, granted },
            Control::Unsubscribe { topic_id } => OwnedControl::Unsubscribe(topic_id),
            Control::Refused { id, reason } => OwnedControl::Refused { id, reason },
            Control::Other { .. } => OwnedControl::Other,
        }
    }
}

fn send(
    s: &mut Stream,
    f: impl FnOnce(&mut [u8]) -> Result<usize, kin_net::graph::codec::Error>,
    cap: usize,
) -> io::Result<()> {
    let mut buf = vec![0u8; cap];
    let n = f(&mut buf).map_err(bad)?;
    s.write_all(&buf[..n])
}

#[derive(Debug)]
struct Shared {
    catalog: Mutex<Vec<u8>>,
    /// Bumped on every new catalog, so served sessions notice.
    generation: AtomicU64,
    /// The catalog's topics, with their subscribers.
    topics: Mutex<HashMap<u64, TopicState>>,
    /// Numbers served sessions.
    sessions: AtomicU64,
}

#[derive(Debug)]
struct TopicState {
    offer: Delivery,
    type_hash: [u8; 16],
    next_seq: u64,
    /// The latest values (`offer.history` of them): `(seq, stamp, value stream)`.
    history: VecDeque<(u64, i64, Vec<u8>)>,
    subs: Vec<Sub>,
}

/// One subscription.
#[derive(Debug)]
struct Sub {
    session: u64,
    conn: Connection,
    granted: Delivery,
    /// Every value: send one value in `every` (the subscriber's rate).
    every: u64,
    skipped: u64,
    /// Latest only: at most one value per `gap` (the subscriber's rate).
    gap: Option<Duration>,
    last_sent: Option<Instant>,
    /// Refusals for the session's control stream to send.
    notices: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl Sub {
    /// Whether this value goes to the subscriber (its rate), counting it if so.
    fn due(&mut self, now: Instant) -> bool {
        if let Some(gap) = self.gap {
            if self.last_sent.is_some_and(|t| now.duration_since(t) < gap) {
                return false;
            }
            self.last_sent = Some(now);
            return true;
        }
        let send = self.skipped == 0;
        self.skipped = (self.skipped + 1) % self.every.max(1);
        send
    }

    /// Sends one value stream; `false` if the subscription has to end (`notice` says why).
    fn send(&self, topic_id: u64, stream: &[u8], notice: &mut Option<u64>) -> bool {
        let opts = MessageOpts {
            urgency: self
                .granted
                .urgency
                .unwrap_or(kin_net::stream::DEFAULT_URGENCY),
            deadline: match self.granted.deadline_ms {
                Some(ms) if ms > 0 => Instant::now().checked_add(Duration::from_millis(ms)),
                _ => None,
            },
        };
        let r = if self.granted.reliability == Some(Reliability::Latest) {
            self.conn.send_latest_message(stream, opts, topic_id)
        } else if self.conn.queued_messages() >= MAX_BEHIND {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            self.conn.try_send_tagged_message(stream, opts, topic_id)
        };
        match r {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                *notice = Some(reason::BEHIND);
                false
            }
            Err(_) => false, // the session is gone
        }
    }
}

/// What a node grants a subscriber asking for `request` of a topic offering `offer` (§7.1), or
/// `None` if it can't (an "every value" request of a "latest only" topic).
pub fn grant(offer: &Delivery, request: &Delivery) -> Option<Delivery> {
    let offered = offer.reliability.unwrap_or(Reliability::Every);
    let reliability = match (request.reliability, offered) {
        (Some(Reliability::Every), Reliability::Latest) => return None,
        (Some(r), _) => r,
        (None, r) => r,
    };
    let rate = match (request.rate, offer.rate) {
        (Some(q), Some(o)) if q > 0 => Some(q.min(o)),
        (q, o) => o.or(q),
    };
    let history = match (request.history, offer.history) {
        (Some(q), Some(o)) => Some(q.min(o)),
        _ => None,
    };
    Some(Delivery {
        reliability: Some(reliability),
        deadline_ms: request.deadline_ms.or(offer.deadline_ms),
        urgency: request.urgency.or(offer.urgency),
        rate,
        min_path_rate: request.min_path_rate,
        history,
        lifespan_ms: offer.lifespan_ms,
    })
}

/// The topics of a catalog, keeping the sequence numbers, history and subscribers of those
/// still in it. Subscribers of topics gone (or whose type changed) are told [`reason::UNKNOWN`].
fn update_topics(topics: &mut HashMap<u64, TopicState>, cat: &Catalog<'_>) {
    let mut next = HashMap::new();
    for e in cat.entries() {
        if let Entry::Topic(t) = e {
            let st = match topics.remove(&t.topic_id) {
                Some(mut st) if st.type_hash == t.type_hash => {
                    st.offer = t.offer;
                    st
                }
                old => {
                    if let Some(old) = old {
                        drop_all(old.subs, t.topic_id, reason::UNKNOWN);
                    }
                    TopicState {
                        offer: t.offer,
                        type_hash: t.type_hash,
                        next_seq: 0,
                        history: VecDeque::new(),
                        subs: Vec::new(),
                    }
                }
            };
            next.insert(t.topic_id, st);
        }
    }
    for (id, st) in topics.drain() {
        drop_all(st.subs, id, reason::UNKNOWN);
    }
    *topics = next;
}

fn drop_all(subs: Vec<Sub>, topic_id: u64, why: u64) {
    for s in subs {
        s.conn.discard_queued_messages(topic_id);
        crate::endpoint::lock(&s.notices).push((topic_id, why));
    }
}

/// Nanoseconds since the Unix epoch: the stamp of values published without one, until site
/// time (§11) exists.
pub fn now_stamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

/// A node's `kin.graph` destination and catalog.
#[derive(Debug, Clone)]
pub struct GraphNode {
    ep: Endpoint,
    dest: Destination,
    shared: Arc<Shared>,
}

impl GraphNode {
    /// Hosts `kin.graph` on `ep` with `catalog`, announced every [`ANNOUNCE_EVERY`].
    pub fn new(ep: &Endpoint, catalog: Vec<u8>) -> io::Result<GraphNode> {
        let hash = check(&catalog)?;
        let mut topics = HashMap::new();
        update_topics(&mut topics, &Catalog::parse(&catalog).map_err(bad)?);
        let dest = ep.add_destination(catalog::SERVICE_NAME)?;
        ep.announce_every(&dest, &catalog::app_data(&hash), ANNOUNCE_EVERY)?;
        Ok(GraphNode {
            ep: ep.clone(),
            dest,
            shared: Arc::new(Shared {
                catalog: Mutex::new(catalog),
                generation: AtomicU64::new(0),
                topics: Mutex::new(topics),
                sessions: AtomicU64::new(0),
            }),
        })
    }

    /// The `kin.graph` destination's address.
    pub fn address(&self) -> Address {
        self.dest.address
    }

    /// The `kin.graph` destination.
    pub fn destination(&self) -> &Destination {
        &self.dest
    }

    /// The current catalog's bytes.
    pub fn catalog(&self) -> Vec<u8> {
        crate::endpoint::lock(&self.shared.catalog).clone()
    }

    /// Replaces the catalog: announces its hash at once and tells every served session.
    /// Topics that stay (same ID and type) keep their subscribers; the subscribers of the
    /// others are refused with [`reason::UNKNOWN`].
    pub fn set_catalog(&self, catalog: Vec<u8>) -> io::Result<()> {
        let hash = check(&catalog)?;
        update_topics(
            &mut crate::endpoint::lock(&self.shared.topics),
            &Catalog::parse(&catalog).map_err(bad)?,
        );
        *crate::endpoint::lock(&self.shared.catalog) = catalog;
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
        self.ep
            .announce_every(&self.dest, &catalog::app_data(&hash), ANNOUNCE_EVERY)
    }

    /// A handle publishing the topic `topic_id`, which must be in the catalog.
    pub fn publisher(&self, topic_id: u64) -> io::Result<Publisher> {
        if !crate::endpoint::lock(&self.shared.topics).contains_key(&topic_id) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("topic {topic_id} isn't in the catalog"),
            ));
        }
        Ok(Publisher {
            shared: self.shared.clone(),
            topic_id,
        })
    }

    /// Whether `conn` is a session to this node's `kin.graph` destination.
    pub fn is_for(&self, conn: &Connection) -> bool {
        conn.info()
            .is_some_and(|i| !i.initiator && i.address == self.dest.address)
    }

    /// Serves `conn` (a session to [`Self::address`]) on a thread of its own, until the peer
    /// closes its control stream or the session ends.
    pub fn serve(&self, conn: Connection) {
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let _ = serve_control(&conn, &shared);
        });
    }

    /// Accepts sessions on the endpoint and serves those to `kin.graph`, until the endpoint
    /// shuts down. For a process whose only destination is the graph node's; one with others
    /// accepts itself and passes graph sessions to [`Self::serve`].
    pub fn run(&self) -> io::Result<()> {
        loop {
            let conn = self.ep.accept()?;
            if self.is_for(&conn) {
                self.serve(conn);
            }
        }
    }
}

fn serve_control(conn: &Connection, shared: &Shared) -> io::Result<()> {
    let session = shared.sessions.fetch_add(1, Ordering::Relaxed);
    let notices = Arc::new(Mutex::new(Vec::new()));
    let r = serve_session(conn, shared, session, &notices);
    // However it ended, the session's subscriptions end with it.
    for st in crate::endpoint::lock(&shared.topics).values_mut() {
        st.subs.retain(|s| s.session != session);
    }
    r
}

fn serve_session(
    conn: &Connection,
    shared: &Shared,
    session: u64,
    notices: &Arc<Mutex<Vec<(u64, u64)>>>,
) -> io::Result<()> {
    let mut s = conn.accept_stream_timeout(CONTROL_WAIT)?;
    s.set_read_timeout(Some(POLL))?;
    let mut r = ControlReader::new();
    let mut seen = shared.generation.load(Ordering::SeqCst);
    loop {
        let now = shared.generation.load(Ordering::SeqCst);
        if now != seen {
            seen = now;
            let hash = check(&crate::endpoint::lock(&shared.catalog))?;
            send(&mut s, |b| control::catalog_changed(b, &hash), 64)?;
        }
        let pending = std::mem::take(&mut *crate::endpoint::lock(notices));
        for (id, why) in pending {
            send(&mut s, |b| control::refused(b, id, why), 32)?;
        }
        match r.next(&mut s)? {
            Some(OwnedControl::CatalogGet) => {
                let cat = crate::endpoint::lock(&shared.catalog).clone();
                let c = Catalog::parse(&cat).map_err(bad)?;
                send(&mut s, |b| control::catalog(b, &c), cat.len() + 24)?;
            }
            Some(OwnedControl::Subscribe {
                topic_id,
                request,
                from_seq,
            }) => {
                let answer =
                    subscribe(conn, shared, session, notices, topic_id, &request, from_seq);
                match answer {
                    Ok(granted) => send(
                        &mut s,
                        |b| control::subscribed(b, topic_id, &granted, None),
                        128,
                    )?,
                    Err(why) => send(&mut s, |b| control::refused(b, topic_id, why), 32)?,
                }
            }
            Some(OwnedControl::Unsubscribe(topic_id)) => {
                if let Some(st) = crate::endpoint::lock(&shared.topics).get_mut(&topic_id) {
                    st.subs.retain(|s| s.session != session);
                }
                conn.discard_queued_messages(topic_id);
            }
            // Other messages are the peer's to send, or of later steps: ignored, like unknown
            // ones.
            _ => {}
        }
    }
}

/// Adds (or replaces) the session's subscription to `topic_id` and sends it the history it
/// asked for; returns the granted settings, or the reason to refuse.
fn subscribe(
    conn: &Connection,
    shared: &Shared,
    session: u64,
    notices: &Arc<Mutex<Vec<(u64, u64)>>>,
    topic_id: u64,
    request: &Delivery,
    from_seq: Option<u64>,
) -> Result<Delivery, u64> {
    let mut topics = crate::endpoint::lock(&shared.topics);
    let st = topics.get_mut(&topic_id).ok_or(reason::UNKNOWN)?;
    let granted = grant(&st.offer, request).ok_or(reason::DELIVERY)?;
    st.subs.retain(|s| s.session != session);
    if st.subs.len() >= MAX_SUBSCRIBERS {
        return Err(reason::TOO_MANY);
    }
    let latest = granted.reliability == Some(Reliability::Latest);
    let (every, gap) = match (granted.rate, st.offer.rate) {
        (Some(q), Some(o)) if q > 0 && q < o => {
            if latest {
                (
                    1,
                    Some(Duration::from_secs(1) / u32::try_from(q).unwrap_or(u32::MAX)),
                )
            } else {
                (o.div_ceil(q), None)
            }
        }
        _ => (1, None),
    };
    let sub = Sub {
        session,
        conn: conn.clone(),
        granted,
        every,
        skipped: 0,
        gap,
        last_sent: None,
        notices: notices.clone(),
    };
    // History first, oldest first, skipping stale values (lifespan) and those before
    // `from_seq`.
    let want = usize::try_from(granted.history.unwrap_or(0)).unwrap_or(usize::MAX);
    let stale_before = granted.lifespan_ms.filter(|&ms| ms > 0).map(|ms| {
        now_stamp().saturating_sub(i64::try_from(ms.saturating_mul(1_000_000)).unwrap_or(i64::MAX))
    });
    let skip = st.history.len().saturating_sub(want);
    let mut notice = None;
    for (seq, stamp, stream) in st.history.iter().skip(skip) {
        if from_seq.is_some_and(|f| *seq < f) || stale_before.is_some_and(|t| *stamp < t) {
            continue;
        }
        if !sub.send(topic_id, stream, &mut notice) {
            conn.discard_queued_messages(topic_id);
            return Err(notice.unwrap_or(reason::BEHIND));
        }
    }
    st.subs.push(sub);
    Ok(granted)
}

/// Publishes one topic of a [`GraphNode`]. Cheap to clone; every clone publishes the same
/// topic, with one sequence.
#[derive(Debug, Clone)]
pub struct Publisher {
    shared: Arc<Shared>,
    topic_id: u64,
}

impl Publisher {
    /// The topic's ID.
    pub fn topic_id(&self) -> u64 {
        self.topic_id
    }

    /// Subscribers right now.
    pub fn subscribers(&self) -> usize {
        crate::endpoint::lock(&self.shared.topics)
            .get(&self.topic_id)
            .map_or(0, |t| t.subs.len())
    }

    /// Publishes an encoded value, stamped now; returns its sequence number.
    pub fn publish(&self, value: &[u8]) -> io::Result<u64> {
        self.publish_at(value, now_stamp())
    }

    /// Publishes an encoded value taken at `stamp` (nanoseconds of site time, §11); returns its
    /// sequence number. Each subscriber gets it as its delivery settings say; a subscriber of
    /// an "every value" topic that has fallen [`MAX_BEHIND`] values behind is dropped
    /// ([`reason::BEHIND`]) rather than slowing the others.
    pub fn publish_at(&self, value: &[u8], stamp: i64) -> io::Result<u64> {
        if value.len() > MAX_VALUE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "value too large",
            ));
        }
        let mut topics = crate::endpoint::lock(&self.shared.topics);
        let st = topics
            .get_mut(&self.topic_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "topic left the catalog"))?;
        let seq = st.next_seq;
        st.next_seq += 1;
        let head = ValueHead {
            topic_id: self.topic_id,
            seq,
            stamp,
        };
        let mut stream = vec![0u8; ValueHead::MAX_LEN + value.len()];
        let n = head.write(&mut stream).map_err(bad)?;
        stream[n..n + value.len()].copy_from_slice(value);
        stream.truncate(n + value.len());
        let now = Instant::now();
        let topic_id = self.topic_id;
        st.subs.retain_mut(|sub| {
            if !sub.due(now) {
                return true;
            }
            let mut notice = None;
            let keep = sub.send(topic_id, &stream, &mut notice);
            if let Some(why) = notice {
                crate::endpoint::lock(&sub.notices).push((topic_id, why));
            }
            if !keep {
                sub.conn.discard_queued_messages(topic_id);
            }
            keep
        });
        let keep = usize::try_from(st.offer.history.unwrap_or(0)).unwrap_or(usize::MAX);
        if keep > 0 {
            if st.history.len() == keep {
                st.history.pop_front();
            }
            st.history.push_back((seq, stamp, stream));
        }
        Ok(seq)
    }

    /// Publishes a typed value, stamped now. The type must be the topic's (its type hash).
    pub fn publish_typed<'a, T: TypedMessage<'a>>(&self, value: &T) -> io::Result<u64> {
        let want = crate::endpoint::lock(&self.shared.topics)
            .get(&self.topic_id)
            .map(|t| t.type_hash);
        if want != Some(T::TYPE_HASH) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} isn't topic {}'s type", T::NAME, self.topic_id),
            ));
        }
        let mut buf = vec![0u8; T::MAX_LEN.clamp(64, 4096)];
        let n = loop {
            match value.encode(&mut buf) {
                Ok(n) => break n,
                Err(codec::Error::BufferTooSmall) if buf.len() < MAX_VALUE => {
                    buf.resize(buf.len() * 2, 0);
                }
                Err(e) => return Err(bad(e)),
            }
        };
        self.publish(&buf[..n])
    }
}

/// A value received from a graph node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub topic_id: u64,
    /// The publisher's sequence number: a gap means values were skipped (rate, "latest
    /// only", deadline).
    pub seq: u64,
    /// When the value was taken (nanoseconds of site time, §11).
    pub stamp: i64,
    /// The encoded value.
    pub data: Vec<u8>,
}

impl Value {
    /// The value as `T`, a view of [`Self::data`] (the caller checks that `T` is the topic's
    /// type, from the catalog).
    pub fn decode<'a, T: TypedMessage<'a>>(&'a self) -> Result<T, codec::Error> {
        T::decode(&self.data)
    }
}

/// Values received, put in order.
///
/// Every value stream from the node is one unidirectional stream, and the node sends a
/// topic's values in sequence order, so stream IDs follow it. A value of an "every value"
/// topic is held until every stream with a lower ID has either arrived or been reported
/// dropped; then nothing sent before it can still come. "Latest only" values never wait: one
/// older than the last one handed on is discarded.
#[derive(Debug, Default)]
struct Inbox {
    /// Subscribed topics: whether "latest only", and the last sequence number handed on.
    subs: HashMap<u64, (bool, Option<u64>)>,
    /// Every stream ID below this one has arrived or been dropped.
    floor: Option<u64>,
    /// Stream IDs at or above `floor` that have.
    settled: BTreeSet<u64>,
    /// "Every value" values waiting for lower streams, by stream ID.
    held: BTreeMap<u64, Value>,
    ready: VecDeque<Value>,
    /// Subscriptions the node ended: `(topic_id, reason)`.
    ended: Vec<(u64, u64)>,
}

impl Inbox {
    fn on_message(&mut self, m: Message) {
        match m {
            Message::Data { stream, data } => {
                self.settle(stream);
                let Ok((head, value)) = ValueHead::parse(&data) else {
                    return;
                };
                let Some(&(latest, _)) = self.subs.get(&head.topic_id) else {
                    return; // not (or no longer) subscribed
                };
                let v = Value {
                    topic_id: head.topic_id,
                    seq: head.seq,
                    stamp: head.stamp,
                    data: value.to_vec(),
                };
                if latest {
                    self.hand_on(v);
                } else {
                    self.held.insert(stream, v);
                }
            }
            Message::Dropped { stream, .. } => self.settle(stream),
        }
        let floor = self.floor.unwrap_or(0);
        while let Some(e) = self.held.first_entry() {
            if *e.key() >= floor {
                break;
            }
            let v = e.remove();
            self.hand_on(v);
        }
    }

    fn settle(&mut self, stream: u64) {
        // The peer's unidirectional streams: its first has the type bits as its ID.
        let floor = self.floor.get_or_insert(stream & 3);
        if stream < *floor {
            return;
        }
        self.settled.insert(stream);
        while self.settled.remove(floor) {
            *floor += 4;
        }
    }

    fn hand_on(&mut self, v: Value) {
        let Some((_, last)) = self.subs.get_mut(&v.topic_id) else {
            return;
        };
        if last.is_some_and(|l| v.seq <= l) {
            return; // older than one already handed on
        }
        *last = Some(v.seq);
        self.ready.push_back(v);
    }
}

/// One session to a graph node.
#[derive(Debug)]
pub struct GraphClient {
    conn: Connection,
    control: Stream,
    reader_buf: Vec<u8>,
    /// Changes heard while waiting for something else.
    changes: Vec<[u8; 16]>,
    inbox: Inbox,
}

impl GraphClient {
    /// Opens a session to the graph node at `addr` and its control stream.
    pub fn connect(ep: &Endpoint, addr: &Address, timeout: Duration) -> io::Result<GraphClient> {
        let conn = ep.connect(addr, timeout)?;
        let control = conn.open_stream_timeout(timeout)?;
        Ok(GraphClient {
            conn,
            control,
            reader_buf: Vec::new(),
            changes: Vec::new(),
            inbox: Inbox::default(),
        })
    }

    /// The session.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn next(&mut self, deadline: Instant) -> io::Result<Option<OwnedControl>> {
        let mut r = ControlReader {
            buf: std::mem::take(&mut self.reader_buf),
        };
        let out = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Ok(None);
            }
            self.control.set_read_timeout(Some(left.min(POLL)))?;
            match r.next(&mut self.control) {
                Ok(Some(m)) => break Ok(Some(m)),
                Ok(None) => continue,
                Err(e) => break Err(e),
            }
        };
        self.reader_buf = r.buf;
        out
    }

    /// Keeps what a control message says that isn't the answer being waited for.
    fn note(&mut self, m: OwnedControl) {
        match m {
            OwnedControl::CatalogChanged(h) => self.changes.push(h),
            OwnedControl::Refused { id, reason } if self.inbox.subs.remove(&id).is_some() => {
                self.inbox.ended.push((id, reason));
            }
            _ => {}
        }
    }

    /// Fetches the node's catalog (checked).
    pub fn catalog(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
        send(&mut self.control, control::catalog_get, 16)?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::Catalog(c)) => return Ok(c),
                Some(m) => self.note(m),
                None => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    /// Subscribes to `topic_id` asking for `request`; returns what the node granted (§7). A
    /// refusal is an error ([`io::ErrorKind::PermissionDenied`] for [`reason::NOT_ALLOWED`],
    /// [`io::ErrorKind::NotFound`] for [`reason::UNKNOWN`], else [`io::ErrorKind::Other`]),
    /// with the reason in its message. Subscribing again replaces the subscription.
    pub fn subscribe(
        &mut self,
        topic_id: u64,
        request: &Delivery,
        timeout: Duration,
    ) -> io::Result<Delivery> {
        self.subscribe_from(topic_id, request, None, timeout)
    }

    /// [`Self::subscribe`], asking for stored values from sequence number `from_seq` on (as
    /// many as the granted history holds).
    pub fn subscribe_from(
        &mut self,
        topic_id: u64,
        request: &Delivery,
        from_seq: Option<u64>,
        timeout: Duration,
    ) -> io::Result<Delivery> {
        send(
            &mut self.control,
            |b| control::subscribe(b, topic_id, request, None, from_seq),
            256,
        )?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::Subscribed {
                    topic_id: id,
                    granted,
                }) if id == topic_id => {
                    let latest = granted.reliability == Some(Reliability::Latest);
                    let last = self.inbox.subs.get(&topic_id).and_then(|s| s.1);
                    self.inbox.subs.insert(topic_id, (latest, last));
                    return Ok(granted);
                }
                Some(OwnedControl::Refused { id, reason: why }) if id == topic_id => {
                    self.inbox.subs.remove(&topic_id);
                    let kind = match why {
                        reason::UNKNOWN => io::ErrorKind::NotFound,
                        reason::NOT_ALLOWED => io::ErrorKind::PermissionDenied,
                        _ => io::ErrorKind::Other,
                    };
                    return Err(io::Error::new(
                        kind,
                        format!("subscription to topic {topic_id} refused (reason {why})"),
                    ));
                }
                Some(m) => self.note(m),
                None => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    /// Ends the subscription to `topic_id`; values of it still arriving are discarded.
    pub fn unsubscribe(&mut self, topic_id: u64) -> io::Result<()> {
        self.inbox.subs.remove(&topic_id);
        self.inbox.ready.retain(|v| v.topic_id != topic_id);
        send(&mut self.control, |b| control::unsubscribe(b, topic_id), 32)
    }

    /// Subscriptions the node ended since the last call, with the reason ([`reason::BEHIND`]
    /// when this side read too slowly, [`reason::UNKNOWN`] when the topic left the catalog).
    pub fn ended(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.inbox.ended)
    }

    /// Reads the control messages that have fully arrived, without waiting.
    fn poll_control(&mut self) -> io::Result<()> {
        while self.control.readable() > 0 || !self.reader_buf.is_empty() {
            let before = self.reader_buf.len();
            match self.next(Instant::now() + Duration::from_millis(1))? {
                Some(m) => self.note(m),
                None if self.reader_buf.len() == before => break,
                None => {}
            }
        }
        Ok(())
    }

    /// The next value of any subscribed topic, waiting up to `timeout` (`Ok(None)` if none
    /// came). Values of an "every value" topic come in sequence order; of a "latest only" topic,
    /// never one older than the last.
    pub fn recv(&mut self, timeout: Duration) -> io::Result<Option<Value>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(v) = self.inbox.ready.pop_front() {
                return Ok(Some(v));
            }
            self.poll_control()?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            match self.conn.recv_message_timeout(left.min(CONTROL_CHECK)) {
                Ok(m) => {
                    self.inbox.on_message(m);
                    // Take whatever else has arrived without waiting.
                    while let Ok(m) = self.conn.try_recv_message() {
                        self.inbox.on_message(m);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Waits up to `timeout` for the node to say its catalog changed; returns the new hash.
    pub fn next_change(&mut self, timeout: Duration) -> io::Result<Option<[u8; 16]>> {
        if !self.changes.is_empty() {
            return Ok(Some(self.changes.remove(0)));
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::CatalogChanged(h)) => return Ok(Some(h)),
                Some(m) => self.note(m),
                None => return Ok(None),
            }
        }
    }
}

/// The catalog hash the latest announce of the graph node at `addr` carries, if one was heard.
pub fn announced_hash(ep: &Endpoint, addr: &Address) -> io::Result<Option<[u8; 16]>> {
    Ok(ep
        .announces()?
        .iter()
        .find(|a| a.address == *addr)
        .and_then(|a| catalog::hash_from_app_data(&a.app_data)))
}

/// Catalogs by hash: in memory, and in a folder (`<dir>/<hash hex>`) when one is given.
#[derive(Debug, Default)]
pub struct CatalogCache {
    dir: Option<PathBuf>,
    mem: Mutex<HashMap<[u8; 16], Vec<u8>>>,
}

impl CatalogCache {
    pub fn new(dir: Option<PathBuf>) -> CatalogCache {
        CatalogCache {
            dir,
            mem: Mutex::default(),
        }
    }

    fn path(&self, hash: &[u8; 16]) -> Option<PathBuf> {
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.as_ref().map(|d| d.join(hex))
    }

    /// The catalog with `hash`, if kept. One read from disk is checked against its hash.
    pub fn get(&self, hash: &[u8; 16]) -> Option<Vec<u8>> {
        if let Some(c) = crate::endpoint::lock(&self.mem).get(hash) {
            return Some(c.clone());
        }
        let bytes = std::fs::read(self.path(hash)?).ok()?;
        if check(&bytes).ok()? != *hash {
            return None;
        }
        crate::endpoint::lock(&self.mem).insert(*hash, bytes.clone());
        Some(bytes)
    }

    /// Keeps a catalog (checked); returns its hash.
    pub fn insert(&self, bytes: Vec<u8>) -> io::Result<[u8; 16]> {
        let hash = check(&bytes)?;
        if let Some(p) = self.path(&hash) {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, &bytes)?;
            std::fs::rename(tmp, &p)?;
        }
        crate::endpoint::lock(&self.mem).insert(hash, bytes);
        Ok(hash)
    }

    /// The catalog of the graph node at `addr`: from the cache when its announce carries a
    /// hash already kept, else fetched over a session and kept.
    pub fn catalog(&self, ep: &Endpoint, addr: &Address, timeout: Duration) -> io::Result<Vec<u8>> {
        if let Some(h) = announced_hash(ep, addr)?
            && let Some(c) = self.get(&h)
        {
            return Ok(c);
        }
        let c = GraphClient::connect(ep, addr, timeout)?.catalog(timeout)?;
        self.insert(c.clone())?;
        Ok(c)
    }
}
