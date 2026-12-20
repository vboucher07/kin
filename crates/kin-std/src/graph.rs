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

use kin_crypto::ed25519::SigningKey;
use kin_net::graph::catalog::{self, Catalog, Delivery, Entry, Reliability};
use kin_net::graph::codec::{self, Message as TypedMessage};
use kin_net::graph::control::{self, Control, ValueHead, mode, reason};
use kin_net::graph::sealed;
use kin_net::identity::Address;
use kin_net::rng::Rng;

use crate::endpoint::{
    Connection, Destination, Endpoint, GroupReceiver, Message, MessageOpts, Stream,
};
use kin_net::node::IfaceId;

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
        mode: u64,
    },
    Subscribed {
        topic_id: u64,
        granted: Delivery,
        type_hash: Option<[u8; 16]>,
        key: Option<(u64, [u8; 32])>,
        signer: Option<[u8; 32]>,
        group: Option<[u8; 8]>,
        origin: Option<[u8; 16]>,
    },
    Broadcast {
        topic_id: u64,
        hearing: bool,
    },
    TopicKey {
        topic_id: u64,
        epoch: u64,
        key: [u8; 32],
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
                mode,
                ..
            } => OwnedControl::Subscribe {
                topic_id,
                request,
                from_seq,
                mode,
            },
            Control::Subscribed(m) => OwnedControl::Subscribed {
                topic_id: m.topic_id,
                granted: m.granted,
                type_hash: m.type_hash.copied(),
                key: m.topic_key.map(|(e, k)| (e, *k)),
                signer: m.signer.copied(),
                group: m.group.copied(),
                origin: m.origin.copied(),
            },
            Control::Broadcast { topic_id, hearing } => {
                OwnedControl::Broadcast { topic_id, hearing }
            }
            Control::TopicKey {
                topic_id,
                epoch,
                key,
            } => OwnedControl::TopicKey {
                topic_id,
                epoch,
                key: *key,
            },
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
    /// The `kin.graph` destination's address, bound into sealed values.
    node: [u8; 16],
    /// Signs the values of `seal` 2 topics.
    signer: SigningKey,
    /// For group values.
    ep: Endpoint,
}

#[derive(Debug)]
struct TopicState {
    offer: Delivery,
    type_hash: [u8; 16],
    /// 0 unicast only, 1 sealed, 2 sealed and signed (§8).
    seal: u8,
    /// Sealed topics: the current epoch, its key and how many values it has sealed.
    epoch: u64,
    key: [u8; 32],
    epoch_values: u64,
    next_seq: u64,
    /// The latest values (`offer.history` of them): `(seq, stamp, value)`. For a repeated
    /// topic, the sealed value as received, stamped when it arrived.
    history: VecDeque<(u64, i64, Vec<u8>)>,
    subs: Vec<Sub>,
    /// A topic this node repeats (§8.4): the publisher's values pass through unchanged.
    origin: Option<Origin>,
}

/// The graph node a repeated topic comes from.
#[derive(Debug, Clone, Copy)]
struct Origin {
    node: [u8; 16],
    signer: Option<[u8; 32]>,
}

impl TopicState {
    fn new(t: &catalog::Topic<'_>) -> TopicState {
        TopicState {
            offer: t.offer,
            type_hash: t.type_hash,
            seal: t.seal,
            epoch: 0,
            key: if t.seal > 0 { random_key() } else { [0; 32] },
            epoch_values: 0,
            next_seq: 0,
            history: VecDeque::new(),
            subs: Vec::new(),
            origin: None,
        }
    }

    /// The value stream of one value: its head and the value, or the sealed value.
    fn stream(
        &self,
        topic_id: u64,
        seq: u64,
        stamp: i64,
        value: &[u8],
        shared: &Shared,
    ) -> io::Result<Vec<u8>> {
        if self.seal == 0 {
            let head = ValueHead {
                topic_id,
                seq,
                stamp,
            };
            let mut stream = vec![0u8; ValueHead::MAX_LEN + value.len()];
            let n = head.write(&mut stream).map_err(bad)?;
            stream[n..n + value.len()].copy_from_slice(value);
            stream.truncate(n + value.len());
            return Ok(stream);
        }
        let signed = self.seal >= 2;
        let mut stream = vec![0u8; sealed::max_len(value.len(), signed)];
        let head = sealed::Head {
            topic_id,
            epoch: self.epoch,
            seq,
        };
        let n = sealed::seal(
            &mut stream,
            &head,
            &shared.node,
            &self.type_hash,
            &self.key,
            stamp,
            value,
            signed.then_some(&shared.signer),
        )
        .map_err(bad)?;
        stream.truncate(n);
        Ok(stream)
    }

    /// Starts a new epoch with a fresh key and sends it to every subscriber.
    fn new_epoch(&mut self, topic_id: u64) {
        self.epoch += 1;
        self.key = random_key();
        self.epoch_values = 0;
        for s in self.subs.iter().filter(|s| s.mode != mode::REPEAT) {
            crate::endpoint::lock(&s.notices)
                .push(Notice::TopicKey(topic_id, self.epoch, self.key));
        }
    }
}

/// One subscription.
#[derive(Debug)]
struct Sub {
    session: u64,
    /// What the subscription carries ([`mode`]).
    mode: u64,
    conn: Connection,
    granted: Delivery,
    /// Every value: send one value in `every` (the subscriber's rate).
    every: u64,
    skipped: u64,
    /// Latest only: at most one value per `gap` (the subscriber's rate).
    gap: Option<Duration>,
    last_sent: Option<Instant>,
    /// Refusals for the session's control stream to send.
    notices: Notices,
    /// Offered the topic's values by broadcast (§8.3).
    bcast: Option<Bcast>,
}

/// A subscriber offered a topic's group values.
#[derive(Debug, Clone, Copy)]
struct Bcast {
    iface: IfaceId,
    /// The largest group value payload the interface carries.
    max: usize,
    /// It said it hears them: no values in its session meanwhile.
    hearing: bool,
    /// Group values sent since the offer without it saying so.
    unconfirmed: u32,
    /// When it last stopped counting ([`BROADCAST_GIVE_UP`]): after [`BROADCAST_RETRY`] the
    /// node tries again.
    gave_up: Option<Instant>,
}

/// Group values a subscriber may go without confirming before it no longer keeps the node
/// broadcasting (§8.3).
pub const BROADCAST_GIVE_UP: u32 = 16;
/// How long after a subscriber stopped counting the node tries group values for it again.
pub const BROADCAST_RETRY: Duration = Duration::from_secs(10);

/// What a served session's control stream still has to send.
#[derive(Debug, Clone)]
enum Notice {
    /// `REFUSED`: a subscription ended (topic, reason).
    Refused(u64, u64),
    /// `TOPIC_KEY`: a sealed topic's new key (topic, epoch, key).
    TopicKey(u64, u64, [u8; 32]),
}

type Notices = Arc<Mutex<Vec<Notice>>>;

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
                Some(mut st) if st.type_hash == t.type_hash && st.seal == t.seal => {
                    st.offer = t.offer;
                    st
                }
                old => {
                    if let Some(old) = old {
                        drop_all(old.subs, t.topic_id, reason::UNKNOWN);
                    }
                    TopicState::new(&t)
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
        crate::endpoint::lock(&s.notices).push(Notice::Refused(topic_id, why));
    }
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    crate::rng::OsRng::new().fill_bytes(&mut k);
    k
}

/// Values sealed under one topic key at most; then a new epoch starts (§8.2).
pub const EPOCH_VALUES: u64 = 1 << 32;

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
                node: dest.address.0,
                signer: SigningKey::from_seed(&random_key()),
                ep: ep.clone(),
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

    /// Repeats topic `topic_id` of the graph node at `origin` (§8.4): subscribes to it there
    /// and passes its values on, sealed and unchanged, to this node's subscribers, and keeps
    /// its history. This node's catalog must list the topic under the same `topic_id`, with
    /// the publisher's type and `seal` (only sealed topics are repeated: this node never has
    /// their keys). Subscribers get the keys from the publisher. A background thread keeps
    /// the subscription, reconnecting if the session ends, while this node is alive.
    pub fn repeat(&self, origin: &Address, topic_id: u64, timeout: Duration) -> io::Result<()> {
        let (request, type_hash) = {
            let topics = crate::endpoint::lock(&self.shared.topics);
            let st = topics.get(&topic_id).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "topic not in this node's catalog")
            })?;
            if st.seal == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "only sealed topics are repeated",
                ));
            }
            if st.origin.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "topic already repeated",
                ));
            }
            (st.offer, st.type_hash)
        };
        let c = repeat_session(&self.ep, origin, topic_id, &request, &type_hash, timeout)?;
        let signer = c
            .inbox
            .subs
            .get(&topic_id)
            .and_then(|s| s.seal.as_ref())
            .and_then(|s| s.signer);
        if let Some(st) = crate::endpoint::lock(&self.shared.topics).get_mut(&topic_id) {
            st.origin = Some(Origin {
                node: origin.0,
                signer,
            });
        }
        let weak = Arc::downgrade(&self.shared);
        let (ep, origin) = (self.ep.clone(), *origin);
        std::thread::spawn(move || {
            let mut c = Some(c);
            loop {
                let Some(shared) = weak.upgrade() else {
                    return; // the node is gone
                };
                match c.as_mut().map(|c| c.recv(POLL)) {
                    Some(Ok(Some(v))) => forward(&shared, topic_id, v.seq, v.data),
                    Some(Ok(None)) => {}
                    Some(Err(_)) | None => {
                        drop(shared);
                        drop(c.take()); // ends the old session before waiting
                        std::thread::sleep(REPEAT_RETRY);
                        c = repeat_session(&ep, &origin, topic_id, &request, &type_hash, timeout)
                            .ok();
                    }
                }
            }
        });
        Ok(())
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
    let notices: Notices = Arc::default();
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
    notices: &Notices,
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
        for n in pending {
            match n {
                Notice::Refused(id, why) => {
                    send(&mut s, |b| control::refused(b, id, why), 32)?;
                }
                Notice::TopicKey(id, epoch, key) => {
                    send(&mut s, |b| control::topic_key(b, id, epoch, &key), 80)?;
                }
            }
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
                mode,
            }) => {
                let req = SubscribeReq {
                    topic_id,
                    request,
                    from_seq,
                    mode,
                };
                let answer = subscribe(conn, shared, session, notices, &req);
                match answer {
                    Ok(ok) => send(
                        &mut s,
                        |b| {
                            control::subscribed(
                                b,
                                &control::Subscribed {
                                    topic_id,
                                    granted: ok.granted,
                                    type_hash: Some(&ok.type_hash),
                                    topic_key: ok.key.as_ref().map(|(e, k)| (*e, k)),
                                    signer: ok.signer.as_ref(),
                                    group: ok.group.as_ref(),
                                    origin: ok.origin.as_ref(),
                                },
                            )
                        },
                        256,
                    )?,
                    Err(why) => send(&mut s, |b| control::refused(b, topic_id, why), 32)?,
                }
            }
            Some(OwnedControl::Broadcast { topic_id, hearing }) => {
                if let Some(b) = crate::endpoint::lock(&shared.topics)
                    .get_mut(&topic_id)
                    .and_then(|st| st.subs.iter_mut().find(|s| s.session == session))
                    .and_then(|s| s.bcast.as_mut())
                {
                    b.hearing = hearing;
                    if !hearing {
                        // Back to its session; it no longer keeps the node broadcasting.
                        b.unconfirmed = BROADCAST_GIVE_UP;
                        b.gave_up = Some(Instant::now());
                    }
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

/// What a `SUBSCRIBE` asks.
struct SubscribeReq {
    topic_id: u64,
    request: Delivery,
    from_seq: Option<u64>,
    mode: u64,
}

/// What `SUBSCRIBED` says.
struct Accepted {
    granted: Delivery,
    type_hash: [u8; 16],
    key: Option<(u64, [u8; 32])>,
    signer: Option<[u8; 32]>,
    group: Option<[u8; 8]>,
    origin: Option<[u8; 16]>,
}

/// Adds (or replaces) the session's subscription to `topic_id` and sends it the history it
/// asked for; returns what to answer, or the reason to refuse.
fn subscribe(
    conn: &Connection,
    shared: &Shared,
    session: u64,
    notices: &Notices,
    req: &SubscribeReq,
) -> Result<Accepted, u64> {
    let SubscribeReq {
        topic_id,
        ref request,
        from_seq,
        mode,
    } = *req;
    // A session over an interface where everyone hears a broadcast may get group values
    // (asked before taking the topics' lock: it waits for the endpoint's driver).
    let bcast_iface = conn
        .path_iface()
        .ok()
        .flatten()
        .and_then(|i| Some((i, shared.ep.group_capable(i).ok()??)));
    let mut topics = crate::endpoint::lock(&shared.topics);
    let st = topics.get_mut(&topic_id).ok_or(reason::UNKNOWN)?;
    let granted = grant(&st.offer, request).ok_or(reason::DELIVERY)?;
    match mode {
        mode::VALUES => {}
        // Repeating passes sealed values on unread: only sealed topics.
        mode::REPEAT if st.seal > 0 => {}
        // The keys are the publisher's to hand out, not a repeater's.
        mode::KEYS if st.seal > 0 && st.origin.is_none() => {}
        _ => return Err(reason::NOT_ALLOWED),
    }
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
        mode,
        conn: conn.clone(),
        granted,
        every,
        skipped: 0,
        gap,
        last_sent: None,
        notices: notices.clone(),
        bcast: bcast_iface
            .filter(|_| st.seal > 0 && latest && mode == mode::VALUES)
            .map(|(iface, max)| Bcast {
                iface,
                max,
                hearing: false,
                unconfirmed: 0,
                gave_up: None,
            }),
    };
    // History first, oldest first, skipping stale values (lifespan) and those before
    // `from_seq`.
    let want = if mode == mode::KEYS {
        0
    } else {
        usize::try_from(granted.history.unwrap_or(0)).unwrap_or(usize::MAX)
    };
    let stale_before = granted.lifespan_ms.filter(|&ms| ms > 0).map(|ms| {
        now_stamp().saturating_sub(i64::try_from(ms.saturating_mul(1_000_000)).unwrap_or(i64::MAX))
    });
    let skip = st.history.len().saturating_sub(want);
    let mut notice = None;
    for (seq, stamp, value) in st.history.iter().skip(skip) {
        if from_seq.is_some_and(|f| *seq < f) || stale_before.is_some_and(|t| *stamp < t) {
            continue;
        }
        // Sealed history goes out under the current key, so a new subscriber can read it; a
        // repeater passes on what it holds.
        let stream = if st.origin.is_some() {
            value.clone()
        } else {
            let Ok(stream) = st.stream(topic_id, *seq, *stamp, value, shared) else {
                continue;
            };
            stream
        };
        if !sub.send(topic_id, &stream, &mut notice) {
            conn.discard_queued_messages(topic_id);
            return Err(notice.unwrap_or(reason::BEHIND));
        }
    }
    let group = sub.bcast.map(|_| sealed::group(&shared.node, topic_id));
    st.subs.push(sub);
    let (key, signer, origin) = match st.origin {
        Some(o) => (None, o.signer, Some(o.node)),
        None => (
            (st.seal > 0 && mode != mode::REPEAT).then_some((st.epoch, st.key)),
            (st.seal >= 2).then(|| shared.signer.public_key()),
            None,
        ),
    };
    Ok(Accepted {
        granted,
        type_hash: st.type_hash,
        key,
        signer,
        group,
        origin,
    })
}

/// Sends one value's stream (plain or sealed) to the topic's subscribers, by broadcast where
/// it can (§8.3), dropping those that fell behind.
fn fan_out(shared: &Shared, st: &mut TopicState, topic_id: u64, stream: &[u8]) {
    // Once per interface with a subscriber that hears group values, or may yet (§8.3).
    let mut sent_on: Vec<IfaceId> = Vec::new();
    let now = Instant::now();
    if st.seal > 0 {
        for b in st.subs.iter_mut().filter_map(|s| s.bcast.as_mut()) {
            if b.gave_up
                .is_some_and(|t| now.duration_since(t) >= BROADCAST_RETRY)
            {
                b.unconfirmed = 0;
                b.gave_up = None;
            }
        }
        let group = sealed::group(&shared.node, topic_id);
        for b in st.subs.iter().filter_map(|s| s.bcast) {
            if (b.hearing || b.unconfirmed < BROADCAST_GIVE_UP)
                && !sent_on.contains(&b.iface)
                && stream.len() <= b.max
                && shared.ep.send_group(b.iface, group, stream).is_ok()
            {
                sent_on.push(b.iface);
            }
        }
    }
    st.subs.retain_mut(|sub| {
        if sub.mode == mode::KEYS {
            return true; // keys only
        }
        if let Some(b) = sub.bcast.as_mut()
            && sent_on.contains(&b.iface)
        {
            if b.hearing {
                return true; // it has it
            }
            b.unconfirmed = b.unconfirmed.saturating_add(1);
            if b.unconfirmed == BROADCAST_GIVE_UP {
                b.gave_up = Some(now);
            }
        }
        if !sub.due(now) {
            return true;
        }
        let mut notice = None;
        let keep = sub.send(topic_id, stream, &mut notice);
        if let Some(why) = notice {
            crate::endpoint::lock(&sub.notices).push(Notice::Refused(topic_id, why));
        }
        if !keep {
            sub.conn.discard_queued_messages(topic_id);
        }
        keep
    });
}

/// How long a repeater waits before subscribing at the publisher again.
const REPEAT_RETRY: Duration = Duration::from_secs(1);

/// A repeater's session to a topic's publisher, subscribed with `mode` 1 (§8.4).
fn repeat_session(
    ep: &Endpoint,
    origin: &Address,
    topic_id: u64,
    request: &Delivery,
    type_hash: &[u8; 16],
    timeout: Duration,
) -> io::Result<GraphClient> {
    let mut c = GraphClient::connect(ep, origin, timeout)?;
    c.subscribe_mode(topic_id, request, None, mode::REPEAT, timeout)?;
    let theirs = c
        .inbox
        .subs
        .get(&topic_id)
        .and_then(|s| s.seal.as_ref())
        .map(|s| s.type_hash);
    if theirs != Some(*type_hash) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the publisher's topic has another type",
        ));
    }
    Ok(c)
}

/// A repeated topic's value from its publisher: passed on unchanged (§8.4), and kept in its
/// history stamped with when it arrived (the stamp inside is sealed).
fn forward(shared: &Shared, topic_id: u64, seq: u64, stream: Vec<u8>) {
    let mut topics = crate::endpoint::lock(&shared.topics);
    let Some(st) = topics.get_mut(&topic_id).filter(|st| st.origin.is_some()) else {
        return;
    };
    st.next_seq = seq.saturating_add(1);
    fan_out(shared, st, topic_id, &stream);
    let keep = usize::try_from(st.offer.history.unwrap_or(0)).unwrap_or(usize::MAX);
    if keep > 0 {
        if st.history.len() == keep {
            st.history.pop_front();
        }
        st.history.push_back((seq, now_stamp(), stream));
    }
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
            .map_or(0, |t| {
                t.subs.iter().filter(|s| s.mode != mode::KEYS).count()
            })
    }

    /// Subscribers that get the values by broadcast, out of [`Self::subscribers`] (§8.3).
    pub fn broadcast_subscribers(&self) -> usize {
        crate::endpoint::lock(&self.shared.topics)
            .get(&self.topic_id)
            .map_or(0, |t| {
                t.subs
                    .iter()
                    .filter(|s| s.bcast.is_some_and(|b| b.hearing))
                    .count()
            })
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
        if st.origin.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a repeated topic: its values come from its publisher",
            ));
        }
        let seq = st.next_seq;
        st.next_seq += 1;
        let topic_id = self.topic_id;
        if st.seal > 0 {
            if st.epoch_values >= EPOCH_VALUES {
                st.new_epoch(topic_id);
            }
            st.epoch_values += 1;
        }
        let stream = st.stream(topic_id, seq, stamp, value, &self.shared)?;
        fan_out(&self.shared, st, topic_id, &stream);
        let keep = usize::try_from(st.offer.history.unwrap_or(0)).unwrap_or(usize::MAX);
        if keep > 0 {
            if st.history.len() == keep {
                st.history.pop_front();
            }
            st.history.push_back((seq, stamp, value.to_vec()));
        }
        Ok(seq)
    }

    /// Starts a new epoch of a sealed topic: a fresh topic key, sent to the current subscribers
    /// only. Use it when a subscriber that left must not read later values (§8.2); without
    /// capability tokens (§12) the node can't yet tell on its own.
    pub fn new_epoch(&self) -> io::Result<u64> {
        let mut topics = crate::endpoint::lock(&self.shared.topics);
        let st = topics
            .get_mut(&self.topic_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "topic left the catalog"))?;
        if st.seal == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the topic isn't sealed",
            ));
        }
        st.new_epoch(self.topic_id);
        Ok(st.epoch)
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
    /// The node's `kin.graph` address, bound into its sealed values.
    node: [u8; 16],
    subs: HashMap<u64, SubState>,
    /// Every stream ID below this one has arrived or been dropped.
    floor: Option<u64>,
    /// Stream IDs at or above `floor` that have.
    settled: BTreeSet<u64>,
    /// "Every value" values waiting for lower streams, by stream ID.
    held: BTreeMap<u64, Value>,
    /// Sealed values of an epoch whose key hasn't arrived yet: (when, stream, bytes). Their
    /// streams aren't settled meanwhile, so later values of "every value" topics wait too.
    pending: VecDeque<(Instant, u64, Vec<u8>)>,
    ready: VecDeque<Value>,
    /// Subscriptions the node ended: `(topic_id, reason)`.
    ended: Vec<(u64, u64)>,
    /// Sealed values refused (bad key, signature or bytes).
    refused: u64,
}

/// One subscription, as the client sees it.
#[derive(Debug)]
struct SubState {
    latest: bool,
    /// A repeater's subscription: values are handed on sealed, as received.
    raw: bool,
    /// The last sequence number handed on.
    last: Option<u64>,
    seal: Option<SealState>,
    /// Group values offered (§8.3).
    group: Option<GroupSub>,
    /// When a value of the topic was last handed on.
    last_at: Option<Instant>,
}

/// A subscription's group values.
#[derive(Debug)]
struct GroupSub {
    rx: GroupReceiver,
    /// We told the node we hear them.
    hearing: bool,
    /// With no value for this long, we tell it we stopped.
    silence: Duration,
}

/// A sealed topic's keys.
#[derive(Debug)]
struct SealState {
    /// The graph node whose values these are: the one subscribed to, or a repeated topic's
    /// publisher (§8.4).
    node: [u8; 16],
    type_hash: [u8; 16],
    /// The latest epochs' keys.
    keys: BTreeMap<u64, [u8; 32]>,
    /// `seal` 2: the node's signing key.
    signer: Option<[u8; 32]>,
}

/// Epoch keys a subscriber keeps (values of the previous epoch may still be on their way).
const KEEP_EPOCHS: usize = 4;
/// How long a sealed value waits for its epoch's key.
const KEY_WAIT: Duration = Duration::from_secs(2);

enum Opened {
    Value(Value),
    /// Its epoch's key hasn't arrived yet.
    Wait,
    /// Not for us, or refused.
    Drop,
}

impl Inbox {
    fn on_message(&mut self, m: Message) {
        match m {
            Message::Data { stream, data } => self.on_value(stream, data),
            Message::Dropped { stream, .. } => self.settle(stream),
        }
        self.release();
    }

    fn on_value(&mut self, stream: u64, data: Vec<u8>) {
        match self.open(&data) {
            Opened::Wait => self.pending.push_back((Instant::now(), stream, data)),
            Opened::Drop => self.settle(stream),
            Opened::Value(v) => {
                self.settle(stream);
                if self.subs.get(&v.topic_id).is_some_and(|s| s.latest) {
                    self.hand_on(v);
                } else {
                    self.held.insert(stream, v);
                }
            }
        }
    }

    fn open(&mut self, data: &[u8]) -> Opened {
        let Ok(topic_id) = codec::Reader::new(data).varint() else {
            return Opened::Drop;
        };
        let Some(sub) = self.subs.get(&topic_id) else {
            return Opened::Drop; // not (or no longer) subscribed
        };
        if sub.raw {
            let signed = sub.seal.as_ref().is_some_and(|s| s.signer.is_some());
            return match sealed::parse(data, signed) {
                Ok(s) => Opened::Value(Value {
                    topic_id,
                    seq: s.head.seq,
                    stamp: now_stamp(),
                    data: data.to_vec(),
                }),
                Err(_) => Opened::Drop,
            };
        }
        let Some(seal) = &sub.seal else {
            return match ValueHead::parse(data) {
                Ok((head, value)) => Opened::Value(Value {
                    topic_id,
                    seq: head.seq,
                    stamp: head.stamp,
                    data: value.to_vec(),
                }),
                Err(_) => Opened::Drop,
            };
        };
        let Ok(s) = sealed::parse(data, seal.signer.is_some()) else {
            self.refused += 1;
            return Opened::Drop;
        };
        let Some(key) = seal.keys.get(&s.head.epoch) else {
            let newest = seal.keys.keys().next_back().copied();
            return if newest.is_none_or(|e| s.head.epoch > e) {
                Opened::Wait
            } else {
                Opened::Drop // an epoch too old to keep
            };
        };
        let mut out = vec![0u8; s.ciphertext.len()];
        match s.open(
            &seal.node,
            &seal.type_hash,
            key,
            seal.signer.as_ref(),
            &mut out,
        ) {
            Ok((stamp, n)) => {
                out.truncate(n);
                Opened::Value(Value {
                    topic_id,
                    seq: s.head.seq,
                    stamp,
                    data: out,
                })
            }
            Err(_) => {
                self.refused += 1;
                Opened::Drop
            }
        }
    }

    /// Takes the group values that have arrived (§8.3); returns the `BROADCAST` messages to
    /// send: `(topic, hearing)` for each subscription that started or stopped hearing them.
    fn drain_groups(&mut self) -> Vec<(u64, bool)> {
        let mut said = Vec::new();
        let topics: Vec<u64> = self
            .subs
            .iter()
            .filter(|(_, s)| s.group.is_some())
            .map(|(t, _)| *t)
            .collect();
        let now = Instant::now();
        for t in topics {
            while let Some(Ok(v)) = self
                .subs
                .get(&t)
                .and_then(|s| s.group.as_ref())
                .map(|g| g.rx.try_recv())
            {
                if let Opened::Value(v) = self.open(&v.payload)
                    && v.topic_id == t
                {
                    if let Some(g) = self.subs.get_mut(&t).and_then(|s| s.group.as_mut())
                        && !g.hearing
                    {
                        g.hearing = true;
                        said.push((t, true));
                    }
                    self.hand_on(v);
                }
            }
            if let Some(s) = self.subs.get_mut(&t)
                && let Some(g) = s.group.as_mut()
                && g.hearing
                && s.last_at
                    .is_none_or(|at| now.duration_since(at) > g.silence)
            {
                g.hearing = false;
                said.push((t, false));
            }
        }
        said
    }

    /// Whether any subscription takes group values.
    fn has_groups(&self) -> bool {
        self.subs.values().any(|s| s.group.is_some())
    }

    /// A topic key arrived: keep it, and retry the values that waited for one.
    fn add_key(&mut self, topic_id: u64, epoch: u64, key: [u8; 32]) {
        if let Some(seal) = self.subs.get_mut(&topic_id).and_then(|s| s.seal.as_mut()) {
            seal.keys.insert(epoch, key);
            while seal.keys.len() > KEEP_EPOCHS {
                seal.keys.pop_first();
            }
        }
        self.retry(false);
    }

    /// Retries the waiting values; `expire`: also gives up on those that waited too long.
    fn retry(&mut self, expire: bool) {
        let now = Instant::now();
        for (at, stream, data) in std::mem::take(&mut self.pending) {
            if expire && now.duration_since(at) > KEY_WAIT {
                self.settle(stream);
            } else if matches!(self.open(&data), Opened::Wait) {
                self.pending.push_back((at, stream, data));
            } else {
                self.on_value(stream, data);
            }
        }
        self.release();
    }

    /// Hands on the held values nothing earlier can still come before.
    fn release(&mut self) {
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
        let Some(sub) = self.subs.get_mut(&v.topic_id) else {
            return;
        };
        if sub.last.is_some_and(|l| v.seq <= l) {
            return; // older than one already handed on
        }
        sub.last = Some(v.seq);
        sub.last_at = Some(Instant::now());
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
    /// For group values (§8.3), and sessions to publishers for repeated topics' keys.
    ep: Endpoint,
    /// Sessions to the publishers of repeated topics, for their keys (§8.4).
    key_sources: HashMap<[u8; 16], GraphClient>,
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
            inbox: Inbox {
                node: addr.0,
                ..Inbox::default()
            },
            ep: ep.clone(),
            key_sources: HashMap::new(),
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
            OwnedControl::TopicKey {
                topic_id,
                epoch,
                key,
            } => self.inbox.add_key(topic_id, epoch, key),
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
        self.subscribe_mode(topic_id, request, from_seq, mode::VALUES, timeout)
    }

    fn subscribe_mode(
        &mut self,
        topic_id: u64,
        request: &Delivery,
        from_seq: Option<u64>,
        mode: u64,
        timeout: Duration,
    ) -> io::Result<Delivery> {
        send(
            &mut self.control,
            |b| control::subscribe(b, topic_id, request, None, from_seq, mode),
            256,
        )?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::Subscribed {
                    topic_id: id,
                    granted,
                    type_hash,
                    key,
                    signer,
                    group,
                    origin,
                }) if id == topic_id => {
                    let latest = granted.reliability == Some(Reliability::Latest);
                    let last = self.inbox.subs.get(&topic_id).and_then(|s| s.last);
                    let raw = mode == mode::REPEAT;
                    // Sealed: with its key, or (a repeated topic, or repeating) without it.
                    let sealed = key.is_some() || origin.is_some() || raw;
                    let seal = match (sealed, type_hash) {
                        (true, Some(type_hash)) => Some(SealState {
                            node: origin.unwrap_or(self.inbox.node),
                            type_hash,
                            keys: key.into_iter().collect(),
                            signer,
                        }),
                        (true, None) => {
                            return Err(bad("a sealed topic's SUBSCRIBED without its type"));
                        }
                        (false, _) => None,
                    };
                    // Group values, if offered and this endpoint can join groups.
                    let group = group.and_then(|g| {
                        let rx = self.ep.join_group(g).ok()?;
                        let silence = match granted.rate {
                            Some(r) if r > 0 => (Duration::from_secs(10)
                                / u32::try_from(r).unwrap_or(u32::MAX))
                            .max(Duration::from_secs(1)),
                            _ => Duration::from_secs(2),
                        };
                        Some(GroupSub {
                            rx,
                            hearing: false,
                            silence,
                        })
                    });
                    self.inbox.subs.insert(
                        topic_id,
                        SubState {
                            latest,
                            raw,
                            last,
                            seal,
                            group,
                            last_at: None,
                        },
                    );
                    // A repeater's values open with their publisher's keys.
                    if let Some(o) = origin
                        && !raw
                    {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if let Err(e) = self.fetch_keys(o, topic_id, left) {
                            self.inbox.subs.remove(&topic_id);
                            let _ = self.unsubscribe(topic_id);
                            return Err(e);
                        }
                    }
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

    /// Subscribes to a repeated topic's keys at its publisher `origin` (§8.4), and keeps them
    /// for the repeater's values.
    fn fetch_keys(&mut self, origin: [u8; 16], topic_id: u64, timeout: Duration) -> io::Result<()> {
        if !self.key_sources.contains_key(&origin) {
            let c = GraphClient::connect(&self.ep, &Address(origin), timeout)?;
            self.key_sources.insert(origin, c);
        }
        let src = self.key_sources.get_mut(&origin).expect("just inserted");
        src.subscribe_mode(topic_id, &Delivery::default(), None, mode::KEYS, timeout)?;
        self.take_keys();
        Ok(())
    }

    /// Reads the key sources' control messages and takes the keys they brought.
    fn pump_keys(&mut self) {
        if self.key_sources.is_empty() {
            return;
        }
        for src in self.key_sources.values_mut() {
            let _ = src.poll_control();
        }
        self.take_keys();
    }

    fn take_keys(&mut self) {
        let mut found = Vec::new();
        for (origin, src) in &self.key_sources {
            for (t, sub) in &src.inbox.subs {
                if let Some(seal) = &sub.seal {
                    for (e, k) in &seal.keys {
                        found.push((*origin, *t, *e, *k));
                    }
                }
            }
        }
        for (origin, t, epoch, key) in found {
            let mine = self
                .inbox
                .subs
                .get(&t)
                .and_then(|s| s.seal.as_ref())
                .is_some_and(|s| s.node == origin && !s.keys.contains_key(&epoch));
            if mine {
                self.inbox.add_key(t, epoch, key);
            }
        }
    }

    /// Ends the subscription to `topic_id`; values of it still arriving are discarded.
    pub fn unsubscribe(&mut self, topic_id: u64) -> io::Result<()> {
        if let Some(origin) = self
            .inbox
            .subs
            .get(&topic_id)
            .and_then(|s| s.seal.as_ref())
            .map(|s| s.node)
            .filter(|o| *o != self.inbox.node)
            && let Some(src) = self.key_sources.get_mut(&origin)
        {
            let _ = src.unsubscribe(topic_id);
        }
        self.inbox.subs.remove(&topic_id);
        self.inbox.ready.retain(|v| v.topic_id != topic_id);
        send(&mut self.control, |b| control::unsubscribe(b, topic_id), 32)
    }

    /// Subscriptions the node ended since the last call, with the reason ([`reason::BEHIND`]
    /// when this side read too slowly, [`reason::UNKNOWN`] when the topic left the catalog).
    pub fn ended(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.inbox.ended)
    }

    /// Sealed values refused so far: wrong key, signature or bytes (a forgery, or a
    /// corrupted value).
    pub fn refused_values(&self) -> u64 {
        self.inbox.refused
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
            self.pump_keys();
            if !self.inbox.pending.is_empty() {
                self.inbox.retry(true);
                if let Some(v) = self.inbox.ready.pop_front() {
                    return Ok(Some(v));
                }
            }
            if self.inbox.has_groups() {
                for (t, hearing) in self.inbox.drain_groups() {
                    send(&mut self.control, |b| control::broadcast(b, t, hearing), 32)?;
                }
                if let Some(v) = self.inbox.ready.pop_front() {
                    return Ok(Some(v));
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            if self.inbox.has_groups() {
                // Wait for a message in the session or a group value, whichever comes first.
                self.conn.clear_ready();
                self.ep.clear_ready();
                while let Ok(m) = self.conn.try_recv_message() {
                    self.inbox.on_message(m);
                }
                if self.inbox.ready.is_empty() {
                    let mut fds = [
                        crate::sys::PollFd::new(self.conn.ready_handle()?, true, false),
                        crate::sys::PollFd::new(self.ep.ready_handle()?, true, false),
                    ];
                    crate::sys::poll(&mut fds, left.min(CONTROL_CHECK))?;
                }
                continue;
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
