//! The DHT run by boundaries (docs/milestone-5.md §3): Kademlia over 128-bit IDs, carried in type-5
//! routed envelopes across the backbone.
//!
//! Sans-I/O like the rest of the core: the caller (the boundary's `Node`, M5 step 4) feeds it
//! received envelopes with the current time and the backbone neighbour they came through, calls
//! [`Dht::handle_timeout`] at [`Dht::poll_timeout`], and drains [`Dht::poll_transmit`] (envelopes
//! to route toward `to.area`) and [`Dht::poll_event`] (finished lookups and publishes).
//!
//! - **Routing table** ([`table`]): *k* = 8 per bucket, least-recently-seen first; a contact joins
//!   only once proven (its signed PONG, or a verified area announce: [`Dht::add_contact`]); at most
//!   2 contacts per backbone neighbour in a bucket.
//! - **Lookups**: iterative, α = 3 requests in flight on each of d = 3 disjoint paths (S/Kademlia:
//!   no node is asked by two paths), 2 s per RPC, 8 s per lookup. A value lookup checks every
//!   record it gets and ends at the first valid one.
//! - **Records** ([`record`], [`store`]): locators and site records, signed by their owners and
//!   checked through a [`Verifier`]; a publisher stores to the 4 closest nodes and republishes
//!   every 30 min; records live 2 h.
//!
//! Wire layout: [`wire`]. Requests are answered at most [`DhtConfig::replies_per_area_s`] per
//! second per sender area (a spoofed sender area can't turn this node into an amplifier toward
//! it). Routing envelopes by area ID, the miss cache, lookup limits per requesting neighbour
//! and the `dht-key` MAC are the boundary's (`crate::node`, M5 step 4).

pub mod pq;
pub mod record;
pub mod store;
pub mod table;
pub mod wire;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::identity::{Address, Identity, PublicKey};
use crate::rng::Rng;
use crate::time::Instant;

pub use record::Verifier;
use record::{EntryRef, KIND_LOCATOR, RecordError};
use store::{Store, StoreLimits};
use table::{Insert, Table};
use wire::{
    DIGEST_LEN, HEADER_LEN, MAX_ENVELOPE, Message, NodeList, PART_LEN, Part, REQUEST_ID_LEN, Rpc,
    parse_envelope, parse_message, pong_message, record_digest, write_message,
};

/// Length of a DHT ID.
pub const DHT_ID_LEN: usize = 16;
pub use crate::area::AreaId;
pub use crate::wire::packet::AREA_ID_LEN;
/// A contact that failed (or passed) verification isn't PINGed for it again before this.
pub const VERIFY_COOLDOWN_MS: u64 = 60_000;
pub use crate::area::DHT_DOMAIN;

/// A 128-bit DHT ID: `BLAKE2s("kin/dht" ‖ node public key)[0..16]` for nodes, the address
/// for locators, [`record::site_key`] for sites. All zeros in an envelope's `to node` means "the
/// DHT node of that area" (bootstrapping from an area ID, PING only).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct DhtId(pub [u8; DHT_ID_LEN]);

impl DhtId {
    /// The "any node of this area" ID.
    pub const ANY: DhtId = DhtId([0; DHT_ID_LEN]);

    /// The DHT ID of a node key.
    pub fn of_key(key: &PublicKey) -> DhtId {
        DhtId(crate::area::dht_node_id(key))
    }

    /// The DHT key of a destination's locator (its address).
    pub fn of_address(address: &Address) -> DhtId {
        DhtId(address.0)
    }

    /// The XOR distance; compares as a big-endian number.
    pub fn distance(&self, other: &DhtId) -> [u8; DHT_ID_LEN] {
        let mut d = [0u8; DHT_ID_LEN];
        for (i, b) in d.iter_mut().enumerate() {
            *b = self.0[i] ^ other.0[i];
        }
        d
    }
}

/// A DHT contact: reached by routing to `area` and naming `id`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Contact {
    /// Its DHT ID.
    pub id: DhtId,
    /// The area whose boundary delivers to it.
    pub area: AreaId,
}

/// The backbone neighbour a packet came through, as the caller numbers them (opaque here; used
/// only for the per-neighbour bucket cap).
pub type NeighbourId = u32;

/// Identifies a lookup started by [`Dht::find_node`] / [`Dht::find_value`].
pub type LookupId = u64;

/// How long a value lookup that got a record waits for the replies still out, keeping the
/// newest.
pub const VALUE_GRACE_MS: u64 = 300;

/// Replicas one value lookup fetches a record in parts from at once.
pub const MAX_ASSEMBLIES: usize = 2;

/// Requests in flight in a client-mode lookup ([`Dht::set_client`]), on its single path.
pub const CLIENT_ALPHA: usize = 2;

/// Parameters (milestone-5.md §3.1–3.2).
#[derive(Debug, Clone, Copy)]
pub struct DhtConfig {
    /// Bucket size and contacts per NODES reply.
    pub k: usize,
    /// Requests in flight per lookup path.
    pub alpha: usize,
    /// Disjoint lookup paths.
    pub paths: usize,
    /// Nodes each record is stored on.
    pub replicas: usize,
    /// Contacts per bucket learnt through one backbone neighbour.
    pub per_neighbour: usize,
    /// Missed requests before a contact is dropped.
    pub max_fails: u8,
    /// Per-RPC timeout.
    pub rpc_timeout_ms: u64,
    /// Whole-lookup timeout.
    pub lookup_timeout_ms: u64,
    /// Record lifetime after its last STORE.
    pub record_lifetime_ms: u64,
    /// Republish interval of this node's own records.
    pub republish_ms: u64,
    /// Buckets not looked into for this long are refreshed with a lookup.
    pub refresh_ms: u64,
    /// Most records stored.
    pub max_records: usize,
    /// Most records over 1 KiB stored (post-quantum records, up to 8 KiB each).
    pub max_large_records: usize,
    /// Records one publisher may create or change here per hour.
    pub per_publisher_hour: u32,
    /// Largest envelope this node takes (its backbone path MTU); sent as "max reply".
    pub max_packet: usize,
    /// Verification PINGs in flight at once.
    pub max_verifications: usize,
    /// Lookups at once (refreshes and republishes count).
    pub max_lookups: usize,
    /// Requests answered per second per sender area (the area a reply is routed to), after a
    /// burst of [`Self::reply_burst`]: the sender area is only claimed, so this caps what a
    /// spoofer can make this node send toward one area.
    pub replies_per_area_s: u32,
    /// Burst of [`Self::replies_per_area_s`].
    pub reply_burst: u32,
}

impl Default for DhtConfig {
    fn default() -> Self {
        DhtConfig {
            k: 8,
            alpha: 3,
            paths: 3,
            replicas: 4,
            per_neighbour: 2,
            max_fails: 2,
            rpc_timeout_ms: 2_000,
            lookup_timeout_ms: 8_000,
            record_lifetime_ms: 2 * 3600 * 1000,
            republish_ms: 30 * 60 * 1000,
            refresh_ms: 3600 * 1000,
            max_records: 64 * 1024,
            max_large_records: 4096,
            per_publisher_hour: 64,
            max_packet: MAX_ENVELOPE,
            max_verifications: 16,
            max_lookups: 64,
            replies_per_area_s: 20,
            reply_burst: 40,
        }
    }
}

/// An envelope to send: route it toward `to.area` (the caller's backbone path table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// The addressee.
    pub to: Contact,
    /// The whole type-5 envelope.
    pub packet: Vec<u8>,
}

/// A finished lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupResult {
    /// As returned when it started.
    pub id: LookupId,
    /// The ID or key looked up.
    pub target: DhtId,
    /// `Some(kind)` for a value lookup.
    pub kind: Option<u8>,
    /// The verified record found, if any.
    pub value: Option<Vec<u8>>,
    /// Up to *k* nodes that answered, closest first.
    pub closest: Vec<Contact>,
    /// RPC rounds: the longest chain of requests that led to the result.
    pub rounds: u16,
    /// Requests sent.
    pub rpcs: u32,
    /// Ended by the lookup timeout.
    pub timed_out: bool,
    /// A replica answered "too big".
    pub too_big: bool,
}

/// A finished publish (STOREs answered or timed out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishResult {
    /// Record kind.
    pub kind: u8,
    /// Record key.
    pub key: DhtId,
    /// Replicas that stored it (this node included when it is one of the closest).
    pub stored: u8,
    /// Replicas asked.
    pub tried: u8,
}

/// What the DHT reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A lookup from [`Dht::find_node`] / [`Dht::find_value`] ended.
    Lookup(LookupResult),
    /// A publish or republish ended.
    Published(PublishResult),
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Envelopes queued for sending.
    pub sent: u64,
    /// Bytes queued for sending.
    pub sent_bytes: u64,
    /// Envelopes accepted.
    pub received: u64,
    /// Envelopes dropped (bad, not for us, unmatched or spoofed responses).
    pub dropped: u64,
    /// PONG signatures checked.
    pub pongs_verified: u64,
    /// Records checked (STOREs and VALUEs).
    pub records_verified: u64,
    /// Requests not answered: their sender area's reply budget was used up.
    pub rate_limited: u64,
}

/// Why [`Dht::publish`] / [`Dht::publish_locator`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishError {
    /// The record (or locator) doesn't verify, or is not this node's to publish.
    Invalid,
    /// Over [`wire::MAX_RECORD`].
    TooBig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// PING proving a new contact.
    Verify,
    /// PING to a full bucket's least-recently-seen contact.
    Probe,
    /// PING to an area (bootstrap), node unknown.
    Bootstrap,
    Lookup {
        lookup: LookupId,
        path: u8,
        depth: u16,
    },
    Store {
        op: u64,
    },
    /// FIND_PART for part 1.. of a record whose part 0 came from this contact.
    Part {
        lookup: LookupId,
    },
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    to: Contact,
    deadline: Instant,
    purpose: Purpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandState {
    New,
    Waiting,
    Ok,
    Failed,
}

#[derive(Debug, Clone, Copy)]
struct Cand {
    contact: Contact,
    state: CandState,
    depth: u16,
}

#[derive(Debug, Clone)]
enum LookupPurpose {
    User,
    Publish {
        kind: u8,
        key: DhtId,
        record: Vec<u8>,
    },
    Refresh,
    /// The self-lookup of [`Dht::bootstrap`]: refreshes every bucket when done.
    Bootstrap,
}

#[derive(Debug, Clone)]
struct Lookup {
    target: DhtId,
    kind: Option<u8>,
    purpose: LookupPurpose,
    deadline: Instant,
    paths: Vec<Vec<Cand>>,
    seen: BTreeSet<DhtId>,
    value: Option<Vec<u8>>,
    value_depth: u16,
    /// The version (announce sequence, site version) of `value`.
    value_version: u64,
    /// Only records newer than this count ([`Dht::find_value_newer`]).
    newer_than: Option<u64>,
    rpcs: u32,
    too_big: bool,
    /// Records being fetched in parts, one per replica.
    assemblies: Vec<Assembly>,
}

/// A record a value lookup fetches in parts from one replica.
#[derive(Debug, Clone)]
struct Assembly {
    from: DhtId,
    depth: u16,
    digest: [u8; DIGEST_LEN],
    count: u8,
    have: u8,
    buf: Vec<u8>,
    len: usize,
}

impl Assembly {
    /// Adds a part; the whole record once every part came.
    fn add(&mut self, p: &Part<'_>) -> Option<Vec<u8>> {
        if p.digest != self.digest || p.count != self.count {
            return None;
        }
        let at = usize::from(p.index) * PART_LEN;
        self.buf[at..at + p.bytes.len()].copy_from_slice(p.bytes);
        if p.index + 1 == p.count {
            self.len = at + p.bytes.len();
        }
        self.have |= 1 << p.index;
        if u32::from(self.have) != (1u32 << self.count) - 1 {
            return None;
        }
        let mut rec = core::mem::take(&mut self.buf);
        rec.truncate(self.len);
        (record_digest(&rec) == self.digest).then_some(rec)
    }
}

#[derive(Debug, Clone)]
struct StoreOp {
    kind: u8,
    key: DhtId,
    waiting: u8,
    stored: u8,
    tried: u8,
    /// The eager store of a publish (no [`Event::Published`]; the lookup's store reports).
    quiet: bool,
    /// A record sent in parts: the replicas still to answer, with the parts each still owes
    /// an answer for.
    parts: BTreeMap<DhtId, u8>,
}

#[derive(Debug, Clone)]
enum OwnedRecord {
    Raw(Vec<u8>),
    /// Re-signed with a fresh `published_at` at each republish.
    Locator {
        announce: Vec<u8>,
        cert: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
struct Owned {
    kind: u8,
    key: DhtId,
    record: OwnedRecord,
    next: Instant,
}

/// A DHT node. `V` checks records ([`record::AreaVerifier`]).
#[derive(Debug)]
pub struct Dht<V: Verifier> {
    cfg: DhtConfig,
    me: Contact,
    public_key: PublicKey,
    verifier: V,
    table: Table,
    store: Store,
    pending: BTreeMap<[u8; REQUEST_ID_LEN], Pending>,
    verifying: BTreeSet<DhtId>,
    /// When each recent verification PING was sent: one per ID per [`VERIFY_COOLDOWN_MS`].
    verify_tried: BTreeMap<DhtId, Instant>,
    lookups: BTreeMap<LookupId, Lookup>,
    store_ops: BTreeMap<u64, StoreOp>,
    owned: Vec<Owned>,
    next_id: u64,
    transmits: VecDeque<Transmit>,
    events: VecDeque<Event>,
    unix_base: (Instant, u64),
    next_refresh: Instant,
    next_expire: Instant,
    /// Reply budget per sender area: (thousandths of a reply, last refill).
    reply_budget: BTreeMap<AreaId, (u64, Instant)>,
    /// Client mode: own lookups and stores only; requests from others are ignored (so nobody
    /// keeps us as a contact, and we store nothing).
    client: bool,
    stats: Stats,
}

impl<V: Verifier> Dht<V> {
    /// A DHT node for the node key `public_key`, reached through `area`. `unix_secs` is the wall
    /// clock at `now` (certificate expiry, `published_at`); see [`Dht::set_unix_time`].
    pub fn new(
        public_key: PublicKey,
        area: AreaId,
        cfg: DhtConfig,
        verifier: V,
        now: Instant,
        unix_secs: u64,
    ) -> Self {
        let id = DhtId::of_key(&public_key);
        Dht {
            cfg,
            me: Contact { id, area },
            public_key,
            verifier,
            table: Table::new(id, cfg.k, cfg.per_neighbour, cfg.max_fails),
            store: Store::new(StoreLimits {
                max_records: cfg.max_records,
                per_publisher_hour: cfg.per_publisher_hour,
                max_publishers: 4096,
                lifetime_ms: cfg.record_lifetime_ms,
                max_large_records: cfg.max_large_records,
            }),
            pending: BTreeMap::new(),
            verifying: BTreeSet::new(),
            verify_tried: BTreeMap::new(),
            lookups: BTreeMap::new(),
            store_ops: BTreeMap::new(),
            owned: Vec::new(),
            next_id: 1,
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            unix_base: (now, unix_secs),
            next_refresh: now.add_ms(cfg.refresh_ms),
            next_expire: now.add_ms(60_000),
            reply_budget: BTreeMap::new(),
            client: false,
            stats: Stats::default(),
        }
    }

    /// Client mode on or off (docs/milestone-5.md §3.1, step 7): a DHT node behind a slow
    /// backbone link looks up and publishes its own records but answers nobody, PINGs
    /// included, so others drop it from their tables and never store on it.
    pub fn set_client(&mut self, on: bool) {
        self.client = on;
    }

    /// Whether this node is in client mode ([`Self::set_client`]).
    pub fn is_client(&self) -> bool {
        self.client
    }

    /// This node as a contact.
    pub fn contact(&self) -> Contact {
        self.me
    }

    /// Moves this node to another area (its contacts learn it from the next PONG).
    pub fn set_area(&mut self, area: AreaId) {
        self.me.area = area;
    }

    /// Re-anchors the wall clock: `unix_secs` at `now`.
    pub fn set_unix_time(&mut self, now: Instant, unix_secs: u64) {
        self.unix_base = (now, unix_secs);
    }

    fn unix(&self, now: Instant) -> u64 {
        self.unix_base.1 + now.since_us(self.unix_base.0) / 1_000_000
    }

    /// The record verifier, to change checks on a running node.
    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    /// The routing table.
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// The record store.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Lookups in progress.
    pub fn lookups_in_progress(&self) -> usize {
        self.lookups.len()
    }

    /// Shortens an in-progress lookup's deadline to `deadline` unless it already has a value
    /// or an active multi-part assembly (used for opportunistic `pq-dest` lookups once the
    /// parallel locator lookup on the same replicas has already finished).
    pub fn cap_idle_lookup(&mut self, id: LookupId, deadline: Instant) {
        if let Some(l) = self.lookups.get_mut(&id)
            && l.value.is_none()
            && l.assemblies.is_empty()
        {
            l.deadline = l.deadline.min(deadline);
        }
    }

    /// Next envelope to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// Next event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When [`Dht::handle_timeout`] must next run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut t = self.next_refresh.min(self.next_expire);
        for p in self.pending.values() {
            t = t.min(p.deadline);
        }
        for l in self.lookups.values() {
            t = t.min(l.deadline);
        }
        for o in &self.owned {
            t = t.min(o.next);
        }
        Some(t)
    }

    /// Adds a contact already proven by the caller: a boundary's verified area announce gives its
    /// node key (so its DHT ID) and area, heard through `neighbour` (milestone-5.md §3.1
    /// bootstrap). Returns false if the table refused it.
    pub fn add_contact(
        &mut self,
        key: &PublicKey,
        area: AreaId,
        neighbour: NeighbourId,
        now: Instant,
    ) -> bool {
        let c = Contact {
            id: DhtId::of_key(key),
            area,
        };
        !matches!(self.table.insert(c, neighbour, now), Insert::Refused)
    }

    /// PINGs a contact whose key isn't known (`id` may be [`DhtId::ANY`]: whichever DHT node the
    /// area delivers to, for `dht-bootstrap=<area ID>`). It joins once its PONG checks out.
    pub fn ping(&mut self, now: Instant, rng: &mut impl Rng, to: Contact) {
        let purpose = if to.id == DhtId::ANY {
            Purpose::Bootstrap
        } else {
            Purpose::Verify
        };
        if purpose == Purpose::Verify && !self.verifying.insert(to.id) {
            return;
        }
        self.request(now, rng, to, purpose, Rpc::Ping);
    }

    /// Joins the DHT: looks up this node's own ID, then refreshes every bucket. Call after adding
    /// the first contacts.
    pub fn bootstrap(&mut self, now: Instant, rng: &mut impl Rng) {
        let me = self.me.id;
        self.start_lookup(now, rng, me, None, LookupPurpose::Bootstrap);
    }

    /// Starts a lookup of the *k* nodes closest to `target`; ends with [`Event::Lookup`].
    pub fn find_node(&mut self, now: Instant, rng: &mut impl Rng, target: DhtId) -> LookupId {
        self.start_lookup(now, rng, target, None, LookupPurpose::User)
    }

    /// Starts a lookup of the record `(kind, key)`; ends with [`Event::Lookup`] (with the verified
    /// record in `value`). A record held here answers at once.
    pub fn find_value(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        kind: u8,
        key: DhtId,
    ) -> LookupId {
        self.find_value_newer(now, rng, kind, key, None)
    }

    /// [`Self::find_value`] for a record newer than version `newer_than` (a boundary that holds
    /// one and suspects it is stale): older ones count as not found, and the lookup goes on.
    pub fn find_value_newer(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        kind: u8,
        key: DhtId,
        newer_than: Option<u64>,
    ) -> LookupId {
        if let Some(r) = self
            .store
            .get(now, kind, &key)
            .filter(|r| newer_than.is_none_or(|v| r.order > v))
        {
            let id = self.next_id;
            self.next_id += 1;
            self.events.push_back(Event::Lookup(LookupResult {
                id,
                target: key,
                kind: Some(kind),
                value: Some(r.bytes.clone()),
                closest: Vec::new(),
                rounds: 0,
                rpcs: 0,
                timed_out: false,
                too_big: false,
            }));
            return id;
        }
        let id = self.start_lookup(now, rng, key, Some(kind), LookupPurpose::User);
        if let Some(l) = self.lookups.get_mut(&id) {
            l.newer_than = newer_than;
        }
        id
    }

    /// Publishes an opaque record (a site record) now and every republish interval until
    /// [`Dht::unpublish`]. It must verify here first.
    pub fn publish(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        kind: u8,
        key: DhtId,
        rec: Vec<u8>,
    ) -> Result<(), PublishError> {
        if rec.len() > record::max_len(kind) {
            return Err(PublishError::TooBig);
        }
        let lifetime_s = self.cfg.record_lifetime_ms / 1000;
        record::verify_record(&self.verifier, kind, &key, &rec, self.unix(now), lifetime_s)
            .map_err(|_| PublishError::Invalid)?;
        self.own(now, kind, key, OwnedRecord::Raw(rec.clone()));
        self.store_eagerly(now, rng, kind, key, &rec);
        self.start_lookup(
            now,
            rng,
            key,
            None,
            LookupPurpose::Publish {
                kind,
                key,
                record: rec,
            },
        );
        Ok(())
    }

    /// Publishes (and keeps republishing) a locator for the destination of the global announce
    /// `announce`, as a boundary of its area holding `cert` (whose boundary key is `identity`'s,
    /// the same key as this DHT node). Call again when the announce changes.
    pub fn publish_locator(
        &mut self,
        now: Instant,
        identity: &Identity,
        rng: &mut impl Rng,
        announce: Vec<u8>,
        cert: Vec<u8>,
    ) -> Result<DhtId, PublishError> {
        let a = self
            .verifier
            .global_announce(&announce)
            .ok_or(PublishError::Invalid)?;
        let key = DhtId::of_address(&a.address);
        let rec = self.sign_locator(now, identity, &announce, &cert, &key)?;
        self.own(
            now,
            KIND_LOCATOR,
            key,
            OwnedRecord::Locator { announce, cert },
        );
        self.store_eagerly(now, rng, KIND_LOCATOR, key, &rec);
        self.start_lookup(
            now,
            rng,
            key,
            None,
            LookupPurpose::Publish {
                kind: KIND_LOCATOR,
                key,
                record: rec,
            },
        );
        Ok(key)
    }

    /// A new or changed record goes at once to the closest replicas in our table, while the
    /// lookup that finds the true closest runs (seconds on a wide backbone): a lookup by
    /// someone else then finds the new version sooner (docs/milestone-5.md §7, roaming).
    fn store_eagerly(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        kind: u8,
        key: DhtId,
        rec: &[u8],
    ) {
        let near = self.table.closest(&key, self.cfg.replicas);
        if !near.is_empty() {
            self.store_to(now, rng, (kind, key), rec, near, true);
        }
    }

    /// Stops republishing `(kind, key)` (stored copies expire within the record lifetime).
    pub fn unpublish(&mut self, kind: u8, key: &DhtId) {
        self.owned.retain(|o| !(o.kind == kind && o.key == *key));
    }

    fn sign_locator(
        &self,
        now: Instant,
        identity: &Identity,
        announce: &[u8],
        cert: &[u8],
        key: &DhtId,
    ) -> Result<Vec<u8>, PublishError> {
        let unix = self.unix(now);
        let a = self
            .verifier
            .global_announce(announce)
            .ok_or(PublishError::Invalid)?;
        let sig = record::sign_locator_entry(identity, &a.address, &a.area, unix);
        let entry = [EntryRef {
            cert,
            published_at: unix,
            signature: &sig,
        }];
        let rec = record::build_locator(announce, &entry).map_err(|_| PublishError::TooBig)?;
        let lifetime_s = self.cfg.record_lifetime_ms / 1000;
        record::verify_locator(&self.verifier, key, &rec, unix, lifetime_s)
            .map_err(|_| PublishError::Invalid)?;
        Ok(rec)
    }

    fn own(&mut self, now: Instant, kind: u8, key: DhtId, record: OwnedRecord) {
        let next = now.add_ms(self.cfg.republish_ms);
        if let Some(o) = self
            .owned
            .iter_mut()
            .find(|o| o.kind == kind && o.key == key)
        {
            o.record = record;
            o.next = next;
        } else {
            self.owned.push(Owned {
                kind,
                key,
                record,
                next,
            });
        }
    }

    // -----------------------------------------------------------------------------------------
    // Sending
    // -----------------------------------------------------------------------------------------

    fn send(&mut self, to: Contact, msg: &Message<'_>) {
        let mut buf = alloc::vec![0u8; wire::encoded_len(msg)];
        match write_message(&mut buf, &to, &self.me, msg) {
            Ok(n) => {
                buf.truncate(n);
                self.stats.sent += 1;
                self.stats.sent_bytes += n as u64;
                self.transmits.push_back(Transmit { to, packet: buf });
            }
            Err(_) => self.stats.dropped += 1,
        }
    }

    fn request(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        to: Contact,
        purpose: Purpose,
        rpc: Rpc<'_>,
    ) {
        let mut rid = [0u8; REQUEST_ID_LEN];
        loop {
            rng.fill_bytes(&mut rid);
            if !self.pending.contains_key(&rid) {
                break;
            }
        }
        self.pending.insert(
            rid,
            Pending {
                to,
                deadline: now.add_ms(self.cfg.rpc_timeout_ms),
                purpose,
            },
        );
        self.send(
            to,
            &Message {
                request_id: rid,
                rpc,
            },
        );
    }

    /// Requests in flight per path: at most [`CLIENT_ALPHA`] in client mode (one path, too),
    /// where each reply crosses a slow link's 2 % budget.
    fn lookup_alpha(&self) -> usize {
        if self.client {
            self.cfg.alpha.min(CLIENT_ALPHA)
        } else {
            self.cfg.alpha
        }
    }

    fn max_reply(&self) -> u16 {
        self.cfg.max_packet.min(MAX_ENVELOPE) as u16
    }

    // -----------------------------------------------------------------------------------------
    // Receiving
    // -----------------------------------------------------------------------------------------

    /// Handles a type-5 envelope delivered to this node through backbone neighbour `neighbour`.
    /// `identity` is this node's key (signs PONGs). Anything invalid is dropped silently.
    pub fn handle_packet(
        &mut self,
        now: Instant,
        neighbour: NeighbourId,
        packet: &[u8],
        identity: &Identity,
        rng: &mut impl Rng,
    ) {
        let Ok(env) = parse_envelope(packet) else {
            self.stats.dropped += 1;
            return;
        };
        let Ok(msg) = parse_message(env.body) else {
            self.stats.dropped += 1;
            return;
        };
        let for_me = env.to.id == self.me.id || (env.to.id == DhtId::ANY && msg.rpc == Rpc::Ping);
        if !for_me || env.from.id == self.me.id || env.from.id == DhtId::ANY {
            self.stats.dropped += 1;
            return;
        }
        self.stats.received += 1;
        if msg.rpc.is_request() {
            if self.client {
                self.stats.dropped += 1;
                return;
            }
            if !self.reply_ok(now, env.from.area) {
                self.stats.rate_limited += 1;
                return;
            }
            self.answer(now, env.from, &msg, identity);
            self.maybe_verify(now, rng, env.from, neighbour);
        } else {
            self.response(now, rng, neighbour, env.from, &msg);
        }
    }

    /// Takes one reply from `area`'s budget.
    fn reply_ok(&mut self, now: Instant, area: AreaId) -> bool {
        let rate = u64::from(self.cfg.replies_per_area_s);
        if rate == 0 {
            return true;
        }
        let cap = u64::from(self.cfg.reply_burst.max(1)) * 1000;
        if self.reply_budget.len() >= 4096 && !self.reply_budget.contains_key(&area) {
            // Full (many areas, or made-up ones): forget those that refilled.
            let full_after_ms = cap / rate;
            self.reply_budget
                .retain(|_, (_, t)| now.since_ms(*t) < full_after_ms);
            if self.reply_budget.len() >= 4096 {
                return false;
            }
        }
        let b = self.reply_budget.entry(area).or_insert((cap, now));
        b.0 = (b.0 + now.since_ms(b.1) * rate).min(cap);
        b.1 = now;
        if b.0 >= 1000 {
            b.0 -= 1000;
            true
        } else {
            false
        }
    }

    fn answer(&mut self, now: Instant, from: Contact, msg: &Message<'_>, identity: &Identity) {
        let rid = msg.request_id;
        let limit = |max_reply: u16| {
            usize::from(max_reply)
                .min(self.cfg.max_packet)
                .min(MAX_ENVELOPE)
        };
        match msg.rpc {
            Rpc::Ping => {
                let sig = identity.sign(&pong_message(&rid, &self.me.area));
                let pk = self.public_key.0;
                self.send(
                    from,
                    &Message {
                        request_id: rid,
                        rpc: Rpc::Pong {
                            public_key: &pk,
                            signature: &sig,
                        },
                    },
                );
            }
            Rpc::FindNode { target, max_reply } => {
                self.send_nodes(from, rid, &target, limit(max_reply));
            }
            Rpc::FindValue {
                kind,
                key,
                max_reply,
            } => {
                let limit = limit(max_reply);
                if let Some(r) = self.store.get(now, kind, &key) {
                    let bytes = r.bytes.clone();
                    let fits = HEADER_LEN + 1 + REQUEST_ID_LEN + 1 + bytes.len() <= limit;
                    let rpc = if fits {
                        Rpc::Value(&bytes)
                    } else {
                        Rpc::ValueTooBig
                    };
                    self.send(
                        from,
                        &Message {
                            request_id: rid,
                            rpc,
                        },
                    );
                } else {
                    self.send_nodes(from, rid, &key, limit);
                }
            }
            Rpc::FindPart {
                kind,
                key,
                index,
                max_reply,
            } => {
                let limit = limit(max_reply);
                if let Some(r) = self.store.get(now, kind, &key) {
                    let bytes = r.bytes.clone();
                    let digest = record_digest(&bytes);
                    let fits = HEADER_LEN + 1 + REQUEST_ID_LEN + 2 + DIGEST_LEN + PART_LEN <= limit
                        || HEADER_LEN + 1 + REQUEST_ID_LEN + 2 + DIGEST_LEN + bytes.len() <= limit;
                    let rpc = match Part::of(&bytes, digest, index) {
                        Some(p) if fits => Rpc::Part(p),
                        _ => Rpc::ValueTooBig,
                    };
                    self.send(
                        from,
                        &Message {
                            request_id: rid,
                            rpc,
                        },
                    );
                } else {
                    self.send_nodes(from, rid, &key, limit);
                }
            }
            Rpc::StorePart { kind, key, part } => {
                let unix = self.unix(now);
                let me = self.me.id;
                let last = self.store.partials();
                let status = self.store.put_part(
                    now,
                    unix,
                    &me,
                    kind,
                    &key,
                    &part,
                    &from.id,
                    &self.verifier,
                );
                if status != wire::stored::PART || self.store.partials() < last {
                    self.stats.records_verified += 1;
                }
                self.send(
                    from,
                    &Message {
                        request_id: rid,
                        rpc: Rpc::Stored(status),
                    },
                );
            }
            Rpc::Store { kind, key, record } => {
                self.stats.records_verified += 1;
                let unix = self.unix(now);
                let me = self.me.id;
                let status = self.store.put(
                    now,
                    unix,
                    &me,
                    kind,
                    &key,
                    record,
                    Some(&from.id),
                    &self.verifier,
                );
                self.send(
                    from,
                    &Message {
                        request_id: rid,
                        rpc: Rpc::Stored(status),
                    },
                );
            }
            _ => {}
        }
    }

    fn send_nodes(&mut self, to: Contact, rid: [u8; 8], target: &DhtId, limit: usize) {
        let room = limit.saturating_sub(HEADER_LEN + 1 + REQUEST_ID_LEN + 1) / wire::CONTACT_LEN;
        let mut list = self
            .table
            .closest(target, self.cfg.k.min(wire::MAX_NODES) + 1);
        list.retain(|c| c.id != to.id);
        list.truncate(room.min(self.cfg.k).min(wire::MAX_NODES));
        self.send(
            to,
            &Message {
                request_id: rid,
                rpc: Rpc::Nodes(NodeList::Slice(&list)),
            },
        );
    }

    /// PINGs `c` if it isn't known and its bucket could take it.
    fn maybe_verify(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        c: Contact,
        neighbour: NeighbourId,
    ) {
        if self.table.get(&c.id).is_some()
            || self.verifying.contains(&c.id)
            || self.verifying.len() >= self.cfg.max_verifications
            || !self.table.would_take(&c.id, Some(neighbour))
            || self
                .verify_tried
                .get(&c.id)
                .is_some_and(|t| now.since_ms(*t) < VERIFY_COOLDOWN_MS)
        {
            return;
        }
        if self.verify_tried.len() >= 4096 {
            self.verify_tried
                .retain(|_, t| now.since_ms(*t) < VERIFY_COOLDOWN_MS);
        }
        self.verify_tried.insert(c.id, now);
        self.verifying.insert(c.id);
        self.request(now, rng, c, Purpose::Verify, Rpc::Ping);
    }

    fn response(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        neighbour: NeighbourId,
        from: Contact,
        msg: &Message<'_>,
    ) {
        let Some(p) = self.pending.get(&msg.request_id).copied() else {
            self.stats.dropped += 1;
            return;
        };
        let expected = match p.purpose {
            Purpose::Verify | Purpose::Probe | Purpose::Bootstrap => {
                matches!(msg.rpc, Rpc::Pong { .. })
            }
            Purpose::Lookup { lookup, .. } => match msg.rpc {
                Rpc::Nodes(_) => true,
                Rpc::Value(_) | Rpc::ValueTooBig | Rpc::Part(_) => {
                    self.lookups.get(&lookup).is_some_and(|l| l.kind.is_some())
                }
                _ => false,
            },
            Purpose::Part { .. } => matches!(msg.rpc, Rpc::Part(_) | Rpc::ValueTooBig),
            Purpose::Store { .. } => matches!(msg.rpc, Rpc::Stored(_)),
        };
        let right_sender = p.to.id == from.id || p.purpose == Purpose::Bootstrap;
        if !expected || !right_sender {
            self.stats.dropped += 1;
            return;
        }
        self.pending.remove(&msg.request_id);
        match (p.purpose, msg.rpc) {
            (
                Purpose::Verify | Purpose::Bootstrap,
                Rpc::Pong {
                    public_key,
                    signature,
                },
            ) => {
                self.verifying.remove(&p.to.id);
                self.stats.pongs_verified += 1;
                let pk = PublicKey(*public_key);
                if DhtId::of_key(&pk) != from.id
                    || !pk.verify(&pong_message(&msg.request_id, &from.area), signature)
                {
                    return;
                }
                if let Insert::Candidate(lrs) = self.table.insert(from, neighbour, now) {
                    self.request(now, rng, lrs, Purpose::Probe, Rpc::Ping);
                }
            }
            (Purpose::Probe, _) => self.table.seen(&from.id, now),
            (
                Purpose::Lookup {
                    lookup,
                    path,
                    depth,
                },
                rpc,
            ) => {
                if self.table.get(&from.id).is_some() {
                    self.table.seen(&from.id, now);
                } else {
                    self.maybe_verify(now, rng, from, neighbour);
                }
                self.lookup_reply(now, rng, lookup, path, depth, from, rpc);
            }
            (Purpose::Store { op }, Rpc::Stored(status)) => {
                self.table.seen(&from.id, now);
                self.store_answer(op, from.id, Some(status));
            }
            (Purpose::Part { lookup }, rpc) => {
                self.table.seen(&from.id, now);
                let part = match rpc {
                    Rpc::Part(p) => Some(p),
                    _ => None,
                };
                self.part_reply(now, rng, lookup, from.id, part);
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // Lookups
    // -----------------------------------------------------------------------------------------

    fn start_lookup(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        target: DhtId,
        kind: Option<u8>,
        purpose: LookupPurpose,
    ) -> LookupId {
        let id = self.next_id;
        self.next_id += 1;
        if let Some(b) = self.table.bucket_of(&target) {
            self.table.touch_bucket(b, now);
        }
        let paths_n = if self.client {
            1
        } else {
            self.cfg.paths.max(1)
        };
        let mut paths: Vec<Vec<Cand>> = (0..paths_n).map(|_| Vec::new()).collect();
        let mut seen = BTreeSet::new();
        // The k closest known contacts, dealt round-robin to the paths (S/Kademlia).
        for (i, c) in self
            .table
            .closest(&target, self.cfg.k)
            .into_iter()
            .enumerate()
        {
            seen.insert(c.id);
            paths[i % paths_n].push(Cand {
                contact: c,
                state: CandState::New,
                depth: 1,
            });
        }
        let lookup = Lookup {
            target,
            kind,
            purpose,
            deadline: now.add_ms(self.cfg.lookup_timeout_ms),
            paths,
            seen,
            value: None,
            value_depth: 0,
            value_version: 0,
            newer_than: None,
            rpcs: 0,
            too_big: false,
            assemblies: Vec::new(),
        };
        if self.lookups.len() >= self.cfg.max_lookups
            && matches!(lookup.purpose, LookupPurpose::Refresh)
        {
            return id;
        }
        self.lookups.insert(id, lookup);
        self.advance(now, rng, id);
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn lookup_reply(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        lookup: LookupId,
        path: u8,
        depth: u16,
        from: Contact,
        rpc: Rpc<'_>,
    ) {
        let unix = self.unix(now);
        let lifetime_s = self.cfg.record_lifetime_ms / 1000;
        let me = self.me.id;
        let k = self.cfg.k;
        let Some(l) = self.lookups.get_mut(&lookup) else {
            return;
        };
        let Some(cands) = l.paths.get_mut(usize::from(path)) else {
            return;
        };
        if !cands.iter().any(|c| c.contact.id == from.id) {
            return;
        }
        let mut state = CandState::Ok;
        // A record that came in one PART is checked like a VALUE.
        let single;
        let rpc = match rpc {
            Rpc::Part(p) if p.count == 1 && p.index == 0 => {
                single = p.bytes;
                Rpc::Value(single)
            }
            rpc => rpc,
        };
        let mut fetch = None;
        match rpc {
            Rpc::Nodes(list) => {
                for c in list.iter() {
                    if c.id == me || c.id == DhtId::ANY || !l.seen.insert(c.id) {
                        continue;
                    }
                    cands.push(Cand {
                        contact: c,
                        state: CandState::New,
                        depth: depth + 1,
                    });
                }
            }
            Rpc::Value(rec) => {
                self.stats.records_verified += 1;
                let kind = l.kind.unwrap_or(u8::MAX);
                match record::verify_record(&self.verifier, kind, &l.target, rec, unix, lifetime_s)
                {
                    // The newest of the replies: once one came, the lookup waits up to
                    // VALUE_GRACE_MS for the requests still out (a replica that missed the
                    // newest STORE may answer first).
                    Ok(v) if l.newer_than.is_none_or(|n| v > n) => {
                        if l.value.is_none() {
                            l.deadline = l.deadline.min(now.add_ms(VALUE_GRACE_MS));
                        }
                        if l.value.is_none() || v > l.value_version {
                            l.value = Some(rec.to_vec());
                            l.value_depth = depth;
                            l.value_version = v;
                        }
                    }
                    Ok(_) => {}
                    Err(RecordError::Stale) => {}
                    // A forged record: never ask that node again in this lookup.
                    Err(RecordError::Invalid) => state = CandState::Failed,
                }
            }
            Rpc::ValueTooBig => l.too_big = true,
            Rpc::Part(p)
                if p.index == 0
                    && l.value.is_none()
                    && l.assemblies.len() < MAX_ASSEMBLIES
                    && !l.assemblies.iter().any(|a| a.from == from.id) =>
            {
                let mut a = Assembly {
                    from: from.id,
                    depth,
                    digest: p.digest,
                    count: p.count,
                    have: 0,
                    buf: alloc::vec![0u8; usize::from(p.count) * PART_LEN],
                    len: 0,
                };
                let _ = a.add(&p);
                l.assemblies.push(a);
                l.deadline = l.deadline.max(now.add_ms(self.cfg.rpc_timeout_ms));
                fetch = Some((l.kind.unwrap_or(u8::MAX), l.target, p.count));
            }
            _ => {}
        }
        if let Some((kind, key, count)) = fetch {
            l.rpcs += u32::from(count) - 1;
            let max_reply = self.max_reply();
            for index in 1..count {
                self.request(
                    now,
                    rng,
                    from,
                    Purpose::Part { lookup },
                    Rpc::FindPart {
                        kind,
                        key,
                        index,
                        max_reply,
                    },
                );
            }
        }
        let Some(l) = self.lookups.get_mut(&lookup) else {
            return;
        };
        let target = l.target;
        let cands = &mut l.paths[usize::from(path)];
        if let Some(c) = cands.iter_mut().find(|c| c.contact.id == from.id) {
            c.state = state;
        }
        cands.sort_by_key(|c| target.distance(&c.contact.id));
        // Bound the shortlist: far contacts nobody asked yet are dropped.
        let mut i = 0;
        cands.retain(|c| {
            i += 1;
            i <= 3 * k || c.state != CandState::New
        });
        self.advance(now, rng, lookup);
    }

    /// Sends what each path may send; finishes the lookup when it's done.
    fn advance(&mut self, now: Instant, rng: &mut impl Rng, id: LookupId) {
        let (k, alpha) = (self.cfg.k, self.lookup_alpha());
        let Some(l) = self.lookups.get_mut(&id) else {
            return;
        };
        if l.value.is_some() {
            let waiting = l
                .paths
                .iter()
                .flatten()
                .any(|c| c.state == CandState::Waiting);
            if !waiting {
                self.finish(now, rng, id, false);
            }
            return;
        }
        let mut sends: Vec<(Contact, u8, u16)> = Vec::new();
        let mut all_done = true;
        let target = l.target;
        for (pi, path) in l.paths.iter_mut().enumerate() {
            path.sort_by_key(|c| target.distance(&c.contact.id));
            let mut in_flight = path
                .iter()
                .filter(|c| c.state == CandState::Waiting)
                .count();
            let mut has_new = false;
            for c in path
                .iter_mut()
                .filter(|c| c.state != CandState::Failed)
                .take(k)
            {
                if c.state == CandState::New {
                    if in_flight < alpha {
                        c.state = CandState::Waiting;
                        in_flight += 1;
                        sends.push((c.contact, pi as u8, c.depth));
                    } else {
                        has_new = true;
                    }
                }
            }
            if in_flight > 0 || has_new {
                all_done = false;
            }
        }
        if !l.assemblies.is_empty() {
            all_done = false;
        }
        l.rpcs += sends.len() as u32;
        let kind = l.kind;
        let max_reply = self.max_reply();
        for (c, path, depth) in sends {
            let purpose = Purpose::Lookup {
                lookup: id,
                path,
                depth,
            };
            let rpc = match kind {
                Some(kind) if record::is_large(kind) => Rpc::FindPart {
                    kind,
                    key: target,
                    index: 0,
                    max_reply,
                },
                Some(kind) => Rpc::FindValue {
                    kind,
                    key: target,
                    max_reply,
                },
                None => Rpc::FindNode { target, max_reply },
            };
            self.request(now, rng, c, purpose, rpc);
        }
        if all_done {
            self.finish(now, rng, id, false);
        }
    }

    fn lookup_timeout(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        id: LookupId,
        path: u8,
        who: DhtId,
    ) {
        if let Some(l) = self.lookups.get_mut(&id)
            && let Some(c) = l
                .paths
                .get_mut(usize::from(path))
                .and_then(|p| p.iter_mut().find(|c| c.contact.id == who))
        {
            c.state = CandState::Failed;
        }
        self.advance(now, rng, id);
    }

    /// A part (or `None`: "too big", or no answer) of a record `from` is sending this lookup.
    fn part_reply(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        lookup: LookupId,
        from: DhtId,
        part: Option<Part<'_>>,
    ) {
        let unix = self.unix(now);
        let lifetime_s = self.cfg.record_lifetime_ms / 1000;
        let Some(l) = self.lookups.get_mut(&lookup) else {
            return;
        };
        let Some(i) = l.assemblies.iter().position(|a| a.from == from) else {
            return;
        };
        let a = &mut l.assemblies[i];
        let done = match part {
            // Another version of the record (it changed while we fetched it): give up on it.
            Some(p) if p.digest != a.digest || p.count != a.count => Some(None),
            Some(p) => match a.add(&p) {
                Some(rec) => Some(Some(rec)),
                None if a.buf.is_empty() => Some(None), // Joined, but not to its digest.
                None => None,
            },
            None => Some(None),
        };
        let Some(rec) = done else {
            return;
        };
        let a = l.assemblies.remove(i);
        // Its other parts may still come: they find no assembly and are dropped.
        self.pending
            .retain(|_, p| !(p.purpose == Purpose::Part { lookup } && p.to.id == from));
        if let Some(rec) = rec {
            self.stats.records_verified += 1;
            let kind = l.kind.unwrap_or(u8::MAX);
            match record::verify_record(&self.verifier, kind, &l.target, &rec, unix, lifetime_s) {
                Ok(v) if l.newer_than.is_none_or(|n| v > n) => {
                    if l.value.is_none() {
                        l.deadline = l.deadline.min(now.add_ms(VALUE_GRACE_MS));
                    }
                    if l.value.is_none() || v > l.value_version {
                        l.value = Some(rec);
                        l.value_depth = a.depth;
                        l.value_version = v;
                    }
                }
                Ok(_) | Err(RecordError::Stale) => {}
                Err(RecordError::Invalid) => {
                    for c in l.paths.iter_mut().flatten() {
                        if c.contact.id == from {
                            c.state = CandState::Failed;
                        }
                    }
                }
            }
        }
        self.advance(now, rng, lookup);
    }

    /// Ends a lookup: an event for user lookups, STOREs for publishes, bucket refreshes after
    /// the bootstrap self-lookup.
    fn finish(&mut self, now: Instant, rng: &mut impl Rng, id: LookupId, timed_out: bool) {
        let Some(l) = self.lookups.remove(&id) else {
            return;
        };
        let mut ok: Vec<(Contact, u16)> = l
            .paths
            .iter()
            .flatten()
            .filter(|c| c.state == CandState::Ok)
            .map(|c| (c.contact, c.depth))
            .collect();
        ok.sort_by_key(|(c, _)| l.target.distance(&c.id));
        let rounds = if l.value.is_some() {
            l.value_depth
        } else {
            ok.iter().map(|x| x.1).max().unwrap_or(0)
        };
        match l.purpose {
            LookupPurpose::User => {
                let closest = ok.iter().take(self.cfg.k).map(|x| x.0).collect();
                self.events.push_back(Event::Lookup(LookupResult {
                    id,
                    target: l.target,
                    kind: l.kind,
                    value: l.value,
                    closest,
                    rounds,
                    rpcs: l.rpcs,
                    timed_out,
                    too_big: l.too_big,
                }));
            }
            LookupPurpose::Publish { kind, key, record } => {
                let targets: Vec<Contact> = ok.iter().map(|x| x.0).collect();
                self.store_to(now, rng, (kind, key), &record, targets, false);
            }
            LookupPurpose::Refresh => {}
            LookupPurpose::Bootstrap => self.refresh(now, rng, now),
        }
    }

    /// Sends STOREs to the closest `replicas` of `targets` (closest first), keeping a copy here
    /// when this node is one of them.
    fn store_to(
        &mut self,
        now: Instant,
        rng: &mut impl Rng,
        (kind, key): (u8, DhtId),
        rec: &[u8],
        mut targets: Vec<Contact>,
        quiet: bool,
    ) {
        let replicas = self.cfg.replicas.max(1);
        targets.truncate(replicas);
        let mut op = StoreOp {
            kind,
            key,
            waiting: 0,
            stored: 0,
            tried: 0,
            quiet,
            parts: BTreeMap::new(),
        };
        let me_closer = targets.len() < replicas
            || targets
                .last()
                .is_some_and(|t| key.distance(&self.me.id) < key.distance(&t.id));
        if me_closer {
            targets.truncate(replicas - 1);
            let unix = self.unix(now);
            let me = self.me.id;
            op.tried += 1;
            if self
                .store
                .put(now, unix, &me, kind, &key, rec, None, &self.verifier)
                == wire::stored::OK
            {
                op.stored += 1;
            }
        }
        let id = self.next_id;
        self.next_id += 1;
        op.waiting = targets.len() as u8;
        op.tried += targets.len() as u8;
        if targets.is_empty() {
            if quiet {
                return;
            }
            self.events.push_back(Event::Published(PublishResult {
                kind,
                key,
                stored: op.stored,
                tried: op.tried,
            }));
            return;
        }
        if rec.len() > wire::MAX_RECORD {
            let digest = record_digest(rec);
            let count = wire::part_count(rec.len()) as u8;
            for t in &targets {
                op.parts.insert(t.id, count);
            }
            self.store_ops.insert(id, op);
            for t in targets {
                for index in 0..count {
                    let Some(part) = Part::of(rec, digest, index) else {
                        continue;
                    };
                    self.request(
                        now,
                        rng,
                        t,
                        Purpose::Store { op: id },
                        Rpc::StorePart { kind, key, part },
                    );
                }
            }
            return;
        }
        self.store_ops.insert(id, op);
        for t in targets {
            self.request(
                now,
                rng,
                t,
                Purpose::Store { op: id },
                Rpc::Store {
                    kind,
                    key,
                    record: rec,
                },
            );
        }
    }

    /// A replica's answer to a STORE or STORE_PART (`None`: no answer).
    fn store_answer(&mut self, op: u64, from: DhtId, status: Option<u8>) {
        let Some(o) = self.store_ops.get_mut(&op) else {
            return;
        };
        if !o.parts.is_empty() {
            // In parts: the replica is done at its first answer other than "part kept" (the one
            // completing the record), or once it owes none.
            let Some(left) = o.parts.get_mut(&from) else {
                return; // Already done.
            };
            *left = left.saturating_sub(1);
            if status == Some(wire::stored::PART) && *left > 0 {
                return;
            }
            o.parts.remove(&from);
            // Its other parts may still be out: their answers find it done.
            self.pending
                .retain(|_, p| !(p.purpose == Purpose::Store { op } && p.to.id == from));
            let Some(o) = self.store_ops.get_mut(&op) else {
                return;
            };
            o.waiting = o.waiting.saturating_sub(1);
            if status == Some(wire::stored::OK) {
                o.stored += 1;
            }
        } else {
            o.waiting = o.waiting.saturating_sub(1);
            if status == Some(wire::stored::OK) {
                o.stored += 1;
            }
        }
        let Some(o) = self.store_ops.get_mut(&op) else {
            return;
        };
        if o.waiting == 0 {
            let o = self.store_ops.remove(&op).unwrap_or_else(|| unreachable!());
            if o.quiet {
                return;
            }
            self.events.push_back(Event::Published(PublishResult {
                kind: o.kind,
                key: o.key,
                stored: o.stored,
                tried: o.tried,
            }));
        }
    }

    /// Looks up a random ID in every bucket not looked into since `before`.
    fn refresh(&mut self, now: Instant, rng: &mut impl Rng, before: Instant) {
        for b in self.table.stale_buckets(before) {
            let mut r = [0u8; DHT_ID_LEN];
            rng.fill_bytes(&mut r);
            let target = self.table.random_id_in(b, r);
            self.table.touch_bucket(b, now);
            self.start_lookup(now, rng, target, None, LookupPurpose::Refresh);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Timers
    // -----------------------------------------------------------------------------------------

    /// Runs the timers: RPC and lookup timeouts, republishing, bucket refresh, record expiry.
    /// `identity` re-signs this node's locator entries.
    pub fn handle_timeout(&mut self, now: Instant, identity: &Identity, rng: &mut impl Rng) {
        let expired: Vec<([u8; REQUEST_ID_LEN], Pending)> = self
            .pending
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(r, p)| (*r, *p))
            .collect();
        for (rid, p) in expired {
            // Answering one may have dropped others (the rest of a record sent in parts).
            if self.pending.remove(&rid).is_none() {
                continue;
            }
            match p.purpose {
                Purpose::Verify => {
                    self.verifying.remove(&p.to.id);
                }
                Purpose::Bootstrap => {}
                Purpose::Probe => {
                    self.table.failed(&p.to.id, true);
                }
                Purpose::Lookup { lookup, path, .. } => {
                    self.table.failed(&p.to.id, false);
                    self.lookup_timeout(now, rng, lookup, path, p.to.id);
                }
                Purpose::Store { op } => {
                    self.table.failed(&p.to.id, false);
                    self.store_answer(op, p.to.id, None);
                }
                Purpose::Part { lookup } => {
                    self.table.failed(&p.to.id, false);
                    self.part_reply(now, rng, lookup, p.to.id, None);
                }
            }
        }
        let late: Vec<LookupId> = self
            .lookups
            .iter()
            .filter(|(_, l)| l.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            let found = self.lookups.get(&id).is_some_and(|l| l.value.is_some());
            self.finish(now, rng, id, !found);
        }
        let due: Vec<usize> = (0..self.owned.len())
            .filter(|&i| self.owned[i].next <= now)
            .collect();
        for i in due {
            let o = self.owned[i].clone();
            self.owned[i].next = now.add_ms(self.cfg.republish_ms);
            let rec = match &o.record {
                OwnedRecord::Raw(r) => r.clone(),
                OwnedRecord::Locator { announce, cert } => {
                    match self.sign_locator(now, identity, announce, cert, &o.key) {
                        Ok(r) => r,
                        Err(_) => continue,
                    }
                }
            };
            self.start_lookup(
                now,
                rng,
                o.key,
                None,
                LookupPurpose::Publish {
                    kind: o.kind,
                    key: o.key,
                    record: rec,
                },
            );
        }
        if now >= self.next_refresh {
            self.next_refresh = now.add_ms(self.cfg.refresh_ms);
            let before = Instant(now.as_us().saturating_sub(self.cfg.refresh_ms * 1000));
            self.refresh(now, rng, before);
        }
        if now >= self.next_expire {
            self.next_expire = now.add_ms(60_000);
            self.store.expire(now);
        }
    }
}

#[cfg(test)]
mod tests;
