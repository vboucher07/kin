//! Creating and verifying announces, sequence tracking (docs/milestone-1.md §4.3).
//!
//! An announce proves "the holder of this key hosts this destination": it carries the public
//! key, name hash, a strictly increasing sequence number and app data, signed as a whole.
//! The address isn't sent; [`verify_announce`] derives it.

use crate::identity::{Address, Identity, NameHash, PqId, PublicKey};
use crate::time::Instant;
use crate::wire::Error;
use crate::wire::packet::{
    ANNOUNCE_CAP_AES_GCM, ANNOUNCE_CAP_EARLY_DATA, ANNOUNCE_CAP_PQ, ANNOUNCE_CAP_PQ_AUTH,
    ANNOUNCE_CAP_PQ_CHAIN, ANNOUNCE_CAP_PQ_ID, ANNOUNCE_CAP_PQ_REQUIRED, ANNOUNCE_FLAG_GLOBAL,
    AREA_ID_LEN, Announce, CHAIN_TOKEN_LEN, PQ_ID_LEN, PathMetric, SIGNATURE_LEN,
    rewrite_announce_metric, write_announce_chain,
};
use crate::zero_opt::ZeroOpt;

/// Builds and signs an announce for `identity` hosting `name_hash` into `buf`.
///
/// Returns the packet length ([`crate::wire::packet::announce_len`]; 117 with empty app data).
/// `sequence` must be strictly greater than any earlier one for this destination.
pub fn build_announce(
    identity: &Identity,
    name_hash: &NameHash,
    sequence: u64,
    app_data: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    build_announce_area(identity, name_hash, sequence, None, app_data, buf)
}

/// [`build_announce`] for a global announce when `area` is set (docs/milestone-5.md §2.3).
pub fn build_announce_area(
    identity: &Identity,
    name_hash: &NameHash,
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    app_data: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    build_announce_caps(identity, name_hash, sequence, area, 0, None, app_data, buf)
}

/// [`build_announce_area`] with a signed destination capability mask (`ANNOUNCE_CAP_*`) and,
/// for a version-2 address, the identity's post-quantum ID.
#[allow(clippy::too_many_arguments)]
pub fn build_announce_caps(
    identity: &Identity,
    name_hash: &NameHash,
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    caps: u8,
    pq_id: Option<&PqId>,
    app_data: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    build_announce_chain(
        identity, name_hash, sequence, area, caps, pq_id, None, app_data, buf,
    )
}

/// [`build_announce_caps`] with the hash-chain token of the sequence's slot
/// ([`ANNOUNCE_CAP_PQ_CHAIN`], [`crate::chain`]).
#[allow(clippy::too_many_arguments)]
pub fn build_announce_chain(
    identity: &Identity,
    name_hash: &NameHash,
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    caps: u8,
    pq_id: Option<&PqId>,
    chain: Option<&[u8; CHAIN_TOKEN_LEN]>,
    app_data: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    write_announce_chain(
        buf,
        &identity.public_key().0,
        &name_hash.0,
        sequence,
        area,
        caps,
        pq_id.map(|p| &p.0),
        chain,
        app_data,
        |msg| identity.sign(msg),
    )
}

/// Why an announce was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnounceError {
    /// The packet didn't parse as an announce.
    Wire(Error),
    /// The signature doesn't verify under the announced key.
    BadSignature,
    /// The public key is not a valid curve point (no X25519 form), so no handshake could use it.
    InvalidKey,
}

impl From<Error> for AnnounceError {
    fn from(e: Error) -> Self {
        AnnounceError::Wire(e)
    }
}

impl core::fmt::Display for AnnounceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AnnounceError::Wire(e) => write!(f, "bad announce: {e}"),
            AnnounceError::BadSignature => f.write_str("announce signature invalid"),
            AnnounceError::InvalidKey => f.write_str("announce public key invalid"),
        }
    }
}

/// An announce whose signature and key were checked. The sequence is not yet checked for
/// freshness; use [`AnnounceTable::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAnnounce<'a> {
    /// Address derived from `public_key` and `name_hash`.
    pub address: Address,
    /// The announcing identity's public key.
    pub public_key: PublicKey,
    /// The application name hash.
    pub name_hash: NameHash,
    /// The announce's sequence number.
    pub sequence: u64,
    /// A global announce's (signed) area ID.
    pub area: Option<[u8; AREA_ID_LEN]>,
    /// Application data (borrowed from the packet).
    pub app_data: &'a [u8],
    /// The unsigned path metric as received (up to the node that sent it).
    pub path: PathMetric,
    /// The signature, kept so relays can send the announce on unchanged.
    pub signature: [u8; SIGNATURE_LEN],
    /// The (signed) type byte.
    pub type_byte: u8,
    /// The (signed) destination capability mask (`ANNOUNCE_CAP_*`).
    pub caps: u8,
    /// A version-2 destination's post-quantum ID (the address commits to it).
    pub pq_id: Option<PqId>,
    /// The hash-chain token of the announce's slot ([`ANNOUNCE_CAP_PQ_CHAIN`]).
    pub chain: Option<[u8; CHAIN_TOKEN_LEN]>,
}

/// Parses `bytes` as an announce, checks the signature, rejects keys without an X25519 form
/// and derives the address.
pub fn verify_announce(bytes: &[u8]) -> Result<VerifiedAnnounce<'_>, AnnounceError> {
    let a = Announce::parse(bytes)?;
    let public_key = PublicKey(*a.public_key);
    if !public_key.verify(a.signed_bytes(), a.signature) {
        return Err(AnnounceError::BadSignature);
    }
    if public_key.x25519().is_none() {
        return Err(AnnounceError::InvalidKey);
    }
    let name_hash = NameHash(*a.name_hash);
    let pq_id = a.pq_id.map(|p| PqId(*p));
    Ok(VerifiedAnnounce {
        address: Address::derive_any(&public_key, pq_id.as_ref(), &name_hash),
        public_key,
        name_hash,
        sequence: a.sequence,
        area: a.area.copied(),
        app_data: a.app_data,
        path: a.path,
        signature: *a.signature,
        type_byte: a.signed_bytes().first().copied().unwrap_or(0),
        caps: a.caps,
        pq_id,
        chain: a.chain.copied(),
    })
}

/// What [`AnnounceTable::observe`] did with an announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observe {
    /// First announce from this address; stored (possibly evicting the stalest entry).
    New,
    /// Newer sequence than stored; entry refreshed, this copy's route is the route.
    Updated,
    /// Same sequence, lower cost: this copy's route replaced the cheapest one.
    Improved,
    /// Same sequence, not cheaper but wider, through another next hop: kept as the wide route.
    Alternative,
    /// Older, or the same sequence with nothing better; ignored.
    Stale,
    /// A new address, but the table is full of entries in use or of entries from the same
    /// neighbour beyond its share ([`AnnounceTable::observe`]); not stored.
    NoRoom,
    /// A newer sequence for a destination whose entry has a hash chain, without a token that
    /// continues it ([`crate::chain::continues`]): forged, or too far ahead; ignored.
    ChainRefused,
}

/// One way to reach a destination: the next hop and what the path costs from here (the link
/// to the next hop included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// Interface towards the next hop.
    pub iface: u8,
    /// The next hop on that interface (the destination itself when `hops` is 1).
    pub peer: u16,
    /// Links to the destination.
    pub hops: u8,
    /// Sum of the interface costs.
    pub cost: u64,
    /// Bottleneck rate ([`crate::wire::rate`]).
    pub rate: u8,
    /// Whether at least one hop along the path recovers frames per hop (`arq=on`).
    pub arq: bool,
}

impl Route {
    fn same_hop(&self, o: &Route) -> bool {
        self.iface == o.iface && self.peer == o.peer
    }

    /// The metric to send on: this route as seen by the next node (which adds its own link).
    pub fn metric(&self) -> PathMetric {
        PathMetric {
            hops: self.hops,
            cost: self.cost,
            rate: self.rate,
            arq: self.arq,
        }
    }
}

/// App data longer than this isn't cached, so such announces are neither relayed nor answered
/// from the table (they still work one hop away).
pub const CACHED_APP_DATA: usize = 64;

/// One known destination and its routes (docs/milestone-3.md §2 "Path table"). `C` is how
/// much app data it caches (more: the announce isn't relayable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnounceEntry<const C: usize = CACHED_APP_DATA> {
    /// The destination's address.
    pub address: Address,
    /// The announcing identity's public key.
    pub public_key: PublicKey,
    /// The application name hash.
    pub name_hash: NameHash,
    /// Highest sequence seen.
    pub sequence: u64,
    /// When the sequence or the cheapest route last changed.
    pub last_heard: Instant,
    /// Interface of the cheapest route's next hop.
    pub iface: u8,
    /// The cheapest route's next hop (platform peer ID).
    pub peer: u16,
    /// Links along the cheapest route (1 = heard from the destination itself).
    pub hops: u8,
    /// Cost of the cheapest route.
    pub cost: u64,
    /// Bottleneck rate of the cheapest route.
    pub rate: u8,
    /// Whether at least one hop along the cheapest route recovers frames per hop (`arq=on`).
    pub arq: bool,
    /// A wider route through another next hop, when one is known (§5.1: picked for an
    /// initiation whose minimum rate the cheapest route can't carry).
    pub wide: Option<Route>,
    /// The route through another next hop heard last, whatever its rate: a second path for a
    /// multipath session (docs/milestone-5.5.md §7). Not used to forward or answer anything.
    pub other: Option<Route>,
    /// A session along the cheapest route lost its path ([`AnnounceTable::route_failed`])
    /// and no other route is known: don't connect or answer path requests with it until an
    /// announce (any route, even the same sequence) repairs it.
    pub broken: bool,
    type_byte: u8,
    caps: u8,
    /// A global announce's area ID (meaningful with the global flag in `type_byte`).
    area: [u8; AREA_ID_LEN],
    signature: [u8; SIGNATURE_LEN],
    /// `pq_id ‖ app data` for a version-2 destination ([`ANNOUNCE_CAP_PQ_ID`] in `caps`), else
    /// the app data: the post-quantum ID shares the buffer so tables don't grow (MCUs).
    app: [u8; C],
    /// `None`: app data too long to cache (the post-quantum ID is still kept).
    app_len: Option<u8>,
    /// The hash-chain token of `sequence`'s slot ([`ANNOUNCE_CAP_PQ_CHAIN`] in `caps`): kept
    /// where the announce is relayed or checked; MCU endpoints drop the capability instead.
    #[cfg(any(feature = "relay", feature = "pq"))]
    chain: [u8; CHAIN_TOKEN_LEN],
    /// When the token was taken: how far ahead the next one may be ([`crate::chain`]).
    #[cfg(feature = "pq")]
    chain_at: Instant,
    /// Last sequence forwarded on fast / slow interfaces (the relay rate limit).
    pub(crate) fwd_fast: Option<u64>,
    pub(crate) fwd_slow: Option<u64>,
    /// Something depends on this entry (a session, a relayed session, a pending path
    /// request): a new address never evicts it ([`AnnounceTable::pin`]).
    pinned: bool,
}

impl<const C: usize> AnnounceEntry<C> {
    fn new(a: &VerifiedAnnounce<'_>, now: Instant, r: Route) -> Self {
        let mut app = [0u8; C];
        let mut caps = a.caps;
        let at = match (a.pq_id, app.get_mut(..PQ_ID_LEN)) {
            (Some(id), Some(d)) => {
                d.copy_from_slice(&id.0);
                PQ_ID_LEN
            }
            // No room for the ID (C < 32): kept as a version-1 view, never relayed.
            (Some(_), None) => {
                caps &= !ANNOUNCE_CAP_PQ_ID;
                C
            }
            (None, _) => 0,
        };
        #[cfg(not(any(feature = "relay", feature = "pq")))]
        {
            caps &= !ANNOUNCE_CAP_PQ_CHAIN;
        }
        let app_len = app
            .get_mut(at..)
            .and_then(|tail| tail.get_mut(..a.app_data.len()))
            .filter(|_| a.pq_id.is_none() || caps & ANNOUNCE_CAP_PQ_ID != 0)
            .map(|d| {
                d.copy_from_slice(a.app_data);
                a.app_data.len() as u8
            });
        AnnounceEntry {
            address: a.address,
            public_key: a.public_key,
            name_hash: a.name_hash,
            sequence: a.sequence,
            last_heard: now,
            iface: r.iface,
            peer: r.peer,
            hops: r.hops,
            cost: r.cost,
            rate: r.rate,
            arq: r.arq,
            wide: None,
            other: None,
            broken: false,
            type_byte: a.type_byte,
            caps,
            area: a.area.unwrap_or_default(),
            signature: a.signature,
            app,
            app_len,
            #[cfg(any(feature = "relay", feature = "pq"))]
            chain: a.chain.unwrap_or_default(),
            #[cfg(feature = "pq")]
            chain_at: now,
            fwd_fast: None,
            fwd_slow: None,
            pinned: false,
        }
    }

    /// The hash-chain token of the entry's sequence ([`ANNOUNCE_CAP_PQ_CHAIN`]).
    pub fn chain(&self) -> Option<[u8; CHAIN_TOKEN_LEN]> {
        #[cfg(any(feature = "relay", feature = "pq"))]
        if self.caps & ANNOUNCE_CAP_PQ_CHAIN != 0 {
            return Some(self.chain);
        }
        None
    }

    /// The cheapest route.
    pub fn route(&self) -> Route {
        Route {
            iface: self.iface,
            peer: self.peer,
            hops: self.hops,
            cost: self.cost,
            rate: self.rate,
            arq: self.arq,
        }
    }

    fn set_route(&mut self, r: Route) {
        self.iface = r.iface;
        self.peer = r.peer;
        self.hops = r.hops;
        self.cost = r.cost;
        self.rate = r.rate;
        self.arq = r.arq;
    }

    /// The cached app data, if it was short enough to keep.
    pub fn app_data(&self) -> Option<&[u8]> {
        let at = if self.pq_id().is_some() { PQ_ID_LEN } else { 0 };
        self.app.get(at..at + usize::from(self.app_len?))
    }

    /// A version-2 destination's post-quantum ID ([`ANNOUNCE_CAP_PQ_ID`]): the address
    /// commits to it, so a fetched ML-KEM key must match it.
    pub fn pq_id(&self) -> Option<PqId> {
        if self.caps & ANNOUNCE_CAP_PQ_ID == 0 {
            return None;
        }
        let b: [u8; PQ_ID_LEN] = self.app.get(..PQ_ID_LEN)?.try_into().ok()?;
        Some(PqId(b))
    }

    /// Whether the destination accepts the suites that authenticate the initiator with
    /// ML-KEM ([`ANNOUNCE_CAP_PQ_AUTH`], docs/milestone-5.5.md §2.7).
    pub fn supports_pq_auth(&self) -> bool {
        self.caps & ANNOUNCE_CAP_PQ_AUTH != 0
    }

    /// A global announce's area ID (docs/milestone-5.md §2.3); `None` for a local one.
    pub fn area(&self) -> Option<[u8; AREA_ID_LEN]> {
        (self.type_byte & ANNOUNCE_FLAG_GLOBAL != 0).then_some(self.area)
    }

    /// Whether the destination's signed announce advertised hardware AES-256-GCM support
    /// ([`ANNOUNCE_CAP_AES_GCM`], docs/milestone-5.5.md §3).
    pub fn supports_aes_gcm(&self) -> bool {
        self.caps & ANNOUNCE_CAP_AES_GCM != 0
    }

    /// Whether the destination's signed announce says it accepts early data
    /// ([`ANNOUNCE_CAP_EARLY_DATA`], docs/milestone-5.5.md §4).
    pub fn supports_early_data(&self) -> bool {
        self.caps & ANNOUNCE_CAP_EARLY_DATA != 0
    }

    /// Whether the destination's signed announce advertises hybrid PQ key exchange
    /// ([`ANNOUNCE_CAP_PQ`], docs/milestone-5.5.md §2.2).
    pub fn supports_pq(&self) -> bool {
        self.caps & ANNOUNCE_CAP_PQ != 0
    }

    /// Whether the destination's signed announce requires hybrid PQ key exchange even on
    /// small-MTU paths (< 1 280 B; [`ANNOUNCE_CAP_PQ_REQUIRED`], docs/milestone-5.5.md §2.3 Q2).
    pub fn requires_pq(&self) -> bool {
        self.caps & ANNOUNCE_CAP_PQ_REQUIRED != 0
    }

    /// Rebuilds the signed announce with `metric` into `buf` (a relay forwarding it, or
    /// answering a path request). `None` if the app data wasn't cached or `buf` is too small.
    pub fn write_packet(&self, buf: &mut [u8], metric: &PathMetric) -> Option<usize> {
        let app = self.app_data()?;
        let chain = self.chain();
        let n = write_announce_chain(
            buf,
            &self.public_key.0,
            &self.name_hash.0,
            self.sequence,
            self.area().as_ref(),
            self.caps,
            self.pq_id().as_ref().map(|p| &p.0),
            chain.as_ref(),
            app,
            |_| self.signature,
        )
        .ok()?;
        *buf.first_mut()? = self.type_byte;
        rewrite_announce_metric(buf, n, metric).ok()
    }
}

/// Fixed-capacity path table of heard destinations, keyed by address. When full, the entry
/// heard least recently is evicted to make room.
///
/// Route choice follows DSDV/Babel: a newer sequence always replaces the route; for the same
/// sequence only a strictly cheaper one does, so no node picks a path through a node further
/// away for the same sequence, and loops can't form.
#[derive(Debug, Clone)]
pub struct AnnounceTable<const N: usize, const C: usize = CACHED_APP_DATA> {
    /// On the heap with `alloc`, so a large PC table never passes through the stack; it
    /// grows as entries arrive, up to `N`.
    #[cfg(feature = "alloc")]
    entries: alloc::vec::Vec<ZeroOpt<AnnounceEntry<C>>>,
    #[cfg(not(feature = "alloc"))]
    entries: [ZeroOpt<AnnounceEntry<C>>; N],
    /// Occupied entries (`poll_timeout` asks on every call).
    count: usize,
}

impl<const N: usize, const C: usize> Default for AnnounceTable<N, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const C: usize> AnnounceTable<N, C> {
    /// An empty table.
    pub const fn new() -> Self {
        AnnounceTable {
            #[cfg(feature = "alloc")]
            entries: alloc::vec::Vec::new(),
            #[cfg(not(feature = "alloc"))]
            entries: [ZeroOpt::NONE; N],
            count: 0,
        }
    }

    /// Whether an announce with this sequence and route would change anything: lets the node
    /// skip the signature check for repeats.
    pub fn would_change(&self, address: &Address, sequence: u64, r: &Route) -> bool {
        let Some(e) = self.get(address) else {
            return true;
        };
        match sequence.cmp(&e.sequence) {
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Less => false,
            core::cmp::Ordering::Equal => {
                e.broken
                    || r.cost < e.cost
                    || (!r.same_hop(&e.route())
                        && r.rate > e.wide.map_or(e.rate, |w| w.rate.max(e.rate)))
                    // Another next hop for the same sequence (a second path for multipath,
                    // docs/milestone-5.5.md §7): accept once, or when cheaper than `other`.
                    || (!r.same_hop(&e.route())
                        && e.other
                            .is_none_or(|o| !o.same_hop(r) && r.cost < o.cost))
            }
        }
    }

    /// Records a verified announce whose route from here (incoming link included) is `r`.
    /// With `N == 0` nothing is ever stored and the result is `New`.
    ///
    /// A new address takes a free entry, or else evicts the least recently heard one that
    /// isn't [pinned](Self::pin) (milestone 3.5 §4). When full, a neighbour (`r`'s interface
    /// and peer) that already holds a quarter of the table only evicts its own entries, so one
    /// neighbour (or anyone flooding through it) can't flush the rest; a node with a single
    /// neighbour still fills its whole table. With nothing to evict the announce isn't stored
    /// ([`Observe::NoRoom`]).
    pub fn observe(&mut self, a: &VerifiedAnnounce<'_>, now: Instant, r: Route) -> Observe {
        let mut free = None;
        let mut oldest: Option<(usize, Instant)> = None;
        let mut oldest_own: Option<(usize, Instant)> = None;
        let mut own = 0usize;
        for (i, slot) in self.entries.iter_mut().enumerate() {
            match slot.as_mut() {
                Some(e) if e.address == a.address => return Self::update(e, a, now, r),
                Some(e) => {
                    let mine = e.iface == r.iface && e.peer == r.peer;
                    own += usize::from(mine);
                    if e.pinned {
                        continue;
                    }
                    if oldest.is_none_or(|(_, t)| e.last_heard < t) {
                        oldest = Some((i, e.last_heard));
                    }
                    if mine && oldest_own.is_none_or(|(_, t)| e.last_heard < t) {
                        oldest_own = Some((i, e.last_heard));
                    }
                }
                None => {
                    if free.is_none() {
                        free = Some(i);
                    }
                }
            }
        }
        if N == 0 {
            return Observe::New;
        }
        #[cfg(feature = "alloc")]
        if free.is_none() && self.entries.len() < N {
            free = Some(self.entries.len());
            self.entries.push(ZeroOpt::NONE);
        }
        let over_share = N >= 4 && own >= N / 4;
        let slot = match free {
            Some(i) => Some((i, now)),
            None if over_share => oldest_own,
            None => oldest,
        };
        let Some((i, _)) = slot else {
            return Observe::NoRoom;
        };
        if self.entries[i].is_none() {
            self.count += 1;
        }
        self.entries[i] = ZeroOpt::Some(AnnounceEntry::new(a, now, r));
        Observe::New
    }

    /// Marks the entry for `address` as in use: [`Self::observe`] won't evict it for a new
    /// address until [`Self::unpin_all`].
    pub fn pin(&mut self, address: &Address) {
        if let Some(e) = self.get_mut(address) {
            e.pinned = true;
        }
    }

    /// Pins every entry announced by the identity whose X25519 key is `key` (the peer of a
    /// session we answered: we know its key, not which of its destinations it is).
    pub fn pin_key(&mut self, key: &[u8; 32]) {
        for e in self.entries.iter_mut().flatten() {
            if e.public_key.x25519().as_ref() == Some(key) {
                e.pinned = true;
            }
        }
    }

    /// Clears every pin (before the node pins what is still in use).
    pub fn unpin_all(&mut self) {
        for e in self.entries.iter_mut().flatten() {
            e.pinned = false;
        }
    }

    fn update(
        e: &mut AnnounceEntry<C>,
        a: &VerifiedAnnounce<'_>,
        now: Instant,
        r: Route,
    ) -> Observe {
        if a.sequence < e.sequence {
            return Observe::Stale;
        }
        if a.sequence > e.sequence {
            #[cfg(feature = "pq")]
            if let Some(old) = e.chain()
                && !crate::chain::continues(
                    &e.address,
                    e.sequence,
                    &old,
                    now.since_ms(e.chain_at),
                    a.sequence,
                    a.chain.as_ref(),
                )
            {
                return Observe::ChainRefused;
            }
            let (fast, slow) = (e.fwd_fast, e.fwd_slow);
            *e = AnnounceEntry::new(a, now, r);
            e.fwd_fast = fast;
            e.fwd_slow = slow;
            return Observe::Updated;
        }
        let cur = e.route();
        if !r.same_hop(&cur) {
            let cand = if r.cost < cur.cost && !e.broken {
                cur
            } else {
                r
            };
            if e.other
                .is_none_or(|o| o.same_hop(&cand) || cand.cost < o.cost)
            {
                e.other = Some(cand);
            }
        }
        if e.broken {
            e.set_route(r);
            e.wide = None;
            e.other = None;
            e.broken = false;
            e.last_heard = now;
            return Observe::Improved;
        }
        if r.cost < cur.cost {
            // The old cheapest route stays as the wide one if it is wider.
            let wide = [Some(cur), e.wide]
                .into_iter()
                .flatten()
                .filter(|w| !w.same_hop(&r) && w.rate > r.rate)
                .max_by_key(|w| w.rate);
            e.set_route(r);
            e.wide = wide;
            e.last_heard = now;
            return Observe::Improved;
        }
        if !r.same_hop(&cur) && r.rate > e.wide.map_or(cur.rate, |w| w.rate.max(cur.rate)) {
            e.wide = Some(r);
            return Observe::Alternative;
        }
        Observe::Stale
    }

    /// A session to `address` through next hop `(iface, peer)` lost its path (docs/
    /// milestone-3.md step 8): forget that route. The other known route, if any, takes its
    /// place; with none, the entry is [`AnnounceEntry::broken`] until an announce comes back.
    pub fn route_failed(&mut self, address: &Address, iface: u8, peer: u16) {
        let Some(e) = self.get_mut(address) else {
            return;
        };
        let failed = Route {
            iface,
            peer,
            ..e.route()
        };
        if e.other.is_some_and(|o| o.same_hop(&failed)) {
            e.other = None;
        }
        if e.route().same_hop(&failed) {
            match e.wide.take() {
                Some(w) => e.set_route(w),
                None => e.broken = true,
            }
        } else if e.wide.is_some_and(|w| w.same_hop(&failed)) {
            e.wide = None;
        }
    }

    /// The link to the neighbour `(iface, peer)` is gone (the driver says so): every route
    /// through it fails as with [`Self::route_failed`], however far the destination. The
    /// neighbour's own entries (one hop away) break outright: their other routes lead to the
    /// same node, which is likely gone (a link that only went down comes back with its next
    /// announce).
    pub fn fail_via(&mut self, iface: u8, peer: u16) {
        let via = |r: &Route| r.iface == iface && r.peer == peer;
        for e in self.entries.iter_mut().flatten() {
            if e.other.is_some_and(|o| via(&o)) {
                e.other = None;
            }
            if via(&e.route()) && e.route().hops == 1 {
                e.wide = None;
                // Also heard straight from it over another interface (a second link to the
                // same node, docs/milestone-5.5.md §7): only this link is gone.
                match e.other.take().filter(|o| o.hops == 1 && o.iface != iface) {
                    Some(o) => e.set_route(o),
                    None => e.broken = true,
                }
                continue;
            }
            if e.wide.is_some_and(|w| via(&w)) {
                e.wide = None;
            }
            if via(&e.route()) {
                match e.wide.take() {
                    Some(w) => e.set_route(w),
                    None => e.broken = true,
                }
            }
        }
    }

    /// Marks the entry for `address` heard now (a boundary re-adding a remote destination from
    /// its locator cache: the same announce again, which [`Self::observe`] ignores).
    pub fn refresh(&mut self, address: &Address, now: Instant) {
        if let Some(e) = self.get_mut(address) {
            e.last_heard = now;
        }
    }

    /// Drops entries not refreshed for `max_age_ms`.
    pub fn expire(&mut self, now: Instant, max_age_ms: u64) {
        for slot in self.entries.iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|e| now.since_ms(e.last_heard) >= max_age_ms)
            {
                slot.clear();
                self.count -= 1;
            }
        }
    }

    /// Looks up an address.
    pub fn get(&self, address: &Address) -> Option<&AnnounceEntry<C>> {
        self.iter().find(|e| e.address == *address)
    }

    pub(crate) fn get_mut(&mut self, address: &Address) -> Option<&mut AnnounceEntry<C>> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|e| e.address == *address)
    }

    /// Iterates over all entries, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &AnnounceEntry<C>> {
        self.entries.iter().flatten()
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True if no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::packet::announce_len;

    fn make(seed: u8, seq: u64, data: &[u8], buf: &mut [u8]) -> usize {
        let id = Identity::from_seed(&[seed; 32]);
        build_announce(&id, &NameHash::of("kin.files"), seq, data, buf).unwrap()
    }

    #[test]
    fn size_and_round_trip() {
        let mut buf = [0u8; 256];
        let n = make(1, 5, b"", &mut buf);
        assert_eq!(n, 117);
        assert_eq!(n, announce_len(0));
        let v = verify_announce(&buf[..n]).unwrap();
        let id = Identity::from_seed(&[1; 32]);
        assert_eq!(v.public_key, id.public_key());
        assert_eq!(v.name_hash, NameHash::of("kin.files"));
        assert_eq!(v.sequence, 5);
        assert_eq!(v.address, Address::derive(&v.public_key, &v.name_hash));
        assert!(v.app_data.is_empty());

        let n = make(1, 6, b"hello", &mut buf);
        assert_eq!(n, announce_len(5));
        assert_eq!(verify_announce(&buf[..n]).unwrap().app_data, b"hello");
        let mut small = [0u8; 10];
        let id = Identity::from_seed(&[1; 32]);
        assert_eq!(
            build_announce(&id, &NameHash::of("x"), 1, b"", &mut small),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn every_flipped_byte_is_rejected() {
        let mut buf = [0u8; 256];
        let n = make(2, 9, b"data", &mut buf);
        // The last 3 bytes are the unsigned path metric, which relays rewrite.
        for i in 0..n - 3 {
            for bit in [0x01u8, 0x80] {
                let mut t = buf;
                t[i] ^= bit;
                // Reserved flag bits in the type byte are ignored by parse but still signed.
                assert!(verify_announce(&t[..n]).is_err(), "byte {i} bit {bit:#x}");
            }
        }
        // Truncation and trailing bytes.
        assert!(verify_announce(&buf[..n - 1]).is_err());
        assert!(verify_announce(&buf[..n + 1]).is_err());
    }

    #[test]
    fn invalid_key_rejected() {
        // y = 2 is not on the curve (and signature can't be valid anyway), so this must fail
        // with some error; verifying the key check ordering is covered by `x25519()`.
        let mut buf = [0u8; 256];
        let n = make(3, 1, b"", &mut buf);
        buf[1..33].fill(0xff);
        assert!(verify_announce(&buf[..n]).is_err());
    }

    fn va(addr: u8, seq: u64) -> VerifiedAnnounce<'static> {
        let pk = PublicKey([addr; 32]);
        let nh = NameHash([0; 8]);
        VerifiedAnnounce {
            address: Address([addr; 16]),
            public_key: pk,
            name_hash: nh,
            sequence: seq,
            area: None,
            caps: 0,
            app_data: &[],
            path: PathMetric::ORIGIN,
            signature: [7; 64],
            type_byte: 3 << 3,
            pq_id: None,
            chain: None,
        }
    }

    /// The table's hash-chain check (docs/milestone-5.5.md §2.7): the first token is taken,
    /// then a newer sequence needs the chain's value for its slot, not too far ahead of the
    /// time that passed; the same sequence (another route) needs nothing.
    #[cfg(feature = "pq")]
    #[test]
    fn chain_tokens_guard_newer_sequences() {
        use crate::chain::CHAIN_SLOT_MS;
        use crate::wire::packet::ANNOUNCE_CAP_PQ_CHAIN;
        use kin_crypto::hash_chain::walk;
        let top = [2u8; 32];
        let v = |s: u32| walk(&[9; 16], 10_000, &top, s);
        let ann = |s: u32, tok: Option<[u8; 32]>| VerifiedAnnounce {
            sequence: u64::from(s) * CHAIN_SLOT_MS,
            caps: if tok.is_some() {
                ANNOUNCE_CAP_PQ_CHAIN
            } else {
                0
            },
            chain: tok,
            ..va(9, 0)
        };
        let r = |peer: u16, cost: u64| Route {
            iface: 0,
            peer,
            hops: 1,
            cost,
            rate: 0,
            arq: false,
        };
        let mut t: AnnounceTable<4> = AnnounceTable::new();
        let t0 = Instant::from_ms(1_000);
        assert_eq!(
            t.observe(&ann(100, Some(v(100))), t0, r(1, 5)),
            Observe::New
        );
        // Forged (wrong token, none, the same token again) and too far ahead for the time.
        assert_eq!(
            t.observe(&ann(101, Some(v(102))), t0, r(1, 5)),
            Observe::ChainRefused
        );
        assert_eq!(
            t.observe(&ann(101, None), t0, r(1, 5)),
            Observe::ChainRefused
        );
        assert_eq!(
            t.observe(&ann(101, Some(v(100))), t0, r(1, 5)),
            Observe::ChainRefused
        );
        assert_eq!(
            t.observe(&ann(600, Some(v(600))), t0, r(1, 5)),
            Observe::ChainRefused
        );
        // The same sequence through a cheaper hop is a route, not a sequence: taken.
        assert_eq!(
            t.observe(&ann(100, Some(v(100))), t0, r(2, 1)),
            Observe::Improved
        );
        // Missed slots are walked; with time, further ahead too.
        assert_eq!(
            t.observe(&ann(103, Some(v(103))), t0, r(1, 5)),
            Observe::Updated
        );
        let later = Instant::from_ms(1_000 + 3_600_000);
        assert_eq!(
            t.observe(&ann(1003, Some(v(1003))), later, r(1, 5)),
            Observe::Updated
        );
        assert_eq!(t.get(&Address([9; 16])).unwrap().chain(), Some(v(1003)));
    }

    /// A version-2 announce keeps its post-quantum ID in the table and is relayed byte for
    /// byte (bar the metric), app data included; with app data too long to cache, the ID is
    /// still kept.
    #[test]
    fn v2_announce_kept_and_relayed() {
        let id = Identity::from_seed(&[4; 32]);
        let nh = NameHash::of("v2");
        let pq = PqId([0x5a; PQ_ID_LEN]);
        for app in [&b"hi"[..], &[1u8; CACHED_APP_DATA][..]] {
            let mut buf = [0u8; 512];
            let n =
                build_announce_caps(&id, &nh, 3, None, ANNOUNCE_CAP_PQ, Some(&pq), app, &mut buf)
                    .unwrap();
            let v = verify_announce(&buf[..n]).unwrap();
            assert_eq!(v.address, Address::derive_v2(&id.public_key(), &pq, &nh));
            let mut t = AnnounceTable::<4>::new();
            assert_eq!(t.observe(&v, Instant(1), rt(0, 0, 1, 255)), Observe::New);
            let e = *t.get(&v.address).unwrap();
            assert_eq!(e.pq_id(), Some(pq));
            if app.len() + PQ_ID_LEN <= CACHED_APP_DATA {
                assert_eq!(e.app_data(), Some(app));
                let mut out = [0u8; 512];
                let m = e.write_packet(&mut out, &PathMetric::ORIGIN).unwrap();
                assert_eq!(&out[..m], &buf[..n]);
                assert_eq!(verify_announce(&out[..m]).unwrap().address, v.address);
            } else {
                assert_eq!(e.app_data(), None);
            }
        }
    }

    fn rt(iface: u8, peer: u16, cost: u64, rate: u8) -> Route {
        Route {
            iface,
            peer,
            hops: 1,
            cost,
            rate,
            arq: false,
        }
    }

    #[test]
    fn sequence_tracking() {
        let mut t = AnnounceTable::<4>::new();
        assert_eq!(
            t.observe(&va(1, 10), Instant(1), rt(0, 0, 1, 255)),
            Observe::New
        );
        assert_eq!(
            t.observe(&va(1, 10), Instant(2), rt(0, 0, 1, 255)),
            Observe::Stale
        );
        assert_eq!(
            t.observe(&va(1, 9), Instant(3), rt(0, 0, 1, 255)),
            Observe::Stale
        );
        assert_eq!(t.get(&Address([1; 16])).unwrap().last_heard, Instant(1));
        assert_eq!(
            t.observe(&va(1, 11), Instant(4), rt(2, 0, 1, 255)),
            Observe::Updated
        );
        let e = t.get(&Address([1; 16])).unwrap();
        assert_eq!((e.sequence, e.last_heard, e.iface), (11, Instant(4), 2));
        assert_eq!(t.len(), 1);
        assert!(t.get(&Address([2; 16])).is_none());
    }

    #[test]
    fn pinned_entries_and_neighbour_shares() {
        let mut t = AnnounceTable::<8>::new();
        // One neighbour alone fills the whole table.
        for k in 1..=8u8 {
            t.observe(&va(k, 1), Instant(u64::from(k) * 10), rt(0, 1, 1, 255));
        }
        assert_eq!(t.len(), 8);
        t.pin(&Address([1; 16]));
        // Full: the oldest unpinned goes (2), never a pinned one (1).
        assert_eq!(
            t.observe(&va(9, 1), Instant(90), rt(0, 2, 1, 255)),
            Observe::New
        );
        assert!(t.get(&Address([2; 16])).is_none() && t.get(&Address([1; 16])).is_some());
        // Peer 1 is over its share (8 / 4): it only replaces its own entries (3, the oldest
        // unpinned of them), never peer 2's newer one.
        assert_eq!(
            t.observe(&va(10, 1), Instant(100), rt(0, 1, 1, 255)),
            Observe::New
        );
        assert!(t.get(&Address([3; 16])).is_none() && t.get(&Address([9; 16])).is_some());
        // Peer 2 is under its share: it evicts the oldest unpinned overall (4, peer 1's).
        assert_eq!(
            t.observe(&va(11, 1), Instant(110), rt(0, 2, 1, 255)),
            Observe::New
        );
        assert!(t.get(&Address([4; 16])).is_none());
        // Everything pinned: no room.
        for k in [5u8, 6, 7, 8, 9, 10, 11] {
            t.pin(&Address([k; 16]));
        }
        assert_eq!(
            t.observe(&va(12, 1), Instant(120), rt(0, 3, 1, 255)),
            Observe::NoRoom
        );
        t.unpin_all();
        assert_eq!(
            t.observe(&va(12, 1), Instant(130), rt(0, 3, 1, 255)),
            Observe::New
        );
        assert!(t.get(&Address([1; 16])).is_none());
    }

    #[test]
    fn evicts_least_recently_heard() {
        let mut t = AnnounceTable::<2>::new();
        assert!(t.is_empty());
        t.observe(&va(1, 1), Instant(10), rt(0, 0, 1, 255));
        t.observe(&va(2, 1), Instant(20), rt(0, 0, 1, 255));
        // Refresh 1, making 2 the stalest.
        t.observe(&va(1, 2), Instant(30), rt(0, 0, 1, 255));
        assert_eq!(
            t.observe(&va(3, 1), Instant(40), rt(0, 0, 1, 255)),
            Observe::New
        );
        assert_eq!(t.len(), 2);
        assert!(t.get(&Address([2; 16])).is_none());
        assert!(t.get(&Address([1; 16])).is_some());
        assert!(t.get(&Address([3; 16])).is_some());
        assert_eq!(t.iter().count(), 2);
    }

    #[test]
    fn failed_route_falls_back_or_breaks() {
        let mut t = AnnounceTable::<4>::new();
        let a = Address([1; 16]);
        // Cheap and narrow via peer 1, wide via peer 2.
        t.observe(&va(1, 5), Instant(1), rt(0, 1, 2, 100));
        t.observe(&va(1, 5), Instant(2), rt(0, 2, 20, 200));
        assert_eq!(t.get(&a).unwrap().wide.map(|w| w.peer), Some(2));
        // Peer 1 fails: the wide route takes over.
        t.route_failed(&a, 0, 1);
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.cost, e.wide, e.broken), (2, 20, None, false));
        // A failure through an unrelated hop changes nothing.
        t.route_failed(&a, 0, 9);
        assert_eq!(*t.get(&a).unwrap(), e);
        // Peer 2 fails too: broken, and the same sequence through any hop repairs it, even a
        // dearer one.
        t.route_failed(&a, 0, 2);
        assert!(t.get(&a).unwrap().broken);
        assert!(t.would_change(&a, 5, &rt(0, 3, 90, 10)));
        assert_eq!(
            t.observe(&va(1, 5), Instant(3), rt(0, 3, 90, 10)),
            Observe::Improved
        );
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.cost, e.broken), (3, 90, false));
        // Failing the wide route only drops it.
        t.observe(&va(1, 5), Instant(4), rt(0, 4, 95, 200));
        t.route_failed(&a, 0, 4);
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.wide, e.broken), (3, None, false));
    }

    #[test]
    fn same_sequence_routes() {
        let mut t = AnnounceTable::<4>::new();
        let a = Address([1; 16]);
        // Expensive first (via peer 1), then cheaper via peer 2: replaces it; the old one is
        // narrower, so no wide route.
        assert_eq!(
            t.observe(&va(1, 5), Instant(1), rt(0, 1, 50, 100)),
            Observe::New
        );
        // Dearer and narrower via peer 3: only recorded as the other next hop (a second direct
        // link, docs/milestone-5.5.md §7), once.
        assert!(t.would_change(&a, 5, &rt(0, 3, 60, 90)));
        assert_eq!(
            t.observe(&va(1, 5), Instant(1), rt(0, 3, 60, 90)),
            Observe::Stale
        );
        assert_eq!(t.get(&a).unwrap().other, Some(rt(0, 3, 60, 90)));
        assert!(!t.would_change(&a, 5, &rt(0, 3, 60, 90)));
        assert!(t.would_change(&a, 5, &rt(0, 2, 10, 200)));
        assert_eq!(
            t.observe(&va(1, 5), Instant(2), rt(0, 2, 10, 200)),
            Observe::Improved
        );
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.cost, e.rate, e.wide), (2, 10, 200, None));
        // Same next hop again: nothing new.
        assert_eq!(
            t.observe(&va(1, 5), Instant(3), rt(0, 2, 10, 200)),
            Observe::Stale
        );
        // Dearer but wider via peer 3: the wide route.
        assert_eq!(
            t.observe(&va(1, 5), Instant(4), rt(0, 3, 30, 250)),
            Observe::Alternative
        );
        assert_eq!(t.get(&a).unwrap().wide, Some(rt(0, 3, 30, 250)));
        // Narrower than the wide one: ignored.
        assert_eq!(
            t.observe(&va(1, 5), Instant(5), rt(1, 4, 40, 240)),
            Observe::Stale
        );
        // Cheapest becomes peer 4 (narrow); the wide one stays.
        assert_eq!(
            t.observe(&va(1, 5), Instant(6), rt(1, 4, 5, 50)),
            Observe::Improved
        );
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.cost), (4, 5));
        assert_eq!(e.wide, Some(rt(0, 3, 30, 250)));
        // A newer sequence takes whatever route it came on and forgets the wide one.
        assert_eq!(
            t.observe(&va(1, 6), Instant(7), rt(0, 1, 50, 100)),
            Observe::Updated
        );
        let e = *t.get(&a).unwrap();
        assert_eq!((e.peer, e.cost, e.wide, e.sequence), (1, 50, None, 6));
        // Expiry.
        t.expire(Instant(7 + 999_000), 1000);
        assert!(t.get(&a).is_some());
        t.expire(Instant(7 + 1_000_000), 1000);
        assert!(t.get(&a).is_none());
    }

    #[test]
    fn rebuilds_the_signed_packet() {
        let mut buf = [0u8; 256];
        let n = make(4, 3, b"meta", &mut buf);
        let v = verify_announce(&buf[..n]).unwrap();
        let mut t = AnnounceTable::<2>::new();
        t.observe(&v, Instant(1), rt(0, 1, 1, 255));
        let e = t.get(&v.address).unwrap();
        let m = PathMetric {
            hops: 1,
            cost: 1,
            rate: 255,
            arq: false,
        };
        let mut out = [0u8; 256];
        let k = e.write_packet(&mut out, &m).unwrap();
        let w = verify_announce(&out[..k]).unwrap();
        assert_eq!(
            (w.address, w.sequence, w.app_data, w.path),
            (v.address, 3, &b"meta"[..], m)
        );
        // A global announce comes back global, with its area ID (still signed).
        let id = Identity::from_seed(&[4; 32]);
        let n =
            build_announce_area(&id, &NameHash::of("g"), 9, Some(&[7; 8]), b"", &mut buf).unwrap();
        let v = verify_announce(&buf[..n]).unwrap();
        assert_eq!(v.area, Some([7; 8]));
        t.observe(&v, Instant(1), rt(0, 1, 1, 255));
        let e = t.get(&v.address).unwrap();
        assert_eq!(e.area(), Some([7; 8]));
        let k = e.write_packet(&mut out, &m).unwrap();
        assert_eq!(verify_announce(&out[..k]).unwrap().area, Some([7; 8]));
        // Too much app data to cache: not relayable.
        let n = make(4, 4, &[9; CACHED_APP_DATA + 1], &mut buf);
        let v = verify_announce(&buf[..n]).unwrap();
        t.observe(&v, Instant(2), rt(0, 1, 1, 255));
        assert!(
            t.get(&v.address)
                .unwrap()
                .write_packet(&mut out, &m)
                .is_none()
        );
    }
}
