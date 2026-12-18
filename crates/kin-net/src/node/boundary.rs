//! What a boundary does with its DHT node (docs/milestone-5.md §3–4, M5 step 4; `dht` feature).
//!
//! - **Publishing:** the global destinations of its area (heard in the area, and its own) get a
//!   locator in the DHT: at once when first heard, again when the announce changes (at most every
//!   [`REPUBLISH_CHANGED_MS`]); the DHT node republishes every 30 min; a destination that leaves
//!   the area (or the path table) is unpublished.
//! - **Resolving:** a path request in the area for a destination nobody there knows starts a
//!   lookup, unless the destination is in the locator cache ([`LOCATOR_CACHE_MS`]), the miss cache
//!   ([`MISS_CACHE_MS`]) or a lookup for it is running; at most [`LOOKUPS_PER_NEIGHBOUR_S`] per
//!   requesting neighbour and [`LOOKUPS_TOTAL_S`] in all per second. A valid locator becomes a
//!   remote path-table entry ([`Node::add_remote_destination`]: cost and rate of the backbone
//!   route to its area), which answers the waiting path requests with the global announce.
//! - **Post-quantum records** (docs/milestone-5.5.md §2.7, [`PqRecords`]): with `On`, a lookup
//!   also fetches the destination's pq-dest record and, when it names one, its area's pq-area
//!   record; a locator that doesn't match them is refused, and so is one without a pq-dest for
//!   an area whose `kin.area` announce says it requires them ([`crate::area::AREA_FLAG_PQ`]),
//!   or for any area with `Require`. A boundary publishes its area's pq-area record
//!   ([`Node::set_area_pq`]) and the pq-dest records of its own global destinations.
//! - **Contacts:** the boundaries whose verified `kin.area` announces say they run a DHT node
//!   (flags bit 0) are added as contacts; the first one starts the bootstrap.
//! - **Envelopes** to our DHT node are delivered here; with a `dht-key` ([`Node::set_dht_key`])
//!   every one carries a 16-byte keyed-BLAKE2s MAC over the envelope with its hop byte as 0
//!   (relays change it), appended, and anything without a valid one is dropped.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use kin_crypto::blake2s::Blake2s;

use super::*;
use crate::area::AREA_FLAG_DHT;
use crate::dht::pq::{
    AreaFacts, DestFacts, KIND_PQ_AREA, KIND_PQ_DEST, check_locator, parse_area, parse_dest,
    pq_area_key,
};
use crate::dht::record::{
    AreaVerifier, KIND_LOCATOR, KIND_SITE, SiteCheck, global_announce_bytes, parse_locator,
    site_key,
};
use crate::dht::wire::MAX_ENVELOPE;
use crate::dht::{Dht, DhtConfig, DhtId, Event as DhtEvent, LookupId};
use crate::identity::PublicKey;

/// A found locator's announce is reused this long before looking the destination up again.
pub const LOCATOR_CACHE_MS: u64 = 600_000;
/// A destination the DHT didn't have isn't looked up again for this long.
pub const MISS_CACHE_MS: u64 = 30_000;
/// Lookups per second one requesting neighbour may cause (also the burst).
pub const LOOKUPS_PER_NEIGHBOUR_S: u32 = 4;
/// Lookups per second in all (also the burst).
pub const LOOKUPS_TOTAL_S: u32 = 50;
/// Length of the `dht-key` MAC on type-5 envelopes.
pub const DHT_MAC_LEN: usize = 16;
/// A newer announce of a destination already published is published again only after this
/// long (the DHT node republishes every 30 min anyway; a new area is published at once).
pub const REPUBLISH_CHANGED_MS: u64 = 30 * 60 * 1000;
/// The bootstrap lookup starts this long after the first contact (more arrive meanwhile).
const BOOTSTRAP_DELAY_MS: u64 = 1000;
/// A destination is looked up again after an unanswered initiation at most this often...
pub const RECHECK_MS: u64 = 10_000;
/// ...or this often while those lookups find nothing newer (the new area's boundary may still
/// be publishing).
pub const RECHECK_AGAIN_MS: u64 = 2_000;
/// Longest an envelope of ours waits for a slow interface's announce budget before it is
/// dropped (its RPC has timed out by then).
const ENVELOPE_WAIT_MS: u64 = 5_000;
/// Entries kept in each cache and rate-limit map.
const MAX_ENTRIES: usize = 4096;
/// A site lookup's result waits this long for [`Node::site_result`].
const SITE_RESULT_MS: u64 = 60_000;
/// Site lookups running or with a result waiting, at most.
const MAX_SITE_LOOKUPS: usize = 256;

/// A verified post-quantum record is used this long before it is looked up again (and never
/// past its own expiry).
pub const PQ_CACHE_MS: u64 = 30 * 60 * 1000;
/// A boundary's own pq-dest records are signed for this long, and again after half of it.
pub const PQ_DEST_LIFETIME_S: u64 = 2 * 86_400;

/// What a boundary resolving a destination asks of its post-quantum records
/// ([`NodeConfig::pq_records`], docs/milestone-5.5.md §2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqRecords {
    /// Locators only (Ed25519), as before step 9b.4.
    #[default]
    Off,
    /// Also fetch the destination's pq-dest (and its area's pq-area): a locator must match
    /// them when the destination has one, and must have one when its area's `kin.area`
    /// announce requires it ([`crate::area::AREA_FLAG_PQ`]).
    On,
    /// As `On`, and every destination must have a pq-dest.
    Require,
}

/// A post-quantum record lookup's state.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pq<T> {
    Running,
    Found(T),
    Missing,
}

/// What a post-quantum lookup is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqLookup {
    Dest(Address),
    Area([u8; 32]),
}

/// Where a site lookup ([`Node::find_site`]) is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteLookup {
    /// Still running.
    Running,
    /// The DHT has the record (verified by the site verifier).
    Found(Vec<u8>),
    /// The DHT has no record for the site (or none that verifies).
    NotFound,
}

/// Counters of a boundary's DHT work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoundaryStats {
    /// Lookups started for path requests (and [`Node::lookup_destination`]).
    pub lookups: u64,
    /// Of those, lookups again for a cached destination whose initiation got no response.
    pub rechecks: u64,
    /// Lookups that found a valid locator.
    pub found: u64,
    /// Lookups that found nothing (or a locator we couldn't use).
    pub not_found: u64,
    /// Post-quantum record lookups started (pq-dest and pq-area).
    pub pq_lookups: u64,
    /// Locators refused by the post-quantum check (counted in `not_found` too).
    pub pq_refused: u64,
    /// Locators accepted with a matching pq-dest.
    pub pq_matched: u64,
    /// pq-dest records published for our own global destinations.
    pub pq_published: u64,
    /// Path requests answered from the locator cache.
    pub cache_hits: u64,
    /// Path requests not looked up: in the miss cache.
    pub miss_cached: u64,
    /// Path requests not looked up: over a lookup rate limit.
    pub limited: u64,
    /// Locators published (new or changed destinations).
    pub published: u64,
    /// Locators unpublished (destinations gone from the area).
    pub unpublished: u64,
    /// Envelopes delivered to our DHT node.
    pub envelopes_in: u64,
    /// Envelopes our DHT node sent.
    pub envelopes_out: u64,
    /// Envelopes of ours not sent: no route to their area, or over the 2 % budget.
    pub envelopes_unsent: u64,
    /// Envelopes dropped for a missing or wrong `dht-key` MAC.
    pub bad_mac: u64,
}

/// DHT settings kept by the node (they outlive the [`Boundary`], made by `set_area_cert`).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Setup {
    key: Option<[u8; 32]>,
    site: Option<SiteCheck>,
}

impl Setup {
    pub(super) const EMPTY: Self = Setup {
        key: None,
        site: None,
    };
}

/// A boundary's DHT node and its caches.
#[derive(Debug)]
pub(super) struct Boundary {
    pub(super) dht: Dht<AreaVerifier>,
    cert: Vec<u8>,
    bootstrap_at: Option<Instant>,
    bootstrapped: bool,
    lookups: BTreeMap<LookupId, Address>,
    inflight: BTreeSet<Address>,
    found: BTreeMap<Address, (Vec<u8>, Instant)>,
    misses: BTreeMap<Address, Instant>,
    /// Lookup budget per requesting neighbour: (thousandths of a lookup, last refill).
    per_hop: BTreeMap<(IfaceId, PeerId), (u64, Instant)>,
    total: (u64, Instant),
    /// Destinations we publish: (announce sequence, when published).
    published: BTreeMap<Address, (u64, Instant)>,
    /// Site lookups running: lookup → site ID.
    site_lookups: BTreeMap<LookupId, [u8; 32]>,
    /// Site lookups by site ID: (state, when it started or ended).
    sites: BTreeMap<[u8; 32], (SiteLookup, Instant)>,
    /// Destinations looked up again after an unanswered initiation: when, and whether that
    /// found a newer locator ([`RECHECK_MS`], [`RECHECK_AGAIN_MS`]).
    rechecked: BTreeMap<Address, (Instant, bool)>,
    /// An envelope of ours waiting for its interface's 2 % budget: (packet, when it started
    /// waiting, when to try again).
    waiting: Option<(Vec<u8>, Instant, Instant)>,
    /// Lookups done whose locator waits for the destination's post-quantum records:
    /// destination → the locator (verified with Ed25519).
    held: BTreeMap<Address, Vec<u8>>,
    /// Post-quantum lookups running.
    pq_lookups: BTreeMap<LookupId, PqLookup>,
    /// pq-dest records by destination: (state, when it started or ended).
    pq_dests: BTreeMap<Address, (Pq<DestFacts>, Instant)>,
    /// pq-area records by area hash: (state, when it started or ended).
    pq_areas: BTreeMap<[u8; 32], (Pq<AreaFacts>, Instant)>,
    /// Our own global destinations' pq-dest records: (area, area hash, issued).
    pq_published: BTreeMap<Address, (AreaId, Option<[u8; 32]>, u64)>,
    stats: BoundaryStats,
}

/// Takes one token from a bucket of `rate` per second (and as many in a burst).
fn take(b: &mut (u64, Instant), now: Instant, rate: u32) -> bool {
    let cap = u64::from(rate) * 1000;
    b.0 = (b.0 + now.since_ms(b.1) * u64::from(rate)).min(cap);
    b.1 = now;
    if b.0 >= 1000 {
        b.0 -= 1000;
        true
    } else {
        false
    }
}

/// The `dht-key` MAC of an envelope (hop byte as 0).
fn envelope_mac(key: &[u8; 32], env: &[u8]) -> [u8; DHT_MAC_LEN] {
    let mut h = Blake2s::new_keyed(key, DHT_MAC_LEN);
    h.update(&[env.first().copied().unwrap_or(0), 0]);
    h.update(env.get(2..).unwrap_or(&[]));
    let mut out = [0u8; DHT_MAC_LEN];
    h.finalize(&mut out);
    out
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    Node<F, G, W, S, D, A>
{
    // -----------------------------------------------------------------------------------------
    // API
    // -----------------------------------------------------------------------------------------

    /// Our DHT node, on a boundary (or a `dht=on` backbone node).
    pub fn dht(&self) -> Option<&Dht<AreaVerifier>> {
        self.bnd.as_deref().map(|b| &b.dht)
    }

    /// The boundary's DHT counters.
    pub fn boundary_stats(&self) -> Option<BoundaryStats> {
        self.bnd.as_deref().map(|b| b.stats)
    }

    /// A private DHT (docs/milestone-5.md §3.4, `dht-key=`): every type-5 envelope our DHT node
    /// sends carries a MAC under `key`, and envelopes without a valid one are dropped. `None`:
    /// an open DHT.
    pub fn set_dht_key(&mut self, key: Option<[u8; 32]>) {
        self.ctl_idle = None;
        self.dht_setup.key = key;
    }

    /// Checks site records stored in our DHT node (kin.web N7, M5 step 6): `(key, record,
    /// unix_now) → version`. Without it every site record is refused. Also applies to a DHT
    /// node already running (`dht on` starts one when the node is built, before the setup).
    pub fn set_site_verifier(&mut self, f: Option<SiteCheck>) {
        self.ctl_idle = None;
        self.dht_setup.site = f;
        if let Some(b) = self.bnd.as_deref_mut() {
            b.dht.verifier_mut().site = f;
        }
    }

    /// Looks `to` up in the DHT now (`kin dht lookup`), without the miss cache or rate limits.
    /// When found, `to` appears in [`Self::announces`] as a remote destination. Errors:
    /// [`Error::UnknownDestination`] if this node runs no DHT node.
    pub fn lookup_destination(&mut self, now: Instant, to: &Address) -> Result<(), Error> {
        self.ctl_idle = None;
        let b = self.bnd.as_deref_mut().ok_or(Error::UnknownDestination)?;
        b.misses.remove(to);
        b.found.remove(to);
        self.start_lookup(now, *to);
        Ok(())
    }

    /// Publishes the site record `record` of site `site_id` (kin.web N7, M5 step 6) in the DHT
    /// under [`site_key`], and republishes it until [`Self::unpublish_site`]. The record must
    /// pass the site verifier ([`Self::set_site_verifier`]) and fit in a DHT record (1 KiB).
    /// Errors: [`Error::UnknownDestination`] (no DHT node here), [`Error::InvalidKey`] (the
    /// record doesn't verify for that site), [`Error::AppDataTooLarge`] (over 1 KiB).
    pub fn publish_site(
        &mut self,
        now: Instant,
        site_id: &[u8; 32],
        record: &[u8],
    ) -> Result<(), Error> {
        self.ctl_idle = None;
        let unix = self.unix_s(now);
        let b = self.bnd.as_deref_mut().ok_or(Error::UnknownDestination)?;
        if let Some(u) = unix {
            b.dht.set_unix_time(now, u);
        }
        let r = b.dht.publish(
            now,
            &mut self.rng,
            KIND_SITE,
            site_key(site_id),
            record.to_vec(),
        );
        self.boundary_events(now);
        match r {
            Ok(()) => Ok(()),
            Err(crate::dht::PublishError::TooBig) => Err(Error::AppDataTooLarge),
            Err(crate::dht::PublishError::Invalid) => Err(Error::InvalidKey),
        }
    }

    /// Stops republishing site `site_id`'s record (stored copies expire within the record
    /// lifetime).
    pub fn unpublish_site(&mut self, site_id: &[u8; 32]) {
        self.ctl_idle = None;
        if let Some(b) = self.bnd.as_deref_mut() {
            b.dht.unpublish(KIND_SITE, &site_key(site_id));
        }
    }

    /// Looks site `site_id`'s record up in the DHT; [`Self::site_result`] tells how it went. A
    /// lookup already running for it isn't started again. Errors: [`Error::UnknownDestination`]
    /// (no DHT node here), [`Error::NoSlot`] (too many site lookups waiting).
    pub fn find_site(&mut self, now: Instant, site_id: &[u8; 32]) -> Result<(), Error> {
        self.ctl_idle = None;
        let unix = self.unix_s(now);
        let b = self.bnd.as_deref_mut().ok_or(Error::UnknownDestination)?;
        b.sites
            .retain(|_, (s, t)| *s == SiteLookup::Running || now.since_ms(*t) < SITE_RESULT_MS);
        if b.sites
            .get(site_id)
            .is_some_and(|(s, _)| *s == SiteLookup::Running)
        {
            return Ok(());
        }
        if b.sites.len() >= MAX_SITE_LOOKUPS && !b.sites.contains_key(site_id) {
            return Err(Error::NoSlot);
        }
        if let Some(u) = unix {
            b.dht.set_unix_time(now, u);
        }
        b.sites.insert(*site_id, (SiteLookup::Running, now));
        let id = b
            .dht
            .find_value(now, &mut self.rng, KIND_SITE, site_key(site_id));
        b.site_lookups.insert(id, *site_id);
        self.boundary_events(now);
        Ok(())
    }

    /// How the lookup of site `site_id` went: `None` if none was started (or its result was
    /// taken, or is over a minute old). A result is handed out once.
    pub fn site_result(&mut self, site_id: &[u8; 32]) -> Option<SiteLookup> {
        self.ctl_idle = None;
        let b = self.bnd.as_deref_mut()?;
        match b.sites.get(site_id) {
            Some((SiteLookup::Running, _)) => Some(SiteLookup::Running),
            Some(_) => b.sites.remove(site_id).map(|(s, _)| s),
            None => None,
        }
    }

    /// Makes this node a DHT node on the backbone (docs/milestone-5.md §2.2, `dht=on`): with no
    /// area certificate, it becomes the boundary of a **one-node area** under an area key made
    /// here (and forgotten: the area lives as long as this node). Done by itself when
    /// [`NodeConfig::dht`] is on and the node has a backbone interface. Errors: as
    /// [`Self::set_area_cert`].
    pub fn start_dht(&mut self, now: Instant) -> Result<(), Error> {
        self.ctl_idle = None;
        if self.bnd.is_some() {
            return Ok(());
        }
        if let Some(o) = self.own_area.iter().flatten().next() {
            // A boundary whose DHT node was never started (not reachable: set_area_cert starts it).
            let _ = o;
            return Ok(());
        }
        let mut seed = [0u8; 32];
        self.rng.fill_bytes(&mut seed);
        let area = Identity::from_seed(&seed);
        zeroize(&mut seed);
        let cert = AreaCert::issue(&area, &self.identity().public_key(), u32::MAX);
        self.set_area_cert(now, &cert, AREA_FLAG_DHT, &[])
    }

    /// Gives this boundary its area's post-quantum certificate (a pq-area record,
    /// docs/milestone-5.5.md §2.7, made by the area key's owner): it must verify (both
    /// signatures, not expired at the node's Unix time), be signed by the area key of our
    /// certificate and list us. The boundary publishes it in the DHT, and its `kin.area` announce
    /// carries the area hash from now on ([`crate::area::AREA_FLAG_PQ`]): nodes in the area name
    /// it in their pq-dest records, and boundaries elsewhere then refuse this area's locators
    /// without one. Errors: [`Error::InvalidCert`] (not a boundary, no Unix time, or the record
    /// doesn't verify, isn't our area's or doesn't list us).
    pub fn set_area_pq(&mut self, now: Instant, rec: Vec<u8>) -> Result<(), Error> {
        self.ctl_idle = None;
        let unix = self.unix_s(now).ok_or(Error::InvalidCert)?;
        let me = self.identity().public_key();
        let a = parse_area(&rec).map_err(|_| Error::InvalidCert)?;
        let hash = a.area_hash();
        let key = DhtId(pq_area_key(&hash));
        if crate::dht::pq::verify_area(&key.0, &rec, unix).is_none() || !a.boundaries.contains(&me)
        {
            return Err(Error::InvalidCert);
        }
        let epoch = self.cfg.announce_epoch;
        let o = self
            .own_area
            .iter_mut()
            .flatten()
            .next()
            .filter(|o| o.area_key == a.area_key)
            .ok_or(Error::InvalidCert)?;
        let mut info = AreaInfo::parse(&o.app[..o.app_len]).ok_or(Error::InvalidCert)?;
        info.pq_hash = Some(hash);
        let mut app = [0u8; MAX_AREA_APP];
        let n = info.write(&mut app).ok_or(Error::InvalidCert)?;
        o.app = app;
        o.app_len = n;
        o.pq_hash = Some(hash);
        o.seq = o
            .seq
            .saturating_add(1)
            .max(epoch.saturating_add(now.as_ms()))
            .min(MAX_ANNOUNCE_SEQUENCE);
        o.pending = true;
        o.next = now;
        if let Some(m) = self.my_area.as_mut() {
            m.pq_hash = Some(hash);
        }
        let b = self.bnd.as_deref_mut().ok_or(Error::InvalidCert)?;
        b.dht
            .publish(now, &mut self.rng, KIND_PQ_AREA, key, rec)
            .map_err(|_| Error::InvalidCert)?;
        self.boundary_publish(now);
        self.boundary_events(now);
        Ok(())
    }

    /// What this boundary asks of the post-quantum records of the destinations it resolves
    /// ([`NodeConfig::pq_records`]).
    pub fn set_pq_records(&mut self, mode: PqRecords) {
        self.ctl_idle = None;
        self.cfg.pq_records = mode;
    }

    /// Publishes a pq-dest record for another node (a destination in our area, through the DHT
    /// gateway, docs/milestone-5.5.md §2.7) and republishes it until
    /// [`Self::unpublish_pq_dest`]. Returns the destination's (version-2) address. Errors:
    /// [`Error::UnknownDestination`] (no DHT node here), [`Error::InvalidKey`] (it doesn't
    /// verify: both signatures, its address, not expired).
    pub fn publish_pq_dest(&mut self, now: Instant, rec: Vec<u8>) -> Result<Address, Error> {
        self.ctl_idle = None;
        let addr = parse_dest(&rec).map_err(|_| Error::InvalidKey)?.address();
        let b = self.bnd.as_deref_mut().ok_or(Error::UnknownDestination)?;
        b.dht
            .publish(now, &mut self.rng, KIND_PQ_DEST, DhtId(addr.0), rec)
            .map_err(|_| Error::InvalidKey)?;
        self.boundary_events(now);
        Ok(addr)
    }

    /// Stops republishing the pq-dest of `addr` (stored copies expire within the record lifetime).
    pub fn unpublish_pq_dest(&mut self, addr: &Address) {
        if let Some(b) = self.bnd.as_deref_mut() {
            b.dht.unpublish(KIND_PQ_DEST, &DhtId(addr.0));
        }
    }

    // -----------------------------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------------------------

    /// `set_area_cert` / `set_area_location` succeeded: start our DHT node, or move it to the new area.
    pub(super) fn dht_start(&mut self, now: Instant, area: AreaId, cert: Vec<u8>) {
        if let Some(b) = self.bnd.as_deref_mut() {
            b.cert = cert;
            b.dht.set_area(area);
            b.published.clear();
            self.boundary_publish(now);
            return;
        }
        let unix = self.unix_s(now).unwrap_or(now.as_ms() / 1000);
        let cfg = DhtConfig {
            max_packet: MAX_ENVELOPE - DHT_MAC_LEN,
            ..DhtConfig::default()
        };
        let verifier = AreaVerifier {
            site: self.dht_setup.site,
        };
        let dht = Dht::new(self.identity().public_key(), area, cfg, verifier, now, unix);
        let mut b = alloc::boxed::Box::new(Boundary {
            dht,
            cert,
            bootstrap_at: None,
            bootstrapped: false,
            lookups: BTreeMap::new(),
            inflight: BTreeSet::new(),
            found: BTreeMap::new(),
            misses: BTreeMap::new(),
            per_hop: BTreeMap::new(),
            total: (u64::from(LOOKUPS_TOTAL_S) * 1000, now),
            published: BTreeMap::new(),
            site_lookups: BTreeMap::new(),
            sites: BTreeMap::new(),
            rechecked: BTreeMap::new(),
            waiting: None,
            held: BTreeMap::new(),
            pq_lookups: BTreeMap::new(),
            pq_dests: BTreeMap::new(),
            pq_areas: BTreeMap::new(),
            pq_published: BTreeMap::new(),
            stats: BoundaryStats::default(),
        });
        // Contacts from the area announces heard so far.
        for e in self.bb_areas.iter() {
            let dht_flag = e
                .app_data()
                .and_then(AreaInfo::parse)
                .is_some_and(|i| i.flags & AREA_FLAG_DHT != 0);
            if let (true, Some(a), false) = (dht_flag, e.area(), e.broken)
                && b.dht
                    .add_contact(&e.public_key, AreaId(a), neighbour(e.iface, e.peer), now)
            {
                b.bootstrap_at.get_or_insert(now.add_ms(BOOTSTRAP_DELAY_MS));
            }
        }
        self.bnd = Some(b);
        self.boundary_publish(now);
    }

    /// A verified area announce of a boundary running a DHT node, heard on backbone `(iface,
    /// peer)`.
    pub(super) fn boundary_contact(
        &mut self,
        now: Instant,
        key: &PublicKey,
        area: AreaId,
        iface: IfaceId,
        peer: PeerId,
    ) {
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        if b.dht.add_contact(key, area, neighbour(iface, peer), now) && !b.bootstrapped {
            b.bootstrap_at.get_or_insert(now.add_ms(BOOTSTRAP_DELAY_MS));
        }
    }

    /// A path request in our area for `dest`, which we don't know (docs/milestone-5.md §4).
    pub(super) fn boundary_resolve(
        &mut self,
        now: Instant,
        dest: Address,
        from: (IfaceId, PeerId),
    ) {
        if self.bnd.is_none() {
            return;
        }
        if let Some(e) = self.announces.get(&dest)
            && !e.broken
            && now.since_ms(e.last_heard) <= PATH_FRESH_MS
        {
            return; // Known (the request is answered, or waits for the area's own answer).
        }
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        if let Some((ann, at)) = b.found.get(&dest)
            && now.since_ms(*at) < LOCATOR_CACHE_MS
        {
            let ann = ann.clone();
            b.stats.cache_hits += 1;
            self.add_found(now, &dest, &ann);
            return;
        }
        if b.misses
            .get(&dest)
            .is_some_and(|t| now.since_ms(*t) < MISS_CACHE_MS)
        {
            b.stats.miss_cached += 1;
            return;
        }
        if b.inflight.contains(&dest) {
            return;
        }
        if b.per_hop.len() >= MAX_ENTRIES && !b.per_hop.contains_key(&from) {
            let full = 1000 / u64::from(LOOKUPS_PER_NEIGHBOUR_S.max(1));
            b.per_hop.retain(|_, (_, t)| now.since_ms(*t) < full);
        }
        let cap = u64::from(LOOKUPS_PER_NEIGHBOUR_S) * 1000;
        let ok = b.per_hop.len() < MAX_ENTRIES
            && take(
                b.per_hop.entry(from).or_insert((cap, now)),
                now,
                LOOKUPS_PER_NEIGHBOUR_S,
            )
            && take(&mut b.total, now, LOOKUPS_TOTAL_S);
        if !ok {
            b.stats.limited += 1;
            return;
        }
        self.start_lookup(now, dest);
    }

    /// An initiation toward `dest` in another area, retransmitted with still no response
    /// (docs/milestone-5.md §7, roaming): the destination may have moved to another area and
    /// our locator be stale, so look it up again past the locator cache, at most once per
    /// [`RECHECK_MS`] per destination and within the lookup rate limits. A newer locator
    /// replaces the route, and the next retransmission goes to the new area.
    pub(super) fn boundary_recheck(
        &mut self,
        now: Instant,
        dest: Address,
        from: (IfaceId, PeerId),
    ) {
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        if b.inflight.contains(&dest)
            || b.rechecked.get(&dest).is_some_and(|&(t, found)| {
                now.since_ms(t) < if found { RECHECK_MS } else { RECHECK_AGAIN_MS }
            })
        {
            return;
        }
        let cap = u64::from(LOOKUPS_PER_NEIGHBOUR_S) * 1000;
        let ok = (b.per_hop.len() < MAX_ENTRIES || b.per_hop.contains_key(&from))
            && take(
                b.per_hop.entry(from).or_insert((cap, now)),
                now,
                LOOKUPS_PER_NEIGHBOUR_S,
            )
            && take(&mut b.total, now, LOOKUPS_TOTAL_S);
        if !ok || b.rechecked.len() >= MAX_ENTRIES {
            b.stats.limited += 1;
            return;
        }
        b.rechecked.insert(dest, (now, false));
        b.found.remove(&dest);
        b.stats.rechecks += 1;
        // Only a newer locator than the route we hold helps.
        let held = self
            .announces
            .get(&dest)
            .filter(|e| self.is_backbone(e.iface))
            .map(|e| e.sequence);
        self.start_lookup_newer(now, dest, held);
    }

    fn start_lookup(&mut self, now: Instant, dest: Address) {
        self.start_lookup_newer(now, dest, None);
    }

    fn start_lookup_newer(&mut self, now: Instant, dest: Address, newer_than: Option<u64>) {
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        b.stats.lookups += 1;
        b.inflight.insert(dest);
        let id =
            b.dht
                .find_value_newer(now, &mut self.rng, KIND_LOCATOR, DhtId(dest.0), newer_than);
        b.lookups.insert(id, dest);
        if self.cfg.pq_records != PqRecords::Off {
            self.pq_lookup(now, PqLookup::Dest(dest));
        }
        self.boundary_events(now);
    }

    /// Starts a post-quantum record lookup unless its result is cached or it is running.
    fn pq_lookup(&mut self, now: Instant, what: PqLookup) {
        let unix = self.unix_s(now);
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        let live = |at: &Instant, found: bool, expires: u64| {
            if found {
                now.since_ms(*at) < PQ_CACHE_MS && unix.is_none_or(|u| u < expires)
            } else {
                now.since_ms(*at) < MISS_CACHE_MS
            }
        };
        let (kind, key) = match what {
            PqLookup::Dest(a) => {
                match b.pq_dests.get(&a) {
                    Some((Pq::Running, _)) => return,
                    Some((Pq::Found(f), at)) if live(at, true, f.expires) => return,
                    Some((Pq::Missing, at)) if live(at, false, 0) => return,
                    _ => {}
                }
                if b.pq_dests.len() >= MAX_ENTRIES {
                    b.pq_dests
                        .retain(|_, (s, at)| *s == Pq::Running || now.since_ms(*at) < PQ_CACHE_MS);
                }
                if b.pq_dests.len() >= MAX_ENTRIES {
                    return;
                }
                b.pq_dests.insert(a, (Pq::Running, now));
                (KIND_PQ_DEST, DhtId(a.0))
            }
            PqLookup::Area(h) => {
                match b.pq_areas.get(&h) {
                    Some((Pq::Running, _)) => return,
                    Some((Pq::Found(f), at)) if live(at, true, f.expires) => return,
                    Some((Pq::Missing, at)) if live(at, false, 0) => return,
                    _ => {}
                }
                if b.pq_areas.len() >= MAX_ENTRIES {
                    b.pq_areas
                        .retain(|_, (s, at)| *s == Pq::Running || now.since_ms(*at) < PQ_CACHE_MS);
                }
                if b.pq_areas.len() >= MAX_ENTRIES {
                    return;
                }
                b.pq_areas.insert(h, (Pq::Running, now));
                (KIND_PQ_AREA, DhtId(pq_area_key(&h)))
            }
        };
        b.stats.pq_lookups += 1;
        let id = b.dht.find_value(now, &mut self.rng, kind, key);
        b.pq_lookups.insert(id, what);
    }

    /// The area hash the `kin.area` announces of `area` (on the backbone) require, if any.
    fn area_requires_pq(&self, area: &AreaId) -> Option<[u8; 32]> {
        self.bb_areas
            .iter()
            .filter(|e| !e.broken && e.area() == Some(area.0))
            .find_map(|e| e.app_data().and_then(AreaInfo::parse)?.pq_hash)
    }

    /// Whether the locator `rec` of `dest` passes the post-quantum check: `None` while a
    /// record it needs is still being looked up.
    fn pq_verdict(&mut self, now: Instant, dest: &Address, rec: &[u8]) -> Option<bool> {
        let mode = self.cfg.pq_records;
        if mode == PqRecords::Off {
            return Some(true);
        }
        let (area, v2) = parse_locator(rec)
            .ok()
            .and_then(|l| crate::announce::verify_announce(l.announce).ok())
            .and_then(|a| Some((AreaId(a.area?), a.pq_id.is_some())))?;
        let required = self.area_requires_pq(&area);
        // A version-1 address can't have a pq-dest (its key is the version-2 address): no
        // lookup, only the policy.
        if !v2 {
            return Some(mode != PqRecords::Require && required.is_none());
        }
        let b = self.bnd.as_deref_mut()?;
        let facts = match b.pq_dests.get(dest) {
            Some((Pq::Running, _)) => {
                // Opportunistic check (`On`, area doesn't require PQ): the locator on the same
                // replicas already arrived, so don't wait out a dead node's full RPC timeout if
                // no replica has started sending a `pq-dest`.
                if mode == PqRecords::On
                    && required.is_none()
                    && let Some(&lid) = b
                        .pq_lookups
                        .iter()
                        .find_map(|(id, w)| (*w == PqLookup::Dest(*dest)).then_some(id))
                {
                    b.dht
                        .cap_idle_lookup(lid, now.add_ms(crate::dht::VALUE_GRACE_MS));
                }
                return None;
            }
            Some((Pq::Found(f), _)) => *f,
            Some((Pq::Missing, _)) => {
                return Some(mode != PqRecords::Require && required.is_none());
            }
            None => {
                self.pq_lookup(now, PqLookup::Dest(*dest));
                return None;
            }
        };
        if required.is_some_and(|h| facts.area_hash != Some(h)) {
            return Some(false);
        }
        let Some(h) = facts.area_hash else {
            return Some(check_locator(rec, &facts, None).is_ok());
        };
        match b.pq_areas.get(&h) {
            Some((Pq::Running, _)) => None,
            Some((Pq::Found(a), _)) => Some(check_locator(rec, &facts, Some(a)).is_ok()),
            Some((Pq::Missing, _)) => Some(false),
            None => {
                self.pq_lookup(now, PqLookup::Area(h));
                None
            }
        }
    }

    /// A post-quantum lookup ended (the DHT node verified the record).
    fn pq_result(&mut self, now: Instant, what: PqLookup, value: Option<Vec<u8>>) {
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        let waiting: Vec<Address> = match what {
            PqLookup::Dest(a) => {
                let f = value
                    .as_deref()
                    .and_then(|v| parse_dest(v).ok())
                    .map(|d| DestFacts::from(&d));
                b.pq_dests
                    .insert(a, (f.map_or(Pq::Missing, Pq::Found), now));
                if let Some(h) = f.and_then(|f| f.area_hash) {
                    self.pq_lookup(now, PqLookup::Area(h));
                }
                alloc::vec![a]
            }
            PqLookup::Area(h) => {
                let f = value
                    .as_deref()
                    .and_then(|v| parse_area(v).ok())
                    .map(|a| AreaFacts::from(&a));
                b.pq_areas
                    .insert(h, (f.map_or(Pq::Missing, Pq::Found), now));
                b.held
                    .keys()
                    .filter(|d| {
                        matches!(b.pq_dests.get(*d), Some((Pq::Found(f), _)) if f.area_hash == Some(h))
                    })
                    .copied()
                    .collect()
            }
        };
        for dest in waiting {
            self.try_held(now, dest);
        }
    }

    /// A held locator: use or refuse it once its post-quantum records are in.
    fn try_held(&mut self, now: Instant, dest: Address) {
        let Some(rec) = self.bnd.as_deref().and_then(|b| b.held.get(&dest).cloned()) else {
            return;
        };
        let Some(ok) = self.pq_verdict(now, &dest, &rec) else {
            return;
        };
        if let Some(b) = self.bnd.as_deref_mut() {
            b.held.remove(&dest);
            if !ok {
                b.stats.pq_refused += 1;
            } else if matches!(b.pq_dests.get(&dest), Some((Pq::Found(_), _))) {
                b.stats.pq_matched += 1;
            }
        }
        self.locator_result(now, dest, ok.then_some(rec));
    }

    /// Adds a found global announce as a remote destination (answering the path requests
    /// waiting for it); false if it can't be used here.
    fn add_found(&mut self, now: Instant, dest: &Address, ann: &[u8]) -> bool {
        match self.add_remote_destination(now, ann) {
            Ok(a) if a == *dest => {
                // The same announce again isn't news to the table: keep the entry fresh.
                self.announces.refresh(dest, now);
                self.answer_pending(dest);
                true
            }
            _ => false,
        }
    }

    /// The destination's locator went stale (its area refused an initiation for it).
    pub(super) fn boundary_forget(&mut self, dest: &Address) {
        if let Some(b) = self.bnd.as_deref_mut() {
            b.found.remove(dest);
        }
        if let Some(e) = self.announces.get(dest)
            && self.is_backbone(e.iface)
        {
            let r = e.route();
            self.announces.route_failed(dest, r.iface, r.peer);
        }
    }

    /// Handles what our DHT node reports.
    fn boundary_events(&mut self, now: Instant) {
        loop {
            let Some(b) = self.bnd.as_deref_mut() else {
                return;
            };
            let Some(ev) = b.dht.poll_event() else {
                return;
            };
            let DhtEvent::Lookup(r) = ev else {
                continue;
            };
            if let Some(site) = b.site_lookups.remove(&r.id) {
                let s = match r.value {
                    Some(v) => SiteLookup::Found(v),
                    None => SiteLookup::NotFound,
                };
                b.sites.insert(site, (s, now));
                continue;
            }
            if let Some(what) = b.pq_lookups.remove(&r.id) {
                self.pq_result(now, what, r.value);
                continue;
            }
            let Some(dest) = b.lookups.remove(&r.id) else {
                continue;
            };
            match r.value {
                // The DHT node checked it (Ed25519); now the post-quantum records.
                Some(v) if self.cfg.pq_records != PqRecords::Off => {
                    b.held.insert(dest, v);
                    self.try_held(now, dest);
                }
                v => self.locator_result(now, dest, v),
            }
        }
    }

    /// A destination's lookup ended with `rec` (a verified locator, or nothing usable).
    fn locator_result(&mut self, now: Instant, dest: Address, rec: Option<Vec<u8>>) {
        {
            let Some(b) = self.bnd.as_deref_mut() else {
                return;
            };
            b.inflight.remove(&dest);
            // The DHT node checked the record; take its announce.
            let ann = rec
                .as_deref()
                .and_then(|v| parse_locator(v).ok())
                .map(|l| l.announce.to_vec());
            let ok = match ann {
                Some(ann) if self.add_found(now, &dest, &ann) => {
                    if let Some(b) = self.bnd.as_deref_mut() {
                        if b.found.len() >= MAX_ENTRIES {
                            b.found
                                .retain(|_, (_, t)| now.since_ms(*t) < LOCATOR_CACHE_MS);
                        }
                        if b.found.len() < MAX_ENTRIES {
                            b.found.insert(dest, (ann, now));
                        }
                    }
                    true
                }
                _ => false,
            };
            if let Some(b) = self.bnd.as_deref_mut() {
                // A recheck: found newer, or not (then the route we hold stays, no miss).
                let recheck = b.rechecked.get_mut(&dest);
                let was_recheck = recheck.is_some();
                if let Some(r) = recheck {
                    r.1 = ok;
                }
                if ok {
                    b.stats.found += 1;
                } else if was_recheck {
                    b.stats.not_found += 1;
                } else {
                    b.stats.not_found += 1;
                    if b.misses.len() >= MAX_ENTRIES {
                        b.misses.retain(|_, t| now.since_ms(*t) < MISS_CACHE_MS);
                    }
                    if b.misses.len() < MAX_ENTRIES {
                        b.misses.insert(dest, now);
                    }
                }
            }
        }
    }

    /// Publishes the locators of our area's global destinations that are new or changed, and
    /// unpublishes those gone.
    pub(super) fn boundary_publish(&mut self, now: Instant) {
        let Some(own) = self.own_area.iter().flatten().next().map(|o| o.id) else {
            return;
        };
        if self.bnd.is_none() {
            return;
        }
        let mut cands: Vec<(Address, u64, Vec<u8>)> = Vec::new();
        let mut buf = [0u8; 256];
        for e in self.announces.iter() {
            if e.broken || e.area() != Some(own.0) || self.is_backbone(e.iface) {
                continue;
            }
            if let Some(n) = e.write_packet(&mut buf, &PathMetric::ORIGIN) {
                cands.push((e.address, e.sequence, buf[..n].to_vec()));
            }
        }
        let identity = self.identity();
        for d in self.dests.iter().flatten() {
            if d.global && d.last_seq > 0 {
                let ann = global_announce_bytes(
                    identity,
                    &d.name_hash,
                    d.last_seq,
                    &own,
                    &d.app_data[..d.app_len],
                );
                cands.push((d.address, d.last_seq, ann));
            }
        }
        let identity = self.identity.as_ref().expect("node initialized");
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        let cert = b.cert.clone();
        for (addr, seq, ann) in &cands {
            if let Some((s, at)) = b.published.get(addr)
                && (s == seq || now.since_ms(*at) < REPUBLISH_CHANGED_MS)
            {
                continue;
            }
            if b.dht
                .publish_locator(now, identity, &mut self.rng, ann.clone(), cert.clone())
                .is_ok()
            {
                b.published.insert(*addr, (*seq, now));
                b.stats.published += 1;
            }
        }
        let gone: Vec<Address> = b
            .published
            .keys()
            .filter(|a| !cands.iter().any(|c| c.0 == **a))
            .copied()
            .collect();
        for a in gone {
            b.published.remove(&a);
            b.dht.unpublish(KIND_LOCATOR, &DhtId(a.0));
            b.stats.unpublished += 1;
        }
        self.publish_own_pq(now, own);
    }

    /// Publishes the pq-dest records of our own global destinations (version-2 addresses
    /// only): when new, when our area or its area hash changed, and after half their lifetime.
    fn publish_own_pq(&mut self, now: Instant, own: AreaId) {
        let Some(unix) = self.unix_s(now) else {
            return;
        };
        let hash = self.area_pq_hash();
        let v2 = self.own_pq_id().is_some();
        let mut mine: Vec<(Address, DestinationId)> = Vec::new();
        for (i, d) in self.dests.iter().enumerate() {
            if let Some(d) = d.as_ref()
                && v2
                && d.global
                && d.last_seq > 0
            {
                mine.push((d.address, DestinationId(i as u8)));
            }
        }
        let Some(b) = self.bnd.as_deref() else {
            return;
        };
        let due: Vec<(Address, DestinationId)> = mine
            .iter()
            .filter(|(a, _)| {
                b.pq_published.get(a).is_none_or(|&(area, h, issued)| {
                    area != own || h != hash || unix >= issued + PQ_DEST_LIFETIME_S / 2
                })
            })
            .copied()
            .collect();
        let gone: Vec<Address> = b
            .pq_published
            .keys()
            .filter(|a| !mine.iter().any(|m| m.0 == **a))
            .copied()
            .collect();
        #[cfg(all(feature = "pq", feature = "alloc"))]
        for (addr, id) in due {
            let Some(rec) = self.pq_dest_record(id, unix, unix + PQ_DEST_LIFETIME_S) else {
                continue;
            };
            let Some(b) = self.bnd.as_deref_mut() else {
                return;
            };
            if b.dht
                .publish(now, &mut self.rng, KIND_PQ_DEST, DhtId(addr.0), rec)
                .is_ok()
            {
                b.pq_published.insert(addr, (own, hash, unix));
                b.stats.pq_published += 1;
            }
        }
        #[cfg(not(all(feature = "pq", feature = "alloc")))]
        let _ = due;
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        for a in gone {
            b.pq_published.remove(&a);
            b.dht.unpublish(KIND_PQ_DEST, &DhtId(a.0));
        }
    }

    /// A type-5 envelope for our DHT node (after [`Self::envelope_route`] said so).
    pub(super) fn deliver_envelope(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
    ) -> bool {
        let key = self.dht_setup.key;
        let Some(b) = self.bnd.as_deref_mut() else {
            return false;
        };
        let body = match key {
            Some(k) => {
                let n = data.len().saturating_sub(DHT_MAC_LEN);
                let (env, tag) = data.split_at(n);
                if n < ENV_HEADER || !ct_eq(&envelope_mac(&k, env), tag) {
                    b.stats.bad_mac += 1;
                    return false;
                }
                &data[..n]
            }
            None => &data[..],
        };
        b.stats.envelopes_in += 1;
        b.dht.handle_packet(
            now,
            neighbour(iface, peer),
            body,
            self.identity.as_ref().expect("node initialized"),
            &mut self.rng,
        );
        self.boundary_events(now);
        true
    }

    /// Our DHT node runs in client mode (docs/milestone-5.md §3.1, step 7) when every
    /// backbone interface is slow (below [`super::SLOW_IFACE_BPS`]): a 2 % announce budget
    /// there can't carry a share of everyone's lookups and stores on top of the area
    /// announces. It then looks up and publishes only for its own area, and its `kin.area`
    /// announce stops saying it runs a DHT node. Run when interfaces or the certificate change.
    pub(super) fn update_dht_mode(&mut self) {
        let client = self.slow_backbone_only();
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        if b.dht.is_client() == client {
            return;
        }
        b.dht.set_client(client);
        for o in self.own_area.iter_mut().flatten() {
            if let Some(f) = o.app.get_mut(crate::area::CERT_LEN) {
                if client {
                    *f &= !crate::area::AREA_FLAG_DHT;
                } else {
                    *f |= crate::area::AREA_FLAG_DHT;
                }
                o.pending = true;
            }
        }
    }

    /// The next envelope our DHT node sends, routed toward its area.
    pub(super) fn boundary_transmit(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        loop {
            let b = self.bnd.as_deref_mut()?;
            let (packet, since) = match b.waiting.take() {
                Some(w) if now < w.2 => {
                    b.waiting = Some(w);
                    return None;
                }
                Some((p, since, _)) => (p, since),
                None => (b.dht.poll_transmit()?.packet, now),
            };
            let len = packet.len();
            let total = len
                + if self.dht_setup.key.is_some() {
                    DHT_MAC_LEN
                } else {
                    0
                };
            let route = match self.envelope_route(&packet) {
                Some(Some(r)) if buf.len() >= total => Some(r),
                _ => None,
            };
            // Over a slow interface's 2 % budget: it waits for room (ahead of announces), up
            // to ENVELOPE_WAIT_MS; a DHT burst (bootstrap, a lookup's first round) is bigger
            // than the bucket.
            let mut wait = None;
            let budget_ok = route.is_some_and(|r| {
                self.ann_budget
                    .get_mut(usize::from(r.iface))
                    .is_none_or(|p| {
                        p.take_ahead(now, total, envelope_debt(p)) || {
                            wait = p.has(now, total).err();
                            false
                        }
                    })
            });
            let b = self.bnd.as_deref_mut()?;
            if let (Some(_), Some(us)) = (route, wait)
                && now.since_ms(since) + us / 1000 < ENVELOPE_WAIT_MS
            {
                b.waiting = Some((packet, since, now.add_us(us.max(1))));
                return None;
            }
            let (Some(r), true) = (route, budget_ok) else {
                b.stats.envelopes_unsent += 1;
                continue;
            };
            buf[..len].copy_from_slice(&packet);
            if let Some(k) = self.dht_setup.key {
                let mac = envelope_mac(&k, &buf[..len]);
                buf[len..total].copy_from_slice(&mac);
            }
            b.stats.envelopes_out += 1;
            return Some(Transmit {
                iface: r.iface,
                dest: Dest::Unicast(r.peer),
                len: total,
            });
        }
    }

    /// Timers: the DHT node's, the bootstrap, and (every `tick`) publishing and cache upkeep.
    pub(super) fn boundary_timeout(&mut self, now: Instant, tick: bool) {
        if self.cfg.dht && self.bnd.is_none() && self.area_ifaces_mask().is_some() {
            let _ = self.start_dht(now);
        }
        let unix = self.unix_s(now);
        let mut publish = tick;
        let Some(b) = self.bnd.as_deref_mut() else {
            return;
        };
        if b.bootstrap_at.is_some_and(|t| now >= t) {
            b.bootstrap_at = None;
            b.bootstrapped = true;
            b.dht.bootstrap(now, &mut self.rng);
            // What was published before we had contacts reached nobody: again.
            b.published.clear();
            publish = true;
        }
        if b.dht.poll_timeout().is_some_and(|t| now >= t) {
            b.dht.handle_timeout(
                now,
                self.identity.as_ref().expect("node initialized"),
                &mut self.rng,
            );
        }
        if tick {
            b.found
                .retain(|_, (_, t)| now.since_ms(*t) < LOCATOR_CACHE_MS);
            b.misses.retain(|_, t| now.since_ms(*t) < MISS_CACHE_MS);
            b.rechecked
                .retain(|_, (t, _)| now.since_ms(*t) < RECHECK_MS);
            b.per_hop.retain(|_, (_, t)| now.since_ms(*t) < 1000);
            b.pq_dests
                .retain(|_, (s, t)| *s == Pq::Running || now.since_ms(*t) < PQ_CACHE_MS);
            b.pq_areas
                .retain(|_, (s, t)| *s == Pq::Running || now.since_ms(*t) < PQ_CACHE_MS);
            if let Some(unix) = unix {
                b.dht.set_unix_time(now, unix);
            }
        }
        if publish {
            self.boundary_publish(now);
        }
        self.boundary_events(now);
    }

    /// When [`Self::boundary_timeout`] must run.
    pub(super) fn boundary_poll_timeout(&self) -> Option<Instant> {
        let Some(b) = self.bnd.as_deref() else {
            return (self.cfg.dht && self.area_ifaces_mask().is_some()).then_some(Instant(0));
        };
        let mut t = self.next_expiry;
        if let Some(d) = b.dht.poll_timeout() {
            t = t.min(d);
        }
        if let Some(d) = b.bootstrap_at {
            t = t.min(d);
        }
        if let Some((_, _, d)) = b.waiting {
            t = t.min(d);
        }
        Some(t)
    }
}

/// The DHT's neighbour handle for a backbone hop.
fn neighbour(iface: IfaceId, peer: PeerId) -> crate::dht::NeighbourId {
    (u32::from(iface) << 16) | u32::from(peer)
}
