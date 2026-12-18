//! Hybrid post-quantum key exchange support for [`super::Node`] (docs/milestone-5.5.md §2.2–2.3):
//!
//! - Relay pending table for on-demand `KemRequest` / `KemReply` forwarding (`KemRelayTable`).
//! - Endpoint ML-KEM-768 keypair, peer key cache, outgoing `KemReply` chunk scheduler, initiator
//!   `KemRequest` reassembly, and responder `HandshakeFrag` reassembly (`PqState`, compiled only
//!   with the `pq` feature; zero-sized stub otherwise).

use crate::identity::Address;
use crate::node::{IfaceId, PeerId};
use crate::time::Instant;
use crate::wire::packet::{AREA_ID_LEN, REQUEST_ID_LEN};
use crate::zero_opt::ZeroOpt;

/// Pending KEM-request forwarding entries on a relay: 32 on PC (`alloc`), 4 on MCU relay, 0 on
/// endpoint-only builds.
const KEM_RELAY_SLOTS: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => 32,
    (true, false) => 4,
};

/// How long a relay remembers the upstream hop of a `KemRequest` so all `KemReply` chunks return.
const KEM_RELAY_TTL_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy)]
struct KemRelayEntry {
    id: [u8; REQUEST_ID_LEN],
    dest: Address,
    iface: IfaceId,
    peer: PeerId,
    area: Option<[u8; AREA_ID_LEN]>,
    at: Instant,
}

/// Relay-side pending table mapping `KemRequest::request_id` back to the hop that sent it.
/// `ZeroOpt`, not `Option`: an empty table is all zero, so a `static` node stays in `.bss`
/// (`Option<KemRelayEntry>` stores `None` in the `area` niche, as 2).
#[derive(Debug, Clone)]
pub(super) struct KemRelayTable {
    entries: [ZeroOpt<KemRelayEntry>; KEM_RELAY_SLOTS],
}

impl KemRelayTable {
    pub(super) const fn new() -> Self {
        KemRelayTable {
            entries: [ZeroOpt::NONE; KEM_RELAY_SLOTS],
        }
    }

    pub(super) fn record(
        &mut self,
        id: [u8; REQUEST_ID_LEN],
        dest: Address,
        iface: IfaceId,
        peer: PeerId,
        area: Option<[u8; AREA_ID_LEN]>,
        now: Instant,
    ) {
        if KEM_RELAY_SLOTS == 0 {
            return;
        }
        if let Some(e) = self.entries.iter_mut().flatten().find(|e| e.id == id) {
            e.dest = dest;
            e.iface = iface;
            e.peer = peer;
            e.area = area;
            e.at = now;
            return;
        }
        let k = self
            .entries
            .iter()
            .position(|e| e.is_none_or(|x| now.since_ms(x.at) >= KEM_RELAY_TTL_MS))
            .unwrap_or_else(|| {
                (0..KEM_RELAY_SLOTS)
                    .min_by_key(|&i| self.entries[i].map_or(Instant(0), |e| e.at))
                    .unwrap_or(0)
            });
        self.entries[k] = ZeroOpt::Some(KemRelayEntry {
            id,
            dest,
            iface,
            peer,
            area,
            at: now,
        });
    }

    pub(super) fn lookup(
        &mut self,
        id: &[u8; REQUEST_ID_LEN],
        now: Instant,
    ) -> Option<(Address, IfaceId, PeerId, Option<[u8; AREA_ID_LEN]>)> {
        for slot in &mut self.entries {
            if let ZeroOpt::Some(e) = *slot
                && e.id == *id
            {
                if now.since_ms(e.at) >= KEM_RELAY_TTL_MS {
                    *slot = ZeroOpt::None;
                    return None;
                }
                return Some((e.dest, e.iface, e.peer, e.area));
            }
        }
        None
    }
}

#[cfg(not(feature = "pq"))]
#[derive(Debug)]
pub(super) struct PqState;

#[cfg(not(feature = "pq"))]
impl PqState {
    pub(super) const fn empty() -> Self {
        PqState
    }

    pub(super) fn new(_identity: &crate::identity::Identity) -> Self {
        PqState
    }
}

#[cfg(feature = "pq")]
mod enabled {
    use crate::identity::{Address, Identity, PQ_ID_LEN, PqId, PublicKey};
    use crate::node::{IfaceId, PeerId};
    use crate::session::LinkId;
    use crate::time::Instant;
    use crate::wire::packet::{
        ADDRESS_LEN, AREA_ID_LEN, HandshakeFrag, KEM_CHUNK_ALL, KEM_DSA_HASH_OFF, KEM_EK_LEN,
        KEM_RECORD_LEN, KEM_REPLY_HEADER_LEN, KemReply, KemRequest, REQUEST_ID_LEN, RefuseReason,
        SIGNATURE_LEN, write_handshake_init_header_area,
    };
    use kin_crypto::ml_kem::{DecapsulationKey, EncapsulationKey};

    pub(in crate::node) enum KemReplyOutcome {
        Pending,
        Ready(PublicKey),
        Refused(PublicKey, RefuseReason),
    }

    /// Peer ML-KEM-768 public keys cached per node (keyed by identity Ed25519 public key).
    const KEM_CACHE_SLOTS: usize = if cfg!(feature = "alloc") { 16 } else { 2 };
    /// Concurrent outgoing `KemReply` streams queued by the responder.
    const KEM_REPLY_SLOTS: usize = if cfg!(feature = "alloc") { 8 } else { 2 };
    /// Concurrent initiator KEM key fetches.
    const KEM_FETCH_SLOTS: usize = if cfg!(feature = "alloc") { 8 } else { 1 };
    /// Concurrent responder `HandshakeFrag` reassembly buffers.
    const FRAG_RX_SLOTS: usize = if cfg!(feature = "alloc") { 8 } else { 1 };
    /// Largest Noise initiation body (from `suite` through encrypted payload) that can be
    /// reassembled from fragments (a suite-5/7 init, ~2 520 B, + small margin; 0-RTT is
    /// omitted when fragmented).
    pub(crate) const FRAG_BODY_MAX: usize = 2600;
    /// Maximum fragments per `KemReply` or `HandshakeFrag` (fits in a `u32` bitmask).
    const MAX_CHUNKS: u8 = 32;
    /// Stale partial fragment reassembly lifetime.
    const FRAG_TTL_MS: u64 = 30_000;

    struct KemCacheEntry {
        pk: PublicKey,
        ek: EncapsulationKey,
        /// `PqId::of(ek, dsa_hash)` of the record the key came from.
        pq_id: PqId,
        used: Instant,
    }

    #[derive(Clone, Copy)]
    struct PendingKemReply {
        iface: IfaceId,
        peer: PeerId,
        request_id: [u8; REQUEST_ID_LEN],
        next_chunk: u8,
        end_chunk: u8,
        total_chunks: u8,
        chunk_size: u16,
        next_at: Instant,
        pace_ms: u64,
    }

    struct KemFetch {
        peer_pk: PublicKey,
        /// The post-quantum ID the destination's version-2 address commits to: the record must
        /// match it (its Ed25519 signature alone is not enough against a quantum forger).
        want: Option<PqId>,
        dest: Address,
        area: Option<[u8; AREA_ID_LEN]>,
        iface: IfaceId,
        peer: PeerId,
        request_id: [u8; REQUEST_ID_LEN],
        max_chunk: u16,
        buf: [u8; KEM_RECORD_LEN],
        mask: u32,
        total_chunks: u8,
        tx_pending: bool,
        next_retx: Instant,
        tries: u8,
        retry_ms: u64,
        max_tries: u8,
    }

    struct FragReasm {
        iface: IfaceId,
        peer: PeerId,
        rev_label: LinkId,
        hops: u8,
        min_rate: u8,
        path_rate: u8,
        reverse_rate: u8,
        path_mtu: u16,
        dest: [u8; ADDRESS_LEN],
        area: Option<[u8; AREA_ID_LEN]>,
        body: [u8; FRAG_BODY_MAX],
        mask: u32,
        total: u8,
        end: usize,
        started: Instant,
    }

    struct PqInner {
        ek: EncapsulationKey,
        dk: DecapsulationKey,
        dsa_hash: [u8; PQ_ID_LEN],
        pq_id: PqId,
        sig: [u8; SIGNATURE_LEN],
        cache: [Option<KemCacheEntry>; KEM_CACHE_SLOTS],
        replies: [Option<PendingKemReply>; KEM_REPLY_SLOTS],
        fetches: [Option<KemFetch>; KEM_FETCH_SLOTS],
        frag_rx: [Option<FragReasm>; FRAG_RX_SLOTS],
    }

    impl core::fmt::Debug for PqInner {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("PqState")
                .field("cached_keys", &self.cache.iter().flatten().count())
                .finish_non_exhaustive()
        }
    }

    #[cfg(feature = "alloc")]
    type InnerBox = alloc::boxed::Box<PqInner>;
    #[cfg(not(feature = "alloc"))]
    type InnerBox = PqInner;

    /// The state once the node has an identity; all-zero before ([`PqState::empty`]), so a
    /// `static` node stays in `.bss` (`NodeSlot`).
    #[derive(Debug)]
    struct Inner(crate::zero_opt::ZeroOpt<InnerBox>);

    impl core::ops::Deref for Inner {
        type Target = PqInner;
        fn deref(&self) -> &PqInner {
            match &self.0 {
                crate::zero_opt::ZeroOpt::Some(i) => i,
                crate::zero_opt::ZeroOpt::None => panic!("node initialized"),
            }
        }
    }

    impl core::ops::DerefMut for Inner {
        fn deref_mut(&mut self) -> &mut PqInner {
            match &mut self.0 {
                crate::zero_opt::ZeroOpt::Some(i) => i,
                crate::zero_opt::ZeroOpt::None => panic!("node initialized"),
            }
        }
    }

    #[derive(Debug)]
    pub(in crate::node) struct PqState {
        inner: Inner,
    }

    impl PqState {
        /// No keys yet: [`Self::new`] replaces it once the node has an identity.
        pub(in crate::node) const fn empty() -> Self {
            PqState {
                inner: Inner(crate::zero_opt::ZeroOpt::None),
            }
        }

        pub(in crate::node) fn new(identity: &Identity) -> Self {
            let (ek, dk) = identity.ml_kem_keypair();
            let dsa_hash = identity.dsa_hash();
            let sig = identity.sign_kem_record(&ek, &dsa_hash);
            let pq_id = PqId::of(ek.as_bytes(), &dsa_hash);
            let inner = PqInner {
                ek,
                dk,
                dsa_hash,
                pq_id,
                sig,
                cache: [const { None }; KEM_CACHE_SLOTS],
                replies: [None; KEM_REPLY_SLOTS],
                fetches: [const { None }; KEM_FETCH_SLOTS],
                frag_rx: [const { None }; FRAG_RX_SLOTS],
            };
            #[cfg(feature = "alloc")]
            let inner = alloc::boxed::Box::new(inner);
            PqState {
                inner: Inner(crate::zero_opt::ZeroOpt::Some(inner)),
            }
        }

        pub(in crate::node) fn local_kem(&self) -> (&EncapsulationKey, &DecapsulationKey) {
            (&self.inner.ek, &self.inner.dk)
        }

        /// This identity's post-quantum ID and the ML-DSA key hash it commits to.
        pub(in crate::node) fn local_pq_id(&self) -> (PqId, [u8; PQ_ID_LEN]) {
            (self.inner.pq_id, self.inner.dsa_hash)
        }

        /// The cached key of `pk`; with `want`, only if its record matches that post-quantum ID.
        pub(in crate::node) fn cache_get_ref(
            &mut self,
            pk: &PublicKey,
            want: Option<&PqId>,
            now: Instant,
        ) -> Option<&EncapsulationKey> {
            for e in self.inner.cache.iter_mut().flatten() {
                if e.pk == *pk && want.is_none_or(|w| *w == e.pq_id) {
                    e.used = now;
                    return Some(&e.ek);
                }
            }
            None
        }

        pub(in crate::node) fn cache_get(
            &mut self,
            pk: &PublicKey,
            want: Option<&PqId>,
            now: Instant,
        ) -> Option<EncapsulationKey> {
            self.cache_get_ref(pk, want, now).cloned()
        }

        pub(in crate::node) fn cache_put(
            &mut self,
            pk: PublicKey,
            ek: EncapsulationKey,
            pq_id: PqId,
            now: Instant,
        ) {
            for e in self.inner.cache.iter_mut().flatten() {
                if e.pk == pk {
                    e.ek = ek;
                    e.pq_id = pq_id;
                    e.used = now;
                    return;
                }
            }
            let k = self
                .inner
                .cache
                .iter()
                .position(Option::is_none)
                .unwrap_or_else(|| {
                    (0..KEM_CACHE_SLOTS)
                        .min_by_key(|&i| {
                            self.inner.cache[i].as_ref().map_or(Instant(0), |e| e.used)
                        })
                        .unwrap_or(0)
                });
            self.inner.cache[k] = Some(KemCacheEntry {
                pk,
                ek,
                pq_id,
                used: now,
            });
        }

        /// Queues `KemReply` chunk(s) answering a `KemRequest`.
        #[allow(clippy::too_many_arguments)]
        pub(in crate::node) fn queue_reply(
            &mut self,
            now: Instant,
            iface: IfaceId,
            peer: PeerId,
            request_id: [u8; REQUEST_ID_LEN],
            chunk_idx: u8,
            max_chunk: u16,
            pace_ms: u64,
        ) {
            // Ensure chunks <= 32 so total_chunks fits in the 32-bit reassembly mask.
            let min_chunk = (KEM_RECORD_LEN as u16).div_ceil(u16::from(MAX_CHUNKS));
            let chunk_size = max_chunk.clamp(min_chunk.max(64), KEM_RECORD_LEN as u16);
            let total_chunks = (KEM_RECORD_LEN as u16).div_ceil(chunk_size) as u8;
            let (next_chunk, end_chunk) = if chunk_idx == KEM_CHUNK_ALL {
                (0, total_chunks)
            } else if chunk_idx < total_chunks {
                (chunk_idx, chunk_idx + 1)
            } else {
                return;
            };
            let entry = PendingKemReply {
                iface,
                peer,
                request_id,
                next_chunk,
                end_chunk,
                total_chunks,
                chunk_size,
                next_at: now,
                pace_ms,
            };
            if let Some(slot) = self.inner.replies.iter_mut().find(|r| {
                r.is_some_and(|x| x.request_id == request_id && (x.iface, x.peer) == (iface, peer))
            }) {
                *slot = Some(entry);
                return;
            }
            if let Some(slot) = self.inner.replies.iter_mut().find(|r| r.is_none()) {
                *slot = Some(entry);
            }
        }

        /// Writes the next due `KemReply` chunk into `buf`.
        pub(in crate::node) fn poll_reply(
            &mut self,
            now: Instant,
            buf: &mut [u8],
        ) -> Option<(IfaceId, PeerId, usize)> {
            #[cfg(feature = "alloc")]
            let inner: &mut PqInner = &mut self.inner;
            #[cfg(not(feature = "alloc"))]
            let inner: &mut PqInner = &mut self.inner;
            for slot in &mut inner.replies {
                let Some(r) = slot.as_mut() else { continue };
                if r.next_at > now {
                    continue;
                }
                let idx = r.next_chunk;
                let off = usize::from(idx) * usize::from(r.chunk_size);
                let len = usize::from(r.chunk_size).min(KEM_RECORD_LEN.saturating_sub(off));
                if len == 0 || buf.len() < KEM_REPLY_HEADER_LEN + len {
                    *slot = None;
                    continue;
                }
                let mut chunk = [0u8; KEM_RECORD_LEN];
                copy_record_slice(
                    &inner.ek,
                    &inner.dsa_hash,
                    &inner.sig,
                    off,
                    &mut chunk[..len],
                );
                let out_len = KemReply {
                    request_id: &r.request_id,
                    chunk_idx: idx,
                    total_chunks: r.total_chunks,
                    offset: off as u16,
                    data: &chunk[..len],
                }
                .write(buf)
                .ok()?;
                let (iface, peer) = (r.iface, r.peer);
                r.next_chunk += 1;
                if r.next_chunk >= r.end_chunk {
                    *slot = None;
                } else if r.pace_ms > 0 {
                    r.next_at = now.add_ms(r.pace_ms);
                }
                return Some((iface, peer, out_len));
            }
            None
        }

        /// Starts (or joins an in-flight) on-demand KEM key fetch for `peer_pk`.
        #[allow(clippy::too_many_arguments)]
        pub(in crate::node) fn start_fetch(
            &mut self,
            peer_pk: PublicKey,
            want: Option<PqId>,
            dest: Address,
            area: Option<[u8; AREA_ID_LEN]>,
            iface: IfaceId,
            peer: PeerId,
            request_id: [u8; REQUEST_ID_LEN],
            max_chunk: u16,
            now: Instant,
            retry_ms: u64,
            max_tries: u8,
        ) -> bool {
            // Coalesce concurrent fetches for the same peer so a burst of connects sends one
            // `KemRequest` and shares one `KemFetch` slot.
            if let Some(f) = self
                .inner
                .fetches
                .iter_mut()
                .flatten()
                .find(|f| f.peer_pk == peer_pk)
            {
                f.max_tries = f.max_tries.max(max_tries.max(1));
                if f.want.is_none() {
                    f.want = want;
                }
                return true;
            }
            let Some(entry) = self.inner.fetches.iter_mut().find(|f| f.is_none()) else {
                return false;
            };
            *entry = Some(KemFetch {
                peer_pk,
                want,
                dest,
                area,
                iface,
                peer,
                request_id,
                max_chunk,
                buf: [0u8; KEM_RECORD_LEN],
                mask: 0,
                total_chunks: 0,
                tx_pending: true,
                next_retx: now.add_ms(retry_ms),
                tries: 1,
                retry_ms,
                max_tries: max_tries.max(1),
            });
            true
        }

        pub(in crate::node) fn cancel_peer(&mut self, peer_pk: &PublicKey) {
            for f in &mut self.inner.fetches {
                if f.as_ref().is_some_and(|x| x.peer_pk == *peer_pk) {
                    *f = None;
                }
            }
        }

        /// Writes the next pending `KemRequest` into `buf`.
        pub(in crate::node) fn poll_fetch(
            &mut self,
            buf: &mut [u8],
        ) -> Option<(IfaceId, PeerId, usize)> {
            for f in self.inner.fetches.iter_mut().flatten() {
                if !f.tx_pending {
                    continue;
                }
                let chunk_idx = if f.total_chunks == 0 {
                    KEM_CHUNK_ALL
                } else {
                    (0..f.total_chunks)
                        .find(|&c| f.mask & (1u32 << c) == 0)
                        .unwrap_or(KEM_CHUNK_ALL)
                };
                let len = KemRequest {
                    hops: 0,
                    destination: &f.dest.0,
                    area: f.area.as_ref(),
                    request_id: &f.request_id,
                    chunk_idx,
                    max_chunk: f.max_chunk,
                }
                .write(buf)
                .ok()?;
                f.tx_pending = false;
                return Some((f.iface, f.peer, len));
            }
            None
        }

        /// Processes an incoming `KemReply` chunk (or refusal when `total_chunks == 0`).
        pub(in crate::node) fn on_reply(
            &mut self,
            now: Instant,
            iface: IfaceId,
            peer: PeerId,
            reply: &KemReply<'_>,
        ) -> KemReplyOutcome {
            if reply.total_chunks > MAX_CHUNKS {
                return KemReplyOutcome::Pending;
            }
            let Some(k) = self.inner.fetches.iter().position(|f| {
                f.as_ref().is_some_and(|x| {
                    x.request_id == *reply.request_id && (x.iface, x.peer) == (iface, peer)
                })
            }) else {
                return KemReplyOutcome::Pending;
            };
            if reply.total_chunks == 0 {
                let peer_pk = self.inner.fetches[k].take().unwrap().peer_pk;
                return KemReplyOutcome::Refused(peer_pk, RefuseReason::from_u8(reply.chunk_idx));
            }
            let Some(f) = self.inner.fetches[k].as_mut() else {
                return KemReplyOutcome::Pending;
            };
            if f.total_chunks == 0 {
                f.total_chunks = reply.total_chunks;
            } else if f.total_chunks != reply.total_chunks {
                return KemReplyOutcome::Pending;
            }
            let off = usize::from(reply.offset);
            let Some(end) = off.checked_add(reply.data.len()) else {
                return KemReplyOutcome::Pending;
            };
            if end > KEM_RECORD_LEN {
                return KemReplyOutcome::Pending;
            }
            f.buf[off..end].copy_from_slice(reply.data);
            f.mask |= 1u32 << reply.chunk_idx;
            let full_mask = if f.total_chunks == 32 {
                u32::MAX
            } else {
                (1u32 << f.total_chunks) - 1
            };
            if f.mask != full_mask {
                return KemReplyOutcome::Pending;
            }
            let Ok(ek_bytes): Result<[u8; KEM_EK_LEN], _> = f.buf[..KEM_EK_LEN].try_into() else {
                return KemReplyOutcome::Pending;
            };
            let Ok(dsa_hash): Result<[u8; PQ_ID_LEN], _> =
                f.buf[KEM_DSA_HASH_OFF..KEM_DSA_HASH_OFF + PQ_ID_LEN].try_into()
            else {
                return KemReplyOutcome::Pending;
            };
            let Ok(sig): Result<[u8; SIGNATURE_LEN], _> =
                f.buf[KEM_DSA_HASH_OFF + PQ_ID_LEN..].try_into()
            else {
                return KemReplyOutcome::Pending;
            };
            let peer_pk = f.peer_pk;
            let pq_id = PqId::of(&ek_bytes, &dsa_hash);
            if !peer_pk.verify_kem_record(&ek_bytes, &dsa_hash, &sig)
                || f.want.is_some_and(|w| w != pq_id)
            {
                // Bad/tampered record: reset mask and keep waiting for an authentic reply.
                f.mask = 0;
                f.total_chunks = 0;
                return KemReplyOutcome::Pending;
            }
            let Ok(ek) = EncapsulationKey::from_bytes(&ek_bytes) else {
                f.mask = 0;
                f.total_chunks = 0;
                return KemReplyOutcome::Pending;
            };
            self.inner.fetches[k] = None;
            self.cache_put(peer_pk, ek, pq_id, now);
            KemReplyOutcome::Ready(peer_pk)
        }

        /// Ticks active KEM fetch timers; calls `on_timeout(peer_pk)` for any that ran out of
        /// tries.
        pub(in crate::node) fn handle_timeout(
            &mut self,
            now: Instant,
            mut on_timeout: impl FnMut(PublicKey),
        ) {
            for slot in &mut self.inner.fetches {
                let Some(f) = slot.as_mut() else { continue };
                if now < f.next_retx {
                    continue;
                }
                if f.tries >= f.max_tries {
                    let pk = f.peer_pk;
                    *slot = None;
                    on_timeout(pk);
                } else {
                    f.tx_pending = true;
                    f.next_retx = now.add_ms(f.retry_ms << f.tries.min(10));
                    f.tries += 1;
                }
            }
            for r in &mut self.inner.frag_rx {
                if r.as_ref()
                    .is_some_and(|x| now.since_ms(x.started) >= FRAG_TTL_MS)
                {
                    *r = None;
                }
            }
        }

        pub(in crate::node) fn next_timeout(&self) -> Option<Instant> {
            let fetch = self
                .inner
                .fetches
                .iter()
                .flatten()
                .map(|f| f.next_retx)
                .min();
            let reply = self
                .inner
                .replies
                .iter()
                .flatten()
                .filter(|r| r.pace_ms > 0)
                .map(|r| r.next_at)
                .min();
            match (fetch, reply) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }

        /// Reassembles a `HandshakeFrag` at the responder. When all fragments have arrived,
        /// writes the complete `HandshakeInit` into `out_init` and returns its length.
        pub(in crate::node) fn on_frag(
            &mut self,
            now: Instant,
            iface: IfaceId,
            peer: PeerId,
            frag: &HandshakeFrag<'_>,
            out_init: &mut [u8],
        ) -> Option<usize> {
            if frag.frag_total == 0 || frag.frag_total > MAX_CHUNKS {
                return None;
            }
            let rev_label = LinkId::new(frag.reverse_label).ok()?;
            let off = usize::from(frag.offset);
            let end = off.checked_add(frag.chunk.len())?;
            if end > FRAG_BODY_MAX {
                return None;
            }
            let k = self
                .inner
                .frag_rx
                .iter()
                .position(|r| {
                    r.as_ref().is_some_and(|x| {
                        (x.iface, x.peer) == (iface, peer)
                            && x.rev_label == rev_label
                            && x.dest == *frag.destination
                    })
                })
                .unwrap_or_else(|| {
                    let idx = self
                        .inner
                        .frag_rx
                        .iter()
                        .position(|r| {
                            r.as_ref()
                                .is_none_or(|x| now.since_ms(x.started) >= FRAG_TTL_MS)
                        })
                        .unwrap_or_else(|| {
                            (0..FRAG_RX_SLOTS)
                                .min_by_key(|&i| {
                                    self.inner.frag_rx[i]
                                        .as_ref()
                                        .map_or(Instant(0), |x| x.started)
                                })
                                .unwrap_or(0)
                        });
                    self.inner.frag_rx[idx] = Some(FragReasm {
                        iface,
                        peer,
                        rev_label,
                        hops: frag.hops,
                        min_rate: frag.min_rate,
                        path_rate: frag.path_rate,
                        reverse_rate: frag.reverse_rate,
                        path_mtu: frag.path_mtu,
                        dest: *frag.destination,
                        area: frag.area.copied(),
                        body: [0u8; FRAG_BODY_MAX],
                        mask: 0,
                        total: frag.frag_total,
                        end: 0,
                        started: now,
                    });
                    idx
                });
            let r = self.inner.frag_rx[k].as_mut()?;
            if r.total != frag.frag_total {
                return None;
            }
            r.body[off..end].copy_from_slice(frag.chunk);
            r.end = r.end.max(end);
            r.mask |= 1u32 << frag.frag_idx;
            // Track the tightest path rate/MTU observed across fragments.
            r.path_rate = r.path_rate.min(frag.path_rate);
            r.reverse_rate = r.reverse_rate.min(frag.reverse_rate);
            r.path_mtu = r.path_mtu.min(frag.path_mtu);
            let full_mask = if r.total == 32 {
                u32::MAX
            } else {
                (1u32 << r.total) - 1
            };
            if r.mask != full_mask {
                return None;
            }
            let r = self.inner.frag_rx[k].take()?;
            let hl = write_handshake_init_header_area(
                out_init,
                r.hops,
                r.min_rate,
                [r.path_rate, r.reverse_rate],
                r.path_mtu,
                &r.dest,
                r.area.as_ref(),
                r.rev_label.as_bytes(),
            )
            .ok()?;
            let total_len = hl.checked_add(r.end)?;
            if out_init.len() < total_len {
                return None;
            }
            out_init[hl..total_len].copy_from_slice(&r.body[..r.end]);
            Some(total_len)
        }
    }
    /// Copies `record[off..off + dst.len()]` of the record `ek ‖ dsa_hash ‖ sig`.
    fn copy_record_slice(
        ek: &EncapsulationKey,
        dsa_hash: &[u8; PQ_ID_LEN],
        sig: &[u8; SIGNATURE_LEN],
        off: usize,
        dst: &mut [u8],
    ) {
        let parts: [&[u8]; 3] = [ek.as_bytes(), dsa_hash, sig];
        let mut at = 0;
        let mut written = 0;
        for part in parts {
            let end = at + part.len();
            let from = (off + written).max(at);
            if from < end && written < dst.len() {
                let n = (end - from).min(dst.len() - written);
                dst[written..written + n].copy_from_slice(&part[from - at..from - at + n]);
                written += n;
            }
            at = end;
        }
    }
}

#[cfg(feature = "pq")]
pub(super) use enabled::{KemReplyOutcome, PqState};
