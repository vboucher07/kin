//! Signed inter-area path segments and transit policies (docs/milestone-5.5.md §9,
//! SCION-like source routing).
//!
//! Each area owner signs the transit hops it offers with its Ed25519 area key (`AreaCert::area_key`),
//! binding its [`TransitPolicy`], advertised `cost`, `expires`, adjacent locations (`prev_location`,
//! `next_location`), and the BLAKE2s hash of the preceding hop's signature (so hops cannot be
//! spliced, reordered, deleted, or modified after signing).
//!
//! Senders select the cheapest verified, policy-compliant [`PathSegment`] and wrap their
//! `HandshakeInit` inside a [`CONTROL_HOP`](crate::wire::packet::CONTROL_HOP) kind-5
//! ([`KIND_SOURCE_PATH`]) envelope:
//! ```text
//! [0x37][5][cursor u8][src_loc 8][dst_loc 8][seg_len u16 LE][PathSegment bytes][HandshakeInit]
//! ```
//! Each transit area in the segment verifies the segment, checks that its hop's `area_key` matches
//! its own area key and that its policy allows `(src_loc, dst_loc)`, advances `cursor`, and
//! forwards toward the next hop in the segment. The final hop unwraps the inner `HandshakeInit`
//! and forwards it normally; labels switch on the exact sender-chosen path for the life of the
//! session.

use kin_crypto::blake2s::Blake2s;

use crate::area::{AreaId, Location};
use crate::identity::{Identity, PublicKey};
use crate::wire::packet::{AREA_ID_LEN, CONTROL_HOP, KEY_LEN, PacketType, SIGNATURE_LEN, TypeByte};

/// Domain separator for signed path hops.
const HOP_DOMAIN: &[u8] = b"kin/path-hop";
/// Domain separator for chaining hop signatures into the next hop.
const CHAIN_DOMAIN: &[u8] = b"kin/path-chain";

/// [`CONTROL_HOP`] kind for a source-routed initiation carrying a signed [`PathSegment`].
pub const KIND_SOURCE_PATH: u8 = 5;
/// Fixed header before the [`PathSegment`] bytes: `[0x37][5][cursor 1][src 8][dst 8][seg_len 2]`.
pub const SOURCE_PATH_HEADER_LEN: usize = 2 + 1 + AREA_ID_LEN + AREA_ID_LEN + 2;

/// Maximum hops in one [`PathSegment`] (fits comfortably inside a 1 350 B packet with a
/// `HandshakeInit`).
pub const MAX_SEGMENT_HOPS: usize = 6;

/// Encoded length of one [`PathHop`]:
/// `[area_key 32][location 8][prev_loc 8][next_loc 8][policy 1][cost u16 LE][expires u32 LE][sig 64]`.
pub const PATH_HOP_LEN: usize = KEY_LEN + 3 * AREA_ID_LEN + 1 + 2 + 4 + SIGNATURE_LEN;

/// Longest encoded [`PathSegment`]: `[count 1][MAX_SEGMENT_HOPS × PATH_HOP_LEN]`.
pub const MAX_SEGMENT_BYTES: usize = 1 + MAX_SEGMENT_HOPS * PATH_HOP_LEN;

/// Policy bit: any source and destination area may transit this hop.
pub const POLICY_TRANSIT_ANY: u8 = 0b0001;
/// Policy bit: only traffic whose source and destination lie in this hop's region may transit.
pub const POLICY_SAME_REGION: u8 = 0b0010;
/// Policy bit: valley-free customer/provider transit — either source or destination must lie
/// within this hop's prefix (`hop.matches(src) || hop.matches(dst)`).
pub const POLICY_CUSTOMER_ONLY: u8 = 0b0100;
/// Policy bit: stub / origin-only — never transits traffic between two other areas.
pub const POLICY_NO_TRANSIT: u8 = 0b1000;

/// Bitmask of all defined policy bits; any unknown bit is rejected (fail-closed).
const POLICY_KNOWN_MASK: u8 =
    POLICY_TRANSIT_ANY | POLICY_SAME_REGION | POLICY_CUSTOMER_ONLY | POLICY_NO_TRANSIT;

/// Transit policy signed into a [`PathHop`] (and enforced locally by each transit area).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TransitPolicy(pub u8);

impl TransitPolicy {
    /// Any source/destination may transit.
    pub const TRANSIT_ANY: TransitPolicy = TransitPolicy(POLICY_TRANSIT_ANY);
    /// Only intra-region traffic in this hop's region may transit.
    pub const SAME_REGION: TransitPolicy = TransitPolicy(POLICY_SAME_REGION);
    /// Only traffic originating in or destined for a child prefix of this hop may transit.
    pub const CUSTOMER_ONLY: TransitPolicy = TransitPolicy(POLICY_CUSTOMER_ONLY);
    /// Never transits traffic between other areas (origin/destination only).
    pub const NO_TRANSIT: TransitPolicy = TransitPolicy(POLICY_NO_TRANSIT);

    /// Whether `self` uses only known policy bits and has at least one rule set.
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && (self.0 & !POLICY_KNOWN_MASK) == 0
    }

    /// Whether this policy permits traffic from `src` to `dst` at `hop`.
    /// When `is_transit` is `false` (this hop is `src` or `dst` itself), valid policies always
    /// permit originating/terminating own traffic. Unknown or zero flags fail closed.
    pub const fn allows(
        self,
        hop: Location,
        src: Location,
        dst: Location,
        is_transit: bool,
    ) -> bool {
        if !self.is_valid() {
            return false;
        }
        if !is_transit {
            return true;
        }
        if self.0 & POLICY_NO_TRANSIT != 0 {
            return false;
        }
        if self.0 & POLICY_CUSTOMER_ONLY != 0 && !(hop.matches(src) || hop.matches(dst)) {
            return false;
        }
        if self.0 & POLICY_SAME_REGION != 0
            && !(src.region == hop.region && dst.region == hop.region)
        {
            return false;
        }
        if self.0 & (POLICY_TRANSIT_ANY | POLICY_CUSTOMER_ONLY | POLICY_SAME_REGION) == 0 {
            return false;
        }
        true
    }
}

fn chain_hash(prev_sig: Option<&[u8; SIGNATURE_LEN]>) -> [u8; 32] {
    let Some(sig) = prev_sig else {
        return [0u8; 32];
    };
    let mut h = Blake2s::new(32);
    h.update(CHAIN_DOMAIN);
    h.update(sig);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

fn encode_opt_loc(loc: Option<Location>) -> [u8; AREA_ID_LEN] {
    match loc {
        Some(l) => l.to_area_id().0,
        None => [0u8; AREA_ID_LEN],
    }
}

fn decode_opt_loc(raw: [u8; AREA_ID_LEN]) -> Option<Option<Location>> {
    if raw == [0u8; AREA_ID_LEN] {
        return Some(None);
    }
    Location::from_area_id(&AreaId(raw)).map(Some)
}

/// One signed hop offered by an area owner in a [`PathSegment`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathHop {
    /// Area owner's Ed25519 public key (`AreaCert::area_key`).
    pub area_key: PublicKey,
    /// This hop's hierarchical location (`R`, `R.P`, or `R.P.A`).
    pub location: Location,
    /// Expected preceding hop location (`None` for the first hop of a segment).
    pub prev_location: Option<Location>,
    /// Expected next hop location (`None` for the last hop of a segment).
    pub next_location: Option<Location>,
    /// Transit policy enforced by this area.
    pub policy: TransitPolicy,
    /// Advertised transit cost of this hop (sender minimizes total cost).
    pub cost: u16,
    /// Unix time in seconds after which this hop is expired.
    pub expires: u32,
    /// Ed25519 signature by `area_key` over all fields above plus the previous hop's chain hash.
    pub signature: [u8; SIGNATURE_LEN],
}

impl PathHop {
    fn signed_message(
        &self,
        prev_sig: Option<&[u8; SIGNATURE_LEN]>,
    ) -> [u8; HOP_DOMAIN.len() + KEY_LEN + 3 * AREA_ID_LEN + 1 + 2 + 4 + 32] {
        let mut m = [0u8; HOP_DOMAIN.len() + KEY_LEN + 3 * AREA_ID_LEN + 1 + 2 + 4 + 32];
        let mut o = 0;
        m[o..o + HOP_DOMAIN.len()].copy_from_slice(HOP_DOMAIN);
        o += HOP_DOMAIN.len();
        m[o..o + KEY_LEN].copy_from_slice(&self.area_key.0);
        o += KEY_LEN;
        m[o..o + AREA_ID_LEN].copy_from_slice(&self.location.to_area_id().0);
        o += AREA_ID_LEN;
        m[o..o + AREA_ID_LEN].copy_from_slice(&encode_opt_loc(self.prev_location));
        o += AREA_ID_LEN;
        m[o..o + AREA_ID_LEN].copy_from_slice(&encode_opt_loc(self.next_location));
        o += AREA_ID_LEN;
        m[o] = self.policy.0;
        o += 1;
        m[o..o + 2].copy_from_slice(&self.cost.to_le_bytes());
        o += 2;
        m[o..o + 4].copy_from_slice(&self.expires.to_le_bytes());
        o += 4;
        m[o..o + 32].copy_from_slice(&chain_hash(prev_sig));
        m
    }

    /// Signs a hop using `area_key`, chained to `prev_sig` (`None` for the first hop).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        area_key: &Identity,
        location: Location,
        prev_location: Option<Location>,
        next_location: Option<Location>,
        policy: TransitPolicy,
        cost: u16,
        expires: u32,
        prev_sig: Option<&[u8; SIGNATURE_LEN]>,
    ) -> PathHop {
        let mut h = PathHop {
            area_key: area_key.public_key(),
            location,
            prev_location,
            next_location,
            policy,
            cost,
            expires,
            signature: [0u8; SIGNATURE_LEN],
        };
        h.signature = area_key.sign(&h.signed_message(prev_sig));
        h
    }

    /// Verifies this hop's signature, policy validity, and expiry against `unix_s`.
    pub fn verify(&self, prev_sig: Option<&[u8; SIGNATURE_LEN]>, unix_s: Option<u64>) -> bool {
        self.policy.is_valid()
            && unix_s.is_none_or(|t| t < u64::from(self.expires))
            && self
                .area_key
                .verify(&self.signed_message(prev_sig), &self.signature)
    }

    /// Encodes the hop into [`PATH_HOP_LEN`] bytes.
    pub fn to_bytes(&self) -> [u8; PATH_HOP_LEN] {
        let mut b = [0u8; PATH_HOP_LEN];
        let mut o = 0;
        b[o..o + KEY_LEN].copy_from_slice(&self.area_key.0);
        o += KEY_LEN;
        b[o..o + AREA_ID_LEN].copy_from_slice(&self.location.to_area_id().0);
        o += AREA_ID_LEN;
        b[o..o + AREA_ID_LEN].copy_from_slice(&encode_opt_loc(self.prev_location));
        o += AREA_ID_LEN;
        b[o..o + AREA_ID_LEN].copy_from_slice(&encode_opt_loc(self.next_location));
        o += AREA_ID_LEN;
        b[o] = self.policy.0;
        o += 1;
        b[o..o + 2].copy_from_slice(&self.cost.to_le_bytes());
        o += 2;
        b[o..o + 4].copy_from_slice(&self.expires.to_le_bytes());
        o += 4;
        b[o..o + SIGNATURE_LEN].copy_from_slice(&self.signature);
        b
    }

    /// Decodes a hop from the first [`PATH_HOP_LEN`] bytes of `b`.
    pub fn parse(b: &[u8]) -> Option<PathHop> {
        let b = b.get(..PATH_HOP_LEN)?;
        let area_key = PublicKey(b[0..32].try_into().ok()?);
        let loc_raw: [u8; AREA_ID_LEN] = b[32..40].try_into().ok()?;
        let location = Location::from_area_id(&AreaId(loc_raw))?;
        let prev_location = decode_opt_loc(b[40..48].try_into().ok()?)?;
        let next_location = decode_opt_loc(b[48..56].try_into().ok()?)?;
        let policy = TransitPolicy(b[56]);
        if !policy.is_valid() {
            return None;
        }
        let cost = u16::from_le_bytes([b[57], b[58]]);
        let expires = u32::from_le_bytes([b[59], b[60], b[61], b[62]]);
        let signature: [u8; SIGNATURE_LEN] = b[63..PATH_HOP_LEN].try_into().ok()?;
        Some(PathHop {
            area_key,
            location,
            prev_location,
            next_location,
            policy,
            cost,
            expires,
            signature,
        })
    }
}

/// An ordered, cryptographically chained sequence of signed [`PathHop`]s offered by area owners.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathSegment {
    hops: [Option<PathHop>; MAX_SEGMENT_HOPS],
    len: usize,
}

impl PathSegment {
    /// Starts a new 1-hop segment at `location`, optionally naming `next_location`.
    pub fn start(
        area_key: &Identity,
        location: Location,
        next_location: Option<Location>,
        policy: TransitPolicy,
        cost: u16,
        expires: u32,
    ) -> PathSegment {
        let hop = PathHop::sign(
            area_key,
            location,
            None,
            next_location,
            policy,
            cost,
            expires,
            None,
        );
        let mut hops = [None; MAX_SEGMENT_HOPS];
        hops[0] = Some(hop);
        PathSegment { hops, len: 1 }
    }

    /// Extends the segment with the next area's signed hop, chaining to the previous hop's
    /// signature. Returns `None` if the segment is already at [`MAX_SEGMENT_HOPS`] or if the
    /// previous hop did not name `location` as its `next_location`.
    pub fn extend(
        &mut self,
        area_key: &Identity,
        location: Location,
        next_location: Option<Location>,
        policy: TransitPolicy,
        cost: u16,
        expires: u32,
    ) -> Option<()> {
        if self.len == 0 || self.len >= MAX_SEGMENT_HOPS {
            return None;
        }
        let prev = self.hops[self.len - 1]?;
        if prev.next_location != Some(location) {
            return None;
        }
        let hop = PathHop::sign(
            area_key,
            location,
            Some(prev.location),
            next_location,
            policy,
            cost,
            expires,
            Some(&prev.signature),
        );
        self.hops[self.len] = Some(hop);
        self.len += 1;
        Some(())
    }

    /// Number of hops in this segment (`1..=MAX_SEGMENT_HOPS`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the segment has no hops.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the hop at index `i`.
    pub fn hop(&self, i: usize) -> Option<&PathHop> {
        (i < self.len).then(|| self.hops[i].as_ref()).flatten()
    }

    /// First hop in the segment.
    pub fn first(&self) -> Option<&PathHop> {
        self.hop(0)
    }

    /// Last hop in the segment.
    pub fn last(&self) -> Option<&PathHop> {
        self.len.checked_sub(1).and_then(|i| self.hop(i))
    }

    /// Iterates over all hops in order.
    pub fn iter(&self) -> impl Iterator<Item = &PathHop> {
        self.hops[..self.len].iter().flatten()
    }

    /// Sum of advertised hop costs.
    pub fn total_cost(&self) -> u64 {
        self.iter().map(|h| u64::from(h.cost)).sum()
    }

    /// Earliest expiry across all hops in the segment.
    pub fn min_expires(&self) -> u32 {
        self.iter().map(|h| h.expires).min().unwrap_or(0)
    }

    /// Verifies structural integrity, adjacency (`prev_location` / `next_location`), no loops,
    /// expiry at `unix_s`, and every chained Ed25519 hop signature.
    pub fn verify(&self, unix_s: Option<u64>) -> bool {
        self.verify_with_keys(unix_s, |_| None)
    }

    /// Like [`Self::verify`], additionally requiring that whenever `expected_key(loc)` returns
    /// `Some(pk)` (e.g. from verified `kin.area` certificates), `hop.area_key == pk`.
    pub fn verify_with_keys(
        &self,
        unix_s: Option<u64>,
        mut expected_key: impl FnMut(Location) -> Option<PublicKey>,
    ) -> bool {
        if self.len == 0 || self.len > MAX_SEGMENT_HOPS {
            return false;
        }
        let mut prev_sig: Option<[u8; SIGNATURE_LEN]> = None;
        let mut prev_loc: Option<Location> = None;
        for i in 0..self.len {
            let Some(h) = self.hops[i] else {
                return false;
            };
            // Adjacency and chain endpoints.
            if h.prev_location != prev_loc {
                return false;
            }
            if i + 1 == self.len {
                if h.next_location.is_some() {
                    return false;
                }
            } else {
                let Some(next) = self.hops[i + 1] else {
                    return false;
                };
                if h.next_location != Some(next.location) {
                    return false;
                }
            }
            // Loop-free: no location may appear twice in one segment.
            for earlier in self.hops.iter().take(i) {
                if earlier.is_some_and(|e| e.location == h.location) {
                    return false;
                }
            }
            if let Some(expected) = expected_key(h.location)
                && h.area_key != expected
            {
                return false;
            }
            if !h.verify(prev_sig.as_ref(), unix_s) {
                return false;
            }
            prev_sig = Some(h.signature);
            prev_loc = Some(h.location);
        }
        true
    }

    /// Whether every hop in the segment permits traffic from `src` to `dst` under its signed
    /// [`TransitPolicy`]. A hop is considered a transit hop unless it matches (contains) `src`
    /// or `dst` at the segment's endpoints (`i == 0` matching `src`, or `i == len - 1` matching
    /// `dst`).
    pub fn allows_transit(&self, src: Location, dst: Location) -> bool {
        if self.len == 0 {
            return false;
        }
        for i in 0..self.len {
            let Some(h) = self.hops[i] else {
                return false;
            };
            let is_endpoint = (i == 0 && h.location.matches(src))
                || (i + 1 == self.len && h.location.matches(dst));
            if !h.policy.allows(h.location, src, dst, !is_endpoint) {
                return false;
            }
        }
        true
    }

    /// Encoded wire length in bytes (`1 + len * PATH_HOP_LEN`).
    pub const fn encoded_len(&self) -> usize {
        1 + self.len * PATH_HOP_LEN
    }

    /// Writes the segment into `out` and returns bytes written, or `None` if `out` is too small.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        if self.len == 0 || self.len > MAX_SEGMENT_HOPS {
            return None;
        }
        let total = self.encoded_len();
        if out.len() < total {
            return None;
        }
        out[0] = self.len as u8;
        let mut o = 1;
        for hop in self.hops.iter().take(self.len) {
            let h = (*hop)?;
            out[o..o + PATH_HOP_LEN].copy_from_slice(&h.to_bytes());
            o += PATH_HOP_LEN;
        }
        Some(total)
    }

    /// Parses a segment from `b` (requiring exact length, no trailing bytes).
    pub fn parse(b: &[u8]) -> Option<PathSegment> {
        let count = usize::from(*b.first()?);
        if count == 0 || count > MAX_SEGMENT_HOPS {
            return None;
        }
        let expected = 1 + count * PATH_HOP_LEN;
        if b.len() != expected {
            return None;
        }
        let mut hops = [None; MAX_SEGMENT_HOPS];
        let mut o = 1;
        for slot in hops.iter_mut().take(count) {
            *slot = Some(PathHop::parse(&b[o..o + PATH_HOP_LEN])?);
            o += PATH_HOP_LEN;
        }
        Some(PathSegment { hops, len: count })
    }
}

/// Parsed view of a [`KIND_SOURCE_PATH`] envelope wrapping an inner `HandshakeInit`.
#[derive(Clone, Copy, Debug)]
pub struct SourcePathEnvelope<'a> {
    /// Index of the current/next hop in `segment` (`0..segment.len()`).
    pub cursor: usize,
    /// Initiator's hierarchical location.
    pub src: Location,
    /// Destination's hierarchical location.
    pub dst: Location,
    /// Verified/parsed path segment carried by the packet.
    pub segment: PathSegment,
    /// Inner `HandshakeInit` bytes.
    pub inner: &'a [u8],
}

fn hop_type_byte() -> u8 {
    TypeByte {
        packet_type: PacketType::Control,
        flags: CONTROL_HOP,
    }
    .to_byte()
}

/// Writes a [`KIND_SOURCE_PATH`] packet into `out`, returning total length.
pub fn write_source_path(
    cursor: u8,
    src: Location,
    dst: Location,
    seg: &PathSegment,
    inner: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if usize::from(cursor) >= seg.len() || inner.is_empty() {
        return None;
    }
    let seg_len = seg.encoded_len();
    let total = SOURCE_PATH_HEADER_LEN
        .checked_add(seg_len)?
        .checked_add(inner.len())?;
    if out.len() < total {
        return None;
    }
    out[0] = hop_type_byte();
    out[1] = KIND_SOURCE_PATH;
    out[2] = cursor;
    out[3..11].copy_from_slice(&src.to_area_id().0);
    out[11..19].copy_from_slice(&dst.to_area_id().0);
    out[19..21].copy_from_slice(&(seg_len as u16).to_le_bytes());
    let written = seg.write(&mut out[SOURCE_PATH_HEADER_LEN..SOURCE_PATH_HEADER_LEN + seg_len])?;
    debug_assert_eq!(written, seg_len);
    out[SOURCE_PATH_HEADER_LEN + seg_len..total].copy_from_slice(inner);
    Some(total)
}

/// Parses a [`KIND_SOURCE_PATH`] packet from `data`. Does not verify signatures (call
/// [`PathSegment::verify`] / [`PathSegment::verify_with_keys`] and [`PathSegment::allows_transit`]).
pub fn parse_source_path(data: &[u8]) -> Option<SourcePathEnvelope<'_>> {
    if data.len() < SOURCE_PATH_HEADER_LEN + 2 {
        return None;
    }
    if data[0] != hop_type_byte() || data[1] != KIND_SOURCE_PATH {
        return None;
    }
    let cursor = usize::from(data[2]);
    let src = Location::from_area_id(&AreaId(data[3..11].try_into().ok()?))?;
    let dst = Location::from_area_id(&AreaId(data[11..19].try_into().ok()?))?;
    let seg_len = usize::from(u16::from_le_bytes([data[19], data[20]]));
    let seg_end = SOURCE_PATH_HEADER_LEN.checked_add(seg_len)?;
    if seg_end >= data.len() {
        return None;
    }
    let segment = PathSegment::parse(&data[SOURCE_PATH_HEADER_LEN..seg_end])?;
    if cursor >= segment.len() {
        return None;
    }
    let inner = &data[seg_end..];
    Some(SourcePathEnvelope {
        cursor,
        src,
        dst,
        segment,
        inner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: u8) -> Identity {
        Identity::from_seed(&[seed; 32])
    }

    #[test]
    fn segment_chain_sign_verify_and_tamper_resistance() {
        let k1 = id(1);
        let k3 = id(3);
        let k2 = id(2);
        let r1 = Location::region(1).unwrap();
        let r3 = Location::region(3).unwrap();
        let r2 = Location::region(2).unwrap();

        let mut seg = PathSegment::start(&k1, r1, Some(r3), TransitPolicy::TRANSIT_ANY, 10, 5000);
        seg.extend(&k3, r3, Some(r2), TransitPolicy::TRANSIT_ANY, 15, 4000)
            .unwrap();
        seg.extend(&k2, r2, None, TransitPolicy::TRANSIT_ANY, 10, 6000)
            .unwrap();

        assert_eq!(seg.len(), 3);
        assert_eq!(seg.total_cost(), 35);
        assert_eq!(seg.min_expires(), 4000);
        assert!(seg.verify(Some(1000)));
        assert!(!seg.verify(Some(4000))); // hop 1 expired

        // Wire round-trip.
        let mut buf = [0u8; MAX_SEGMENT_BYTES];
        let n = seg.write(&mut buf).unwrap();
        let decoded = PathSegment::parse(&buf[..n]).unwrap();
        assert_eq!(decoded, seg);
        assert!(decoded.verify(Some(1000)));

        // Expected-key verification catches impersonation.
        let rogue = id(99);
        assert!(decoded.verify_with_keys(Some(1000), |loc| match loc {
            l if l == r1 => Some(k1.public_key()),
            l if l == r3 => Some(k3.public_key()),
            l if l == r2 => Some(k2.public_key()),
            _ => None,
        }));
        assert!(!decoded.verify_with_keys(Some(1000), |loc| {
            (loc == r3).then_some(rogue.public_key())
        }));

        // Tampering any byte of the encoded segment breaks parsing or verification.
        for pos in 0..n {
            let mut bad = buf;
            bad[pos] ^= 0x01;
            if let Some(p) = PathSegment::parse(&bad[..n]) {
                assert!(!p.verify(Some(1000)), "tampered byte {pos} verified!");
            }
        }

        // Splicing hop 2 from another segment onto hop 0 fails chain-hash verification.
        let mut alt = PathSegment::start(&k1, r1, Some(r3), TransitPolicy::TRANSIT_ANY, 99, 5000);
        alt.extend(&k3, r3, Some(r2), TransitPolicy::TRANSIT_ANY, 15, 4000)
            .unwrap();
        let mut spliced = seg;
        spliced.hops[0] = alt.hops[0];
        assert!(!spliced.verify(Some(1000)));
    }

    #[test]
    fn transit_policies_enforce_all_rules() {
        let k1 = id(11);
        let k3 = id(13);
        let k2 = id(12);
        let r1 = Location::region(1).unwrap();
        let r3 = Location::region(3).unwrap();
        let r2 = Location::region(2).unwrap();
        let src = Location::area(1, 1, 1).unwrap();
        let dst_r2 = Location::area(2, 1, 1).unwrap();
        let dst_r1 = Location::area(1, 2, 1).unwrap();
        let src_r3 = Location::area(3, 1, 1).unwrap();

        let mk = |p3: TransitPolicy| {
            let mut s = PathSegment::start(&k1, r1, Some(r3), TransitPolicy::TRANSIT_ANY, 1, 9999);
            s.extend(&k3, r3, Some(r2), p3, 1, 9999).unwrap();
            s.extend(&k2, r2, None, TransitPolicy::TRANSIT_ANY, 1, 9999)
                .unwrap();
            s
        };

        // TRANSIT_ANY allows cross-region transit through r3.
        assert!(mk(TransitPolicy::TRANSIT_ANY).allows_transit(src, dst_r2));
        // NO_TRANSIT forbids r3 from transiting r1 -> r2.
        assert!(!mk(TransitPolicy::NO_TRANSIT).allows_transit(src, dst_r2));
        // SAME_REGION forbids r3 (region 3) from transiting r1 -> r2 or r1 -> r1.
        assert!(!mk(TransitPolicy::SAME_REGION).allows_transit(src, dst_r2));
        assert!(!mk(TransitPolicy::SAME_REGION).allows_transit(src, dst_r1));
        // CUSTOMER_ONLY forbids valley transit (neither src nor dst in r3), allows r3 -> r2.
        assert!(!mk(TransitPolicy::CUSTOMER_ONLY).allows_transit(src, dst_r2));
        assert!(mk(TransitPolicy::CUSTOMER_ONLY).allows_transit(src_r3, dst_r2));
        // Unknown or zero policy bits fail closed.
        assert!(!TransitPolicy(0).allows(r3, src, dst_r2, true));
        assert!(!TransitPolicy(0x80).allows(r3, src, dst_r2, true));
    }

    #[test]
    fn source_path_envelope_round_trip() {
        let k1 = id(21);
        let k2 = id(22);
        let r1 = Location::region(1).unwrap();
        let r2 = Location::region(2).unwrap();
        let src = Location::area(1, 1, 1).unwrap();
        let dst = Location::area(2, 1, 1).unwrap();
        let mut seg = PathSegment::start(&k1, r1, Some(r2), TransitPolicy::TRANSIT_ANY, 5, 9999);
        seg.extend(&k2, r2, None, TransitPolicy::TRANSIT_ANY, 5, 9999)
            .unwrap();

        let inner = [0x01u8; 154];
        let mut buf = [0u8; 1350];
        let n = write_source_path(0, src, dst, &seg, &inner, &mut buf).unwrap();
        assert!(n < 500, "unexpected envelope size {n}");
        let env = parse_source_path(&buf[..n]).unwrap();
        assert_eq!(env.cursor, 0);
        assert_eq!(env.src, src);
        assert_eq!(env.dst, dst);
        assert_eq!(env.segment, seg);
        assert_eq!(env.inner, &inner);
        assert!(parse_source_path(&buf[..n - 1]).is_some()); // shorter inner still parses
        assert!(parse_source_path(&buf[..SOURCE_PATH_HEADER_LEN]).is_none());
    }
}
