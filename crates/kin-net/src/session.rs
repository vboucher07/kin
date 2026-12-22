//! An established session: transport keys, packet numbers, the replay window, and
//! sealing/opening data packets.
//!
//! ```text
//! [type byte][link ID: L][packet number: 1–4][ciphertext ...][tag: 16]
//! ```
//!
//! - Outgoing packets carry the **peer's** link ID (the peer chose it, so it knows how to parse
//!   it); incoming packets carry **ours**.
//! - Each direction has its own 64-bit packet-number counter, which is also the AEAD nonce
//!   ([`noise_nonce`]), so a key never sees the same nonce twice. Sending stops at 2^62 (the
//!   limit of packet-number reconstruction), long after a rekey should have happened.
//! - The associated data is the clear-text header *as the endpoints see it*: with the
//!   receiver's link ID in it, whatever label is on the wire. Through relays the wire carries a
//!   per-hop label instead, which the last relay rewrites back to the
//!   receiver's link ID, so receiving is unchanged; the sender builds the associated data
//!   separately when its [send label](Session::set_send_label) differs from the peer's link ID.
//!   On a direct path the two are the same bytes and nothing extra happens.
//! - Replays are caught by a sliding bitmap ([`ReplayWindow`]). It is checked *before* the
//!   (comparatively expensive) decryption, and only updated *after* the tag verifies, so forged
//!   packets can't move the window.
//! - Key phase: always 0 in M1, and packets with key phase 1 are rejected.
//!   TODO(rekey): QUIC-style key update (flip the phase, derive next keys from the current
//!   ones, keep the old receive key around briefly).

use crate::noise::{HandshakeResult, Suite};
use crate::wire::packet::{
    DataPacket, MAX_LINK_ID_LEN, MIN_LINK_ID_LEN, TAG_LEN, data_header_len, decode_packet_number,
    packet_number_len, write_data_header,
};
use kin_crypto::aead::{noise_nonce, open_in_place, seal_in_place};
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
use kin_crypto::aes_gcm::{Aes256Gcm, OpenPacket};
// The batched seal and open paths (alloc builds with the hardware AES backend).
#[cfg(all(
    feature = "alloc",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
use kin_crypto::aes_gcm::{OpenIntoPacket, SealPacket};
use kin_crypto::util::{ct_eq, zeroize};

/// Packet numbers must stay below this (RFC 9000's bound, which the reconstruction relies on).
pub const MAX_PACKET_NUMBER: u64 = 1 << 62;

/// Window size used on PCs: 32 × 64 = 2048 packets.
pub const STD_WINDOW_WORDS: usize = 32;
/// Window size used on MCUs: 1 × 64 = 64 packets.
pub const MCU_WINDOW_WORDS: usize = 1;

/// A session with the PC-sized replay window (2048 packets).
pub type StdSession = Session<STD_WINDOW_WORDS>;
/// A session with the MCU-sized replay window (64 packets).
pub type McuSession = Session<MCU_WINDOW_WORDS>;

/// Why sealing or opening a data packet failed. For received packets, the node drops the
/// packet silently in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The packet doesn't parse, or a link ID / packet-number argument is invalid.
    Wire(crate::wire::Error),
    /// The output buffer is too small.
    BufferTooSmall,
    /// The packet is addressed to another link ID.
    WrongLinkId,
    /// The key-phase bit is set; M1 never rekeys.
    UnsupportedKeyPhase,
    /// This packet number was already received.
    Duplicate,
    /// The packet number is older than the replay window can track.
    TooOld,
    /// The AEAD tag didn't verify.
    Decrypt,
    /// The send counter reached 2^62: the session must be replaced.
    PacketNumberExhausted,
    /// The handshake negotiated a cipher suite this build does not support (e.g. AES-256-GCM on
    /// an MCU target).
    UnsupportedSuite,
}

/// How many bytes of `pn` to send: RFC 9000's rule with 8 × its window, so it covers 16 × the
/// unacknowledged packets instead of 2 ×. The receiver decodes against the *largest it has
/// received*, which under per-packet jitter runs far ahead of a late packet: how far depends on
/// the jitter, not on the packets in flight. With 0–20 ms of jitter on a path whose fastest
/// round trip is under 1 ms, ~70 packets were in flight while late ones trailed by 400; a
/// mis-decoded number fails authentication and the packet is lost for good (6 % of packets at
/// 4 × the unacked packets). 1 byte now
/// covers up to 16 unacknowledged packets (a sensor with a few in flight keeps it), 2 bytes up
/// to 4096, more than the sent ring holds.
///
/// `max_unacked` is the most packets the session has had unacknowledged: the window covers at
/// least that many. Under reordering the largest acknowledged packet is often one that
/// overtook older ones, so right after its ACK few packets look unacknowledged and the next
/// packet would get 1 byte, though as many packets as before are sent behind it within the
/// jitter: with 0–10 ms of jitter at 30 MB/s that was ~300 packets, past 1 byte's ±128, and
/// ~0.1 % of the packets failed to decode (and were lost for good).
fn pn_len(
    pn: u64,
    largest_acked: Option<u64>,
    max_unacked: u64,
) -> Result<usize, crate::wire::Error> {
    match largest_acked {
        Some(a) if pn > a => {
            let span = (pn - a).max(max_unacked);
            packet_number_len(a.saturating_add(8 * span), Some(a))
        }
        Some(_) => packet_number_len(pn, largest_acked),
        None => packet_number_len(pn.saturating_mul(8).saturating_add(1), None),
    }
}

impl From<crate::wire::Error> for Error {
    fn from(e: crate::wire::Error) -> Self {
        Error::Wire(e)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Wire(e) => write!(f, "data packet: {e}"),
            Error::BufferTooSmall => f.write_str("output buffer too small"),
            Error::WrongLinkId => f.write_str("packet for another link ID"),
            Error::UnsupportedKeyPhase => f.write_str("key phase 1 is not supported"),
            Error::Duplicate => f.write_str("duplicate packet"),
            Error::TooOld => f.write_str("packet older than the replay window"),
            Error::Decrypt => f.write_str("decryption failed"),
            Error::PacketNumberExhausted => f.write_str("packet numbers exhausted"),
            Error::UnsupportedSuite => f.write_str("unsupported cipher suite"),
        }
    }
}

/// A link ID: 1–8 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkId {
    bytes: [u8; MAX_LINK_ID_LEN],
    len: u8,
}

impl LinkId {
    /// Wraps `id`. Errors: [`crate::wire::Error::InvalidLinkIdLen`] unless it is 1–8 bytes.
    pub fn new(id: &[u8]) -> Result<Self, crate::wire::Error> {
        if !(MIN_LINK_ID_LEN..=MAX_LINK_ID_LEN).contains(&id.len()) {
            return Err(crate::wire::Error::InvalidLinkIdLen);
        }
        let mut bytes = [0u8; MAX_LINK_ID_LEN];
        bytes[..id.len()].copy_from_slice(id);
        Ok(LinkId {
            bytes,
            len: id.len() as u8,
        })
    }

    /// The ID bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl core::fmt::Debug for LinkId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LinkId(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Sliding anti-replay window over the last `64 × WORDS` packet numbers.
///
/// RFC 6479 style: the bitmap is a ring indexed by `pn mod (64 × WORDS)`, so advancing the
/// window never shifts it; it only clears the bits of the newly covered packet numbers (whole
/// words at a time where possible, so at most `WORDS` + 2 word writes per update). Every
/// number in `(largest - 64 × WORDS, largest]` maps to a distinct bit, so the full bitmap
/// size is usable.
#[derive(Clone, Debug)]
pub struct ReplayWindow<const WORDS: usize> {
    bits: [u64; WORDS],
    /// Largest packet number accepted so far.
    largest: Option<u64>,
}

impl<const WORDS: usize> Default for ReplayWindow<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> ReplayWindow<WORDS> {
    /// Number of packet numbers the window tracks.
    pub const SIZE: u64 = 64 * WORDS as u64;

    /// An empty window.
    pub const fn new() -> Self {
        const { assert!(WORDS > 0, "replay window needs at least one word") };
        ReplayWindow {
            bits: [0; WORDS],
            largest: None,
        }
    }

    /// Largest packet number accepted so far.
    pub fn largest(&self) -> Option<u64> {
        self.largest
    }

    fn slot(pn: u64) -> (usize, u64) {
        let idx = pn % Self::SIZE;
        ((idx / 64) as usize, 1u64 << (idx % 64))
    }

    /// Checks `pn` without changing anything.
    pub fn check(&self, pn: u64) -> Result<(), Error> {
        let Some(largest) = self.largest else {
            return Ok(());
        };
        if pn > largest {
            return Ok(());
        }
        if largest - pn >= Self::SIZE {
            return Err(Error::TooOld);
        }
        let (w, m) = Self::slot(pn);
        if self.bits[w] & m != 0 {
            Err(Error::Duplicate)
        } else {
            Ok(())
        }
    }

    /// Records `pn` as received. Call only after [`Self::check`] passed and the packet
    /// authenticated.
    pub fn mark(&mut self, pn: u64) {
        let start = match self.largest {
            None => {
                self.bits = [0; WORDS];
                Some(0)
            }
            Some(l) if pn > l => Some(l + 1),
            Some(_) => None,
        };
        if let Some(start) = start {
            // Clear the bits of start..=pn (only the last SIZE of them matter).
            let count = pn - start + 1;
            if count >= Self::SIZE {
                self.bits = [0; WORDS];
            } else {
                let mut p = start;
                let mut left = count;
                while left > 0 {
                    let idx = p % Self::SIZE;
                    let bit = idx % 64;
                    let n = (64 - bit).min(left);
                    let mask = if n == 64 {
                        !0
                    } else {
                        ((1u64 << n) - 1) << bit
                    };
                    self.bits[(idx / 64) as usize] &= !mask;
                    p += n;
                    left -= n;
                }
            }
            self.largest = Some(pn);
        }
        let (w, m) = Self::slot(pn);
        self.bits[w] |= m;
    }
}

/// Per-session data-packet AEAD state.
///
/// On MCU targets (everything other than `x86_64` and little-endian `aarch64`), only ChaCha20-
/// Poly1305 exists so `kin_crypto::aes_gcm` is never pulled in and session RAM does not grow.
/// On `x86_64` / `aarch64` with `alloc`, the expanded AES-256-GCM key pair is boxed so ChaCha
/// sessions stay small and stack frames stay small.
#[allow(clippy::large_enum_variant)]
enum DataKeys {
    ChaCha {
        send: [u8; 32],
        recv: [u8; 32],
    },
    #[cfg(all(
        feature = "alloc",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    AesGcm(alloc::sync::Arc<(Aes256Gcm, Aes256Gcm)>),
    #[cfg(all(
        not(feature = "alloc"),
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    AesGcm {
        send: Aes256Gcm,
        recv: Aes256Gcm,
    },
}

/// The encryption of one data packet, left for later by [`Session::seal_later`]: the
/// session's send key (shared), the packet number and the associated data.
#[cfg(feature = "alloc")]
pub struct SealJob {
    key: SealKey,
    pn: u64,
    aad: [u8; 1 + MAX_LINK_ID_LEN + 4],
    aad_len: u8,
    header_len: u16,
    payload_len: u16,
}

#[cfg(feature = "alloc")]
enum SealKey {
    ChaCha([u8; 32]),
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    Aes(alloc::sync::Arc<(Aes256Gcm, Aes256Gcm)>),
}

#[cfg(feature = "alloc")]
impl SealJob {
    /// Encrypts the packet `Session::seal_later` returned (exactly its `len` bytes) in place
    /// and writes the tag. Panics if `packet` is shorter than that.
    pub fn seal(&self, packet: &mut [u8]) {
        let (h, p) = (usize::from(self.header_len), usize::from(self.payload_len));
        let (body, tag_out) = packet[h..h + p + TAG_LEN].split_at_mut(p);
        let aad = &self.aad[..usize::from(self.aad_len)];
        let nonce = noise_nonce(self.pn);
        let tag = match &self.key {
            SealKey::ChaCha(k) => seal_in_place(k, &nonce, aad, body),
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            SealKey::Aes(pair) => pair.0.seal_in_place(&nonce, aad, body),
        };
        tag_out.copy_from_slice(&tag);
    }

    /// Encrypts a list of `(offset, len, SealJob)` packets inside `buf`. Contiguous runs sharing
    /// the same AES-256-GCM key with ascending non-overlapping offsets are sealed in one batched
    /// AEAD call without heap allocation; all other entries fall back to [`Self::seal`].
    pub fn seal_spans(buf: &mut [u8], items: &[(usize, usize, SealJob)]) {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        {
            const CHUNK: usize = 32;
            let mut i = 0;
            while i < items.len() {
                if let SealKey::Aes(pair) = &items[i].2.key {
                    // Find a contiguous run with the same AES key and ascending non-overlapping
                    // spans in `buf` (up to CHUNK packets).
                    let mut end = i + 1;
                    let mut prev_end = items[i].0 + items[i].1;
                    while end < items.len() && end - i < CHUNK {
                        let (off, len, ref job) = items[end];
                        let same = matches!(&job.key, SealKey::Aes(p) if alloc::sync::Arc::ptr_eq(pair, p));
                        if !same || off < prev_end {
                            break;
                        }
                        prev_end = off + len;
                        end += 1;
                    }
                    let run = &items[i..end];
                    if run.len() >= 2 {
                        let mut rest: &mut [u8] = buf;
                        let mut base = 0usize;
                        let mut pkts: [SealPacket<'_>; CHUNK] =
                            core::array::from_fn(|_| SealPacket {
                                nonce: [0; 12],
                                aad: &[],
                                buf: &mut [],
                                tag: [0; TAG_LEN],
                            });
                        let mut tag_outs: [&mut [u8]; CHUNK] =
                            core::array::from_fn(|_| &mut [][..]);
                        for (slot, &(off, len, ref job)) in run.iter().enumerate() {
                            let (_, after_skip) = rest.split_at_mut(off - base);
                            let (pkt, tail) = after_skip.split_at_mut(len);
                            rest = tail;
                            base = off + len;
                            let h = usize::from(job.header_len);
                            let p = usize::from(job.payload_len);
                            let (body, tag_out) = pkt[h..h + p + TAG_LEN].split_at_mut(p);
                            pkts[slot] = SealPacket {
                                nonce: noise_nonce(job.pn),
                                aad: &job.aad[..usize::from(job.aad_len)],
                                buf: body,
                                tag: [0; TAG_LEN],
                            };
                            tag_outs[slot] = tag_out;
                        }
                        pair.0.seal_batch(&mut pkts[..run.len()]);
                        for (p, tag_out) in pkts[..run.len()]
                            .iter()
                            .zip(tag_outs[..run.len()].iter_mut())
                        {
                            tag_out.copy_from_slice(&p.tag);
                        }
                        i = end;
                        continue;
                    }
                }
                let (off, len, ref job) = items[i];
                job.seal(&mut buf[off..off + len]);
                i += 1;
            }
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        for &(off, len, ref job) in items {
            job.seal(&mut buf[off..off + len]);
        }
    }
}

#[cfg(feature = "alloc")]
impl Drop for SealJob {
    #[allow(irrefutable_let_patterns)] // Only ChaCha on targets without AES.
    fn drop(&mut self) {
        if let SealKey::ChaCha(k) = &mut self.key {
            zeroize(k);
        }
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for SealJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealJob")
            .field("pn", &self.pn)
            .finish_non_exhaustive()
    }
}

/// A session's receive key, shared so another thread can open its packets before the node
/// sees them (`Session::open_share`): the receive thread decrypts
/// while it copies, where the packet is still in its core's cache. Opening is all it does:
/// the node still checks the packet number against the replay window
/// ([`Session::accept_opened`]), which is what decides that a packet counts.
#[cfg(all(feature = "alloc", target_has_atomic = "64"))]
pub struct OpenShare {
    id: u64,
    link: LinkId,
    key: OpenKey,
    /// Largest packet number opened here or by the session, plus one (0: none yet): the
    /// reference for decoding truncated numbers.
    largest: core::sync::atomic::AtomicU64,
}

#[cfg(all(feature = "alloc", target_has_atomic = "64"))]
enum OpenKey {
    ChaCha([u8; 32]),
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    Aes(alloc::sync::Arc<(Aes256Gcm, Aes256Gcm)>),
}

#[cfg(all(feature = "alloc", target_has_atomic = "64"))]
impl OpenShare {
    /// Decrypts the data packet `packet` (as it arrived) into `out`, which must be as long, and
    /// returns its packet number and the identity to hand to [`Session::accept_opened`] with
    /// it. The header and tag are copied and the body decrypted straight into `out`, so each
    /// byte is written once (with VAES; otherwise a copy first). On error `out` holds no
    /// plaintext.
    pub fn open_into(&self, packet: &[u8], out: &mut [u8]) -> Result<(u64, u64), Error> {
        use core::sync::atomic::Ordering;
        if out.len() != packet.len() || packet.len() < TAG_LEN {
            return Err(Error::Decrypt);
        }
        let (pn, h) = {
            let pkt = DataPacket::parse(packet, self.link.as_bytes().len())?;
            if !ct_eq(pkt.link_id, self.link.as_bytes()) {
                return Err(Error::WrongLinkId);
            }
            if pkt.key_phase {
                return Err(Error::UnsupportedKeyPhase);
            }
            let largest = self.largest.load(Ordering::Relaxed).checked_sub(1);
            let pn = decode_packet_number(pkt.truncated_pn, pkt.pn_len, largest)?;
            if pn >= MAX_PACKET_NUMBER {
                return Err(Error::Wire(crate::wire::Error::InvalidPacketNumber));
            }
            (pn, pkt.header_len())
        };
        let ct_end = packet.len() - TAG_LEN;
        let tag: &[u8; TAG_LEN] = packet[ct_end..].try_into().map_err(|_| Error::Decrypt)?;
        let header = &packet[..h];
        let nonce = noise_nonce(pn);
        out[..h].copy_from_slice(header);
        out[ct_end..].copy_from_slice(tag);
        let body = &mut out[h..ct_end];
        let ok = match &self.key {
            OpenKey::ChaCha(k) => {
                body.copy_from_slice(&packet[h..ct_end]);
                open_in_place(k, &nonce, header, body, tag).is_ok()
            }
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            OpenKey::Aes(pair) => pair
                .1
                .open_into(&nonce, header, &packet[h..ct_end], body, tag)
                .is_ok(),
        };
        if !ok {
            zeroize(body);
            return Err(Error::Decrypt);
        }
        self.largest.fetch_max(pn + 1, Ordering::Relaxed);
        Ok((pn, self.id))
    }

    /// Batched version of [`Self::open_into`]: decrypts `packets` into ascending non-overlapping
    /// `(start, len)` spans in `out_buf` (matching each packet's length) and writes per-packet
    /// results into `results`. Uses batched AES-256-GCM when available.
    pub fn open_into_batch(
        &self,
        packets: &[&[u8]],
        out_buf: &mut [u8],
        out_spans: &[(usize, usize)],
        results: &mut [Result<(u64, u64), Error>],
    ) {
        use core::sync::atomic::Ordering;
        let n = packets.len().min(out_spans.len()).min(results.len());
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if n >= 2
            && let OpenKey::Aes(pair) = &self.key
        {
            // Verify spans are ascending, non-overlapping, and match packet lengths.
            let mut monotonic = true;
            let mut prev_end = 0usize;
            for k in 0..n {
                let (start, len) = out_spans[k];
                if start < prev_end || len != packets[k].len() || start + len > out_buf.len() {
                    monotonic = false;
                    break;
                }
                prev_end = start + len;
            }
            if monotonic {
                const SUB: usize = 32;
                let link_len = self.link.as_bytes().len();
                let mut largest = self.largest.load(Ordering::Relaxed).checked_sub(1);
                let mut max_pn: Option<u64> = None;
                let mut idx = 0;
                while idx < n {
                    let sub_end = (idx + SUB).min(n);
                    let mut rest: &mut [u8] = out_buf;
                    let mut base = 0usize;
                    let mut valid_idx: [(usize, u64); SUB] = [(0, 0); SUB];
                    let mut batch: [OpenIntoPacket<'_>; SUB] =
                        core::array::from_fn(|_| OpenIntoPacket {
                            nonce: [0; 12],
                            aad: &[],
                            ct: &[],
                            pt_out: &mut [],
                            tag: [0; TAG_LEN],
                            ok: false,
                        });
                    let mut count = 0usize;
                    for k in idx..sub_end {
                        let (start, len) = out_spans[k];
                        let (_, after_skip) = rest.split_at_mut(start - base);
                        let (out, tail) = after_skip.split_at_mut(len);
                        rest = tail;
                        base = start + len;
                        let packet = packets[k];
                        if packet.len() < TAG_LEN {
                            results[k] = Err(Error::Decrypt);
                            continue;
                        }
                        let parsed = (|| -> Result<(u64, usize), Error> {
                            let pkt = DataPacket::parse(packet, link_len)?;
                            if !ct_eq(pkt.link_id, self.link.as_bytes()) {
                                return Err(Error::WrongLinkId);
                            }
                            if pkt.key_phase {
                                return Err(Error::UnsupportedKeyPhase);
                            }
                            let pn = decode_packet_number(pkt.truncated_pn, pkt.pn_len, largest)?;
                            if pn >= MAX_PACKET_NUMBER {
                                return Err(Error::Wire(crate::wire::Error::InvalidPacketNumber));
                            }
                            Ok((pn, pkt.header_len()))
                        })();
                        let (pn, h) = match parsed {
                            Ok(v) => v,
                            Err(e) => {
                                results[k] = Err(e);
                                continue;
                            }
                        };
                        if largest.is_none_or(|l| pn > l) {
                            largest = Some(pn);
                        }
                        let ct_end = packet.len() - TAG_LEN;
                        let Ok(tag): Result<[u8; TAG_LEN], _> = packet[ct_end..].try_into() else {
                            results[k] = Err(Error::Decrypt);
                            continue;
                        };
                        out[..h].copy_from_slice(&packet[..h]);
                        out[ct_end..].copy_from_slice(&tag);
                        valid_idx[count] = (k, pn);
                        batch[count] = OpenIntoPacket {
                            nonce: noise_nonce(pn),
                            aad: &packet[..h],
                            ct: &packet[h..ct_end],
                            pt_out: &mut out[h..ct_end],
                            tag,
                            ok: false,
                        };
                        count += 1;
                    }
                    if count > 0 {
                        pair.1.open_into_batch(&mut batch[..count]);
                        for (&(k, pn), pkt) in valid_idx[..count].iter().zip(&batch[..count]) {
                            if pkt.ok {
                                max_pn = Some(max_pn.map_or(pn, |m| m.max(pn)));
                                results[k] = Ok((pn, self.id));
                            } else {
                                results[k] = Err(Error::Decrypt);
                            }
                        }
                    }
                    idx = sub_end;
                }
                if let Some(m) = max_pn {
                    self.largest.fetch_max(m + 1, Ordering::Relaxed);
                }
                return;
            }
        }
        for k in 0..n {
            let (start, len) = out_spans[k];
            results[k] = self.open_into(packets[k], &mut out_buf[start..start + len]);
        }
    }

    /// The session's (local) link ID: the one its packets carry.
    pub fn link_id(&self) -> &LinkId {
        &self.link
    }
}

#[cfg(all(feature = "alloc", target_has_atomic = "64"))]
impl Drop for OpenShare {
    #[allow(irrefutable_let_patterns)] // Only ChaCha on targets without AES.
    fn drop(&mut self) {
        if let OpenKey::ChaCha(k) = &mut self.key {
            zeroize(k);
        }
    }
}

#[cfg(all(feature = "alloc", target_has_atomic = "64"))]
impl core::fmt::Debug for OpenShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenShare")
            .field("id", &self.id)
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl Drop for DataKeys {
    fn drop(&mut self) {
        match self {
            DataKeys::ChaCha { send, recv } => {
                zeroize(send);
                zeroize(recv);
            }
            // `Aes256Gcm` wipes its own key material on drop.
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            DataKeys::AesGcm { .. } => {}
        }
    }
}

impl DataKeys {
    fn new(keys: &HandshakeResult) -> Result<Self, Error> {
        match keys.suite {
            Suite::ChaCha20Poly1305
            | Suite::HybridChaCha20Poly1305
            | Suite::HybridAuthChaCha20Poly1305 => Ok(DataKeys::ChaCha {
                send: keys.send_key,
                recv: keys.recv_key,
            }),
            Suite::Aes256Gcm | Suite::HybridAes256Gcm | Suite::HybridAuthAes256Gcm => {
                #[cfg(all(
                    feature = "alloc",
                    any(
                        target_arch = "x86_64",
                        all(target_arch = "aarch64", target_endian = "little")
                    )
                ))]
                {
                    Ok(DataKeys::AesGcm(alloc::sync::Arc::new((
                        Aes256Gcm::new(&keys.send_key),
                        Aes256Gcm::new(&keys.recv_key),
                    ))))
                }
                #[cfg(all(
                    not(feature = "alloc"),
                    any(
                        target_arch = "x86_64",
                        all(target_arch = "aarch64", target_endian = "little")
                    )
                ))]
                {
                    Ok(DataKeys::AesGcm {
                        send: Aes256Gcm::new(&keys.send_key),
                        recv: Aes256Gcm::new(&keys.recv_key),
                    })
                }
                #[cfg(not(any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", target_endian = "little")
                )))]
                {
                    Err(Error::UnsupportedSuite)
                }
            }
        }
    }

    #[inline]
    fn seal_in_place(&self, pn: u64, aad: &[u8], body: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = noise_nonce(pn);
        match self {
            DataKeys::ChaCha { send, .. } => seal_in_place(send, &nonce, aad, body),
            #[cfg(all(
                feature = "alloc",
                any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", target_endian = "little")
                )
            ))]
            DataKeys::AesGcm(pair) => pair.0.seal_in_place(&nonce, aad, body),
            #[cfg(all(
                not(feature = "alloc"),
                any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", target_endian = "little")
                )
            ))]
            DataKeys::AesGcm { send, .. } => send.seal_in_place(&nonce, aad, body),
        }
    }

    #[inline]
    fn open_in_place(
        &self,
        pn: u64,
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Error> {
        let nonce = noise_nonce(pn);
        let res = match self {
            DataKeys::ChaCha { recv, .. } => open_in_place(recv, &nonce, aad, body, tag),
            #[cfg(all(
                feature = "alloc",
                any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", target_endian = "little")
                )
            ))]
            DataKeys::AesGcm(pair) => pair.1.open_in_place(&nonce, aad, body, tag),
            #[cfg(all(
                not(feature = "alloc"),
                any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", target_endian = "little")
                )
            ))]
            DataKeys::AesGcm { recv, .. } => recv.open_in_place(&nonce, aad, body, tag),
        };
        res.map_err(|_| Error::Decrypt)
    }
}

/// An established session after a handshake.
///
/// `WORDS` sets the replay window to `64 × WORDS` packets: [`StdSession`] (2048) on PCs,
/// [`McuSession`] (64) on MCUs. Keys are zeroed on drop.
pub struct Session<const WORDS: usize = STD_WINDOW_WORDS> {
    keys: DataKeys,
    next_pn: u64,
    largest_acked: Option<u64>,
    /// The most packets sent and not yet acknowledged, ever ([`pn_len`]).
    max_unacked: u64,
    window: ReplayWindow<WORDS>,
    local_link_id: LinkId,
    peer_link_id: LinkId,
    /// The label on outgoing packets: `peer_link_id` unless a relay is the next hop.
    send_label: LinkId,
    /// The negotiated cipher suite (includes hybrid PQ flag for suites 1 and 3).
    suite: Suite,
    /// The receive key shared with another thread, once asked for ([`Self::open_share`]).
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    share: Option<alloc::sync::Arc<OpenShare>>,
}

impl<const WORDS: usize> core::fmt::Debug for Session<WORDS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("suite", &self.suite)
            .field("local_link_id", &self.local_link_id)
            .field("peer_link_id", &self.peer_link_id)
            .field("send_label", &self.send_label)
            .field("next_pn", &self.next_pn)
            .field("largest_acked", &self.largest_acked)
            .field("largest_received", &self.window.largest)
            .finish_non_exhaustive()
    }
}

impl<const WORDS: usize> Session<WORDS> {
    /// Starts a session from a finished handshake. `local_link_id` is the ID we chose (peers
    /// put it in packets to us); `peer_link_id` is the one the peer chose.
    pub fn new(
        keys: &HandshakeResult,
        local_link_id: &[u8],
        peer_link_id: &[u8],
    ) -> Result<Self, Error> {
        Ok(Session {
            keys: DataKeys::new(keys)?,
            next_pn: 0,
            largest_acked: None,
            max_unacked: 0,
            window: ReplayWindow::new(),
            local_link_id: LinkId::new(local_link_id)?,
            peer_link_id: LinkId::new(peer_link_id)?,
            send_label: LinkId::new(peer_link_id)?,
            suite: keys.suite,
            #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
            share: None,
        })
    }

    /// The cipher suite negotiated by the handshake for this session.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Sets the label written on outgoing packets (the next hop's label from the handshake's
    /// clear text). The peer's link ID stays in the associated data.
    pub fn set_send_label(&mut self, label: &[u8]) -> Result<(), Error> {
        self.send_label = LinkId::new(label)?;
        Ok(())
    }

    /// The label written on outgoing packets.
    pub fn send_label(&self) -> &LinkId {
        &self.send_label
    }

    /// Our link ID.
    pub fn local_link_id(&self) -> &LinkId {
        &self.local_link_id
    }

    /// The peer's link ID.
    pub fn peer_link_id(&self) -> &LinkId {
        &self.peer_link_id
    }

    /// The packet number the next [`Self::seal`] will use.
    pub fn next_packet_number(&self) -> u64 {
        self.next_pn
    }

    /// Largest packet number received and authenticated so far.
    pub fn largest_received(&self) -> Option<u64> {
        self.window.largest
    }

    /// Tells the session that the peer acknowledged packet `pn`, so later packets can use
    /// shorter truncated packet numbers. Values not above the current one are ignored.
    pub fn on_acked(&mut self, pn: u64) {
        if pn < self.next_pn && self.largest_acked.is_none_or(|a| pn > a) {
            self.largest_acked = Some(pn);
        }
    }

    /// Length of the clear-text header the next [`Self::seal_in_place`] will write.
    pub fn next_header_len(&self) -> Result<usize, Error> {
        let pn_len = pn_len(self.next_pn, self.largest_acked, self.max_unacked)?;
        Ok(data_header_len(self.send_label.as_bytes().len(), pn_len))
    }

    /// Encrypts `payload` (the frames) into a data packet in `out`; returns its length.
    ///
    /// The packet number is the next counter value, truncated to as few bytes as the largest
    /// acknowledged number allows (see [`Self::on_acked`]).
    pub fn seal(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let header_len = self.next_header_len()?;
        let total = header_len + payload.len() + TAG_LEN;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }
        out[header_len..header_len + payload.len()].copy_from_slice(payload);
        self.seal_in_place(out, payload.len())
    }

    /// Like [`Self::seal`], but the payload is already in place at
    /// `buf[next_header_len()..][..payload_len]` (no copy, no second buffer). Writes the header
    /// in front and the tag behind it; returns the packet length.
    pub fn seal_in_place(&mut self, buf: &mut [u8], payload_len: usize) -> Result<usize, Error> {
        let pn = self.next_pn;
        if pn >= MAX_PACKET_NUMBER {
            return Err(Error::PacketNumberExhausted);
        }
        let pn_len = pn_len(pn, self.largest_acked, self.max_unacked)?;
        let label = self.send_label.as_bytes();
        let header_len = data_header_len(label.len(), pn_len);
        let total = header_len + payload_len + TAG_LEN;
        if buf.len() < total {
            return Err(Error::BufferTooSmall);
        }
        // TODO(rekey): key phase is always 0 in M1.
        write_data_header(buf, false, label, pn, pn_len)?;
        let (header, rest) = buf[..total].split_at_mut(header_len);
        let (body, tag_out) = rest.split_at_mut(payload_len);
        let tag = if label == self.peer_link_id.as_bytes() {
            self.keys.seal_in_place(pn, header, body)
        } else {
            // Through a relay: the associated data has the peer's link ID, as it will see it.
            let mut ad = [0u8; 1 + MAX_LINK_ID_LEN + 4];
            let n = write_data_header(&mut ad, false, self.peer_link_id.as_bytes(), pn, pn_len)?;
            self.keys.seal_in_place(pn, &ad[..n], body)
        };
        tag_out.copy_from_slice(&tag);
        self.next_pn = pn + 1;
        self.max_unacked = self
            .max_unacked
            .max(pn - self.largest_acked.map_or(0, |a| a.min(pn)));
        Ok(total)
    }

    /// Like [`Self::seal_in_place`], but leaves the encryption to the returned [`SealJob`]
    /// (for another thread). Writes the header, takes the packet
    /// number and returns the packet length; the body stays plain text and the tag zero
    /// until [`SealJob::seal`] runs on those `len` bytes.
    #[cfg(feature = "alloc")]
    pub fn seal_later(
        &mut self,
        buf: &mut [u8],
        payload_len: usize,
    ) -> Result<(usize, SealJob), Error> {
        let pn = self.next_pn;
        if pn >= MAX_PACKET_NUMBER {
            return Err(Error::PacketNumberExhausted);
        }
        let pn_len = pn_len(pn, self.largest_acked, self.max_unacked)?;
        let label = self.send_label.as_bytes();
        let header_len = data_header_len(label.len(), pn_len);
        let total = header_len + payload_len + TAG_LEN;
        if buf.len() < total {
            return Err(Error::BufferTooSmall);
        }
        write_data_header(buf, false, label, pn, pn_len)?;
        let mut aad = [0u8; 1 + MAX_LINK_ID_LEN + 4];
        let aad_len = if label == self.peer_link_id.as_bytes() {
            aad[..header_len].copy_from_slice(&buf[..header_len]);
            header_len
        } else {
            write_data_header(&mut aad, false, self.peer_link_id.as_bytes(), pn, pn_len)?
        };
        let key = match &self.keys {
            DataKeys::ChaCha { send, .. } => SealKey::ChaCha(*send),
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            DataKeys::AesGcm(pair) => SealKey::Aes(pair.clone()),
        };
        self.next_pn = pn + 1;
        self.max_unacked = self
            .max_unacked
            .max(pn - self.largest_acked.map_or(0, |a| a.min(pn)));
        Ok((
            total,
            SealJob {
                key,
                pn,
                aad,
                aad_len: aad_len as u8,
                header_len: header_len as u16,
                payload_len: payload_len as u16,
            },
        ))
    }

    /// Authenticates and decrypts a data packet addressed to our link ID; writes the frames to
    /// `out_plaintext` and returns `(packet number, plaintext length)`.
    ///
    /// Order: parse, check link ID and key phase, reconstruct the packet number, reject
    /// replays and too-old numbers, decrypt, and only then record the number in the window.
    pub fn open(&mut self, bytes: &[u8], out_plaintext: &mut [u8]) -> Result<(u64, usize), Error> {
        let pkt = DataPacket::parse(bytes, self.local_link_id.as_bytes().len())?;
        if !ct_eq(pkt.link_id, self.local_link_id.as_bytes()) {
            return Err(Error::WrongLinkId);
        }
        if pkt.key_phase {
            return Err(Error::UnsupportedKeyPhase);
        }
        let pn = decode_packet_number(pkt.truncated_pn, pkt.pn_len, self.window.largest)?;
        if pn >= MAX_PACKET_NUMBER {
            return Err(Error::Wire(crate::wire::Error::InvalidPacketNumber));
        }
        self.window.check(pn)?;
        let ct_len = pkt.payload.len() - TAG_LEN;
        let out = out_plaintext
            .get_mut(..ct_len)
            .ok_or(Error::BufferTooSmall)?;
        out.copy_from_slice(&pkt.payload[..ct_len]);
        let tag: &[u8; TAG_LEN] = pkt.payload[ct_len..]
            .try_into()
            .map_err(|_| Error::Decrypt)?;
        self.keys.open_in_place(pn, pkt.header, out, tag)?;
        self.window.mark(pn);
        Ok((pn, ct_len))
    }

    /// Like [`Self::open`], but decrypts in place in `packet`; returns the packet number and
    /// where the plaintext frames are in `packet`. On error `packet` may be partly
    /// overwritten (only after the tag check failed, never with plaintext).
    pub fn open_in_place(
        &mut self,
        packet: &mut [u8],
    ) -> Result<(u64, core::ops::Range<usize>), Error> {
        let (pn, header_len) = {
            let pkt = DataPacket::parse(packet, self.local_link_id.as_bytes().len())?;
            if !ct_eq(pkt.link_id, self.local_link_id.as_bytes()) {
                return Err(Error::WrongLinkId);
            }
            if pkt.key_phase {
                return Err(Error::UnsupportedKeyPhase);
            }
            let pn = decode_packet_number(pkt.truncated_pn, pkt.pn_len, self.window.largest)?;
            if pn >= MAX_PACKET_NUMBER {
                return Err(Error::Wire(crate::wire::Error::InvalidPacketNumber));
            }
            self.window.check(pn)?;
            (pn, pkt.header_len())
        };
        let ct_end = packet.len() - TAG_LEN;
        let (head, tag) = packet.split_at_mut(ct_end);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::Decrypt)?;
        let (header, body) = head.split_at_mut(header_len);
        self.keys.open_in_place(pn, header, body, tag)?;
        self.window.mark(pn);
        #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
        if let Some(sh) = &self.share {
            sh.largest
                .fetch_max(pn + 1, core::sync::atomic::Ordering::Relaxed);
        }
        Ok((pn, header_len..ct_end))
    }

    /// Batched version of [`Self::open_in_place`] over ascending non-overlapping `(start, len)`
    /// spans in `buf`, writing per-packet results into `out`.
    ///
    /// On AES-256-GCM sessions with `spans.len() >= 2`, authenticates and decrypts valid packets
    /// in one batched AEAD call while preserving exact anti-replay semantics (including duplicates
    /// within the same batch).
    pub fn open_batch_in_place(
        &mut self,
        buf: &mut [u8],
        spans: &[(usize, usize)],
        out: &mut [Result<(u64, core::ops::Range<usize>), Error>],
    ) {
        let n = spans.len().min(out.len());
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if n >= 2 {
            let aes_key: Option<&Aes256Gcm> = match &self.keys {
                #[cfg(feature = "alloc")]
                DataKeys::AesGcm(pair) => Some(&pair.1),
                #[cfg(not(feature = "alloc"))]
                DataKeys::AesGcm { recv, .. } => Some(recv),
                DataKeys::ChaCha { .. } => None,
            };
            if let Some(aes) = aes_key {
                let mut monotonic = true;
                let mut prev_end = 0usize;
                for &(start, len) in &spans[..n] {
                    if start < prev_end || start + len > buf.len() {
                        monotonic = false;
                        break;
                    }
                    prev_end = start + len;
                }
                if monotonic {
                    // Process in sub-batches of at most 32 packets (stack-only, no heap needed;
                    // also keeps truncated packet numbers well within 1-byte decode range).
                    const SUB: usize = 32;
                    let link_len = self.local_link_id.as_bytes().len();
                    let mut idx = 0;
                    while idx < n {
                        let sub_end = (idx + SUB).min(n);
                        let sub_n = sub_end - idx;
                        let mut rest: &mut [u8] = buf;
                        let mut base = 0usize;
                        // Pre-validate headers & collect slice splits.
                        let mut meta: [(usize, u64, usize, usize); SUB] = [(0, 0, 0, 0); SUB];
                        let mut meta_n = 0usize;
                        let mut ref_largest = self.window.largest;
                        let mut pkts: [OpenPacket<'_>; SUB] =
                            core::array::from_fn(|_| OpenPacket {
                                nonce: [0; 12],
                                aad: &[],
                                buf: &mut [],
                                tag: [0; TAG_LEN],
                                ok: false,
                            });
                        for local in 0..sub_n {
                            let k = idx + local;
                            let (start, len) = spans[k];
                            let (_, after_skip) = rest.split_at_mut(start - base);
                            let (packet, tail) = after_skip.split_at_mut(len);
                            rest = tail;
                            base = start + len;
                            let parsed = (|| -> Result<(u64, usize), Error> {
                                let pkt = DataPacket::parse(packet, link_len)?;
                                if !ct_eq(pkt.link_id, self.local_link_id.as_bytes()) {
                                    return Err(Error::WrongLinkId);
                                }
                                if pkt.key_phase {
                                    return Err(Error::UnsupportedKeyPhase);
                                }
                                let pn = decode_packet_number(
                                    pkt.truncated_pn,
                                    pkt.pn_len,
                                    ref_largest,
                                )?;
                                if pn >= MAX_PACKET_NUMBER {
                                    return Err(Error::Wire(
                                        crate::wire::Error::InvalidPacketNumber,
                                    ));
                                }
                                self.window.check(pn)?;
                                Ok((pn, pkt.header_len()))
                            })();
                            let (pn, header_len) = match parsed {
                                Ok(v) => v,
                                Err(e) => {
                                    out[k] = Err(e);
                                    continue;
                                }
                            };
                            let ct_end = packet.len() - TAG_LEN;
                            let (head, tag_slice) = packet.split_at_mut(ct_end);
                            let Ok(tag): Result<[u8; TAG_LEN], _> = (&*tag_slice).try_into() else {
                                out[k] = Err(Error::Decrypt);
                                continue;
                            };
                            let (header, body) = head.split_at_mut(header_len);
                            if ref_largest.is_none_or(|l| pn > l) {
                                ref_largest = Some(pn);
                            }
                            meta[meta_n] = (k, pn, header_len, ct_end);
                            pkts[meta_n] = OpenPacket {
                                nonce: noise_nonce(pn),
                                aad: header,
                                buf: body,
                                tag,
                                ok: false,
                            };
                            meta_n += 1;
                        }
                        if meta_n > 0 {
                            aes.open_batch(&mut pkts[..meta_n]);
                            #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
                            let mut max_pn: Option<u64> = None;
                            for (m_i, pkt) in pkts[..meta_n].iter_mut().enumerate() {
                                let (k, pn, header_len, ct_end) = meta[m_i];
                                if !pkt.ok {
                                    out[k] = Err(Error::Decrypt);
                                    continue;
                                }
                                // Re-check replay window sequentially to catch duplicates
                                // inside the same batch.
                                if let Err(e) = self.window.check(pn) {
                                    zeroize(pkt.buf);
                                    out[k] = Err(e);
                                    continue;
                                }
                                self.window.mark(pn);
                                #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
                                {
                                    max_pn = Some(max_pn.map_or(pn, |m| m.max(pn)));
                                }
                                out[k] = Ok((pn, header_len..ct_end));
                            }
                            #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
                            if let (Some(m), Some(sh)) = (max_pn, &self.share) {
                                sh.largest
                                    .fetch_max(m + 1, core::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        idx = sub_end;
                    }
                    return;
                }
            }
        }
        for k in 0..n {
            let (start, len) = spans[k];
            out[k] = self.open_in_place(&mut buf[start..start + len]);
        }
    }

    /// This session's receive key, for another thread to open its packets with
    /// ([`OpenShare::open_into`]); the same one every time.
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    pub fn open_share(&mut self) -> alloc::sync::Arc<OpenShare> {
        use core::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        if let Some(sh) = &self.share {
            return sh.clone();
        }
        let key = match &self.keys {
            DataKeys::ChaCha { recv, .. } => OpenKey::ChaCha(*recv),
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            DataKeys::AesGcm(pair) => OpenKey::Aes(pair.clone()),
        };
        let sh = alloc::sync::Arc::new(OpenShare {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            link: self.local_link_id,
            key,
            largest: AtomicU64::new(self.window.largest.map_or(0, |l| l + 1)),
        });
        self.share = Some(sh.clone());
        sh
    }

    /// Takes a packet [`OpenShare::open_into`] opened (`pn` and `id` as it returned them):
    /// checks it came from this session's share and that the packet number is new, then
    /// records it like [`Self::open_in_place`] would. Returns where the frames are.
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    pub fn accept_opened(
        &mut self,
        packet: &[u8],
        pn: u64,
        id: u64,
    ) -> Result<core::ops::Range<usize>, Error> {
        if self.share.as_ref().is_none_or(|sh| sh.id != id) {
            return Err(Error::Decrypt);
        }
        let pkt = DataPacket::parse(packet, self.local_link_id.as_bytes().len())?;
        if !ct_eq(pkt.link_id, self.local_link_id.as_bytes()) {
            return Err(Error::WrongLinkId);
        }
        self.window.check(pn)?;
        self.window.mark(pn);
        Ok(pkt.header_len()..packet.len() - TAG_LEN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `seal_later` + `SealJob::seal` writes exactly what `seal_in_place` does, for each suite,
    /// directly and through a relay label, and the peer opens it.
    #[cfg(feature = "alloc")]
    #[test]
    fn seal_later_matches_seal_in_place() {
        #[allow(unused_mut)]
        let mut suites = alloc::vec![Suite::ChaCha20Poly1305];
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        suites.push(Suite::Aes256Gcm);
        for suite in suites {
            let keys = |send: u8, recv: u8| HandshakeResult {
                send_key: [send; 32],
                recv_key: [recv; 32],
                handshake_hash: [0; 32],
                path_key: [0; 32],
                suite,
            };
            let mut a = StdSession::new(&keys(1, 2), b"aaaa", b"bbbb").unwrap();
            let mut a2 = StdSession::new(&keys(1, 2), b"aaaa", b"bbbb").unwrap();
            let mut b = StdSession::new(&keys(2, 1), b"bbbb", b"aaaa").unwrap();
            for (k, relay) in [false, false, true, true, false].into_iter().enumerate() {
                if relay {
                    a.set_send_label(b"rrrrrr").unwrap();
                    a2.set_send_label(b"rrrrrr").unwrap();
                } else {
                    a.set_send_label(b"bbbb").unwrap();
                    a2.set_send_label(b"bbbb").unwrap();
                }
                let payload = [k as u8 + 7; 300];
                let h = a.next_header_len().unwrap();
                let mut p1 = [0u8; 400];
                p1[h..h + 300].copy_from_slice(&payload);
                let n1 = a.seal_in_place(&mut p1, 300).unwrap();
                let mut p2 = [0u8; 400];
                p2[h..h + 300].copy_from_slice(&payload);
                let (n2, job) = a2.seal_later(&mut p2, 300).unwrap();
                assert_eq!(n1, n2);
                assert_ne!(p1[..n1], p2[..n2], "not sealed yet");
                job.seal(&mut p2[..n2]);
                assert_eq!(p1[..n1], p2[..n2], "{suite:?} relay={relay}");
                if !relay {
                    let mut out = [0u8; 400];
                    let (_, len) = b.open(&p2[..n2], &mut out).unwrap();
                    assert_eq!(out[..len], payload);
                }
            }
        }
    }

    #[test]
    fn pn_len_covers_sixteen_times_the_unacked_packets() {
        // 1 byte (256 numbers) only up to 16 unacked; RFC 9000 alone would allow 128.
        assert_eq!(pn_len(1016, Some(1000), 0), Ok(1));
        assert_eq!(pn_len(1017, Some(1000), 0), Ok(2));
        assert_eq!(pn_len(1070, Some(1000), 0), Ok(2)); // 70 in flight under jitter
        assert_eq!(pn_len(1000 + 4096, Some(1000), 0), Ok(2));
        assert_eq!(pn_len(1000 + 4097, Some(1000), 0), Ok(3));
        assert_eq!(pn_len(15, None, 0), Ok(1));
        assert_eq!(pn_len(16, None, 0), Ok(2));
        // A packet 2 unacked behind keeps 1 byte, and still decodes 100 behind the largest.
        let pn = 1002u64;
        let len = pn_len(pn, Some(1000), 0).unwrap();
        assert_eq!(len, 1);
        let t = (pn & 0xff) as u32;
        assert_eq!(decode_packet_number(t, 1, Some(pn + 100)), Ok(pn));
        // A late packet 400 behind the receiver's largest, with 70 in flight, decodes.
        let pn = 1070u64;
        let len = pn_len(pn, Some(1000), 0).unwrap();
        let t = (pn & ((1 << (8 * len)) - 1)) as u32;
        assert_eq!(decode_packet_number(t, len, Some(pn + 400)), Ok(pn));
    }

    /// The fast packet acknowledged first under reordering: right after its ACK only a few
    /// packets look unacknowledged, but a session that has had 300 in flight still sends a
    /// packet number that decodes after 300 newer packets reached the receiver first.
    #[test]
    fn pn_len_remembers_the_most_unacked() {
        let keys = |send: u8, recv: u8| HandshakeResult {
            send_key: [send; 32],
            recv_key: [recv; 32],
            handshake_hash: [0; 32],
            path_key: [0; 32],
            suite: Suite::ChaCha20Poly1305,
        };
        let mut a = StdSession::new(&keys(1, 2), b"aaaa", b"bbbb").unwrap();
        let mut b = StdSession::new(&keys(2, 1), b"bbbb", b"aaaa").unwrap();
        for i in 0..301u64 {
            let mut pkt = [0u8; 64];
            a.seal(&[i as u8; 8], &mut pkt).unwrap();
        }
        // Packet 300 overtook the others and was acknowledged; 0..=299 are still on their way.
        a.on_acked(300);
        let mut late = [0u8; 64];
        let n = a.seal(&[7; 8], &mut late).unwrap();
        let late = &mut late[..n];
        assert_eq!(pn_len(301, Some(300), 0), Ok(1), "would have been 1 byte");
        // The receiver gets 302..=601 before packet 301.
        for i in 302..602u64 {
            let mut pkt = [0u8; 64];
            assert_eq!(a.next_pn, i);
            let n = a.seal(&[i as u8; 8], &mut pkt).unwrap();
            b.open_in_place(&mut pkt[..n]).unwrap();
        }
        let (pn, _) = b.open_in_place(late).expect("late packet decodes");
        assert_eq!(pn, 301);
    }

    #[test]
    fn window_basic() {
        let mut w = ReplayWindow::<1>::new();
        for pn in [0u64, 2, 1, 63, 64, 100] {
            w.check(pn).unwrap();
            w.mark(pn);
            assert_eq!(w.check(pn), Err(Error::Duplicate));
        }
        // 100 - 36 = 64 → just outside a 64-wide window.
        assert_eq!(w.check(36), Err(Error::TooOld));
        assert_eq!(w.check(37), Ok(()));
        assert_eq!(w.check(64), Err(Error::Duplicate));
        assert_eq!(w.check(63), Err(Error::Duplicate));
        assert_eq!(w.check(35), Err(Error::TooOld));
        // A big jump clears everything.
        w.mark(10_000);
        assert_eq!(w.check(9_999), Ok(()));
        assert_eq!(w.check(10_000 - 64), Err(Error::TooOld));
    }

    #[test]
    fn refuses_to_send_at_2_pow_62() {
        let keys = crate::noise::HandshakeResult {
            send_key: [1; 32],
            recv_key: [2; 32],
            handshake_hash: [0; 32],
            path_key: [0; 32],
            suite: Suite::ChaCha20Poly1305,
        };
        let mut s = McuSession::new(&keys, &[1], &[2]).unwrap();
        s.next_pn = MAX_PACKET_NUMBER - 1;
        s.largest_acked = Some(MAX_PACKET_NUMBER - 2);
        let mut out = [0u8; 64];
        assert!(s.seal(b"x", &mut out).is_ok());
        assert_eq!(s.seal(b"x", &mut out), Err(Error::PacketNumberExhausted));
    }

    /// Through a relay: the sender writes the relay's 4-byte label, the relay swaps in the
    /// receiver's 1-byte link ID (shortening the header), and the tag still verifies because
    /// the associated data always holds the receiver's link ID.
    #[test]
    fn relabelled_packets_open() {
        let k = |a, b| crate::noise::HandshakeResult {
            send_key: [a; 32],
            recv_key: [b; 32],
            handshake_hash: [0; 32],
            path_key: [0; 32],
            suite: Suite::ChaCha20Poly1305,
        };
        let mut tx = McuSession::new(&k(1, 2), &[7, 7], &[9]).unwrap();
        let mut rx = McuSession::new(&k(2, 1), &[9], &[7, 7]).unwrap();
        tx.set_send_label(&[0xa0, 0xa1, 0xa2, 0xa3]).unwrap();
        let mut buf = [0u8; 64];
        let n = tx.seal(b"hello", &mut buf).unwrap();
        assert_eq!(&buf[1..5], &[0xa0, 0xa1, 0xa2, 0xa3]);
        // As sent, the receiver can't take it (wrong label for it).
        assert!(rx.open(&buf[..n], &mut [0u8; 64]).is_err());
        // The relay's rewrite: label 4 bytes -> 1 byte.
        let mut fwd = [0u8; 64];
        fwd[0] = buf[0];
        fwd[1] = 9;
        fwd[2..n - 3].copy_from_slice(&buf[5..n]);
        let mut out = [0u8; 64];
        let (pn, m) = rx.open(&fwd[..n - 3], &mut out).unwrap();
        assert_eq!((pn, &out[..m]), (0, &b"hello"[..]));
        // Back to a direct path: packets carry the link ID as before.
        tx.set_send_label(&[9]).unwrap();
        let n = tx.seal(b"direct", &mut buf).unwrap();
        assert_eq!(buf[1], 9);
        assert!(rx.open(&buf[..n], &mut out).is_ok());
    }

    /// Compare against a naive model over a pseudo-random sequence.
    #[test]
    fn window_matches_model() {
        const W: usize = 3;
        let size = ReplayWindow::<W>::SIZE;
        let mut w = ReplayWindow::<W>::new();
        let mut seen = [false; 4096];
        let mut largest: Option<u64> = None;
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut base = 0u64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            base = (base + x % 3).min(3500);
            let pn = (base + x % 400).saturating_sub(250);
            let expected = match largest {
                Some(l) if pn <= l && l - pn >= size => Err(Error::TooOld),
                _ if seen[pn as usize] => Err(Error::Duplicate),
                _ => Ok(()),
            };
            assert_eq!(w.check(pn), expected, "pn {pn} largest {largest:?}");
            if expected.is_ok() {
                w.mark(pn);
                seen[pn as usize] = true;
                largest = Some(largest.map_or(pn, |l| l.max(pn)));
            }
        }
    }

    #[cfg(all(
        feature = "alloc",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    #[test]
    fn aes_batch_seal_and_open_rejects_tampered_and_duplicate() {
        let k = |a, b| crate::noise::HandshakeResult {
            send_key: [a; 32],
            recv_key: [b; 32],
            handshake_hash: [0; 32],
            path_key: [0; 32],
            suite: Suite::Aes256Gcm,
        };
        let mut tx =
            Session::<STD_WINDOW_WORDS>::new(&k(0x11, 0x22), &[1, 2, 3, 4], &[5, 6, 7, 8]).unwrap();
        let mut rx =
            Session::<STD_WINDOW_WORDS>::new(&k(0x22, 0x11), &[5, 6, 7, 8], &[1, 2, 3, 4]).unwrap();

        let lens = [0usize, 13, 127, 128, 1342, 1372, 1372, 1372, 255, 1372];
        let stride = 1500usize;
        let mut tx_buf = alloc::vec![0u8; (lens.len() + 1) * stride];
        let mut jobs = alloc::vec::Vec::new();
        let mut spans = alloc::vec::Vec::new();
        let mut expected_pts = alloc::vec::Vec::new();

        for (i, &plen) in lens.iter().enumerate() {
            let off = i * stride;
            let hl = tx.next_header_len().unwrap();
            let pt: alloc::vec::Vec<u8> =
                (0..plen).map(|b| ((b * 7 + i * 13) & 0xff) as u8).collect();
            tx_buf[off + hl..off + hl + plen].copy_from_slice(&pt);
            let (total, job) = tx.seal_later(&mut tx_buf[off..off + stride], plen).unwrap();
            jobs.push((off, total, job));
            spans.push((off, total));
            expected_pts.push(pt);
        }

        // Batch seal all packets.
        SealJob::seal_spans(&mut tx_buf, &jobs);

        // Append a duplicate copy of packet 4 at the end to verify same-batch replay rejection!
        let dup_off = lens.len() * stride;
        let (p4_off, p4_len) = spans[4];
        let p4_copy = tx_buf[p4_off..p4_off + p4_len].to_vec();
        tx_buf[dup_off..dup_off + p4_len].copy_from_slice(&p4_copy);
        spans.push((dup_off, p4_len));

        // Tamper with packet 5's tag.
        let (p5_off, p5_len) = spans[5];
        tx_buf[p5_off + p5_len - 1] ^= 0x01;

        let mut results = alloc::vec![Err(Error::Decrypt); spans.len()];
        rx.open_batch_in_place(&mut tx_buf, &spans, &mut results);

        for (i, res) in results.iter().enumerate() {
            let (off, len) = spans[i];
            if i == 5 {
                assert_eq!(*res, Err(Error::Decrypt), "tampered packet 5 must fail");
            } else if i == lens.len() {
                assert_eq!(
                    *res,
                    Err(Error::Duplicate),
                    "same-batch duplicate must fail"
                );
                // Duplicate payload must be zeroed.
                let hl = 1 + 4 + 1; // 1-byte pn
                assert!(
                    tx_buf[off + hl..off + len - TAG_LEN]
                        .iter()
                        .all(|&b| b == 0)
                );
            } else {
                let (pn, range) = res.clone().expect("valid packet must open");
                assert_eq!(pn, i as u64);
                assert_eq!(
                    &tx_buf[off + range.start..off + range.end],
                    expected_pts[i].as_slice()
                );
            }
        }
    }
}
