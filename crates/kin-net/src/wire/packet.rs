//! Packet type byte and per-type packet layouts.
//!
//! Every packet starts with one **type byte**:
//!
//! ```text
//!  bit 7 6 | 5 4 3 | 2 1 0
//!  version | type  | type-specific flags
//! ```
//!
//! | type | packet                     | here                                            |
//! |------|----------------------------|-------------------------------------------------|
//! | 0    | data                       | [`DataPacket`], [`write_data_header`]           |
//! | 1    | handshake initiation       | [`HandshakeInit`]                               |
//! | 2    | handshake response         | [`HandshakeResp`]                               |
//! | 3    | announce                   | [`Announce`], [`write_announce`]                |
//! | 4    | path request / refused     | [`PathRequest`], [`PathRefused`] (flag bit 0)   |
//! | 5    | routed envelope            | `kin_net::dht::wire` |
//! | 6    | link-local control         | [`write_echo_request`], [`write_punch`] etc.    |
//! | 7    | unassigned                 | reserved → [`Error::UnsupportedType`]           |
//!
//! Only version `0` is understood; anything else is [`Error::UnsupportedVersion`] (version
//! `3` means "an extended version byte follows", which we don't speak either). The node
//! drops both silently, so old nodes ignore new features.
//!
//! **Flags.** Data packets carry the packet-number length and key phase; handshake initiations
//! and responses the length of the label that follows (`len - 1`);
//! type 4 uses bit 0 for "refused". Announces use bit 0 for **global** ([`ANNOUNCE_FLAG_GLOBAL`]:
//! an area ID follows the sequence number); writers set the other
//! two to 0 and parsers *ignore* them rather than reject them, in the same spirit as ignoring
//! unknown types (they are covered by the announce signature anyway, because the type byte is
//! signed).
//!
//! **Hop byte.** Initiations, announces and path requests carry one: bits 5–0 count hops,
//! bit 7 means "an area ID follows" (initiations only: the
//! destination's 8-byte area ID right after the destination address; on announces and path
//! requests it is [`Error::UnsupportedFeature`]), bit 6 marks a re-route initiation.
//!
//! The handshake payload *plaintext* (link ID and transport parameters) is also encoded
//! here: see [`TransportParams`].

use super::{Error, Reader, Writer, varint};

/// The only protocol version this implementation speaks.
pub const VERSION: u8 = 0;
/// Length of a destination address.
pub const ADDRESS_LEN: usize = 16;
/// Length of an X25519 / Ed25519 public key.
pub const KEY_LEN: usize = 32;
/// Length of an ML-KEM-768 encapsulation (public) key (FIPS 203).
pub const KEM_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext (FIPS 203).
pub const KEM_CT_LEN: usize = 1088;
/// Length of a signed ML-KEM-768 key record (`ek 1184 ‖ dsa_hash 32 ‖ ed25519 signature 64`).
pub const KEM_RECORD_LEN: usize = KEM_EK_LEN + 32 + SIGNATURE_LEN;
/// Where the ML-DSA key hash starts in a KEM record (`ek ‖ dsa_hash ‖ sig`).
pub const KEM_DSA_HASH_OFF: usize = KEM_EK_LEN;
/// Length of a destination's name hash.
pub const NAME_HASH_LEN: usize = 8;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// Length of a ChaCha20-Poly1305 tag.
pub const TAG_LEN: usize = 16;
/// Length of the initiator's encrypted static key in a handshake initiation (key + tag).
pub const ENCRYPTED_STATIC_LEN: usize = KEY_LEN + TAG_LEN;
/// Shortest allowed link ID.
pub const MIN_LINK_ID_LEN: usize = 1;
/// Longest allowed link ID.
pub const MAX_LINK_ID_LEN: usize = 8;
/// Longest truncated packet number on the wire.
pub const MAX_PN_LEN: usize = 4;

/// Length of an area ID.
pub const AREA_ID_LEN: usize = 8;

/// Raw value of the reserved "routed envelope" packet type.
pub const TYPE_ROUTED_ENVELOPE: u8 = 5;

/// The packet types this implementation understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum PacketType {
    /// Data on an established session.
    Data = 0,
    /// Noise IK message 1.
    HandshakeInit = 1,
    /// Noise IK message 2.
    HandshakeResp = 2,
    /// Signed destination announce.
    Announce = 3,
    /// Path request or path refused.
    Path = 4,
    /// Routed envelope: DHT RPCs routed by area ID over the
    /// backbone (`kin_net::dht::wire` with the `dht` feature).
    Routed = 5,
    /// Link-local control: never relayed. The flags say which:
    /// [`CONTROL_ECHO_REQUEST`], [`CONTROL_ECHO_REPLY`], [`CONTROL_PUNCH`].
    Control = 6,
}

/// A decoded type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeByte {
    /// Which packet this is.
    pub packet_type: PacketType,
    /// The three type-specific flag bits (`0..=7`).
    pub flags: u8,
}

impl TypeByte {
    /// Decodes a type byte.
    ///
    /// Errors: [`Error::UnsupportedVersion`] for a version other than 0,
    /// [`Error::UnsupportedType`] for type 7.
    pub fn parse(byte: u8) -> Result<Self, Error> {
        if byte >> 6 != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let packet_type = match (byte >> 3) & 0b111 {
            0 => PacketType::Data,
            1 => PacketType::HandshakeInit,
            2 => PacketType::HandshakeResp,
            3 => PacketType::Announce,
            4 => PacketType::Path,
            5 => PacketType::Routed,
            6 => PacketType::Control,
            _ => return Err(Error::UnsupportedType),
        };
        Ok(TypeByte {
            packet_type,
            flags: byte & 0b111,
        })
    }

    /// Encodes the type byte (version 0). Flag bits above bit 2 are masked off.
    pub const fn to_byte(self) -> u8 {
        (VERSION << 6) | ((self.packet_type as u8) << 3) | (self.flags & 0b111)
    }
}

/// Reads the type byte of a received packet, to dispatch it to the right parser.
pub fn peek_type(packet: &[u8]) -> Result<TypeByte, Error> {
    TypeByte::parse(*packet.first().ok_or(Error::UnexpectedEnd)?)
}

/// Reads the type byte and checks it's `expected`.
fn expect_type(r: &mut Reader<'_>, expected: PacketType) -> Result<TypeByte, Error> {
    let tb = TypeByte::parse(r.u8()?)?;
    if tb.packet_type != expected {
        return Err(Error::WrongPacketType);
    }
    Ok(tb)
}

fn check_link_id_len(len: usize) -> Result<(), Error> {
    if (MIN_LINK_ID_LEN..=MAX_LINK_ID_LEN).contains(&len) {
        Ok(())
    } else {
        Err(Error::InvalidLinkIdLen)
    }
}

// ---------------------------------------------------------------------------------------------
// Data packet
// ---------------------------------------------------------------------------------------------

/// Data-packet flag bits 1–0: packet-number length minus one (so `0..=3` ↔ 1–4 bytes).
pub const DATA_FLAG_PN_LEN_MASK: u8 = 0b011;
/// Data-packet flag bit 2: key phase.
pub const DATA_FLAG_KEY_PHASE: u8 = 0b100;

/// A parsed data packet: `[type][link ID: L][packet number: 1–4][ciphertext][tag: 16]`.
///
/// The doc gives "flags = PN length (2 bits) + key phase (1 bit)" without bit positions;
/// we use bits 1–0 for the PN length (minus one) and bit 2 for the key phase.
///
/// The truncated packet number is little-endian on the wire, following the "integers in
/// headers are little-endian" rule (QUIC itself uses big-endian here). Use
/// [`decode_packet_number`] to recover the full 64-bit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataPacket<'a> {
    /// The key-phase bit (toggles on each rekey).
    pub key_phase: bool,
    /// The receiver's link ID (the length the receiver chose at handshake time).
    pub link_id: &'a [u8],
    /// Length of the truncated packet number on the wire (1–4).
    pub pn_len: usize,
    /// The low `pn_len` bytes of the packet number.
    pub truncated_pn: u32,
    /// The whole clear-text header (type byte, link ID, packet number): the AEAD associated
    /// data.
    pub header: &'a [u8],
    /// Ciphertext followed by the 16-byte tag. Always at least [`TAG_LEN`] bytes.
    pub payload: &'a [u8],
}

impl<'a> DataPacket<'a> {
    /// Parses a data packet whose link ID is `link_id_len` bytes long.
    ///
    /// The receiver knows `link_id_len` because it picked its own link IDs. Errors:
    /// [`Error::InvalidLinkIdLen`] if `link_id_len` isn't `1..=8`, the type-byte errors, and
    /// [`Error::UnexpectedEnd`] if the header or the tag is incomplete.
    pub fn parse(packet: &'a [u8], link_id_len: usize) -> Result<Self, Error> {
        check_link_id_len(link_id_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Data)?;
        let link_id = r.take(link_id_len)?;
        let pn_len = usize::from(tb.flags & DATA_FLAG_PN_LEN_MASK) + 1;
        let mut pn = [0u8; 4];
        pn[..pn_len].copy_from_slice(r.take(pn_len)?);
        let truncated_pn = u32::from_le_bytes(pn);
        let header_len = data_header_len(link_id_len, pn_len);
        let (header, payload) = packet
            .split_at_checked(header_len)
            .ok_or(Error::UnexpectedEnd)?;
        if payload.len() < TAG_LEN {
            return Err(Error::UnexpectedEnd);
        }
        Ok(DataPacket {
            key_phase: tb.flags & DATA_FLAG_KEY_PHASE != 0,
            link_id,
            pn_len,
            truncated_pn,
            header,
            payload,
        })
    }

    /// Length of the clear-text header (= the AEAD associated data).
    pub fn header_len(&self) -> usize {
        self.header.len()
    }
}

/// Header length of a data packet: type byte + link ID + truncated packet number.
pub const fn data_header_len(link_id_len: usize, pn_len: usize) -> usize {
    1 + link_id_len + pn_len
}

/// Writes a data-packet header and returns its length.
///
/// `packet_number` is the full 64-bit number; only its low `pn_len` bytes are written (pick
/// `pn_len` with [`packet_number_len`]). The caller then encrypts the frames into
/// `buf[header_len..]`, using `buf[..header_len]` as associated data, and appends the tag.
///
/// Errors: [`Error::InvalidLinkIdLen`], [`Error::InvalidPacketNumber`] for `pn_len` outside
/// `1..=4`, [`Error::BufferTooSmall`].
pub fn write_data_header(
    buf: &mut [u8],
    key_phase: bool,
    link_id: &[u8],
    packet_number: u64,
    pn_len: usize,
) -> Result<usize, Error> {
    check_link_id_len(link_id.len())?;
    if !(1..=MAX_PN_LEN).contains(&pn_len) {
        return Err(Error::InvalidPacketNumber);
    }
    let mut flags = (pn_len - 1) as u8;
    if key_phase {
        flags |= DATA_FLAG_KEY_PHASE;
    }
    let mut w = Writer::new(buf);
    w.u8(TypeByte {
        packet_type: PacketType::Data,
        flags,
    }
    .to_byte())?;
    w.bytes(link_id)?;
    w.bytes(&packet_number.to_le_bytes()[..pn_len])?;
    Ok(w.len())
}

// ---------------------------------------------------------------------------------------------
// Packet-number truncation (RFC 9000 §17.1, Appendix A.2 and A.3)
// ---------------------------------------------------------------------------------------------

/// Chooses how many bytes (1–4) to send of `full_pn` (RFC 9000 Appendix A.2).
///
/// The encoding must cover at least twice the number of packets in flight, so the receiver
/// can reconstruct the number unambiguously. `largest_acked` is the largest packet number
/// the peer has acknowledged in this direction, or `None` if nothing has been acked yet.
///
/// Errors: [`Error::InvalidPacketNumber`] if `full_pn <= largest_acked` (a caller bug: packet
/// numbers only grow) or if more than 2^31 packets are unacknowledged (4 bytes can't cover
/// that; the session should have stalled long before).
pub fn packet_number_len(full_pn: u64, largest_acked: Option<u64>) -> Result<usize, Error> {
    let num_unacked = match largest_acked {
        Some(acked) if full_pn > acked => full_pn - acked,
        Some(_) => return Err(Error::InvalidPacketNumber),
        None => full_pn.checked_add(1).ok_or(Error::InvalidPacketNumber)?,
    };
    // RFC: min_bits = log2(num_unacked) + 1, i.e. a window of at least 2 * num_unacked.
    // In integers: 1 + ceil(log2(n)), and ceil(log2(n)) = 64 - lz(n - 1) for n >= 1.
    let min_bits = 1 + (64 - (num_unacked - 1).leading_zeros()) as usize;
    let num_bytes = min_bits.div_ceil(8);
    if num_bytes > MAX_PN_LEN {
        Err(Error::InvalidPacketNumber)
    } else {
        Ok(num_bytes)
    }
}

/// Reconstructs a full packet number from its truncated form (RFC 9000 Appendix A.3).
///
/// Picks the value closest to `largest_received + 1` whose low `pn_len` bytes equal
/// `truncated_pn`. `largest_received` is the largest packet number successfully processed so
/// far (`None` before the first one).
///
/// Packet numbers are limited to `2^62 - 1` as in QUIC (the RFC algorithm's bound): no
/// session gets anywhere near that, and the AEAD key would be rotated long before.
///
/// Errors: [`Error::InvalidPacketNumber`] if `pn_len` isn't `1..=4`.
pub fn decode_packet_number(
    truncated_pn: u32,
    pn_len: usize,
    largest_received: Option<u64>,
) -> Result<u64, Error> {
    // Written without `RangeInclusive::contains` and `Option::map_or` so that Aeneas can
    // translate it for the Lean proofs (docs/proofs/lean/); the same code once inlined.
    if pn_len == 0 || pn_len > MAX_PN_LEN {
        return Err(Error::InvalidPacketNumber);
    }
    let expected = match largest_received {
        Some(l) => l.saturating_add(1),
        None => 0,
    };
    let win: u64 = 1 << (8 * pn_len);
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | (u64::from(truncated_pn) & mask);
    // The RFC compares with signed arithmetic; `expected >= hwin` stands in for
    // `expected - hwin` not being negative.
    if expected >= hwin && candidate <= expected - hwin && candidate < (1u64 << 62) - win {
        Ok(candidate + win)
    } else if candidate > expected.saturating_add(hwin) && candidate >= win {
        Ok(candidate - win)
    } else {
        Ok(candidate)
    }
}

// ---------------------------------------------------------------------------------------------
// Hop byte and labels
// ---------------------------------------------------------------------------------------------

/// Packets travelling further than this many hops are dropped.
pub const MAX_HOPS: u8 = 32;

/// Highest announce sequence number nodes accept (2⁶³ − 1). Anything
/// above is dropped, so a forged `u64::MAX` can't lock a destination out, while millisecond
/// clocks and the MCU scheme `boot_count << 40` stay far below it.
pub const MAX_ANNOUNCE_SEQUENCE: u64 = (1 << 63) - 1;
/// Hop byte bits 5–0: the hop count (`0..=63` on the wire).
const HOPS_MASK: u8 = 0x3f;
/// Hop byte bit 7: "an area ID follows". On an initiation, the
/// destination's area ID ([`AREA_ID_LEN`] bytes) follows the destination address: a boundary
/// sets it when the initiation enters the backbone, backbone relays route by it. Announces and
/// path requests with it set are [`Error::UnsupportedFeature`].
pub const HOP_FLAG_AREA: u8 = 0x80;
/// Hop byte bit 6, on an initiation only: a **re-route** of an existing session
/// instead of a handshake. Relays keep it when they rewrite the hop
/// count.
pub const HOP_FLAG_REROUTE: u8 = 0x40;
/// Hop byte bit 6, on an announce's [`PathMetric`] only: at least one hop along the path
/// recovers lost frames per hop (`arq=on`). Old parsers mask it
/// off with `HOPS_MASK` and interoperate unchanged.
pub const HOP_FLAG_ARQ: u8 = 0x40;
/// What follows a re-route initiation's header: `[token 8][counter u32 LE][MAC 16]`.
pub const REROUTE_INIT_BODY: usize = 28;
/// What follows a re-route response's header: `[counter u32 LE][MAC 16]`.
pub const REROUTE_RESP_BODY: usize = 20;

fn read_hops(r: &mut Reader<'_>) -> Result<u8, Error> {
    let b = r.u8()?;
    if b & HOP_FLAG_AREA != 0 {
        return Err(Error::UnsupportedFeature);
    }
    Ok(b & HOPS_MASK)
}

fn write_hops(w: &mut Writer<'_>, hops: u8) -> Result<(), Error> {
    if hops > HOPS_MASK {
        return Err(Error::ValueTooLarge);
    }
    w.u8(hops)
}

/// The label length rides in the type byte's flag bits as `len - 1`.
fn label_len_flags(len: usize) -> Result<u8, Error> {
    check_link_id_len(len)?;
    Ok((len - 1) as u8)
}

// ---------------------------------------------------------------------------------------------
// Handshake (labels:
// ---------------------------------------------------------------------------------------------

/// Noise IK message 1:
/// `[type=1 | L-1][hops 1][min rate 1][forward rate 1][reverse rate 1][path MTU u16 LE][dest address 16]{[area ID 8] if hop bit 7}[reverse label: L][suite 1][e 32][enc(s) 48][enc(payload) + tag 16]`.
///
/// The flag bits hold the reverse label's length minus one. The clear-text fields before `suite`
/// except the destination are *not* authenticated: relays change `hops`, the path rates and
/// MTU, and the reverse label on the way (the destination and `suite` are bound into the Noise
/// prologue). The initiator puts its own link ID in the reverse label, so on a direct path it
/// equals the link ID in the payload.
///
/// The encrypted payload runs to the end of the packet and must be at least [`TAG_LEN`]
/// bytes (an empty plaintext still has a tag). Its plaintext is a [`TransportParams`]
/// encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeInit<'a> {
    /// Relays this initiation went through (0 from the initiator).
    pub hops: u8,
    /// The least path rate the initiator wants ([`super::rate`]; [`super::rate::ANY`] = any).
    pub min_rate: u8,
    /// The slowest rate so far towards the responder ([`super::rate`]): each hop lowers it to
    /// what it forwards that way (its outgoing link's rate or relay budget). The initiator
    /// learns it from the response and never paces faster.
    pub path_rate: u8,
    /// The same towards the initiator (each relay lowers it to its budget on the interface the
    /// initiation came in on): the responder's pacing cap.
    pub reverse_rate: u8,
    /// Largest packet every link so far carries ([`NO_MTU`]: no limit). Each hop lowers it to
    /// its outgoing interface's MTU.
    pub path_mtu: u16,
    /// Address of the destination being contacted.
    pub destination: &'a [u8; ADDRESS_LEN],
    /// The destination's area ID (hop byte bit 7): set by the boundary
    /// that sends the initiation into the backbone. Not authenticated, like the hop count.
    pub area: Option<&'a [u8; AREA_ID_LEN]>,
    /// The label the previous hop wants on packets sent back towards the initiator.
    pub reverse_label: &'a [u8],
    /// Cipher suite byte: 0 = ChaCha20-Poly1305, 1 = hybrid PQ +
    /// ChaCha20-Poly1305, 2 = AES-256-GCM, 3 = hybrid PQ + AES-256-GCM, 5 and 7 = 1 and 3 with
    /// the initiator authenticated by ML-KEM too (its encrypted key leads `encrypted_payload`).
    /// Bound into the Noise prologue.
    pub suite: u8,
    /// The initiator's ephemeral X25519 public key.
    pub ephemeral: &'a [u8; KEY_LEN],
    /// ML-KEM-768 ciphertext for hybrid PQ suites (`1`, `3`, `5`, `7`; `None` for classical `0`
    /// and `2`).
    pub kem_ct: Option<&'a [u8; KEM_CT_LEN]>,
    /// The initiator's static key, encrypted (32 + 16-byte tag).
    pub encrypted_static: &'a [u8; ENCRYPTED_STATIC_LEN],
    /// The encrypted payload, tag included.
    pub encrypted_payload: &'a [u8],
}

/// Clear-text header of a handshake initiation with an `label_len`-byte reverse label: what
/// comes before the raw Noise message (add [`AREA_ID_LEN`] when the area flag is set).
pub const fn init_header_len(label_len: usize) -> usize {
    7 + ADDRESS_LEN + label_len
}

/// Offset of the area ID in an initiation that carries one (right after the destination).
pub const INIT_AREA_OFFSET: usize = 7 + ADDRESS_LEN;

/// Reads an initiation's hop byte: the hop count and whether an area ID follows.
fn read_init_hops(r: &mut Reader<'_>) -> Result<(u8, bool), Error> {
    let b = r.u8()?;
    Ok((b & HOPS_MASK, b & HOP_FLAG_AREA != 0))
}

/// The clear-text header of an initiation, handshake or re-route alike: what relays read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitHeader<'a> {
    /// Number of relays traversed since the initiator.
    pub hops: u8,
    /// Hop byte bit 6: a re-route ([`HOP_FLAG_REROUTE`]).
    pub reroute: bool,
    /// Minimum rate the initiator requests, encoded by [`super::rate`].
    pub min_rate: u8,
    /// Slowest rate so far toward the responder.
    pub path_rate: u8,
    /// Slowest rate so far toward the initiator.
    pub reverse_rate: u8,
    /// Largest packet all links so far can carry, or [`NO_MTU`].
    pub path_mtu: u16,
    /// Address of the destination being contacted.
    pub destination: &'a [u8; ADDRESS_LEN],
    /// The destination's area ID, when the hop byte's area flag is set.
    pub area: Option<&'a [u8; AREA_ID_LEN]>,
    /// Label requested by the previous hop for traffic toward the initiator.
    pub reverse_label: &'a [u8],
}

impl<'a> InitHeader<'a> {
    /// Parses the header; returns it and its length (the body follows). Errors: the type-byte
    /// errors, [`Error::UnexpectedEnd`].
    pub fn parse(packet: &'a [u8]) -> Result<(Self, usize), Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::HandshakeInit)?;
        let hop_byte = *packet.get(1).ok_or(Error::UnexpectedEnd)?;
        let (hops, has_area) = read_init_hops(&mut r)?;
        let min_rate = r.u8()?;
        let path_rate = r.u8()?;
        let reverse_rate = r.u8()?;
        let path_mtu = u16::from_le_bytes(*r.array()?);
        let destination = r.array()?;
        let area = if has_area { Some(r.array()?) } else { None };
        let reverse_label = r.take(usize::from(tb.flags) + 1)?;
        Ok((
            InitHeader {
                hops,
                reroute: hop_byte & HOP_FLAG_REROUTE != 0,
                min_rate,
                path_rate,
                reverse_rate,
                path_mtu,
                destination,
                area,
                reverse_label,
            },
            packet.len() - r.remaining().len(),
        ))
    }
}

/// The clear-text header of a response, handshake or re-route alike: what relays read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RespHeader<'a> {
    /// Label used by the receiver to identify the response.
    pub label: &'a [u8],
    /// Label to use for traffic toward the responder.
    pub forward_label: &'a [u8],
    /// Slowest rate on the path toward the responder.
    pub path_rate: u8,
    /// Largest packet the path supports, or [`NO_MTU`].
    pub path_mtu: u16,
}

impl<'a> RespHeader<'a> {
    /// Parses the header of a response whose first label is `label_len` bytes; returns it and
    /// its length.
    pub fn parse(packet: &'a [u8], label_len: usize) -> Result<(Self, usize), Error> {
        check_link_id_len(label_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::HandshakeResp)?;
        let label = r.take(label_len)?;
        let forward_label = r.take(usize::from(tb.flags) + 1)?;
        let path_rate = r.u8()?;
        let path_mtu = u16::from_le_bytes(*r.array()?);
        Ok((
            RespHeader {
                label,
                forward_label,
                path_rate,
                path_mtu,
            },
            resp_header_len(label.len(), forward_label.len()),
        ))
    }
}

/// Path MTU "no limit".
pub const NO_MTU: u16 = u16::MAX;

/// Offset of the forward path rate in an initiation (the reverse rate follows).
pub const INIT_RATE_OFFSET: usize = 3;
/// Offset of the path MTU in an initiation.
pub const INIT_MTU_OFFSET: usize = 5;

impl<'a> HandshakeInit<'a> {
    /// Parses a handshake initiation. Errors: the type-byte errors, [`Error::UnexpectedEnd`].
    /// (The re-route flag isn't looked at: a re-route's body is no Noise message.)
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::HandshakeInit)?;
        let (hops, has_area) = read_init_hops(&mut r)?;
        let min_rate = r.u8()?;
        let path_rate = r.u8()?;
        let reverse_rate = r.u8()?;
        let path_mtu = u16::from_le_bytes(*r.array()?);
        let destination = r.array()?;
        let area = if has_area { Some(r.array()?) } else { None };
        let reverse_label = r.take(usize::from(tb.flags) + 1)?;
        let suite = r.u8()?;
        let ephemeral = r.array()?;
        let kem_ct = if matches!(suite, 1 | 3 | 5 | 7) {
            Some(r.array()?)
        } else {
            None
        };
        let encrypted_static = r.array()?;
        let encrypted_payload = r.rest();
        if encrypted_payload.len() < TAG_LEN {
            return Err(Error::UnexpectedEnd);
        }
        Ok(HandshakeInit {
            hops,
            min_rate,
            path_rate,
            reverse_rate,
            path_mtu,
            destination,
            area,
            reverse_label,
            suite,
            ephemeral,
            kem_ct,
            encrypted_static,
            encrypted_payload,
        })
    }

    /// Length of the clear-text relay header (everything before `suite`).
    pub fn header_len(&self) -> usize {
        init_header_len(self.reverse_label.len()) + self.area.map_or(0, |_| AREA_ID_LEN)
    }

    /// Total encoded length.
    pub fn encoded_len(&self) -> usize {
        self.header_len()
            + 1
            + KEY_LEN
            + self.kem_ct.map_or(0, |_| KEM_CT_LEN)
            + ENCRYPTED_STATIC_LEN
            + self.encrypted_payload.len()
    }

    /// Serialises the packet. Errors: [`Error::InvalidLinkIdLen`] for the reverse label,
    /// [`Error::ValueTooLarge`] for `hops` above 63, [`Error::Malformed`] if the encrypted
    /// payload is shorter than a tag, [`Error::BufferTooSmall`].
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.encrypted_payload.len() < TAG_LEN {
            return Err(Error::Malformed);
        }
        let mut w = Writer::new(buf);
        w.reserve(self.encoded_len())?;
        write_init_header(
            &mut w,
            self.hops,
            self.min_rate,
            [self.path_rate, self.reverse_rate],
            self.path_mtu,
            self.destination,
            self.area,
            self.reverse_label,
        )?;
        w.u8(self.suite)?;
        w.bytes(self.ephemeral)?;
        if let Some(ct) = self.kem_ct {
            w.bytes(ct)?;
        }
        w.bytes(self.encrypted_static)?;
        w.bytes(self.encrypted_payload)?;
        Ok(w.len())
    }
}

#[allow(clippy::too_many_arguments)]
fn write_init_header(
    w: &mut Writer<'_>,
    hops: u8,
    min_rate: u8,
    rates: [u8; 2],
    path_mtu: u16,
    destination: &[u8; ADDRESS_LEN],
    area: Option<&[u8; AREA_ID_LEN]>,
    reverse_label: &[u8],
) -> Result<(), Error> {
    w.u8(TypeByte {
        packet_type: PacketType::HandshakeInit,
        flags: label_len_flags(reverse_label.len())?,
    }
    .to_byte())?;
    if hops > HOPS_MASK {
        return Err(Error::ValueTooLarge);
    }
    w.u8(hops | if area.is_some() { HOP_FLAG_AREA } else { 0 })?;
    w.u8(min_rate)?;
    w.bytes(&rates)?;
    w.bytes(&path_mtu.to_le_bytes())?;
    w.bytes(destination)?;
    if let Some(a) = area {
        w.bytes(a)?;
    }
    w.bytes(reverse_label)
}

/// Writes the clear-text header of an initiation into `buf` and returns its length
/// ([`init_header_len`]); the raw Noise message follows it.
pub fn write_handshake_init_header(
    buf: &mut [u8],
    hops: u8,
    min_rate: u8,
    rates: [u8; 2],
    path_mtu: u16,
    destination: &[u8; ADDRESS_LEN],
    reverse_label: &[u8],
) -> Result<usize, Error> {
    write_handshake_init_header_area(
        buf,
        hops,
        min_rate,
        rates,
        path_mtu,
        destination,
        None,
        reverse_label,
    )
}

/// [`write_handshake_init_header`] with the destination's area ID (hop byte bit 7) when
/// `area` is set: [`init_header_len`] + [`AREA_ID_LEN`] bytes.
#[allow(clippy::too_many_arguments)]
pub fn write_handshake_init_header_area(
    buf: &mut [u8],
    hops: u8,
    min_rate: u8,
    rates: [u8; 2],
    path_mtu: u16,
    destination: &[u8; ADDRESS_LEN],
    area: Option<&[u8; AREA_ID_LEN]>,
    reverse_label: &[u8],
) -> Result<usize, Error> {
    let mut w = Writer::new(buf);
    write_init_header(
        &mut w,
        hops,
        min_rate,
        rates,
        path_mtu,
        destination,
        area,
        reverse_label,
    )?;
    Ok(w.len())
}

/// Inserts `area` into the initiation (handshake or re-route) in `buf[..len]`, which has
/// none yet: sets hop byte bit 7 and moves everything after the destination 8 bytes on.
/// Returns the new length. Errors: the [`InitHeader`] errors, [`Error::Malformed`] if it
/// already carries an area, [`Error::BufferTooSmall`].
pub fn insert_init_area(
    buf: &mut [u8],
    len: usize,
    area: &[u8; AREA_ID_LEN],
) -> Result<usize, Error> {
    let (h, _) = InitHeader::parse(buf.get(..len).ok_or(Error::UnexpectedEnd)?)?;
    if h.area.is_some() {
        return Err(Error::Malformed);
    }
    let end = len.checked_add(AREA_ID_LEN).ok_or(Error::BufferTooSmall)?;
    if buf.len() < end {
        return Err(Error::BufferTooSmall);
    }
    buf.copy_within(INIT_AREA_OFFSET..len, INIT_AREA_OFFSET + AREA_ID_LEN);
    buf[INIT_AREA_OFFSET..INIT_AREA_OFFSET + AREA_ID_LEN].copy_from_slice(area);
    buf[1] |= HOP_FLAG_AREA;
    Ok(end)
}

/// Noise IK message 2:
/// `[type=2 | F-1][label: L][forward label: F][path rate 1][path MTU u16 LE][e 32][enc(payload) + tag 16]`.
///
/// `label` is the receiving hop's label (the initiator's own link ID when it arrives there), so
/// the receiver knows `L`; the flag bits hold `F - 1`. The forward label is the one the next
/// hop towards the responder wants on packets sent its way: the responder writes its own link
/// ID, and relays rewrite it. The path rate is the initiation's forward rate as it arrived
/// (echoed: the initiator's pacing cap); the path MTU starts as the initiation's and each hop
/// back lowers it. Neither the labels nor these are authenticated. The encrypted payload
/// runs to the end of the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeResp<'a> {
    /// The receiver's label (on a direct path: the initiator's link ID, echoed back so it can
    /// find the pending handshake).
    pub label: &'a [u8],
    /// The label to put on packets sent back towards the responder.
    pub forward_label: &'a [u8],
    /// The slowest rate towards the responder ([`super::rate`]).
    pub path_rate: u8,
    /// Largest packet every link of the path carries ([`NO_MTU`]: no limit).
    pub path_mtu: u16,
    /// The responder's ephemeral X25519 public key.
    pub ephemeral: &'a [u8; KEY_LEN],
    /// The encrypted payload, tag included.
    pub encrypted_payload: &'a [u8],
}

/// Clear-text header of a handshake response: what comes before the raw Noise message.
pub const fn resp_header_len(label_len: usize, forward_label_len: usize) -> usize {
    4 + label_len + forward_label_len
}

impl<'a> HandshakeResp<'a> {
    /// Parses a handshake response whose first label is `label_len` bytes. Flag bits give the
    /// forward label's length.
    pub fn parse(packet: &'a [u8], label_len: usize) -> Result<Self, Error> {
        check_link_id_len(label_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::HandshakeResp)?;
        let label = r.take(label_len)?;
        let forward_label = r.take(usize::from(tb.flags) + 1)?;
        let path_rate = r.u8()?;
        let path_mtu = u16::from_le_bytes(*r.array()?);
        let ephemeral = r.array()?;
        let encrypted_payload = r.rest();
        if encrypted_payload.len() < TAG_LEN {
            return Err(Error::UnexpectedEnd);
        }
        Ok(HandshakeResp {
            label,
            forward_label,
            path_rate,
            path_mtu,
            ephemeral,
            encrypted_payload,
        })
    }

    /// Length of the clear-text header (everything before `e`).
    pub fn header_len(&self) -> usize {
        resp_header_len(self.label.len(), self.forward_label.len())
    }

    /// Total encoded length.
    pub fn encoded_len(&self) -> usize {
        self.header_len() + KEY_LEN + self.encrypted_payload.len()
    }

    /// Serialises the packet. Errors: [`Error::InvalidLinkIdLen`] for either label,
    /// [`Error::Malformed`] if the encrypted payload is shorter than a tag,
    /// [`Error::BufferTooSmall`].
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.encrypted_payload.len() < TAG_LEN {
            return Err(Error::Malformed);
        }
        let mut w = Writer::new(buf);
        w.reserve(self.encoded_len())?;
        write_resp_header(
            &mut w,
            self.label,
            self.forward_label,
            self.path_rate,
            self.path_mtu,
        )?;
        w.bytes(self.ephemeral)?;
        w.bytes(self.encrypted_payload)?;
        Ok(w.len())
    }
}

fn write_resp_header(
    w: &mut Writer<'_>,
    label: &[u8],
    forward_label: &[u8],
    path_rate: u8,
    path_mtu: u16,
) -> Result<(), Error> {
    check_link_id_len(label.len())?;
    w.u8(TypeByte {
        packet_type: PacketType::HandshakeResp,
        flags: label_len_flags(forward_label.len())?,
    }
    .to_byte())?;
    w.bytes(label)?;
    w.bytes(forward_label)?;
    w.u8(path_rate)?;
    w.bytes(&path_mtu.to_le_bytes())
}

/// Writes the clear-text header of a response into `buf` and returns its length
/// ([`resp_header_len`]); the raw Noise message follows it.
pub fn write_handshake_resp_header(
    buf: &mut [u8],
    label: &[u8],
    forward_label: &[u8],
    path_rate: u8,
    path_mtu: u16,
) -> Result<usize, Error> {
    let mut w = Writer::new(buf);
    write_resp_header(&mut w, label, forward_label, path_rate, path_mtu)?;
    Ok(w.len())
}

// ---------------------------------------------------------------------------------------------
// Path request and path refused (type 4)
// ---------------------------------------------------------------------------------------------

/// Type-4 flag bit 0: this is a [`PathRefused`], not a [`PathRequest`].
pub const PATH_FLAG_REFUSED: u8 = 0b001;
/// Type-4 flag bit 1: a trace ([`TraceRequest`], or with [`PATH_FLAG_REPLY`] a [`TraceReply`]).
/// Older nodes read trace packets as malformed path requests and drop them.
pub const PATH_FLAG_TRACE: u8 = 0b010;
/// Type-4 flag bit 2, with [`PATH_FLAG_TRACE`]: the answer to a trace request.
pub const PATH_FLAG_REPLY: u8 = 0b100;
/// Type-4 flags `0b011`: on-demand ML-KEM-768 key request ([`KemRequest`]).
pub const PATH_FLAG_KEM: u8 = PATH_FLAG_REFUSED | PATH_FLAG_TRACE;
/// Type-4 flags `0b111`: ML-KEM-768 key reply ([`KemReply`], single packet or chunk).
pub const PATH_FLAG_KEM_REPLY: u8 = PATH_FLAG_KEM | PATH_FLAG_REPLY;
/// Type-4 flags `0b101`: a fragment of a PQ [`HandshakeInit`] on a small-MTU path
/// ([`HandshakeFrag`]).
pub const PATH_FLAG_FRAG: u8 = PATH_FLAG_REFUSED | PATH_FLAG_REPLY;

/// `chunk_idx` value in [`KemRequest`] asking for all chunks of the KEM record.
pub const KEM_CHUNK_ALL: u8 = 0xFF;
/// Encoded length of a [`KemRequest`] without an area ID.
pub const KEM_REQUEST_LEN: usize = 2 + ADDRESS_LEN + REQUEST_ID_LEN + 3;
/// Header length of a [`KemReply`] before the chunk payload.
pub const KEM_REPLY_HEADER_LEN: usize = 1 + REQUEST_ID_LEN + 4;

/// Length of a path request's ID.
pub const REQUEST_ID_LEN: usize = 8;
/// Length of a path request.
pub const PATH_REQUEST_LEN: usize = 2 + ADDRESS_LEN + REQUEST_ID_LEN;

/// "Who has a path to this destination?": `[type=4][hops 1][destination 16][request ID 8]`.
///
/// It floods like an announce; the request ID suppresses duplicates. Trailing bytes are
/// [`Error::Malformed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathRequest<'a> {
    /// Hops travelled so far.
    pub hops: u8,
    /// The destination asked for.
    pub destination: &'a [u8; ADDRESS_LEN],
    /// Random ID chosen by the requester.
    pub request_id: &'a [u8; REQUEST_ID_LEN],
}

impl<'a> PathRequest<'a> {
    /// Parses a path request. Errors: the type-byte errors, [`Error::WrongPacketType`] for a
    /// [`PathRefused`], [`Error::UnsupportedFeature`], [`Error::UnexpectedEnd`],
    /// [`Error::Malformed`].
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags & (PATH_FLAG_REFUSED | PATH_FLAG_TRACE) != 0 {
            return Err(Error::WrongPacketType);
        }
        let hops = read_hops(&mut r)?;
        let destination = r.array()?;
        let request_id = r.array()?;
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(PathRequest {
            hops,
            destination,
            request_id,
        })
    }

    /// Serialises the request ([`PATH_REQUEST_LEN`] bytes).
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(buf);
        w.reserve(PATH_REQUEST_LEN)?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: 0,
        }
        .to_byte())?;
        write_hops(&mut w, self.hops)?;
        w.bytes(self.destination)?;
        w.bytes(self.request_id)?;
        Ok(w.len())
    }
}

/// Why a relay refused an initiation. Unknown values read as [`RefuseReason::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum RefuseReason {
    /// Unspecified or a reason this implementation doesn't know.
    Other = 0,
    /// No path to the destination.
    NoRoute = 1,
    /// No path meets the minimum rate.
    MinRate = 2,
    /// The outgoing interface's relay share is used up.
    Busy = 3,
    /// The hop limit was reached.
    HopLimit = 4,
    /// The next hop's MTU can't carry the initiation.
    TooBig = 5,
    /// An initiation routed by area that this backbone relay can
    /// route only back where it came from: the hop before should route that area another way.
    AreaRoute = 6,
}

impl RefuseReason {
    /// Decodes a reason byte.
    pub const fn from_u8(b: u8) -> Self {
        match b {
            1 => RefuseReason::NoRoute,
            2 => RefuseReason::MinRate,
            3 => RefuseReason::Busy,
            4 => RefuseReason::HopLimit,
            5 => RefuseReason::TooBig,
            6 => RefuseReason::AreaRoute,
            _ => RefuseReason::Other,
        }
    }
}

/// A relay's "no" to an initiation, sent back along the reverse labels:
/// `[type=4 | REFUSED][label: L][reason 1]`.
///
/// `label` is the receiver's (the initiator's link ID when it arrives there). Clear text and
/// unauthenticated: the initiator treats it as "try again later or elsewhere", never as proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathRefused<'a> {
    /// The receiving hop's label.
    pub label: &'a [u8],
    /// Why.
    pub reason: RefuseReason,
}

impl<'a> PathRefused<'a> {
    /// Parses a refusal whose label is `label_len` bytes.
    pub fn parse(packet: &'a [u8], label_len: usize) -> Result<Self, Error> {
        check_link_id_len(label_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_REFUSED {
            return Err(Error::WrongPacketType);
        }
        let label = r.take(label_len)?;
        let reason = RefuseReason::from_u8(r.u8()?);
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(PathRefused { label, reason })
    }

    /// Serialises the refusal (`2 + label length` bytes).
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        check_link_id_len(self.label.len())?;
        let mut w = Writer::new(buf);
        w.reserve(2 + self.label.len())?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_REFUSED,
        }
        .to_byte())?;
        w.bytes(self.label)?;
        w.u8(self.reason as u8)?;
        Ok(w.len())
    }
}

/// Length of a trace probe ID.
pub const TRACE_PROBE_LEN: usize = 4;

/// A trace probe following a session's labels:
/// `[type=4 | TRACE][label: L][ttl 1][probe id 4]`.
///
/// Each relay that knows `label` decrements `ttl`: above 0 it forwards the probe with the next
/// hop's label like data, otherwise it answers with a [`TraceReply`] along the reverse labels.
/// The session's far end always answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceRequest<'a> {
    /// The receiving hop's label.
    pub label: &'a [u8],
    /// Relays still to pass before one answers (1: the next relay answers).
    pub ttl: u8,
    /// Chosen by the sender to match the reply.
    pub probe: [u8; TRACE_PROBE_LEN],
}

impl<'a> TraceRequest<'a> {
    /// Parses a trace request whose label is `label_len` bytes.
    pub fn parse(packet: &'a [u8], label_len: usize) -> Result<Self, Error> {
        check_link_id_len(label_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_TRACE {
            return Err(Error::WrongPacketType);
        }
        let label = r.take(label_len)?;
        let ttl = r.u8()?;
        let probe = *r.array()?;
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(TraceRequest { label, ttl, probe })
    }

    /// Serialises the request (`6 + label length` bytes).
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        check_link_id_len(self.label.len())?;
        let mut w = Writer::new(buf);
        w.reserve(2 + self.label.len() + TRACE_PROBE_LEN)?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_TRACE,
        }
        .to_byte())?;
        w.bytes(self.label)?;
        w.u8(self.ttl)?;
        w.bytes(&self.probe)?;
        Ok(w.len())
    }
}

/// What answered a trace probe.
pub mod trace_kind {
    /// A relay on the path.
    pub const RELAY: u8 = 0;
    /// The session's far end.
    pub const DESTINATION: u8 = 1;
}

/// The answer to a [`TraceRequest`], sent back along the reverse labels:
/// `[type=4 | TRACE | REPLY][label: L][probe id 4][kind 1][rate 1][cost 1][queue ms 1]`.
///
/// Clear text and unauthenticated, like a refusal: diagnostics, never acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceReply<'a> {
    /// The receiving hop's label.
    pub label: &'a [u8],
    /// The request's probe ID.
    pub probe: [u8; TRACE_PROBE_LEN],
    /// [`trace_kind`]: relay or destination.
    pub kind: u8,
    /// Rate byte ([`crate::wire::rate`]) of the answering node's link towards the destination
    /// (a relay's outgoing interface; the far end's own interface).
    pub rate: u8,
    /// That interface's cost (saturated at 255).
    pub cost: u8,
    /// How long relayed packets wait in that interface's queue now, in ms (saturated at 255).
    pub queue_ms: u8,
}

/// Length of a trace reply after the label.
const TRACE_REPLY_TAIL: usize = TRACE_PROBE_LEN + 4;

impl<'a> TraceReply<'a> {
    /// Parses a trace reply whose label is `label_len` bytes.
    pub fn parse(packet: &'a [u8], label_len: usize) -> Result<Self, Error> {
        check_link_id_len(label_len)?;
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_TRACE | PATH_FLAG_REPLY {
            return Err(Error::WrongPacketType);
        }
        let label = r.take(label_len)?;
        let probe = *r.array()?;
        let (kind, rate, cost, queue_ms) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(TraceReply {
            label,
            probe,
            kind,
            rate,
            cost,
            queue_ms,
        })
    }

    /// Serialises the reply (`1 + label length + 8` bytes).
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        check_link_id_len(self.label.len())?;
        let mut w = Writer::new(buf);
        w.reserve(1 + self.label.len() + TRACE_REPLY_TAIL)?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_TRACE | PATH_FLAG_REPLY,
        }
        .to_byte())?;
        w.bytes(self.label)?;
        w.bytes(&self.probe)?;
        for b in [self.kind, self.rate, self.cost, self.queue_ms] {
            w.u8(b)?;
        }
        Ok(w.len())
    }
}

/// On-demand ML-KEM-768 key request:
/// `[type=4 | 0b011][hops 1 (bit 7 = area)][dest 16]{[area 8]}[request_id 8][chunk_idx 1][max_chunk u16 LE]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemRequest<'a> {
    /// Relays traversed so far (0 from initiator).
    pub hops: u8,
    /// Destination address whose identity's ML-KEM-768 key is requested.
    pub destination: &'a [u8; ADDRESS_LEN],
    /// Destination's area ID when crossing the backbone (hop byte bit 7).
    pub area: Option<&'a [u8; AREA_ID_LEN]>,
    /// Random request ID matched by [`KemReply`].
    pub request_id: &'a [u8; REQUEST_ID_LEN],
    /// [`KEM_CHUNK_ALL`] (`0xFF`) for all chunks, or `0..N` for a specific missing chunk.
    pub chunk_idx: u8,
    /// Largest chunk payload bytes every hop along the path can carry back.
    pub max_chunk: u16,
}

impl<'a> KemRequest<'a> {
    /// Parses a [`KemRequest`].
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_KEM {
            return Err(Error::WrongPacketType);
        }
        let (hops, has_area) = read_init_hops(&mut r)?;
        let destination = r.array()?;
        let area = if has_area { Some(r.array()?) } else { None };
        let request_id = r.array()?;
        let chunk_idx = r.u8()?;
        let max_chunk = u16::from_le_bytes(*r.array()?);
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(KemRequest {
            hops,
            destination,
            area,
            request_id,
            chunk_idx,
            max_chunk,
        })
    }

    /// Encoded length (`29`, or `37` with an area ID).
    pub fn encoded_len(&self) -> usize {
        KEM_REQUEST_LEN + self.area.map_or(0, |_| AREA_ID_LEN)
    }

    /// Serialises the request.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.hops > HOPS_MASK {
            return Err(Error::ValueTooLarge);
        }
        let mut w = Writer::new(buf);
        w.reserve(self.encoded_len())?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_KEM,
        }
        .to_byte())?;
        w.u8(self.hops
            | if self.area.is_some() {
                HOP_FLAG_AREA
            } else {
                0
            })?;
        w.bytes(self.destination)?;
        if let Some(a) = self.area {
            w.bytes(a)?;
        }
        w.bytes(self.request_id)?;
        w.u8(self.chunk_idx)?;
        w.bytes(&self.max_chunk.to_le_bytes())?;
        Ok(w.len())
    }
}

/// On-demand ML-KEM-768 key reply chunk:
/// `[type=4 | 0b111][request_id 8][chunk_idx 1][total_chunks 1][offset u16 LE][data...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemReply<'a> {
    /// Echoed request ID.
    pub request_id: &'a [u8; REQUEST_ID_LEN],
    /// Zero-based chunk index (`< total_chunks`).
    pub chunk_idx: u8,
    /// Total chunks in the 1 248-byte signed KEM record (`>= 1`).
    pub total_chunks: u8,
    /// Byte offset of `data` inside the 1 248-byte record.
    pub offset: u16,
    /// Chunk bytes.
    pub data: &'a [u8],
}

impl<'a> KemReply<'a> {
    /// Parses a [`KemReply`].
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_KEM_REPLY {
            return Err(Error::WrongPacketType);
        }
        let request_id = r.array()?;
        let chunk_idx = r.u8()?;
        let total_chunks = r.u8()?;
        let offset = u16::from_le_bytes(*r.array()?);
        let data = r.rest();
        if total_chunks == 0 {
            if offset != 0 || !data.is_empty() {
                return Err(Error::Malformed);
            }
        } else if chunk_idx >= total_chunks
            || data.is_empty()
            || usize::from(offset).saturating_add(data.len()) > KEM_RECORD_LEN
        {
            return Err(Error::Malformed);
        }
        Ok(KemReply {
            request_id,
            chunk_idx,
            total_chunks,
            offset,
            data,
        })
    }

    /// Serialises the reply chunk.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.total_chunks == 0 {
            if self.offset != 0 || !self.data.is_empty() {
                return Err(Error::Malformed);
            }
        } else if self.chunk_idx >= self.total_chunks
            || self.data.is_empty()
            || usize::from(self.offset).saturating_add(self.data.len()) > KEM_RECORD_LEN
        {
            return Err(Error::Malformed);
        }
        let mut w = Writer::new(buf);
        w.reserve(KEM_REPLY_HEADER_LEN + self.data.len())?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_KEM_REPLY,
        }
        .to_byte())?;
        w.bytes(self.request_id)?;
        w.u8(self.chunk_idx)?;
        w.u8(self.total_chunks)?;
        w.bytes(&self.offset.to_le_bytes())?;
        w.bytes(self.data)?;
        Ok(w.len())
    }
}

/// Fragment of a PQ [`HandshakeInit`] sent on a small-MTU path when the destination requires
/// post-quantum:
/// `[type=4 | 0b101][hops 1 (bit 7 = area)][min_rate 1][path_rate 1][reverse_rate 1][path_mtu u16 LE][dest 16]{[area 8]}[label_len-1: 1][reverse_label: L][frag_idx 1][frag_total 1][offset u16 LE][chunk...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeFrag<'a> {
    /// Number of relays traversed since the initiator.
    pub hops: u8,
    /// Minimum rate the initiator requests, encoded by [`super::rate`].
    pub min_rate: u8,
    /// Slowest rate so far toward the responder.
    pub path_rate: u8,
    /// Slowest rate so far toward the initiator.
    pub reverse_rate: u8,
    /// Largest packet all links so far can carry, or [`NO_MTU`].
    pub path_mtu: u16,
    /// Address of the destination being contacted.
    pub destination: &'a [u8; ADDRESS_LEN],
    /// Destination area supplied by the boundary, when present.
    pub area: Option<&'a [u8; AREA_ID_LEN]>,
    /// Label requested by the previous hop for traffic toward the initiator.
    pub reverse_label: &'a [u8],
    /// Index of this fragment in the initiation.
    pub frag_idx: u8,
    /// Total number of fragments in the initiation.
    pub frag_total: u8,
    /// Byte offset inside the Noise initiation body (starting at `suite`).
    pub offset: u16,
    /// Bytes of the initiation body starting at `offset`.
    pub chunk: &'a [u8],
}

/// Header length of a [`HandshakeFrag`] without an area ID.
pub const fn handshake_frag_header_len(label_len: usize) -> usize {
    7 + ADDRESS_LEN + 1 + label_len + 4
}

impl<'a> HandshakeFrag<'a> {
    /// Parses a [`HandshakeFrag`].
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Path)?;
        if tb.flags != PATH_FLAG_FRAG {
            return Err(Error::WrongPacketType);
        }
        let (hops, has_area) = read_init_hops(&mut r)?;
        let min_rate = r.u8()?;
        let path_rate = r.u8()?;
        let reverse_rate = r.u8()?;
        let path_mtu = u16::from_le_bytes(*r.array()?);
        let destination = r.array()?;
        let area = if has_area { Some(r.array()?) } else { None };
        let l_byte = r.u8()?;
        let label_len = usize::from(l_byte) + 1;
        check_link_id_len(label_len)?;
        let reverse_label = r.take(label_len)?;
        let frag_idx = r.u8()?;
        let frag_total = r.u8()?;
        let offset = u16::from_le_bytes(*r.array()?);
        let chunk = r.rest();
        if frag_total == 0 || frag_idx >= frag_total || chunk.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(HandshakeFrag {
            hops,
            min_rate,
            path_rate,
            reverse_rate,
            path_mtu,
            destination,
            area,
            reverse_label,
            frag_idx,
            frag_total,
            offset,
            chunk,
        })
    }

    /// Header length before `chunk`.
    pub fn header_len(&self) -> usize {
        handshake_frag_header_len(self.reverse_label.len()) + self.area.map_or(0, |_| AREA_ID_LEN)
    }

    /// Serialises the fragment.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        check_link_id_len(self.reverse_label.len())?;
        if self.hops > HOPS_MASK
            || self.frag_total == 0
            || self.frag_idx >= self.frag_total
            || self.chunk.is_empty()
        {
            return Err(Error::Malformed);
        }
        let mut w = Writer::new(buf);
        w.reserve(self.header_len() + self.chunk.len())?;
        w.u8(TypeByte {
            packet_type: PacketType::Path,
            flags: PATH_FLAG_FRAG,
        }
        .to_byte())?;
        w.u8(self.hops
            | if self.area.is_some() {
                HOP_FLAG_AREA
            } else {
                0
            })?;
        w.u8(self.min_rate)?;
        w.u8(self.path_rate)?;
        w.u8(self.reverse_rate)?;
        w.bytes(&self.path_mtu.to_le_bytes())?;
        w.bytes(self.destination)?;
        if let Some(a) = self.area {
            w.bytes(a)?;
        }
        w.u8((self.reverse_label.len() - 1) as u8)?;
        w.bytes(self.reverse_label)?;
        w.u8(self.frag_idx)?;
        w.u8(self.frag_total)?;
        w.bytes(&self.offset.to_le_bytes())?;
        w.bytes(self.chunk)?;
        Ok(w.len())
    }
}

/// Transport-parameter IDs used in the handshake payload.
pub mod param {
    /// The sender's chosen link ID (1–8 bytes, raw). Mandatory.
    pub const LINK_ID: u64 = 0x00;
    /// Largest packet the sender is willing to receive, in bytes (varint).
    pub const MAX_PACKET_SIZE: u64 = 0x01;
    /// Initial session-level flow-control credit, in bytes (varint).
    pub const INITIAL_MAX_DATA: u64 = 0x02;
    /// Initial per-stream flow-control credit, in bytes (varint).
    pub const INITIAL_MAX_STREAM_DATA: u64 = 0x03;
    /// Initial credit for bidirectional streams: how many the peer may open (varint). It
    /// grows with MAX_STREAMS frames.
    pub const MAX_STREAMS: u64 = 0x04;
    /// Initial credit for unidirectional streams (varint; M2). It grows with MAX_STREAMS
    /// frames.
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x05;
    /// Optional flag (varint `1`, omitted when false): at least one hop along the path recovers
    /// frames per hop (`arq=on`). Old parsers skip unknown IDs.
    pub const HOP_RECOVERY: u64 = 0x06;
    /// Early data (initiation only): the initiator's Unix time in
    /// milliseconds (u64 LE) ‖ one datagram for the responder's application.
    pub const EARLY_DATA: u64 = 0x07;
    /// The responder delivered the initiation's early data (response only; empty value).
    pub const EARLY_ACCEPTED: u64 = 0x08;
    /// The extensions the sender supports: a list of varints (`docs/spec/transport.md` §7). A
    /// frame type or key phase added after 1.0.0 is used only when the peer lists its extension.
    pub const EXTENSIONS: u64 = 0x09;

    /// The `n`th reserved ID, `27 + 31·n` (`docs/spec/transport.md` §7.1): never given a
    /// meaning, and sent now and then so that receivers keep skipping unknown parameters.
    pub const fn grease(n: u32) -> u64 {
        27 + 31 * n as u64
    }

    /// Whether `id` is one of the reserved IDs ([`grease`]).
    pub const fn is_grease(id: u64) -> bool {
        id % 31 == 27
    }
}

/// The `n`th reserved hop sub-kind (`n` in 0–7: 27, 58, …, 244; `docs/spec/wire.md` §9): never
/// given a meaning, sent now and then so that receivers keep dropping unknown sub-kinds.
pub const fn grease_hop_kind(n: u8) -> u8 {
    27 + 31 * (n % 8)
}

/// The plaintext of a handshake payload: the sender's link ID and transport parameters.
///
/// Encoding: a sequence of `(id varint, length varint, value)` TLVs filling the whole
/// plaintext, as in QUIC's transport-parameters extension. Integer parameters hold a single
/// varint whose encoding fills the value exactly. IDs are listed in [`param`].
///
/// - `link_id` is mandatory (decode fails with [`Error::Malformed`] without it).
/// - The other parameters are optional; `None` means "not sent", and the session layer
///   applies its defaults. (The doc defines no defaults, so this layer doesn't invent any.)
/// - Unknown IDs are skipped, so later versions can add parameters (for instance 0-RTT
///   application data for DECIDED Q3 could become a parameter, which old nodes would skip).
/// - A known parameter appearing twice is [`Error::Malformed`] (QUIC treats that as an
///   error too; accepting it would let two parsers disagree on which one wins).
///
/// The doc says "the payload carries each side's chosen link ID and transport parameters"
/// without a layout; carrying the link ID as parameter 0 is the simplest reading (one
/// format, no separate fixed field).
///
/// The struct is `#[non_exhaustive]` so later parameters can be added without breaking the API:
/// outside this crate, start from [`TransportParams::new`] and set the fields you need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransportParams<'a> {
    /// The sender's link ID: the peer puts it on every data packet it sends to the sender.
    pub link_id: &'a [u8],
    /// Largest packet the sender can receive.
    pub max_packet_size: Option<u64>,
    /// Initial session-level flow-control window.
    pub initial_max_data: Option<u64>,
    /// Initial per-stream flow-control window.
    pub initial_max_stream_data: Option<u64>,
    /// Number of bidirectional streams the peer may open (initial credit).
    pub max_streams: Option<u64>,
    /// Number of unidirectional streams the peer may open (initial credit).
    pub max_streams_uni: Option<u64>,
    /// Whether the path includes an `arq=on` hop (`param::HOP_RECOVERY`).
    pub hop_recovery: bool,
    /// Early data ([`param::EARLY_DATA`]): the initiator's Unix time (ms) and a datagram.
    pub early: Option<(u64, &'a [u8])>,
    /// The responder delivered the early data ([`param::EARLY_ACCEPTED`]).
    pub early_accepted: bool,
    /// The extensions the sender supports ([`param::EXTENSIONS`]): varints one after another
    /// (`encode` refuses a list that ends inside one; when decoding, such a last number is
    /// ignored). Empty when the parameter is absent. Read with
    /// [`TransportParams::extensions`] and [`TransportParams::supports`].
    pub extensions: &'a [u8],
}

impl<'a> TransportParams<'a> {
    /// Parameters with this link ID and every other parameter absent (`None`, `false`, empty).
    pub const fn new(link_id: &'a [u8]) -> Self {
        Self {
            link_id,
            max_packet_size: None,
            initial_max_data: None,
            initial_max_stream_data: None,
            max_streams: None,
            max_streams_uni: None,
            hop_recovery: false,
            early: None,
            early_accepted: false,
            extensions: &[],
        }
    }

    /// Decodes a handshake payload plaintext.
    pub fn decode(plaintext: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(plaintext);
        let mut link_id = None;
        let mut ints: [Option<u64>; 5] = [None; 5];
        let mut hop_recovery: Option<bool> = None;
        let mut early = None;
        let mut early_accepted = false;
        let mut extensions = None;
        while !r.is_empty() {
            let id = r.varint()?;
            let value = r.varint_prefixed()?;
            match id {
                param::LINK_ID => {
                    if link_id.is_some() {
                        return Err(Error::Malformed);
                    }
                    check_link_id_len(value.len())?;
                    link_id = Some(value);
                }
                param::MAX_PACKET_SIZE..=param::INITIAL_MAX_STREAMS_UNI => {
                    // In range 1..=5 by the match arm.
                    let slot = ints.get_mut((id - 1) as usize).ok_or(Error::Malformed)?;
                    if slot.is_some() {
                        return Err(Error::Malformed);
                    }
                    let (v, used) = varint::decode(value).map_err(|_| Error::Malformed)?;
                    if used != value.len() {
                        return Err(Error::Malformed);
                    }
                    *slot = Some(v);
                }
                param::HOP_RECOVERY => {
                    if hop_recovery.is_some() {
                        return Err(Error::Malformed);
                    }
                    let (v, used) = varint::decode(value).map_err(|_| Error::Malformed)?;
                    if used != value.len() {
                        return Err(Error::Malformed);
                    }
                    hop_recovery = Some(v != 0);
                }
                param::EARLY_DATA => {
                    if early.is_some() || value.len() < 8 {
                        return Err(Error::Malformed);
                    }
                    let (t, d) = value.split_at(8);
                    early = Some((
                        u64::from_le_bytes(t.try_into().map_err(|_| Error::Malformed)?),
                        d,
                    ));
                }
                param::EARLY_ACCEPTED => {
                    if early_accepted || !value.is_empty() {
                        return Err(Error::Malformed);
                    }
                    early_accepted = true;
                }
                param::EXTENSIONS => {
                    if extensions.is_some() {
                        return Err(Error::Malformed);
                    }
                    // Not checked here (a loop in this loop): `extensions()` stops at a number
                    // cut short.
                    extensions = Some(value);
                }
                _ => {} // Unknown parameter: skipped.
            }
        }
        let [
            max_packet_size,
            initial_max_data,
            initial_max_stream_data,
            max_streams,
            max_streams_uni,
        ] = ints;
        Ok(TransportParams {
            link_id: link_id.ok_or(Error::Malformed)?,
            max_packet_size,
            initial_max_data,
            initial_max_stream_data,
            max_streams,
            max_streams_uni,
            hop_recovery: hop_recovery.unwrap_or(false),
            early,
            early_accepted,
            extensions: extensions.unwrap_or(&[]),
        })
    }

    /// The extension numbers the sender listed, in order. Unknown numbers are the caller's to
    /// ignore. Stops at the first byte that isn't a whole varint (none, after `decode`).
    pub fn extensions(&self) -> impl Iterator<Item = u64> + '_ {
        let mut rest = self.extensions;
        core::iter::from_fn(move || {
            let (v, used) = varint::decode(rest).ok()?;
            rest = &rest[used..];
            Some(v)
        })
    }

    /// Whether the sender listed extension `ext`.
    pub fn supports(&self, ext: u64) -> bool {
        self.extensions().any(|e| e == ext)
    }

    fn int_params(&self) -> [(u64, Option<u64>); 6] {
        [
            (param::MAX_PACKET_SIZE, self.max_packet_size),
            (param::INITIAL_MAX_DATA, self.initial_max_data),
            (param::INITIAL_MAX_STREAM_DATA, self.initial_max_stream_data),
            (param::MAX_STREAMS, self.max_streams),
            (param::INITIAL_MAX_STREAMS_UNI, self.max_streams_uni),
            (param::HOP_RECOVERY, self.hop_recovery.then_some(1)),
        ]
    }

    /// Length of [`TransportParams::encode`]'s output.
    pub fn encoded_len(&self) -> usize {
        let mut len = varint::encoded_len(param::LINK_ID)
            + varint::encoded_len(self.link_id.len() as u64)
            + self.link_id.len();
        for (id, value) in self.int_params() {
            if let Some(v) = value {
                let vlen = varint::encoded_len(v);
                len += varint::encoded_len(id) + varint::encoded_len(vlen as u64) + vlen;
            }
        }
        if let Some((_, d)) = self.early {
            len += varint::encoded_len(param::EARLY_DATA)
                + varint::encoded_len(8 + d.len() as u64)
                + 8
                + d.len();
        }
        if self.early_accepted {
            len += varint::encoded_len(param::EARLY_ACCEPTED) + 1;
        }
        if !self.extensions.is_empty() {
            len += varint::encoded_len(param::EXTENSIONS)
                + varint::encoded_len(self.extensions.len() as u64)
                + self.extensions.len();
        }
        len
    }

    /// Encodes the parameters (link ID first, then the integers in ID order; absent ones are
    /// omitted). Errors: [`Error::InvalidLinkIdLen`], [`Error::ValueTooLarge`] for a value
    /// above `2^62 - 1`, [`Error::Malformed`] for `extensions` that aren't whole varints,
    /// [`Error::BufferTooSmall`].
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, Error> {
        check_link_id_len(self.link_id.len())?;
        let mut rest = self.extensions;
        while !rest.is_empty() {
            let (_, used) = varint::decode(rest).map_err(|_| Error::Malformed)?;
            rest = &rest[used..];
        }
        let mut w = Writer::new(buf);
        w.varint(param::LINK_ID)?;
        w.varint_prefixed(self.link_id)?;
        for (id, value) in self.int_params() {
            if let Some(v) = value {
                if v > varint::MAX {
                    return Err(Error::ValueTooLarge);
                }
                w.varint(id)?;
                w.varint(varint::encoded_len(v) as u64)?;
                w.varint(v)?;
            }
        }
        if let Some((t, d)) = self.early {
            w.varint(param::EARLY_DATA)?;
            w.varint(8 + d.len() as u64)?;
            w.u64_le(t)?;
            w.bytes(d)?;
        }
        if self.early_accepted {
            w.varint(param::EARLY_ACCEPTED)?;
            w.varint(0)?;
        }
        if !self.extensions.is_empty() {
            w.varint(param::EXTENSIONS)?;
            w.varint_prefixed(self.extensions)?;
        }
        Ok(w.len())
    }
}

// ---------------------------------------------------------------------------------------------
// Announce (path metric:
// ---------------------------------------------------------------------------------------------

/// What an announce says about the path it came along, up to the node that sent it: relays
/// rewrite it, so it is outside the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMetric {
    /// Relays the announce went through (0 from the destination itself).
    pub hops: u8,
    /// Sum of the interface costs along the path (varint on the wire).
    pub cost: u64,
    /// The path's bottleneck rate ([`super::rate`]).
    pub rate: u8,
    /// Whether at least one hop along the path recovers frames per hop (`arq=on`,
    /// [`HOP_FLAG_ARQ`]).
    pub arq: bool,
}

impl PathMetric {
    /// What the destination itself sends: no hops, no cost, no rate limit yet.
    pub const ORIGIN: PathMetric = PathMetric {
        hops: 0,
        cost: 0,
        rate: super::rate::UNLIMITED,
        arq: false,
    };

    /// Encoded length.
    pub const fn encoded_len(&self) -> usize {
        2 + varint::encoded_len(self.cost)
    }
}

/// Announce flag bit 0: a **global** announce: the destination may
/// be published beyond its area, and its area ID follows the sequence number (signed, like the
/// type byte).
pub const ANNOUNCE_FLAG_GLOBAL: u8 = 0b001;

/// Announce flag bit 1: a signed 1-byte capability mask (`ANNOUNCE_CAP_*`) follows the
/// sequence number (and area ID, if [`ANNOUNCE_FLAG_GLOBAL`] is set). Omitted when 0, keeping
/// plain announces at 117 bytes.
pub const ANNOUNCE_FLAG_CAPS: u8 = 0b010;

/// Signed announce capability bit 0: hardware AES-256-GCM data packets (suites 2 and 3,
pub const ANNOUNCE_CAP_AES_GCM: u8 = 0x01;
/// Signed announce capability bit 1: early data in initiations.
pub const ANNOUNCE_CAP_EARLY_DATA: u8 = 0x02;
/// Signed announce capability bit 2: hybrid post-quantum ML-KEM-768 key exchange supported
/// (suites 1 and 3).
pub const ANNOUNCE_CAP_PQ: u8 = 0x04;
/// Signed announce capability bit 3: post-quantum key exchange required even on paths with
/// MTU < 1 280 B (fragmented handshake).
pub const ANNOUNCE_CAP_PQ_REQUIRED: u8 = 0x08;
/// Signed announce capability bit 4: the destination has a **version-2 address**: its 32-byte
/// post-quantum ID follows the capability byte (signed), and the address is `Address::derive_v2(pk,
/// pq_id, name_hash)`.
pub const ANNOUNCE_CAP_PQ_ID: u8 = 0x10;
/// Signed announce capability bit 5: the destination accepts the suites that authenticate the
/// initiator with ML-KEM too (suites 5 and 7).
pub const ANNOUNCE_CAP_PQ_AUTH: u8 = 0x20;
/// Length of the post-quantum ID in an announce with [`ANNOUNCE_CAP_PQ_ID`].
pub const PQ_ID_LEN: usize = 32;
/// Signed announce capability bit 6: a 32-byte hash-chain token for the announce's slot follows
/// the post-quantum ID (signed), and the sequence is a multiple of [`CHAIN_SLOT_MS`]
/// ("Post-quantum announces").
pub const ANNOUNCE_CAP_PQ_CHAIN: u8 = 0x40;
/// Length of an announce's chain token ([`ANNOUNCE_CAP_PQ_CHAIN`]).
pub const CHAIN_TOKEN_LEN: usize = 32;
/// A chain announce's sequence is its slot times this (8 s in ms).
pub const CHAIN_SLOT_MS: u64 = 8_000;
/// Signed announce capability bit 7: another capability byte follows ([`Announce::caps_more`]).
/// Each further byte carries 7 more capability bits in its bits 0–6 (cap bits 7–13, 14–20,
/// 21–27) and has bit 7 set when yet another follows. None is defined in 1.0.0; receivers
/// ignore cap bits they don't know.
pub const ANNOUNCE_CAP_MORE: u8 = 0x80;
/// The most capability bytes that may follow the first ([`ANNOUNCE_CAP_MORE`]).
pub const MAX_CAP_MORE: usize = 3;

/// A parsed announce:
/// `[type=3 | flags][public key 32][name hash 8][sequence u64 LE]{[area ID 8] if G}{[caps 1] if C}{[pq id 32] if caps has PQ_ID}{[chain token 32] if caps has PQ_CHAIN}[app data len varint][app data][signature 64][hops 1][cost varint][rate 1]`.
///
/// The signature covers every byte before it ([`Announce::signed_bytes`]); the [`PathMetric`]
/// after it is unsigned because relays change it. (An earlier draft put the metric
/// right after the type byte; at the tail the signed bytes stay one contiguous slice, so
/// signing needs no copy and a relay rewrites the metric by truncating and appending.) Bytes
/// after the metric make the packet [`Error::Malformed`].
///
/// Parsing doesn't verify the signature; the identity layer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announce<'a> {
    /// The destination's Ed25519 public key.
    pub public_key: &'a [u8; KEY_LEN],
    /// The destination's name hash.
    pub name_hash: &'a [u8; NAME_HASH_LEN],
    /// Strictly increasing per destination; receivers drop older or equal values.
    pub sequence: u64,
    /// A global announce's area ID ([`ANNOUNCE_FLAG_GLOBAL`]); `None` for a local one.
    pub area: Option<&'a [u8; AREA_ID_LEN]>,
    /// Signed destination capability bits (`ANNOUNCE_CAP_*`, 0 when [`ANNOUNCE_FLAG_CAPS`] is clear).
    pub caps: u8,
    /// The capability bytes after the first, when it has [`ANNOUNCE_CAP_MORE`] (at most
    /// [`MAX_CAP_MORE`]; empty otherwise). Read with [`Announce::has_cap`].
    pub caps_more: &'a [u8],
    /// The post-quantum ID of a version-2 destination ([`ANNOUNCE_CAP_PQ_ID`]).
    pub pq_id: Option<&'a [u8; PQ_ID_LEN]>,
    /// The hash-chain token of the announce's slot ([`ANNOUNCE_CAP_PQ_CHAIN`]).
    pub chain: Option<&'a [u8; CHAIN_TOKEN_LEN]>,
    /// Application data (may be empty).
    pub app_data: &'a [u8],
    /// Ed25519 signature over [`Announce::signed_bytes`].
    pub signature: &'a [u8; SIGNATURE_LEN],
    /// The path so far (unsigned).
    pub path: PathMetric,
    signed: &'a [u8],
}

impl<'a> Announce<'a> {
    /// Whether capability bit `bit` is set: bits 0–6 in [`Announce::caps`], then 7 per byte of
    /// [`Announce::caps_more`]. Bit 7 of each byte (another byte follows) isn't a capability.
    pub fn has_cap(&self, bit: u32) -> bool {
        let (byte, pos) = ((bit / 7) as usize, bit % 7);
        let b = if byte == 0 {
            self.caps
        } else {
            match self.caps_more.get(byte - 1) {
                Some(&b) => b,
                None => return false,
            }
        };
        b & (1 << pos) != 0
    }

    /// Parses an announce. Unknown flag bits are ignored (but they are signed). Errors include
    /// [`Error::UnsupportedFeature`] for the area flag in the hop byte.
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(packet);
        let tb = expect_type(&mut r, PacketType::Announce)?;
        let public_key = r.array()?;
        let name_hash = r.array()?;
        let sequence = r.u64_le()?;
        let area = if tb.flags & ANNOUNCE_FLAG_GLOBAL != 0 {
            Some(r.array()?)
        } else {
            None
        };
        let caps = if tb.flags & ANNOUNCE_FLAG_CAPS != 0 {
            let c = r.u8()?;
            if c == 0 {
                return Err(Error::Malformed);
            }
            c
        } else {
            0
        };
        let caps_more = if caps & ANNOUNCE_CAP_MORE != 0 {
            let rest = r.remaining();
            let mut n = 0;
            loop {
                let b = r.u8()?;
                n += 1;
                if b & ANNOUNCE_CAP_MORE == 0 {
                    // The last byte carries a bit, as the first must (canonical form).
                    if b == 0 {
                        return Err(Error::Malformed);
                    }
                    break;
                }
                if n == MAX_CAP_MORE {
                    return Err(Error::Malformed);
                }
            }
            rest.get(..n).ok_or(Error::UnexpectedEnd)?
        } else {
            &[]
        };
        let pq_id = if caps & ANNOUNCE_CAP_PQ_ID != 0 {
            Some(r.array()?)
        } else {
            None
        };
        let chain = if caps & ANNOUNCE_CAP_PQ_CHAIN != 0 {
            if !sequence.is_multiple_of(CHAIN_SLOT_MS) {
                return Err(Error::Malformed);
            }
            Some(r.array()?)
        } else {
            None
        };
        let app_data = r.varint_prefixed()?;
        let signed_len = packet.len() - r.remaining().len();
        let signature = r.array()?;
        let hop_byte = r.u8()?;
        if hop_byte & HOP_FLAG_AREA != 0 {
            return Err(Error::UnsupportedFeature);
        }
        let hops = hop_byte & HOPS_MASK;
        let arq = hop_byte & HOP_FLAG_ARQ != 0;
        let cost = r.varint()?;
        let rate = r.u8()?;
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        let signed = packet.get(..signed_len).ok_or(Error::UnexpectedEnd)?;
        Ok(Announce {
            public_key,
            name_hash,
            sequence,
            area,
            caps,
            caps_more,
            pq_id,
            chain,
            app_data,
            signature,
            path: PathMetric {
                hops,
                cost,
                rate,
                arq,
            },
            signed,
        })
    }

    /// Every byte before the signature: what the signature covers.
    pub fn signed_bytes(&self) -> &'a [u8] {
        self.signed
    }

    /// Where the path metric starts (signed bytes + signature).
    pub fn metric_offset(&self) -> usize {
        self.signed.len() + SIGNATURE_LEN
    }
}

/// Total length of an announce carrying `app_data_len` bytes of app data, as the destination
/// sends it ([`PathMetric::ORIGIN`]; 117 bytes with no app data). A global announce is
/// [`AREA_ID_LEN`] bytes longer.
pub const fn announce_len(app_data_len: usize) -> usize {
    1 + KEY_LEN
        + NAME_HASH_LEN
        + 8
        + varint::encoded_len(app_data_len as u64)
        + app_data_len
        + SIGNATURE_LEN
        + PathMetric::ORIGIN.encoded_len()
}

fn write_metric(w: &mut Writer<'_>, m: &PathMetric) -> Result<(), Error> {
    if m.cost > varint::MAX || m.hops > HOPS_MASK {
        return Err(Error::ValueTooLarge);
    }
    w.u8(m.hops | if m.arq { HOP_FLAG_ARQ } else { 0 })?;
    w.varint(m.cost)?;
    w.u8(m.rate)
}

/// Writes an announce, calling `sign` on the bytes to be signed and appending its result and
/// [`PathMetric::ORIGIN`].
///
/// The closure keeps signing out of the wire layer: the identity layer passes something like
/// `|msg| keypair.sign(msg)`. Returns the total length. Errors: [`Error::BufferTooSmall`]
/// (checked before `sign` is called).
pub fn write_announce(
    buf: &mut [u8],
    public_key: &[u8; KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    sequence: u64,
    app_data: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_LEN],
) -> Result<usize, Error> {
    write_announce_area(buf, public_key, name_hash, sequence, None, app_data, sign)
}

/// [`write_announce`] for a global announce when `area` is set ([`ANNOUNCE_FLAG_GLOBAL`] and
/// the area ID after the sequence number).
pub fn write_announce_area(
    buf: &mut [u8],
    public_key: &[u8; KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    app_data: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_LEN],
) -> Result<usize, Error> {
    write_announce_caps(
        buf, public_key, name_hash, sequence, area, 0, None, app_data, sign,
    )
}

/// [`write_announce_area`] with a signed capability mask (`ANNOUNCE_CAP_*`). When `caps == 0`,
/// [`ANNOUNCE_FLAG_CAPS`] is left clear and no capability byte is written (117 B empty announce).
#[allow(clippy::too_many_arguments)]
pub fn write_announce_caps(
    buf: &mut [u8],
    public_key: &[u8; KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    caps: u8,
    pq_id: Option<&[u8; PQ_ID_LEN]>,
    app_data: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_LEN],
) -> Result<usize, Error> {
    write_announce_chain(
        buf, public_key, name_hash, sequence, area, caps, pq_id, None, app_data, sign,
    )
}

/// [`write_announce_caps`] with a hash-chain token ([`ANNOUNCE_CAP_PQ_CHAIN`]; the sequence
/// must then be a multiple of [`CHAIN_SLOT_MS`], else [`Error::Malformed`]).
#[allow(clippy::too_many_arguments)]
pub fn write_announce_chain(
    buf: &mut [u8],
    public_key: &[u8; KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    sequence: u64,
    area: Option<&[u8; AREA_ID_LEN]>,
    caps: u8,
    pq_id: Option<&[u8; PQ_ID_LEN]>,
    chain: Option<&[u8; CHAIN_TOKEN_LEN]>,
    app_data: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_LEN],
) -> Result<usize, Error> {
    // Capability bytes after the first aren't written: 1.0.0 defines none.
    if caps & ANNOUNCE_CAP_MORE != 0 {
        return Err(Error::Malformed);
    }
    // The post-quantum ID and the token are present exactly when their bits say so.
    let caps = if pq_id.is_some() {
        caps | ANNOUNCE_CAP_PQ_ID
    } else {
        caps & !ANNOUNCE_CAP_PQ_ID
    };
    let caps = if chain.is_some() {
        caps | ANNOUNCE_CAP_PQ_CHAIN
    } else {
        caps & !ANNOUNCE_CAP_PQ_CHAIN
    };
    if chain.is_some() && !sequence.is_multiple_of(CHAIN_SLOT_MS) {
        return Err(Error::Malformed);
    }
    let mut w = Writer::new(buf);
    w.reserve(
        announce_len(app_data.len())
            + area.map_or(0, |_| AREA_ID_LEN)
            + usize::from(caps != 0)
            + pq_id.map_or(0, |_| PQ_ID_LEN)
            + chain.map_or(0, |_| CHAIN_TOKEN_LEN),
    )?;
    let flags = if area.is_some() {
        ANNOUNCE_FLAG_GLOBAL
    } else {
        0
    } | if caps != 0 { ANNOUNCE_FLAG_CAPS } else { 0 };
    w.u8(TypeByte {
        packet_type: PacketType::Announce,
        flags,
    }
    .to_byte())?;
    w.bytes(public_key)?;
    w.bytes(name_hash)?;
    w.u64_le(sequence)?;
    if let Some(a) = area {
        w.bytes(a)?;
    }
    if caps != 0 {
        w.u8(caps)?;
    }
    if let Some(id) = pq_id {
        w.bytes(id)?;
    }
    if let Some(t) = chain {
        w.bytes(t)?;
    }
    w.varint_prefixed(app_data)?;
    let signature = sign(w.written());
    w.bytes(&signature)?;
    write_metric(&mut w, &PathMetric::ORIGIN)?;
    Ok(w.len())
}

/// Replaces the path metric of the announce in `buf[..len]` (a relay forwarding it) and
/// returns the new length. The signed part is untouched. Errors: the parse errors,
/// [`Error::ValueTooLarge`], [`Error::BufferTooSmall`].
pub fn rewrite_announce_metric(
    buf: &mut [u8],
    len: usize,
    metric: &PathMetric,
) -> Result<usize, Error> {
    let at = Announce::parse(buf.get(..len).ok_or(Error::UnexpectedEnd)?)?.metric_offset();
    let mut w = Writer::new(buf.get_mut(at..).ok_or(Error::BufferTooSmall)?);
    write_metric(&mut w, metric)?;
    Ok(at + w.len())
}

// ---------------------------------------------------------------------------------------------
// Control packets: between direct neighbours only, never relayed
// ---------------------------------------------------------------------------------------------

/// `type | 19 zero bytes`: "which address do you see me at?" Padded so that the reply is
/// never larger (no amplification). The driver answers it; nodes never see it.
pub const CONTROL_ECHO_REQUEST: u8 = 0;
/// `type | address bytes (at most 19)`: the requester's address as the sender saw it
/// (the driver's encoding: IPv4 + port, 6 bytes, or IPv6 + port, 18 bytes).
pub const CONTROL_ECHO_REPLY: u8 = 1;
/// `type | link ID | token (16)`: hole punching. Sent straight to a peer's public address to
/// open the sender's NAT; the receiving node checks the token (bound to the session) and
/// probes the sender's address as a new path (Q3).
pub const CONTROL_PUNCH: u8 = 2;
/// `type | version 0 | flags | port u16 BE | network tag (8)`: LAN discovery,
/// multicast to the discovery group; never seen by a node.
pub const CONTROL_BEACON: u8 = 3;
/// Pairing, link-local: `type | session id (16) | CPace share (32)`.
pub const CONTROL_PAIR_SHARE: u8 = 4;
/// Pairing: `type | session id (16) | confirmation MAC (16)`.
pub const CONTROL_PAIR_CONFIRM: u8 = 5;
/// Pairing: `type | session id (16) | AEAD ciphertext and tag`.
pub const CONTROL_PAIR_DATA: u8 = 6;
/// Hop recovery on `arq=on` interfaces, handled by the node:
/// `type | 0 | seq u16 LE | packet` (a wrapped frame) or `type | 1 | largest seq u16 LE |
/// mask u32 LE` (its acknowledgement; mask bit *i*: `largest - 1 - i` received).
pub const CONTROL_HOP: u8 = 7;
/// Length of a beacon.
pub const BEACON_LEN: usize = 13;
/// Beacon flag: the sender waits to be paired.
pub const BEACON_PAIRABLE: u8 = 1;

/// A LAN discovery beacon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Beacon {
    /// [`BEACON_PAIRABLE`]; other bits are ignored.
    pub flags: u8,
    /// The sender's session port.
    pub port: u16,
    /// Derived from the interface's network key (zeros without one).
    pub tag: [u8; 8],
}

impl Beacon {
    /// Writes the beacon into `buf`.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let out = buf.get_mut(..BEACON_LEN).ok_or(Error::BufferTooSmall)?;
        out[0] = control_byte(CONTROL_BEACON);
        out[1] = 0;
        out[2] = self.flags;
        out[3..5].copy_from_slice(&self.port.to_be_bytes());
        out[5..].copy_from_slice(&self.tag);
        Ok(BEACON_LEN)
    }

    /// A version-0 beacon of at least [`BEACON_LEN`] bytes with a non-zero port. Bytes after the
    /// network tag are ignored, so a later version can add fields.
    pub fn parse(packet: &[u8]) -> Option<Beacon> {
        if control_kind(packet)? != CONTROL_BEACON || packet.len() < BEACON_LEN || packet[1] != 0 {
            return None;
        }
        let port = u16::from_be_bytes([packet[3], packet[4]]);
        (port != 0).then(|| Beacon {
            flags: packet[2],
            port,
            tag: packet[5..BEACON_LEN].try_into().unwrap_or_default(),
        })
    }
}
/// Length of an echo request (and the most an echo reply may be).
pub const ECHO_REQUEST_LEN: usize = 20;
/// Length of a punch token.
pub const PUNCH_TOKEN_LEN: usize = 16;

fn control_byte(kind: u8) -> u8 {
    TypeByte {
        packet_type: PacketType::Control,
        flags: kind,
    }
    .to_byte()
}

/// The control kind of `packet` ([`CONTROL_ECHO_REQUEST`] etc.), if it is one.
pub fn control_kind(packet: &[u8]) -> Option<u8> {
    let tb = peek_type(packet).ok()?;
    (tb.packet_type == PacketType::Control).then_some(tb.flags)
}

/// Writes an echo request into `buf`.
pub fn write_echo_request(buf: &mut [u8]) -> Result<usize, Error> {
    let out = buf
        .get_mut(..ECHO_REQUEST_LEN)
        .ok_or(Error::BufferTooSmall)?;
    out.fill(0);
    out[0] = control_byte(CONTROL_ECHO_REQUEST);
    Ok(ECHO_REQUEST_LEN)
}

/// Writes an echo reply carrying `addr` (at most `ECHO_REQUEST_LEN - 1` bytes).
pub fn write_echo_reply(buf: &mut [u8], addr: &[u8]) -> Result<usize, Error> {
    if addr.len() >= ECHO_REQUEST_LEN {
        return Err(Error::ValueTooLarge);
    }
    let out = buf.get_mut(..1 + addr.len()).ok_or(Error::BufferTooSmall)?;
    out[0] = control_byte(CONTROL_ECHO_REPLY);
    out[1..].copy_from_slice(addr);
    Ok(1 + addr.len())
}

/// The address bytes of an echo reply.
pub fn parse_echo_reply(packet: &[u8]) -> Option<&[u8]> {
    (control_kind(packet)? == CONTROL_ECHO_REPLY && packet.len() <= ECHO_REQUEST_LEN)
        .then(|| &packet[1..])
}

/// Writes a punch for the session whose (receiving) link ID is `link_id`.
pub fn write_punch(
    buf: &mut [u8],
    link_id: &[u8],
    token: &[u8; PUNCH_TOKEN_LEN],
) -> Result<usize, Error> {
    check_link_id_len(link_id.len())?;
    let n = 1 + link_id.len() + PUNCH_TOKEN_LEN;
    let out = buf.get_mut(..n).ok_or(Error::BufferTooSmall)?;
    out[0] = control_byte(CONTROL_PUNCH);
    out[1..1 + link_id.len()].copy_from_slice(link_id);
    out[1 + link_id.len()..].copy_from_slice(token);
    Ok(n)
}

/// A punch's link ID and token, for links IDs of `link_id_len` bytes.
pub fn parse_punch(packet: &[u8], link_id_len: usize) -> Option<(&[u8], &[u8])> {
    (control_kind(packet)? == CONTROL_PUNCH && packet.len() == 1 + link_id_len + PUNCH_TOKEN_LEN)
        .then(|| (&packet[1..1 + link_id_len], &packet[1 + link_id_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacons_round_trip() {
        let b = Beacon {
            flags: BEACON_PAIRABLE,
            port: 4243,
            tag: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let mut buf = [0u8; BEACON_LEN];
        assert_eq!(b.write(&mut buf), Ok(BEACON_LEN));
        assert_eq!(control_kind(&buf), Some(CONTROL_BEACON));
        assert_eq!(Beacon::parse(&buf), Some(b));
        assert_eq!(
            b.write(&mut [0u8; BEACON_LEN - 1]),
            Err(Error::BufferTooSmall)
        );
        // Bytes after the tag (a later version's fields) are ignored.
        let mut longer = [0xee; BEACON_LEN + 4];
        longer[..BEACON_LEN].copy_from_slice(&buf);
        assert_eq!(Beacon::parse(&longer), Some(b));
        // Too short, unknown version, port 0, another control kind.
        assert_eq!(Beacon::parse(&buf[..BEACON_LEN - 1]), None);
        let mut v = buf;
        v[1] = 1;
        assert_eq!(Beacon::parse(&v), None);
        let mut z = buf;
        z[3..5].fill(0);
        assert_eq!(Beacon::parse(&z), None);
        let mut e = [0u8; ECHO_REQUEST_LEN];
        write_echo_request(&mut e).unwrap();
        assert_eq!(Beacon::parse(&e[..BEACON_LEN]), None);
    }

    /// RFC 9000 Appendix A.2 examples.
    #[test]
    fn pn_len_rfc_examples() {
        assert_eq!(packet_number_len(0xac5c02, Some(0xabe8b3)), Ok(2));
        assert_eq!(packet_number_len(0xace8fe, Some(0xabe8b3)), Ok(3));
    }

    #[test]
    fn pn_len_edges() {
        assert_eq!(packet_number_len(0, None), Ok(1));
        assert_eq!(packet_number_len(127, None), Ok(1)); // 128 unacked → window 256
        assert_eq!(packet_number_len(128, None), Ok(2));
        assert_eq!(packet_number_len(1001, Some(1000)), Ok(1));
        assert_eq!(packet_number_len(1000 + 128, Some(1000)), Ok(1));
        assert_eq!(packet_number_len(1000 + 129, Some(1000)), Ok(2));
        assert_eq!(packet_number_len(1 << 31, Some(0)), Ok(4));
        assert_eq!(
            packet_number_len((1 << 31) + 1, Some(0)),
            Err(Error::InvalidPacketNumber)
        );
        assert_eq!(
            packet_number_len(5, Some(5)),
            Err(Error::InvalidPacketNumber)
        );
        assert_eq!(
            packet_number_len(u64::MAX, None),
            Err(Error::InvalidPacketNumber)
        );
    }

    /// RFC 9000 Appendix A.3 example (plus §17.1's wording of the same example).
    #[test]
    fn pn_decode_rfc_example() {
        assert_eq!(
            decode_packet_number(0x9b32, 2, Some(0xa82f30ea)),
            Ok(0xa82f9b32)
        );
    }

    #[test]
    fn pn_decode_wraps() {
        // Around a 1-byte boundary, forwards and backwards.
        assert_eq!(decode_packet_number(0x02, 1, Some(0xfe)), Ok(0x102));
        assert_eq!(decode_packet_number(0xfe, 1, Some(0x101)), Ok(0xfe));
        assert_eq!(decode_packet_number(0, 1, None), Ok(0));
        assert_eq!(decode_packet_number(0xff, 1, None), Ok(0xff));
        assert_eq!(
            decode_packet_number(0, 0, None),
            Err(Error::InvalidPacketNumber)
        );
        assert_eq!(
            decode_packet_number(0, 5, None),
            Err(Error::InvalidPacketNumber)
        );
        // No panic at the top of the range.
        let _ = decode_packet_number(0xffff_ffff, 4, Some(u64::MAX));
    }

    /// Encode with the RFC sender rule, decode with the RFC receiver rule, across many
    /// (largest_acked, in-flight) combinations: always the original number.
    #[test]
    fn pn_truncate_reconstruct_exhaustive() {
        let bases = [
            0u64,
            1,
            200,
            255,
            256,
            65_535,
            1 << 24,
            (1 << 32) - 3,
            0xa82f30ea,
            1 << 40,
        ];
        let gaps = [
            1u64,
            2,
            100,
            127,
            128,
            129,
            255,
            256,
            32_767,
            32_768,
            40_000,
            1 << 23,
            (1 << 31) - 1,
            1 << 31,
        ];
        for &acked in &bases {
            for &gap in &gaps {
                let full = acked + gap;
                let len = packet_number_len(full, Some(acked)).unwrap();
                let truncated = (full & ((1u64 << (8 * len)) - 1)) as u32;
                // The receiver has seen at least `acked` and anything up to `full - 1`.
                for received in [acked, full - 1, acked + gap / 2] {
                    assert_eq!(
                        decode_packet_number(truncated, len, Some(received)),
                        Ok(full),
                        "acked {acked} full {full} received {received}"
                    );
                }
            }
        }
    }

    #[test]
    fn type_byte() {
        for t in [
            PacketType::Data,
            PacketType::HandshakeInit,
            PacketType::HandshakeResp,
            PacketType::Announce,
            PacketType::Path,
            PacketType::Routed,
            PacketType::Control,
        ] {
            for flags in 0..8 {
                let tb = TypeByte {
                    packet_type: t,
                    flags,
                };
                assert_eq!(TypeByte::parse(tb.to_byte()), Ok(tb));
            }
        }
        assert_eq!(
            TypeByte::parse(TYPE_ROUTED_ENVELOPE << 3).map(|t| t.packet_type),
            Ok(PacketType::Routed)
        );
        assert_eq!(TypeByte::parse(7 << 3), Err(Error::UnsupportedType));
        for v in 1u8..4 {
            assert_eq!(TypeByte::parse(v << 6), Err(Error::UnsupportedVersion));
        }
        assert_eq!(peek_type(&[]), Err(Error::UnexpectedEnd));
    }

    #[test]
    fn control_packets() {
        let mut b = [0u8; 64];
        let n = write_echo_request(&mut b).unwrap();
        assert_eq!(
            (n, control_kind(&b[..n])),
            (ECHO_REQUEST_LEN, Some(CONTROL_ECHO_REQUEST))
        );
        let n = write_echo_reply(&mut b, &[10, 0, 0, 1, 0x10, 0x93]).unwrap();
        assert_eq!(
            parse_echo_reply(&b[..n]),
            Some(&[10, 0, 0, 1, 0x10, 0x93][..])
        );
        assert!(n <= ECHO_REQUEST_LEN);
        assert!(write_echo_reply(&mut b, &[0; ECHO_REQUEST_LEN]).is_err());
        let n = write_punch(&mut b, &[7; 8], &[9; 16]).unwrap();
        assert_eq!(
            parse_punch(&b[..n], 8),
            Some((&[7u8; 8][..], &[9u8; 16][..]))
        );
        assert_eq!(parse_punch(&b[..n], 6), None);
        assert_eq!(parse_echo_reply(&b[..n]), None);
    }
}
