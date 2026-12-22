//! Packet headers (`wire/packet.rs`).
//!
//! Every parser gets a buffer whose bytes and length are all symbolic, up to a bound that
//! covers the whole fixed layout plus a few bytes of payload; the parsers have no loops over
//! their input, so a longer buffer only adds more of the same bytes to the opaque tail.

use crate::wire::packet::{
    self, Announce, Beacon, DataPacket, HandshakeFrag, HandshakeInit, HandshakeResp, InitHeader,
    KemReply, KemRequest, PathRefused, PathRequest, RespHeader, TraceReply, TraceRequest,
    TransportParams, TypeByte,
};

/// A symbolic buffer of `N` bytes and a symbolic length `<= N`.
fn input<const N: usize>() -> ([u8; N], usize) {
    let buf: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    (buf, n)
}

/// A symbolic label length, valid (1–8) or not (0, 9).
fn label_len() -> usize {
    let l: usize = kani::any();
    kani::assume(l <= packet::MAX_LINK_ID_LEN + 1);
    l
}

/// Every byte: a type byte that parses encodes back to itself.
#[kani::proof]
fn type_byte_any() {
    let b: u8 = kani::any();
    if let Ok(tb) = TypeByte::parse(b) {
        assert_eq!(tb.to_byte(), b);
        assert_eq!(packet::peek_type(&[b]), Ok(tb));
    }
}

/// Data packets of up to 32 bytes (header ≤ 13, tag 16): no panic, the header and payload
/// split the packet, and writing the header back gives the same bytes.
#[kani::proof]
#[kani::unwind(34)]
fn data_packet_any() {
    let (buf, n) = input::<32>();
    let input = &buf[..n];
    let l = label_len();
    if let Ok(p) = DataPacket::parse(input, l) {
        assert_eq!(p.header.len() + p.payload.len(), n);
        assert!(p.payload.len() >= packet::TAG_LEN);
        assert_eq!(p.header_len(), packet::data_header_len(l, p.pn_len));
        let mut out = [0u8; 13];
        let h = packet::write_data_header(
            &mut out,
            p.key_phase,
            p.link_id,
            u64::from(p.truncated_pn),
            p.pn_len,
        )
        .expect("a parsed header writes");
        assert_eq!(&out[..h], p.header);
    }
}

/// Initiations up to 180 bytes (the largest header, with an area ID and an 8-byte label, is
/// 39 bytes; the handshake after it 97 bytes): no panic, and the header parser agrees.
#[kani::proof]
#[kani::unwind(182)]
fn handshake_init_any() {
    let (buf, n) = input::<180>();
    let input = &buf[..n];
    if let Ok(p) = HandshakeInit::parse(input) {
        let (h, hlen) = InitHeader::parse(input).expect("the header parses too");
        assert_eq!(hlen, p.header_len());
        assert_eq!(h.destination, p.destination);
        assert_eq!(h.area, p.area);
        assert_eq!(h.reverse_label, p.reverse_label);
        assert_eq!(p.encoded_len(), n);
    }
}

/// Initiations of 121–140 bytes (every header shape, and up to 4 bytes of payload past the
/// shortest): writing a parsed initiation back gives the same bytes, except the re-route bit,
/// which a Noise initiation never carries.
#[kani::proof]
#[kani::unwind(142)]
fn handshake_init_round_trip() {
    let (buf, n) = input::<140>();
    kani::assume(n >= 121);
    let input = &buf[..n];
    if let Ok(p) = HandshakeInit::parse(input) {
        let mut out = [0u8; 140];
        let len = p.write(&mut out).expect("a parsed initiation writes");
        assert_eq!(len, n);
        assert_eq!(out[1], input[1] & !packet::HOP_FLAG_REROUTE);
        // Every other byte, through one symbolic index (no loop to unroll).
        let i: usize = kani::any();
        kani::assume(i < len && i != 1);
        assert_eq!(out[i], input[i]);
    }
}

/// Initiation headers of up to 40 bytes: no panic, and the length it reports is inside the
/// packet.
#[kani::proof]
#[kani::unwind(42)]
fn init_header_any() {
    let (buf, n) = input::<40>();
    if let Ok((h, len)) = InitHeader::parse(&buf[..n]) {
        assert!(len <= n);
        assert_eq!(
            len,
            packet::init_header_len(h.reverse_label.len())
                + h.area.map_or(0, |_| packet::AREA_ID_LEN)
        );
    }
}

/// Responses up to 72 bytes (largest header 20, key 32, tag 16): no panic, and a parsed
/// response writes back to the same bytes.
#[kani::proof]
#[kani::unwind(74)]
fn handshake_resp_any() {
    let (buf, n) = input::<72>();
    let input = &buf[..n];
    let l = label_len();
    if let Ok(p) = HandshakeResp::parse(input, l) {
        let (h, hlen) = RespHeader::parse(input, l).expect("the header parses too");
        assert_eq!(hlen, p.header_len());
        assert_eq!(h.forward_label, p.forward_label);
        let mut out = [0u8; 72];
        let len = p.write(&mut out).expect("a parsed response writes");
        assert_eq!(&out[..len], input);
    }
}

/// Response headers of up to 24 bytes: no panic, and the length is inside the packet.
#[kani::proof]
#[kani::unwind(26)]
fn resp_header_any() {
    let (buf, n) = input::<24>();
    if let Ok((_, len)) = RespHeader::parse(&buf[..n], label_len()) {
        assert!(len <= n);
    }
}

/// Path requests (26 bytes) and anything up to 28: no panic; a parsed request writes back to
/// the same bytes but for the hop byte's top bits, which a request ignores.
#[kani::proof]
#[kani::unwind(30)]
fn path_request_any() {
    let (buf, n) = input::<28>();
    let input = &buf[..n];
    if let Ok(p) = PathRequest::parse(input) {
        let mut out = [0u8; 28];
        let len = p.write(&mut out).expect("a parsed request writes");
        assert_eq!(len, n);
        assert_eq!(PathRequest::parse(&out[..len]), Ok(p));
    }
}

/// Key requests (29 bytes, 37 with an area) and anything up to 40: no panic; a parsed request
/// writes back to as many bytes, which parse to the same request (the hop byte's re-route bit
/// is ignored, as in a path request).
#[kani::proof]
#[kani::unwind(42)]
fn kem_request_any() {
    let (buf, n) = input::<40>();
    if let Ok(p) = KemRequest::parse(&buf[..n]) {
        let mut out = [0u8; 40];
        let len = p.write(&mut out).expect("a parsed key request writes");
        assert_eq!(len, n);
        assert_eq!(len, p.encoded_len());
        assert_eq!(KemRequest::parse(&out[..len]), Ok(p));
    }
}

/// Key replies (a 13-byte header and up to 11 bytes of key): no panic; a chunk lies inside the
/// key record and its index below the count; a parsed reply writes back to the same bytes.
#[kani::proof]
#[kani::unwind(26)]
fn kem_reply_any() {
    let (buf, n) = input::<24>();
    let input = &buf[..n];
    if let Ok(p) = KemReply::parse(input) {
        if p.total_chunks > 0 {
            assert!(p.chunk_idx < p.total_chunks);
            assert!(usize::from(p.offset) + p.data.len() <= packet::KEM_RECORD_LEN);
        }
        let mut out = [0u8; 24];
        let len = p.write(&mut out).expect("a parsed key reply writes");
        assert_eq!(&out[..len], input);
    }
}

/// Handshake fragments (a header of 29–44 bytes) and anything up to 48: no panic; the header
/// and chunk make up the packet; a parsed fragment writes back to bytes that parse the same.
#[kani::proof]
#[kani::unwind(50)]
fn handshake_frag_any() {
    let (buf, n) = input::<48>();
    if let Ok(p) = HandshakeFrag::parse(&buf[..n]) {
        assert!(p.frag_idx < p.frag_total);
        assert_eq!(p.header_len() + p.chunk.len(), n);
        let mut out = [0u8; 48];
        let len = p.write(&mut out).expect("a parsed fragment writes");
        assert_eq!(len, n);
        assert_eq!(HandshakeFrag::parse(&out[..len]), Ok(p));
    }
}

/// Path refusals, trace requests and trace replies up to 16 bytes: no panic, and each
/// parsed packet writes back to bytes that parse to the same value.
#[kani::proof]
#[kani::unwind(18)]
fn path_small_any() {
    let (buf, n) = input::<16>();
    let input = &buf[..n];
    let l = label_len();
    let mut out = [0u8; 16];
    if let Ok(p) = PathRefused::parse(input, l) {
        let len = p.write(&mut out).expect("writes");
        assert_eq!(PathRefused::parse(&out[..len], l), Ok(p));
    }
    if let Ok(p) = TraceRequest::parse(input, l) {
        let len = p.write(&mut out).expect("writes");
        assert_eq!(&out[..len], input);
    }
    if let Ok(p) = TraceReply::parse(input, l) {
        let len = p.write(&mut out).expect("writes");
        assert_eq!(&out[..len], input);
    }
}

/// Control packets up to 32 bytes: no panic in the beacon, echo-reply and punch parsers;
/// a parsed beacon writes back to the input's first `BEACON_LEN` bytes (later bytes are ignored).
#[kani::proof]
#[kani::unwind(34)]
fn control_any() {
    let (buf, n) = input::<32>();
    let input = &buf[..n];
    if let Some(b) = Beacon::parse(input) {
        let mut out = [0u8; packet::BEACON_LEN];
        assert_eq!(b.write(&mut out), Ok(packet::BEACON_LEN));
        assert_eq!(&out[..], &input[..packet::BEACON_LEN]);
    }
    if let Some(addr) = packet::parse_echo_reply(input) {
        assert_eq!(addr.len() + 1, n);
    }
    let l = label_len();
    if let Some((link, token)) = packet::parse_punch(input, l) {
        assert_eq!(link.len(), l);
        assert_eq!(token.len(), packet::PUNCH_TOKEN_LEN);
    }
}

/// Packet-number decoding (RFC 9000 A.3), for every 64-bit value: a number sent within half
/// the window of the next expected one decodes back to itself, and decoding never panics.
#[kani::proof]
fn packet_number_any() {
    let pn_len: usize = kani::any();
    let truncated: u32 = kani::any();
    let largest: Option<u64> = kani::any();
    let _ = packet::decode_packet_number(truncated, pn_len, largest);

    kani::assume((1..=packet::MAX_PN_LEN).contains(&pn_len));
    let full: u64 = kani::any();
    kani::assume(full < 1 << 62);
    let expected = largest.map_or(0, |l| l.saturating_add(1));
    let win = 1u64 << (8 * pn_len);
    let hwin = win / 2;
    // The RFC's promise: the sender's number lies in (expected - hwin, expected + hwin].
    kani::assume(full <= expected.saturating_add(hwin));
    kani::assume(full.saturating_add(hwin) > expected);
    let low = (full & (win - 1)) as u32;
    assert_eq!(packet::decode_packet_number(low, pn_len, largest), Ok(full));
}

/// The sender's choice of length (A.2) and the receiver's decoding agree: if the peer has
/// acked `acked` and the receiver has processed at least that, the number decodes to itself.
#[kani::proof]
fn packet_number_len_then_decode() {
    let full: u64 = kani::any();
    let acked: Option<u64> = kani::any();
    kani::assume(full < 1 << 62);
    if let Ok(pn_len) = packet::packet_number_len(full, acked) {
        assert!((1..=packet::MAX_PN_LEN).contains(&pn_len));
        // The receiver has seen something between the acked number and this one.
        let received: Option<u64> = kani::any();
        match (acked, received) {
            (Some(a), Some(r)) => kani::assume(a <= r && r < full),
            (None, Some(r)) => kani::assume(r < full),
            (Some(_), None) => kani::assume(false),
            (None, None) => {}
        }
        let low = (full & ((1u64 << (8 * pn_len)) - 1)) as u32;
        assert_eq!(
            packet::decode_packet_number(low, pn_len, received),
            Ok(full)
        );
    } else {
        // Only a number that does not grow, or more than 2^31 numbers unacked, is refused.
        let unacked = match acked {
            Some(a) if full > a => full - a,
            Some(_) => 0,
            None => full + 1,
        };
        assert!(unacked == 0 || unacked > 1 << 31);
    }
}

/// Announces up to 152 bytes (the fixed part is 115 without an area ID, 148 with a
/// post-quantum ID or with a chain token): no panic; the signed bytes and the metric split the
/// packet; rewriting the metric with the parsed one gives the same bytes when the cost was sent
/// in its shortest form; a token comes only with a sequence on a slot. (184 bytes, for both,
/// needs more than 10 GB.)
#[kani::proof]
#[kani::unwind(154)]
fn announce_any() {
    let (buf, n) = input::<152>();
    let input = &buf[..n];
    if let Ok(a) = Announce::parse(input) {
        let at = a.metric_offset();
        assert_eq!(a.signed_bytes(), &input[..at - packet::SIGNATURE_LEN]);
        assert!(at + a.path.encoded_len() <= n);
        let mut out = buf;
        let len = packet::rewrite_announce_metric(&mut out, n, &a.path).expect("rewrites");
        assert_eq!(Announce::parse(&out[..len]), Ok(a));
        if len == n {
            assert_eq!(&out[..len], input);
        }
        if a.chain.is_some() {
            assert_eq!(a.sequence % packet::CHAIN_SLOT_MS, 0);
        }
    }
}

/// Transport parameters, any 16 bytes (a link ID and two or three other parameters): no
/// panic, and a decoded link ID has a valid length.
#[kani::proof]
#[kani::unwind(18)]
fn transport_params_decode_any() {
    let (buf, n) = input::<16>();
    if let Ok(p) = TransportParams::decode(&buf[..n]) {
        assert!((1..=packet::MAX_LINK_ID_LEN).contains(&p.link_id.len()));
    }
}

/// Encodes `p` and checks it decodes back to itself, from as many bytes as `encoded_len` says.
fn params_round_trip(p: TransportParams<'_>) {
    let mut out = [0u8; 96];
    if let Ok(len) = p.encode(&mut out) {
        assert_eq!(len, p.encoded_len());
        assert_eq!(TransportParams::decode(&out[..len]), Ok(p));
    }
}

/// A 1-byte link ID and any one of the five integer parameters, with any value. The decoder
/// handles each parameter in its own arm (a repeat is refused) and the encoder writes them in a
/// fixed order, so one at a time covers each encoding; all six symbolic at once runs out of
/// memory.
#[kani::proof]
#[kani::unwind(12)]
fn transport_params_round_trip_ints() {
    let link: [u8; 1] = kani::any();
    let v: Option<u64> = kani::any();
    let which: u8 = kani::any();
    kani::assume(which < 5);
    let mut p = TransportParams {
        link_id: &link,
        max_packet_size: None,
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: kani::any(),
        early: None,
        early_accepted: false,
        extensions: &[],
    };
    match which {
        0 => p.max_packet_size = v,
        1 => p.initial_max_data = v,
        2 => p.initial_max_stream_data = v,
        3 => p.max_streams = v,
        _ => p.max_streams_uni = v,
    }
    params_round_trip(p);
}

/// The longest link ID (any 8 bytes), early data with any time and 4 bytes, and both flags.
#[kani::proof]
#[kani::unwind(12)]
fn transport_params_round_trip_link_early() {
    let link: [u8; 8] = kani::any();
    let data: [u8; 4] = kani::any();
    let early: Option<u64> = kani::any();
    params_round_trip(TransportParams {
        link_id: &link,
        max_packet_size: None,
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: kani::any(),
        early: early.map(|t| (t, &data[..])),
        early_accepted: kani::any(),
        extensions: &[],
    });
}

/// A 1-byte link ID and an extension list of one number, any value: it round-trips. (Reading
/// the list back, `supports`, is in the unit tests: with it, or with two symbolic numbers, this
/// runs out of memory.)
#[kani::proof]
#[kani::unwind(12)]
fn transport_params_round_trip_extensions() {
    let link: [u8; 1] = kani::any();
    let a: u64 = kani::any();
    kani::assume(a <= crate::wire::varint::MAX);
    let mut list = [0u8; 8];
    let n = crate::wire::varint::encode(a, &mut list).unwrap();
    let p = TransportParams {
        link_id: &link,
        max_packet_size: None,
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: false,
        early: None,
        early_accepted: false,
        extensions: &list[..n],
    };
    params_round_trip(p);
}

/// An unknown parameter (any 1-byte-varint ID above the known ones, any value of up to 2
/// bytes) before or after a link ID is skipped: the parameters decode as without it. This is
/// what lets a later version add parameters (transport.md §7). Longer IDs take the same path
/// once the varint is read (`varint::decode_any`).
#[kani::proof]
#[kani::unwind(10)]
fn transport_params_skip_unknown() {
    let id: u8 = kani::any();
    kani::assume(u64::from(id) > packet::param::EXTENSIONS && id < 64);
    let (value, len) = input::<2>();
    let known = [0x00, 0x01, 0x11]; // link ID 0x11
    let mut unknown = [0u8; 4];
    unknown[0] = id;
    unknown[1] = len as u8;
    unknown[2..2 + len].copy_from_slice(&value[..len]);
    let k = 2 + len;
    let mut buf = [0u8; 7];
    let first: bool = kani::any();
    let (a, b): (&[u8], &[u8]) = if first {
        (&unknown[..k], &known)
    } else {
        (&known, &unknown[..k])
    };
    buf[..a.len()].copy_from_slice(a);
    buf[a.len()..a.len() + b.len()].copy_from_slice(b);
    assert_eq!(
        TransportParams::decode(&buf[..a.len() + b.len()]),
        TransportParams::decode(&known)
    );
}
