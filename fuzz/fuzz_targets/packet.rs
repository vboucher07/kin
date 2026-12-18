//! Every packet-level parser on the same bytes, at every link ID length. Parsers must return an
//! error, never panic; varints must re-encode to the bytes they came from.
#![no_main]

use kin_net::announce::verify_announce;
use kin_net::area::{AreaCert, AreaInfo, MAX_AREA_APP, check_area_announce};
use kin_net::wire::packet::{
    Announce, BEACON_LEN, Beacon, DataPacket, HandshakeInit, HandshakeResp, InitHeader,
    PathRefused, PathRequest, RespHeader, TraceReply, TraceRequest, TransportParams, control_kind,
    decode_packet_number, parse_echo_reply, parse_punch, peek_type,
};
use kin_net::wire::varint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = peek_type(data);
    let _ = HandshakeInit::parse(data);
    let _ = InitHeader::parse(data);
    let _ = PathRequest::parse(data);
    let _ = Announce::parse(data);
    if let Ok(v) = verify_announce(data) {
        let _ = check_area_announce(&v, None);
        let _ = check_area_announce(&v, Some(u64::MAX));
    }
    // Area certificates and `kin.area` app data (M5): what parses writes back the same.
    if let Some(c) = AreaCert::parse(data) {
        let _ = c.verify();
        assert_eq!(&c.to_bytes()[..], &data[..c.to_bytes().len()]);
    }
    if let Some(i) = AreaInfo::parse(data) {
        let mut out = [0u8; MAX_AREA_APP];
        assert_eq!(i.write(&mut out), Some(data.len()));
        assert_eq!(&out[..data.len()], data);
    }
    // A parsed initiation re-encodes to the same bytes (the area ID included), bit 6 aside.
    if let Ok(x) = HandshakeInit::parse(data) {
        let mut out = vec![0u8; data.len()];
        assert_eq!(x.write(&mut out), Ok(data.len()));
        assert_eq!(out[2..], data[2..]);
    }
    let _ = TransportParams::decode(data);
    let _ = control_kind(data);
    let _ = parse_echo_reply(data);
    // Lengths outside 1..=8 must be refused, not trusted.
    for len in 0..=9 {
        if let Ok(p) = DataPacket::parse(data, len) {
            for largest in [None, Some(0), Some(u64::MAX >> 2)] {
                let _ = decode_packet_number(p.truncated_pn, p.pn_len, largest);
            }
        }
        let _ = HandshakeResp::parse(data, len);
        let _ = RespHeader::parse(data, len);
        let _ = PathRefused::parse(data, len);
        let _ = parse_punch(data, len);
        let _ = TraceRequest::parse(data, len);
        let _ = TraceReply::parse(data, len);
    }
    // A beacon that parses writes back to the same bytes.
    if let Some(b) = Beacon::parse(data) {
        let mut out = [0u8; BEACON_LEN];
        assert_eq!(b.write(&mut out), Ok(BEACON_LEN));
        assert_eq!(&out[..], data);
    }
    if let Ok((v, n)) = varint::decode(data) {
        let mut buf = [0u8; 8];
        let m = varint::encode_with_len(v, n, &mut buf).expect("decoded varint re-encodes");
        assert_eq!(&buf[..m], &data[..n]);
    }
});
