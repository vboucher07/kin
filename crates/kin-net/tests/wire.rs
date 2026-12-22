//! Wire-format tests: round trips of every packet and frame type, the sizes stated in
//! docs/spec/wire.md, truncation at every length, and a deterministic garbage fuzz.

use kin_net::wire::Error;
use kin_net::wire::frame::{
    DatagramFrame, Frame, FrameIter, MAX_STREAM_COUNT, StreamFrame, write_ack,
};
use kin_net::wire::packet::*;
use kin_net::wire::varint;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// xorshift64*: a tiny deterministic PRNG, so the garbage test is reproducible without deps.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

fn fake_sign(msg: &[u8]) -> [u8; SIGNATURE_LEN] {
    let mut sig = [0u8; SIGNATURE_LEN];
    for (i, b) in msg.iter().enumerate() {
        sig[i % SIGNATURE_LEN] ^= b.wrapping_add(i as u8);
    }
    sig
}

/// Parses every frame of a payload, panicking on error.
fn frames(payload: &[u8]) -> Vec<Frame<'_>> {
    FrameIter::new(payload).map(|f| f.unwrap()).collect()
}

/// Writes `frame`, checks `encoded_len`, parses it back and checks equality. Also checks
/// that every too-small output buffer is refused.
fn frame_round_trip(frame: Frame<'_>) {
    let mut buf = vec![0u8; frame.encoded_len() + 16];
    let n = frame.write(&mut buf).unwrap();
    assert_eq!(n, frame.encoded_len(), "{frame:?}");
    assert_eq!(frames(&buf[..n]), vec![frame]);
    for short in 0..n {
        assert_eq!(
            frame.write(&mut buf[..short]),
            Err(Error::BufferTooSmall),
            "{frame:?} into {short}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Sizes from the doc
// ---------------------------------------------------------------------------------------------

#[test]
fn announce_without_app_data_is_117_bytes() {
    // M1's 114 plus the M3 path metric (hops, 1-byte cost, rate).
    let mut buf = [0u8; 256];
    let n = write_announce(&mut buf, &[1; 32], &[2; 8], 7, &[], fake_sign).unwrap();
    assert_eq!(n, 117);
    assert_eq!(announce_len(0), 117);
}

#[test]
fn handshake_init_with_6_byte_payload_is_127_bytes() {
    // M1's 119 plus hops, minimum rate, two path rates, path MTU, a 1-byte reverse label, and
    // the 1-byte cipher suite.
    let payload = [0u8; 6 + TAG_LEN];
    let init = HandshakeInit {
        hops: 0,
        min_rate: 0,
        path_rate: 77,
        reverse_rate: 66,
        path_mtu: 1400,
        reverse_label: &[7],
        destination: &[1; ADDRESS_LEN],
        area: None,
        suite: 0,
        ephemeral: &[2; KEY_LEN],
        kem_ct: None,
        encrypted_static: &[3; ENCRYPTED_STATIC_LEN],
        encrypted_payload: &payload,
    };
    let mut buf = [0u8; 256];
    assert_eq!(init.write(&mut buf), Ok(127));
}

#[test]
fn handshake_resp_with_1_byte_labels_and_7_byte_payload_is_61_bytes() {
    let payload = [0u8; 7 + TAG_LEN];
    let resp = HandshakeResp {
        label: &[9],
        forward_label: &[8],
        path_rate: 77,
        path_mtu: 300,
        ephemeral: &[2; KEY_LEN],
        encrypted_payload: &payload,
    };
    let mut buf = [0u8; 256];
    assert_eq!(resp.write(&mut buf), Ok(61));
}

#[test]
fn one_byte_datagram_costs_21_bytes_overhead() {
    let mut buf = [0u8; 64];
    let header = write_data_header(&mut buf, false, &[0x42], 5, 1).unwrap();
    assert_eq!(header, 3);
    let frame = Frame::Datagram(DatagramFrame {
        data: &[0xaa],
        explicit_len: true,
    });
    let body = frame.write(&mut buf[header..]).unwrap();
    assert_eq!(body, 3); // type + len + 1 payload byte
    let total = header + body + TAG_LEN;
    assert_eq!(total, 21 + 1);
}

#[test]
fn handshake_payload_fits_the_119_byte_example() {
    // A minimal payload: 1-byte link ID plus max_packet_size. 7 bytes, close to the doc's 6.
    let tp = TransportParams {
        link_id: &[7],
        max_packet_size: Some(1400),
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: false,
        early: None,
        early_accepted: false,
        extensions: &[],
    };
    assert_eq!(tp.encoded_len(), 7);
}

// ---------------------------------------------------------------------------------------------
// Packet round trips
// ---------------------------------------------------------------------------------------------

#[test]
fn data_packet_round_trip_all_lengths() {
    for link_len in MIN_LINK_ID_LEN..=MAX_LINK_ID_LEN {
        for pn_len in 1..=MAX_PN_LEN {
            for key_phase in [false, true] {
                let link_id: Vec<u8> = (0..link_len as u8).map(|i| 0xa0 + i).collect();
                let pn = 0x1122_3344_5566_7788u64;
                let mut buf = [0u8; 64];
                let h = write_data_header(&mut buf, key_phase, &link_id, pn, pn_len).unwrap();
                assert_eq!(h, data_header_len(link_len, pn_len));
                buf[h..h + 20].fill(0xcc);
                let packet = &buf[..h + 20];
                let p = DataPacket::parse(packet, link_len).unwrap();
                assert_eq!(p.key_phase, key_phase);
                assert_eq!(p.link_id, &link_id[..]);
                assert_eq!(p.pn_len, pn_len);
                assert_eq!(u64::from(p.truncated_pn), pn & ((1u64 << (8 * pn_len)) - 1));
                assert_eq!(p.header_len(), h);
                assert_eq!(p.header, &buf[..h]);
                assert_eq!(p.payload.len(), 20);
                assert_eq!(peek_type(packet).unwrap().packet_type, PacketType::Data);
                // Every truncation below header + tag fails; anything from there on is valid.
                for n in 0..packet.len() {
                    let r = DataPacket::parse(&packet[..n], link_len);
                    if n < h + TAG_LEN {
                        assert_eq!(r, Err(Error::UnexpectedEnd));
                    } else {
                        assert!(r.is_ok());
                    }
                }
                for short in 0..h {
                    assert_eq!(
                        write_data_header(&mut buf[..short], key_phase, &link_id, pn, pn_len),
                        Err(Error::BufferTooSmall)
                    );
                }
            }
        }
    }
}

#[test]
fn data_packet_rejects_bad_arguments() {
    let mut buf = [0u8; 64];
    assert_eq!(
        write_data_header(&mut buf, false, &[], 0, 1),
        Err(Error::InvalidLinkIdLen)
    );
    assert_eq!(
        write_data_header(&mut buf, false, &[0; 9], 0, 1),
        Err(Error::InvalidLinkIdLen)
    );
    assert_eq!(
        write_data_header(&mut buf, false, &[0], 0, 0),
        Err(Error::InvalidPacketNumber)
    );
    assert_eq!(
        write_data_header(&mut buf, false, &[0], 0, 5),
        Err(Error::InvalidPacketNumber)
    );
    assert_eq!(DataPacket::parse(&buf, 0), Err(Error::InvalidLinkIdLen));
    assert_eq!(DataPacket::parse(&buf, 9), Err(Error::InvalidLinkIdLen));
    // Announce type byte given to the data parser.
    buf[0] = 3 << 3;
    assert_eq!(DataPacket::parse(&buf, 1), Err(Error::WrongPacketType));
    buf[0] = 7 << 3;
    assert_eq!(DataPacket::parse(&buf, 1), Err(Error::UnsupportedType));
    buf[0] = 1 << 6;
    assert_eq!(DataPacket::parse(&buf, 1), Err(Error::UnsupportedVersion));
}

#[test]
fn handshake_init_round_trip_and_truncation() {
    for (payload_len, label, area) in [
        (TAG_LEN, &[1u8][..], None),
        (TAG_LEN + 6, &[1, 2, 3, 4][..], Some(&[0xa5; AREA_ID_LEN])),
        (TAG_LEN + 200, &[9; 8][..], None),
        (TAG_LEN + 1, &[9; 8][..], Some(&[0x5a; AREA_ID_LEN])),
    ] {
        let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
        let init = HandshakeInit {
            hops: 31,
            min_rate: 200,
            path_rate: 77,
            reverse_rate: 66,
            path_mtu: 255,
            destination: &[1; ADDRESS_LEN],
            area,
            reverse_label: label,
            suite: 2,
            ephemeral: &[2; KEY_LEN],
            kem_ct: None,
            encrypted_static: &[3; ENCRYPTED_STATIC_LEN],
            encrypted_payload: &payload,
        };
        let mut buf = vec![0u8; init.encoded_len()];
        let n = init.write(&mut buf).unwrap();
        assert_eq!(n, buf.len());
        assert_eq!(HandshakeInit::parse(&buf), Ok(init));
        let area_len = area.map_or(0, |_| AREA_ID_LEN);
        assert_eq!(init.header_len(), 7 + ADDRESS_LEN + area_len + label.len());
        let (h, hl) = InitHeader::parse(&buf).unwrap();
        assert_eq!((h.area, hl, h.hops), (area, init.header_len(), 31));
        assert_eq!(buf[1] & HOP_FLAG_AREA != 0, area.is_some());
        let mut hdr = [0u8; 64];
        let hl = write_handshake_init_header_area(
            &mut hdr,
            31,
            200,
            [77, 66],
            255,
            &[1; ADDRESS_LEN],
            area,
            label,
        )
        .unwrap();
        assert_eq!(&hdr[..hl], &buf[..init.header_len()]);
        if area.is_none() {
            let hl = write_handshake_init_header(
                &mut hdr,
                31,
                200,
                [77, 66],
                255,
                &[1; ADDRESS_LEN],
                label,
            )
            .unwrap();
            assert_eq!(&hdr[..hl], &buf[..init.header_len()]);
            // A boundary inserting the area ID gives the same packet as writing it with one.
            let mut ins = buf.clone();
            ins.resize(buf.len() + AREA_ID_LEN, 0);
            assert_eq!(
                insert_init_area(&mut ins, buf.len(), &[0xa5; AREA_ID_LEN]),
                Ok(buf.len() + AREA_ID_LEN)
            );
            let mut with = init;
            with.area = Some(&[0xa5; AREA_ID_LEN]);
            let mut want = vec![0u8; with.encoded_len()];
            with.write(&mut want).unwrap();
            assert_eq!(ins, want);
            // Not twice, and not without room.
            assert_eq!(
                insert_init_area(&mut ins, want.len(), &[1; AREA_ID_LEN]),
                Err(Error::Malformed)
            );
            let mut tight = buf.clone();
            assert_eq!(
                insert_init_area(&mut tight, buf.len(), &[1; AREA_ID_LEN]),
                Err(Error::BufferTooSmall)
            );
        }
        let min = n - payload_len + TAG_LEN;
        for len in 0..n {
            let r = HandshakeInit::parse(&buf[..len]);
            assert_eq!(r.is_ok(), len >= min, "len {len}");
            assert!(init.write(&mut vec![0u8; len]) == Err(Error::BufferTooSmall));
        }
        // Bit 6 (re-route) is ignored by this parser.
        let mut t = buf.clone();
        t[1] = (t[1] & HOP_FLAG_AREA) | 0x40 | 3;
        assert_eq!(HandshakeInit::parse(&t).unwrap().hops, 3);
    }
    let short_payload = [0u8; TAG_LEN - 1];
    let mut bad = HandshakeInit {
        hops: 0,
        min_rate: 0,
        path_rate: 77,
        reverse_rate: 66,
        path_mtu: 1400,
        destination: &[1; ADDRESS_LEN],
        area: None,
        reverse_label: &[1],
        suite: 0,
        ephemeral: &[2; KEY_LEN],
        kem_ct: None,
        encrypted_static: &[3; ENCRYPTED_STATIC_LEN],
        encrypted_payload: &short_payload,
    };
    assert_eq!(bad.write(&mut [0u8; 256]), Err(Error::Malformed));
    let payload = [0u8; TAG_LEN];
    bad.encrypted_payload = &payload;
    bad.reverse_label = &[0; 9];
    assert_eq!(bad.write(&mut [0u8; 256]), Err(Error::InvalidLinkIdLen));
    bad.reverse_label = &[1];
    bad.hops = 64;
    assert_eq!(bad.write(&mut [0u8; 256]), Err(Error::ValueTooLarge));
}

#[test]
fn handshake_resp_round_trip_and_truncation() {
    for link_len in MIN_LINK_ID_LEN..=MAX_LINK_ID_LEN {
        let label = vec![0x5a; link_len];
        let forward = vec![0x6b; MAX_LINK_ID_LEN + 1 - link_len];
        let payload = [0x77u8; TAG_LEN + 9];
        let resp = HandshakeResp {
            label: &label,
            forward_label: &forward,
            path_rate: 77,
            path_mtu: 1200,
            ephemeral: &[2; KEY_LEN],
            encrypted_payload: &payload,
        };
        let mut buf = vec![0u8; resp.encoded_len()];
        let n = resp.write(&mut buf).unwrap();
        assert_eq!(HandshakeResp::parse(&buf[..n], link_len), Ok(resp));
        let mut hdr = [0u8; 32];
        let hl = write_handshake_resp_header(&mut hdr, &label, &forward, 77, 1200).unwrap();
        assert_eq!(&hdr[..hl], &buf[..resp.header_len()]);
        let min = 4 + link_len + forward.len() + KEY_LEN + TAG_LEN;
        for len in 0..n {
            assert_eq!(
                HandshakeResp::parse(&buf[..len], link_len).is_ok(),
                len >= min
            );
            assert_eq!(resp.write(&mut vec![0u8; len]), Err(Error::BufferTooSmall));
        }
    }
    let mut bad = HandshakeResp {
        label: &[0; 9],
        forward_label: &[1],
        path_rate: 77,
        path_mtu: 300,
        ephemeral: &[2; KEY_LEN],
        encrypted_payload: &[0; TAG_LEN],
    };
    assert_eq!(bad.write(&mut [0u8; 256]), Err(Error::InvalidLinkIdLen));
    bad.label = &[1];
    bad.forward_label = &[];
    assert_eq!(bad.write(&mut [0u8; 256]), Err(Error::InvalidLinkIdLen));
}

#[test]
fn path_request_and_refused_round_trip() {
    let req = PathRequest {
        hops: 5,
        destination: &[0xd0; ADDRESS_LEN],
        request_id: &[0x1d; REQUEST_ID_LEN],
    };
    let mut buf = [0u8; 64];
    let n = req.write(&mut buf).unwrap();
    assert_eq!(n, PATH_REQUEST_LEN);
    assert_eq!(n, 26);
    assert_eq!(peek_type(&buf).unwrap().packet_type, PacketType::Path);
    assert_eq!(PathRequest::parse(&buf[..n]), Ok(req));
    assert_eq!(
        PathRefused::parse(&buf[..n], 4),
        Err(Error::WrongPacketType)
    );
    for len in 0..n {
        assert!(PathRequest::parse(&buf[..len]).is_err());
        assert_eq!(req.write(&mut buf[..len]), Err(Error::BufferTooSmall));
    }
    assert_eq!(PathRequest::parse(&buf[..n + 1]), Err(Error::Malformed));
    buf[1] |= HOP_FLAG_AREA;
    assert_eq!(
        PathRequest::parse(&buf[..n]),
        Err(Error::UnsupportedFeature)
    );

    for reason in [
        RefuseReason::Other,
        RefuseReason::NoRoute,
        RefuseReason::MinRate,
        RefuseReason::Busy,
        RefuseReason::HopLimit,
    ] {
        let r = PathRefused {
            label: &[1, 2, 3],
            reason,
        };
        let n = r.write(&mut buf).unwrap();
        assert_eq!(n, 5);
        assert_eq!(PathRefused::parse(&buf[..n], 3), Ok(r));
        assert_eq!(PathRequest::parse(&buf[..n]), Err(Error::WrongPacketType));
        assert!(PathRefused::parse(&buf[..n - 1], 3).is_err());
        assert_eq!(PathRefused::parse(&buf[..n], 4), Err(Error::UnexpectedEnd));
    }
    // Unknown reasons read as Other.
    buf[4] = 200;
    assert_eq!(
        PathRefused::parse(&buf[..5], 3).unwrap().reason,
        RefuseReason::Other
    );
}

/// Test vector: a global announce is the local layout with type
/// flag bit 0 set and the area ID between the sequence and the app data length; both signed.
#[test]
fn global_announce_vector() {
    let area = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
    let mut buf = [0u8; 256];
    let n = write_announce_area(
        &mut buf,
        &[0x11; 32],
        &[0x22; 8],
        5,
        Some(&area),
        b"x",
        fake_sign,
    )
    .unwrap();
    assert_eq!(n, announce_len(1) + AREA_ID_LEN);
    let mut want = vec![0x19];
    want.extend([0x11; 32]);
    want.extend([0x22; 8]);
    want.extend(5u64.to_le_bytes());
    want.extend(area);
    want.extend([1, b'x']);
    want.extend(fake_sign(&want));
    want.extend([0, 0, 0xff]);
    assert_eq!(&buf[..n], &want[..]);
    let a = Announce::parse(&buf[..n]).unwrap();
    assert_eq!(
        (a.area, a.app_data, a.sequence),
        (Some(&area), &b"x"[..], 5)
    );
    assert_eq!(a.signed_bytes(), &want[..want.len() - 67]);
    // The local one has no area; the flag and the area are both under the signature.
    let m = write_announce(&mut buf, &[0x11; 32], &[0x22; 8], 5, b"x", fake_sign).unwrap();
    assert_eq!((buf[0], m), (0x18, n - AREA_ID_LEN));
    assert_eq!(Announce::parse(&buf[..m]).unwrap().area, None);
    // Truncated inside the area ID.
    assert!(Announce::parse(&want[..50]).is_err());
}

/// Test vector: an initiation with the area flag (hop byte bit 7) carries the area ID right
/// after the destination address.
#[test]
fn area_initiation_vector() {
    let mut hdr = [0u8; 64];
    let hl = write_handshake_init_header_area(
        &mut hdr,
        3,
        9,
        [77, 66],
        1400,
        &[0xdd; ADDRESS_LEN],
        Some(&[0xa1; AREA_ID_LEN]),
        &[1, 2, 3, 4],
    )
    .unwrap();
    let mut want = vec![0x08 | 3, 0x80 | 3, 9, 77, 66, 0x78, 0x05];
    want.extend([0xdd; ADDRESS_LEN]);
    want.extend([0xa1; AREA_ID_LEN]);
    want.extend([1, 2, 3, 4]);
    assert_eq!(&hdr[..hl], &want[..]);
    assert_eq!(hl, init_header_len(4) + AREA_ID_LEN);
    // Announces and path requests still refuse the area flag.
    let mut r = [0u8; PATH_REQUEST_LEN];
    PathRequest {
        hops: 1,
        destination: &[1; ADDRESS_LEN],
        request_id: &[2; REQUEST_ID_LEN],
    }
    .write(&mut r)
    .unwrap();
    r[1] |= HOP_FLAG_AREA;
    assert_eq!(PathRequest::parse(&r), Err(Error::UnsupportedFeature));
}

#[test]
fn announce_round_trip_and_truncation() {
    for app_len in [0usize, 1, 63, 64, 300] {
        let app: Vec<u8> = (0..app_len).map(|i| (i * 7) as u8).collect();
        let mut buf = vec![0u8; announce_len(app_len)];
        let n = write_announce(
            &mut buf,
            &[0x11; 32],
            &[0x22; 8],
            u64::MAX - 1,
            &app,
            fake_sign,
        )
        .unwrap();
        assert_eq!(n, announce_len(app_len));
        let a = Announce::parse(&buf).unwrap();
        assert_eq!(a.public_key, &[0x11; 32]);
        assert_eq!(a.name_hash, &[0x22; 8]);
        assert_eq!(a.sequence, u64::MAX - 1);
        assert_eq!(a.app_data, &app[..]);
        assert_eq!(a.signed_bytes(), &buf[..n - SIGNATURE_LEN - 3]);
        assert_eq!(a.path, PathMetric::ORIGIN);
        assert_eq!(a.metric_offset(), n - 3);
        assert_eq!(a.signature, &fake_sign(a.signed_bytes()));
        // Sequence is little-endian right after the name hash.
        assert_eq!(buf[41..49], (u64::MAX - 1).to_le_bytes());
        // Re-encode from the parsed view.
        let mut again = vec![0u8; n];
        write_announce(
            &mut again,
            a.public_key,
            a.name_hash,
            a.sequence,
            a.app_data,
            |_| *a.signature,
        )
        .unwrap();
        assert_eq!(again, buf);
        // Every truncation fails, and so does trailing data.
        for len in 0..n {
            assert!(Announce::parse(&buf[..len]).is_err(), "len {len}");
            let mut called = false;
            let r = write_announce(&mut vec![0u8; len], &[0; 32], &[0; 8], 0, &app, |_| {
                called = true;
                [0; 64]
            });
            assert_eq!(r, Err(Error::BufferTooSmall));
            assert!(!called, "sign must not run when the buffer is too small");
        }
        let mut longer = buf.clone();
        longer.push(0);
        assert_eq!(Announce::parse(&longer), Err(Error::Malformed));
        // A relay rewrites the metric: the signed part is untouched, the cost grows to 2 bytes.
        let mut fwd = buf.clone();
        fwd.resize(n + 8, 0);
        let m = PathMetric {
            hops: 2,
            cost: 300,
            rate: 100,
            arq: true,
        };
        let fl = rewrite_announce_metric(&mut fwd, n, &m).unwrap();
        assert_eq!(fl, n + 1);
        // HOP_FLAG_ARQ lives in bit 6 of the hop byte: hops stay in bits 5..0 so old parsers
        // masking HOPS_MASK ignore it, and the signed prefix is untouched.
        assert_eq!(fwd[a.metric_offset()] & HOP_FLAG_ARQ, HOP_FLAG_ARQ);
        assert_eq!(fwd[a.metric_offset()] & 0x3f, m.hops);
        let b = Announce::parse(&fwd[..fl]).unwrap();
        assert_eq!(b.path, m);
        assert_eq!(b.signed_bytes(), a.signed_bytes());
        assert_eq!(b.signature, a.signature);
        let mut exact = buf.clone();
        assert_eq!(
            rewrite_announce_metric(&mut exact, n, &m),
            Err(Error::BufferTooSmall)
        );
        let mut area = buf.clone();
        area[n - 3] |= HOP_FLAG_AREA;
        assert_eq!(Announce::parse(&area), Err(Error::UnsupportedFeature));
    }
}

#[test]
fn transport_params_round_trip() {
    let max = varint::MAX;
    let cases = [
        TransportParams {
            link_id: &[1],
            max_packet_size: None,
            initial_max_data: None,
            initial_max_stream_data: None,
            max_streams: None,
            max_streams_uni: None,
            hop_recovery: false,
            early: None,
            early_accepted: false,
            extensions: &[],
        },
        TransportParams {
            link_id: &[1, 2, 3, 4, 5, 6, 7, 8],
            max_packet_size: Some(1400),
            initial_max_data: Some(max),
            initial_max_stream_data: Some(0),
            max_streams: Some(64),
            max_streams_uni: Some(1 << 20),
            hop_recovery: true,
            early: None,
            early_accepted: false,
            extensions: &[],
        },
    ];
    for tp in cases {
        let mut buf = [0u8; 128];
        let n = tp.encode(&mut buf).unwrap();
        assert_eq!(n, tp.encoded_len());
        assert_eq!(TransportParams::decode(&buf[..n]), Ok(tp));
        for short in 0..n {
            assert_eq!(
                tp.encode(&mut [0u8; 128][..short]),
                Err(Error::BufferTooSmall)
            );
        }
    }
}

#[test]
fn transport_params_extensions() {
    // Extensions 1, 300 and 2^62 - 1 (1-, 2- and 8-byte varints), after an unknown parameter.
    let list = [
        0x01, 0x41, 0x2c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    let tp = TransportParams {
        link_id: &[7],
        max_packet_size: None,
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: false,
        early: None,
        early_accepted: false,
        extensions: &list,
    };
    let mut buf = [0u8; 64];
    buf[..3].copy_from_slice(&[0x3f, 1, 0]);
    let n = 3 + tp.encode(&mut buf[3..]).unwrap();
    let got = TransportParams::decode(&buf[..n]).unwrap();
    assert_eq!(got, tp);
    assert_eq!(got.extensions().collect::<Vec<_>>(), [1, 300, varint::MAX]);
    assert!(got.supports(300) && !got.supports(2));
    // Absent: none supported.
    let none = TransportParams::decode(&[0x00, 1, 7]).unwrap();
    assert_eq!(none.extensions().count(), 0);
    // A list that ends inside a varint: the numbers before it count, the last is ignored.
    let cut = TransportParams::decode(&[0x00, 1, 7, 0x09, 2, 0x01, 0x41]).unwrap();
    assert_eq!(cut.extensions().collect::<Vec<_>>(), [1]);
    // A second list is malformed; so is encoding a list cut short.
    assert_eq!(
        TransportParams::decode(&[0x00, 1, 7, 0x09, 1, 1, 0x09, 1, 2]),
        Err(Error::Malformed)
    );
    let bad = TransportParams {
        extensions: &[0x41],
        ..tp
    };
    assert_eq!(bad.encode(&mut buf), Err(Error::Malformed));
}

#[test]
fn transport_params_rules() {
    // Unknown parameter (id 0x3f, 3 bytes) is skipped; non-minimal varint value accepted.
    let p = [0x3f, 3, 9, 9, 9, 0x00, 1, 0xaa, 0x01, 2, 0x40, 0x05];
    let tp = TransportParams::decode(&p).unwrap();
    assert_eq!(tp.link_id, &[0xaa]);
    assert_eq!(tp.max_packet_size, Some(5));
    // Missing link ID.
    assert_eq!(
        TransportParams::decode(&[0x01, 1, 5]),
        Err(Error::Malformed)
    );
    assert_eq!(TransportParams::decode(&[]), Err(Error::Malformed));
    // Duplicates.
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 0, 1, 2]),
        Err(Error::Malformed)
    );
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 4, 1, 2, 4, 1, 3]),
        Err(Error::Malformed)
    );
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 5, 1, 2, 5, 1, 3]),
        Err(Error::Malformed)
    );
    // INITIAL_MAX_STREAMS_UNI (id 5) decodes on its own.
    let tp = TransportParams::decode(&[0, 1, 1, 5, 1, 7]).unwrap();
    assert_eq!(
        (tp.max_streams, tp.max_streams_uni, tp.hop_recovery),
        (None, Some(7), false)
    );
    // HOP_RECOVERY (id 6): omitted when false, decodes when set, rejects duplicates.
    let tp = TransportParams::decode(&[0, 1, 1, 6, 1, 1]).unwrap();
    assert!(tp.hop_recovery);
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 6, 1, 1, 6, 1, 1]),
        Err(Error::Malformed)
    );
    // Bad link ID lengths.
    assert_eq!(
        TransportParams::decode(&[0, 0]),
        Err(Error::InvalidLinkIdLen)
    );
    assert_eq!(
        TransportParams::decode(&[0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::InvalidLinkIdLen)
    );
    // Integer value with trailing junk / truncated integer value.
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 2, 2, 5, 5]),
        Err(Error::Malformed)
    );
    assert_eq!(
        TransportParams::decode(&[0, 1, 1, 2, 1, 0x40]),
        Err(Error::Malformed)
    );
    // Truncated in the middle of a TLV.
    assert_eq!(
        TransportParams::decode(&[0, 2, 1]),
        Err(Error::UnexpectedEnd)
    );
    // Encoding a value above the varint range.
    let tp = TransportParams {
        link_id: &[1],
        max_packet_size: Some(varint::MAX + 1),
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: false,
        early: None,
        early_accepted: false,
        extensions: &[],
    };
    assert_eq!(tp.encode(&mut [0u8; 64]), Err(Error::ValueTooLarge));
}

// ---------------------------------------------------------------------------------------------
// Frame round trips
// ---------------------------------------------------------------------------------------------

#[test]
fn simple_frames_round_trip() {
    let max = varint::MAX;
    frame_round_trip(Frame::Padding { len: 1 });
    frame_round_trip(Frame::Padding { len: 300 });
    frame_round_trip(Frame::Ping);
    for v in [0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, max] {
        frame_round_trip(Frame::MaxData(v));
        frame_round_trip(Frame::MaxStreamData {
            stream_id: v,
            max: max - v,
        });
        frame_round_trip(Frame::Close {
            error_code: v,
            reason: b"",
        });
    }
    frame_round_trip(Frame::Close {
        error_code: 3,
        reason: b"shutting down",
    });
    frame_round_trip(Frame::Close {
        error_code: 3,
        reason: &[b'x'; 100],
    });
    assert_eq!(
        Frame::Padding { len: 0 }.write(&mut [0u8; 4]),
        Err(Error::Malformed)
    );
    assert_eq!(
        Frame::MaxData(max + 1).write(&mut [0u8; 16]),
        Err(Error::ValueTooLarge)
    );
}

#[test]
fn stream_frames_round_trip() {
    let big = vec![0x5au8; 20_000];
    for stream_id in [0, 63, 64, varint::MAX] {
        for offset in [0, 1, 16_384, varint::MAX - 20_000] {
            for data in [&[][..], &[1][..], &big[..]] {
                for fin in [false, true] {
                    for explicit_len in [false, true] {
                        frame_round_trip(Frame::Stream(StreamFrame {
                            stream_id,
                            offset,
                            data,
                            fin,
                            explicit_len,
                        }));
                    }
                }
            }
        }
    }
    let s = StreamFrame {
        stream_id: 4,
        offset: 100,
        data: &[1, 2, 3],
        fin: true,
        explicit_len: true,
    };
    let mut buf = [0u8; 16];
    let n = Frame::Stream(s).write(&mut buf).unwrap();
    // type 0x08|OFF|LEN|FIN, id 4, offset 100 (2-byte varint), len 3, data.
    assert_eq!(&buf[..n], &[0x0f, 4, 0x40, 100, 3, 1, 2, 3]);
    assert_eq!(StreamFrame::header_len(4, 100, 3, true), n - 3);
    // End offset beyond 2^62 - 1.
    let over = StreamFrame {
        stream_id: 0,
        offset: varint::MAX,
        data: &[1],
        fin: false,
        explicit_len: true,
    };
    assert_eq!(
        Frame::Stream(over).write(&mut buf),
        Err(Error::ValueTooLarge)
    );
    // Same thing on the parse side: type 0x0e (OFF|LEN), id 0, offset MAX, len 1, data.
    let mut wire = vec![0x0e, 0];
    let mut v = [0u8; 8];
    varint::encode(varint::MAX, &mut v).unwrap();
    wire.extend_from_slice(&v);
    wire.extend_from_slice(&[1, 0xff]);
    assert_eq!(FrameIter::new(&wire).next(), Some(Err(Error::Malformed)));
}

#[test]
fn datagram_frames_round_trip() {
    for len in [0usize, 1, 63, 64, 1400, 16_384] {
        let data = vec![0x33u8; len];
        for explicit_len in [false, true] {
            frame_round_trip(Frame::Datagram(DatagramFrame {
                data: &data,
                explicit_len,
            }));
        }
    }
}

#[test]
fn ack_frames_round_trip() {
    let max = varint::MAX;
    let cases: Vec<Vec<std::ops::RangeInclusive<u64>>> = vec![
        vec![0..=0],
        vec![max..=max],
        vec![0..=max],
        vec![100..=200, 50..=97, 0..=0],
        (0..200u64).rev().map(|i| i * 10..=i * 10 + 3).collect(),
        vec![max - 5..=max, 2..=3],
    ];
    for ranges in cases {
        for delay in [0, 1000, max] {
            let mut buf = vec![0u8; 4096];
            let n = write_ack(&mut buf, delay, &ranges).unwrap();
            let parsed = frames(&buf[..n]);
            assert_eq!(parsed.len(), 1);
            let Frame::Ack(ack) = parsed[0] else {
                panic!("not an ack")
            };
            assert_eq!(ack.largest(), *ranges[0].end());
            assert_eq!(ack.ack_delay(), delay);
            assert_eq!(ack.num_ranges(), ranges.len() as u64);
            assert_eq!(ack.ranges().collect::<Vec<_>>(), ranges);
            // The parsed view re-encodes identically.
            frame_round_trip(Frame::Ack(ack));
            for short in 0..n {
                assert_eq!(
                    write_ack(&mut buf[..short], delay, &ranges),
                    Err(Error::BufferTooSmall)
                );
            }
        }
    }
}

#[test]
fn stream_control_frames_round_trip() {
    let max = varint::MAX;
    for v in [0, 1, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, max] {
        frame_round_trip(Frame::ResetStream {
            stream_id: v,
            error_code: max - v,
            final_size: v / 2,
        });
        frame_round_trip(Frame::StopSending {
            stream_id: max - v,
            error_code: v,
        });
        for uni in [false, true] {
            let m = v.min(MAX_STREAM_COUNT);
            frame_round_trip(Frame::MaxStreams { uni, max: m });
        }
    }
    // Wire bytes: QUIC layouts with our type numbers.
    let mut buf = [0u8; 16];
    let f = Frame::ResetStream {
        stream_id: 6,
        error_code: 1,
        final_size: 300,
    };
    let n = f.write(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x10, 6, 1, 0x41, 0x2c]);
    let n = Frame::StopSending {
        stream_id: 2,
        error_code: 9,
    }
    .write(&mut buf)
    .unwrap();
    assert_eq!(&buf[..n], &[0x11, 2, 9]);
    let n = Frame::MaxStreams { uni: false, max: 5 }
        .write(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x12, 5]);
    let n = Frame::MaxStreams { uni: true, max: 5 }
        .write(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], &[0x13, 5]);
    // Stream counts above 2^60 are refused both ways.
    assert_eq!(
        Frame::MaxStreams {
            uni: true,
            max: MAX_STREAM_COUNT + 1
        }
        .write(&mut buf),
        Err(Error::ValueTooLarge)
    );
    let mut over = [0u8; 9];
    over[0] = 0x13;
    varint::encode(MAX_STREAM_COUNT + 1, &mut over[1..]).unwrap();
    assert_eq!(FrameIter::new(&over).next(), Some(Err(Error::Malformed)));
    // 0x15 and above (0x14 is PATH_HINT) stay unknown.
    assert_eq!(
        FrameIter::new(&[0x15]).next(),
        Some(Err(Error::UnknownFrame))
    );
}

#[test]
fn mixed_payload() {
    let mut buf = [0u8; 256];
    let list = [
        Frame::Ping,
        Frame::MaxData(1 << 20),
        Frame::Datagram(DatagramFrame {
            data: b"hello",
            explicit_len: true,
        }),
        Frame::Close {
            error_code: 0,
            reason: b"bye",
        },
        Frame::MaxStreamData {
            stream_id: 8,
            max: 65_536,
        },
        Frame::Padding { len: 4 },
        Frame::ResetStream {
            stream_id: 3,
            error_code: 1,
            final_size: 1000,
        },
        Frame::MaxStreams { uni: true, max: 12 },
        Frame::StopSending {
            stream_id: 7,
            error_code: 2,
        },
        Frame::Stream(StreamFrame {
            stream_id: 0,
            offset: 10,
            data: b"tail",
            fin: true,
            explicit_len: false,
        }),
    ];
    let mut pos = 0;
    for f in &list {
        pos += f.write(&mut buf[pos..]).unwrap();
    }
    assert_eq!(frames(&buf[..pos]), list);
}

// ---------------------------------------------------------------------------------------------
// Truncation and garbage
// ---------------------------------------------------------------------------------------------

/// Frames with a self-delimiting encoding: every strict prefix must fail to parse as the same
/// frame. (A prefix may still parse as *other* valid frames, e.g. a DATAGRAM without length,
/// so we only require that the prefix doesn't reproduce the original frame list.)
#[test]
fn frames_truncated_never_reproduce_or_panic() {
    let mut buf = [0u8; 192];
    let mut n = write_ack(&mut buf, 77, &[1000..=1010, 900..=950, 3..=7]).unwrap();
    let list = [
        Frame::MaxStreamData {
            stream_id: 1 << 40,
            max: 1 << 20,
        },
        Frame::Close {
            error_code: 1 << 20,
            reason: b"reason",
        },
        Frame::Datagram(DatagramFrame {
            data: b"abc",
            explicit_len: true,
        }),
        Frame::ResetStream {
            stream_id: 1 << 35,
            error_code: 1 << 12,
            final_size: 1 << 40,
        },
        Frame::StopSending {
            stream_id: 1 << 20,
            error_code: 300,
        },
        Frame::MaxStreams {
            uni: false,
            max: 1 << 31,
        },
        Frame::Stream(StreamFrame {
            stream_id: 9,
            offset: 1 << 33,
            data: b"xyz",
            fin: false,
            explicit_len: true,
        }),
    ];
    for f in &list {
        n += f.write(&mut buf[n..]).unwrap();
    }
    let full: Vec<_> = frames(&buf[..n]);
    for len in 0..n {
        let prefix: Vec<_> = FrameIter::new(&buf[..len]).collect();
        let ok: Result<Vec<_>, _> = prefix.into_iter().collect();
        if let Ok(ok) = ok {
            assert_ne!(ok, full);
        }
    }
    // Each self-delimiting frame alone: every strict prefix is an error.
    for f in &list {
        let mut one = [0u8; 64];
        let m = f.write(&mut one).unwrap();
        for len in 1..m {
            let r: Result<Vec<_>, _> = FrameIter::new(&one[..len]).collect();
            assert!(r.is_err(), "{f:?} prefix {len}");
        }
    }
}

#[test]
fn garbage_never_panics() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    let mut buf = [0u8; 160];
    let mut oks = [0usize; 8];
    for i in 0..100_000u32 {
        let len = (rng.next() % buf.len() as u64) as usize;
        let data = &mut buf[..len];
        rng.fill(data);
        // Bias half the inputs towards a valid type byte so parsers get past the first check,
        // and a quarter towards a payload starting with an M2 stream-control frame.
        if i.is_multiple_of(2) && !data.is_empty() {
            data[0] = ((rng.next() % 5) as u8) << 3 | (rng.next() % 8) as u8;
        } else if i % 4 == 1 && !data.is_empty() {
            data[0] = 0x10 + (rng.next() % 4) as u8;
        }
        let data = &buf[..len];
        let link_len = (rng.next() % 10) as usize;
        oks[0] += peek_type(data).is_ok() as usize;
        oks[1] += DataPacket::parse(data, link_len).is_ok() as usize;
        oks[2] += HandshakeInit::parse(data).is_ok() as usize;
        oks[3] += HandshakeResp::parse(data, link_len).is_ok() as usize;
        oks[4] += Announce::parse(data).is_ok() as usize;
        oks[4] += PathRequest::parse(data).is_ok() as usize;
        oks[4] += PathRefused::parse(data, link_len).is_ok() as usize;
        oks[5] += TransportParams::decode(data).is_ok() as usize;
        for f in FrameIter::new(data) {
            match f {
                Ok(Frame::Ack(ack)) => {
                    for r in ack.ranges() {
                        assert!(r.start() <= r.end());
                    }
                }
                Ok(Frame::MaxStreams { max, .. }) => assert!(max <= MAX_STREAM_COUNT),
                Ok(Frame::ResetStream { .. } | Frame::StopSending { .. }) => oks[7] += 1,
                _ => {}
            }
            // Whatever parses re-encodes to at most the bytes it came from.
            if let Ok(fr) = f {
                let mut out = [0u8; 192];
                if let Ok(m) = fr.write(&mut out) {
                    assert!(m <= data.len() || matches!(fr, Frame::Padding { .. }));
                }
            }
            oks[6] += f.is_ok() as usize;
        }
        let _ = varint::decode(data);
        let _ = decode_packet_number(
            rng.next() as u32,
            (rng.next() % 6) as usize,
            Some(rng.next()),
        );
        let _ = packet_number_len(rng.next(), Some(rng.next()));
    }
    // Sanity: the biased inputs do reach the success paths of the lenient parsers.
    assert!(
        oks[0] > 0 && oks[1] > 0 && oks[2] > 0 && oks[6] > 0 && oks[7] > 0,
        "{oks:?}"
    );
}

/// A corpus of one valid packet of every type (M3 layouts), mutated: bit flips, byte
/// overwrites, truncations and insertions. Nothing panics, and whatever still parses
/// re-encodes to exactly the bytes it came from (one encoding per packet).
#[test]
fn mutated_corpus_never_panics() {
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut b = [0u8; 512];
    let n = write_announce(&mut b, &[1; 32], &[2; 8], 9, b"app", fake_sign).unwrap();
    corpus.push(b[..n].to_vec());
    let n = rewrite_announce_metric(
        &mut b,
        n,
        &PathMetric {
            hops: 3,
            cost: 20_001,
            rate: 50,
            arq: true,
        },
    )
    .unwrap();
    corpus.push(b[..n].to_vec());
    let payload = [0x77u8; TAG_LEN + 12];
    let n = HandshakeInit {
        hops: 1,
        min_rate: 120,
        path_rate: 77,
        reverse_rate: 66,
        path_mtu: 1400,
        destination: &[3; ADDRESS_LEN],
        area: None,
        reverse_label: &[4, 4, 4, 4],
        suite: 2,
        ephemeral: &[5; KEY_LEN],
        kem_ct: None,
        encrypted_static: &[6; ENCRYPTED_STATIC_LEN],
        encrypted_payload: &payload,
    }
    .write(&mut b)
    .unwrap();
    corpus.push(b[..n].to_vec());
    let n = insert_init_area(&mut b, n, &[0xa7; AREA_ID_LEN]).unwrap();
    corpus.push(b[..n].to_vec());
    let n = write_announce_area(
        &mut b,
        &[1; 32],
        &[2; 8],
        10,
        Some(&[0xa7; AREA_ID_LEN]),
        b"global",
        fake_sign,
    )
    .unwrap();
    corpus.push(b[..n].to_vec());
    let n = HandshakeResp {
        label: &[4, 4, 4, 4],
        forward_label: &[8],
        path_rate: 77,
        path_mtu: 300,
        ephemeral: &[5; KEY_LEN],
        encrypted_payload: &payload,
    }
    .write(&mut b)
    .unwrap();
    corpus.push(b[..n].to_vec());
    let n = PathRequest {
        hops: 0,
        destination: &[3; ADDRESS_LEN],
        request_id: &[7; REQUEST_ID_LEN],
    }
    .write(&mut b)
    .unwrap();
    corpus.push(b[..n].to_vec());
    let n = PathRefused {
        label: &[4, 4, 4, 4],
        reason: RefuseReason::Busy,
    }
    .write(&mut b)
    .unwrap();
    corpus.push(b[..n].to_vec());
    let n = write_data_header(&mut b, false, &[4, 4, 4, 4], 77, 2).unwrap();
    corpus.push(b[..n + TAG_LEN + 5].to_vec());

    let mut rng = XorShift(0x5eed_c0de_1234_5678);
    let mut ok = 0usize;
    for i in 0..60_000u32 {
        let mut p = corpus[i as usize % corpus.len()].clone();
        for _ in 0..1 + rng.next() % 3 {
            let at = (rng.next() as usize) % p.len().max(1);
            match rng.next() % 4 {
                0 if !p.is_empty() => p[at] ^= 1 << (rng.next() % 8),
                1 if !p.is_empty() => p[at] = rng.next() as u8,
                2 => p.truncate(at),
                _ => p.insert(at.min(p.len()), rng.next() as u8),
            }
        }
        let len = 1 + (rng.next() % 8) as usize;
        // The hop byte's reserved bit 6 is ignored, so it doesn't survive a re-encode.
        let clear_bit6 = |p: &[u8], at: usize| {
            let mut q = p.to_vec();
            q[at] &= !0x40;
            q
        };
        if let Ok(a) = Announce::parse(&p) {
            ok += 1;
            let mut out = vec![0u8; p.len() + 16];
            let m = write_announce_chain(
                &mut out,
                a.public_key,
                a.name_hash,
                a.sequence,
                a.area,
                a.caps,
                a.pq_id,
                a.chain,
                a.app_data,
                |_| *a.signature,
            )
            .unwrap();
            let m = rewrite_announce_metric(&mut out, m, &a.path).unwrap();
            // Unknown type-byte flag bits are signed but not re-encoded by write_announce, and
            // non-minimal varints (app_data length or cost) come back minimal: compare the fields.
            let b = Announce::parse(&out[..m]).unwrap();
            assert_eq!(
                (
                    b.public_key,
                    b.name_hash,
                    b.sequence,
                    b.area,
                    b.caps,
                    b.pq_id,
                    b.chain,
                    b.app_data,
                    b.signature,
                    b.path,
                ),
                (
                    a.public_key,
                    a.name_hash,
                    a.sequence,
                    a.area,
                    a.caps,
                    a.pq_id,
                    a.chain,
                    a.app_data,
                    a.signature,
                    a.path,
                ),
                "announce {i}"
            );
            assert!(m <= p.len());
        }
        if let Ok(x) = HandshakeInit::parse(&p) {
            ok += 1;
            let p = clear_bit6(&p, 1);
            let mut out = vec![0u8; p.len()];
            assert_eq!(x.write(&mut out), Ok(p.len()));
            assert_eq!(out, p, "init {i}");
        }
        if let Ok(x) = HandshakeResp::parse(&p, len) {
            ok += 1;
            let mut out = vec![0u8; p.len()];
            assert_eq!(x.write(&mut out), Ok(p.len()));
            assert_eq!(out[1..], p[1..], "resp {i}");
        }
        if let Ok(x) = PathRequest::parse(&p) {
            ok += 1;
            let p = clear_bit6(&p, 1);
            let mut out = [0u8; 64];
            assert_eq!(x.write(&mut out), Ok(p.len()));
            assert_eq!(out[1..p.len()], p[1..], "request {i}");
        }
        if let Ok(x) = PathRefused::parse(&p, len) {
            ok += 1;
            let mut out = [0u8; 64];
            assert_eq!(x.write(&mut out), Ok(p.len()));
            assert_eq!(out[1..p.len() - 1], p[1..p.len() - 1], "refused {i}");
        }
        let _ = DataPacket::parse(&p, len);
        let _ = peek_type(&p);
    }
    assert!(ok > 1000, "only {ok} mutants parsed");
}

/// Trace packets: round trip, and neither is taken for a path
/// request or a refusal (nor the other way round).
#[test]
fn trace_packets_round_trip() {
    let label = [1u8, 2, 3, 4];
    let req = TraceRequest {
        label: &label,
        ttl: 3,
        probe: [9, 8, 7, 6],
    };
    let mut buf = [0u8; 32];
    let n = req.write(&mut buf).unwrap();
    assert_eq!(n, 10);
    assert_eq!(TraceRequest::parse(&buf[..n], 4).unwrap(), req);
    assert!(TraceReply::parse(&buf[..n], 4).is_err());
    assert!(PathRequest::parse(&buf[..n]).is_err());
    assert!(PathRefused::parse(&buf[..n], 4).is_err());
    assert!(TraceRequest::parse(&buf[..n - 1], 4).is_err());
    let rep = TraceReply {
        label: &label,
        probe: [9, 8, 7, 6],
        kind: 1,
        rate: 200,
        cost: 5,
        queue_ms: 12,
    };
    let n = rep.write(&mut buf).unwrap();
    assert_eq!(n, 13);
    assert_eq!(TraceReply::parse(&buf[..n], 4).unwrap(), rep);
    assert!(TraceRequest::parse(&buf[..n], 4).is_err());
    assert!(PathRefused::parse(&buf[..n], 4).is_err());
    assert!(PathRequest::parse(&buf[..n]).is_err());
}

#[test]
fn pq_wire_packets_round_trip() {
    // KemRequest (with and without area), KemReply (chunk and refusal), HandshakeFrag, and PQ
    // HandshakeInit (suites 1 and 3) never collide with PathRequest, PathRefused, or Trace.
    let mut buf = [0u8; 1500];
    for area in [None, Some(&[0xaa; AREA_ID_LEN])] {
        let req = KemRequest {
            hops: 4,
            destination: &[0x11; ADDRESS_LEN],
            area,
            request_id: &[0x22; REQUEST_ID_LEN],
            chunk_idx: KEM_CHUNK_ALL,
            max_chunk: 240,
        };
        let n = req.write(&mut buf).unwrap();
        assert_eq!(KemRequest::parse(&buf[..n]), Ok(req));
        assert!(PathRequest::parse(&buf[..n]).is_err());
        assert!(PathRefused::parse(&buf[..n], 4).is_err());
        assert!(TraceRequest::parse(&buf[..n], 4).is_err());
        assert!(KemReply::parse(&buf[..n]).is_err());
        assert!(HandshakeFrag::parse(&buf[..n]).is_err());
    }

    let rep = KemReply {
        request_id: &[0x33; REQUEST_ID_LEN],
        chunk_idx: 1,
        total_chunks: 6,
        offset: 240,
        data: &[0x55; 240],
    };
    let n = rep.write(&mut buf).unwrap();
    assert_eq!(KemReply::parse(&buf[..n]), Ok(rep));
    assert!(PathRefused::parse(&buf[..n], 4).is_err());
    assert!(TraceReply::parse(&buf[..n], 4).is_err());

    let refusal = KemReply {
        request_id: &[0x33; REQUEST_ID_LEN],
        chunk_idx: RefuseReason::NoRoute as u8,
        total_chunks: 0,
        offset: 0,
        data: &[],
    };
    let n = refusal.write(&mut buf).unwrap();
    assert_eq!(KemReply::parse(&buf[..n]), Ok(refusal));

    let frag = HandshakeFrag {
        hops: 2,
        min_rate: 10,
        path_rate: 120,
        reverse_rate: 110,
        path_mtu: 251,
        destination: &[0x44; ADDRESS_LEN],
        area: Some(&[0xbb; AREA_ID_LEN]),
        reverse_label: &[1, 2, 3, 4],
        frag_idx: 0,
        frag_total: 7,
        offset: 0,
        chunk: &[0x77; 180],
    };
    let n = frag.write(&mut buf).unwrap();
    assert_eq!(HandshakeFrag::parse(&buf[..n]), Ok(frag));
    assert!(PathRefused::parse(&buf[..n], 4).is_err());
    assert!(PathRequest::parse(&buf[..n]).is_err());

    let ct = [0x99; KEM_CT_LEN];
    let pl = [0x88; TAG_LEN + 20];
    for suite in [1u8, 3u8] {
        let init = HandshakeInit {
            hops: 1,
            min_rate: 0,
            path_rate: 200,
            reverse_rate: 200,
            path_mtu: 1400,
            destination: &[0x12; ADDRESS_LEN],
            area: None,
            reverse_label: &[1, 2, 3, 4],
            suite,
            ephemeral: &[0x34; KEY_LEN],
            kem_ct: Some(&ct),
            encrypted_static: &[0x56; ENCRYPTED_STATIC_LEN],
            encrypted_payload: &pl,
        };
        let n = init.write(&mut buf).unwrap();
        assert_eq!(n, init.encoded_len());
        assert_eq!(HandshakeInit::parse(&buf[..n]), Ok(init));
    }
}

/// A chain token round-trips, adds 32 bytes, and needs a sequence on an 8 s slot.
#[test]
fn announce_chain_token() {
    use kin_net::wire::packet::{
        ANNOUNCE_CAP_PQ_CHAIN, Announce, CHAIN_SLOT_MS, write_announce_caps, write_announce_chain,
    };
    let (pk, nh, id, tok) = ([1u8; 32], [2u8; 8], [3u8; 32], [4u8; 32]);
    let mut a = [0u8; 300];
    let mut b = [0u8; 300];
    let seq = 7 * CHAIN_SLOT_MS;
    let n0 =
        write_announce_caps(&mut a, &pk, &nh, seq, None, 0, Some(&id), b"x", |_| [9; 64]).unwrap();
    let n1 = write_announce_chain(
        &mut b,
        &pk,
        &nh,
        seq,
        None,
        0,
        Some(&id),
        Some(&tok),
        b"x",
        |_| [9; 64],
    )
    .unwrap();
    assert_eq!(n1, n0 + 32);
    // A version-2 destination with one byte of app data: 117 + 1 (app data) + 1 (caps) + 32
    // (post-quantum ID) + 32 (token).
    assert_eq!(n1, 183);
    let p = Announce::parse(&b[..n1]).unwrap();
    assert_eq!(p.chain, Some(&tok));
    assert_eq!(p.pq_id, Some(&id));
    assert_ne!(p.caps & ANNOUNCE_CAP_PQ_CHAIN, 0);
    assert_eq!(p.app_data, b"x");
    assert_eq!(Announce::parse(&a[..n0]).unwrap().chain, None);
    // Off a slot: refused when writing and when parsing.
    assert!(
        write_announce_chain(
            &mut b,
            &pk,
            &nh,
            seq + 1,
            None,
            0,
            None,
            Some(&tok),
            b"",
            |_| [9; 64]
        )
        .is_err()
    );
    b[41..49].copy_from_slice(&(seq + 1).to_le_bytes());
    assert_eq!(Announce::parse(&b[..n1]).err(), Some(Error::Malformed));
}

#[test]
fn announce_capability_bytes_after_the_first() {
    let mut buf = [0u8; 256];
    let n = write_announce_caps(
        &mut buf,
        &[1; 32],
        &[2; 8],
        5,
        None,
        ANNOUNCE_CAP_AES_GCM | ANNOUNCE_CAP_EARLY_DATA,
        None,
        b"",
        |_| [3; 64],
    )
    .unwrap();
    let a = Announce::parse(&buf[..n]).unwrap();
    assert!(a.caps_more.is_empty() && a.has_cap(0) && a.has_cap(1) && !a.has_cap(7));
    // Bit 7 set and the bytes after the first spliced in: cap bits 8 and 20.
    let at = 1 + 32 + 8 + 8;
    let with = |more: &[u8]| {
        let mut p = buf[..at].to_vec();
        p.push(buf[at] | ANNOUNCE_CAP_MORE);
        p.extend_from_slice(more);
        p.extend_from_slice(&buf[at + 1..n]);
        p
    };
    let p = with(&[0x82, 0x40]);
    let a = Announce::parse(&p).unwrap();
    assert_eq!(a.caps_more, [0x82, 0x40]);
    assert!(a.has_cap(0) && a.has_cap(8) && a.has_cap(20));
    assert!(!a.has_cap(7) && !a.has_cap(14) && !a.has_cap(21) && !a.has_cap(27));
    assert_eq!(a.app_data, b"");
    // Three further bytes at most, the last not 0.
    assert!(Announce::parse(&with(&[0x80, 0x80, 0x01])).is_ok());
    assert_eq!(
        Announce::parse(&with(&[0x80, 0x80, 0x80, 0x01])),
        Err(Error::Malformed)
    );
    assert_eq!(Announce::parse(&with(&[0x00])), Err(Error::Malformed));
    // A writer never sets bit 7 itself.
    assert_eq!(
        write_announce_caps(
            &mut buf,
            &[1; 32],
            &[2; 8],
            5,
            None,
            ANNOUNCE_CAP_MORE,
            None,
            b"",
            |_| [3; 64]
        ),
        Err(Error::Malformed)
    );
}
