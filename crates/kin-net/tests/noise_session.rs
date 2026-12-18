//! Handshake (Noise IK with retirust framing) and established-session tests.
//! The raw Noise logic is checked against the cacophony/snow vectors in `src/noise.rs`.

use kin_crypto::x25519::x25519_base;
use kin_net::announce::{AnnounceError, build_announce_caps, verify_announce};
use kin_net::identity::{Identity, NameHash};
use kin_net::noise::{self, Initiator, PendingResponder, Responder, Suite};
use kin_net::session::{self, McuSession, Session, StdSession};
use kin_net::wire::packet::{ANNOUNCE_CAP_AES_GCM, HandshakeInit, HandshakeResp, TransportParams};

const NAME_HASH: [u8; 8] = *b"kin.test";
const DEST: [u8; 16] = [0xd5; 16];
const I_STATIC: [u8; 32] = [0x11; 32];
const R_STATIC: [u8; 32] = [0x22; 32];
const I_EPH: [u8; 32] = [0x33; 32];
const R_EPH: [u8; 32] = [0x44; 32];
const I_LINK: &[u8] = &[0xa1, 0xa2];
const R_LINK: &[u8] = &[0xb1];

fn params(link_id: &[u8], buf: &mut [u8]) -> usize {
    TransportParams {
        link_id,
        max_packet_size: None,
        initial_max_data: None,
        initial_max_stream_data: None,
        max_streams: None,
        max_streams_uni: None,
        hop_recovery: false,
        early: None,
        early_accepted: false,
    }
    .encode(buf)
    .unwrap()
}

fn initiator() -> (Initiator, [u8; 256], usize) {
    let mut ini = Initiator::new(&I_STATIC, &x25519_base(&R_STATIC), &NAME_HASH, I_EPH);
    let mut p = [0u8; 64];
    let pl = params(I_LINK, &mut p);
    let mut out = [0u8; 256];
    let n = ini
        .write_init(&p[..pl], &mut out, &DEST, I_LINK, 0)
        .unwrap();
    assert_eq!(n, noise::init_len(I_LINK.len(), pl));
    (ini, out, n)
}

fn respond(init: &[u8]) -> (PendingResponder, [u8; 32], usize) {
    let mut pl = [0u8; 256];
    Responder::read_init(&R_STATIC, &NAME_HASH, init, &mut pl).unwrap()
}

#[test]
fn handshake_round_trip() {
    let (ini, init, n) = initiator();
    let parsed = HandshakeInit::parse(&init[..n]).unwrap();
    assert_eq!(parsed.destination, &DEST);
    assert_eq!((parsed.hops, parsed.min_rate), (0, 0));
    assert_eq!(parsed.reverse_label, I_LINK);

    let mut pl = [0u8; 256];
    let (pending, rs, pn) =
        Responder::read_init(&R_STATIC, &NAME_HASH, &init[..n], &mut pl).unwrap();
    assert_eq!(rs, x25519_base(&I_STATIC));
    let tp = TransportParams::decode(&pl[..pn]).unwrap();
    assert_eq!(tp.link_id, I_LINK);

    let mut p = [0u8; 64];
    let rpl = params(R_LINK, &mut p);
    let mut resp = [0u8; 256];
    let (r_keys, rn) = pending
        .write_resp(R_EPH, &p[..rpl], parsed.reverse_label, R_LINK, &mut resp)
        .unwrap();
    assert_eq!(rn, noise::resp_len(I_LINK.len(), R_LINK.len(), rpl));
    // Sizes (M1 §5 + M3 §4 + M5.5 §2.4): init = type + hops + min rate + 2 path rates + path MTU
    // + address + reverse label + suite + e + enc(s) + enc(payload); resp = type + label + forward
    // label + path rate + path MTU + e + enc(payload).
    assert_eq!(
        n,
        7 + 16 + 2 + 1 + 32 + 48 + params(I_LINK, &mut [0; 64]) + 16
    );
    assert_eq!(rn, 1 + 2 + 1 + 3 + 32 + rpl + 16);
    let r = HandshakeResp::parse(&resp[..rn], 2).unwrap();
    assert_eq!((r.label, r.forward_label), (I_LINK, R_LINK));

    let (i_keys, ipn) = ini.read_resp(&resp[..rn], I_LINK, &mut pl).unwrap();
    assert_eq!(TransportParams::decode(&pl[..ipn]).unwrap().link_id, R_LINK);
    assert_eq!(i_keys.send_key, r_keys.recv_key);
    assert_eq!(i_keys.recv_key, r_keys.send_key);
    assert_ne!(i_keys.send_key, i_keys.recv_key);
    assert_eq!(i_keys.handshake_hash, r_keys.handshake_hash);
}

#[test]
fn write_init_twice_and_read_before_send() {
    let ini = Initiator::new(&I_STATIC, &x25519_base(&R_STATIC), &NAME_HASH, I_EPH);
    let mut pl = [0u8; 64];
    assert_eq!(
        ini.read_resp(&[0x10; 60], I_LINK, &mut pl).unwrap_err(),
        noise::Error::NotSent
    );
    let (mut ini, _, _) = initiator();
    let mut out = [0u8; 256];
    assert_eq!(
        ini.write_init(&[], &mut out, &DEST, I_LINK, 0).unwrap_err(),
        noise::Error::AlreadySent
    );
}

/// Flipping any bit pattern of any byte of the initiation must make `read_init` fail, except
/// the hop count, minimum rate, path rate and MTU, and reverse label, which relays rewrite (M3 §4) and
/// which are therefore outside the handshake (setting the hop byte's area flag still fails to
/// parse).
#[test]
fn tampered_init_rejected() {
    let (_, init, n) = initiator();
    let label = 23..23 + I_LINK.len();
    for i in 0..n {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut t = init;
            t[i] ^= mask;
            let mut pl = [0u8; 256];
            let r = Responder::read_init(&R_STATIC, &NAME_HASH, &t[..n], &mut pl);
            let rewritable =
                (2..7).contains(&i) || (i == 1 && mask & 0x80 == 0) || label.contains(&i);
            assert_eq!(r.is_ok(), rewritable, "byte {i} mask {mask:#x}");
        }
    }
    // Truncated or extended.
    let mut pl = [0u8; 256];
    for len in 0..n {
        assert!(Responder::read_init(&R_STATIC, &NAME_HASH, &init[..len], &mut pl).is_err());
    }
    assert!(Responder::read_init(&R_STATIC, &NAME_HASH, &init[..n + 1], &mut pl).is_err());
    // Other app (name hash) is rejected too.
    assert_eq!(
        Responder::read_init(&R_STATIC, b"kin.othr", &init[..n], &mut pl).unwrap_err(),
        noise::Error::Decrypt
    );
}

#[test]
fn tampered_resp_rejected_then_genuine_accepted() {
    let (ini, init, n) = initiator();
    let (pending, _, _) = respond(&init[..n]);
    let mut p = [0u8; 64];
    let rpl = params(R_LINK, &mut p);
    let mut resp = [0u8; 256];
    let (r_keys, rn) = pending
        .write_resp(R_EPH, &p[..rpl], I_LINK, R_LINK, &mut resp)
        .unwrap();
    let mut pl = [0u8; 256];
    // Byte 3 is the forward label, byte 4 the path rate and bytes 5–6 the path MTU: relays
    // rewrite them, so they aren't authenticated.
    let forward = 1 + I_LINK.len()..1 + I_LINK.len() + 4;
    for i in 0..rn {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut t = resp;
            t[i] ^= mask;
            assert_eq!(
                ini.read_resp(&t[..rn], I_LINK, &mut pl).is_ok(),
                forward.contains(&i),
                "byte {i} mask {mask:#x}"
            );
        }
    }
    for len in 0..rn {
        assert!(ini.read_resp(&resp[..len], I_LINK, &mut pl).is_err());
    }
    // Failed attempts leave the initiator usable.
    let (i_keys, _) = ini.read_resp(&resp[..rn], I_LINK, &mut pl).unwrap();
    assert_eq!(i_keys.send_key, r_keys.recv_key);
}

#[test]
fn wrong_responder_static_rejected() {
    // Initiator believes the responder's key is X, but the real responder holds R_STATIC.
    let mut ini = Initiator::new(&I_STATIC, &x25519_base(&[0x55; 32]), &NAME_HASH, I_EPH);
    let mut out = [0u8; 256];
    let n = ini.write_init(&[], &mut out, &DEST, I_LINK, 0).unwrap();
    let mut pl = [0u8; 64];
    assert_eq!(
        Responder::read_init(&R_STATIC, &NAME_HASH, &out[..n], &mut pl).unwrap_err(),
        noise::Error::Decrypt
    );
}

#[test]
fn low_order_keys_rejected() {
    // u = 0 and u = 1 are low-order points: DH gives all zeros.
    for bad in [[0u8; 32], {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }] {
        let mut ini = Initiator::new(&I_STATIC, &bad, &NAME_HASH, I_EPH);
        let mut out = [0u8; 256];
        assert_eq!(
            ini.write_init(&[], &mut out, &DEST, I_LINK, 0).unwrap_err(),
            noise::Error::InvalidPublicKey
        );
        // Low-order ephemeral in an initiation (after header + 1-byte suite).
        let (_, mut init, n) = initiator();
        init[26..58].copy_from_slice(&bad);
        let mut pl = [0u8; 64];
        assert_eq!(
            Responder::read_init(&R_STATIC, &NAME_HASH, &init[..n], &mut pl).unwrap_err(),
            noise::Error::InvalidPublicKey
        );
    }
}

fn session_pair<const W: usize>() -> (Session<W>, Session<W>) {
    let (ini, init, n) = initiator();
    let (pending, _, _) = respond(&init[..n]);
    let mut resp = [0u8; 256];
    let (r_keys, rn) = pending
        .write_resp(R_EPH, &[], I_LINK, R_LINK, &mut resp)
        .unwrap();
    let mut pl = [0u8; 64];
    let (i_keys, _) = ini.read_resp(&resp[..rn], I_LINK, &mut pl).unwrap();
    (
        Session::new(&i_keys, I_LINK, R_LINK).unwrap(),
        Session::new(&r_keys, R_LINK, I_LINK).unwrap(),
    )
}

#[test]
fn session_round_trip() {
    let (mut a, mut b): (StdSession, StdSession) = session_pair();
    let mut pkt = [0u8; 128];
    let mut pt = [0u8; 128];
    for i in 0..300u64 {
        let msg = i.to_le_bytes();
        let n = a.seal(&msg, &mut pkt).unwrap();
        assert_eq!(pkt[1], R_LINK[0]);
        let (pn, len) = b.open(&pkt[..n], &mut pt).unwrap();
        assert_eq!((pn, &pt[..len]), (i, &msg[..]));
        // And back.
        let n = b.seal(&msg[..1], &mut pkt).unwrap();
        assert_eq!(&pkt[1..3], I_LINK);
        let (pn, len) = a.open(&pkt[..n], &mut pt).unwrap();
        assert_eq!((pn, &pt[..len]), (i, &msg[..1]));
        a.on_acked(i);
    }
    // 1-byte sensor overhead from §4.2: type + link ID + PN + tag = 19 (+ frame bytes).
    let n = b.seal(&[0x42], &mut pkt).unwrap();
    assert_eq!(n, 1 + 2 + 2 + 1 + 16); // 300 unacked → 2-byte PN
    let n = a.seal(&[0x42], &mut pkt).unwrap();
    assert_eq!(n, 1 + 1 + 1 + 1 + 16); // acked → 1-byte PN
}

#[test]
fn session_reorder_duplicate_old() {
    let (mut a, mut b): (McuSession, McuSession) = session_pair();
    let mut pkts = [([0u8; 64], 0usize); 100];
    for p in pkts.iter_mut() {
        p.1 = a.seal(b"x", &mut p.0).unwrap();
    }
    let mut pt = [0u8; 64];
    let mut open = |b: &mut McuSession, i: usize| b.open(&pkts[i].0[..pkts[i].1], &mut pt);
    // Out of order within the 64-packet window.
    for i in [5, 3, 4, 0, 1, 2, 10, 70] {
        assert_eq!(open(&mut b, i).unwrap().0, i as u64);
    }
    // Duplicates.
    for i in [10, 70] {
        assert_eq!(open(&mut b, i).unwrap_err(), session::Error::Duplicate);
    }
    // The window is 64 wide: 0 and 5 (seen) and 6 (unseen) are 64+ behind 70 → too old;
    // 7 is the oldest still inside.
    for i in [0, 5, 6] {
        assert_eq!(open(&mut b, i).unwrap_err(), session::Error::TooOld);
    }
    assert_eq!(open(&mut b, 7).unwrap().0, 7);
    assert_eq!(open(&mut b, 99).unwrap().0, 99);
}

#[test]
fn session_rejects_bad_packets() {
    let (mut a, mut b): (StdSession, StdSession) = session_pair();
    let mut pkt = [0u8; 64];
    let mut pt = [0u8; 64];
    let n = a.seal(b"hello", &mut pkt).unwrap();

    // Wrong link ID.
    let mut t = pkt;
    t[1] ^= 1;
    assert_eq!(
        b.open(&t[..n], &mut pt).unwrap_err(),
        session::Error::WrongLinkId
    );
    // Key phase 1.
    let mut t = pkt;
    t[0] |= 0b100;
    assert_eq!(
        b.open(&t[..n], &mut pt).unwrap_err(),
        session::Error::UnsupportedKeyPhase
    );
    // Any other tampering fails authentication (or parsing), and doesn't poison the window.
    for i in 2..n {
        let mut t = pkt;
        t[i] ^= 0x01;
        assert!(b.open(&t[..n], &mut pt).is_err(), "byte {i}");
    }
    // Reflected packet (own send key) is rejected.
    let mut back = [0u8; 64];
    let m = b.seal(b"hello", &mut back).unwrap();
    assert!(b.open(&back[..m], &mut pt).is_err());
    // Genuine one still works.
    assert_eq!(b.open(&pkt[..n], &mut pt).unwrap(), (0, 5));
    // Too small output buffer.
    let n = a.seal(b"hello", &mut pkt).unwrap();
    assert_eq!(
        b.open(&pkt[..n], &mut pt[..4]).unwrap_err(),
        session::Error::BufferTooSmall
    );
    assert_eq!(
        a.seal(b"hello", &mut pkt[..10]).unwrap_err(),
        session::Error::BufferTooSmall
    );
}

/// Replaces `buf[at..at + old]` with `new`, shifting the rest (what a relay does to a label).
fn splice(buf: &[u8], at: usize, old: usize, new: &[u8]) -> Vec<u8> {
    let mut v = buf[..at].to_vec();
    v.extend_from_slice(new);
    v.extend_from_slice(&buf[at + old..]);
    v
}

/// A handshake and a data exchange through one simulated relay that swaps labels (M3 §4):
/// endpoints never see each other's wire labels, the AEAD still verifies.
#[test]
fn handshake_and_data_through_a_relabelling_relay() {
    const LR: [u8; 4] = [0xe1; 4]; // relay's label towards the initiator side ("reverse")
    const LF: [u8; 4] = [0xf1; 4]; // relay's label towards the responder side ("forward")
    let (ini, init, n) = initiator();
    // Relay: reverse label I_LINK -> LR (the type byte's flags carry the new length), hops + 1.
    let mut init = splice(&init[..n], 23, I_LINK.len(), &LR);
    init[0] = (init[0] & !7) | (LR.len() as u8 - 1);
    init[1] += 1;
    let parsed = HandshakeInit::parse(&init).unwrap();
    assert_eq!((parsed.hops, parsed.reverse_label), (1, &LR[..]));
    let mut pl = [0u8; 256];
    let (pending, _, pn) = Responder::read_init(&R_STATIC, &NAME_HASH, &init, &mut pl).unwrap();
    let tp = TransportParams::decode(&pl[..pn]).unwrap();
    assert_eq!(tp.link_id, I_LINK);
    let mut resp = [0u8; 256];
    let (r_keys, rn) = pending
        .write_resp(R_EPH, &[], parsed.reverse_label, R_LINK, &mut resp)
        .unwrap();
    // Relay: label LR -> I_LINK, forward label R_LINK -> LF.
    let r = HandshakeResp::parse(&resp[..rn], LR.len()).unwrap();
    assert_eq!(r.forward_label, R_LINK);
    let mut fwd = vec![resp[0] & !7 | (LF.len() as u8 - 1)];
    fwd.extend_from_slice(I_LINK);
    fwd.extend_from_slice(&LF);
    fwd.push(r.path_rate);
    fwd.extend_from_slice(&r.path_mtu.to_le_bytes());
    fwd.extend_from_slice(&resp[r.header_len()..rn]);
    let (i_keys, _) = ini.read_resp(&fwd, I_LINK, &mut pl).unwrap();
    let got = HandshakeResp::parse(&fwd, I_LINK.len()).unwrap();
    assert_eq!(got.forward_label, &LF[..]);

    let mut a: StdSession = Session::new(&i_keys, I_LINK, R_LINK).unwrap();
    let mut b: StdSession = Session::new(&r_keys, R_LINK, I_LINK).unwrap();
    a.set_send_label(&LF).unwrap();
    b.set_send_label(&LR).unwrap();
    let mut buf = [0u8; 128];
    let mut out = [0u8; 128];
    // a -> relay (label LF) -> b (label R_LINK).
    let m = a.seal(b"to b", &mut buf).unwrap();
    assert_eq!(&buf[1..5], &LF);
    let p = splice(&buf[..m], 1, LF.len(), R_LINK);
    let (_, k) = b.open(&p, &mut out).unwrap();
    assert_eq!(&out[..k], b"to b");
    // b -> relay (label LR) -> a (label I_LINK).
    let m = b.seal(b"to a", &mut buf).unwrap();
    assert_eq!(&buf[1..5], &LR);
    let p = splice(&buf[..m], 1, LR.len(), I_LINK);
    let (_, k) = a.open(&p, &mut out).unwrap();
    assert_eq!(&out[..k], b"to a");
}

// ---------------------------------------------------------------------------------------------
// Cipher suite negotiation and downgrade resistance (M5.5 §2.4, §3)
// ---------------------------------------------------------------------------------------------

/// `Session::new` enables AES-256-GCM only on architectures with a hardware AES backend.
const HAS_AES_SESSION: bool = cfg!(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
));

fn run_handshake(
    init_suite: Suite,
    resp_allow_aes: bool,
) -> Result<
    (
        kin_net::noise::HandshakeResult,
        kin_net::noise::HandshakeResult,
    ),
    noise::Error,
> {
    let mut ini = Initiator::new_with_suite(
        &I_STATIC,
        &x25519_base(&R_STATIC),
        &NAME_HASH,
        I_EPH,
        init_suite,
    );
    let mut p = [0u8; 64];
    let pl = params(I_LINK, &mut p);
    let mut init = [0u8; 256];
    let n = ini
        .write_init(&p[..pl], &mut init, &DEST, I_LINK, 0)
        .unwrap();
    assert_eq!(
        HandshakeInit::parse(&init[..n]).unwrap().suite,
        init_suite.as_u8()
    );

    let mut rpl_buf = [0u8; 256];
    let (pending, rs, _) = Responder::read_init_with_aes(
        &R_STATIC,
        &NAME_HASH,
        &init[..n],
        &mut rpl_buf,
        resp_allow_aes,
    )?;
    assert_eq!(rs, x25519_base(&I_STATIC));
    assert_eq!(pending.suite(), init_suite);

    let rpl = params(R_LINK, &mut p);
    let mut resp = [0u8; 256];
    let (r_keys, rn) = pending
        .write_resp(R_EPH, &p[..rpl], I_LINK, R_LINK, &mut resp)
        .unwrap();
    let (i_keys, _) = ini.read_resp(&resp[..rn], I_LINK, &mut rpl_buf).unwrap();
    assert_eq!(i_keys.suite, init_suite);
    assert_eq!(r_keys.suite, init_suite);
    assert_eq!(i_keys.handshake_hash, r_keys.handshake_hash);

    Ok((i_keys, r_keys))
}

#[test]
fn suite_0_to_0_and_2_to_2_and_data_packets() {
    for (suite, resp_aes) in [
        (Suite::ChaCha20Poly1305, false),
        (Suite::ChaCha20Poly1305, true),
        (Suite::Aes256Gcm, true),
    ] {
        let (i_keys, r_keys) = run_handshake(suite, resp_aes).unwrap();
        if suite.uses_aes_gcm() && !HAS_AES_SESSION {
            assert_eq!(
                StdSession::new(&i_keys, I_LINK, R_LINK).unwrap_err(),
                session::Error::UnsupportedSuite
            );
            continue;
        }
        let mut a: StdSession = Session::new(&i_keys, I_LINK, R_LINK).unwrap();
        let mut b: StdSession = Session::new(&r_keys, R_LINK, I_LINK).unwrap();
        assert_eq!(a.suite(), suite);
        assert_eq!(b.suite(), suite);

        let mut pkt = [0u8; 1500];
        let mut pt = [0u8; 1500];
        for i in 0..32u64 {
            let msg = vec![(i as u8).wrapping_mul(17); (i as usize) * 43];
            let n = a.seal(&msg, &mut pkt).unwrap();
            let (pn, len) = b.open(&pkt[..n], &mut pt).unwrap();
            assert_eq!((pn, &pt[..len]), (i, msg.as_slice()));

            // In-place open path too.
            let n2 = b.seal(&msg, &mut pkt).unwrap();
            let (pn2, range) = a.open_in_place(&mut pkt[..n2]).unwrap();
            assert_eq!((pn2, &pkt[range]), (i, msg.as_slice()));
        }

        // Single-bit tampering fails authentication on both suites.
        let n = a.seal(b"authenticated payload", &mut pkt).unwrap();
        let mut bad = pkt;
        bad[n - 1] ^= 1;
        assert_eq!(
            b.open(&bad[..n], &mut pt).unwrap_err(),
            session::Error::Decrypt
        );
        assert_eq!(
            b.open_in_place(&mut bad[..n]).unwrap_err(),
            session::Error::Decrypt
        );
    }
}

#[test]
fn suite_2_to_0_falls_back_via_announce_and_refuses_direct_downgrade() {
    // 1. A suite-0-only responder publishes a signed announce without ANNOUNCE_FLAG_AES_GCM.
    //    A suite-2-capable initiator reads the signed announce and picks suite 0 by design.
    let resp_id = Identity::from_seed(&[0x42; 32]);
    let nh = NameHash::of("kin.suite");
    let mut ann0 = [0u8; 256];
    let n0 = build_announce_caps(&resp_id, &nh, 1, None, 0, None, b"", &mut ann0).unwrap();
    let v0 = verify_announce(&ann0[..n0]).unwrap();
    assert_eq!(v0.caps & ANNOUNCE_CAP_AES_GCM, 0);
    // Initiator sees !supports_aes_gcm -> uses suite 0; responder accepts.
    let (a, b) = run_handshake(Suite::ChaCha20Poly1305, false).unwrap();
    assert_eq!(
        (a.suite, b.suite),
        (Suite::ChaCha20Poly1305, Suite::ChaCha20Poly1305)
    );

    // 2. If a suite-2 initiation is sent directly to a suite-0-only responder, it is refused
    //    with UnsupportedSuite, never silently downgraded to suite 0.
    assert_eq!(
        run_handshake(Suite::Aes256Gcm, false).unwrap_err(),
        noise::Error::UnsupportedSuite
    );

    // 3. A suite-2 responder signs ANNOUNCE_CAP_AES_GCM in its announce; a relay stripping that
    //    bit (either in the caps byte or the type byte's CAPS flag) breaks the Ed25519 signature.
    let mut ann2 = [0u8; 256];
    let n2 = build_announce_caps(
        &resp_id,
        &nh,
        2,
        None,
        ANNOUNCE_CAP_AES_GCM,
        None,
        b"",
        &mut ann2,
    )
    .unwrap();
    let v2 = verify_announce(&ann2[..n2]).unwrap();
    assert_ne!(v2.caps & ANNOUNCE_CAP_AES_GCM, 0);
    let mut stripped = ann2;
    stripped[0] &= !kin_net::wire::packet::ANNOUNCE_FLAG_CAPS;
    // Without the flag the caps byte reads as the app data's length, so this one fails to parse
    // (`Malformed`) before its signature is checked; were it parsed, the signature (which covers
    // the type byte) would fail.
    assert!(verify_announce(&stripped[..n2]).is_err());
    let mut stripped_cap = ann2;
    // Caps byte sits right after type(1)+pk(32)+name(8)+seq(8) = byte 49.
    stripped_cap[49] &= !ANNOUNCE_CAP_AES_GCM;
    // An empty caps byte behind the flag is refused as malformed; any other change fails the
    // signature.
    assert!(verify_announce(&stripped_cap[..n2]).is_err());

    // 4. A relay rewriting the suite byte in HandshakeInit (2 -> 0 or 0 -> 2) breaks the Noise
    //    prologue hash and fails authentication.
    let mut ini = Initiator::new_with_suite(
        &I_STATIC,
        &x25519_base(&R_STATIC),
        &NAME_HASH,
        I_EPH,
        Suite::Aes256Gcm,
    );
    let mut init = [0u8; 256];
    let n = ini.write_init(&[], &mut init, &DEST, I_LINK, 0).unwrap();
    let suite_offset = HandshakeInit::parse(&init[..n]).unwrap().header_len();
    assert_eq!(init[suite_offset], 2);
    let mut downgraded = init;
    downgraded[suite_offset] = 0;
    let mut pl = [0u8; 64];
    assert_eq!(
        Responder::read_init_with_aes(&R_STATIC, &NAME_HASH, &downgraded[..n], &mut pl, true)
            .unwrap_err(),
        noise::Error::Decrypt
    );
}

#[test]
fn unknown_suites_refused() {
    let (_, init, n) = initiator();
    let suite_offset = HandshakeInit::parse(&init[..n]).unwrap().header_len();
    let mut pl = [0u8; 64];
    for bad_suite in [4u8, 6, 8, 127, 255] {
        let mut pkt = init;
        pkt[suite_offset] = bad_suite;
        for allow_aes in [false, true] {
            assert_eq!(
                Responder::read_init_with_aes(&R_STATIC, &NAME_HASH, &pkt[..n], &mut pl, allow_aes)
                    .unwrap_err(),
                noise::Error::UnsupportedSuite,
                "suite {bad_suite} allow_aes={allow_aes}"
            );
        }
    }
}

#[cfg(feature = "pq")]
#[test]
fn pq_hybrid_handshake_and_downgrade_resistance() {
    use kin_net::wire::packet::{ANNOUNCE_CAP_PQ, ANNOUNCE_CAP_PQ_REQUIRED, KEM_CT_LEN};

    let resp_id = Identity::from_seed(&[0x55; 32]);
    let r_static = resp_id.x25519_secret();
    let r_pub = x25519_base(&r_static);
    let (ek, dk) = resp_id.ml_kem_keypair();
    let dsa_hash = resp_id.dsa_hash();
    let sig = resp_id.sign_kem_record(&ek, &dsa_hash);
    assert!(
        resp_id
            .public_key()
            .verify_kem_record(ek.as_bytes(), &dsa_hash, &sig)
    );
    let mut bad_ek = *ek.as_bytes();
    bad_ek[0] ^= 1;
    assert!(
        !resp_id
            .public_key()
            .verify_kem_record(&bad_ek, &dsa_hash, &sig)
    );
    let mut bad_hash = dsa_hash;
    bad_hash[0] ^= 1;
    assert!(
        !resp_id
            .public_key()
            .verify_kem_record(ek.as_bytes(), &bad_hash, &sig)
    );

    let mut p_init = [0u8; 64];
    let pl_i = params(I_LINK, &mut p_init);
    let mut p_resp = [0u8; 64];
    let pl_r = params(R_LINK, &mut p_resp);

    for suite in [Suite::HybridChaCha20Poly1305, Suite::HybridAes256Gcm] {
        let mut ini = Initiator::new_with_suite(&I_STATIC, &r_pub, &NAME_HASH, I_EPH, suite);
        let mut init = [0u8; 1400];
        let n = ini
            .write_init_pq(
                &ek,
                &[0x77; 32],
                None,
                &p_init[..pl_i],
                &mut init,
                &DEST,
                I_LINK,
                0,
            )
            .unwrap();
        assert_eq!(n, noise::init_len_for_suite(suite, I_LINK.len(), pl_i));
        let parsed = HandshakeInit::parse(&init[..n]).unwrap();
        assert_eq!(parsed.suite, suite as u8);
        assert!(parsed.kem_ct.is_some());

        // Classical-only responder rejects PQ suite with UnsupportedSuite.
        let mut pl = [0u8; 256];
        assert_eq!(
            Responder::read_init_with_aes(&r_static, &NAME_HASH, &init[..n], &mut pl, true)
                .unwrap_err(),
            noise::Error::UnsupportedSuite
        );

        // Tampering any byte of ct_kem triggers implicit rejection -> decrypt failure.
        let mut bad = init;
        let ct_off = parsed.header_len() + 1 + 32;
        bad[ct_off + KEM_CT_LEN / 2] ^= 0x01;
        assert_eq!(
            Responder::read_init_pq(
                &r_static,
                Some((&ek, &dk)),
                &NAME_HASH,
                &bad[..n],
                &mut pl,
                true,
                false,
            )
            .unwrap_err(),
            noise::Error::Decrypt
        );

        // Tampering suite byte (1 <-> 3) fails handshake authentication.
        let mut swapped = init;
        swapped[parsed.header_len()] ^= 2;
        assert_eq!(
            Responder::read_init_pq(
                &r_static,
                Some((&ek, &dk)),
                &NAME_HASH,
                &swapped[..n],
                &mut pl,
                true,
                false,
            )
            .unwrap_err(),
            noise::Error::Decrypt
        );

        // Valid PQ handshake completes and exchanges encrypted data packets.
        let (pending, rs, pn) = Responder::read_init_pq(
            &r_static,
            Some((&ek, &dk)),
            &NAME_HASH,
            &init[..n],
            &mut pl,
            true,
            true,
        )
        .unwrap();
        assert_eq!(rs, x25519_base(&I_STATIC));
        assert_eq!(TransportParams::decode(&pl[..pn]).unwrap().link_id, I_LINK);

        let mut resp = [0u8; 256];
        let (r_keys, rn) = pending
            .write_resp(
                R_EPH,
                &p_resp[..pl_r],
                parsed.reverse_label,
                R_LINK,
                &mut resp,
            )
            .unwrap();
        let (i_keys, ipn) = ini.read_resp(&resp[..rn], I_LINK, &mut pl).unwrap();
        assert_eq!(TransportParams::decode(&pl[..ipn]).unwrap().link_id, R_LINK);
        assert_eq!(i_keys.suite, suite);
        assert_eq!(r_keys.suite, suite);
        assert_eq!(i_keys.send_key, r_keys.recv_key);
        assert_eq!(i_keys.recv_key, r_keys.send_key);
        assert_eq!(i_keys.handshake_hash, r_keys.handshake_hash);

        if suite.uses_aes_gcm() && !HAS_AES_SESSION {
            assert_eq!(
                StdSession::new(&i_keys, I_LINK, R_LINK).unwrap_err(),
                session::Error::UnsupportedSuite
            );
            continue;
        }
        let mut s_i: StdSession = Session::new(&i_keys, I_LINK, R_LINK).unwrap();
        let mut s_r: StdSession = Session::new(&r_keys, R_LINK, I_LINK).unwrap();
        assert_eq!(s_i.suite(), suite);
        assert_eq!(s_r.suite(), suite);
        let mut pkt = [0u8; 128];
        let hl = s_i.next_header_len().unwrap();
        pkt[hl..hl + 5].copy_from_slice(b"pq-ok");
        let len = s_i.seal_in_place(&mut pkt, 5).unwrap();
        let (_, range) = s_r.open_in_place(&mut pkt[..len]).unwrap();
        assert_eq!(&pkt[range], b"pq-ok");
    }

    // Responder with pq_required=true refuses classical suites 0 and 2.
    for classical in [Suite::ChaCha20Poly1305, Suite::Aes256Gcm] {
        let mut ini = Initiator::new_with_suite(&I_STATIC, &r_pub, &NAME_HASH, I_EPH, classical);
        let mut init = [0u8; 256];
        let n = ini.write_init(&[], &mut init, &DEST, I_LINK, 0).unwrap();
        let mut pl = [0u8; 64];
        assert_eq!(
            Responder::read_init_pq(
                &r_static,
                Some((&ek, &dk)),
                &NAME_HASH,
                &init[..n],
                &mut pl,
                true,
                true,
            )
            .unwrap_err(),
            noise::Error::UnsupportedSuite
        );
    }

    // Stripping ANNOUNCE_CAP_PQ or ANNOUNCE_CAP_PQ_REQUIRED from an announce breaks verification.
    let nh = NameHash::of("pq.test");
    let mut ann = [0u8; 256];
    let n = build_announce_caps(
        &resp_id,
        &nh,
        1,
        None,
        ANNOUNCE_CAP_PQ | ANNOUNCE_CAP_PQ_REQUIRED,
        None,
        b"",
        &mut ann,
    )
    .unwrap();
    let v = verify_announce(&ann[..n]).unwrap();
    assert_eq!(v.caps, ANNOUNCE_CAP_PQ | ANNOUNCE_CAP_PQ_REQUIRED);
    let mut stripped = ann;
    stripped[49] &= !ANNOUNCE_CAP_PQ_REQUIRED;
    assert_eq!(
        verify_announce(&stripped[..n]),
        Err(AnnounceError::BadSignature)
    );
}

/// Suites 5 and 7 (docs/milestone-5.5.md §2.7): the initiator sends its ML-KEM key, the responder
/// encapsulates to it, and only the holder of the matching secret key completes the handshake.
#[cfg(feature = "pq")]
#[test]
fn pq_auth_handshake_proves_the_initiators_kem_key() {
    use kin_net::identity::PqId;

    let resp_id = Identity::from_seed(&[0x55; 32]);
    let r_static = resp_id.x25519_secret();
    let r_pub = x25519_base(&r_static);
    let (ek, dk) = resp_id.ml_kem_keypair();
    let init_id = Identity::from_seed(&[0x66; 32]);
    let i_static = init_id.x25519_secret();
    let (i_ek, i_dk) = init_id.ml_kem_keypair();
    let i_dsa = init_id.dsa_hash();
    let other_dk = Identity::from_seed(&[0x67; 32]).ml_kem_keypair().1;

    let mut p_init = [0u8; 64];
    let pl_i = params(I_LINK, &mut p_init);
    let mut p_resp = [0u8; 64];
    let pl_r = params(R_LINK, &mut p_resp);

    for suite in [
        Suite::HybridAuthChaCha20Poly1305,
        Suite::HybridAuthAes256Gcm,
    ] {
        assert!(suite.is_pq() && suite.is_pq_auth());
        let mut ini = Initiator::new_with_suite(&i_static, &r_pub, &NAME_HASH, I_EPH, suite);
        let mut init = [0u8; 2600];
        // Suites 5/7 need our own keys, and the others refuse them.
        assert_eq!(
            ini.write_init_pq(
                &ek,
                &[0x77; 32],
                None,
                &p_init[..pl_i],
                &mut init,
                &DEST,
                I_LINK,
                0
            ),
            Err(noise::Error::UnsupportedSuite)
        );
        let n = ini
            .write_init_pq(
                &ek,
                &[0x77; 32],
                Some((&i_ek, &i_dsa)),
                &p_init[..pl_i],
                &mut init,
                &DEST,
                I_LINK,
                0,
            )
            .unwrap();
        assert_eq!(n, noise::init_len_for_suite(suite, I_LINK.len(), pl_i));
        assert!(n > 2400, "a suite-{} initiation is {n} B", suite.as_u8());
        let parsed = HandshakeInit::parse(&init[..n]).unwrap();
        assert!(parsed.kem_ct.is_some());

        let mut pl = [0u8; 256];
        // Tampering the encrypted initiator key fails its tag.
        let mut bad = init;
        bad[n - pl_i - 16 - 100] ^= 1;
        assert_eq!(
            Responder::read_init_pq(
                &r_static,
                Some((&ek, &dk)),
                &NAME_HASH,
                &bad[..n],
                &mut pl,
                true,
                false
            )
            .unwrap_err(),
            noise::Error::Decrypt
        );
        // Downgrading 5 <-> 1 (or 7 <-> 3) changes the prologue and the protocol name.
        let mut swapped = init;
        swapped[parsed.header_len()] ^= 4;
        assert!(
            Responder::read_init_pq(
                &r_static,
                Some((&ek, &dk)),
                &NAME_HASH,
                &swapped[..n],
                &mut pl,
                true,
                false
            )
            .is_err()
        );

        let (pending, rs, pn) = Responder::read_init_pq(
            &r_static,
            Some((&ek, &dk)),
            &NAME_HASH,
            &init[..n],
            &mut pl,
            true,
            false,
        )
        .unwrap();
        assert_eq!(rs, x25519_base(&i_static));
        assert_eq!(TransportParams::decode(&pl[..pn]).unwrap().link_id, I_LINK);
        assert_eq!(
            pending.peer_pq_id(),
            Some(PqId::of(i_ek.as_bytes(), &i_dsa))
        );

        let mut resp = [0u8; 1400];
        let (r_keys, rn) = pending
            .write_resp_pq(
                R_EPH,
                &[0x88; 32],
                &p_resp[..pl_r],
                parsed.reverse_label,
                R_LINK,
                &mut resp,
            )
            .unwrap();
        assert_eq!(
            rn,
            noise::resp_len_for_suite(suite, I_LINK.len(), R_LINK.len(), pl_r)
        );
        // Without our ML-KEM secret (or with another one) the response doesn't open.
        assert_eq!(
            ini.read_resp(&resp[..rn], I_LINK, &mut pl).unwrap_err(),
            noise::Error::UnsupportedSuite
        );
        assert_eq!(
            ini.read_resp_pq(&resp[..rn], I_LINK, &mut pl, Some(&other_dk))
                .unwrap_err(),
            noise::Error::Decrypt
        );
        let (i_keys, ipn) = ini
            .read_resp_pq(&resp[..rn], I_LINK, &mut pl, Some(&i_dk))
            .unwrap();
        assert_eq!(TransportParams::decode(&pl[..ipn]).unwrap().link_id, R_LINK);
        assert_eq!((i_keys.suite, r_keys.suite), (suite, suite));
        assert_eq!(i_keys.send_key, r_keys.recv_key);
        assert_eq!(i_keys.recv_key, r_keys.send_key);

        if suite.uses_aes_gcm() && !HAS_AES_SESSION {
            assert_eq!(
                StdSession::new(&i_keys, I_LINK, R_LINK).unwrap_err(),
                session::Error::UnsupportedSuite
            );
            continue;
        }
        let mut s_i: StdSession = Session::new(&i_keys, I_LINK, R_LINK).unwrap();
        let mut s_r: StdSession = Session::new(&r_keys, R_LINK, I_LINK).unwrap();
        let mut pkt = [0u8; 128];
        let hl = s_i.next_header_len().unwrap();
        pkt[hl..hl + 7].copy_from_slice(b"auth-ok");
        let len = s_i.seal_in_place(&mut pkt, 7).unwrap();
        let (_, range) = s_r.open_in_place(&mut pkt[..len]).unwrap();
        assert_eq!(&pkt[range], b"auth-ok");
    }
}

/// Version-2 addresses commit to the post-quantum ID; announces carry it signed.
#[cfg(feature = "pq")]
#[test]
fn v2_address_commits_to_the_pq_id() {
    use kin_net::identity::{Address, PqId};
    use kin_net::wire::packet::{ANNOUNCE_CAP_PQ, ANNOUNCE_CAP_PQ_ID};

    let id = Identity::from_seed(&[0x31; 32]);
    let (ek, _) = id.ml_kem_keypair();
    let pq = PqId::of(ek.as_bytes(), &id.dsa_hash());
    let nh = NameHash::of("v2.test");
    let v1 = Address::derive(&id.public_key(), &nh);
    let v2 = Address::derive_v2(&id.public_key(), &pq, &nh);
    assert_ne!(v1, v2);
    let mut other = pq;
    other.0[31] ^= 1;
    assert_ne!(v2, Address::derive_v2(&id.public_key(), &other, &nh));

    let mut ann = [0u8; 256];
    let n = build_announce_caps(
        &id,
        &nh,
        7,
        None,
        ANNOUNCE_CAP_PQ,
        Some(&pq),
        b"app",
        &mut ann,
    )
    .unwrap();
    let v = verify_announce(&ann[..n]).unwrap();
    assert_eq!(v.address, v2);
    assert_eq!(v.pq_id, Some(pq));
    assert_eq!(v.caps, ANNOUNCE_CAP_PQ | ANNOUNCE_CAP_PQ_ID);
    assert_eq!(v.app_data, b"app");
    // The ID is signed: changing it (to claim other keys at another address) breaks the
    // signature.
    let mut forged = ann;
    forged[60] ^= 1;
    assert_eq!(
        verify_announce(&forged[..n]),
        Err(AnnounceError::BadSignature)
    );
}
