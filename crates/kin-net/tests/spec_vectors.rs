//! The test vectors of the specification (`docs/spec/vectors.txt`, docs/spec/README.md):
//! every value is made here by the implementation from fixed inputs, and this test checks the
//! file still says the same. After a deliberate wire change, regenerate the file with
//! `KIN_SPEC_VECTORS=write cargo test -p retirust --features std --test spec_vectors` and
//! update the spec text to match.
//!
//! Builds without `pq` check only the classical vectors; the workspace build (`std`) checks all.

use kin_crypto::kdf::{hkdf2, hmac_blake2s};
use kin_net::identity::{Address, Identity, NameHash};
use kin_net::noise::{Initiator, Responder};
use kin_net::session::Session;
use kin_net::wire::packet::*;
use kin_net::wire::{rate, serial, varint};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/vectors.txt");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Handshake parameters with only a link ID.
fn params(link_id: &[u8]) -> TransportParams<'_> {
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
}

/// Every vector: `(name, hex value)`, in file order.
fn generate() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut put = |name: &str, bytes: &[u8]| v.push((name.to_string(), hex(bytes)));

    // --- Encodings (wire.md §2) ---
    for x in [
        0u64,
        37,
        63,
        64,
        15_293,
        16_383,
        16_384,
        494_878_333,
        1 << 30,
        151_288_809_941_952_652,
    ] {
        let mut b = [0u8; 8];
        let n = varint::encode(x, &mut b).unwrap();
        put(&format!("varint.{x}"), &b[..n]);
    }
    for bps in [1u64, 9_600, 1_000_000, 100_000_000, 1_000_000_000] {
        put(&format!("rate.floor.{bps}"), &[rate::encode_floor(bps)]);
    }

    // --- Identities and addresses (routing.md §1) ---
    let alice = Identity::from_seed(&[0x11; 32]);
    let bob = Identity::from_seed(&[0x22; 32]);
    let name = NameHash::of("spec.example");
    put("name_hash.spec.example", &name.0);
    put("alice.ed25519_public", &alice.public_key().0);
    put("alice.x25519_secret", &alice.x25519_secret());
    put("bob.ed25519_public", &bob.public_key().0);
    let bob_x = bob.public_key().x25519().unwrap();
    put("bob.x25519_public", &bob_x);
    let bob_addr = Address::derive(&bob.public_key(), &name);
    put("bob.address_v1", &bob_addr.0);

    // --- Announce (wire.md §6, routing.md §2) ---
    let mut buf = [0u8; 4096];
    let n = write_announce_caps(
        &mut buf,
        &bob.public_key().0,
        &name.0,
        1_765_400_000_000,
        None,
        ANNOUNCE_CAP_AES_GCM | ANNOUNCE_CAP_EARLY_DATA,
        None,
        b"hi",
        |m| bob.sign(m),
    )
    .unwrap();
    put("announce.bob", &buf[..n]);

    // --- Handshake, suite 0 (handshake.md) ---
    let alice_link = [0xa1, 0xa2, 0xa3, 0xa4];
    let bob_link = [0xb1, 0xb2, 0xb3, 0xb4];
    let mut p = [0u8; 64];
    let pl = params(&alice_link);
    let pn = pl.encode(&mut p).unwrap();
    put("handshake.payload_alice", &p[..pn]);
    let mut init = Initiator::new(&alice.x25519_secret(), &bob_x, &name.0, [0x33; 32]);
    let mut m1 = [0u8; 512];
    let n1 = init
        .write_init(&p[..pn], &mut m1, &bob_addr.0, &alice_link, 0)
        .unwrap();
    put("handshake.init", &m1[..n1]);

    let mut out = [0u8; 512];
    let (pending, _, _) =
        Responder::read_init(&bob.x25519_secret(), &name.0, &m1[..n1], &mut out).unwrap();
    let mut q = [0u8; 64];
    let ql = params(&bob_link);
    let qn = ql.encode(&mut q).unwrap();
    let mut m2 = [0u8; 512];
    let (bob_keys, n2) = pending
        .write_resp([0x44; 32], &q[..qn], &alice_link, &bob_link, &mut m2)
        .unwrap();
    put("handshake.resp", &m2[..n2]);
    let (alice_keys, _) = init.read_resp(&m2[..n2], &alice_link, &mut out).unwrap();
    assert_eq!(alice_keys.send_key, bob_keys.recv_key);
    put("handshake.initiator_send_key", &alice_keys.send_key);
    put("handshake.initiator_recv_key", &alice_keys.recv_key);
    put("handshake.path_key", &alice_keys.path_key);
    put("handshake.hash", &alice_keys.handshake_hash);

    // --- Data packets (transport.md §1): two from Alice, a STREAM frame "hello" with FIN ---
    let mut s = Session::<1>::new(&alice_keys, &alice_link, &bob_link).unwrap();
    let frames = [0x09, 0x00, b'h', b'e', b'l', b'l', b'o'];
    for i in 0..2 {
        let mut d = [0u8; 128];
        let n = s.seal(&frames, &mut d).unwrap();
        put(&format!("data.alice.{i}"), &d[..n]);
    }

    // --- Session-derived tokens (routing.md §5) ---
    let rk = hkdf2(&alice_keys.path_key, b"kin reroute").0;
    put("reroute.key", &rk);
    put(
        "reroute.token.1",
        &hmac_blake2s(&rk, &[b"token", &1u32.to_le_bytes()])[..8],
    );
    put(
        "reroute.mac.init.1",
        &hmac_blake2s(&rk, &[b"init", &bob_addr.0, &1u32.to_le_bytes()])[..16],
    );
    put("punch.token", &hmac_blake2s(&rk, &[b"punch"])[..16]);

    // --- Small packets (wire.md §5, §7) ---
    let n = PathRequest {
        hops: 2,
        destination: &bob_addr.0,
        request_id: &[0x55; 8],
    }
    .write(&mut buf)
    .unwrap();
    put("path_request", &buf[..n]);
    let n = PathRefused {
        label: &alice_link,
        reason: RefuseReason::Busy,
    }
    .write(&mut buf)
    .unwrap();
    put("path_refused", &buf[..n]);
    let n = write_punch(&mut buf, &bob_link, &[0x66; 16]).unwrap();
    put("control.punch", &buf[..n]);

    // --- Serial framing (wire.md §8) ---
    let pkt = [0x01, 0x00, 0x02, 0x00, 0x00, 0x03];
    let mut f = [0u8; 32];
    let n = serial::encode(&pkt, &mut f).unwrap();
    put("serial.frame", &f[..n]);

    #[cfg(feature = "pq")]
    {
        use kin_net::identity::PqId;
        // --- Version-2 addresses (routing.md §1) ---
        let pq = bob.pq_id();
        put("bob.pq_id", &pq.0);
        put("bob.dsa_hash", &bob.dsa_hash());
        let (ek, _) = bob.ml_kem_keypair();
        assert_eq!(PqId::of(ek.as_bytes(), &bob.dsa_hash()), pq);
        let a2 = Address::derive_v2(&bob.public_key(), &pq, &name);
        put("bob.address_v2", &a2.0);

        // --- Hash chain (routing.md §3) ---
        let slot = 220_675_000u32; // 1_765_400_000_000 ms / 8 000
        let next = [0x77; 32];
        let tok = kin_crypto::hash_chain::step(&a2.0, slot, &next);
        put("chain.step", &tok);
        let n = write_announce_chain(
            &mut buf,
            &bob.public_key().0,
            &name.0,
            u64::from(slot) * CHAIN_SLOT_MS,
            None,
            ANNOUNCE_CAP_PQ,
            Some(&pq.0),
            Some(&tok),
            b"",
            |m| bob.sign(m),
        )
        .unwrap();
        put("announce.bob_v2_chain", &buf[..n]);
    }
    v
}

#[test]
fn spec_vectors_match_the_implementation() {
    let got = generate();
    let text = |v: &[(String, String)]| {
        v.iter()
            .map(|(k, x)| format!("{k} = {x}\n"))
            .collect::<String>()
    };
    if std::env::var("KIN_SPEC_VECTORS").as_deref() == Ok("write") {
        if !cfg!(feature = "pq") {
            panic!("write the vectors from a build with `pq` (--features std)");
        }
        let head = "# Kin specification test vectors (docs/spec/README.md §4).\n\
                    # Generated by crates/kin-net/tests/spec_vectors.rs; hex, one `name = value` a line.\n";
        std::fs::write(FILE, format!("{head}{}", text(&got))).unwrap();
        return;
    }
    let file = std::fs::read_to_string(FILE).expect("docs/spec/vectors.txt");
    let want: Vec<(&str, &str)> = file
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_once(" = ").expect("`name = value`"))
        .collect();
    for (k, x) in &got {
        let w = want
            .iter()
            .find(|(n, _)| n == k)
            .unwrap_or_else(|| panic!("{k} missing from vectors.txt"));
        assert_eq!(w.1, x, "vector {k} differs from vectors.txt");
    }
    if cfg!(feature = "pq") {
        assert_eq!(
            want.len(),
            got.len(),
            "vectors.txt has entries the test doesn't make"
        );
    }
}
