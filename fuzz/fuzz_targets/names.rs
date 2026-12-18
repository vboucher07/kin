//! Global names (docs/naming.md): grants, proven grants, recovery requests, claims, boundary
//! bundles, tree heads and their comparison, root lists, labels (every script) and punycode, typed input, dialled numbers, and the DNS questions `kin tun`
//! answers. Random bytes never carry a valid signature, so each signed format is also framed
//! around the input, to reach the body parser. Parsers must return an error, never panic.
#![no_main]

use kin_apps::web::dns::{aaaa_answer, parse_question};
use kin_apps::web::wire::put_varint;
use kin_apps::zone::bundle::Bundle;
use kin_apps::zone::claim::Claim;
use kin_apps::zone::grant::{GRANT_MAGIC, GRANT_VERSION, Grant, Proven, Recovery};
use kin_apps::zone::label::{normalize_label, normalize_name, skeleton, to_ascii_name, variant};
use kin_apps::zone::log::{TreeHead, compare, settle};
use kin_apps::zone::resolve::{classify_input, resolve_dial};
use kin_apps::zone::root::{RootList, parse_text};
use libfuzzer_sys::fuzz_target;

fn framed(magic: &[u8], data: &[u8]) -> Vec<u8> {
    let mut f = magic.to_vec();
    put_varint(&mut f, GRANT_VERSION);
    put_varint(&mut f, data.len() as u64);
    f.extend_from_slice(data);
    f.extend_from_slice(&[0; 64]);
    f
}

fuzz_target!(|data: &[u8]| {
    let _ = Grant::decode(data);
    let _ = Grant::decode(&framed(&GRANT_MAGIC, data));
    let _ = Recovery::decode(data);
    let _ = Recovery::decode(&framed(b"KINR", data));
    let _ = Recovery::decode(&framed(b"KINC", data));
    let _ = Claim::decode(data);
    let _ = Claim::decode(&framed(b"KINK", data));
    if let Some(b) = Bundle::decode(data) {
        assert_eq!(Bundle::decode(&b.encode()), Some(b));
    }
    let _ = Proven::decode(data);
    if let Ok(h) = TreeHead::decode(data) {
        // Comparing and settling against any head and any proof never panics.
        let other = TreeHead {
            size: h.size / 2,
            ..h.clone()
        };
        let _ = compare(&h, &other);
        let proof: Vec<[u8; 32]> = data
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        let _ = settle(&h, &other, &proof);
        let _ = settle(&other, &h, &proof);
    }
    if let Ok((r, _, _)) = RootList::decode(data) {
        let _ = r.body();
    }
    let mut rl = b"KINL".to_vec();
    put_varint(&mut rl, 0);
    put_varint(&mut rl, data.len() as u64);
    rl.extend_from_slice(data);
    rl.push(0);
    let _ = RootList::decode(&rl);
    if let Some((name, _)) = parse_question(data) {
        assert!(name.len() <= 255);
    }
    let _ = aaaa_answer(data, 0, &[[0xfd; 16]], 60);
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(l) = normalize_label(s) {
            // Normal forms are stable, and the DNS spelling means the same label.
            assert_eq!(normalize_label(&l).as_ref(), Ok(&l));
            let _ = (variant(&l), skeleton(&l));
        }
        if let Ok(n) = normalize_name(s) {
            assert_eq!(normalize_name(&to_ascii_name(&n)).as_ref(), Ok(&n));
        }
        let _ = parse_text(s, 0);
        if let Ok(r) = parse_text(
            "threshold 1\nkeyholder 0000000000000000000000000000000000000000000000000000000000000000\nzone ca 0000000000000000000000000000000000000000000000000000000000000000\ndial 1 tel.ca\n",
            0,
        ) {
            let _ = classify_input(s, &r, |w| w == "mom");
            let _ = resolve_dial(s, "tel.ca", &r);
        }
    }
});
