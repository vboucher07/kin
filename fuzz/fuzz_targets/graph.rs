//! Graph types, catalogs and control messages: schema text (catalogs carry schemas, graph.md
//! §4), values decoded by schema and by the codec generated code uses, catalogs and the control
//! stream's messages (§6), and sealed values (§8.2). Parsers must return an error, never panic; a value decoded once
//! encodes to bytes that decode and encode to themselves, and a catalog read back from a
//! rewrite of its entries has the same entries.
#![no_main]

use std::sync::OnceLock;

use kin_apps::types::Schema;
use kin_net::graph::catalog::{self, Catalog, CatalogWriter, Entry};
use kin_net::graph::codec::{Bytes, Field, Reader, Seq, Str};
use kin_net::graph::{control, sealed, service};
use libfuzzer_sys::fuzz_target;

const SCHEMA: &str = "\
type f.Value
  ok: bool
  n: i16
  name: string<16>
  xs: f32[<8]
  raw: bytes<32>
  pts: f.Point[<4]
  fixed: u8[3]
type f.Point
  x: f64
  tag: string<4>
";

fn schema() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| Schema::parse(SCHEMA).unwrap())
}

fuzz_target!(|data: &[u8]| {
    // Schema text from anywhere: refused or accepted, never a panic; accepted ones hash.
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(s) = Schema::parse(text)
    {
        for name in s.types.keys() {
            let _ = s.type_hash(name);
            let _ = s.max_len(name);
        }
    }

    // A value by schema: decoded, it encodes, and that encoding decodes and encodes to itself
    // (bytes are compared, not values: a NaN never equals itself).
    let s = schema();
    if let Ok(v) = s.decode("f.Value", data) {
        let once = s.encode("f.Value", &v).expect("a decoded value encodes");
        let back = s.decode("f.Value", &once).expect("its encoding decodes");
        assert_eq!(s.encode("f.Value", &back).expect("encodes"), once);
    }

    // A catalog: each entry, and a rewrite of the entries parses to the same entries.
    if let Ok(c) = Catalog::parse(data) {
        let entries: Vec<Entry<'_>> = c.entries().collect();
        let mut buf = vec![0u8; data.len() * 2 + 64];
        let mut w = CatalogWriter::new(&mut buf);
        for e in &entries {
            match e {
                Entry::Topic(t) => _ = w.topic(t).expect("fits"),
                Entry::Service(sv) => _ = w.service(sv).expect("fits"),
                Entry::Action(a) => _ = w.action(a).expect("fits"),
                Entry::Schema(text) => _ = w.schema(text).expect("fits"),
                Entry::RepeatedBy { topic_id, repeater } => {
                    w.repeated_by(*topic_id, repeater).expect("fits");
                }
            }
        }
        let again = w.finish().expect("fits").to_vec();
        let back = Catalog::parse(&again).expect("a rewritten catalog parses");
        assert!(back.entries().eq(entries.iter().copied()));
        let _ = c.topic("a/b");
    }
    // Service calls (§10): a parsed request's head written again gives the same request.
    if let Ok(r) = service::parse_request(data) {
        let mut head = [0u8; 2048];
        let n = service::request_head(&mut head, r.service_id, r.token).expect("fits");
        let mut again = head[..n].to_vec();
        again.extend_from_slice(r.body);
        assert_eq!(service::parse_request(&again), Ok(r));
        let _ = service::parse_action(r.body);
    }
    let _ = service::parse_reply(data);
    let _ = service::parse_outcome(data);
    let _ = service::parse_goal_reply(data);
    let _ = service::parse_cancel_reply(data);
    let _ = service::parse_feedback(data);
    let _ = catalog::hash_from_app_data(data);
    if let Ok(text) = std::str::from_utf8(data)
        && let Some((p, n)) = text.split_once('\n')
    {
        let _ = catalog::matches(p, n);
        let _ = catalog::valid_name(p);
    }

    // Control messages, one after another as a stream would carry them.
    let mut rest = data;
    while let Ok(Some((_, used))) = control::parse(rest) {
        assert!(used > 0 && used <= rest.len());
        rest = &rest[used..];
    }

    // A sealed value, signed or not: the parts cover the bytes exactly, and opening with any
    // key fails cleanly.
    for signed in [false, true] {
        if let Ok(s) = sealed::parse(data, signed) {
            let sig = if signed { sealed::SIG_LEN } else { 0 };
            assert_eq!(s.signed.len() + sig, data.len());
            assert!(s.signed.ends_with(s.tag) && s.ciphertext.len() >= 8);
            let mut out = vec![0u8; s.ciphertext.len()];
            assert!(
                s.open(&[0; 16], &[0; 16], &[0; 32], None, &mut out)
                    .is_err()
            );
        }
    }

    // A group value packet: the group and payload are the bytes after the header.
    if let Some((group, payload)) = kin_net::node::parse_group(data) {
        assert_eq!(&data[2..10], group);
        assert_eq!(&data[10..], payload);
    }

    // The generated-code codec on the same bytes.
    let mut r = Reader::new(data);
    let _ = Str::<'_, 16>::get(&mut r);
    let _ = Bytes::<'_, 32>::get(&mut r);
    if let Ok(seq) = Seq::<'_, Seq<'_, u16, 4>, 4>::get(&mut r) {
        for inner in seq.iter() {
            assert!(inner.len() <= 4);
            assert_eq!(inner.iter().count(), inner.len());
        }
    }
});
