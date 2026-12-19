//! Graph types: schema text (catalogs carry schemas, graph.md §4) and values decoded by schema
//! and by the codec generated code uses. Parsers must return an error, never panic; a value
//! decoded once encodes to bytes that decode and encode to themselves.
#![no_main]

use std::sync::OnceLock;

use kin_apps::types::Schema;
use kin_net::graph::codec::{Bytes, Field, Reader, Seq, Str};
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
