//! The M5 records outside the DHT envelope: site records (kin.web N7, stored in the DHT), their
//! DNS TXT form, hints and locations, pins, and location grants. A random record never carries a
//! valid signature, so the bytes are also framed as a record body: `decode` parses the whole body
//! before it checks the signature. Parsers must return an error, never panic.
#![no_main]

use kin_apps::web::names::{
    Hint, Location, Pins, RECORD_MAGIC, RECORD_VERSION, SiteRecord, parse_txt,
};
use kin_apps::web::wire::put_varint;
use kin_net::area::LocationGrant;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = SiteRecord::decode(data);
    let mut framed = RECORD_MAGIC.to_vec();
    put_varint(&mut framed, RECORD_VERSION);
    put_varint(&mut framed, data.len() as u64);
    framed.extend_from_slice(data);
    framed.extend_from_slice(&[0; 64]);
    let _ = SiteRecord::decode(&framed);

    if let Some(g) = LocationGrant::parse(data) {
        assert_eq!(LocationGrant::parse(&g.to_bytes()), Some(g));
    }
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_txt(s);
        let _ = Hint::parse(s);
        let _ = Location::parse(s);
        let _ = Pins::parse(s);
    }
});
