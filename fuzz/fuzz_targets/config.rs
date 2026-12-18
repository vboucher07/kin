//! The daemon's interface config file parser.
#![no_main]

use kin_std::iface::{NetConfig, parse_rate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = NetConfig::parse(text);
        let _ = parse_rate(text);
    }
});
