//! Sans-I/O application protocols for Kin (`kin-apps`).
//!
//! **Internal crate.** It is published because `kin-cli` depends on it, and its API changes whenever
//! the `kin` command needs it to: it is not covered by Kin's versioning rules. To build on Kin, use
//! [`kin-std`](https://docs.rs/kin-std) and [`kin-net`](https://docs.rs/kin-net).
//!
//! Pure protocol codecs and state machines over bytes — no sockets, threads, or clocks
//! (timestamps are passed in by callers). Built on [`kin_crypto`] (plus the Unicode crates
//! needed for IDNA/confusable checks in global names).
//!
//! - [`config`]: Alias file (`~/.config/kin/aliases`) and default-deny allow-file parsers.
//! - [`files`]: `kintv.files` remote file-browsing request/response codec and path checks.
//! - [`forward`]: `kin.forward` TCP/UDP port-forwarding request/status codec and framing.
//! - [`pipe`]: Live stream framing (18-byte message header, playout buffer, clock-offset
//!   estimator, and jitter/drop statistics).
//! - [`socks5`]: SOCKS5 proxy handshake for `.kin` addresses and optional exit forwarding.
//! - [`types`]: Message type schemas for the graph: canonical form, type hash, values,
//!   ROS `.msg` import and Rust code generation.
//! - [`ts`]: MPEG-TS splitter (mapping video frames to deadline-bounded Kin messages).
//! - [`web`]: Native `kin://` URLs, `kin.web` protocol framing, RWP document/theme compiler,
//!   live reactive patches, site records, and DNS `_kin` TXT / `AAAA` codecs.
//! - [`zone`]: Global hierarchical naming: signed zone grants, append-only logs, root lists,
//!   recovery/handover records, and phone-number/script normalization.
//!
//! Resolve a local alias without opening a connection.
//!
//! ```
//! use kin_apps::config::AliasTable;
//!
//! let aliases = AliasTable::parse("sensor 01010101010101010101010101010101").unwrap();
//! assert_eq!(aliases.get("sensor"), Some([1; 16]));
//! assert_eq!(aliases.get("camera"), None);
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod files;
pub mod forward;
pub mod pipe;
pub mod socks5;
pub mod ts;
pub mod types;
pub mod web;
pub mod zone;

/// Decode exactly `2*N` hex digits (either case) into `N` bytes.
pub fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Lowercase hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let a: [u8; 4] = parse_hex("00ff10Ab").unwrap();
        assert_eq!(a, [0, 255, 16, 171]);
        assert_eq!(to_hex(&a), "00ff10ab");
        assert!(parse_hex::<4>("00ff10").is_none());
        assert!(parse_hex::<4>("00ff10ag").is_none());
        assert!(parse_hex::<2>("+1+2").is_none());
        assert!(parse_hex::<4>("00ff10abcd").is_none());
    }
}
