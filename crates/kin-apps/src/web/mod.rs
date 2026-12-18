//! Native `kin://` pages (docs/rtr-web.md): the pieces a browser and a server share.
//!
//! * [`url`]: `kin://` and `kin+http://` URLs.
//! * [`names`]: site IDs, signed site records, `_kin` TXT records, name resolution, pins
//!   (docs/rtr-web.md §13, docs/rtr-web-spec.md §8); [`dns`]: the TXT query codec.
//! * [`page`]: RWP documents (pages, themes, patches): model, binary codec, validation, patches
//!   (docs/rtr-web-page-spec.md).
//! * [`proto`]: the `kin.web` protocol: request/response headers, live frames, form data
//!   (docs/rtr-web-spec.md).
//! * [`syntax`]: the `.rwt` text syntax compiler.
//! * [`wire`]: varints, string table and fields under [`page`].
//!
//! Service names: [`SERVICE_WEB`] serves the `kin.web` protocol (being specified, docs/rtr-web.md
//! §9); [`SERVICE_HTTP`] carries plain HTTP/1.1, one request/response exchange per stream, to an
//! existing web app (`kin serve-http`).

pub mod dns;
pub mod live;
pub mod module;
pub mod names;
pub mod page;
pub mod proto;
pub mod syntax;
pub mod url;
pub mod wire;

/// Destination app name of the native `kin.web` protocol.
pub const SERVICE_WEB: &str = "kin.web";
/// Destination app name of HTTP/1.1 over retirust streams.
pub const SERVICE_HTTP: &str = "kin.http";

/// The standard theme (docs/rtr-web-page-spec.md §5.3) in the text syntax: every token name a
/// page may rely on. Browsers fill tokens a page's theme lacks from this.
pub const DEFAULT_THEME: &str = include_str!("default-theme.rwt");

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Lowercase RFC 4648 base32 without padding.
pub fn base32_encode(b: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes exactly `N` bytes of lowercase base32; the unused low bits must be zero, so every
/// value has one spelling.
pub fn base32_decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != (N * 8).div_ceil(5) {
        return None;
    }
    let mut out = [0u8; N];
    let (mut acc, mut bits, mut i) = (0u32, 0u32, 0usize);
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (acc >> bits) as u8;
            i += 1;
        }
        acc &= (1 << bits) - 1;
    }
    (acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32() {
        let b: [u8; 32] = core::array::from_fn(|i| (i * 37) as u8);
        let s = base32_encode(&b);
        assert_eq!(s.len(), 52);
        assert_eq!(base32_decode::<32>(&s), Some(b));
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
        assert!(base32_decode::<32>(&s.to_uppercase()).is_none());
        // Non-zero padding bits.
        let mut bad = s.clone();
        bad.pop();
        bad.push('b');
        assert!(base32_decode::<32>(&bad).is_none());
    }

    #[test]
    fn default_theme_compiles() {
        let d = syntax::compile(DEFAULT_THEME, &mut syntax::NoFiles).unwrap();
        assert!(matches!(d, page::Doc::Theme(_)));
    }
}
