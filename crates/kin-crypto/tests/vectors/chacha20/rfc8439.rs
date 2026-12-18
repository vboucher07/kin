//! Reads test vectors straight out of the vendored RFC 8439 text (`rfc8439.txt` next to this
//! file), so the tests check against the RFC's own bytes rather than a hand transcription.
//!
//! Shared by the `chacha20`, `poly1305` and `aead` integration tests via `#[path]`.
#![allow(dead_code)]

pub const RFC: &str = include_str!("rfc8439.txt");

/// Returns the bytes listed after a label, navigating there through `path`.
///
/// `path` is a list of line prefixes found in order: the first must be a section heading at
/// column 0 (e.g. `"A.3."`), the rest are matched against trimmed lines (a leading `"o  "` bullet
/// is ignored), e.g. `&["A.3.", "Test Vector #7:", "data:"]`. The last element is the label; data
/// after the label on the same line is included.
///
/// Understood data formats (anything else ends the value):
/// - hex dumps `"016  c7 d1 f4 ...  ascii"` (the offset is checked against the bytes read so far),
/// - colon hex `"22:4f:51:..."` (a byte may be split across lines, as in §2.5.2),
/// - spaced hex `"FF FF FF ..."`.
///
/// Blank lines and page headers/footers inside a value are skipped.
pub fn bytes(path: &[&str]) -> Vec<u8> {
    let lines: Vec<&str> = RFC.lines().collect();
    let mut i = 0;
    let mut rest_of_label_line = "";
    for (k, prefix) in path.iter().enumerate() {
        loop {
            let line = lines
                .get(i)
                .unwrap_or_else(|| panic!("{path:?}: {prefix:?} not found"));
            i += 1;
            let hit = if k == 0 {
                line.starts_with(prefix)
            } else {
                let t = line.trim();
                let t = t.strip_prefix("o  ").unwrap_or(t);
                if let Some(r) = t.strip_prefix(prefix) {
                    rest_of_label_line = r;
                    true
                } else {
                    false
                }
            };
            if hit {
                break;
            }
        }
    }

    let mut out = Vec::new();
    let mut nibbles = String::new(); // for colon format, which may split bytes across lines
    let push_line = |line: &str, out: &mut Vec<u8>, nibbles: &mut String| -> bool {
        let t = line.trim();
        if t.is_empty() {
            return true;
        }
        // Hex dump line: 3-digit decimal offset, two spaces, hex bytes, two spaces, ASCII.
        if t.len() > 5 && t.as_bytes()[..3].iter().all(u8::is_ascii_digit) && &t[3..5] == "  " {
            let offset: usize = t[..3].parse().unwrap();
            assert_eq!(offset, out.len(), "{path:?}: dump offset mismatch at {t:?}");
            for tok in t[5..].split(' ') {
                if tok.is_empty() {
                    break; // the double space before the ASCII column (or padding)
                }
                out.push(u8::from_str_radix(tok, 16).unwrap());
            }
            return true;
        }
        // Colon hex: at least two colons and only 1-2 hex digit groups (so "AAD:" is a label).
        let colon_hex = t.matches(':').count() >= 2
            && t.split(':')
                .all(|g| g.len() <= 2 && g.chars().all(|c| c.is_ascii_hexdigit()));
        if colon_hex {
            nibbles.extend(t.chars().filter(|c| *c != ':'));
            return true;
        }
        let toks: Vec<&str> = t.split(' ').collect();
        if toks
            .iter()
            .all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit()))
        {
            out.extend(toks.iter().map(|x| u8::from_str_radix(x, 16).unwrap()));
            return true;
        }
        false
    };

    let inline = rest_of_label_line
        .trim_start_matches([' ', ':'])
        .trim()
        .trim_end_matches('.');
    if !inline.is_empty() {
        assert!(
            push_line(inline, &mut out, &mut nibbles),
            "{path:?}: bad inline data {inline:?}"
        );
    }
    for line in &lines[i..] {
        let t = line.trim();
        let page_furniture =
            t.starts_with("Nir & Langley") || t.starts_with("RFC 8439") || t == "\u{c}";
        if page_furniture {
            continue;
        }
        if !push_line(line, &mut out, &mut nibbles) {
            break;
        }
    }
    if !nibbles.is_empty() {
        assert!(out.is_empty(), "{path:?}: mixed formats");
        assert_eq!(nibbles.len() % 2, 0, "{path:?}: odd number of hex digits");
        out = (0..nibbles.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&nibbles[k..k + 2], 16).unwrap())
            .collect();
    }
    assert!(!out.is_empty(), "{path:?}: no data");
    out
}

/// Like [`bytes`] but for a fixed-size value.
pub fn array<const N: usize>(path: &[&str]) -> [u8; N] {
    let v = bytes(path);
    v.as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("{path:?}: expected {N} bytes, got {}", v.len()))
}
