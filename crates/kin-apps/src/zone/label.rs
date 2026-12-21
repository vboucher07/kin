//! Labels of global names: normalisation, accent variants,
//! look-alike skeletons and the punycode spelling DNS uses.
//!
//! Any script is accepted, one per label: letters, digits and combining marks of a single script
//! (Unicode `Script_Extensions`, so Japanese may mix Han and kana), plus ASCII digits and `-`.
//! Labels are NFKC-folded, lowercased and NFC-composed. Look-alikes are caught by the Unicode TR39
//! confusables skeleton; which scripts a zone grants is the registry's policy ([`scripts_of`]).

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use unicode_script::{Script, UnicodeScript};
use unicode_security::MixedScript;

/// Longest label, in bytes of its punycode (DNS) spelling.
pub const MAX_LABEL: usize = 63;
/// Longest name, in bytes of its DNS spelling.
pub const MAX_NAME: usize = 253;

/// Why a label or name was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelError {
    /// The label is empty.
    Empty,
    /// The label exceeds the allowed length.
    TooLong,
    /// A character outside the scripts this version accepts.
    Character(char),
    /// `-` at either end.
    Hyphen,
    /// Bad `xn--` punycode.
    Punycode,
    /// Letters of more than one script (`раypal`: Cyrillic and Latin).
    MixedScripts,
}

impl core::fmt::Display for LabelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LabelError::Empty => f.write_str("empty label"),
            LabelError::TooLong => f.write_str("label or name too long"),
            LabelError::Character(c) => write!(f, "character {c:?} is not allowed in a name"),
            LabelError::Hyphen => f.write_str("a label can't start or end with '-'"),
            LabelError::Punycode => f.write_str("bad xn-- label"),
            LabelError::MixedScripts => f.write_str("a label uses letters of one script only"),
        }
    }
}

/// Precomposed Latin letters (lowercase) and their base letter. Uppercase forms are lowered
/// first by `char::to_lowercase`.
const LATIN: &[(char, &str)] = &[
    ('à', "a"),
    ('á', "a"),
    ('â', "a"),
    ('ã', "a"),
    ('ä', "a"),
    ('å', "a"),
    ('ā', "a"),
    ('ă', "a"),
    ('ą', "a"),
    ('æ', "ae"),
    ('ç', "c"),
    ('ć', "c"),
    ('ĉ', "c"),
    ('ċ', "c"),
    ('č', "c"),
    ('ď', "d"),
    ('đ', "d"),
    ('è', "e"),
    ('é', "e"),
    ('ê', "e"),
    ('ë', "e"),
    ('ē', "e"),
    ('ĕ', "e"),
    ('ė', "e"),
    ('ę', "e"),
    ('ě', "e"),
    ('ĝ', "g"),
    ('ğ', "g"),
    ('ġ', "g"),
    ('ģ', "g"),
    ('ĥ', "h"),
    ('ħ', "h"),
    ('ì', "i"),
    ('í', "i"),
    ('î', "i"),
    ('ï', "i"),
    ('ĩ', "i"),
    ('ī', "i"),
    ('ĭ', "i"),
    ('į', "i"),
    ('ı', "i"),
    ('ĵ', "j"),
    ('ķ', "k"),
    ('ĺ', "l"),
    ('ļ', "l"),
    ('ľ', "l"),
    ('ŀ', "l"),
    ('ł', "l"),
    ('ñ', "n"),
    ('ń', "n"),
    ('ņ', "n"),
    ('ň', "n"),
    ('ò', "o"),
    ('ó', "o"),
    ('ô', "o"),
    ('õ', "o"),
    ('ö', "o"),
    ('ø', "o"),
    ('ō', "o"),
    ('ŏ', "o"),
    ('ő', "o"),
    ('œ', "oe"),
    ('ŕ', "r"),
    ('ŗ', "r"),
    ('ř', "r"),
    ('ś', "s"),
    ('ŝ', "s"),
    ('ş', "s"),
    ('š', "s"),
    ('ß', "ss"),
    ('ţ', "t"),
    ('ť', "t"),
    ('ŧ', "t"),
    ('ù', "u"),
    ('ú', "u"),
    ('û', "u"),
    ('ü', "u"),
    ('ũ', "u"),
    ('ū', "u"),
    ('ŭ', "u"),
    ('ů', "u"),
    ('ű', "u"),
    ('ų', "u"),
    ('ŵ', "w"),
    ('ý', "y"),
    ('ÿ', "y"),
    ('ŷ', "y"),
    ('ź', "z"),
    ('ż', "z"),
    ('ž', "z"),
    ('þ', "th"),
    ('ð', "d"),
];

fn base_of(c: char) -> Option<&'static str> {
    LATIN.iter().find(|e| e.0 == c).map(|e| e.1)
}

/// One label in its canonical form: lowercase, precomposed (NFC for the accepted letters),
/// checked. An `xn--` label is decoded first, so the DNS spelling and the Unicode one are the
/// same label.
pub fn normalize_label(s: &str) -> Result<String, LabelError> {
    let s = s.trim();
    let decoded;
    let s = if s.len() > 4 && s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")) {
        decoded = punycode_decode(&s[4..].to_ascii_lowercase()).ok_or(LabelError::Punycode)?;
        if decoded.is_ascii() {
            return Err(LabelError::Punycode);
        }
        decoded.as_str()
    } else {
        s
    };
    if s.is_empty() {
        return Err(LabelError::Empty);
    }
    // Compatibility forms folded (`ﬁ` → `fi`, fullwidth → ASCII), lowercased, composed.
    let out: String = s
        .nfkc()
        .flat_map(char::to_lowercase)
        .collect::<String>()
        .nfc()
        .collect();
    for (k, c) in out.chars().enumerate() {
        let ok = if is_combining_mark(c) {
            k > 0
        } else {
            c.is_alphanumeric() || c == '-'
        };
        if !ok {
            return Err(LabelError::Character(c));
        }
    }
    if !out.is_single_script() {
        return Err(LabelError::MixedScripts);
    }
    if out.starts_with('-') || out.ends_with('-') {
        return Err(LabelError::Hyphen);
    }
    // `ab--` in positions 3–4 is reserved for encodings like `xn--`.
    if out.get(2..4) == Some("--") {
        return Err(LabelError::Hyphen);
    }
    if to_ascii_label(&out).len() > MAX_LABEL {
        return Err(LabelError::TooLong);
    }
    Ok(out)
}

/// A whole name: each label normalised, spaces around dots and one trailing dot ignored.
pub fn normalize_name(s: &str) -> Result<String, LabelError> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() {
        return Err(LabelError::Empty);
    }
    let labels = s
        .split('.')
        .map(normalize_label)
        .collect::<Result<Vec<_>, _>>()?;
    let name = labels.join(".");
    if to_ascii_name(&name).len() > MAX_NAME {
        return Err(LabelError::TooLong);
    }
    Ok(name)
}

/// The variant key of a normalised label: Latin accents removed (`andré` → `andre`). Labels with
/// the same variant key are one name, held together. Only Latin letters fold: in other scripts a
/// mark often makes another letter (Cyrillic `й` is not `и`).
pub fn variant(label: &str) -> String {
    let mut out = String::new();
    for c in label.chars() {
        if let Some(b) = base_of(c) {
            out.push_str(b);
        } else if c.script() == Script::Latin {
            out.extend(c.to_string().nfd().filter(|m| !is_combining_mark(*m)));
        } else {
            out.push(c);
        }
    }
    out.nfc().collect()
}

/// The scripts a normalised label's letters are written in (`latin`, `cyrillic`, `han`, …,
/// lowercase Unicode names), without `common` and `inherited` (digits, `-`, shared marks).
/// A registry grants only labels whose scripts it lists.
pub fn scripts_of(label: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in label.chars() {
        let s = c.script();
        if matches!(s, Script::Common | Script::Inherited | Script::Unknown) {
            continue;
        }
        let n = s.full_name().to_ascii_lowercase();
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// The look-alike skeleton of a normalised label: the Unicode TR39 skeleton of its variant,
/// lowercased, with ASCII sequences that read alike folded too (`rn` → `m`, `vv` → `w`, `cl` → `d`,
/// `0` → `o`, `1`/`i` → `l`, `5` → `s`). A registry refuses a new label whose skeleton matches an
/// existing one's, across scripts: Cyrillic `аmazon` and `amazon` share one.
pub fn skeleton(label: &str) -> String {
    let t: String = unicode_security::skeleton(&variant(label))
        .flat_map(char::to_lowercase)
        .collect();
    let s = t.replace("rn", "m").replace("vv", "w").replace("cl", "d");
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '|' => 'l',
            '5' => 's',
            _ => c,
        })
        .collect()
}

/// The DNS spelling of a normalised label: itself if ASCII, else `xn--` and its punycode.
pub fn to_ascii_label(label: &str) -> String {
    if label.is_ascii() {
        label.to_string()
    } else {
        format!("xn--{}", punycode_encode(label))
    }
}

/// The DNS spelling of a normalised name.
pub fn to_ascii_name(name: &str) -> String {
    name.split('.')
        .map(to_ascii_label)
        .collect::<Vec<_>>()
        .join(".")
}

// RFC 3492 punycode.
const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
    delta /= if first { DAMP } else { 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + SKEW)
}

fn digit(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

fn punycode_encode(input: &str) -> String {
    let cps: Vec<u32> = input.chars().map(|c| c as u32).collect();
    let mut out: String = input.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let mut h = basic;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    while (h as usize) < cps.len() {
        let m = *cps
            .iter()
            .filter(|&&c| c >= n)
            .min()
            .expect("a non-basic code point");
        delta += (m - n) * (h + 1);
        n = m;
        for &c in &cps {
            if c < n {
                delta += 1;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == basic);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    out
}

fn punycode_decode(input: &str) -> Option<String> {
    let (basic, rest) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let mut it = rest.bytes().peekable();
    while it.peek().is_some() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let b = it.next()?;
            let d = match b {
                b'a'..=b'z' => u32::from(b - b'a'),
                b'0'..=b'9' => u32::from(b - b'0') + 26,
                _ => return None,
            };
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if d < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        assert_eq!(normalize_name(" Amazon .US. ").unwrap(), "amazon.us");
        assert_eq!(normalize_label("ANDRÉ").unwrap(), "andré");
        // A letter followed by a combining mark composes.
        assert_eq!(normalize_label("andre\u{301}").unwrap(), "andré");
        assert_eq!(normalize_label("Québec").unwrap(), "québec");
        assert_eq!(normalize_label("-a"), Err(LabelError::Hyphen));
        assert_eq!(normalize_label("ab--c"), Err(LabelError::Hyphen));
        // Other scripts, one per label; Japanese mixes Han and kana.
        assert_eq!(normalize_label("日本").unwrap(), "日本");
        assert_eq!(normalize_label("ひらがな漢字").unwrap(), "ひらがな漢字");
        assert_eq!(normalize_label("Москва").unwrap(), "москва");
        assert_eq!(normalize_label("Ελλάδα").unwrap(), "ελλάδα");
        assert_eq!(normalize_label("مصر").unwrap(), "مصر");
        assert_eq!(normalize_label("раypal"), Err(LabelError::MixedScripts));
        assert_eq!(normalize_label("ﬁle").unwrap(), "file");
        assert_eq!(normalize_label("ＡＢＣ").unwrap(), "abc");
        assert!(matches!(
            normalize_label("a\u{200d}b"),
            Err(LabelError::Character(_))
        ));
        assert!(matches!(
            normalize_label("\u{301}a"),
            Err(LabelError::Character(_))
        ));
        assert!(matches!(
            normalize_label("a_b"),
            Err(LabelError::Character('_'))
        ));
        assert_eq!(normalize_label(&"a".repeat(64)), Err(LabelError::TooLong));
        assert!(normalize_name("a..b").is_err());
    }

    #[test]
    fn variants_and_skeletons() {
        assert_eq!(variant("andré"), "andre");
        assert_eq!(variant("québec"), "quebec");
        assert_eq!(skeleton("arnazon"), skeleton("amazon"));
        assert_eq!(skeleton("g00gle"), skeleton("google"));
        assert_eq!(skeleton("paypa1"), skeleton("paypal"));
        assert_ne!(skeleton("amazon"), skeleton("amazing"));
        // Across scripts: Cyrillic а and о look like Latin a and o.
        assert_eq!(skeleton("аmаzоn"), skeleton("amazon"));
        // Only Latin accents fold: Cyrillic й stays й.
        assert_eq!(variant("ваня"), "ваня");
        assert_ne!(variant("йод"), variant("иод"));
        assert_eq!(variant("tiếng"), "tieng");
        assert_eq!(scripts_of("日本ひらがな1"), ["han", "hiragana"]);
        assert_eq!(scripts_of("café-1"), ["latin"]);
        assert!(scripts_of("123").is_empty());
    }

    #[test]
    fn punycode_round_trips() {
        // RFC 3492 and IDNA examples.
        assert_eq!(punycode_encode("bücher"), "bcher-kva");
        assert_eq!(to_ascii_label("québec"), "xn--qubec-csa");
        assert_eq!(
            to_ascii_name("andré.montréal.qc.ca"),
            "xn--andr-epa.xn--montral-fya.qc.ca"
        );
        for l in ["andré", "québec", "ñandú", "çà", "œuvre", "straße"] {
            let a = to_ascii_label(l);
            assert_eq!(normalize_label(&a).unwrap(), l, "{a}");
        }
        assert_eq!(normalize_label("XN--QUBEC-CSA").unwrap(), "québec");
        assert!(normalize_label("xn--abc").is_err());
        assert_eq!(
            normalize_label("xn--99999999999999"),
            Err(LabelError::Punycode)
        );
    }
}
