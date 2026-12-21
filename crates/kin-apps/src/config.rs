//! Parsers for the alias file and the forward allow file.
//!
//! Both are line based; blank lines are skipped and `#` starts a comment (whole line or trailing).
//! Parsers collect every error with its 1-based line number.
//!
//! # Alias file
//! ```text
//! # name   16-byte node address (32 hex digits)
//! server   00112233445566778899aabbccddeeff
//! ```
//! A name is a DNS label (1 to 63 of `a-z 0-9 -`, not starting or ending with `-`,
//! case-insensitive) used as `<name>.kin`. A name that is itself 32 hex digits is rejected
//! (it would be ambiguous with a literal address). Duplicate names are errors.
//!
//! # Forward allow file
//! ```text
//! # initiator public key (64 hex)                                  patterns
//! 00..ff  localhost:8096 192.0.2.5:22
//! 11..aa                                    # no patterns: localhost:*
//! 22..cc:33..dd  localhost:22               # key:post-quantum ID (`kin id`'s allow entry)
//! ```
//! A key followed by `:` and a post-quantum ID (64 hex) only matches a session whose initiator
//! proved that ID with ML-KEM (`pq-auth on`); a bare key matches any session with the key.
//! A pattern is `host:port`; `host` is `*` or a name/IP (IPv6 in brackets), `port` is `*` or a
//! number 1-65535. Matching is textual on the host the initiator asked for (case-insensitive, no
//! DNS resolution), so `localhost` does not match `127.0.0.1`. A key repeated on several lines
//! accumulates patterns. Anything not listed is denied.

use crate::parse_hex;
use crate::socks5::AliasLookup;
use std::collections::HashMap;
use std::fmt;

/// A parse error on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineError {
    /// 1-based line number.
    pub line: usize,
    /// Explanation of the error on this line.
    pub message: String,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for LineError {}

fn err(line: usize, message: impl Into<String>) -> LineError {
    LineError {
        line,
        message: message.into(),
    }
}

fn content_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().filter_map(|(i, l)| {
        let l = l.split('#').next().unwrap_or("").trim();
        (!l.is_empty()).then_some((i + 1, l))
    })
}

/// Is `s` a valid DNS label (lowercase letters, digits, hyphens; 1-63; no edge hyphen)?
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Name to node address table, and petnames of sites: a line's value is
/// either a node address (32 hex digits) or a site ID (52 base32 characters).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AliasTable {
    map: HashMap<String, [u8; 16]>,
    sites: HashMap<String, [u8; 32]>,
}

impl AliasTable {
    /// Parses node aliases and site petnames, collecting errors by line.
    pub fn parse(text: &str) -> Result<AliasTable, Vec<LineError>> {
        let mut map = HashMap::new();
        let mut sites = HashMap::new();
        let mut errs = Vec::new();
        for (n, line) in content_lines(text) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 2 {
                errs.push(err(
                    n,
                    "expected `name <32 hex digits (a node) or 52 base32 characters (a site)>`",
                ));
                continue;
            }
            let name = parts[0].to_ascii_lowercase();
            if !is_dns_label(&name) {
                errs.push(err(
                    n,
                    format!("invalid name `{}` (DNS label expected)", parts[0]),
                ));
                continue;
            }
            if parse_hex::<16>(&name).is_some() {
                errs.push(err(n, "name must not look like an address"));
                continue;
            }
            let dup = if let Some(addr) = parse_hex::<16>(parts[1]) {
                map.insert(name.clone(), addr).is_some() || sites.contains_key(&name)
            } else if let Some(site) = crate::web::base32_decode::<32>(parts[1]) {
                // A site petname can't shadow a top-level domain.
                if crate::web::names::is_tld(&name) {
                    errs.push(err(
                        n,
                        format!("`{name}` is a top-level domain: it can't be a site petname"),
                    ));
                    continue;
                }
                sites.insert(name.clone(), site).is_some() || map.contains_key(&name)
            } else {
                errs.push(err(
                    n,
                    "value must be 32 hex digits (a node address) or 52 base32 characters (a site ID)",
                ));
                continue;
            };
            if dup {
                errs.push(err(n, format!("duplicate name `{name}`")));
            }
        }
        if errs.is_empty() {
            Ok(AliasTable { map, sites })
        } else {
            Err(errs)
        }
    }

    /// Looks up a node address by alias.
    pub fn get(&self, name: &str) -> Option<[u8; 16]> {
        self.map.get(&name.to_ascii_lowercase()).copied()
    }

    /// The site ID a petname stands for.
    pub fn get_site(&self, name: &str) -> Option<[u8; 32]> {
        self.sites.get(&name.to_ascii_lowercase()).copied()
    }

    /// Is `name` a petname or alias of either kind?
    pub fn contains(&self, name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        self.map.contains_key(&n) || self.sites.contains_key(&n)
    }

    /// Number of entries in the table.
    pub fn len(&self) -> usize {
        self.map.len() + self.sites.len()
    }

    /// Returns whether the table contains no entries.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty() && self.sites.is_empty()
    }

    /// Every `(petname, site ID)`, sorted by name.
    pub fn site_entries(&self) -> Vec<(String, [u8; 32])> {
        let mut v: Vec<_> = self.sites.iter().map(|(n, a)| (n.clone(), *a)).collect();
        v.sort();
        v
    }

    /// Every `(name, address)`, sorted by name (names are lowercase).
    pub fn entries(&self) -> Vec<(String, [u8; 16])> {
        let mut v: Vec<_> = self.map.iter().map(|(n, a)| (n.clone(), *a)).collect();
        v.sort();
        v
    }
}

/// Rewrite alias file `text` so that `name` maps to `line_value` (`Some("<32 hex>")`) or is gone
/// (`None`). Other lines, comments and blank lines are kept as they are. An existing entry is
/// replaced in place (a trailing comment on it is kept); a new one is appended. Returns the new
/// text and whether `name` was present. The result isn't validated: parse it before writing.
pub fn edit_alias(text: &str, name: &str, value: Option<&str>) -> (String, bool) {
    let want = name.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len() + 64);
    let mut found = false;
    for line in text.lines() {
        let (body, comment) = match line.find('#') {
            Some(i) => line.split_at(i),
            None => (line, ""),
        };
        let first = body.split_whitespace().next().map(str::to_ascii_lowercase);
        if first.as_deref() == Some(want.as_str()) {
            let was_found = found;
            found = true;
            match value {
                // Replace only the first entry; drop duplicates of the same name.
                Some(v) if !was_found => {
                    out.push_str(&format!("{name} {v}"));
                    if !comment.is_empty() {
                        out.push_str("  ");
                        out.push_str(comment);
                    }
                    out.push('\n');
                }
                _ => {}
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if let (Some(v), false) = (value, found) {
        out.push_str(&format!("{name} {v}\n"));
    }
    (out, found)
}

impl AliasLookup for AliasTable {
    fn lookup(&self, name: &str) -> Option<[u8; 16]> {
        self.get(name)
    }
}

/// A line without a post-quantum ID allows any session; one with an ID only a session that
/// proved it.
fn pq_ok(want: Option<&[u8; 32]>, got: Option<&[u8; 32]>) -> bool {
    want.is_none_or(|w| got == Some(w))
}

/// One `host:port` allow pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// `None` = any host; otherwise lowercase.
    pub host: Option<String>,
    /// `None` = any port.
    pub port: Option<u16>,
}

impl Pattern {
    /// Parses one host and port pattern.
    pub fn parse(s: &str) -> Result<Pattern, String> {
        let (h, p) = s.rsplit_once(':').ok_or("pattern must be host:port")?;
        let host = if h == "*" {
            None
        } else {
            let h = h
                .strip_prefix('[')
                .and_then(|x| x.strip_suffix(']'))
                .unwrap_or(h);
            if h.is_empty() || h.contains(|c: char| c.is_whitespace() || c == '*') {
                return Err(format!("invalid host in `{s}`"));
            }
            Some(h.to_ascii_lowercase())
        };
        let port = if p == "*" {
            None
        } else {
            match p.parse::<u16>() {
                Ok(v) if v != 0 => Some(v),
                _ => return Err(format!("invalid port in `{s}`")),
            }
        };
        Ok(Pattern { host, port })
    }

    /// Checks whether the rule covers the requested host and port.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.port.is_none_or(|p| p == port)
            && self
                .host
                .as_ref()
                .is_none_or(|h| h.eq_ignore_ascii_case(host))
    }
}

/// Which initiator keys may reach which targets. A line's key is `pk` (any session with that
/// key) or `pk:pq_id` (only a session whose initiator also proved that post-quantum ID with
/// ML-KEM, `pq-auth`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList {
    map: KeyPatterns,
}

/// Per Ed25519 key: each pattern with the post-quantum ID its line required, if any.
type KeyPatterns = HashMap<[u8; 32], Vec<(Option<[u8; 32]>, Pattern)>>;

/// `pk` or `pk:pq_id`, both 64 hex digits.
fn parse_allow_key(s: &str) -> Option<([u8; 32], Option<[u8; 32]>)> {
    match s.split_once(':') {
        Some((k, q)) => Some((parse_hex::<32>(k)?, Some(parse_hex::<32>(q)?))),
        None => Some((parse_hex::<32>(s)?, None)),
    }
}

impl AllowList {
    /// Parses allow rules, reporting all invalid lines.
    pub fn parse(text: &str) -> Result<AllowList, Vec<LineError>> {
        let mut map: KeyPatterns = HashMap::new();
        let mut errs = Vec::new();
        for (n, line) in content_lines(text) {
            let mut parts = line.split_whitespace();
            let Some((key, pq)) = parts.next().and_then(parse_allow_key) else {
                errs.push(err(
                    n,
                    "key must be 64 hex digits, or 64:64 (public key:post-quantum ID)",
                ));
                continue;
            };
            let mut pats = Vec::new();
            let mut bad = false;
            for p in parts {
                match Pattern::parse(p) {
                    Ok(p) => pats.push((pq, p)),
                    Err(m) => {
                        errs.push(err(n, m));
                        bad = true;
                    }
                }
            }
            if bad {
                continue;
            }
            if pats.is_empty() {
                pats.push((
                    pq,
                    Pattern {
                        host: Some("localhost".into()),
                        port: None,
                    },
                ));
            }
            map.entry(key).or_default().extend(pats);
        }
        if errs.is_empty() {
            Ok(AllowList { map })
        } else {
            Err(errs)
        }
    }

    /// May `pubkey`, whose session proved `peer_pq` (if any), forward to `host:port`? Unknown
    /// keys are denied, and so are `pk:pq_id` lines whose ID isn't `peer_pq`.
    pub fn allows(
        &self,
        pubkey: &[u8; 32],
        peer_pq: Option<&[u8; 32]>,
        host: &str,
        port: u16,
    ) -> bool {
        self.map.get(pubkey).is_some_and(|ps| {
            ps.iter()
                .any(|(q, p)| pq_ok(q.as_ref(), peer_pq) && p.matches(host, port))
        })
    }

    /// Is `pubkey` (with `peer_pq`) listed at all, whatever its patterns? Used by services
    /// that only gate on the initiator, such as `kin serve-files`.
    pub fn contains(&self, pubkey: &[u8; 32], peer_pq: Option<&[u8; 32]>) -> bool {
        self.map
            .get(pubkey)
            .is_some_and(|ps| ps.iter().any(|(q, _)| pq_ok(q.as_ref(), peer_pq)))
    }

    /// A copy with every key replaced by `f(key)`; keys for which `f` returns `None` are
    /// dropped. Lets a caller match on a different encoding of the same key (the handshake
    /// authenticates the initiator's X25519 key, the file lists Ed25519 public keys).
    pub fn map_keys(&self, f: impl Fn(&[u8; 32]) -> Option<[u8; 32]>) -> AllowList {
        let mut map: KeyPatterns = HashMap::new();
        for (k, ps) in &self.map {
            if let Some(k2) = f(k) {
                map.entry(k2).or_default().extend(ps.iter().cloned());
            }
        }
        AllowList { map }
    }

    /// Number of allow rules.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns whether the list has no rules.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::to_hex;

    const A: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn allow_map_keys() {
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let l = AllowList::parse(&format!("{k1} localhost:80\n{k2}\n")).unwrap();
        let m = l.map_keys(|k| (k[0] == 0x11).then_some([0x99; 32]));
        assert_eq!(m.len(), 1);
        assert!(m.allows(&[0x99; 32], None, "localhost", 80));
        assert!(!m.allows(&[0x99; 32], None, "localhost", 81));
        assert!(!m.allows(&[0x11; 32], None, "localhost", 80));
        assert!(m.contains(&[0x99; 32], None));
        assert!(!m.contains(&[0x11; 32], None));
    }

    /// `pk:pq_id` lines allow only sessions that proved that post-quantum ID; bare keys any.
    #[test]
    fn allow_pq_ids() {
        let (k1, k2, q, other) = ("11".repeat(32), "22".repeat(32), [0x33; 32], [0x44; 32]);
        let q_hex = "33".repeat(32);
        let l = AllowList::parse(&format!("{k1}:{q_hex} localhost:80\n{k2} *:*\n")).unwrap();
        assert!(l.allows(&[0x11; 32], Some(&q), "localhost", 80));
        assert!(!l.allows(&[0x11; 32], None, "localhost", 80));
        assert!(!l.allows(&[0x11; 32], Some(&other), "localhost", 80));
        assert!(l.contains(&[0x11; 32], Some(&q)) && !l.contains(&[0x11; 32], None));
        assert!(l.allows(&[0x22; 32], None, "x", 1) && l.allows(&[0x22; 32], Some(&q), "x", 1));
        let m = l.map_keys(|k| Some([k[0] ^ 0xff; 32]));
        assert!(m.allows(&[0xee; 32], Some(&q), "localhost", 80));
        assert!(!m.allows(&[0xee; 32], None, "localhost", 80));
        let e = AllowList::parse(&format!("{k1}:33\n{k1}:{q_hex}:{q_hex}\n")).unwrap_err();
        assert_eq!(e.iter().map(|e| e.line).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn alias_parse_ok() {
        let t = AliasTable::parse(&format!(
            "# comment\n\nserver   {A}   # trailing\nMy-Box\t{A}\n"
        ))
        .unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(to_hex(&t.get("server").unwrap()), A);
        assert!(t.get("MY-BOX").is_some());
        assert!(t.lookup("my-box").is_some());
        assert!(t.get("other").is_none());
        assert!(AliasTable::parse("").unwrap().is_empty());
        assert!(AliasTable::parse("  # only comments\n").unwrap().is_empty());
    }

    #[test]
    fn alias_errors_with_line_numbers() {
        let text = format!(
            "ok {A}\nbad_name {A}\nonlyname\nx {A} extra\n-x {A}\nshort 0011\nok {A}\n{A} {A}\n{} {A}\n",
            "a".repeat(64)
        );
        let e = AliasTable::parse(&text).unwrap_err();
        let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
        assert_eq!(lines, [2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(e[5].message.contains("duplicate"));
        assert_eq!(
            e[0].to_string(),
            "line 2: invalid name `bad_name` (DNS label expected)"
        );
    }

    #[test]
    fn site_petnames() {
        let id = crate::web::base32_encode(&[5; 32]);
        let t = AliasTable::parse(&format!("alice {id}\nbox {A}\n")).unwrap();
        assert_eq!(t.get_site("Alice"), Some([5; 32]));
        assert!(t.get("alice").is_none() && t.contains("box") && t.len() == 2);
        let e = AliasTable::parse(&format!("com {id}\nalice {id}\nalice {A}\n")).unwrap_err();
        assert_eq!(e.iter().map(|e| e.line).collect::<Vec<_>>(), [1, 3]);
    }

    #[test]
    fn alias_edit() {
        const B: &str = "ffeeddccbbaa99887766554433221100";
        let text = format!("# header\nserver {A}  # main box\n\nother {A}\n");
        // Replace in place, keeping the comment and the other lines.
        let (t, found) = edit_alias(&text, "Server", Some(B));
        assert!(found);
        assert_eq!(
            t,
            format!("# header\nServer {B}  # main box\n\nother {A}\n")
        );
        assert_eq!(
            to_hex(&AliasTable::parse(&t).unwrap().get("server").unwrap()),
            B
        );
        // Append when absent (also onto text without a final newline).
        let (t, found) = edit_alias(&format!("other {A}"), "new", Some(B));
        assert!(!found);
        assert_eq!(t, format!("other {A}\nnew {B}\n"));
        // Remove.
        let (t, found) = edit_alias(&text, "server", None);
        assert!(found);
        assert_eq!(t, format!("# header\n\nother {A}\n"));
        let (_, found) = edit_alias(&text, "nobody", None);
        assert!(!found);
        // `entries` is sorted.
        let names: Vec<String> = AliasTable::parse(&text)
            .unwrap()
            .entries()
            .into_iter()
            .map(|e| e.0)
            .collect();
        assert_eq!(names, ["other", "server"]);
    }

    #[test]
    fn dns_labels() {
        assert!(is_dns_label("a"));
        assert!(is_dns_label("a-b-1"));
        assert!(is_dns_label(&"a".repeat(63)));
        assert!(!is_dns_label(&"a".repeat(64)));
        assert!(!is_dns_label(""));
        assert!(!is_dns_label("a.b"));
        assert!(!is_dns_label("a_b"));
        assert!(!is_dns_label("Ab"));
        assert!(!is_dns_label("a-"));
    }

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn allow_default_and_patterns() {
        let k1 = to_hex(&key(1));
        let k2 = to_hex(&key(2));
        let k3 = to_hex(&key(3));
        let text = format!(
            "# header\n{k1}\n{k2} localhost:8096 192.0.2.5:22 *:443 [::1]:80 # c\n{k3}   Example.COM:*\n"
        );
        let a = AllowList::parse(&text).unwrap();
        assert_eq!(a.len(), 3);
        // default localhost:*
        assert!(a.allows(&key(1), None, "localhost", 1));
        assert!(a.allows(&key(1), None, "LOCALHOST", 65535));
        assert!(!a.allows(&key(1), None, "127.0.0.1", 80));
        assert!(!a.allows(&key(1), None, "example.com", 80));
        // explicit list
        assert!(a.allows(&key(2), None, "localhost", 8096));
        assert!(!a.allows(&key(2), None, "localhost", 8097));
        assert!(a.allows(&key(2), None, "192.0.2.5", 22));
        assert!(!a.allows(&key(2), None, "192.0.2.5", 23));
        assert!(!a.allows(&key(2), None, "192.0.2.6", 22));
        assert!(a.allows(&key(2), None, "anything.example", 443));
        assert!(a.allows(&key(2), None, "::1", 80));
        // explicit patterns replace the default
        assert!(!a.allows(&key(2), None, "localhost", 1));
        assert!(a.allows(&key(3), None, "example.com", 9));
        // unknown key
        assert!(!a.allows(&key(9), None, "localhost", 80));
    }

    #[test]
    fn allow_repeated_key_accumulates() {
        let k = to_hex(&key(7));
        let a = AllowList::parse(&format!("{k} a:1\n{k} b:2\n")).unwrap();
        assert_eq!(a.len(), 1);
        assert!(a.allows(&key(7), None, "a", 1) && a.allows(&key(7), None, "b", 2));
        assert!(!a.allows(&key(7), None, "a", 2));
    }

    #[test]
    fn allow_full_wildcard_and_empty() {
        let k = to_hex(&key(7));
        let a = AllowList::parse(&format!("{k} *:*")).unwrap();
        assert!(a.allows(&key(7), None, "x", 1));
        assert!(AllowList::parse("").unwrap().is_empty());
        assert!(!AllowList::default().allows(&key(7), None, "localhost", 1));
    }

    #[test]
    fn allow_errors_with_line_numbers() {
        let k = to_hex(&key(7));
        let text = format!(
            "{k} ok:1\nnothex ok:1\n{k} noport\n{k} h:0\n{k} h:70000\n{k} :80\n{k} *a:80\n{k} good:1 bad\n{}\n",
            &k[2..]
        );
        let e = AllowList::parse(&text).unwrap_err();
        let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
        assert_eq!(lines, [2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(e[0].message.contains("64 hex"));
        assert!(e[1].message.contains("host:port"));
    }
}
