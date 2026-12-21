//! `kin://` URLs.
//!
//! ```text
//! kin://<node>[/<path>][?<query>][#<fragment>]        kin.web if the node serves it, else kin.http
//! kin+http://<node>[/<path>][?<query>][#<fragment>]   kin.http only
//! ```
//! `<node>` is either 32 hex digits (a destination address of the node: any of its services,
//! since the browser learns the node's key from that address's announce and derives the rest)
//! or an alias (letters, digits, `-`, `_`, `.`; 1–63 characters; looked up in the alias file).
//! The scheme and the node are case-insensitive and come out lowercase. There is no port, user
//! or password: the node is the whole authority. The path keeps its percent-encoding as given;
//! an empty path is `/`.

use crate::parse_hex;

/// Which services a URL may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// `kin://`: `kin.web` first, then `kin.http`.
    Kin,
    /// `kin+http://`: `kin.http` only.
    KinHttp,
}

/// Who the URL points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A destination address of the node.
    Address([u8; 16]),
    /// A name from the alias file (lowercase).
    Alias(String),
}

/// A parsed `kin://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KinUrl {
    /// Protocol selected by the URL.
    pub scheme: Scheme,
    /// Node or name to resolve.
    pub node: Node,
    /// Starts with `/`; percent-encoding kept as given.
    pub path: String,
    /// Without the `?`.
    pub query: Option<String>,
    /// Without the `#`.
    pub fragment: Option<String>,
}

/// Why a URL was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// Not `kin://` or `kin+http://`.
    Scheme,
    /// Empty, too long, or a character outside the alias set.
    Node,
    /// A port, user info or other authority syntax (`:`, `@`).
    Authority,
    /// A space, control character or non-ASCII byte (percent-encode them).
    Character,
}

impl core::fmt::Display for UrlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            UrlError::Scheme => "not an kin:// URL",
            UrlError::Node => "the node must be 32 hex digits or an alias (letters, digits, - _ .)",
            UrlError::Authority => "kin:// URLs have no port or user",
            UrlError::Character => {
                "spaces, control and non-ASCII characters must be percent-encoded"
            }
        })
    }
}

/// Longest alias.
pub const MAX_ALIAS: usize = 63;

impl KinUrl {
    /// Parses a Kin URL into its target and request components.
    pub fn parse(s: &str) -> Result<KinUrl, UrlError> {
        let (scheme, rest) = split_scheme(s).ok_or(UrlError::Scheme)?;
        if rest.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(UrlError::Character);
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains([':', '@']) {
            return Err(UrlError::Authority);
        }
        let node = parse_node(authority)?;
        let (tail, fragment) = match tail.split_once('#') {
            Some((t, f)) => (t, Some(f.to_string())),
            None => (tail, None),
        };
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (tail, None),
        };
        let path = if path.is_empty() { "/" } else { path };
        Ok(KinUrl {
            scheme,
            node,
            path: path.to_string(),
            query,
            fragment,
        })
    }

    /// The request target of an HTTP request line: path and query, no fragment.
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
}

impl core::fmt::Display for KinUrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let scheme = match self.scheme {
            Scheme::Kin => "kin",
            Scheme::KinHttp => "kin+http",
        };
        write!(f, "{scheme}://")?;
        match &self.node {
            Node::Address(a) => f.write_str(&crate::to_hex(a))?,
            Node::Alias(n) => f.write_str(n)?,
        }
        f.write_str(&self.request_target())?;
        if let Some(fr) = &self.fragment {
            write!(f, "#{fr}")?;
        }
        Ok(())
    }
}

fn split_scheme(s: &str) -> Option<(Scheme, &str)> {
    let (scheme, rest) = s.split_once("://")?;
    if scheme.eq_ignore_ascii_case("kin") {
        Some((Scheme::Kin, rest))
    } else if scheme.eq_ignore_ascii_case("kin+http") {
        Some((Scheme::KinHttp, rest))
    } else {
        None
    }
}

fn parse_node(s: &str) -> Result<Node, UrlError> {
    if s.len() == 32
        && let Some(a) = parse_hex::<16>(s)
    {
        return Ok(Node::Address(a));
    }
    let ok = !s.is_empty()
        && s.len() <= MAX_ALIAS
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !ok {
        return Err(UrlError::Node);
    }
    Ok(Node::Alias(s.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn address_and_path() {
        let u = KinUrl::parse(&format!(
            "kin://{}/videos/a.mkv?t=3#top",
            HEX.to_uppercase()
        ))
        .unwrap();
        assert_eq!(u.scheme, Scheme::Kin);
        assert_eq!(u.node, Node::Address(parse_hex::<16>(HEX).unwrap()));
        assert_eq!(u.path, "/videos/a.mkv");
        assert_eq!(u.query.as_deref(), Some("t=3"));
        assert_eq!(u.fragment.as_deref(), Some("top"));
        assert_eq!(u.request_target(), "/videos/a.mkv?t=3");
        assert_eq!(u.to_string(), format!("kin://{HEX}/videos/a.mkv?t=3#top"));
    }

    #[test]
    fn alias_and_defaults() {
        let u = KinUrl::parse("KIN+HTTP://HomeBox").unwrap();
        assert_eq!(u.scheme, Scheme::KinHttp);
        assert_eq!(u.node, Node::Alias("homebox".into()));
        assert_eq!(u.path, "/");
        assert_eq!(u.to_string(), "kin+http://homebox/");
        assert_eq!(
            KinUrl::parse("kin://home?x").unwrap().request_target(),
            "/?x"
        );
        assert_eq!(KinUrl::parse("kin://home#f").unwrap().path, "/");
        // 32 characters that aren't all hex are an alias.
        let n = "g123456789abcdef0123456789abcdef";
        assert_eq!(
            KinUrl::parse(&format!("kin://{n}")).unwrap().node,
            Node::Alias(n.into())
        );
    }

    #[test]
    fn rejects() {
        assert_eq!(KinUrl::parse("http://x/").unwrap_err(), UrlError::Scheme);
        assert_eq!(KinUrl::parse("kin:x").unwrap_err(), UrlError::Scheme);
        assert_eq!(KinUrl::parse("kin:///p").unwrap_err(), UrlError::Node);
        assert_eq!(
            KinUrl::parse("kin://a b/").unwrap_err(),
            UrlError::Character
        );
        assert_eq!(KinUrl::parse("kin://h/é").unwrap_err(), UrlError::Character);
        assert_eq!(
            KinUrl::parse("kin://h:80/").unwrap_err(),
            UrlError::Authority
        );
        assert_eq!(
            KinUrl::parse("kin://u@h/").unwrap_err(),
            UrlError::Authority
        );
        assert_eq!(KinUrl::parse("kin://h%41/").unwrap_err(), UrlError::Node);
        let long = "a".repeat(MAX_ALIAS + 1);
        assert_eq!(
            KinUrl::parse(&format!("kin://{long}")).unwrap_err(),
            UrlError::Node
        );
        assert!(KinUrl::parse(&format!("kin://{}", "a".repeat(MAX_ALIAS))).is_ok());
    }
}
