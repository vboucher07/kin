//! Catalogs (`docs/spec/graph.md` §4): what a graph node offers, its hash, and the names and
//! delivery settings inside it (§2, §7.1).
//!
//! A catalog is fields: `id:varint len:varint value`, varints as in wire.md §2, unknown ids
//! skipped. [`Catalog::parse`] checks everything once; the entries are then read without
//! further errors. [`CatalogWriter`] builds one into a caller's buffer. Both are `no_std` and
//! allocate nothing, so a microcontroller can build its catalog and a PC read any.

use super::codec::{Error, Reader, Writer};
use crate::identity::{ADDRESS_LEN, Address};

/// Largest catalog, in bytes.
pub const MAX_CATALOG: usize = 65_536;
/// The announce app data of a `kin.graph` destination: this format byte, then the catalog hash.
pub const APP_DATA_FORMAT: u8 = 1;
/// The service name of a graph node's destination.
pub const SERVICE_NAME: &str = "kin.graph";

/// Field ids of a catalog.
mod id {
    pub const TOPIC: u64 = 1;
    pub const SERVICE: u64 = 2;
    pub const ACTION: u64 = 3;
    pub const SCHEMA: u64 = 4;
    pub const REPEATED_BY: u64 = 5;

    pub const NAME: u64 = 1;
    pub const ID: u64 = 2;
    pub const TYPE: u64 = 3;
    pub const TYPE2: u64 = 4;
    pub const OFFER: u64 = 4;
    pub const SEAL: u64 = 5;
    pub const FEEDBACK: u64 = 5;
    pub const REPEATER: u64 = 2;
}

/// Whether `s` is a topic or service name (§2): 1 to 16 segments separated by `/`, at most 128
/// bytes; a segment is 1 to 32 bytes of `a`–`z`, `0`–`9`, `_` and `-`, starting with a letter.
pub fn valid_name(s: &str) -> bool {
    valid_name_bytes(s.as_bytes())
}

/// [`valid_name`] on bytes, in one pass (cheap for the Kani proofs too).
pub(crate) fn valid_name_bytes(b: &[u8]) -> bool {
    if b.len() > 128 {
        return false;
    }
    let (mut segs, mut seg_len) = (1usize, 0usize);
    for &c in b {
        if c == b'/' {
            if seg_len == 0 || segs == MAX_SEGMENTS {
                return false;
            }
            segs += 1;
            seg_len = 0;
        } else {
            let ok = if seg_len == 0 {
                c.is_ascii_lowercase()
            } else {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'
            };
            if !ok || seg_len == 32 {
                return false;
            }
            seg_len += 1;
        }
    }
    seg_len > 0
}

/// Most segments a name or a pattern has (§2).
const MAX_SEGMENTS: usize = 16;

/// Whether `name` matches `pattern` (§2): `*` is one segment, `**` any number, none included.
/// A pattern or name of more than 16 segments matches nothing. Takes time in proportion to the
/// two lengths multiplied, whatever the pattern (no backtracking).
pub fn matches(pattern: &str, name: &str) -> bool {
    let mut segs = [""; MAX_SEGMENTS];
    let mut n = 0;
    for seg in name.split('/') {
        if n == MAX_SEGMENTS {
            return false;
        }
        segs[n] = seg;
        n += 1;
    }
    // `reach[j]`: the pattern so far matches the name's first `j` segments.
    let mut reach = [false; MAX_SEGMENTS + 1];
    reach[0] = true;
    for (i, p) in pattern.split('/').enumerate() {
        if i == MAX_SEGMENTS {
            return false;
        }
        if p == "**" {
            // Any number of segments: reachable from any earlier point.
            for j in 1..=n {
                reach[j] |= reach[j - 1];
            }
        } else {
            for j in (1..=n).rev() {
                reach[j] = reach[j - 1] && (p == "*" || p == segs[j - 1]);
            }
            reach[0] = false;
        }
    }
    reach[n]
}

/// Reliability of a topic's delivery (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reliability {
    /// Every value, in order.
    Every,
    /// The latest value only.
    Latest,
}

/// Delivery settings (§7.1): what a publisher offers, a subscriber requests or a node grants.
/// `None` is "not stated".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Delivery {
    /// Reliability setting, if specified.
    pub reliability: Option<Reliability>,
    /// Milliseconds; 0 is none.
    pub deadline_ms: Option<u64>,
    /// 0–7.
    pub urgency: Option<u8>,
    /// Values per second.
    pub rate: Option<u64>,
    /// Bit/s the subscriber needs.
    pub min_path_rate: Option<u64>,
    /// Values kept (offer) or wanted (request).
    pub history: Option<u64>,
    /// Milliseconds after a value's stamp when it is stale.
    pub lifespan_ms: Option<u64>,
}

impl Delivery {
    /// Parses delivery fields.
    pub fn parse(b: &[u8]) -> Result<Delivery, Error> {
        let mut d = Delivery::default();
        for f in Fields::new(b) {
            let (k, v) = f?;
            let n = || int(v);
            match k {
                1 => {
                    d.reliability = Some(match n()? {
                        0 => Reliability::Every,
                        1 => Reliability::Latest,
                        _ => return Err(Error::Invalid),
                    })
                }
                2 => d.deadline_ms = Some(n()?),
                3 => {
                    d.urgency = Some(
                        u8::try_from(n()?)
                            .ok()
                            .filter(|u| *u <= 7)
                            .ok_or(Error::Invalid)?,
                    )
                }
                4 => d.rate = Some(n()?),
                5 => d.min_path_rate = Some(n()?),
                6 => d.history = Some(n()?),
                7 => d.lifespan_ms = Some(n()?),
                _ => {}
            }
        }
        Ok(d)
    }

    /// Writes the stated settings as fields.
    pub fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let rel = self.reliability.map(|r| match r {
            Reliability::Every => 0,
            Reliability::Latest => 1,
        });
        for (k, v) in [
            (1, rel),
            (2, self.deadline_ms),
            (3, self.urgency.map(u64::from)),
            (4, self.rate),
            (5, self.min_path_rate),
            (6, self.history),
            (7, self.lifespan_ms),
        ] {
            if let Some(v) = v {
                put_int(w, k, v)?;
            }
        }
        Ok(())
    }
}

/// A topic a node publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topic<'a> {
    /// Published topic name.
    pub name: &'a str,
    /// Topic identifier in the catalog.
    pub topic_id: u64,
    /// Hash of the value schema.
    pub type_hash: [u8; 16],
    /// Delivery settings offered by the publisher.
    pub offer: Delivery,
    /// 0 unicast only, 1 sealed values, 2 sealed and signed (§8).
    pub seal: u8,
}

/// A service a node answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service<'a> {
    /// Service name.
    pub name: &'a str,
    /// Identifier used when calling the service.
    pub service_id: u64,
    /// Hash of the request schema.
    pub request_type: [u8; 16],
    /// Hash of the reply schema.
    pub reply_type: [u8; 16],
}

/// An action a node runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action<'a> {
    /// Action name.
    pub name: &'a str,
    /// Service identifier used to submit and control goals.
    pub service_id: u64,
    /// Hash of the goal schema.
    pub goal_type: [u8; 16],
    /// Hash of the result schema.
    pub result_type: [u8; 16],
    /// Topic carrying progress updates for this action.
    pub feedback_topic_id: u64,
}

/// One catalog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry<'a> {
    /// A topic offered by this node.
    Topic(Topic<'a>),
    /// A service callable on this node.
    Service(Service<'a>),
    /// An action that accepts goals.
    Action(Action<'a>),
    /// Canonical schema text (graph.md §3.2) of types the node defines.
    Schema(&'a str),
    /// A repeater offering one of this node's topics again (§8.4).
    RepeatedBy {
        /// Topic served by the repeater.
        topic_id: u64,
        /// Address of the graph node forwarding the topic.
        repeater: Address,
    },
}

/// Iterator over `id:varint len:varint value` fields.
#[derive(Debug, Clone)]
pub struct Fields<'a> {
    r: Reader<'a>,
}

impl<'a> Fields<'a> {
    /// Starts reading catalog entries from the supplied bytes.
    pub fn new(b: &'a [u8]) -> Self {
        Fields { r: Reader::new(b) }
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u64, &'a [u8]), Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.r.is_empty() {
            return None;
        }
        let f = (|| {
            let k = self.r.varint()?;
            let n = self.r.len(usize::MAX)?;
            Ok((k, self.r.take(n)?))
        })();
        if f.is_err() {
            // Stop after an error.
            self.r = Reader::new(&[]);
        }
        Some(f)
    }
}

/// An integer field: one varint, nothing after it.
pub fn int(v: &[u8]) -> Result<u64, Error> {
    let mut r = Reader::new(v);
    let n = r.varint()?;
    r.finish()?;
    Ok(n)
}

fn hash16(v: &[u8]) -> Result<[u8; 16], Error> {
    v.try_into().map_err(|_| Error::UnexpectedEnd)
}

pub(crate) fn name(v: &[u8]) -> Result<&str, Error> {
    // A valid name is ASCII, so checking the bytes first leaves nothing for UTF-8 to refuse.
    if !valid_name_bytes(v) {
        return Err(Error::Invalid);
    }
    core::str::from_utf8(v).map_err(|_| Error::BadUtf8)
}

/// Writes an integer field.
pub fn put_int(w: &mut Writer<'_>, k: u64, v: u64) -> Result<(), Error> {
    w.varint(k)?;
    w.nested(|w| w.varint(v))
}

/// Writes a bytes field.
pub fn put_bytes(w: &mut Writer<'_>, k: u64, v: &[u8]) -> Result<(), Error> {
    w.varint(k)?;
    w.len_prefix(v.len(), usize::MAX)?;
    w.bytes(v)
}

/// Calls `f` on each field of `v`, stopping at the first error.
fn each_field<'a>(
    v: &'a [u8],
    mut f: impl FnMut(u64, &'a [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    for x in Fields::new(v) {
        let (k, v) = x?;
        f(k, v)?;
    }
    Ok(())
}

pub(crate) fn parse_entry<'a>(k: u64, v: &'a [u8]) -> Result<Option<Entry<'a>>, Error> {
    // Every required sub-field, in any order; unknown ones skipped.
    let mut name_f = None;
    let mut ids = [None::<u64>; 2];
    let mut hashes = [None::<[u8; 16]>; 2];
    let mut offer = Delivery::default();
    let mut seal = 0u8;
    let mut addr = None;
    let missing = Error::UnexpectedEnd;
    Ok(Some(match k {
        id::TOPIC => {
            each_field(v, |k, v| {
                match k {
                    id::NAME => name_f = Some(name(v)?),
                    id::ID => ids[0] = Some(int(v)?),
                    id::TYPE => hashes[0] = Some(hash16(v)?),
                    id::OFFER => offer = Delivery::parse(v)?,
                    id::SEAL => {
                        seal = u8::try_from(int(v)?)
                            .ok()
                            .filter(|s| *s <= 2)
                            .ok_or(Error::Invalid)?
                    }
                    _ => {}
                }
                Ok(())
            })?;
            Entry::Topic(Topic {
                name: name_f.ok_or(missing)?,
                topic_id: ids[0].ok_or(missing)?,
                type_hash: hashes[0].ok_or(missing)?,
                offer,
                seal,
            })
        }
        id::SERVICE | id::ACTION => {
            each_field(v, |k2, v| {
                match k2 {
                    id::NAME => name_f = Some(name(v)?),
                    id::ID => ids[0] = Some(int(v)?),
                    id::TYPE => hashes[0] = Some(hash16(v)?),
                    id::TYPE2 => hashes[1] = Some(hash16(v)?),
                    id::FEEDBACK if k == id::ACTION => ids[1] = Some(int(v)?),
                    _ => {}
                }
                Ok(())
            })?;
            let name = name_f.ok_or(missing)?;
            let service_id = ids[0].ok_or(missing)?;
            let (a, b) = (hashes[0].ok_or(missing)?, hashes[1].ok_or(missing)?);
            if k == id::SERVICE {
                Entry::Service(Service {
                    name,
                    service_id,
                    request_type: a,
                    reply_type: b,
                })
            } else {
                Entry::Action(Action {
                    name,
                    service_id,
                    goal_type: a,
                    result_type: b,
                    feedback_topic_id: ids[1].ok_or(missing)?,
                })
            }
        }
        id::SCHEMA => Entry::Schema(core::str::from_utf8(v).map_err(|_| Error::BadUtf8)?),
        id::REPEATED_BY => {
            each_field(v, |k, v| {
                match k {
                    1 => ids[0] = Some(int(v)?),
                    id::REPEATER => {
                        let a: [u8; ADDRESS_LEN] =
                            v.try_into().map_err(|_| Error::UnexpectedEnd)?;
                        addr = Some(Address(a));
                    }
                    _ => {}
                }
                Ok(())
            })?;
            Entry::RepeatedBy {
                topic_id: ids[0].ok_or(missing)?,
                repeater: addr.ok_or(missing)?,
            }
        }
        _ => return Ok(None),
    }))
}

/// A checked catalog: a view of its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Catalog<'a> {
    bytes: &'a [u8],
}

impl<'a> Catalog<'a> {
    /// Checks a catalog: its size, every entry, and that topic ids and service ids are unique.
    pub fn parse(bytes: &'a [u8]) -> Result<Catalog<'a>, Error> {
        if bytes.len() > MAX_CATALOG {
            return Err(Error::TooLong);
        }
        let c = Catalog { bytes };
        for (i, f) in Fields::new(bytes).enumerate() {
            let (k, v) = f?;
            let Some(e) = parse_entry(k, v)? else {
                continue;
            };
            // Ids unique among their kind: compare with every earlier entry (catalogs are
            // small; this stays allocation-free).
            let key = |e: &Entry<'_>| match e {
                Entry::Topic(t) => Some((0, t.topic_id)),
                Entry::Service(s) => Some((1, s.service_id)),
                Entry::Action(a) => Some((1, a.service_id)),
                _ => None,
            };
            if let Some(kk) = key(&e)
                && c.entries().take(i).any(|o| key(&o) == Some(kk))
            {
                return Err(Error::Invalid);
            }
        }
        Ok(c)
    }

    /// A catalog over `bytes` without checking them, for proofs that stub out [`Catalog::parse`].
    #[cfg(kani)]
    pub(crate) fn unchecked(bytes: &'a [u8]) -> Catalog<'a> {
        Catalog { bytes }
    }

    /// The catalog's bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// `BLAKE2s("kin/catalog/1" ‖ catalog)[..16]`.
    pub fn hash(&self) -> [u8; 16] {
        hash(self.bytes)
    }

    /// The known entries, in order.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + 'a {
        Fields::new(self.bytes)
            .filter_map(|f| f.ok())
            .filter_map(|(k, v)| parse_entry(k, v).ok().flatten())
    }

    /// The topics.
    pub fn topics(&self) -> impl Iterator<Item = Topic<'a>> + 'a {
        self.entries().filter_map(|e| match e {
            Entry::Topic(t) => Some(t),
            _ => None,
        })
    }

    /// The topic named `name`.
    pub fn topic(&self, name: &str) -> Option<Topic<'a>> {
        self.topics().find(|t| t.name == name)
    }
}

/// What a node grants a subscriber asking for `request` of a topic offering `offer` (§7.1), or
/// `None` if it can't (an "every value" request of a "latest only" topic).
pub fn grant(offer: &Delivery, request: &Delivery) -> Option<Delivery> {
    let offered = offer.reliability.unwrap_or(Reliability::Every);
    let reliability = match (request.reliability, offered) {
        (Some(Reliability::Every), Reliability::Latest) => return None,
        (Some(r), _) => r,
        (None, r) => r,
    };
    let rate = match (request.rate, offer.rate) {
        (Some(q), Some(o)) if q > 0 => Some(q.min(o)),
        (q, o) => o.or(q),
    };
    let history = match (request.history, offer.history) {
        (Some(q), Some(o)) => Some(q.min(o)),
        _ => None,
    };
    Some(Delivery {
        reliability: Some(reliability),
        deadline_ms: request.deadline_ms.or(offer.deadline_ms),
        urgency: request.urgency.or(offer.urgency),
        rate,
        min_path_rate: request.min_path_rate,
        history,
        lifespan_ms: offer.lifespan_ms,
    })
}

/// `BLAKE2s("kin/catalog/1" ‖ bytes)[..16]`.
pub fn hash(bytes: &[u8]) -> [u8; 16] {
    let mut h = kin_crypto::blake2s::Blake2s::new(32);
    h.update(b"kin/catalog/1");
    h.update(bytes);
    let mut d = [0u8; 32];
    h.finalize(&mut d);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// The announce app data for a catalog: `1 ‖ hash`.
pub fn app_data(hash: &[u8; 16]) -> [u8; 17] {
    let mut a = [0u8; 17];
    a[0] = APP_DATA_FORMAT;
    a[1..].copy_from_slice(hash);
    a
}

/// The catalog hash a `kin.graph` announce's app data carries, if it is in a known format. Bytes
/// after the hash (from a later version) are ignored.
pub fn hash_from_app_data(app: &[u8]) -> Option<[u8; 16]> {
    match app.split_first() {
        Some((&APP_DATA_FORMAT, h)) => h.get(..16)?.try_into().ok(),
        _ => None,
    }
}

/// Builds a catalog into a caller's buffer.
#[derive(Debug)]
pub struct CatalogWriter<'a> {
    w: Writer<'a>,
}

impl<'a> CatalogWriter<'a> {
    /// Starts writing a catalog in the supplied buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        CatalogWriter {
            w: Writer::new(buf),
        }
    }

    /// Appends a topic and its delivery settings.
    pub fn topic(&mut self, t: &Topic<'_>) -> Result<&mut Self, Error> {
        if !valid_name(t.name) || t.seal > 2 {
            return Err(Error::Invalid);
        }
        self.w.varint(id::TOPIC)?;
        self.w.nested(|w| {
            put_bytes(w, id::NAME, t.name.as_bytes())?;
            put_int(w, id::ID, t.topic_id)?;
            put_bytes(w, id::TYPE, &t.type_hash)?;
            w.varint(id::OFFER)?;
            w.nested(|w| t.offer.put(w))?;
            if t.seal != 0 {
                put_int(w, id::SEAL, t.seal.into())?;
            }
            Ok(())
        })?;
        Ok(self)
    }

    /// Appends a service and its request and reply types.
    pub fn service(&mut self, s: &Service<'_>) -> Result<&mut Self, Error> {
        if !valid_name(s.name) {
            return Err(Error::Invalid);
        }
        self.w.varint(id::SERVICE)?;
        self.w.nested(|w| {
            put_bytes(w, id::NAME, s.name.as_bytes())?;
            put_int(w, id::ID, s.service_id)?;
            put_bytes(w, id::TYPE, &s.request_type)?;
            put_bytes(w, id::TYPE2, &s.reply_type)
        })?;
        Ok(self)
    }

    /// Appends an action and its feedback topic.
    pub fn action(&mut self, a: &Action<'_>) -> Result<&mut Self, Error> {
        if !valid_name(a.name) {
            return Err(Error::Invalid);
        }
        self.w.varint(id::ACTION)?;
        self.w.nested(|w| {
            put_bytes(w, id::NAME, a.name.as_bytes())?;
            put_int(w, id::ID, a.service_id)?;
            put_bytes(w, id::TYPE, &a.goal_type)?;
            put_bytes(w, id::TYPE2, &a.result_type)?;
            put_int(w, id::FEEDBACK, a.feedback_topic_id)
        })?;
        Ok(self)
    }

    /// Canonical schema text (graph.md §3.2).
    pub fn schema(&mut self, text: &str) -> Result<&mut Self, Error> {
        put_bytes(&mut self.w, id::SCHEMA, text.as_bytes())?;
        Ok(self)
    }

    /// Advertises a repeater for this topic.
    pub fn repeated_by(&mut self, topic_id: u64, repeater: &Address) -> Result<&mut Self, Error> {
        self.w.varint(id::REPEATED_BY)?;
        self.w.nested(|w| {
            put_int(w, 1, topic_id)?;
            put_bytes(w, id::REPEATER, &repeater.0)
        })?;
        Ok(self)
    }

    /// The finished catalog, checked.
    pub fn finish(self) -> Result<&'a [u8], Error> {
        let n = self.w.len();
        let buf = self.w.into_inner();
        let out = &buf[..n];
        Catalog::parse(out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_patterns() {
        assert!(valid_name("arm/joint3/angle"));
        assert!(valid_name("a"));
        for bad in ["", "/a", "a/", "a//b", "Arm", "3d", "a b", "a/é"] {
            assert!(!valid_name(bad), "{bad}");
        }
        let seventeen = ["a"; 17].join("/");
        assert!(!valid_name(&seventeen));
        let sixteen = ["a"; 16].join("/");
        assert!(valid_name(&sixteen));
        assert!(valid_name(&"a".repeat(32)) && !valid_name(&"a".repeat(33)));
    }

    /// The one-pass check agrees with the plain definition on every short string.
    #[test]
    fn valid_name_matches_definition() {
        use std::{string::String, vec, vec::Vec};
        fn reference(s: &str) -> bool {
            s.len() <= 128
                && s.split('/').count() <= 16
                && s.split('/').all(|seg| {
                    let b = seg.as_bytes();
                    !b.is_empty()
                        && b.len() <= 32
                        && b[0].is_ascii_lowercase()
                        && b.iter().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-'
                        })
                })
        }
        let alphabet = ['a', 'z', '0', '_', '-', '/', 'A', ' ', 'é'];
        let mut strings = vec![String::new()];
        for _ in 0..5 {
            let mut next = Vec::new();
            for s in &strings {
                for c in alphabet {
                    let mut t = s.clone();
                    t.push(c);
                    next.push(t);
                }
            }
            for s in &next {
                assert_eq!(valid_name(s), reference(s), "{s:?}");
            }
            strings = next;
        }
        assert!(!valid_name(""));
        assert!(matches("arm/*/angle", "arm/joint3/angle"));
        assert!(!matches("arm/*/angle", "arm/angle"));
        assert!(matches("arm/**", "arm"));
        assert!(matches("arm/**", "arm/a/b/c"));
        assert!(matches("**/angle", "arm/j/angle"));
        assert!(matches("**", "x"));
        assert!(!matches("arm/**/x", "arm/a/y"));
        assert!(matches("a/**/b/**/c", "a/b/c"));
        assert!(matches("a/**/b/**/c", "a/x/b/y/z/c"));
        assert!(!matches("a/**/b/**/c", "a/x/c/b"));
        assert!(matches("*/**", "a/b"));
        assert!(!matches("a/b", "a"));
        // Many `**`: no backtracking (this took minutes before).
        let hostile = ["**"; 15].join("/") + "/z";
        let name = ["a"; 16].join("/");
        assert!(!matches(&hostile, &name));
        assert!(matches(&hostile, &(["a"; 15].join("/") + "/z")));
        // More than 16 segments matches nothing.
        assert!(!matches("**", &["a"; 17].join("/")));
        assert!(!matches(&["*"; 17].join("/"), "a"));
    }

    #[test]
    fn catalog_round_trip() {
        let mut buf = [0u8; 512];
        let mut w = CatalogWriter::new(&mut buf);
        let t = Topic {
            name: "arm/joint3/angle",
            topic_id: 1,
            type_hash: [7; 16],
            offer: Delivery {
                reliability: Some(Reliability::Latest),
                rate: Some(100),
                urgency: Some(5),
                ..Delivery::default()
            },
            seal: 0,
        };
        let s = Service {
            name: "arm/home",
            service_id: 1,
            request_type: [1; 16],
            reply_type: [2; 16],
        };
        let a = Action {
            name: "base/move_to",
            service_id: 2,
            goal_type: [3; 16],
            result_type: [4; 16],
            feedback_topic_id: 2,
        };
        let r = Address([9; ADDRESS_LEN]);
        w.topic(&t)
            .unwrap()
            .service(&s)
            .unwrap()
            .action(&a)
            .unwrap();
        w.schema("type geo.Pose\n  yaw: f32\n").unwrap();
        w.repeated_by(1, &r).unwrap();
        let bytes = w.finish().unwrap().to_vec();
        let c = Catalog::parse(&bytes).unwrap();
        let e: [Entry<'_>; 5] = core::array::from_fn(|i| c.entries().nth(i).unwrap());
        assert_eq!(e[0], Entry::Topic(t));
        assert_eq!(e[1], Entry::Service(s));
        assert_eq!(e[2], Entry::Action(a));
        assert_eq!(e[3], Entry::Schema("type geo.Pose\n  yaw: f32\n"));
        assert_eq!(
            e[4],
            Entry::RepeatedBy {
                topic_id: 1,
                repeater: r
            }
        );
        assert_eq!(c.topic("arm/joint3/angle"), Some(t));
        assert_eq!(hash_from_app_data(&app_data(&c.hash())), Some(c.hash()));

        // An unknown field is skipped (and still part of the hash).
        let mut more = bytes.clone();
        more.extend_from_slice(&[0x3f, 2, 0xaa, 0xbb]);
        let c2 = Catalog::parse(&more).unwrap();
        assert_eq!(c2.entries().count(), 5);
        assert_ne!(c2.hash(), c.hash());
    }

    #[test]
    fn refuses_bad_catalogs() {
        let mut buf = [0u8; 256];
        let t = Topic {
            name: "a",
            topic_id: 1,
            type_hash: [0; 16],
            offer: Delivery::default(),
            seal: 0,
        };
        let mut w = CatalogWriter::new(&mut buf);
        w.topic(&t).unwrap().topic(&t).unwrap();
        assert!(w.finish().is_err(), "duplicate topic id");
        let mut w = CatalogWriter::new(&mut buf);
        assert!(w.topic(&Topic { name: "A", ..t }).is_err());
        // Truncated anywhere: an error, never a panic.
        let mut w = CatalogWriter::new(&mut buf);
        w.topic(&t).unwrap();
        let good = w.finish().unwrap().to_vec();
        for n in 0..good.len() {
            assert!(Catalog::parse(&good[..n]).is_err() || n == 0);
        }
        assert!(Delivery::parse(&[3, 1, 8]).is_err(), "urgency over 7");
    }
}
