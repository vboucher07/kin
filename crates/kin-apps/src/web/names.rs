//! Names, sites and site records. Sans-I/O: the
//! caller does DNS (`dns`) and fetching; this module encodes, signs, verifies and decides.

use kin_crypto::blake2s::Blake2s;
use kin_crypto::ed25519::{self, SigningKey};

use super::proto::{Out, ProtoError, fields, hash_value, int_value, str_value};
use super::{base32_decode, base32_encode};

/// Magic of a site record.
pub const RECORD_MAGIC: [u8; 4] = *b"KINS";
/// Site record format version.
pub const RECORD_VERSION: u64 = 0;
/// Media type of a site record.
pub const RECORD_TYPE: &str = "application/kin-site";
/// Path at which every `kin.web` server of a site serves its current record.
pub const RECORD_PATH: &str = "/.site";
/// Largest site record.
pub const MAX_RECORD: usize = 64 * 1024;
/// Most delegations followed while resolving one name.
pub const MAX_DELEGATIONS: usize = 8;

const SITE_ID_TAG: &[u8] = b"kin.site.id\0";
const RECORD_TAG: &[u8] = b"kin.site.record\0";
const ROTATE_TAG: &[u8] = b"kin.site.rotate\0";
const CLIENT_TAG: &[u8] = b"kin.client\0";

fn blake2s_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// The site ID of a site key: BLAKE2s-256(`"kin.site.id\0"` ‖ key).
pub fn site_id(site_key: &[u8; 32]) -> [u8; 32] {
    blake2s_parts(&[SITE_ID_TAG, site_key])
}

/// The seed of the client identity a browser shows to one site:
/// BLAKE2s-256 keyed with the user's seed over `"kin.client\0"` ‖ site ID.
pub fn client_seed(user_seed: &[u8; 32], site: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s::new_keyed(user_seed, 32);
    h.update(CLIENT_TAG);
    h.update(site);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Where a serving node can be reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// `udp HOST:PORT`: the node's Kin UDP interface.
    Udp(String),
    /// `tcp HOST:PORT`: a Kin TCP interface.
    Tcp(String),
    /// `mesh`: found by announces and path requests.
    Mesh,
    /// `via <site ID>`: through a gateway site.
    Via([u8; 32]),
}

impl Location {
    /// Parses a textual UDP, TCP, mesh or gateway location.
    pub fn parse(s: &str) -> Option<Location> {
        let mut it = s.split_whitespace();
        let l = match (it.next()?, it.next()) {
            ("udp", Some(a)) => Location::Udp(a.to_string()),
            ("tcp", Some(a)) => Location::Tcp(a.to_string()),
            ("mesh", None) => return Some(Location::Mesh),
            ("via", Some(id)) => Location::Via(base32_decode::<32>(id)?),
            _ => return None,
        };
        it.next().is_none().then_some(l)
    }
}

impl core::fmt::Display for Location {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Location::Udp(a) => write!(f, "udp {a}"),
            Location::Tcp(a) => write!(f, "tcp {a}"),
            Location::Mesh => f.write_str("mesh"),
            Location::Via(id) => write!(f, "via {}", base32_encode(id)),
        }
    }
}

/// A node that serves the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    /// The node's Ed25519 public key.
    pub key: [u8; 32],
    /// Weight used when selecting a serving node.
    pub weight: u64,
    /// Unix seconds; 0 = the record's expiry.
    pub expires: u64,
    /// Ways to reach this node.
    pub locations: Vec<Location>,
    /// The node's post-quantum ID, when its addresses are version 2: its `kin.web` address is then derived from the key and this ID.
    pub pq_id: Option<[u8; 32]>,
}

/// A bootstrap hint: a serving node's key and where it is (`<key>@<location>` in text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    /// Serving node’s Ed25519 public key.
    pub key: [u8; 32],
    /// Where to contact the serving node.
    pub location: Location,
}

impl Hint {
    /// `<52 base32 key>@udp:HOST:PORT`, `…@tcp:HOST:PORT` or `…@HOST:PORT` (udp).
    pub fn parse(s: &str) -> Option<Hint> {
        let (k, loc) = s.split_once('@')?;
        let key = base32_decode::<32>(k)?;
        let location = if let Some(a) = loc.strip_prefix("udp:") {
            Location::Udp(a.to_string())
        } else if let Some(a) = loc.strip_prefix("tcp:") {
            Location::Tcp(a.to_string())
        } else if loc == "mesh" {
            Location::Mesh
        } else {
            Location::Udp(loc.to_string())
        };
        Some(Hint { key, location })
    }
}

impl core::fmt::Display for Hint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let k = base32_encode(&self.key);
        match &self.location {
            Location::Udp(a) => write!(f, "{k}@{a}"),
            Location::Tcp(a) => write!(f, "{k}@tcp:{a}"),
            Location::Mesh => write!(f, "{k}@mesh"),
            Location::Via(_) => write!(f, "{k}@mesh"),
        }
    }
}

/// What a label of a site record leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Served by these serving keys (each must be in the record's `serving`).
    Serve(Vec<[u8; 32]>),
    /// Another site, with hints to reach it.
    Delegate([u8; 32], Vec<Hint>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A name within a site and the target it resolves to.
pub struct Label {
    /// `""` is the site itself; otherwise one or more dot-separated DNS labels.
    pub name: String,
    /// Resource or delegation selected by the label.
    pub target: Target,
}

/// A signed site record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRecord {
    /// The site's Ed25519 public key.
    pub site: [u8; 32],
    /// Sequence number used to compare records for this site.
    pub version: u64,
    /// Unix seconds.
    pub issued: u64,
    /// Expiration time in Unix seconds.
    pub expires: u64,
    /// Names published by this site.
    pub labels: Vec<Label>,
    /// Nodes that serve the site.
    pub serving: Vec<Serving>,
    /// DNS domains claimed by this site.
    pub domains: Vec<String>,
    /// The previous site key and its signature over this one (key rotation).
    pub rotated_from: Option<([u8; 32], [u8; 64])>,
    /// The name the holder goes by ("Amazon", "Alice Martin"): their own claim, shown next to
    /// the name it holds, never alone. At most [`MAX_DISPLAY`] characters.
    pub display: Option<String>,
    /// A rename: the site now goes by this global name, and clients that
    /// resolve one of its old names follow to it with a notice.
    pub moved_to: Option<String>,
    /// The site's graph nodes (a robot's computers and boards, `docs/spec/graph.md` §5).
    pub graph: Vec<GraphMember>,
    /// The `kin.graph` address of the site's time source, the node serving `kin/time`
    /// (`graph.md` §11).
    pub time_source: Option<[u8; 16]>,
    /// The hash of the site's type bundle (`kin_apps::types::Schema::bundle_hash`).
    pub types: Option<[u8; 16]>,
}

/// A graph node of a site: its `kin.graph` address and, optionally, the part it plays
/// (`arm`, `base`): one segment of a topic name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphMember {
    /// Graph destination address.
    pub address: [u8; 16],
    /// Role the member plays in the site.
    pub role: Option<String>,
}

/// A 16-byte value: an address or a type bundle hash.
fn addr_value(v: &[u8]) -> Result<[u8; 16], RecordError> {
    v.try_into()
        .map_err(|_| RecordError::Malformed("expected 16 bytes"))
}

/// A graph role: one segment of a topic name (`graph.md` §2).
pub fn valid_role(r: &str) -> bool {
    !r.contains('/') && kin_net::graph::catalog::valid_name(r)
}

/// Longest display name, in characters.
pub const MAX_DISPLAY: usize = 64;

/// Why a record was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// The record cannot be decoded.
    Malformed(&'static str),
    /// A record field is missing or invalid.
    Field(ProtoError),
    /// The record signature is invalid.
    BadSignature,
    /// The previous key did not authorize the rotation.
    BadRotation,
    /// The record has passed its expiration time.
    Expired,
    /// Not the site that was asked for.
    WrongSite,
    /// The site record violates a validation rule.
    Invalid(String),
}

impl core::fmt::Display for RecordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecordError::Malformed(w) => write!(f, "malformed site record: {w}"),
            RecordError::Field(e) => write!(f, "malformed site record: {e}"),
            RecordError::BadSignature => f.write_str("site record signature is invalid"),
            RecordError::BadRotation => f.write_str("key rotation signature is invalid"),
            RecordError::Expired => f.write_str("site record has expired"),
            RecordError::WrongSite => f.write_str("site record is for a different site"),
            RecordError::Invalid(w) => write!(f, "invalid site record: {w}"),
        }
    }
}

impl From<ProtoError> for RecordError {
    fn from(e: ProtoError) -> Self {
        RecordError::Field(e)
    }
}

mod id {
    pub const SITE: u64 = 1;
    pub const VERSION: u64 = 2;
    pub const ISSUED: u64 = 3;
    pub const EXPIRES: u64 = 4;
    pub const LABEL: u64 = 5;
    pub const SERVING: u64 = 6;
    pub const DOMAIN: u64 = 7;
    pub const ROTATED_FROM: u64 = 8;
    pub const DISPLAY: u64 = 9;
    pub const MOVED_TO: u64 = 10;
    pub const GRAPH: u64 = 11;
    pub const TIME: u64 = 12;
    pub const TYPES: u64 = 13;
    // Inside a graph entry.
    pub const G_ADDRESS: u64 = 1;
    pub const G_ROLE: u64 = 2;
    // Inside a label.
    pub const L_NAME: u64 = 1;
    pub const L_SERVE: u64 = 2;
    pub const L_DELEGATE: u64 = 3;
    pub const L_HINT: u64 = 4;
    // Inside a serving entry.
    pub const S_KEY: u64 = 1;
    pub const S_WEIGHT: u64 = 2;
    pub const S_EXPIRES: u64 = 3;
    pub const S_LOCATION: u64 = 4;
    pub const S_PQ_ID: u64 = 5;
}

impl SiteRecord {
    /// The site ID of this record's key.
    pub fn id(&self) -> [u8; 32] {
        site_id(&self.site)
    }

    fn body(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.bytes(id::SITE, &self.site);
        o.int(id::VERSION, self.version);
        o.int(id::ISSUED, self.issued);
        o.int(id::EXPIRES, self.expires);
        for l in &self.labels {
            let mut lo = Out::default();
            lo.bytes(id::L_NAME, l.name.as_bytes());
            match &l.target {
                Target::Serve(keys) => keys.iter().for_each(|k| lo.bytes(id::L_SERVE, k)),
                Target::Delegate(site, hints) => {
                    lo.bytes(id::L_DELEGATE, site);
                    for h in hints {
                        lo.bytes(id::L_HINT, h.to_string().as_bytes());
                    }
                }
            }
            o.bytes(id::LABEL, &lo.0);
        }
        for s in &self.serving {
            let mut so = Out::default();
            so.bytes(id::S_KEY, &s.key);
            so.int(id::S_WEIGHT, s.weight);
            if s.expires != 0 {
                so.int(id::S_EXPIRES, s.expires);
            }
            for l in &s.locations {
                so.bytes(id::S_LOCATION, l.to_string().as_bytes());
            }
            if let Some(p) = &s.pq_id {
                so.bytes(id::S_PQ_ID, p);
            }
            o.bytes(id::SERVING, &so.0);
        }
        for d in &self.domains {
            o.bytes(id::DOMAIN, d.as_bytes());
        }
        if let Some((k, sig)) = &self.rotated_from {
            let mut v = k.to_vec();
            v.extend_from_slice(sig);
            o.bytes(id::ROTATED_FROM, &v);
        }
        if let Some(d) = &self.display {
            o.bytes(id::DISPLAY, d.as_bytes());
        }
        if let Some(m) = &self.moved_to {
            o.bytes(id::MOVED_TO, m.as_bytes());
        }
        for g in &self.graph {
            let mut go = Out::default();
            go.bytes(id::G_ADDRESS, &g.address);
            if let Some(r) = &g.role {
                go.bytes(id::G_ROLE, r.as_bytes());
            }
            o.bytes(id::GRAPH, &go.0);
        }
        if let Some(t) = &self.time_source {
            o.bytes(id::TIME, t);
        }
        if let Some(t) = &self.types {
            o.bytes(id::TYPES, t);
        }
        o.0
    }

    /// Encodes and signs with the site key's seed (whose public key must be `self.site`).
    pub fn sign(&self, site_seed: &[u8; 32]) -> Vec<u8> {
        let key = SigningKey::from_seed(site_seed);
        assert_eq!(
            key.public_key(),
            self.site,
            "the seed is not this site's key"
        );
        let body = self.body();
        let mut msg = RECORD_TAG.to_vec();
        msg.extend_from_slice(&body);
        let sig = key.sign(&msg);
        let mut out = RECORD_MAGIC.to_vec();
        super::wire::put_varint(&mut out, RECORD_VERSION);
        super::wire::put_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out.extend_from_slice(&sig);
        out
    }

    /// The signature a previous site key (`old_seed`) makes to hand the site over to `new_key`.
    pub fn rotation_signature(old_seed: &[u8; 32], new_key: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
        let k = SigningKey::from_seed(old_seed);
        let mut msg = ROTATE_TAG.to_vec();
        msg.extend_from_slice(new_key);
        (k.public_key(), k.sign(&msg))
    }

    /// Decodes and checks the signature and the record's rules (not the expiry: see
    /// [`SiteRecord::check`]).
    pub fn decode(b: &[u8]) -> Result<SiteRecord, RecordError> {
        if b.len() > MAX_RECORD {
            return Err(RecordError::Malformed("too large"));
        }
        if b.get(..4) != Some(&RECORD_MAGIC[..]) {
            return Err(RecordError::Malformed("not a site record"));
        }
        let mut i = 4;
        let ver = super::proto::varint_in(b, &mut i, 0)?;
        if ver != RECORD_VERSION {
            return Err(RecordError::Malformed("unsupported version"));
        }
        let len = super::proto::varint_in(b, &mut i, 0)? as usize;
        if b.len() < i || b.len() - i != len + 64 {
            return Err(RecordError::Malformed("wrong length"));
        }
        let body = &b[i..i + len];
        let sig: [u8; 64] = b[i + len..].try_into().expect("64 bytes");
        let mut r = SiteRecord {
            site: [0; 32],
            version: 0,
            issued: 0,
            expires: 0,
            labels: Vec::new(),
            serving: Vec::new(),
            domains: Vec::new(),
            rotated_from: None,
            display: None,
            moved_to: None,
            graph: Vec::new(),
            time_source: None,
            types: None,
        };
        let mut have_site = false;
        for (fid, v) in fields(body)? {
            match fid {
                id::SITE => {
                    r.site = hash_value(v, fid)?;
                    have_site = true;
                }
                id::VERSION => r.version = int_value(v, fid)?,
                id::ISSUED => r.issued = int_value(v, fid)?,
                id::EXPIRES => r.expires = int_value(v, fid)?,
                id::LABEL => {
                    let mut name = None;
                    let mut serve = Vec::new();
                    let mut delegate = None;
                    let mut hints = Vec::new();
                    for (lid, lv) in fields(v)? {
                        match lid {
                            id::L_NAME => name = Some(str_value(lv, lid)?),
                            id::L_SERVE => serve.push(hash_value(lv, lid)?),
                            id::L_DELEGATE => delegate = Some(hash_value(lv, lid)?),
                            id::L_HINT => hints.push(
                                Hint::parse(&str_value(lv, lid)?)
                                    .ok_or(RecordError::Malformed("bad hint"))?,
                            ),
                            _ => {}
                        }
                    }
                    let name = name.ok_or(RecordError::Malformed("label without a name"))?;
                    let target = match (delegate, serve.is_empty()) {
                        (Some(d), true) => Target::Delegate(d, hints),
                        (None, false) => Target::Serve(serve),
                        _ => {
                            return Err(RecordError::Malformed(
                                "a label either serves or delegates",
                            ));
                        }
                    };
                    r.labels.push(Label { name, target });
                }
                id::SERVING => {
                    let mut s = Serving {
                        key: [0; 32],
                        weight: 1,
                        expires: 0,
                        locations: Vec::new(),
                        pq_id: None,
                    };
                    let mut have_key = false;
                    for (sid, sv) in fields(v)? {
                        match sid {
                            id::S_KEY => {
                                s.key = hash_value(sv, sid)?;
                                have_key = true;
                            }
                            id::S_WEIGHT => s.weight = int_value(sv, sid)?,
                            id::S_EXPIRES => s.expires = int_value(sv, sid)?,
                            id::S_PQ_ID => s.pq_id = Some(hash_value(sv, sid)?),
                            // Unknown location kinds are skipped (a newer record).
                            id::S_LOCATION => {
                                if let Some(l) = Location::parse(&str_value(sv, sid)?) {
                                    s.locations.push(l);
                                }
                            }
                            _ => {}
                        }
                    }
                    if !have_key {
                        return Err(RecordError::Malformed("serving entry without a key"));
                    }
                    r.serving.push(s);
                }
                id::DOMAIN => r.domains.push(str_value(v, fid)?.to_ascii_lowercase()),
                id::ROTATED_FROM => {
                    if v.len() != 96 {
                        return Err(RecordError::Malformed("bad rotation"));
                    }
                    let k: [u8; 32] = v[..32].try_into().expect("32");
                    let s: [u8; 64] = v[32..].try_into().expect("64");
                    r.rotated_from = Some((k, s));
                }
                id::DISPLAY => r.display = Some(str_value(v, fid)?),
                id::MOVED_TO => r.moved_to = Some(str_value(v, fid)?),
                id::GRAPH => {
                    let mut address = None;
                    let mut role = None;
                    for (gid, gv) in fields(v)? {
                        match gid {
                            id::G_ADDRESS => address = Some(addr_value(gv)?),
                            id::G_ROLE => {
                                let r = str_value(gv, gid)?;
                                if !valid_role(&r) {
                                    return Err(RecordError::Malformed("bad graph role"));
                                }
                                role = Some(r);
                            }
                            _ => {}
                        }
                    }
                    let address =
                        address.ok_or(RecordError::Malformed("graph entry without an address"))?;
                    r.graph.push(GraphMember { address, role });
                }
                id::TIME => r.time_source = Some(addr_value(v)?),
                id::TYPES => r.types = Some(addr_value(v)?),
                _ => {}
            }
        }
        if !have_site {
            return Err(RecordError::Malformed("no site key"));
        }
        let mut msg = RECORD_TAG.to_vec();
        msg.extend_from_slice(body);
        if !ed25519::verify(&r.site, &msg, &sig) {
            return Err(RecordError::BadSignature);
        }
        if let Some((old, s)) = &r.rotated_from {
            let mut m = ROTATE_TAG.to_vec();
            m.extend_from_slice(&r.site);
            if !ed25519::verify(old, &m, s) {
                return Err(RecordError::BadRotation);
            }
        }
        r.validate().map_err(RecordError::Invalid)?;
        Ok(r)
    }

    fn validate(&self) -> Result<(), String> {
        let mut names: Vec<&str> = Vec::new();
        for l in &self.labels {
            if names.contains(&l.name.as_str()) {
                return Err(format!("duplicate label {:?}", l.name));
            }
            names.push(&l.name);
            if !l.name.is_empty() && !l.name.split('.').all(crate::config::is_dns_label) {
                return Err(format!("label {:?} is not lowercase DNS labels", l.name));
            }
            if let Target::Serve(keys) = &l.target
                && let Some(k) = keys
                    .iter()
                    .find(|k| !self.serving.iter().any(|s| s.key == **k))
            {
                return Err(format!(
                    "label {:?} names serving key {} that isn't listed",
                    l.name,
                    crate::to_hex(&k[..8])
                ));
            }
        }
        if self.expires < self.issued {
            return Err("expires before it is issued".into());
        }
        if let Some(d) = &self.display {
            check_display(d)?;
        }
        if let Some(m) = &self.moved_to
            && crate::zone::label::normalize_name(m).ok().as_deref() != Some(m.as_str())
        {
            return Err(format!("moved-to {m:?} is not a normalised name"));
        }
        Ok(())
    }

    /// Checks that the record is `want`'s and current at `now` (unix seconds).
    pub fn check(&self, want: &[u8; 32], now: u64) -> Result<(), RecordError> {
        if &self.id() != want {
            return Err(RecordError::WrongSite);
        }
        if now > self.expires {
            return Err(RecordError::Expired);
        }
        Ok(())
    }

    /// The serving entries of `key`, if it may still serve at `now`.
    pub fn serving_key(&self, key: &[u8; 32], now: u64) -> Option<&Serving> {
        self.serving
            .iter()
            .find(|s| &s.key == key && (s.expires == 0 || now <= s.expires))
    }

    /// Finds a site label by name.
    pub fn label(&self, name: &str) -> Option<&Label> {
        self.labels.iter().find(|l| l.name == name)
    }

    /// The `_kin` TXT record for this site.
    pub fn txt(&self) -> String {
        let mut s = format!("kin1 site={}", base32_encode(&self.id()));
        for sv in &self.serving {
            for l in &sv.locations {
                if matches!(l, Location::Udp(_) | Location::Tcp(_)) {
                    let h = Hint {
                        key: sv.key,
                        location: l.clone(),
                    };
                    s.push_str(&format!(" at={h}"));
                }
            }
        }
        s
    }
}

// ---------------------------------------------------------------------------------------------
// DNS TXT
// ---------------------------------------------------------------------------------------------

/// A parsed `_kin` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Txt {
    /// Site identifier advertised by DNS.
    pub site: [u8; 32],
    /// Hints for reaching serving nodes.
    pub at: Vec<Hint>,
}

/// Parses `kin1 site=<id> [at=<hint>]...`. Unknown keys are ignored; bad hints are skipped.
pub fn parse_txt(s: &str) -> Option<Txt> {
    let mut it = s.split_whitespace();
    if it.next()? != "kin1" {
        return None;
    }
    let mut site = None;
    let mut at = Vec::new();
    for kv in it {
        match kv.split_once('=') {
            Some(("site", v)) => site = Some(base32_decode::<32>(v)?),
            Some(("at", v)) => at.extend(Hint::parse(v)),
            _ => {}
        }
    }
    Some(Txt { site: site?, at })
}

/// The names at which to look for `_kin` records for `domain`, most specific first, stopping
/// at two labels (`a.b.example.com` → `a.b.example.com`, `b.example.com`, `example.com`).
pub fn dns_candidates(domain: &str) -> Vec<String> {
    let labels: Vec<&str> = domain.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------------------------

/// A few top-level domains, so petnames can't shadow them. The reference list is partial:
/// every two-letter label (country codes) plus common generic ones. Browsers should use IANA's
/// full list.
pub fn is_tld(label: &str) -> bool {
    const GENERIC: &[&str] = &[
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "arpa",
        "info",
        "biz",
        "name",
        "pro",
        "app",
        "dev",
        "page",
        "xyz",
        "online",
        "site",
        "top",
        "shop",
        "store",
        "tech",
        "blog",
        "cloud",
        "web",
        "home",
        "local",
        "localhost",
        "onion",
        "test",
        "example",
        "invalid",
        "mobi",
        "aero",
        "asia",
        "cat",
        "coop",
        "jobs",
        "museum",
        "tel",
        "travel",
        "news",
        "live",
        "media",
        "network",
        "systems",
        "email",
        "link",
        "click",
        "space",
        "website",
        "art",
        "design",
        "games",
        "global",
        "google",
        "amazon",
        "apple",
        "microsoft",
    ];
    (label.len() == 2 && label.bytes().all(|b| b.is_ascii_lowercase())) || GENERIC.contains(&label)
}

/// What the host of an `kin://` URL names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A site by ID, with the labels to its left (`mail.<id>` → `["mail"]`).
    Site([u8; 32], String),
    /// A petname, with the labels to its left.
    Petname(String, String),
    /// A domain to look up by DNS (lowercase).
    Domain(String),
}

/// Classifies a URL host; `is_petname` says whether a single label is one of the user's
/// petnames.
pub fn classify(host: &str, is_petname: impl Fn(&str) -> bool) -> Host {
    let host = host.to_ascii_lowercase();
    let (left, last) = match host.rsplit_once('.') {
        Some((l, r)) => (l.to_string(), r.to_string()),
        None => (String::new(), host.clone()),
    };
    if let Some(id) = base32_decode::<32>(&last) {
        return Host::Site(id, left);
    }
    if is_petname(&last) {
        return Host::Petname(last, left);
    }
    Host::Domain(host)
}

/// One step of walking labels through a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Served by these keys.
    Serve(Vec<[u8; 32]>),
    /// Continue at another site with the remaining labels.
    Delegate([u8; 32], Vec<Hint>, String),
    /// No matching label was found.
    NotFound,
}

/// Looks up `labels` (the part of the name left of this site, possibly empty) in `rec`: the
/// longest label of the record that is a suffix of `labels` wins.
pub fn step(rec: &SiteRecord, labels: &str) -> Step {
    if labels.is_empty() {
        return match rec.label("") {
            Some(Label {
                target: Target::Serve(k),
                ..
            }) => Step::Serve(k.clone()),
            Some(Label {
                target: Target::Delegate(s, h),
                ..
            }) => Step::Delegate(*s, h.clone(), String::new()),
            None => Step::NotFound,
        };
    }
    let parts: Vec<&str> = labels.split('.').collect();
    for i in 0..parts.len() {
        let suffix = parts[i..].join(".");
        let rest = parts[..i].join(".");
        if let Some(l) = rec.label(&suffix) {
            return match &l.target {
                Target::Serve(k) if rest.is_empty() => Step::Serve(k.clone()),
                Target::Serve(_) => Step::NotFound,
                Target::Delegate(s, h) => Step::Delegate(*s, h.clone(), rest),
            };
        }
    }
    Step::NotFound
}

/// Picks serving keys in order of preference: highest weight first, ties by key.
pub fn order_serving(rec: &SiteRecord, keys: &[[u8; 32]], now: u64) -> Vec<Serving> {
    let mut v: Vec<Serving> = keys
        .iter()
        .filter_map(|k| rec.serving_key(k, now).cloned())
        .filter(|s| s.weight > 0)
        .collect();
    v.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.key.cmp(&b.key)));
    v
}

// ---------------------------------------------------------------------------------------------
// Pins
// ---------------------------------------------------------------------------------------------

/// What the pin store says about a name now resolving to a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheck {
    /// Never seen: pin it.
    New,
    /// Same site as pinned.
    Same,
    /// A different site whose record is signed over by the pinned key: update the pin.
    Rotated,
    /// A different site without a rotation from the pinned one: warn, don't load.
    Changed {
        /// Site identity already trusted for the name.
        pinned: [u8; 32],
        /// Time when the identity was pinned.
        since: u64,
    },
}

/// `name site-id first-seen` per line (`#` comments).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    /// Host names with their pinned identities and timestamps.
    pub entries: Vec<(String, [u8; 32], u64)>,
}

impl Pins {
    /// Reads pins from the text file format.
    pub fn parse(text: &str) -> Pins {
        let mut entries = Vec::new();
        for l in text.lines() {
            let l = l.split('#').next().unwrap_or("").trim();
            let p: Vec<&str> = l.split_whitespace().collect();
            if let [n, id, t] = p.as_slice()
                && let (Some(id), Ok(t)) = (base32_decode::<32>(id), t.parse())
            {
                entries.push((n.to_ascii_lowercase(), id, t));
            }
        }
        Pins { entries }
    }

    /// Serializes the pins for storage.
    pub fn to_text(&self) -> String {
        let mut s = String::from("# kin pins: name, site ID, first seen (unix seconds)\n");
        for (n, id, t) in &self.entries {
            s.push_str(&format!("{n} {} {t}\n", base32_encode(id)));
        }
        s
    }

    /// Looks up the pinned identity and timestamp for a name.
    pub fn get(&self, name: &str) -> Option<([u8; 32], u64)> {
        self.entries
            .iter()
            .find(|e| e.0 == name)
            .map(|e| (e.1, e.2))
    }

    /// Compares a site record with the pin and any key rotation.
    pub fn check(&self, name: &str, rec: &SiteRecord) -> PinCheck {
        let id = rec.id();
        match self.get(name) {
            None => PinCheck::New,
            Some((p, _)) if p == id => PinCheck::Same,
            Some((p, _)) if rec.rotated_from.is_some_and(|(old, _)| site_id(&old) == p) => {
                PinCheck::Rotated
            }
            Some((pinned, since)) => PinCheck::Changed { pinned, since },
        }
    }

    /// Records `name` → `id` (replacing an older pin; the first-seen time restarts).
    pub fn set(&mut self, name: &str, id: [u8; 32], now: u64) {
        self.entries.retain(|e| e.0 != name);
        self.entries.push((name.to_string(), id, now));
    }
}

/// A display name a record may carry: 1 to [`MAX_DISPLAY`] characters, no control or
/// direction-changing characters (which could make it read as something else), no leading or
/// trailing spaces.
pub fn check_display(d: &str) -> Result<(), String> {
    let n = d.chars().count();
    if n == 0 || n > MAX_DISPLAY {
        return Err(format!("a display name is 1 to {MAX_DISPLAY} characters"));
    }
    if d.trim() != d {
        return Err("a display name doesn't start or end with spaces".into());
    }
    if let Some(c) = d.chars().find(|c| {
        c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
    }) {
        return Err(format!("character {c:?} is not allowed in a display name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(seed: u8) -> [u8; 32] {
        SigningKey::from_seed(&[seed; 32]).public_key()
    }

    fn record(seed: u8) -> SiteRecord {
        SiteRecord {
            site: pk(seed),
            version: 5,
            issued: 1000,
            expires: 2000,
            labels: vec![
                Label {
                    name: String::new(),
                    target: Target::Serve(vec![pk(10), pk(11)]),
                },
                Label {
                    name: "mail".into(),
                    target: Target::Serve(vec![pk(11)]),
                },
                Label {
                    name: "blog".into(),
                    target: Target::Delegate(
                        [9; 32],
                        vec![Hint {
                            key: pk(12),
                            location: Location::Udp("10.0.0.9:4242".into()),
                        }],
                    ),
                },
            ],
            serving: vec![
                Serving {
                    key: pk(10),
                    weight: 1,
                    expires: 0,
                    locations: vec![Location::Udp("10.0.0.1:4242".into()), Location::Mesh],
                    pq_id: None,
                },
                Serving {
                    key: pk(11),
                    weight: 3,
                    expires: 1500,
                    locations: vec![Location::Tcp("[::1]:4243".into()), Location::Via([7; 32])],
                    pq_id: Some([9; 32]),
                },
            ],
            domains: vec!["example.com".into()],
            rotated_from: None,
            display: None,
            moved_to: None,
            graph: vec![
                GraphMember {
                    address: [3; 16],
                    role: Some("arm".into()),
                },
                GraphMember {
                    address: [4; 16],
                    role: None,
                },
            ],
            time_source: Some([5; 16]),
            types: Some([6; 16]),
        }
    }

    #[test]
    fn sign_decode_verify() {
        let r = record(1);
        let b = r.sign(&[1; 32]);
        let d = SiteRecord::decode(&b).unwrap();
        assert_eq!(d, r);
        assert_eq!(d.check(&site_id(&pk(1)), 1500), Ok(()));
        assert_eq!(d.check(&site_id(&pk(1)), 2001), Err(RecordError::Expired));
        assert_eq!(d.check(&[0; 32], 1500), Err(RecordError::WrongSite));
        // Any flipped bit breaks it.
        for i in 0..b.len() {
            let mut m = b.clone();
            m[i] ^= 1;
            assert!(SiteRecord::decode(&m).is_err(), "byte {i}");
        }
        // Serving key 11 expires at 1500.
        assert!(d.serving_key(&pk(11), 1600).is_none());
        let order = order_serving(&d, &[pk(10), pk(11)], 1000);
        assert_eq!(order[0].key, pk(11));
    }

    #[test]
    fn rules() {
        let mut r = record(1);
        r.labels.push(Label {
            name: "x".into(),
            target: Target::Serve(vec![pk(99)]),
        });
        let e = SiteRecord::decode(&r.sign(&[1; 32])).unwrap_err();
        assert!(
            matches!(e, RecordError::Invalid(ref w) if w.contains("isn't listed")),
            "{e}"
        );
        let mut r = record(1);
        r.labels[1].name = "Mail".into();
        assert!(SiteRecord::decode(&r.sign(&[1; 32])).is_err());
        // Display names and renames round-trip; bad ones are refused.
        let mut r = record(1);
        r.display = Some("Café Olimpico".into());
        r.moved_to = Some("olimpico.qc.ca".into());
        assert_eq!(SiteRecord::decode(&r.sign(&[1; 32])).unwrap(), r);
        for bad in ["", " x", "a\u{202e}b", &"x".repeat(65)] {
            r.display = Some(bad.into());
            assert!(SiteRecord::decode(&r.sign(&[1; 32])).is_err(), "{bad:?}");
        }
        r.display = None;
        r.moved_to = Some("Olimpico.QC.ca".into());
        assert!(SiteRecord::decode(&r.sign(&[1; 32])).is_err());
    }

    #[test]
    fn rotation_and_pins() {
        let old = record(1);
        let mut new = record(2);
        new.rotated_from = Some(SiteRecord::rotation_signature(&[1; 32], &pk(2)));
        let new = SiteRecord::decode(&new.sign(&[2; 32])).unwrap();
        let mut forged = record(2);
        forged.rotated_from = Some(SiteRecord::rotation_signature(&[3; 32], &pk(2)));
        forged.rotated_from.as_mut().unwrap().0 = pk(1);
        assert_eq!(
            SiteRecord::decode(&forged.sign(&[2; 32])),
            Err(RecordError::BadRotation)
        );
        let mut pins = Pins::default();
        assert_eq!(pins.check("example.com", &old), PinCheck::New);
        pins.set("example.com", old.id(), 100);
        let pins = Pins::parse(&pins.to_text());
        assert_eq!(pins.check("example.com", &old), PinCheck::Same);
        assert_eq!(pins.check("example.com", &new), PinCheck::Rotated);
        assert_eq!(
            pins.check("example.com", &record(3)),
            PinCheck::Changed {
                pinned: old.id(),
                since: 100
            }
        );
    }

    #[test]
    fn txt_and_names() {
        let r = record(1);
        let t = parse_txt(&r.txt()).unwrap();
        assert_eq!(t.site, r.id());
        // Only udp/tcp locations become hints.
        assert_eq!(t.at.len(), 2);
        assert_eq!(t.at[0].location, Location::Udp("10.0.0.1:4242".into()));
        assert_eq!(t.at[1].location, Location::Tcp("[::1]:4243".into()));
        assert!(parse_txt("v=spf1 -all").is_none());
        assert!(parse_txt("kin1 at=x").is_none());
        assert_eq!(
            dns_candidates("a.b.example.com"),
            ["a.b.example.com", "b.example.com", "example.com"]
        );
        assert!(dns_candidates("localhost").is_empty());
        let id = base32_encode(&[4; 32]);
        assert_eq!(
            classify(&format!("Mail.{id}"), |_| false),
            Host::Site([4; 32], "mail".into())
        );
        assert_eq!(
            classify("photos.alice", |n| n == "alice"),
            Host::Petname("alice".into(), "photos".into())
        );
        assert_eq!(
            classify("mail.Google.com", |n| n == "alice"),
            Host::Domain("mail.google.com".into())
        );
        assert!(is_tld("com") && is_tld("ca") && !is_tld("jellyfin"));
    }

    #[test]
    fn label_steps() {
        let r = record(1);
        assert_eq!(step(&r, ""), Step::Serve(vec![pk(10), pk(11)]));
        assert_eq!(step(&r, "mail"), Step::Serve(vec![pk(11)]));
        assert_eq!(step(&r, "x.mail"), Step::NotFound);
        assert!(
            matches!(step(&r, "a.b.blog"), Step::Delegate(s, _, rest) if s == [9; 32] && rest == "a.b")
        );
        assert_eq!(step(&r, "nope"), Step::NotFound);
    }

    #[test]
    fn client_seeds_differ_per_site() {
        let a = client_seed(&[1; 32], &[2; 32]);
        assert_ne!(a, client_seed(&[1; 32], &[3; 32]));
        assert_ne!(a, client_seed(&[9; 32], &[2; 32]));
        assert_eq!(a, client_seed(&[1; 32], &[2; 32]));
    }
}
