//! Name resolution for `kin://` hosts: DNS `_kin` TXT lookups, site
//! records fetched over `kin.web` and cached, pins, label walking, and reaching serving nodes.
//! The byte formats and the decisions are in `kin_apps::web::names`; this module does the I/O.
//!
//! DNS goes to the server the caller passes, or [`dns_server`]: `$KIN_DNS` (`IP:PORT`) if set,
//! else the first `nameserver` of `/etc/resolv.conf`.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kin_apps::config::AliasTable;
use kin_apps::web::names::{
    Hint, Host, Location, MAX_DELEGATIONS, PinCheck, Pins, RECORD_PATH, Serving, SiteRecord, Step,
    classify, dns_candidates, order_serving, parse_txt, step,
};
use kin_apps::web::proto::{Method, Request, Status};
use kin_apps::web::{SERVICE_WEB, base32_encode, dns};
use kin_net::identity::{Address, NameHash, PublicKey};
use kin_std::endpoint::{Connection, Endpoint};

use crate::Result;

const DNS_WAIT: Duration = Duration::from_secs(2);
const HINT_WAIT: Duration = Duration::from_secs(5);

/// Unix seconds now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------------------------

/// The DNS server to ask: `$KIN_DNS`, else the first `nameserver` in `/etc/resolv.conf`.
pub fn dns_server() -> Result<SocketAddr> {
    if let Ok(s) = std::env::var("KIN_DNS") {
        return s
            .parse()
            .map_err(|_| format!("KIN_DNS={s:?}: expected IP:PORT"));
    }
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("/etc/resolv.conf: {e}"))?;
    for l in text.lines() {
        if let Some(ip) = l.trim().strip_prefix("nameserver") {
            let ip = ip.trim().split('%').next().unwrap_or("");
            if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                return Ok(SocketAddr::new(ip, 53));
            }
        }
    }
    Err("no nameserver in /etc/resolv.conf (set KIN_DNS=IP:PORT)".into())
}

/// The TXT strings at `name` (empty if none).
pub fn query_txt(server: SocketAddr, name: &str) -> Result<Vec<String>> {
    let id = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos())
        ^ std::process::id()) as u16;
    let q = dns::txt_query(id, name).ok_or_else(|| format!("{name:?} is not a DNS name"))?;
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .expect("literal");
    let sock = UdpSocket::bind(bind).map_err(|e| format!("dns: {e}"))?;
    sock.set_read_timeout(Some(DNS_WAIT))
        .map_err(|e| format!("dns: {e}"))?;
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        sock.send_to(&q, server)
            .map_err(|e| format!("dns {server}: {e}"))?;
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from == server => match dns::parse_txt_answer(&q, &buf[..n]) {
                    Ok(v) => return Ok(v),
                    Err(dns::DnsError::Mismatch) => continue,
                    Err(e) => return Err(format!("dns {name}: {e}")),
                },
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(format!("dns: {e}")),
            }
        }
    }
    Err(format!("dns {server}: no answer for {name}"))
}

// ---------------------------------------------------------------------------------------------
// Resolving
// ---------------------------------------------------------------------------------------------

/// Where to keep pins and cached records.
#[derive(Debug, Clone)]
pub struct Store {
    /// File containing pinned site keys.
    pub pins: PathBuf,
    /// Directory of signed site records indexed by site ID.
    pub cache: PathBuf,
}

impl Store {
    /// Pins in `<dir>/pins`, records in `<dir>/sites/`.
    pub fn in_dir(dir: &Path) -> Store {
        Store {
            pins: dir.join("pins"),
            cache: dir.join("sites"),
        }
    }

    /// The config dir the store lives in (the cache's parent).
    pub fn dir(&self) -> PathBuf {
        self.cache
            .parent()
            .map_or_else(|| self.cache.clone(), Path::to_path_buf)
    }

    /// The signed bytes of a cached record (what a boundary passes on: clients check the
    /// signature themselves).
    pub fn cached_bytes(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
        std::fs::read(self.cache.join(format!("{}.rts", base32_encode(id)))).ok()
    }

    fn cached(&self, id: &[u8; 32]) -> Option<SiteRecord> {
        let b = std::fs::read(self.cache.join(format!("{}.rts", base32_encode(id)))).ok()?;
        SiteRecord::decode(&b).ok()
    }

    fn save(&self, r: &SiteRecord, bytes: &[u8]) {
        if std::fs::create_dir_all(&self.cache).is_ok() {
            let _ = std::fs::write(
                self.cache.join(format!("{}.rts", base32_encode(&r.id()))),
                bytes,
            );
        }
    }
}

/// The outcome of resolving a host.
#[derive(Debug)]
pub enum Resolved {
    /// A node alias or address: no site.
    Node(Address),
    /// A site: the serving nodes to try, best first.
    Site {
        /// Site ID obtained from the host name.
        site: [u8; 32],
        /// Candidate nodes in connection preference order.
        serving: Vec<Serving>,
        /// How the name was verified, for display.
        how: String,
    },
}

/// Makes a node reachable from its location hints and returns its `kin.web` address once its
/// announce is heard: version 2 when the site record gives the node's post-quantum ID,
/// or any heard `kin.web` announce (v1 or v2) for `key` when
/// bootstrapping from a hint that carries the classical public key only.
pub fn reach(
    ep: &Endpoint,
    key: &[u8; 32],
    pq_id: Option<&[u8; 32]>,
    locations: &[Location],
    wait: Duration,
) -> Option<Address> {
    add_locations(ep, locations);
    let nh = NameHash::of(SERVICE_WEB);
    if let Some(p) = pq_id {
        let pq = kin_net::identity::PqId(*p);
        let web = Address::derive_any(&PublicKey(*key), Some(&pq), &nh);
        return ep.wait_announce(&web, wait).ok().map(|_| web);
    }
    let pk = PublicKey(*key);
    let v1 = Address::derive(&pk, &nh);
    let find = || {
        ep.announces()
            .ok()?
            .into_iter()
            .find(|a| a.public_key == pk && a.name_hash == nh)
            .map(|a| a.address)
    };
    if let Some(a) = find() {
        return Some(a);
    }
    ep.request_path(&v1);
    let deadline = std::time::Instant::now() + wait;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        if let Some(a) = find() {
            return Some(a);
        }
    }
    find()
}

/// Adds the UDP locations as peers, so path requests and announces reach the node. (TCP
/// locations need an interface in the config; `mesh` needs nothing.)
pub fn add_locations(ep: &Endpoint, locations: &[Location]) {
    for l in locations {
        if let Location::Udp(a) = l
            && let Some(sa) = a.to_socket_addrs().ok().and_then(|mut i| i.next())
        {
            let _ = ep.add_peer(sa);
        }
    }
}

fn connect_web(
    ep: &Endpoint,
    key: &[u8; 32],
    pq_id: Option<&[u8; 32]>,
    locations: &[Location],
) -> Option<Connection> {
    let web = reach(ep, key, pq_id, locations, HINT_WAIT)?;
    ep.connect(&web, HINT_WAIT).ok()
}

/// Gets site `id`'s record: the cache if still valid, else from the hints, else from the DHT
/// (N7: [`crate::sitedht::get`]), else from the serving nodes of a stale cached record.
pub fn fetch_record(
    ep: &Endpoint,
    id: &[u8; 32],
    hints: &[Hint],
    store: &Store,
) -> Result<SiteRecord> {
    let t = now();
    let cached = store.cached(id);
    if let Some(r) = &cached
        && r.check(id, t).is_ok()
    {
        return Ok(r.clone());
    }
    let hint_tries: Vec<Try> = hints
        .iter()
        .map(|h| (h.key, None, vec![h.location.clone()]))
        .collect();
    let mut last = format!("no way to reach site {} (no hints)", base32_encode(id));
    if let Some(r) = try_nodes(ep, id, hint_tries, cached.as_ref(), store, t, &mut last) {
        return Ok(r);
    }
    // The DHT (N7): from any area, by site ID alone.
    match crate::sitedht::get(ep, id) {
        Ok(Some(body)) => match accept(id, &body, cached.as_ref(), t) {
            Ok(rec) => {
                store.save(&rec, &body);
                return Ok(rec);
            }
            Err(e) => last = format!("DHT: {e}"),
        },
        Ok(None) => last = format!("{last}; the DHT has no record for it"),
        Err(e) => last = format!("{last}; {e}"),
    }
    if let Some(r) = &cached {
        let tries = r
            .serving
            .iter()
            .map(|s| (s.key, s.pq_id, s.locations.clone()))
            .collect();
        if let Some(r) = try_nodes(ep, id, tries, cached.as_ref(), store, t, &mut last) {
            return Ok(r);
        }
    }
    Err(last)
}

/// A fetched record, checked: valid for site `id` at `t`, not older than the cached one.
fn accept(id: &[u8; 32], body: &[u8], cached: Option<&SiteRecord>, t: u64) -> Result<SiteRecord> {
    let rec = SiteRecord::decode(body).map_err(|e| e.to_string())?;
    rec.check(id, t).map_err(|e| e.to_string())?;
    if cached.is_some_and(|c| c.version > rec.version) {
        return Err("an older record than the cached one".into());
    }
    Ok(rec)
}

/// A node to ask: its key, its post-quantum ID if known, where it is.
type Try = ([u8; 32], Option<[u8; 32]>, Vec<Location>);

/// `get /.site` from each node in turn; the first valid record (saved in the cache).
fn try_nodes(
    ep: &Endpoint,
    id: &[u8; 32],
    tries: Vec<Try>,
    cached: Option<&SiteRecord>,
    store: &Store,
    t: u64,
    last: &mut String,
) -> Option<SiteRecord> {
    for (key, pq, locs) in tries {
        let Some(c) = connect_web(ep, &key, pq.as_ref(), &locs) else {
            *last = format!(
                "serving node {} not reachable",
                &kin_apps::to_hex(&key)[..16]
            );
            continue;
        };
        let got = crate::web::request(&c, &Request::new(Method::Get, RECORD_PATH));
        let _ = c.close();
        match got {
            Ok((r, body)) if r.status == Status::Ok => match accept(id, &body, cached, t) {
                Ok(rec) => {
                    store.save(&rec, &body);
                    return Some(rec);
                }
                Err(e) => *last = e,
            },
            Ok((r, _)) => *last = format!("{RECORD_PATH}: {}", r.status.name()),
            Err(e) => *last = format!("{RECORD_PATH}: {e}"),
        }
    }
    None
}

/// Resolves a URL host.
pub fn resolve(
    ep: &Endpoint,
    host: &str,
    aliases: &AliasTable,
    store: &Store,
    dns: Option<SocketAddr>,
) -> Result<Resolved> {
    if let Some(a) = Address::from_hex(host) {
        return Ok(Resolved::Node(a));
    }
    let (site, labels, hints, how, pin_name) = match classify(host, |n| aliases.contains(n)) {
        Host::Site(id, labels) => (
            id,
            labels,
            Vec::new(),
            "verified by its key".to_string(),
            None,
        ),
        Host::Petname(name, labels) => {
            if let Some(a) = aliases.get(&name) {
                if !labels.is_empty() {
                    return Err(format!("{name} is a node alias: it has no labels ({host})"));
                }
                return Ok(Resolved::Node(Address(a)));
            }
            let id = aliases.get_site(&name).expect("classified as a petname");
            (id, labels, Vec::new(), format!("your name {name:?}"), None)
        }
        Host::Domain(d) => {
            // Under a zone of the root list: the grants are authoritative.
            if let Ok(name) = kin_apps::zone::label::normalize_name(&d)
                && let Some(root) = store.root_list()
                && name
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| root.zone(tld).is_some())
            {
                return crate::zone::resolve(ep, &root, &name, "web", store);
            }
            let server = match dns {
                Some(s) => s,
                None => dns_server()?,
            };
            let mut found = None;
            for cand in dns_candidates(&d) {
                let txts = query_txt(server, &format!("_kin.{cand}"))?;
                if let Some(t) = txts.iter().find_map(|t| parse_txt(t)) {
                    found = Some((cand, t));
                    break;
                }
            }
            let (cand, txt) = found.ok_or_else(|| {
                format!("{d}: no _kin TXT record (the domain doesn't name a kin site)")
            })?;
            let labels = d
                .strip_suffix(&cand)
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            (txt.site, labels, txt.at, String::new(), Some(cand))
        }
    };
    let rec = fetch_record(ep, &site, &hints, store)?;
    let mut how = how;
    if let Some(name) = &pin_name {
        if !rec.domains.iter().any(|d| d == name) {
            return Err(format!(
                "{name}: the site's record doesn't claim this domain (its domains: {:?})",
                rec.domains
            ));
        }
        let mut pins = Pins::parse(&std::fs::read_to_string(&store.pins).unwrap_or_default());
        match pins.check(name, &rec) {
            PinCheck::Same => {
                let since = pins.get(name).map_or(0, |p| p.1);
                how = format!("verified by DNS, pinned since {since}");
            }
            PinCheck::New | PinCheck::Rotated => {
                pins.set(name, rec.id(), now());
                if let Some(d) = store.pins.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                std::fs::write(&store.pins, pins.to_text())
                    .map_err(|e| format!("{}: {e}", store.pins.display()))?;
                how = "verified by DNS, pinned now".into();
            }
            PinCheck::Changed { pinned, since } => {
                return Err(format!(
                    "WARNING: {name} now points to a different site ({}) than the one pinned since {since} ({}), \
                     and the new site's key was not handed over by the old one. This can be a hijack. \
                     If the change is expected, remove the line for {name} from {}.",
                    base32_encode(&rec.id()),
                    base32_encode(&pinned),
                    store.pins.display()
                ));
            }
        }
    }
    resolve_from(ep, host, rec, labels, how, store)
}

/// Walks `labels` through `rec` and the sites it delegates to.
pub fn resolve_from(
    ep: &Endpoint,
    host: &str,
    mut rec: SiteRecord,
    mut labels: String,
    mut how: String,
    store: &Store,
) -> Result<Resolved> {
    let mut site = rec.id();
    for _ in 0..=MAX_DELEGATIONS {
        match step(&rec, &labels) {
            Step::Serve(keys) => {
                let serving = order_serving(&rec, &keys, now());
                if serving.is_empty() {
                    return Err(format!("{host}: no serving node is currently valid"));
                }
                return Ok(Resolved::Site { site, serving, how });
            }
            Step::NotFound => {
                return Err(format!(
                    "{host}: the site {} has no label {labels:?}",
                    base32_encode(&site)
                ));
            }
            Step::Delegate(s, h, rest) => {
                site = s;
                labels = rest;
                rec = fetch_record(ep, &site, &h, store)?;
                how = format!("{how}, delegated");
            }
        }
    }
    Err(format!("{host}: more than {MAX_DELEGATIONS} delegations"))
}

/// Connects to the first reachable serving node; returns its `kin.web` address too.
pub fn connect_serving(ep: &Endpoint, serving: &[Serving]) -> Result<(Address, Connection)> {
    for s in serving {
        if let Some(web) = reach(ep, &s.key, s.pq_id.as_ref(), &s.locations, HINT_WAIT)
            && let Ok(c) = ep.connect(&web, HINT_WAIT)
        {
            return Ok((web, c));
        }
    }
    Err("no serving node of the site is reachable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_lookup_through_a_fake_server() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            for i in 0.. {
                let Ok((n, from)) = s.recv_from(&mut b) else {
                    return;
                };
                let q = b[..n].to_vec();
                // The first answer carries the wrong ID (ignored), then the real one.
                let mut wrong = dns::txt_answer(&q, &["kin1 site=x"]);
                wrong[0] ^= 0xff;
                let _ = s.send_to(&wrong, from);
                let texts: &[&str] = if i == 0 {
                    &["v=spf1 -all", "kin1 site=abc"]
                } else {
                    &[]
                };
                let _ = s.send_to(&dns::txt_answer(&q, texts), from);
            }
        });
        let t = query_txt(server, "_kin.example.org").unwrap();
        assert_eq!(t, ["v=spf1 -all", "kin1 site=abc"]);
        assert!(query_txt(server, "_kin.other.org").unwrap().is_empty());
        assert!(query_txt(server, "bad..name").is_err());
    }
}
