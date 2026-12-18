//! DNS on `kin tun` (docs/naming.md §4.2, §6.11): legacy apps (`ssh nas.home`, `curl café.qc.ca`)
//! get the `fd…` address of a retirust node from a name.
//!
//! A UDP server on the TUN's own address, port 53, answers AAAA questions:
//! - `<alias>.home`: a node or site in the alias file;
//! - names under the root list's zones, site IDs (`<id>`, `mail.<id>`) and `_kin` domains: the
//!   name resolver, then the first serving node's `kin.ip` address;
//! - anything else, or a name that fails: forwarded to the upstream DNS server unchanged, so
//!   ordinary names keep working while DNS exists.
//!
//! With setup on and `resolvectl` present (systemd-resolved), the TUN link gets this server and
//! the routing domains `~home` and `~<zone>` for each zone of the root list, so only those names
//! come here.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::config::AliasTable;
use kin_apps::web::dns::{AAAA, aaaa_answer, parse_question};
use kin_net::identity::{Address, NameHash, PublicKey};
use kin_std::endpoint::Endpoint;
use kin_std::tun::{SERVICE_IP, ipv6_for_address};
use kin_web::names::{Resolved, Store, add_locations};

/// Answers by name: when looked up, and the address (`None`: not ours).
type Cache = HashMap<String, (Instant, Option<Ipv6Addr>)>;

const TTL: u32 = 60;
const CACHE: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(5);

/// The upstream server for names that aren't retirust's: `$KIN_DNS`, else the first nameserver of
/// systemd-resolved's upstream list, else of `/etc/resolv.conf` that isn't a local stub.
fn upstream() -> Option<SocketAddr> {
    if let Ok(s) = std::env::var("KIN_DNS") {
        return s.parse().ok();
    }
    for f in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        let t = std::fs::read_to_string(f).unwrap_or_default();
        for l in t.lines() {
            if let Some(ip) = l.trim().strip_prefix("nameserver")
                && let Ok(ip) = ip
                    .trim()
                    .split('%')
                    .next()
                    .unwrap_or("")
                    .parse::<std::net::IpAddr>()
                && !ip.is_loopback()
            {
                return Some(SocketAddr::new(ip, 53));
            }
        }
    }
    None
}

pub(crate) fn ip_of(key: &[u8; 32], pq: Option<&[u8; 32]>) -> Ipv6Addr {
    let pq = pq.map(|p| kin_net::identity::PqId(*p));
    ipv6_for_address(&Address::derive_any(
        &PublicKey(*key),
        pq.as_ref(),
        &NameHash::of(SERVICE_IP),
    ))
}

/// The `fd…` address for a name, or `None` if it isn't a retirust name we can resolve.
pub(crate) fn lookup(
    ep: &Endpoint,
    name: &str,
    aliases: &AliasTable,
    store: &Store,
) -> Option<Ipv6Addr> {
    let host = match name.strip_suffix(".home") {
        Some(h) => h,
        None if name == "home" => return None,
        None => name,
    };
    if host != name && !aliases.contains(host) {
        return None;
    }
    let ours = host != name
        || kin_apps::web::base32_decode::<32>(name.rsplit('.').next().unwrap_or("")).is_some()
        || store
            .root_list()
            .is_some_and(|r| name.rsplit('.').next().is_some_and(|t| r.zone(t).is_some()));
    if !ours {
        return None;
    }
    match kin_web::names::resolve(ep, host, aliases, store, None).ok()? {
        Resolved::Node(a) => kin_web::sibling(ep, &a, SERVICE_IP, WAIT)
            .ok()
            .map(|a| ipv6_for_address(&a)),
        Resolved::Site { serving, .. } => {
            let s = serving.first()?;
            add_locations(ep, &s.locations);
            Some(ip_of(&s.key, s.pq_id.as_ref()))
        }
    }
}

fn forward(up: SocketAddr, q: &[u8]) -> Option<Vec<u8>> {
    let bind = if up.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let s = UdpSocket::bind(bind).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.send_to(q, up).ok()?;
    let mut b = vec![0u8; 4096];
    let (n, from) = s.recv_from(&mut b).ok()?;
    (from == up && n >= 2 && b[..2] == q[..2]).then(|| b[..n].to_vec())
}

/// Serves DNS on `bind` until the socket fails; one thread per query.
pub fn serve(ep: Endpoint, sock: UdpSocket, aliases: AliasTable, store: Store) {
    let up = upstream();
    let cache: Arc<Mutex<Cache>> = Arc::default();
    let (aliases, store, sock) = (Arc::new(aliases), Arc::new(store), Arc::new(sock));
    let mut b = vec![0u8; 1500];
    while let Ok((n, from)) = sock.recv_from(&mut b) {
        let q = b[..n].to_vec();
        let (ep, aliases, store, sock, cache) = (
            ep.clone(),
            aliases.clone(),
            store.clone(),
            sock.clone(),
            cache.clone(),
        );
        thread::spawn(move || {
            let Some((name, qtype)) = parse_question(&q) else {
                return;
            };
            let hit = cache
                .lock()
                .ok()
                .and_then(|c| c.get(&name).filter(|e| e.0.elapsed() < CACHE).map(|e| e.1));
            let ip = match hit {
                Some(ip) => ip,
                None => {
                    let ip = lookup(&ep, &name, &aliases, &store);
                    if let Ok(mut c) = cache.lock() {
                        c.insert(name.clone(), (Instant::now(), ip));
                    }
                    ip
                }
            };
            let answer = match ip {
                // Ours: AAAA answers it; any other type has no records (no IPv4 over the TUN).
                Some(ip) => {
                    let one = [ip.octets()];
                    aaaa_answer(&q, 0, if qtype == AAAA { &one[..] } else { &[] }, TTL)
                }
                None if name.ends_with(".home") => aaaa_answer(&q, 3, &[], TTL),
                None => match up.and_then(|u| forward(u, &q)) {
                    Some(a) => a,
                    None => aaaa_answer(&q, 2, &[], 0),
                },
            };
            let _ = sock.send_to(&answer, from);
        });
    }
}

/// Points systemd-resolved at the server for `~home` and the root list's zones on `dev`.
pub fn setup_resolved(dev: &str, ip: Ipv6Addr, zones: &[String]) -> Result<String, String> {
    let run = |args: &[&str]| {
        std::process::Command::new("resolvectl")
            .args(args)
            .status()
            .map_err(|e| format!("resolvectl: {e}"))
            .and_then(|s| {
                if s.success() {
                    Ok(())
                } else {
                    Err(format!("resolvectl {} failed", args.join(" ")))
                }
            })
    };
    run(&["dns", dev, &ip.to_string()])?;
    let mut doms = vec!["~home".to_string()];
    doms.extend(zones.iter().map(|z| format!("~{z}")));
    let mut args = vec!["domain", dev];
    args.extend(doms.iter().map(String::as_str));
    run(&args)?;
    Ok(doms.join(" "))
}
