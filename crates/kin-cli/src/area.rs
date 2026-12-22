//! Areas and the DHT on the command line:
//!
//! - `kin area new KEYFILE`: a new area key (a 32-byte seed, mode 0600, like an identity);
//!   prints the area ID. The key stays on one machine; boundaries get certificates.
//! - `kin area cert KEYFILE NODEKEY [--days N] [--out FILE]`: a certificate that makes the node
//!   with public key NODEKEY (`kin id show`) a boundary of the area, for `N` days (default 365),
//!   written as hex to FILE (default `area.cert`), for the node's `area-cert` line.
//! - `kin area pq KEYFILE NODEKEY... [--days N] [--out FILE]`: the area's post-quantum
//!   certificate: a pq-area record, signed with the area key's
//!   Ed25519 and ML-DSA-65 keys, listing the boundaries (1–32), for `N` days (default 365),
//!   written as hex to FILE (default `area.pq`), for each listed boundary's `area-pq` line.
//!   Issue it again when the boundaries change.
//! - `kin area show [CERTFILE]`: what a certificate (or a post-quantum one) says; without one,
//!   the daemon's area, area routes and DHT node.
//! - `kin dht status`: the daemon's DHT node. `kin dht lookup ADDRESS [--wait SECS]`: looks a
//!   destination up in the DHT now and waits (default 6 s) for it to appear as a remote path.
//! - `kin dht get-site SITE-ID [--out FILE]`: a site record from the DHT (kin.web N7), checked
//!   and printed (or written to FILE). `kin dht put-site RECORD`: publishes a record (≤ 1 KiB)
//!   once (`kin serve-web --site` keeps doing it); `kin dht unpublish-site SITE-ID` (a node
//!   running a DHT node). Through the daemon's DHT node if it runs one, else the area's DHT
//!   gateway (`kin.dht`, served by boundaries).

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kin_net::area::{AreaCert, AreaId, CERT_LEN};
use kin_net::identity::{Identity, PublicKey};
use kin_std::endpoint::{AreaSetup, AreaStatus, NodeStatus};
use kin_std::iface::NetConfig;
use kin_std::iface::netkey::NetKey;

use crate::{Opts, Result, hex, human_rate, parse_addr};

/// Default certificate lifetime (one year).
const DEFAULT_DAYS: u64 = 365;

pub(crate) fn run(o: &Opts, args: &[&str]) -> Result<()> {
    match args {
        ["new", file] => new_key(Path::new(file)),
        ["cert", key, node, rest @ ..] => cert(Path::new(key), node, rest),
        ["pq", key, rest @ ..] => pq_cert(Path::new(key), rest),
        ["show", file] => show_cert(Path::new(file)),
        ["show"] => show_node(o),
        _ => Err(
            "usage: kin area new KEYFILE | area cert KEYFILE NODEKEY [--days N] [--out FILE] | \
                  area pq KEYFILE NODEKEY... [--days N] [--out FILE] | area show [CERTFILE]"
                .into(),
        ),
    }
}

pub(crate) fn dht(o: &Opts, args: &[&str]) -> Result<()> {
    match args {
        ["status"] => {
            let s = daemon_status(o)?;
            print_dht(&s.area);
            Ok(())
        }
        ["lookup", addr, rest @ ..] => lookup(o, addr, rest),
        ["get-site", site, rest @ ..] => get_site(o, site, rest),
        ["put-site", file] => put_site(o, Path::new(file)),
        ["unpublish-site", site] => {
            let ep = daemon_endpoint(o)?;
            kin_web::sitedht::unpublish(&ep, &site_arg(site)?)?;
            println!("unpublished (stored copies expire within the record lifetime)");
            Ok(())
        }
        _ => Err(
            "usage: kin dht status | dht lookup ADDRESS [--wait SECS] | dht get-site SITE-ID \
                  [--out FILE] | dht put-site RECORD | dht unpublish-site SITE-ID"
                .into(),
        ),
    }
}

/// The config file's area and DHT directives, with files relative to its directory.
pub(crate) fn setup(c: &NetConfig, dir: &Path) -> Result<AreaSetup> {
    let rel = |p: &Path| {
        if p.is_relative() {
            dir.join(p)
        } else {
            p.to_path_buf()
        }
    };
    let cert = c
        .area_cert
        .as_deref()
        .map(|p| load_cert(&rel(p)))
        .transpose()?;
    let dht_key = match c.dht_key.as_deref() {
        Some(p) => {
            let p = rel(p);
            Some(
                *NetKey::load(&p)
                    .map_err(|e| format!("dht-key: {e}"))?
                    .bytes(),
            )
        }
        None => None,
    };
    let pq_area = c
        .area_pq
        .as_deref()
        .map(|p| load_pq_area(&rel(p)))
        .transpose()?;
    Ok({
        let mut cfg = AreaSetup::default();
        cfg.pq_area = pq_area;
        cfg.pq_records = c.pq_records;
        cfg.cert = cert;
        cfg.hint = c.area_hint;
        cfg.direct_links = c.direct_links;
        cfg.dht = c.dht;
        cfg.dht_key = dht_key;
        cfg.global = c.global.clone();
        cfg.site_check = Some(kin_web::sitedht::check);
        cfg
    })
}

/// Reads a certificate file (hex, as `kin area cert` writes it).
pub(crate) fn load_cert(p: &Path) -> Result<AreaCert> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let b = unhex(text.trim()).ok_or_else(|| format!("{}: not hex", p.display()))?;
    if b.len() != CERT_LEN {
        return Err(format!(
            "{}: a certificate is {} bytes, this is {}",
            p.display(),
            CERT_LEN,
            b.len()
        ));
    }
    let c = AreaCert::parse(&b).ok_or_else(|| format!("{}: malformed certificate", p.display()))?;
    if !c.verify() {
        return Err(format!(
            "{}: the area key's signature doesn't match",
            p.display()
        ));
    }
    Ok(c)
}

/// Reads a post-quantum area certificate (hex, as `kin area pq` writes it); the node checks
/// it when it starts.
pub(crate) fn load_pq_area(p: &Path) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let b = unhex(text.trim()).ok_or_else(|| format!("{}: not hex", p.display()))?;
    kin_net::pqrec::parse_area(&b).map_err(|e| {
        format!(
            "{}: not a post-quantum area certificate ({e:?})",
            p.display()
        )
    })?;
    Ok(b)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn pq_cert(key: &Path, rest: &[&str]) -> Result<()> {
    let (mut days, mut out) = (DEFAULT_DAYS, "area.pq".to_string());
    let mut nodes = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match *a {
            "--days" => {
                days = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|d| (1..=36_500).contains(d))
                    .ok_or("--days: 1-36500")?;
            }
            "--out" => out = it.next().ok_or("--out needs a file")?.to_string(),
            n => nodes.push(PublicKey(unhex(n).and_then(|b| b.try_into().ok()).ok_or(
                "NODEKEY: a boundary's public key, 64 hex digits (kin id show)",
            )?)),
        }
    }
    if nodes
        .iter()
        .enumerate()
        .any(|(i, n)| nodes[..i].contains(n))
    {
        return Err("area pq: a boundary listed twice".into());
    }
    if nodes.is_empty() || nodes.len() > kin_net::pqrec::MAX_BOUNDARIES {
        return Err(format!(
            "area pq: list 1-{} boundary keys",
            kin_net::pqrec::MAX_BOUNDARIES
        ));
    }
    if !key.exists() {
        return Err(format!("{}: no area key (kin area new)", key.display()));
    }
    let seed = kin_std::identity_file::load_or_create(key)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    let area = Identity::from_seed(&seed);
    let now = unix_now();
    let rec = kin_net::pqrec::build_area(&area, &nodes, now, now + days * 86_400)
        .ok_or("area pq: no boundaries")?;
    let out = Path::new(&out);
    if out.exists() {
        return Err(format!("{} exists; not overwriting", out.display()));
    }
    std::fs::write(out, format!("{}\n", hex(&rec)))
        .map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "post-quantum certificate {} ({} B) for {} boundaries",
        out.display(),
        rec.len(),
        nodes.len()
    );
    println!(
        "area ID     {}, area hash {}, expires in {days} days",
        hex(&AreaId::of(&area.public_key()).0),
        hex(&kin_net::pqrec::area_hash_of(&area))
    );
    println!(
        "on each of those nodes: `area-pq {}` next to its `area-cert`",
        out.display()
    );
    Ok(())
}

fn show_pq_area(b: &[u8]) -> Result<()> {
    use kin_net::pqrec::{pq_area_key, verify_area};
    let a = kin_net::pqrec::parse_area(b).map_err(|e| format!("{e:?}"))?;
    let now = unix_now();
    // Signatures only (expiry is printed below): checked as of its issue time.
    let valid = verify_area(&pq_area_key(&a.area_hash()), b, a.issued).is_some();
    println!("post-quantum area certificate, {} B", b.len());
    println!("area ID     {}", hex(&AreaId::of(&a.area_key).0));
    println!("area key    {}", hex(&a.area_key.0));
    println!("area hash   {}", hex(&a.area_hash()));
    for k in &a.boundaries {
        println!("boundary    {}", hex(&k.0));
    }
    let left = a.expires as i64 - now as i64;
    let sig = if valid {
        "Ed25519 and ML-DSA-65 signatures valid"
    } else {
        "a signature is INVALID"
    };
    if left > 0 {
        println!("expires     in {} days ({sig})", left / 86_400);
    } else {
        println!("expires     EXPIRED {} days ago ({sig})", -left / 86_400);
    }
    Ok(())
}

fn new_key(p: &Path) -> Result<()> {
    if p.exists() {
        return Err(format!(
            "{} exists; not overwriting an area key",
            p.display()
        ));
    }
    let seed =
        kin_std::identity_file::load_or_create(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let pk = Identity::from_seed(&seed).public_key();
    println!(
        "area key    {} (keep it on this machine; boundaries get certificates)",
        p.display()
    );
    println!("public key  {}", hex(&pk.0));
    println!("area ID     {}", hex(&AreaId::of(&pk).0));
    println!(
        "next: kin area cert {} <node public key> on each boundary's key (kin id show)",
        p.display()
    );
    Ok(())
}

fn cert(key: &Path, node: &str, rest: &[&str]) -> Result<()> {
    let (mut days, mut out) = (DEFAULT_DAYS, "area.cert".to_string());
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match *a {
            "--days" => {
                days = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|d| (1..=36_500).contains(d))
                    .ok_or("--days: 1-36500")?;
            }
            "--out" => out = it.next().ok_or("--out needs a file")?.to_string(),
            _ => return Err(format!("area cert: unexpected {a:?}")),
        }
    }
    if !key.exists() {
        return Err(format!("{}: no area key (kin area new)", key.display()));
    }
    let seed = kin_std::identity_file::load_or_create(key)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    let area = Identity::from_seed(&seed);
    let node: [u8; 32] = unhex(node)
        .and_then(|b| b.try_into().ok())
        .ok_or("NODEKEY: the node's public key, 64 hex digits (kin id show)")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = u32::try_from(now + days * 86_400).unwrap_or(u32::MAX);
    let c = AreaCert::issue(&area, &PublicKey(node), expires);
    let out = Path::new(&out);
    if out.exists() {
        return Err(format!("{} exists; not overwriting", out.display()));
    }
    std::fs::write(out, format!("{}\n", hex(&c.to_bytes())))
        .map_err(|e| format!("{}: {e}", out.display()))?;
    println!("certificate {} for node {}", out.display(), hex(&node));
    println!(
        "area ID     {}, expires in {days} days",
        hex(&c.area_id().0)
    );
    println!(
        "on that node: `area-cert {}` in its config, an area=backbone interface, and area=NAME on the area's",
        out.display()
    );
    Ok(())
}

fn show_cert(p: &Path) -> Result<()> {
    if let Ok(b) = load_pq_area(p) {
        return show_pq_area(&b);
    }
    let c = load_cert(p)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!("area ID     {}", hex(&c.area_id().0));
    println!("area key    {}", hex(&c.area_key.0));
    println!("boundary    {}", hex(&c.boundary.0));
    let left = i64::from(c.expires) - now as i64;
    if left > 0 {
        println!("expires     in {} days (signature valid)", left / 86_400);
    } else {
        println!(
            "expires     EXPIRED {} days ago (signature valid)",
            -left / 86_400
        );
    }
    Ok(())
}

fn daemon_status(o: &Opts) -> Result<NodeStatus> {
    let Some(ep) = crate::daemon::connect(o)? else {
        return Err("no daemon answers (kin daemon, or --socket)".into());
    };
    ep.status().map_err(|e| format!("status: {e}"))
}

fn show_node(o: &Opts) -> Result<()> {
    let s = daemon_status(o)?;
    print_area(&s, true);
    Ok(())
}

fn lookup(o: &Opts, addr: &str, rest: &[&str]) -> Result<()> {
    if let Some(a) = rest.first() {
        return Err(format!("dht lookup: unexpected {a:?}"));
    }
    // `--wait` is the global option (default 6 s).
    let wait = Duration::from_secs(o.wait.max(1));
    let to = parse_addr(addr)?;
    let Some(ep) = crate::daemon::connect(o)? else {
        return Err("no daemon answers (kin daemon, or --socket)".into());
    };
    let t0 = Instant::now();
    ep.lookup_destination(&to)
        .map_err(|e| format!("lookup: {e}"))?;
    loop {
        let s = ep.status().map_err(|e| format!("status: {e}"))?;
        if let Some(r) = s.routes.iter().find(|r| r.address == to) {
            println!(
                "found {} in {} ms: {} hop{}, cost {}, rate {}",
                to,
                t0.elapsed().as_millis(),
                r.hops,
                if r.hops == 1 { "" } else { "s" },
                r.cost,
                if r.rate == u64::MAX {
                    "-".into()
                } else {
                    human_rate(r.rate)
                }
            );
            return Ok(());
        }
        if t0.elapsed() >= wait {
            let miss = s.area.dht.map_or(0, |d| d.stats.not_found);
            return Err(format!(
                "{to}: not found within {} s ({miss} lookups have missed so far)",
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn daemon_endpoint(o: &Opts) -> Result<kin_std::endpoint::Endpoint> {
    match crate::daemon::connect(o)? {
        Some(ep) => Ok(ep),
        None => crate::client(o),
    }
}

pub(crate) fn site_arg(s: &str) -> Result<[u8; 32]> {
    kin_apps::web::base32_decode::<32>(s.trim_end_matches('/'))
        .ok_or_else(|| format!("{s:?}: a site ID is 52 base32 characters (kin site new)"))
}

fn get_site(o: &Opts, site: &str, rest: &[&str]) -> Result<()> {
    let out = match rest {
        [] => None,
        ["--out", f] => Some(*f),
        _ => return Err("dht get-site: SITE-ID [--out FILE]".into()),
    };
    let id = site_arg(site)?;
    let ep = daemon_endpoint(o)?;
    let t0 = Instant::now();
    let Some(b) = kin_web::sitedht::get(&ep, &id)? else {
        return Err(format!("{site}: the DHT has no record for this site"));
    };
    let r = kin_apps::web::names::SiteRecord::decode(&b).map_err(|e| format!("{site}: {e}"))?;
    r.check(&id, kin_web::names::now())
        .map_err(|e| format!("{site}: {e}"))?;
    println!(
        "found in {} ms: version {}, {} bytes, {} serving node{}",
        t0.elapsed().as_millis(),
        r.version,
        b.len(),
        r.serving.len(),
        if r.serving.len() == 1 { "" } else { "s" }
    );
    if let Some(f) = out {
        std::fs::write(f, &b).map_err(|e| format!("{f}: {e}"))?;
        println!("written to {f}");
    }
    Ok(())
}

fn put_site(o: &Opts, file: &Path) -> Result<()> {
    let b = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let r = kin_apps::web::names::SiteRecord::decode(&b)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let id = r.id();
    let ep = daemon_endpoint(o)?;
    let how = kin_web::sitedht::put(&ep, &id, &b)?;
    println!(
        "site {} version {}: {how}",
        kin_apps::web::base32_encode(&id),
        r.version
    );
    Ok(())
}

/// The area lines of `kin status` and `kin area show`: nothing on a node with no areas
/// unless `always`.
pub(crate) fn print_area(s: &NodeStatus, always: bool) {
    let a = &s.area;
    let any = a.area.is_some() || a.boundary || a.iface_areas.iter().any(|&x| x != 0);
    if !any && !always {
        return;
    }
    println!("\narea");
    match (a.area, a.boundary) {
        (Some(id), true) => println!("  {} (this node is a boundary)", hex(&id.0)),
        (Some(id), false) => println!("  {} (learnt from a boundary's announce)", hex(&id.0)),
        (None, _) if !any => println!("  none: no area= interfaces (one flat network)"),
        (None, _) => println!("  not known yet (no boundary heard)"),
    }
    if !a.routes.is_empty() {
        println!("  area routes ({}):", a.routes.len());
        let mut routes = a.routes.clone();
        routes.sort_by_key(|r| (r.cost, r.area.0));
        for r in &routes {
            let hint = r.hint.map_or_else(String::new, |h| format!(", hint {h}"));
            println!(
                "    {} boundary {}… {} hop{} (iface {}), cost {}, rate {}, {:.0} s ago{hint}",
                hex(&r.area.0),
                &hex(&r.boundary.0)[..16],
                r.hops,
                if r.hops == 1 { " " } else { "s" },
                r.iface,
                r.cost,
                human_rate(r.rate),
                r.age.as_secs_f64()
            );
        }
    }
    print_dht(a);
}

fn print_dht(a: &AreaStatus) {
    let Some(d) = &a.dht else {
        println!("  DHT: not running here (a boundary, or `dht on`, runs one)");
        return;
    };
    let t = &d.stats;
    println!(
        "  DHT node {}: {} contacts, {} records, {} lookups running",
        hex(&d.id),
        d.contacts,
        d.records,
        d.lookups_running
    );
    println!(
        "    lookups {} (found {}, missed {}); answered from cache {}, miss-cached {}, rate-limited {}",
        t.lookups, t.found, t.not_found, t.cache_hits, t.miss_cached, t.limited
    );
    println!(
        "    locators published {}, unpublished {}; envelopes in {}, out {}, unsent {}, bad MAC {}",
        t.published, t.unpublished, t.envelopes_in, t.envelopes_out, t.envelopes_unsent, t.bad_mac
    );
}

/// The area column of an interface line in `kin status`.
pub(crate) fn iface_area(n: u8) -> String {
    match n {
        0 => String::new(),
        kin_net::node::AREA_BACKBONE => ", backbone".into(),
        k => format!(", area {k}"),
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
