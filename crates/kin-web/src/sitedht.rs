//! Site records in the DHT.
//!
//! A site record of at most 1 KiB is stored in the boundaries' DHT under
//! `BLAKE2s("kin/site" ‖ site ID)[0..16]`, so a site ID is found from any area.
//!
//! - [`check`] is the DHT nodes' [`kin_net::dht::record::SiteCheck`]: the record decodes, is
//!   signed by its site key, is stored under its own site ID's key and isn't expired; its
//!   version orders replicas.
//! - Most nodes run no DHT node. A node that does (a boundary, or `dht on`) serves the **DHT
//!   gateway** [`SERVICE_DHT`] to its area ([`serve_gateway`]); [`get`] and [`put`] use the
//!   node's own DHT node if it has one, else the nearest gateways heard in the area.
//!
//! The gateway protocol: one reliable message per request, one per answer, on a session to the
//! gateway's `kin.dht` destination (an area-local destination; the backbone refuses it).
//!
//! ```text
//! request   [op u8][site ID 32][record]     op 1 = get (no record), 2 = put
//!           [op u8][address 16][0 × 16][record]   op 3 = put a pq-dest record
//! answer    [status u8][record]             status: see [`status`]
//! ```
//!
//! Op 3: a node with version-2 addresses and no DHT node puts the
//! post-quantum records of its global destinations ([`put_pq_dests`]); the gateway checks and
//! publishes them like site records, held while put again within [`PUT_TTL`].
//!
//! A gateway keeps republishing a put record while the publisher repeats the put at least every
//! [`PUT_TTL`] (publishers repeat every [`PUT_REFRESH`]); unpublished after that, the stored
//! copies expire within the DHT record lifetime. It holds at most [`MAX_HELD`] sites.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::web::names::SiteRecord;
use kin_net::dht::DhtId;
use kin_net::dht::record::site_key;
use kin_net::identity::NameHash;
use kin_std::endpoint::{Connection, Endpoint, Message, MessageOpts};

use crate::Result;

/// The gateway's application name.
pub const SERVICE_DHT: &str = "kin.dht";
/// The largest site record the DHT stores.
pub const MAX_DHT_RECORD: usize = 1024;
/// A put record is unpublished when not put again for this long.
pub const PUT_TTL: Duration = Duration::from_secs(3600);
/// How often a publisher repeats its put.
pub const PUT_REFRESH: Duration = Duration::from_secs(20 * 60);
/// Sites one gateway publishes for others, at most.
pub const MAX_HELD: usize = 256;
/// Sessions one gateway serves at once.
const MAX_SESSIONS: usize = 32;
/// A DHT lookup takes this long at most.
const LOOKUP_WAIT: Duration = Duration::from_secs(8);
/// A gateway session ends after this long idle.
const IDLE: Duration = Duration::from_secs(15);
/// Gateways tried per call.
const GATEWAYS_TRIED: usize = 3;

/// Request ops.
pub mod op {
    /// Look up the signed record for a site ID.
    pub const GET: u8 = 1;
    /// Publish a signed site record through the gateway.
    pub const PUT: u8 = 2;
    /// Publish a post-quantum destination record for a version 2 address.
    pub const PUT_PQ_DEST: u8 = 3;
}

/// Answer statuses.
pub mod status {
    /// Found (get: the record follows), or done (put).
    pub const OK: u8 = 0;
    /// get: the DHT has no record for the site.
    pub const NOT_FOUND: u8 = 1;
    /// put: the record doesn't verify for that site, or is over 1 KiB.
    pub const INVALID: u8 = 2;
    /// The gateway can't (no DHT node now, lookup timed out).
    pub const UNAVAILABLE: u8 = 3;
    /// put: the gateway holds [`super::MAX_HELD`] sites already.
    pub const FULL: u8 = 4;
    /// A request this gateway doesn't know.
    pub const UNKNOWN_OP: u8 = 5;
}

/// The DHT's site-record check (`Verifier::site`), for `AreaSetup::site_check`.
pub fn check(key: &DhtId, record: &[u8], unix_now: u64) -> Option<u64> {
    if record.len() > MAX_DHT_RECORD {
        return None;
    }
    let r = SiteRecord::decode(record).ok()?;
    let id = r.id();
    if site_key(&id) != *key || r.check(&id, unix_now).is_err() {
        return None;
    }
    Some(r.version)
}

/// Looks site `site`'s record up in the DHT: through this node's DHT node, else through the
/// area's gateways. `Ok(None)`: the DHT has none.
pub fn get(ep: &Endpoint, site: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    match ep.find_site(site, LOOKUP_WAIT) {
        Ok(r) => return Ok(r),
        Err(e) if e.kind() != io::ErrorKind::Unsupported => {
            return Err(format!("DHT lookup: {e}"));
        }
        Err(_) => {}
    }
    let (s, rec) = ask_gateways(ep, op::GET, site, &[])?;
    match s {
        status::OK => Ok(Some(rec)),
        status::NOT_FOUND => Ok(None),
        s => Err(format!("DHT gateway: {}", status_name(s))),
    }
}

/// Publishes site `site`'s record in the DHT: through this node's DHT node (republished until
/// [`unpublish`]), else through the area's gateways (republished while this is repeated at
/// least every [`PUT_TTL`]). Returns how it went out.
pub fn put(ep: &Endpoint, site: &[u8; 32], record: &[u8]) -> Result<String> {
    if record.len() > MAX_DHT_RECORD {
        return Err(format!(
            "the record is {} bytes; the DHT holds at most {MAX_DHT_RECORD}",
            record.len()
        ));
    }
    match ep.publish_site(site, record) {
        Ok(()) => return Ok("published by this node's DHT node".into()),
        Err(e) if e.kind() != io::ErrorKind::Unsupported => return Err(format!("DHT: {e}")),
        Err(_) => {}
    }
    match ask_gateways(ep, op::PUT, site, record)? {
        (status::OK, _) => Ok("published through the area's DHT gateway".into()),
        (s, _) => Err(format!("DHT gateway: {}", status_name(s))),
    }
}

/// Stops publishing site `site` from this node's DHT node. (Through a gateway, a publisher
/// just stops putting: the gateway drops the site after [`PUT_TTL`]. Records are public, so a
/// gateway can't tell their publisher from anyone else asking to unpublish.)
pub fn unpublish(ep: &Endpoint, site: &[u8; 32]) -> Result<()> {
    let s = ep.status().map_err(|e| format!("status: {e}"))?;
    if s.area.dht.is_none() {
        return Err(format!(
            "this node runs no DHT node; a gateway drops the site {} min after the last put",
            PUT_TTL.as_secs() / 60
        ));
    }
    ep.unpublish_site(site).map_err(|e| format!("DHT: {e}"))
}

fn status_name(s: u8) -> &'static str {
    match s {
        status::NOT_FOUND => "not found",
        status::INVALID => "the record doesn't verify (for that site or address), or is too big",
        status::UNAVAILABLE => "unavailable (no DHT node there, or the lookup timed out)",
        status::FULL => "full (it publishes too many sites for others)",
        status::UNKNOWN_OP => "doesn't know the request",
        _ => "an unknown answer",
    }
}

/// The gateways heard in our area, nearest first.
fn gateways(ep: &Endpoint) -> Result<Vec<kin_net::identity::Address>> {
    let want = NameHash::of(SERVICE_DHT);
    let s = ep.status().map_err(|e| format!("status: {e}"))?;
    let mut g: Vec<_> = s
        .routes
        .into_iter()
        .filter(|r| r.name_hash == want)
        .collect();
    g.sort_by_key(|r| (r.cost, r.hops));
    Ok(g.into_iter().map(|r| r.address).collect())
}

/// Sends one request to the nearest gateways until one answers; returns (status, record).
fn ask_gateways(ep: &Endpoint, op: u8, site: &[u8; 32], record: &[u8]) -> Result<(u8, Vec<u8>)> {
    let gw = gateways(ep)?;
    if gw.is_empty() {
        return Err(
            "no DHT here: this node runs no DHT node and no DHT gateway (a boundary) was heard \
             in its area"
                .into(),
        );
    }
    let mut req = Vec::with_capacity(33 + record.len());
    req.push(op);
    req.extend_from_slice(site);
    req.extend_from_slice(record);
    let mut last = String::new();
    for a in gw.into_iter().take(GATEWAYS_TRIED) {
        match ask(ep, &a, &req) {
            Ok((status::UNAVAILABLE, _)) => last = format!("gateway {a}: unavailable"),
            Ok(r) => return Ok(r),
            Err(e) => last = format!("gateway {a}: {e}"),
        }
    }
    Err(last)
}

fn ask(ep: &Endpoint, gw: &kin_net::identity::Address, req: &[u8]) -> io::Result<(u8, Vec<u8>)> {
    let c = ep.connect(gw, Duration::from_secs(5))?;
    let r = (|| {
        c.send_message(req, MessageOpts::default())?;
        loop {
            match c.recv_message_timeout(LOOKUP_WAIT + Duration::from_secs(4))? {
                Message::Data { data, .. } => {
                    let (s, rec) = data.split_first().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "empty answer")
                    })?;
                    return Ok((*s, rec.to_vec()));
                }
                _ => continue,
            }
        }
    })();
    let _ = c.close();
    r
}

/// What a gateway publishes for others: (op, site ID or address) → last put.
type Held = Arc<Mutex<HashMap<(u8, [u8; 32]), Instant>>>;

/// How long a pq-dest record put through a gateway is valid (it is put again every
/// [`PUT_REFRESH`]).
pub const PQ_DEST_LIFETIME: Duration = Duration::from_secs(2 * 86_400);

/// Puts the pq-dest records of `ep`'s global destinations through
/// the area's DHT gateways; `ep` is a node's own endpoint without a DHT node (a boundary
/// publishes its own). Returns how many went out; none without `address-v2` or an area.
pub fn put_pq_dests(ep: &Endpoint) -> Result<usize> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let recs = ep
        .pq_dest_records(now, now + PQ_DEST_LIFETIME.as_secs())
        .map_err(|e| format!("pq-dest records: {e}"))?;
    let mut n = 0;
    for (addr, rec) in recs {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&addr.0);
        match ask_gateways(ep, op::PUT_PQ_DEST, &key, &rec)? {
            (status::OK, _) => n += 1,
            (s, _) => return Err(format!("DHT gateway: {}", status_name(s))),
        }
    }
    Ok(n)
}

/// Serves the DHT gateway on `ep` (whose node must run a DHT node) until the endpoint closes:
/// adds and announces [`SERVICE_DHT`] (area-local), answers requests, and unpublishes sites
/// not put again within [`PUT_TTL`].
pub fn serve_gateway(ep: Endpoint, announce_every: Duration) -> io::Result<()> {
    serve_gateway_with(ep.clone(), ep, announce_every)
}

/// [`serve_gateway`] with the sessions on `ep` and the DHT calls on `dht`: a daemon serves
/// the gateway as its own client and passes its own endpoint as `dht` (pq-dest records are
/// published only through a node's own endpoint).
pub fn serve_gateway_with(ep: Endpoint, dht: Endpoint, announce_every: Duration) -> io::Result<()> {
    let dest = ep.add_destination(SERVICE_DHT)?;
    ep.announce_every(&dest, b"", announce_every)?;
    let held: Held = Arc::default();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The reaper.
    {
        let (ep, held) = (dht.clone(), held.clone());
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(60));
                let old: Vec<(u8, [u8; 32])> = {
                    let mut h = held.lock().unwrap_or_else(|e| e.into_inner());
                    let old: Vec<_> = h
                        .iter()
                        .filter(|(_, t)| t.elapsed() >= PUT_TTL)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in &old {
                        h.remove(k);
                    }
                    old
                };
                for (op, k) in old {
                    let r = if op == op::PUT_PQ_DEST {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&k[..16]);
                        ep.unpublish_pq_dest(&kin_net::identity::Address(a))
                    } else {
                        ep.unpublish_site(&k)
                    };
                    if r.is_err() {
                        return;
                    }
                }
            }
        });
    }
    loop {
        let c = ep.accept()?;
        if active.load(std::sync::atomic::Ordering::Relaxed) >= MAX_SESSIONS {
            let _ = c.close();
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (ep, held, active) = (dht.clone(), held.clone(), active.clone());
        thread::spawn(move || {
            serve_session(&ep, &c, &held);
            let _ = c.close();
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
}

fn serve_session(ep: &Endpoint, c: &Connection, held: &Held) {
    while let Ok(m) = c.recv_message_timeout(IDLE) {
        let Message::Data { data, .. } = m else {
            continue;
        };
        let ans = answer(ep, &data, held);
        if c.send_message(&ans, MessageOpts::default()).is_err() {
            return;
        }
    }
}

/// One gateway request → its answer.
pub fn answer(
    ep: &Endpoint,
    req: &[u8],
    held: &Mutex<HashMap<(u8, [u8; 32]), Instant>>,
) -> Vec<u8> {
    let Some((&op, rest)) = req.split_first() else {
        return vec![status::UNKNOWN_OP];
    };
    let Some(site) = rest.get(..32).and_then(|s| <[u8; 32]>::try_from(s).ok()) else {
        return vec![status::UNKNOWN_OP];
    };
    let record = &rest[32..];
    match op {
        op::GET => match ep.find_site(&site, LOOKUP_WAIT) {
            Ok(Some(r)) => {
                let mut a = vec![status::OK];
                a.extend_from_slice(&r);
                a
            }
            Ok(None) => vec![status::NOT_FOUND],
            Err(_) => vec![status::UNAVAILABLE],
        },
        op::PUT => {
            let mut h = held.lock().unwrap_or_else(|e| e.into_inner());
            if h.len() >= MAX_HELD && !h.contains_key(&(op, site)) {
                return vec![status::FULL];
            }
            match ep.publish_site(&site, record) {
                Ok(()) => {
                    h.insert((op, site), Instant::now());
                    vec![status::OK]
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => vec![status::INVALID],
                Err(_) => vec![status::UNAVAILABLE],
            }
        }
        op::PUT_PQ_DEST => {
            let mut h = held.lock().unwrap_or_else(|e| e.into_inner());
            if h.len() >= MAX_HELD && !h.contains_key(&(op, site)) {
                return vec![status::FULL];
            }
            // The record must be for the address the request names (checked before
            // publishing, so a mismatched put can't touch another address's record).
            let names = kin_net::pqrec::parse_dest(record)
                .is_ok_and(|d| d.address().0[..] == site[..16] && site[16..] == [0; 16]);
            if !names {
                return vec![status::INVALID];
            }
            match ep.publish_pq_dest(record) {
                Ok(_) => {
                    h.insert((op, site), Instant::now());
                    vec![status::OK]
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => vec![status::INVALID],
                Err(_) => vec![status::UNAVAILABLE],
            }
        }
        _ => vec![status::UNKNOWN_OP],
    }
}
