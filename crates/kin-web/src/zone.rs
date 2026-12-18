//! Global names over the network (docs/naming.md): walks a name down its grants, zone by zone,
//! with [`kin_apps::zone::resolve::Walk`] deciding and this module fetching.
//!
//! Each zone is a site: its record (found from the hints in the root list or the parent's
//! grant, the cache, or the DHT) claims the zone's name, and its serving nodes answer
//! `get /.grant/<label>` with the label's [`Proven`] grant (or `not found`). Proven grants are
//! cached in `<config>/grants/` while valid, so a cut-off place keeps resolving names it has
//! seen (§5.7).
//!
//! **Through the boundary** (§5.9): a client first asks the area's [`SERVICE_NAMES`] nodes
//! (usually its boundary, `names on` in the daemon's config), which walk for it, cache, and
//! answer with every grant and the holder's record ([`Bundle`]). The client checks all of it
//! itself; a boundary that is down or answers wrongly is skipped and the zones are asked
//! directly.
//!
//! **Log gossip** (§5.5): every grant carries the zone's signed tree head. The newest head seen
//! of each zone is kept in `<config>/heads/`; a different one must come with a consistency
//! proof (`/.log/consistency/<from>/<to>` from the zone, or through the boundary), so a zone
//! that shows different histories to different people, or to the same person over time, is
//! caught. Both heads are then kept in `<config>/forks/` as evidence and the name refused.

use std::path::PathBuf;
use std::time::Duration;

use kin_apps::web::base32_encode;
use kin_apps::web::names::{Hint, PinCheck, Pins, SiteRecord, Step, order_serving, site_id, step};
use kin_apps::web::proto::{Method, Request, Status};
use kin_apps::zone::bundle::{self, Bundle};
use kin_apps::zone::grant::{Grant, Proven};
use kin_apps::zone::label::{normalize_name, to_ascii_label, to_ascii_name};
use kin_apps::zone::log::{Compare, Hash, TreeHead, compare, settle};
use kin_apps::zone::resolve::{Found, GRANT_PATH, Next, Trust, Walk, display, trust};
use kin_apps::zone::root::RootList;
use kin_net::identity::NameHash;
use kin_std::endpoint::{Connection, Endpoint, Stream};

use crate::Result;
use crate::names::{Resolved, Store, connect_serving, fetch_record, now};

/// The area-local destination that resolves names for the area's clients (§5.9).
pub const SERVICE_NAMES: &str = "kin.names";
/// A zone's consistency proof between two sizes of its log.
pub const CONSISTENCY_PATH: &str = "/.log/consistency/";
/// A zone's log entries from an index (for monitors, `kin zone watch`).
pub const ENTRIES_PATH: &str = "/.log/entries/";
/// Asked of a [`SERVICE_NAMES`] node: `/.resolve/<name>`.
pub const RESOLVE_PATH: &str = "/.resolve/";
/// Asked of a [`SERVICE_NAMES`] node: `/.consistency/<zone>/<from>/<to>`, fetched from the zone.
pub const PROXY_CONSISTENCY_PATH: &str = "/.consistency/";
/// How many renames to follow (`moved` records) before giving up.
const MAX_MOVES: usize = 4;
const BOUNDARY_WAIT: Duration = Duration::from_secs(5);
const BOUNDARIES_TRIED: usize = 2;

impl Store {
    /// The root list the user trusts: `<config>/root.rtl`, checked against its own keyholders.
    pub fn root_list(&self) -> Option<RootList> {
        let b = std::fs::read(self.dir().join("root.rtl")).ok()?;
        RootList::verify_self(&b).ok()
    }

    fn grant_path(&self, name: &str) -> PathBuf {
        self.dir().join("grants").join(to_ascii_name(name))
    }

    fn cached_grant(&self, name: &str) -> Option<Proven> {
        Proven::decode(&std::fs::read(self.grant_path(name)).ok()?).ok()
    }

    fn save_grant(&self, name: &str, p: &Proven) {
        write_in(&self.grant_path(name), &p.encode());
    }

    fn head_path(&self, zone_key: &[u8; 32]) -> PathBuf {
        self.dir().join("heads").join(kin_apps::to_hex(zone_key))
    }

    /// The newest head kept for the zone with this key.
    pub fn kept_head(&self, zone_key: &[u8; 32]) -> Option<TreeHead> {
        let h = TreeHead::decode(&std::fs::read(self.head_path(zone_key)).ok()?).ok()?;
        h.verify(zone_key).then_some(h)
    }

    fn keep_head(&self, zone_key: &[u8; 32], h: &TreeHead) {
        write_in(&self.head_path(zone_key), &h.encode());
    }

    /// Keeps two heads of one zone that no consistency proof joins; returns the file.
    fn save_fork(&self, zone: &str, a: &TreeHead, b: &TreeHead) -> PathBuf {
        let p = self
            .dir()
            .join("forks")
            .join(format!("{}-{}", to_ascii_name(zone), now()));
        let mut v = Vec::new();
        for h in [a, b] {
            let e = h.encode();
            kin_apps::web::wire::put_varint(&mut v, e.len() as u64);
            v.extend_from_slice(&e);
        }
        write_in(&p, &v);
        p
    }

    /// The zones (key in hex) with a kept head, and the evidence files of forks seen.
    pub fn heads(&self) -> (Vec<(String, TreeHead)>, Vec<PathBuf>) {
        let list = |d: &str| -> Vec<PathBuf> {
            let mut v: Vec<PathBuf> = std::fs::read_dir(self.dir().join(d))
                .map(|r| r.flatten().map(|e| e.path()).collect())
                .unwrap_or_default();
            v.sort();
            v
        };
        let heads = list("heads")
            .into_iter()
            .filter_map(|p| {
                let k = p.file_name()?.to_str()?.to_string();
                Some((k, TreeHead::decode(&std::fs::read(&p).ok()?).ok()?))
            })
            .collect();
        (heads, list("forks"))
    }
}

fn write_in(path: &std::path::Path, b: &[u8]) {
    if let Some(d) = path.parent()
        && std::fs::create_dir_all(d).is_ok()
    {
        let _ = std::fs::write(path, b);
    }
}

/// Fetches a site's record and checks that it claims `name` back.
fn claimed_record(
    ep: &Endpoint,
    key: &[u8; 32],
    hints: &[Hint],
    name: &str,
    store: &Store,
) -> Result<SiteRecord> {
    let rec = fetch_record(ep, &site_id(key), hints, store)?;
    check_claim(&rec, name)?;
    Ok(rec)
}

fn check_claim(rec: &SiteRecord, name: &str) -> Result<()> {
    if !rec.domains.iter().any(|d| d == name) {
        return Err(format!(
            "{name}: the holder's site record doesn't claim the name (it claims {:?})",
            rec.domains
        ));
    }
    Ok(())
}

/// One `get` to zone `zone`'s serving nodes: `Ok(None)` for `not found`.
pub fn zone_get(
    ep: &Endpoint,
    zone: &str,
    key: &[u8; 32],
    hints: &[Hint],
    path: &str,
    store: &Store,
) -> Result<Option<Vec<u8>>> {
    let rec = claimed_record(ep, key, hints, zone, store)?;
    let keys = match step(&rec, "") {
        Step::Serve(k) => k,
        _ => {
            return Err(format!(
                "{zone}: the zone's site serves nothing at its own name"
            ));
        }
    };
    let (_, c) = connect_serving(ep, &order_serving(&rec, &keys, now()))
        .map_err(|e| format!("{zone}: {e}"))?;
    let got = crate::web::request(&c, &Request::new(Method::Get, path.to_string()));
    let _ = c.close();
    match got {
        Ok((r, body)) if r.status == Status::Ok => Ok(Some(body)),
        Ok((r, _)) if r.status == Status::NotFound => Ok(None),
        Ok((r, _)) => Err(format!("{zone}: {path}: {}", r.status.name())),
        Err(e) => Err(format!("{zone}: {e}")),
    }
}

/// Sends a request to zone `zone` (a recovery, a cancel or a claim, signed by the sender):
/// `submit <path>` to its serving nodes, which queue it for the registry. Returns the answer.
pub fn zone_submit(
    ep: &Endpoint,
    root: &RootList,
    zone: &str,
    path: &str,
    body: &[u8],
    store: &Store,
) -> Result<String> {
    let (key, hints) = zone_target(ep, root, zone, store)?;
    let rec = claimed_record(ep, &key, &hints, zone, store)?;
    let Step::Serve(keys) = step(&rec, "") else {
        return Err(format!(
            "{zone}: the zone's site serves nothing at its own name"
        ));
    };
    let (_, c) = connect_serving(ep, &order_serving(&rec, &keys, now()))
        .map_err(|e| format!("{zone}: {e}"))?;
    let got = crate::web::submit(&c, path, body);
    let _ = c.close();
    match got {
        Ok((r, b)) if r.status == Status::Ok => Ok(String::from_utf8_lossy(&b).into_owned()),
        Ok((r, _)) => Err(format!(
            "{zone}: {}",
            r.reason.unwrap_or_else(|| r.status.name().to_string())
        )),
        Err(e) => Err(format!("{zone}: {e}")),
    }
}

/// A zone's key and hints: from the root list for a top-level zone, else its grants.
pub fn zone_target(
    ep: &Endpoint,
    root: &RootList,
    zone: &str,
    store: &Store,
) -> Result<([u8; 32], Vec<Hint>)> {
    if let Some(z) = root.zone(zone) {
        return Ok((z.key, z.hints.clone()));
    }
    let f = walk(ep, root, zone, store)?;
    if !f.own.is_empty() {
        return Err(format!("{zone} is not a zone: {} holds it", f.held));
    }
    Ok((f.holder, f.hints))
}

fn hashes(b: &[u8]) -> Option<Vec<Hash>> {
    if !b.len().is_multiple_of(32) || b.len() > 64 * 32 {
        return None;
    }
    Some(
        b.chunks(32)
            .map(|c| c.try_into().expect("32 bytes"))
            .collect(),
    )
}

/// Checks a head seen for `zone` against the one kept (§5.5) and keeps the newer. `proof`
/// fetches a consistency proof between two sizes. A fork is an error; a proof that can't be
/// fetched leaves the kept head as it was (offline is not evidence).
fn check_head(
    store: &Store,
    zone: &str,
    zone_key: &[u8; 32],
    seen: &TreeHead,
    proof: &dyn Fn(u64, u64) -> Option<Vec<Hash>>,
) -> Result<()> {
    let Some(kept) = store.kept_head(zone_key) else {
        store.keep_head(zone_key, seen);
        return Ok(());
    };
    let fork = |a: &TreeHead, b: &TreeHead| {
        let p = store.save_fork(zone, a, b);
        Err(format!(
            "WARNING: zone {zone} has shown two different histories of its log (both signed by \
             its key; evidence in {}). Its grants can't be trusted.",
            p.display()
        ))
    };
    match compare(&kept, seen) {
        Compare::Same => {
            if seen.time > kept.time {
                store.keep_head(zone_key, seen);
            }
            Ok(())
        }
        Compare::Fork => fork(&kept, seen),
        Compare::NeedProof { from, to } => {
            let Some(p) = proof(from, to) else {
                return Ok(());
            };
            match settle(&kept, seen, &p) {
                Some(newer) => {
                    store.keep_head(zone_key, &newer);
                    Ok(())
                }
                None => fork(&kept, seen),
            }
        }
    }
}

fn consistency_path(from: u64, to: u64) -> String {
    format!("{CONSISTENCY_PATH}{from}/{to}")
}

/// Asks zone `zone` (key, hints) for `label`'s grant: the cache while current, else its serving
/// nodes, checking the head that comes with it. `Ok(None)`: the zone has no grant for it.
fn ask(
    ep: &Endpoint,
    zone: &str,
    key: &[u8; 32],
    hints: &[Hint],
    label: &str,
    store: &Store,
) -> Result<Option<Proven>> {
    let name = format!("{label}.{zone}");
    if let Some(p) = store.cached_grant(&name)
        && let Ok(g) = p.verify(zone, key, label)
        && g.current(now())
    {
        return Ok(Some(p));
    }
    let Some(body) = zone_get(
        ep,
        zone,
        key,
        hints,
        &format!("{GRANT_PATH}{}", to_ascii_label(label)),
        store,
    )?
    else {
        return Ok(None);
    };
    let p = Proven::decode(&body).map_err(|e| format!("{name}: {e}"))?;
    if p.verify(zone, key, label).is_ok() {
        let fetch = |a: u64, b: u64| {
            zone_get(ep, zone, key, hints, &consistency_path(a, b), store)
                .ok()
                .flatten()
                .and_then(|b| hashes(&b))
        };
        check_head(store, zone, key, &p.head, &fetch)?;
        store.save_grant(&name, &p);
    }
    Ok(Some(p))
}

/// Walks `name` (normalised) down its grants, asking each zone; returns the holder and every
/// step asked (for a boundary's [`Bundle`]).
pub fn walk_steps(
    ep: &Endpoint,
    root: &RootList,
    name: &str,
    store: &Store,
) -> Result<(Found, Vec<bundle::Step>)> {
    let pins = Pins::parse(&std::fs::read_to_string(&store.pins).unwrap_or_default());
    let mut w = Walk::new(root, name).map_err(|e| e.to_string())?;
    let mut next = w.next();
    let mut steps = Vec::new();
    loop {
        match next {
            Next::Found(f) => return Ok((f, steps)),
            Next::Ask {
                zone,
                zone_key,
                hints,
                label,
            } => {
                let answer = ask(ep, &zone, &zone_key, &hints, &label, store)?;
                let pinned = pins.get(&format!("{label}.{zone}")).map(|p| p.0);
                next = w
                    .feed(answer.as_ref(), now(), pinned)
                    .map_err(|e| e.to_string())?;
                steps.push(bundle::Step {
                    zone,
                    label,
                    proven: answer.map(|p| p.encode()),
                });
            }
        }
    }
}

/// Walks `name` (normalised) down its grants to the key that holds it.
pub fn walk(ep: &Endpoint, root: &RootList, name: &str, store: &Store) -> Result<Found> {
    walk_steps(ep, root, name, store).map(|(f, _)| f)
}

/// The area's [`SERVICE_NAMES`] nodes, nearest first.
fn boundaries(ep: &Endpoint) -> Vec<kin_net::identity::Address> {
    let want = NameHash::of(SERVICE_NAMES);
    let Ok(s) = ep.status() else {
        return Vec::new();
    };
    let mut r: Vec<_> = s
        .routes
        .into_iter()
        .filter(|r| r.name_hash == want)
        .collect();
    r.sort_by_key(|r| (r.cost, r.hops));
    r.into_iter()
        .take(BOUNDARIES_TRIED)
        .map(|r| r.address)
        .collect()
}

fn get(c: &Connection, path: String) -> Result<Vec<u8>> {
    match crate::web::request(c, &Request::new(Method::Get, path)) {
        Ok((r, body)) if r.status == Status::Ok => Ok(body),
        Ok((r, _)) => Err(r.reason.unwrap_or_else(|| r.status.name().to_string())),
        Err(e) => Err(e.to_string()),
    }
}

/// Resolves through one boundary connection: its bundle, checked step by step as if each zone
/// had answered, its heads checked (proofs through the same boundary), the record checked.
fn through(
    c: &Connection,
    root: &RootList,
    name: &str,
    store: &Store,
) -> Result<(Found, SiteRecord)> {
    let body = get(c, format!("{RESOLVE_PATH}{}", to_ascii_name(name)))?;
    let b = Bundle::decode(&body).ok_or("a malformed answer")?;
    let pins = Pins::parse(&std::fs::read_to_string(&store.pins).unwrap_or_default());
    let mut w = Walk::new(root, name).map_err(|e| e.to_string())?;
    let mut next = w.next();
    let mut steps = b.steps.iter();
    let found = loop {
        match next {
            Next::Found(f) => break f,
            Next::Ask {
                zone,
                zone_key,
                label,
                ..
            } => {
                let s = steps
                    .next()
                    .filter(|s| s.zone == zone && s.label == label)
                    .ok_or("its steps don't follow the grants")?;
                let p = match &s.proven {
                    Some(b) => Some(Proven::decode(b).map_err(|e| e.to_string())?),
                    None => None,
                };
                let pinned = pins.get(&format!("{label}.{zone}")).map(|p| p.0);
                next = w
                    .feed(p.as_ref(), now(), pinned)
                    .map_err(|e| e.to_string())?;
                if let Some(p) = p {
                    let fetch = |a: u64, b: u64| {
                        get(
                            c,
                            format!("{PROXY_CONSISTENCY_PATH}{}/{a}/{b}", to_ascii_name(&zone)),
                        )
                        .ok()
                        .and_then(|b| hashes(&b))
                    };
                    check_head(store, &zone, &zone_key, &p.head, &fetch)?;
                    store.save_grant(&format!("{label}.{zone}"), &p);
                }
            }
        }
    };
    if steps.next().is_some() {
        return Err("more steps than the grants need".into());
    }
    let rec = SiteRecord::decode(b.record.as_deref().ok_or("no site record")?)
        .map_err(|e| e.to_string())?;
    rec.check(&site_id(&found.holder), now())
        .map_err(|e| e.to_string())?;
    check_claim(&rec, &found.held)?;
    Ok((found, rec))
}

/// Who holds `name` and their record: through the area's boundary, else zone by zone. A
/// boundary's answer that fails a check is reported and skipped, never used.
fn holder(
    ep: &Endpoint,
    root: &RootList,
    name: &str,
    store: &Store,
) -> Result<(Found, SiteRecord, Vec<String>)> {
    let mut notes = Vec::new();
    if std::env::var_os("KIN_NAMES_DIRECT").is_none() {
        for b in boundaries(ep) {
            let Ok(c) = ep.connect(&b, BOUNDARY_WAIT) else {
                continue;
            };
            let got = through(&c, root, name, store);
            let _ = c.close();
            match got {
                Ok((f, r)) => return Ok((f, r, notes)),
                // A fork is evidence whoever relayed it: never retried around.
                Err(e) if e.starts_with("WARNING") => return Err(e),
                Err(e) => notes.push(format!(
                    "the area's name service {} gave no usable answer ({e}); asked the zones",
                    base32_encode(&b.0[..])
                )),
            }
        }
    }
    let f = walk(ep, root, name, store)?;
    let rec = claimed_record(ep, &f.holder, &f.hints, &f.held, store)?;
    Ok((f, rec, notes))
}

/// A pinned name that looks like `name` without being it (§5.3: same skeleton, label by label).
fn look_alike(pins: &Pins, name: &str) -> Option<String> {
    use kin_apps::zone::label::skeleton;
    let sk = |n: &str| n.split('.').map(skeleton).collect::<Vec<_>>();
    let want = sk(name);
    pins.entries
        .iter()
        .map(|e| &e.0)
        .find(|p| *p != name && sk(p) == want)
        .cloned()
}

/// Resolves a global name for `service` (§4.3): the grants, the holder's record and its claim,
/// the pin, then the holder's own labels (the service's label first, then the name itself).
/// A record that says the site moved (§5.2) is followed to its new name, with a notice.
pub fn resolve(
    ep: &Endpoint,
    root: &RootList,
    name: &str,
    service: &str,
    store: &Store,
) -> Result<Resolved> {
    let mut name = name.to_string();
    let mut moves: Vec<String> = Vec::new();
    loop {
        let (f, rec, notes) = holder(ep, root, &name, store)?;
        if let Some(to) = &rec.moved_to
            && f.own.is_empty()
        {
            if moves.len() >= MAX_MOVES || moves.contains(to) || *to == name {
                return Err(format!("{name}: its moves go round in a loop ({moves:?})"));
            }
            moves.push(name.clone());
            name = normalize_name(to).map_err(|e| format!("moved to {to:?}: {e}"))?;
            continue;
        }
        let mut how = display(&f);
        if let Some(d) = &rec.display {
            how = format!("{d} · {how}");
        }
        for n in f.notes.iter().chain(&notes) {
            how.push_str(&format!("; {n}"));
        }
        if !moves.is_empty() {
            how.push_str(&format!(
                "; NOTICE: {} moved to {}",
                moves.join(", then "),
                f.held
            ));
        }
        return finish(ep, &name, service, store, f, rec, how);
    }
}

fn finish(
    ep: &Endpoint,
    name: &str,
    service: &str,
    store: &Store,
    f: Found,
    rec: SiteRecord,
    mut how: String,
) -> Result<Resolved> {
    let mut pins = Pins::parse(&std::fs::read_to_string(&store.pins).unwrap_or_default());
    let pinned = pins.get(&f.held).map(|p| p.0);
    let last: Option<&Grant> = f.chain.last();
    let t = trust(pinned, &f.holder, last);
    // A site that rotated its own key (rotated_from) is a handover too.
    let t = match (t, pins.check(&f.held, &rec)) {
        (Trust::Different, PinCheck::Rotated) => Trust::Follow,
        (t, _) => t,
    };
    match t {
        Trust::Same => {}
        Trust::New | Trust::Follow | Trust::Recovered => {
            if t == Trust::New
                && let Some(like) = look_alike(&pins, &f.held)
            {
                how.push_str(&format!("; WARNING: looks like {like}, which you've used before, but is a different name"));
            }
            if t == Trust::Recovered {
                how.push_str("; NOTICE: the name was moved to a new key by its recovery key");
            }
            pins.set(&f.held, rec.id(), now());
            if let Some(d) = store.pins.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            std::fs::write(&store.pins, pins.to_text())
                .map_err(|e| format!("{}: {e}", store.pins.display()))?;
        }
        Trust::Different => {
            return Err(format!(
                "WARNING: {} is now held by a different key ({}) than the one you pinned, and the \
                 old holder didn't hand it over. If you expect this, remove the line for {} from {}.",
                f.held,
                base32_encode(&rec.id()),
                f.held,
                store.pins.display()
            ));
        }
    }
    let site = rec.id();
    // `call.<own>` before `<own>`, so a site can serve one service from other nodes.
    let with_service = if f.own.is_empty() {
        service.to_string()
    } else {
        format!("{service}.{}", f.own)
    };
    let tries = if service.is_empty() {
        vec![f.own.clone()]
    } else {
        vec![with_service, f.own.clone()]
    };
    for labels in tries {
        match step(&rec, &labels) {
            Step::Serve(keys) => {
                let serving = order_serving(&rec, &keys, now());
                if serving.is_empty() {
                    return Err(format!("{name}: no serving node is currently valid"));
                }
                return Ok(Resolved::Site { site, serving, how });
            }
            Step::Delegate(..) => {
                // Delegations below a held name are the existing site-record walk.
                return crate::names::resolve_from(ep, name, rec, labels, how, store);
            }
            Step::NotFound => {}
        }
    }
    Err(format!("{name}: {} has no label {:?}", f.held, f.own))
}

/// Serves [`SERVICE_NAMES`] on `ep` for the area (a boundary, `names on`): resolves for clients
/// with its own cache of grants and records, and fetches consistency proofs for them, until the
/// endpoint closes.
pub fn serve(ep: Endpoint, store: Store, announce_every: Duration) -> std::io::Result<()> {
    let dest = ep.add_destination(SERVICE_NAMES)?;
    ep.announce_every(&dest, b"", announce_every)?;
    let store = std::sync::Arc::new(store);
    loop {
        let c = ep.accept()?;
        let (ep, store) = (ep.clone(), store.clone());
        std::thread::spawn(move || {
            while let Ok(mut s) = c.accept_stream() {
                let (ep, store) = (ep.clone(), store.clone());
                std::thread::spawn(move || answer(&ep, &store, &mut s));
            }
        });
    }
}

fn answer(ep: &Endpoint, store: &Store, s: &mut Stream) {
    use crate::web::respond;
    let Some(req) = crate::web::read_request(s) else {
        return;
    };
    let Some(root) = store.root_list() else {
        return respond(s, Status::Error, Some("no root list installed".into()), &[]);
    };
    let path = req.path.split('?').next().unwrap_or("").to_string();
    if let Some(n) = path.strip_prefix(RESOLVE_PATH) {
        let name = match normalize_name(n) {
            Ok(n) => n,
            Err(e) => return respond(s, Status::BadRequest, Some(e.to_string()), &[]),
        };
        let got = walk_steps(ep, &root, &name, store).and_then(|(f, steps)| {
            let rec = fetch_record(ep, &site_id(&f.holder), &f.hints, store)?;
            let bytes = store
                .cached_bytes(&rec.id())
                .ok_or("the holder's record wasn't cached")?;
            Ok(Bundle {
                steps,
                record: Some(bytes),
            })
        });
        return match got {
            Ok(b) => respond(s, Status::Ok, None, &b.encode()),
            Err(e) => respond(s, Status::NotFound, Some(e), &[]),
        };
    }
    if let Some(rest) = path.strip_prefix(PROXY_CONSISTENCY_PATH) {
        let parts: Vec<&str> = rest.split('/').collect();
        let [zone, from, to] = parts.as_slice() else {
            return respond(s, Status::BadRequest, None, &[]);
        };
        let (Ok(zone), Ok(from), Ok(to)) = (normalize_name(zone), from.parse(), to.parse()) else {
            return respond(s, Status::BadRequest, None, &[]);
        };
        let got = zone_target(ep, &root, &zone, store).and_then(|(key, hints)| {
            zone_get(ep, &zone, &key, &hints, &consistency_path(from, to), store)
        });
        return match got {
            Ok(Some(b)) => respond(s, Status::Ok, None, &b),
            Ok(None) => respond(s, Status::NotFound, None, &[]),
            Err(e) => respond(s, Status::Error, Some(e), &[]),
        };
    }
    respond(s, Status::NotFound, None, &[]);
}
