//! Calling for help (docs/naming.md §4.4): the one lookup that depends on where you are.
//!
//! A node configured with `emergency <TOWN NAME>` (usually a boundary) serves the area-local
//! destination [`SERVICE_EMERGENCY`]: any message on a session to it is answered with the town's
//! name. A phone asks the nearest one heard, then resolves the town's `emergency` service
//! through the grants like any name, and remembers the town; with no answer from the area
//! (the boundary is down, but a relay is up) it tries the towns it remembers, newest first,
//! from their cached grants and records.

use std::io;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kin_apps::zone::root::RootList;
use kin_net::identity::NameHash;
use kin_std::endpoint::{Endpoint, Message, MessageOpts};

use crate::Result;
use crate::names::{Resolved, Store};

/// The area-local destination that says which town answers calls for help here.
pub const SERVICE_EMERGENCY: &str = "kin.emergency";
/// The service a town's site serves calls for help with (naming.md §4.1).
pub const SERVICE: &str = "emergency";
const WAIT: Duration = Duration::from_secs(5);
const TRIED: usize = 3;

/// Serves [`SERVICE_EMERGENCY`] for `town` on `ep` until the endpoint closes.
pub fn serve(ep: Endpoint, town: String, announce_every: Duration) -> io::Result<()> {
    let dest = ep.add_destination(SERVICE_EMERGENCY)?;
    ep.announce_every(&dest, b"", announce_every)?;
    loop {
        let c = ep.accept()?;
        let town = town.clone();
        thread::spawn(move || {
            if let Ok(Message::Data { .. }) = c.recv_message_timeout(WAIT) {
                let _ = c.send_message(town.as_bytes(), MessageOpts::default());
            }
            thread::sleep(Duration::from_millis(200));
            let _ = c.close();
        });
    }
}

/// The towns the area's [`SERVICE_EMERGENCY`] nodes name, nearest first.
pub fn towns_here(ep: &Endpoint) -> Vec<String> {
    let want = NameHash::of(SERVICE_EMERGENCY);
    let Ok(s) = ep.status() else {
        return Vec::new();
    };
    let mut r: Vec<_> = s
        .routes
        .into_iter()
        .filter(|r| r.name_hash == want)
        .collect();
    r.sort_by_key(|r| (r.cost, r.hops));
    let mut out = Vec::new();
    for route in r.into_iter().take(TRIED) {
        let Ok(c) = ep.connect(&route.address, WAIT) else {
            continue;
        };
        let got = c
            .send_message(b"?", MessageOpts::default())
            .and_then(|()| c.recv_message_timeout(WAIT));
        let _ = c.close();
        if let Ok(Message::Data { data, .. }) = got
            && let Ok(t) = kin_apps::zone::label::normalize_name(&String::from_utf8_lossy(&data))
            && !out.contains(&t)
        {
            out.push(t);
        }
    }
    out
}

fn remembered(store: &Store) -> Vec<(String, u64)> {
    let t = std::fs::read_to_string(store.dir().join("emergency")).unwrap_or_default();
    let mut v: Vec<(String, u64)> = t
        .lines()
        .filter_map(|l| {
            let (n, ts) = l.split_once(' ')?;
            Some((n.to_string(), ts.trim().parse().ok()?))
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.1));
    v
}

fn remember(store: &Store, town: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut v = remembered(store);
    v.retain(|e| e.0 != town);
    v.insert(0, (town.to_string(), now));
    v.truncate(32);
    let text: String = v.iter().map(|(n, t)| format!("{n} {t}\n")).collect();
    let _ = std::fs::create_dir_all(store.dir());
    let _ = std::fs::write(store.dir().join("emergency"), text);
}

/// Finds who answers calls for help here: the town the area names, else a remembered town.
/// Returns the town, whether the area named it, and its emergency service.
pub fn find(ep: &Endpoint, root: &RootList, store: &Store) -> Result<(String, bool, Resolved)> {
    let mut last =
        "no node in this area says which town answers calls for help, and none is remembered"
            .to_string();
    for town in towns_here(ep) {
        match crate::zone::resolve(ep, root, &town, SERVICE, store) {
            Ok(r) => {
                remember(store, &town);
                return Ok((town, true, r));
            }
            Err(e) => last = format!("{town}: {e}"),
        }
    }
    for (town, _) in remembered(store) {
        match crate::zone::resolve(ep, root, &town, SERVICE, store) {
            Ok(r) => return Ok((town, false, r)),
            Err(e) => last = format!("{town}: {e}"),
        }
    }
    Err(last)
}
