//! `kin daemon`, `kin status` and how the other commands find the daemon.
//!
//! `kin daemon [--system] [--socket PATH] [--socket-mode OCTAL]` binds the interfaces with the
//! identity (the global options) and serves [`kin_std::daemon`] on `PATH`:
//!
//! - **per user** (default): `$XDG_RUNTIME_DIR/kin/daemon.sock`, else
//!   `/run/user/$UID/kin/daemon.sock`, mode 0600;
//! - **`--system`**, the machine's router (`contrib/kin.service`):
//!   `/run/kin/daemon.sock`, mode 0660, group `kin` when it exists; identity
//!   `/var/lib/kin/identity` and interfaces from `/etc/kin/daemon.conf` (when it
//!   exists) unless `--identity` / `--config` say otherwise. Relaying is on unless the config
//!   says `relay off`.
//!
//! The network commands (`listen`, `send`, `msg`, `ping`, `peers`, …) use a daemon when there
//! is one: `--socket PATH` names it (and fails if it isn't there); otherwise they try the
//! user's socket, then the system one, and quietly bind the UDP port themselves if nothing
//! answers. `--no-daemon` always binds directly. Through a daemon, `--identity`, `--port`,
//! `--threads` and the GSO options are the daemon's; `--peer`s are added to it.
//!
//! `kin status [--interval SECS]` asks the daemon for its interfaces, path table and relayed
//! sessions, twice `SECS` apart (default 1; 0 = once, no rates), and prints them with rates.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kin_net::identity::NameHash;
use kin_std::daemon::{Daemon, DaemonConfig, client_socket_paths, default_socket_path};
use kin_std::endpoint::{Endpoint, NodeStatus};

use crate::{Opts, Result, SERVICES, bind_endpoint, hex, human_rate};

/// `kin daemon`: serves until killed.
pub(crate) fn run(o: &Opts, args: &[&str]) -> Result<()> {
    let mailbox = if args.is_empty() {
        None
    } else {
        Some(crate::mailbox::Service::new(args)?)
    };
    if o.pairable {
        crate::pairing::before_daemon(o)?;
    }
    let mut cfg = if o.system {
        DaemonConfig::system()
    } else {
        DaemonConfig::new(
            default_socket_path().ok_or("no socket path: set --socket or XDG_RUNTIME_DIR")?,
        )
    };
    if let Some(p) = &o.socket {
        cfg.socket = p.clone();
    }
    if let Some(m) = o.socket_mode {
        cfg.mode = m;
    }
    let path = cfg.socket.clone();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4));
    let ep = bind_endpoint(o, threads)?;
    let on = crate::bound_on(&ep);
    let pk = ep.public_key();
    let ifaces = ep.interfaces().to_vec();
    let relay = ifaces.iter().any(|i| i.relay);
    let own = ep.clone();
    let d = Daemon::start(ep, cfg).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(mailbox) = mailbox {
        mailbox.start(Endpoint::connect_daemon(&path).map_err(crate::io_err)?)?;
    }
    println!(
        "{}daemon on {} ({on}, public key {}, relay {})",
        if o.system { "system " } else { "" },
        path.display(),
        hex(&pk.0),
        if relay { "on" } else { "off" }
    );
    if let Some(p) = &o.identity {
        eprintln!("  identity {}", p.display());
    }
    crate::print_interfaces(&ifaces);
    if let Some(town) = &o.emergency {
        start_emergency(&path, town.clone());
    }
    if o.names {
        start_names(&path);
    }
    if o.area.runs_dht() {
        start_gateway(&path, own);
    } else if o.address_v2 {
        start_pq_publisher(own);
    }
    d.wait().map_err(|e| format!("daemon: {e}"))
}

/// A node running a DHT node serves its area the DHT gateway (`kin.dht`, kin.web N7): a client
/// of the daemon, like any app.
fn start_gateway(path: &Path, own: Endpoint) {
    let path = path.to_path_buf();
    std::thread::spawn(move || {
        let r = Endpoint::connect_daemon(&path)
            .and_then(|ep| kin_web::sitedht::serve_gateway_with(ep, own, crate::REANNOUNCE));
        if let Err(e) = r {
            eprintln!("kin: DHT gateway stopped: {e}");
        }
    });
    println!(
        "  DHT gateway {} for this area",
        kin_web::sitedht::SERVICE_DHT
    );
}

/// `emergency <TOWN>`: tells the area which town answers calls for help.
fn start_emergency(path: &Path, town: String) {
    let path = path.to_path_buf();
    println!(
        "  {} for this area: {town}",
        kin_web::emergency::SERVICE_EMERGENCY
    );
    std::thread::spawn(move || {
        let r = Endpoint::connect_daemon(&path)
            .and_then(|ep| kin_web::emergency::serve(ep, town, crate::REANNOUNCE));
        if let Err(e) = r {
            eprintln!("kin: emergency service stopped: {e}");
        }
    });
}

/// `names on`: resolves global names for the area, with this user's root list and cache.
fn start_names(path: &Path) {
    let path = path.to_path_buf();
    let Some(store) = crate::site::store() else {
        eprintln!("kin: names on: no config dir (set HOME); not serving names");
        return;
    };
    if store.root_list().is_none() {
        eprintln!(
            "kin: names on: no root list installed (kin zone install-root); clients get errors until one is"
        );
    }
    println!("  {} for this area", kin_web::zone::SERVICE_NAMES);
    std::thread::spawn(move || {
        let r = Endpoint::connect_daemon(&path)
            .and_then(|ep| kin_web::zone::serve(ep, store, crate::REANNOUNCE));
        if let Err(e) = r {
            eprintln!("kin: name service stopped: {e}");
        }
    });
}

/// A node with version-2 addresses and no DHT node puts the post-quantum records of its global
/// destinations through its area's DHT gateway: soon after start
/// (the area announce and the gateway are heard by then), then every
/// [`kin_web::sitedht::PUT_REFRESH`]. A boundary publishes its own.
fn start_pq_publisher(own: Endpoint) {
    std::thread::spawn(move || {
        let mut wait = Duration::from_secs(30);
        loop {
            std::thread::sleep(wait);
            wait = match kin_web::sitedht::put_pq_dests(&own) {
                Ok(_) => kin_web::sitedht::PUT_REFRESH,
                // No gateway or area yet: again soon.
                Err(_) => Duration::from_secs(60),
            };
        }
    });
}

/// The daemon endpoint to use, if any (see the module docs).
pub(crate) fn connect(o: &Opts) -> Result<Option<Endpoint>> {
    Ok(connect_at(o)?.map(|(ep, _)| ep))
}

/// [`connect`], also returning the socket path.
fn connect_at(o: &Opts) -> Result<Option<(Endpoint, PathBuf)>> {
    if o.no_daemon {
        return Ok(None);
    }
    let (ep, path) = if let Some(p) = &o.socket {
        let ep = Endpoint::connect_daemon(p).map_err(|e| format!("daemon {}: {e}", p.display()))?;
        (ep, p.clone())
    } else {
        // A stale socket, or one we may not use: try the next.
        let found = client_socket_paths()
            .into_iter()
            .filter(|p| p.exists())
            .find_map(|p| Endpoint::connect_daemon(&p).ok().map(|ep| (ep, p)));
        match found {
            Some(x) => x,
            None => return Ok(None),
        }
    };
    for p in &o.peers {
        ep.add_peer(*p).map_err(|e| format!("daemon: {e}"))?;
    }
    eprintln!(
        "kin: through the daemon at {} (UDP port {}; --no-daemon to bind directly)",
        path.display(),
        ep.local_addr().port()
    );
    Ok(Some((ep, path)))
}

/// `kin status [--interval SECS]`.
pub(crate) fn status(o: &Opts, args: &[&str]) -> Result<()> {
    let mut interval = Duration::from_secs(1);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--interval" => {
                let v = it.next().ok_or("--interval needs a value")?;
                interval = Duration::from_secs_f64(
                    v.parse::<f64>()
                        .ok()
                        .filter(|s| s.is_finite() && *s >= 0.0)
                        .ok_or("bad --interval")?,
                );
            }
            _ => return Err(format!("status: unexpected {a:?}")),
        }
    }
    let Some((ep, path)) = connect_at(o)? else {
        return Err(
            "no daemon answers (tried the user's and the system socket; start one with \
             `kin daemon` or `systemctl start kin`, or name it with --socket)"
                .into(),
        );
    };
    let first = ep.status().map_err(|e| format!("status: {e}"))?;
    let (s, before) = if interval.is_zero() {
        (first, None)
    } else {
        std::thread::sleep(interval);
        (
            ep.status().map_err(|e| format!("status: {e}"))?,
            Some(first),
        )
    };
    print_status(&path, &ep, &s, before.as_ref(), interval);
    Ok(())
}

fn print_status(
    path: &Path,
    ep: &Endpoint,
    s: &NodeStatus,
    before: Option<&NodeStatus>,
    interval: Duration,
) {
    let pk = ep.public_key();
    println!("daemon      {}", path.display());
    println!("public key  {}", hex(&pk.0));
    println!("relay       {}", if s.relay { "on" } else { "off" });
    let st = &s.stats;
    println!(
        "sessions    {} own; relaying {} ({} labels)",
        st.sessions,
        s.relayed.iter().filter(|r| r.pair.is_some()).count() / 2
            + s.relayed.iter().filter(|r| r.pair.is_none()).count(),
        s.relayed.len()
    );
    println!(
        "counters    {} relayed packets, {} relay drops, {} refused; {} announces and {} \
         path requests relayed, {} answered",
        st.node.packets_relayed,
        st.node.relay_dropped,
        st.node.relay_refused,
        st.node.announces_relayed,
        st.node.requests_relayed,
        st.node.requests_answered
    );
    println!(
        "repairs     {} re-routes sent, {} done, {} accepted; {} new peer addresses, {} moved to",
        st.node.reroutes_sent,
        st.node.reroutes_done,
        st.node.reroutes_accepted,
        st.node.path_candidates,
        st.node.paths_validated
    );

    println!("\ninterfaces");
    if s.interfaces.is_empty() {
        println!("  (none reported)");
    }
    for (k, i) in s.interfaces.iter().enumerate() {
        let local = i.local.map_or_else(|| "-".into(), |a| a.to_string());
        let relay = if !i.relay {
            "relay off".to_string()
        } else if i.relay_share >= 100 {
            "relay on".to_string()
        } else {
            format!(
                "relay {}% ({})",
                i.relay_share,
                match i.relay_policy {
                    kin_net::node::RelayPolicy::Cap => "cap",
                    kin_net::node::RelayPolicy::Share => "share",
                }
            )
        };
        let mut mtu = if i.mtu == u16::MAX {
            String::new()
        } else {
            format!(", mtu {}", i.mtu)
        };
        if i.keyed {
            mtu.push_str(", network key");
        }
        if i.arq {
            mtu.push_str(", hop recovery");
        }
        println!(
            "  {k:>2} {:<10} {} {local:<21} {} bit/s, cost {}, {relay}{mtu}{}",
            i.name,
            i.kind,
            human_rate(i.rate),
            i.cost,
            crate::area::iface_area(i.area)
        );
    }
    crate::area::print_area(s, false);

    println!("\npaths ({})", s.routes.len());
    let mut routes = s.routes.clone();
    routes.sort_by_key(|r| (r.hops, r.cost, r.address));
    let names: HashMap<NameHash, &str> = SERVICES.iter().map(|n| (NameHash::of(n), *n)).collect();
    for r in &routes {
        let name = names
            .get(&r.name_hash)
            .map_or_else(|| format!("#{}", hex(&r.name_hash.0)), |n| (*n).to_string());
        let via = r.next_hop.map_or_else(|| "?".into(), |a| a.to_string());
        let rate = if r.rate == u64::MAX {
            "-".into()
        } else {
            human_rate(r.rate)
        };
        println!(
            "  {} {name:<11} {} hop{} via {via} (iface {}), cost {}, rate {rate}, {:.0} s ago",
            r.address,
            r.hops,
            if r.hops == 1 { " " } else { "s" },
            r.iface,
            r.cost,
            r.age.as_secs_f64()
        );
    }

    println!("\nrelayed sessions");
    if s.relayed.is_empty() {
        println!("  (none)");
    }
    let old: HashMap<[u8; 4], u64> = before
        .map(|b| b.relayed.iter().map(|r| (r.label, r.bytes)).collect())
        .unwrap_or_default();
    // One line per direction, the two directions of a session next to each other.
    let mut dirs = s.relayed.clone();
    dirs.sort_by_key(|r| r.label.min(r.pair.unwrap_or(r.label)));
    for r in &dirs {
        let to = r.next_hop.map_or_else(|| "?".into(), |a| a.to_string());
        let rate = match old.get(&r.label) {
            Some(b) if !interval.is_zero() => {
                let bps = (r.bytes.saturating_sub(*b) as f64 * 8.0 / interval.as_secs_f64()) as u64;
                format!("{} bit/s", human_rate(bps))
            }
            _ => "-".into(),
        };
        let reserved = if r.reserved > 0 {
            format!(", reserved {} bit/s", human_rate(r.reserved))
        } else {
            String::new()
        };
        println!(
            "  {} → {to} (iface {}): {rate}, {} total, idle {:.1} s{reserved}{}",
            hex(&r.label),
            r.iface,
            human_bytes(r.bytes),
            r.idle.as_secs_f64(),
            if r.pair.is_none() { ", handshake" } else { "" }
        );
    }
}

fn human_bytes(b: u64) -> String {
    for (div, suffix) in [(1u64 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")] {
        if b >= div {
            return format!("{:.1} {suffix}", b as f64 / div as f64);
        }
    }
    format!("{b} B")
}
