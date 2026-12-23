//! `kin tun`: IPv6 over Kin TUN interface on Linux.
//!
//! ```text
//! kin tun [--dev kin0] [--mtu 1377] [--idle 120] [--no-setup] [--no-dns] [--dns-port 53]
//! kin tun addr [ADDRESS]
//! ```
//!
//! DNS on the TUN: see `tun_dns.rs`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kin_net::identity::{Address, NameHash};
use kin_std::tun::{
    DEFAULT_IDLE, DEFAULT_MTU, MAX_MTU, MIN_MTU, SERVICE_IP, TunConfig, TunDevice,
    ipv6_for_address, run_tun_bridge,
};

use crate::{
    Opts, REANNOUNCE, Result, bound_on, endpoint, load_identity, parse_addr, print_identity,
    print_interfaces,
};

const TUN_USAGE: &str = "usage:
  kin tun [--dev NAME] [--mtu N] [--idle SECS] [--no-setup] [--no-dns] [--dns-port N]
          [--no-offload]
  kin tun addr [ADDRESS]";

pub(crate) fn run(o: &Opts, args: &[&str]) -> Result<()> {
    if let Some((&"addr", rest)) = args.split_first() {
        return match rest {
            [] => {
                let id = load_identity(o)?;
                // With `address-v2` the `kin.ip` address also hashes the post-quantum ID.
                let pq = o.address_v2.then(|| id.pq_id());
                let addr =
                    Address::derive_any(&id.public_key(), pq.as_ref(), &NameHash::of(SERVICE_IP));
                println!("{}", ipv6_for_address(&addr));
                Ok(())
            }
            [hex_addr] => {
                let addr = parse_addr(hex_addr)?;
                println!("{}", ipv6_for_address(&addr));
                Ok(())
            }
            _ => Err(TUN_USAGE.into()),
        };
    }

    let mut dev = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        ""
    } else {
        "kin0"
    };
    let mut mtu = DEFAULT_MTU;
    let mut idle = DEFAULT_IDLE;
    let mut setup = true;
    let mut dns = true;
    let mut dns_port: u16 = 53;
    let mut offload = true;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--dev" if i + 1 < args.len() => {
                dev = args[i + 1];
                i += 2;
            }
            "--mtu" if i + 1 < args.len() => {
                mtu = args[i + 1]
                    .parse()
                    .map_err(|_| format!("bad --mtu {:?} ({MIN_MTU}..={MAX_MTU})", args[i + 1]))?;
                if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
                    return Err(format!("--mtu must be between {MIN_MTU} and {MAX_MTU}"));
                }
                i += 2;
            }
            "--idle" if i + 1 < args.len() => {
                let secs: u64 = args[i + 1]
                    .parse()
                    .map_err(|_| format!("bad --idle {:?}", args[i + 1]))?;
                idle = Duration::from_secs(secs.max(1));
                i += 2;
            }
            "--no-dns" => {
                dns = false;
                i += 1;
            }
            "--no-offload" => {
                offload = false;
                i += 1;
            }
            "--dns-port" if i + 1 < args.len() => {
                dns_port = args[i + 1]
                    .parse()
                    .map_err(|_| format!("bad --dns-port {:?}", args[i + 1]))?;
                i += 2;
            }
            "--no-setup" => {
                setup = false;
                i += 1;
            }
            other => return Err(format!("unknown tun option {other:?}\n{TUN_USAGE}")),
        }
    }

    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4));
    let ep = endpoint(o, threads)?;
    let self_ip = ipv6_for_address(&ep.address_of(SERVICE_IP));

    let tun = if offload {
        TunDevice::open_offload(dev)
    } else {
        TunDevice::open(dev)
    }
    .map_err(|e| format!("open TUN {dev:?}: {e}"))?;
    let actual_name = tun.name().to_string();
    if setup {
        tun.configure(self_ip, mtu)
            .map_err(|e| format!("configure TUN {actual_name}: {e}"))?;
    }
    println!(
        "tun {actual_name} {self_ip}/8 mtu {mtu}{} on {} ({SERVICE_IP} {})",
        if tun.offload() { " offload" } else { "" },
        bound_on(&ep),
        ep.address_of(SERVICE_IP)
    );
    print_identity(o, &ep);
    print_interfaces(ep.interfaces());

    if dns {
        start_dns(&ep, &actual_name, self_ip, dns_port, setup);
    }
    let mut cfg = TunConfig::default();
    cfg.mtu = mtu;
    cfg.idle = idle;
    cfg.connect_timeout = Duration::from_secs(15);
    cfg.reannounce = REANNOUNCE;
    let stop = Arc::new(AtomicBool::new(false));
    run_tun_bridge(ep, tun, cfg, stop).map_err(|e| format!("tun {actual_name}: {e}"))
}

/// Starts DNS on the TUN's address (needs the address configured: with `--no-setup`, once it is).
fn start_dns(
    ep: &kin_std::endpoint::Endpoint,
    dev: &str,
    ip: std::net::Ipv6Addr,
    port: u16,
    setup: bool,
) {
    let sock = match std::net::UdpSocket::bind((ip, port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dns: can't listen on [{ip}]:{port}: {e} (try --dns-port, or --no-dns)");
            return;
        }
    };
    let store = crate::site::store();
    let aliases = crate::forward::load_aliases(None).unwrap_or_default();
    let Some(store) = store else {
        eprintln!("dns: no config dir; not serving names");
        return;
    };
    let zones: Vec<String> = store
        .root_list()
        .map(|r| r.zones.iter().map(|z| z.name.clone()).collect())
        .unwrap_or_default();
    if setup && port == 53 {
        match crate::tun_dns::setup_resolved(dev, ip, &zones) {
            Ok(d) => println!("dns: [{ip}]:53 answers {d} on {dev}"),
            Err(e) => println!(
                "dns: [{ip}]:53 (not set as {dev}'s resolver: {e}; point the system at it for .home and the root list's zones)"
            ),
        }
    } else {
        println!("dns: [{ip}]:{port}");
    }
    let ep = ep.clone();
    std::thread::spawn(move || crate::tun_dns::serve(ep, sock, aliases, store));
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_net::identity::Address;

    #[test]
    fn addr_hex_maps_to_fd00_ipv6() {
        let hex = "0102030405060708090a0b0c0d0e0f10";
        let addr = Address::from_hex(hex).unwrap();
        let ip = ipv6_for_address(&addr);
        assert_eq!(ip.to_string(), "fd01:203:405:607:809:a0b:c0d:e0f");
    }
}
