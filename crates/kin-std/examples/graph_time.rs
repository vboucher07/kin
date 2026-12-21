//! How close site time (`docs/spec/graph.md` §11) gets: a time source, an optional relay, and a
//! node that estimates its offset to the source again and again.
//!
//! ```text
//! graph_time source --port 4320 [--peer HOST:PORT]
//! graph_time relay  --port 4321 [--peer HOST:PORT]...
//! graph_time sync   --port 4322 --peer HOST:PORT [--source ADDRESS] [--runs 50]
//! ```
//!
//! `sync` prints, over its runs, the offset it measured (site time minus this machine's clock)
//! and the error bound of each estimate. With the source on the same machine as `sync`, the true
//! offset is 0, so the measured offsets are the real errors; route the session through a
//! `relay` on another machine (both `source` and `sync` peer with it, and `sync` is given the
//! source's address with `--source`) to measure them over a network.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use kin_net::graph::catalog::{CatalogWriter, Service};
use kin_net::graph::time;
use kin_net::identity::Address;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphNode, SiteClock, now_stamp};

const T: Duration = Duration::from_secs(30);

fn main() -> io::Result<()> {
    let mut it = std::env::args().skip(1);
    let role = it.next().unwrap_or_default();
    let (mut port, mut peers, mut runs) = (0u16, Vec::<SocketAddr>::new(), 50usize);
    let mut source: Option<Address> = None;
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        match k.as_str() {
            "--port" => port = v.parse().expect("--port"),
            "--peer" => peers.push(v.parse().expect("--peer HOST:PORT")),
            "--runs" => runs = v.parse().expect("--runs"),
            "--source" => source = Some(Address::from_hex(&v).expect("--source ADDRESS")),
            _ => panic!("unknown option {k}"),
        }
    }
    let seed = match role.as_str() {
        "source" => 0x71,
        "relay" => 0x72,
        "sync" => 0x73,
        _ => panic!("first argument: source, relay or sync"),
    };
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = port;
    cfg.peers = peers;
    cfg.driver = DriverOptions {
        threads: 1,
        broadcast: false,
        ..DriverOptions::default()
    };
    let ep = Endpoint::bind(cfg)?;

    match role.as_str() {
        "relay" => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        "source" => {
            let mut buf = [0u8; 256];
            let mut w = CatalogWriter::new(&mut buf);
            w.service(&Service {
                name: time::SERVICE_NAME,
                service_id: 1,
                request_type: time::REQUEST_TYPE,
                reply_type: time::REPLY_TYPE,
            })
            .map_err(|e| io::Error::other(e.to_string()))?;
            let cat = w.finish().map_err(|e| io::Error::other(e.to_string()))?;
            let node = GraphNode::new(&ep, cat.to_vec())?;
            node.serve_time(Duration::ZERO)?;
            let hash = kin_net::graph::catalog::hash(&node.catalog());
            ep.announce_every(
                node.destination(),
                &kin_net::graph::catalog::app_data(&hash),
                Duration::from_secs(1),
            )?;
            eprintln!("source: {}", node.address());
            node.run()
        }
        _ => {
            // Announce something, so a relay (and a firewall) learns of this endpoint.
            let me = ep.add_destination("graph_time.sync")?;
            ep.announce_every(&me, b"", Duration::from_secs(1))?;
            eprintln!("sync: waiting for the source");
            // With the source's address, ask for a path to it (needed behind a relay); without
            // one, take the first graph node heard.
            let source = if let Some(a) = source {
                ep.wait_announce(&a, T)?;
                a
            } else {
                loop {
                    if let Some(a) = ep.announces()?.into_iter().find(|a| {
                        kin_net::graph::catalog::hash_from_app_data(&a.app_data).is_some()
                    }) {
                        break a.address;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            };
            let (mut offs, mut errs) = (Vec::new(), Vec::new());
            for _ in 0..runs {
                let c = SiteClock::sync(&ep, &source, Duration::from_millis(1), T)?;
                offs.push(c.now() - now_stamp());
                errs.push(c.estimate().error_ns as i64);
                std::thread::sleep(Duration::from_millis(100));
            }
            let stats = |v: &mut Vec<i64>| {
                v.sort_unstable();
                let n = v.len();
                (v[0], v[n / 2], v[n - 1])
            };
            let (omin, omed, omax) = stats(&mut offs);
            let (emin, emed, emax) = stats(&mut errs);
            let abs_max = omin.abs().max(omax.abs());
            println!(
                "sync: {runs} estimates; offset min {:.1} µs, median {:.1} µs, max {:.1} µs (largest |offset| {:.1} µs); error bound min {:.1} µs, median {:.1} µs, max {:.1} µs",
                omin as f64 / 1e3,
                omed as f64 / 1e3,
                omax as f64 / 1e3,
                abs_max as f64 / 1e3,
                emin as f64 / 1e3,
                emed as f64 / 1e3,
                emax as f64 / 1e3
            );
            Ok(())
        }
    }
}
