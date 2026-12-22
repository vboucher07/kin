//! How old a topic's values are when they arrive: from the publisher's stamp (when it took
//! the value) to this subscriber, in the publisher's site time (`docs/spec/graph.md` §11).
//!
//! ```text
//! graph_latency --node ADDRESS --topic NAME [--time-source ADDRESS] [--values N]
//!               [--config FILE] [--peer HOST:PORT]...
//! ```
//!
//! It syncs a [`SiteClock`] to the time source (by default the node itself, which then serves
//! `kin/time`), subscribes, and prints the age of each value's stamp on arrival: site time now
//! minus the stamp. The clock's error bound is printed with it; an age smaller than that is
//! within the measurement's error. `--config` takes a `kin` config file for its interfaces (a
//! board on a serial port, for one).

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use kin_net::graph::catalog::{Catalog, Delivery};
use kin_net::identity::Address;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, SiteClock};
use kin_std::iface::NetConfig;

const T: Duration = Duration::from_secs(30);

fn main() -> io::Result<()> {
    let mut it = std::env::args().skip(1);
    let (mut node, mut source, mut topic, mut n) = (None, None, None, 200usize);
    let (mut config, mut peers) = (None, Vec::<SocketAddr>::new());
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        let addr = |v: &str| Address::from_hex(v).expect("an address: 32 hex digits");
        match k.as_str() {
            "--node" => node = Some(addr(&v)),
            "--time-source" => source = Some(addr(&v)),
            "--topic" => topic = Some(v),
            "--values" => n = v.parse().expect("--values N"),
            "--config" => config = Some(v),
            "--peer" => peers.push(v.parse().expect("--peer HOST:PORT")),
            _ => panic!("unknown option {k}"),
        }
    }
    let (node, topic) = (node.expect("--node"), topic.expect("--topic"));
    let mut seed = [0u8; 32];
    getrandom(&mut seed);
    let mut cfg = EndpointConfig::new(seed);
    cfg.port = 0;
    cfg.peers = peers;
    if let Some(p) = config {
        let text = std::fs::read_to_string(&p)?;
        let c = NetConfig::parse(&text).map_err(|e| io::Error::other(format!("{p}: {e:?}")))?;
        cfg.interfaces = c.ifaces;
    }
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c
    };
    let ep = Endpoint::bind(cfg)?;
    let source = source.unwrap_or(node);
    ep.wait_announce(&node, T)?;
    ep.wait_announce(&source, T)?;
    let clock = SiteClock::sync(&ep, &source, Duration::from_millis(1), T)?;
    eprintln!(
        "site time synced to {source}: error bound {:.1} µs",
        clock.error().as_secs_f64() * 1e6
    );

    let mut c = GraphClient::connect(&ep, &node, T)?;
    let cat = c.catalog(T)?;
    let id = Catalog::parse(&cat)
        .map_err(|e| io::Error::other(e.to_string()))?
        .topic(&topic)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no topic {topic}")))?
        .topic_id;
    c.subscribe(id, &Delivery::default(), T)?;
    let mut ages = Vec::with_capacity(n);
    while ages.len() < n {
        let Some(v) = c.recv(T)? else { continue };
        if v.topic_id == id {
            ages.push(clock.now() - v.stamp);
        }
    }
    ages.sort_unstable();
    let us = |ns: i64| ns as f64 / 1e3;
    println!(
        "{topic}: {n} values, age min {:.0} µs, median {:.0} µs, 99th {:.0} µs, max {:.0} µs (clock error bound {:.0} µs)",
        us(ages[0]),
        us(ages[n / 2]),
        us(ages[(n * 99 / 100).min(n - 1)]),
        us(ages[n - 1]),
        clock.error().as_secs_f64() * 1e6
    );
    Ok(())
}

fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("/dev/urandom");
}
