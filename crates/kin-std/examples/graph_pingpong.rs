//! Latency and CPU cost of graph values, measured as a ping-pong between two graph nodes.
//!
//! Side `a` publishes `bench/ping` at a fixed rate; side `b` subscribes to it and publishes
//! each value straight back on `bench/pong`, keeping its stamp; `a` subscribes to that and
//! measures each round trip on its own clock, so the two machines' clocks don't matter.
//! One-way latency is about half the round trip.
//!
//! ```text
//! graph_pingpong b --port 4300 [--peer HOST:PORT]
//! graph_pingpong a --port 4301 --peer HOST:4300 [--hz 1000] [--secs 10] [--size 32]
//! ```
//!
//! Both print the CPU time their process used per value (user + system, from
//! `/proc/self/stat`, so Linux only), each side counting the values it sent and received.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{CatalogWriter, Delivery, Reliability, Topic};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode, Value};

const T: Duration = Duration::from_secs(30);

struct Args {
    side: String,
    port: u16,
    peer: Option<SocketAddr>,
    hz: u32,
    secs: u64,
    size: usize,
}

fn args() -> Args {
    let mut it = std::env::args().skip(1);
    let side = it.next().unwrap_or_default();
    let mut a = Args {
        side,
        port: 0,
        peer: None,
        hz: 100,
        secs: 10,
        size: 32,
    };
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        match k.as_str() {
            "--port" => a.port = v.parse().expect("--port"),
            "--peer" => a.peer = Some(v.parse().expect("--peer HOST:PORT")),
            "--hz" => a.hz = v.parse().expect("--hz"),
            "--secs" => a.secs = v.parse().expect("--secs"),
            "--size" => a.size = v.parse().expect("--size"),
            _ => panic!("unknown option {k}"),
        }
    }
    assert!(a.side == "a" || a.side == "b", "first argument: a or b");
    a
}

/// CPU seconds (user + system) this process has used.
fn cpu_secs() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // Fields after the command name, which is in parentheses and may hold spaces.
    let rest = stat.rsplit(')').next().unwrap_or("");
    let f: Vec<u64> = rest
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    // utime and stime are fields 14 and 15 of the whole line, 12 and 13 here; in clock ticks.
    (f.get(11).unwrap_or(&0) + f.get(12).unwrap_or(&0)) as f64 / 100.0
}

fn catalog(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name,
        topic_id: 0,
        type_hash: [0; 16],
        offer: Delivery {
            reliability: Some(Reliability::Every),
            urgency: Some(1),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap();
    w.finish().unwrap().to_vec()
}

/// Waits for the other side's graph node to announce itself.
fn other_node(ep: &Endpoint, own: &GraphNode) -> io::Result<kin_net::identity::Address> {
    let deadline = Instant::now() + T;
    loop {
        for a in ep.announces()? {
            if a.address != own.address()
                && kin_net::graph::catalog::hash_from_app_data(&a.app_data).is_some()
            {
                return Ok(a.address);
            }
        }
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() -> io::Result<()> {
    let a = args();
    let seed = if a.side == "a" { 0xa1 } else { 0xb2 };
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = a.port;
    cfg.peers = a.peer.into_iter().collect();
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c
    };
    let ep = Endpoint::bind(cfg)?;
    let name = if a.side == "a" {
        "bench/ping"
    } else {
        "bench/pong"
    };
    let node = GraphNode::new(&ep, catalog(name))?;
    let serving = node.clone();
    std::thread::spawn(move || serving.run());
    // Announce every second (not every five minutes), so the side started second hears the
    // first one soon.
    let hash = kin_net::graph::catalog::Catalog::parse(&node.catalog())
        .map_err(|e| io::Error::other(e.to_string()))?
        .hash();
    ep.announce_every(
        node.destination(),
        &kin_net::graph::catalog::app_data(&hash),
        Duration::from_secs(1),
    )?;
    let publisher = node.publisher(0)?;
    eprintln!(
        "{}: graph node {}, waiting for the other side",
        a.side,
        node.address()
    );
    let other = other_node(&ep, &node)?;
    let mut client = GraphClient::connect(&ep, &other, T)?;
    client.subscribe(0, &Delivery::default(), T)?;
    // Wait until the other side subscribed to us too.
    while publisher.subscribers() == 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("{}: connected", a.side);

    if a.side == "b" {
        // Echo every ping back, keeping its stamp, until 3 quiet seconds after the run (60
        // before it starts).
        let cpu0 = cpu_secs();
        let mut n = 0u64;
        while let Some(v) = client.recv(Duration::from_secs(if n > 0 { 3 } else { 60 }))? {
            publisher.publish_at(&v.data, v.stamp)?;
            n += 1;
        }
        let cpu = cpu_secs() - cpu0;
        println!(
            "b: echoed {n} values; CPU {:.1} µs per value (received and sent)",
            cpu * 1e6 / n.max(1) as f64
        );
        return Ok(());
    }

    // Side a: publish at `hz` for `secs`, collecting the round trips.
    let period = Duration::from_secs(1) / a.hz;
    let total = a.hz as u64 * a.secs;
    let mut value = vec![0u8; a.size.max(8)];
    let base = Instant::now();
    let mut rtts = Vec::with_capacity(total as usize);
    let cpu0 = cpu_secs();
    let handle = |v: Value, rtts: &mut Vec<u64>| {
        let sent = i64::from_le_bytes(v.data[..8].try_into().unwrap());
        let now = base.elapsed().as_nanos() as i64;
        rtts.push((now - sent).max(0) as u64);
    };
    for i in 0..total {
        let at = base + period * i as u32;
        // Take echoes until it's time for the next value.
        loop {
            let left = at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Some(v) = client.recv(left)? {
                handle(v, &mut rtts);
            }
        }
        let stamp = base.elapsed().as_nanos() as i64;
        value[..8].copy_from_slice(&stamp.to_le_bytes());
        publisher.publish_at(&value, stamp)?;
    }
    let end = Instant::now() + Duration::from_secs(2);
    while (rtts.len() as u64) < total && Instant::now() < end {
        if let Some(v) = client.recv(Duration::from_millis(100))? {
            handle(v, &mut rtts);
        }
    }
    let cpu = cpu_secs() - cpu0;
    rtts.sort_unstable();
    let pct = |p: f64| rtts[((rtts.len() - 1) as f64 * p) as usize] as f64 / 1e3;
    println!(
        "a: {} Hz, {} B: {}/{} echoes; round trip µs: median {:.0}, p99 {:.0}, max {:.0}; \
         CPU {:.1} µs per value (sent and received)",
        a.hz,
        a.size,
        rtts.len(),
        total,
        pct(0.5),
        pct(0.99),
        pct(1.0),
        cpu * 1e6 / rtts.len().max(1) as f64
    );
    Ok(())
}
