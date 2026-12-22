//! Camera-sized values between two processes on one machine: the local path (`docs/spec/graph.md`
//! §9) against the network path.
//!
//! `pub` publishes frames of `cam/frame` at a fixed rate, filled in place through
//! [`Publisher::loan`](kin_std::graph::Publisher::loan); `sub` subscribes and reads every
//! frame's first and last byte (a frame on the local path is read in place, never copied). Run
//! `sub` with `KIN_GRAPH_LOCAL=0` to use the network path instead, over loopback.
//!
//! ```text
//! graph_frames sub --port 4311
//! graph_frames pub --port 4310 --peer 127.0.0.1:4311 [--frame 1080p|4k] [--hz 30] [--secs 10]
//! ```
//!
//! `sub` prints the latency from publishing to receiving (both processes read the same clock)
//! and each side prints the CPU time its process used per frame (Linux only).

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{CatalogWriter, Delivery, Reliability, Topic};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode, now_stamp};

const T: Duration = Duration::from_secs(30);

struct Args {
    side: String,
    port: u16,
    peer: Option<SocketAddr>,
    frame: usize,
    hz: u32,
    secs: u64,
}

fn args() -> Args {
    let mut it = std::env::args().skip(1);
    let side = it.next().unwrap_or_default();
    let mut a = Args {
        side,
        port: 0,
        peer: None,
        frame: 1920 * 1080 * 3,
        hz: 30,
        secs: 10,
    };
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        match k.as_str() {
            "--port" => a.port = v.parse().expect("--port"),
            "--peer" => a.peer = Some(v.parse().expect("--peer HOST:PORT")),
            "--frame" => {
                a.frame = match v.as_str() {
                    "1080p" => 1920 * 1080 * 3,
                    "4k" => 3840 * 2160 * 3,
                    n => n.parse().expect("--frame 1080p, 4k or a size in bytes"),
                }
            }
            "--hz" => a.hz = v.parse().expect("--hz"),
            "--secs" => a.secs = v.parse().expect("--secs"),
            _ => panic!("unknown option {k}"),
        }
    }
    assert!(
        a.side == "pub" || a.side == "sub",
        "first argument: pub or sub"
    );
    a
}

/// CPU seconds this process's threads have used (`/proc/self/task/*/schedstat`, in
/// nanoseconds: finer than `/proc/self/stat`'s clock ticks).
fn cpu_secs() -> f64 {
    let mut ns = 0u64;
    for t in std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
    {
        let s = std::fs::read_to_string(t.path().join("schedstat")).unwrap_or_default();
        ns += s
            .split_whitespace()
            .next()
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
    }
    ns as f64 / 1e9
}

fn catalog() -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name: "cam/frame",
        topic_id: 0,
        type_hash: [0; 16],
        offer: Delivery {
            reliability: Some(Reliability::Latest),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap();
    w.finish().unwrap().to_vec()
}

fn main() -> io::Result<()> {
    let a = args();
    let mut cfg = EndpointConfig::new([if a.side == "pub" { 0xf1 } else { 0xf2 }; 32]);
    cfg.port = a.port;
    cfg.peers = a.peer.into_iter().collect();
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c
    };
    let ep = Endpoint::bind(cfg)?;

    if a.side == "pub" {
        let node = GraphNode::new(&ep, catalog())?;
        let serving = node.clone();
        std::thread::spawn(move || serving.run());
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
            "pub: graph node {}, waiting for a subscriber",
            node.address()
        );
        while publisher.subscribers() == 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
        let period = Duration::from_secs(1) / a.hz;
        let total = a.hz as u64 * a.secs;
        let (mut shared, base, cpu0) = (0u64, Instant::now(), cpu_secs());
        for i in 0..total {
            let at = base + period * i as u32;
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            let mut frame = publisher.loan(a.frame)?;
            shared += u64::from(frame.is_shared());
            // A camera would write the frame here; this writes its first and last bytes.
            let n = frame.len();
            frame[0] = i as u8;
            frame[n - 1] = i as u8;
            publisher.publish_loan(frame)?;
        }
        let cpu = cpu_secs() - cpu0;
        println!(
            "pub: {total} frames of {} bytes, {shared} in shared memory; CPU {:.3} ms per frame",
            a.frame,
            cpu * 1e3 / total as f64
        );
        std::thread::sleep(Duration::from_secs(2));
        return Ok(());
    }

    eprintln!("sub: waiting for the publisher");
    let node = loop {
        if let Some(n) = ep
            .announces()?
            .into_iter()
            .find(|n| kin_net::graph::catalog::hash_from_app_data(&n.app_data).is_some())
        {
            break n.address;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut c = GraphClient::connect(&ep, &node, T)?;
    c.subscribe(0, &Delivery::default(), T)?;
    let path = if c.is_local() { "local" } else { "network" };
    eprintln!("sub: subscribed, {path} path");
    let (mut lat, mut n, mut wrong, mut cpu0) = (Vec::new(), 0u64, 0u64, None);
    // Until 3 quiet seconds after the run, or the publisher leaves.
    while let Ok(Some(v)) = c.recv(Duration::from_secs(if n > 0 { 3 } else { 60 })) {
        let got = now_stamp();
        cpu0.get_or_insert_with(cpu_secs);
        let b = (v.seq as u8, v.data[0], v.data[v.data.len() - 1]);
        wrong += u64::from(b.0 != b.1 || b.0 != b.2);
        lat.push((got - v.stamp).max(0) as u64);
        n += 1;
    }
    let cpu = cpu_secs() - cpu0.unwrap_or(0.0);
    lat.sort_unstable();
    let p = |q: f64| {
        lat.get(((lat.len() as f64 - 1.0) * q) as usize)
            .copied()
            .unwrap_or(0) as f64
            / 1e3
    };
    println!(
        "sub: {n} frames ({wrong} wrong), {path} path; latency median {:.0} µs, p99 {:.0} µs, max {:.0} µs; CPU {:.3} ms per frame",
        p(0.5),
        p(0.99),
        p(1.0),
        cpu * 1e3 / n.max(1) as f64
    );
    Ok(())
}
