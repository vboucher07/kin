//! Graph topics by broadcast (`docs/spec/graph.md` §8.3), on a stand-in for a radio channel:
//! a TCP server that passes every byte one station sends to all the others, as KISS TNCs on
//! one frequency would.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{CatalogWriter, Delivery, Reliability, Topic};
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode};
use kin_std::iface::kiss::{KissConfig, KissTarget};
use kin_std::iface::{IfaceConfig, IfaceKind};

const T: Duration = Duration::from_secs(10);

/// A channel for `stations` TNC connections. While `mute` is set, it drops whatever station 0
/// sends that holds a group value (`0x37 0x06`): as if the others had moved out of its range
/// for broadcasts.
fn channel(stations: usize, mute: Arc<AtomicBool>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let conns: Vec<TcpStream> = (0..stations).map(|_| l.accept().unwrap().0).collect();
        let outs: Arc<Vec<Mutex<TcpStream>>> = Arc::new(
            conns
                .iter()
                .map(|c| Mutex::new(c.try_clone().unwrap()))
                .collect(),
        );
        let air = Arc::new(Mutex::new(()));
        for (i, mut c) in conns.into_iter().enumerate() {
            let (outs, air, mute) = (outs.clone(), air.clone(), mute.clone());
            thread::spawn(move || {
                let mut b = [0u8; 512];
                while let Ok(k) = c.read(&mut b) {
                    if k == 0 {
                        break;
                    }
                    if i == 0
                        && mute.load(Ordering::SeqCst)
                        && b[..k].windows(2).any(|w| w == [0x37, 0x06])
                    {
                        continue;
                    }
                    let _on_air = air.lock().unwrap();
                    for (j, o) in outs.iter().enumerate() {
                        if j != i {
                            let _ = o.lock().unwrap().write_all(&b[..k]);
                        }
                    }
                }
            });
        }
    });
    addr
}

fn station(seed: u8, addr: &str, node: u8) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = vec![IfaceConfig {
        name: "radio".into(),
        kind: IfaceKind::Kiss(KissConfig {
            target: KissTarget::Tcp(addr.into()),
            port: 0,
            node: Some(node),
        }),
        rate: Some(10_000_000),
        cost: None,
        relay: true,
        relay_share: None,
        relay_policy: kin_net::node::RelayPolicy::Cap,
        mtu: None,
        key_file: None,
        area: None,
        arq: false,
    }];
    Endpoint::bind(cfg).unwrap()
}

/// Topic 0 sealed, topic 1 not; both "latest only".
fn catalog() -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = CatalogWriter::new(&mut buf);
    let offer = Delivery {
        reliability: Some(Reliability::Latest),
        ..Delivery::default()
    };
    for (id, name, seal) in [(0, "a/sealed", 1), (1, "a/plain", 0)] {
        w.topic(&Topic {
            name,
            topic_id: id,
            type_hash: [id as u8; 16],
            offer,
            seal,
        })
        .unwrap();
    }
    w.finish().unwrap().to_vec()
}

/// Receives until both topics' values with sequence number `last`; returns each topic's
/// sequence numbers.
fn until(mut c: GraphClient, last: u64) -> [Vec<u64>; 2] {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = [Vec::new(), Vec::new()];
    while seen.iter().any(|s| s.last() != Some(&last)) {
        assert!(
            Instant::now() < deadline,
            "stopped at {:?}",
            seen.map(|s| s.last().copied())
        );
        if let Some(v) = c.recv(Duration::from_millis(200)).unwrap() {
            assert_eq!(v.data, v.seq.to_le_bytes());
            seen[v.topic_id as usize].push(v.seq);
        }
    }
    assert_eq!(c.refused_values(), 0);
    seen
}

#[test]
fn sealed_latest_values_go_by_broadcast() {
    let ch = channel(3, Arc::default());
    let a = station(71, &ch, 1);
    let b = station(72, &ch, 2);
    let c = station(73, &ch, 3);
    // The channel passes bytes on once every station has connected; the node's first
    // announce must come after.
    thread::sleep(Duration::from_millis(500));
    let node = GraphNode::new(&a, catalog()).unwrap();
    let sealed = node.publisher(0).unwrap();
    let plain = node.publisher(1).unwrap();
    {
        let serving = node.clone();
        thread::spawn(move || serving.run());
    }
    let mut subs = Vec::new();
    for e in [&b, &c] {
        let mut s = GraphClient::connect_network(e, &node.address(), T).unwrap();
        s.subscribe(0, &Delivery::default(), T).unwrap();
        s.subscribe(1, &Delivery::default(), T).unwrap();
        subs.push(s);
    }
    const LAST: u64 = 1500;
    let hs: Vec<_> = subs
        .into_iter()
        .map(|s| thread::spawn(move || until(s, LAST)))
        .collect();
    // Values until both subscribers hear the group, then more: they keep arriving, newest
    // last, without the node sending them in the sessions.
    let mut seq = 0;
    let mut both_at = None;
    while seq <= LAST {
        let got = sealed.publish(&seq.to_le_bytes()).unwrap();
        assert_eq!(got, seq);
        plain.publish(&seq.to_le_bytes()).unwrap();
        if both_at.is_none() && sealed.broadcast_subscribers() == 2 {
            both_at = Some(seq);
        }
        if seq == LAST - 100 {
            // Still both by broadcast near the end; a topic that isn't sealed never goes that way.
            assert_eq!(sealed.broadcast_subscribers(), 2);
            assert_eq!(plain.broadcast_subscribers(), 0);
        }
        seq += 1;
        thread::sleep(Duration::from_millis(2));
    }
    let both_at = both_at.expect("subscribers never confirmed hearing the group");
    assert!(both_at < 500, "confirmed only after {both_at} values");

    for h in hs {
        for seen in h.join().unwrap() {
            assert!(seen.windows(2).all(|w| w[0] < w[1]), "out of order");
            // Latest only: some skipped is fine, but most arrive on an idle channel.
            assert!(
                seen.len() > (LAST as usize) / 2,
                "only {} values",
                seen.len()
            );
        }
    }
}

/// Subscribers that stop hearing the group values say so, and get the values in their sessions
/// again.
#[test]
fn back_to_the_session_when_broadcasts_stop() {
    let mute = Arc::new(AtomicBool::new(false));
    let ch = channel(2, mute.clone());
    let a = station(81, &ch, 1);
    let b = station(82, &ch, 2);
    thread::sleep(Duration::from_millis(500));
    let node = GraphNode::new(&a, catalog()).unwrap();
    {
        let serving = node.clone();
        thread::spawn(move || serving.run());
    }
    let x = node.publisher(0).unwrap();
    let mut c = GraphClient::connect_network(&b, &node.address(), T).unwrap();
    c.subscribe(0, &Delivery::default(), T).unwrap();
    // Publish and receive until `x` has `want` subscribers by broadcast and the subscriber has
    // the newest value.
    let mut seq = 0u64;
    let mut step = |want: usize, c: &mut GraphClient| {
        // Switching back waits for the node's retry (`BROADCAST_RETRY`).
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(Instant::now() < deadline, "never {want} by broadcast");
            x.publish(&seq.to_le_bytes()).unwrap();
            let sent = seq;
            seq += 1;
            let mut newest = None;
            while let Some(v) = c.recv(Duration::from_millis(20)).unwrap() {
                newest = Some(v.seq);
            }
            if x.broadcast_subscribers() == want && newest == Some(sent) {
                return;
            }
        }
    };
    step(1, &mut c);
    mute.store(true, Ordering::SeqCst);
    step(0, &mut c);
    mute.store(false, Ordering::SeqCst);
    step(1, &mut c);
    assert_eq!(c.refused_values(), 0);
}

/// An app that reaches Kin through a daemon gets the values by broadcast too.
#[test]
fn through_a_daemon() {
    use kin_std::daemon::{Daemon, DaemonConfig};
    let ch = channel(3, Arc::default());
    let a = station(91, &ch, 1);
    let b = station(92, &ch, 2);
    let c = station(93, &ch, 3);
    thread::sleep(Duration::from_millis(500));
    let sock = std::env::temp_dir()
        .join(format!("kin-graph-bcast-{}", std::process::id()))
        .join("d.sock");
    let daemon = Daemon::start(b, DaemonConfig::new(sock)).unwrap();
    let app = Endpoint::connect_daemon(daemon.path()).unwrap();
    let node = GraphNode::new(&a, catalog()).unwrap();
    {
        let serving = node.clone();
        thread::spawn(move || serving.run());
    }
    let x = node.publisher(0).unwrap();
    app.wait_announce(&node.address(), T).unwrap();
    let mut subs = Vec::new();
    for e in [&app, &c] {
        let mut s = GraphClient::connect_network(e, &node.address(), T).unwrap();
        s.subscribe(0, &Delivery::default(), T).unwrap();
        subs.push(s);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seq = 0u64;
    let mut newest = [None, None];
    loop {
        assert!(
            Instant::now() < deadline,
            "{} by broadcast, newest {newest:?}",
            x.broadcast_subscribers()
        );
        x.publish(&seq.to_le_bytes()).unwrap();
        for (i, s) in subs.iter_mut().enumerate() {
            while let Some(v) = s.recv(Duration::from_millis(10)).unwrap() {
                assert_eq!(v.data, v.seq.to_le_bytes());
                newest[i] = Some(v.seq);
            }
        }
        if x.broadcast_subscribers() == 2 && newest == [Some(seq), Some(seq)] {
            break;
        }
        seq += 1;
    }
    for s in &subs {
        assert_eq!(s.refused_values(), 0);
    }
    drop(subs);
    drop(app);
    daemon.stop().unwrap();
}
