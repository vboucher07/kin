//! Graph nodes over loopback sessions (`docs/spec/graph.md` §4, §6): the catalog hash rides in
//! the announce, a client fetches the catalog and hears when it changes, and the cache serves a
//! known hash without a session.

use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::Duration;

use kin_net::graph::catalog::{self, Catalog, CatalogWriter, Delivery, Reliability, Topic};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{CatalogCache, GraphClient, GraphNode, announced_hash};

const T: Duration = Duration::from_secs(10);

fn bind(seed: u8, peers: Vec<SocketAddr>) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c.broadcast = false;
        c
    };
    Endpoint::bind(cfg).unwrap()
}

fn lo(ep: &Endpoint) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
}

fn catalog(topics: &[&str]) -> Vec<u8> {
    let mut buf = [0u8; 1024];
    let mut w = CatalogWriter::new(&mut buf);
    for (i, name) in topics.iter().enumerate() {
        w.topic(&Topic {
            name,
            topic_id: i as u64,
            type_hash: [i as u8; 16],
            offer: Delivery {
                reliability: Some(Reliability::Latest),
                rate: Some(50),
                ..Delivery::default()
            },
            seal: 0,
        })
        .unwrap();
    }
    w.finish().unwrap().to_vec()
}

#[test]
fn catalog_announced_fetched_and_changed() {
    let client = bind(1, Vec::new());
    let server = bind(2, vec![lo(&client)]);
    let first = catalog(&["arm/joint1/angle", "arm/joint2/angle"]);
    let node = GraphNode::new(&server, first.clone()).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());

    // The announce carries the catalog hash.
    let a = client.wait_announce(&node.address(), T).unwrap();
    let h1 = Catalog::parse(&first).unwrap().hash();
    assert_eq!(catalog::hash_from_app_data(&a.app_data), Some(h1));
    assert_eq!(announced_hash(&client, &node.address()).unwrap(), Some(h1));

    // A session fetches it.
    let mut c = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    assert_eq!(c.catalog(T).unwrap(), first);

    // A new catalog: the open session hears its hash, a new fetch gets it, and so does the
    // next announce.
    let second = catalog(&["arm/joint1/angle", "arm/joint2/angle", "arm/gripper/force"]);
    let h2 = Catalog::parse(&second).unwrap().hash();
    node.set_catalog(second.clone()).unwrap();
    assert_eq!(c.next_change(T).unwrap(), Some(h2));
    assert_eq!(c.catalog(T).unwrap(), second);
    let deadline = std::time::Instant::now() + T;
    while announced_hash(&client, &node.address()).unwrap() != Some(h2) {
        assert!(
            std::time::Instant::now() < deadline,
            "no announce of the new hash"
        );
        thread::sleep(Duration::from_millis(20));
    }

    // The cache: fetched once, then served from memory and from disk by hash.
    let dir = std::env::temp_dir().join(format!("kin-graph-cache-{}", std::process::id()));
    let cache = CatalogCache::new(Some(dir.clone()));
    assert_eq!(cache.catalog(&client, &node.address(), T).unwrap(), second);
    assert_eq!(cache.get(&h2), Some(second.clone()));
    let again = CatalogCache::new(Some(dir.clone()));
    assert_eq!(again.get(&h2), Some(second));
    // A file that doesn't match its name is not served.
    let name: String = h1.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.join(name), &first[..first.len() - 1]).unwrap();
    assert_eq!(again.get(&h1), None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bad_catalogs_are_refused() {
    let ep = bind(3, Vec::new());
    assert!(GraphNode::new(&ep, vec![1, 5, 0xff]).is_err());
    let node = GraphNode::new(&ep, catalog(&["a"])).unwrap();
    assert!(node.set_catalog(vec![2]).is_err());
    assert_eq!(node.catalog(), catalog(&["a"]));
}

/// A catalog of topics with their offers: `(name, offer)`, IDs from 0.
fn offering(topics: &[(&str, Delivery)]) -> Vec<u8> {
    let sealed: Vec<_> = topics.iter().map(|(n, o)| (*n, *o, 0)).collect();
    offering_sealed(&sealed)
}

/// The same with each topic's `seal`.
fn offering_sealed(topics: &[(&str, Delivery, u8)]) -> Vec<u8> {
    let mut buf = [0u8; 1024];
    let mut w = CatalogWriter::new(&mut buf);
    for (i, (name, offer, seal)) in topics.iter().enumerate() {
        w.topic(&Topic {
            name,
            topic_id: i as u64,
            type_hash: [i as u8; 16],
            offer: *offer,
            seal: *seal,
        })
        .unwrap();
    }
    w.finish().unwrap().to_vec()
}

const EVERY: Delivery = Delivery {
    reliability: Some(Reliability::Every),
    deadline_ms: None,
    urgency: None,
    rate: Some(100),
    min_path_rate: None,
    history: Some(3),
    lifespan_ms: None,
};

const LATEST: Delivery = Delivery {
    reliability: Some(Reliability::Latest),
    history: None,
    ..EVERY
};

/// A node serving `topics` and a client session to it.
fn pubsub(seed: u8, topics: &[(&str, Delivery)]) -> (GraphNode, GraphClient, Endpoint, Endpoint) {
    serve(seed, offering(topics))
}

fn serve(seed: u8, catalog: Vec<u8>) -> (GraphNode, GraphClient, Endpoint, Endpoint) {
    let client = bind(seed, Vec::new());
    let server = bind(seed + 1, vec![lo(&client)]);
    let node = GraphNode::new(&server, catalog).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    client.wait_announce(&node.address(), T).unwrap();
    let c = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    (node, c, client, server)
}

fn recv_n(c: &mut GraphClient, n: usize) -> Vec<(u64, u64, Vec<u8>)> {
    (0..n)
        .map(|_| {
            let v = c.recv(T).unwrap().expect("no value");
            (v.topic_id, v.seq, v.data.into_vec())
        })
        .collect()
}

/// "Every value": a late subscriber first gets the history it asked for, then every value in
/// order; two topics on one session don't mix up their orders.
#[test]
fn every_value_in_order_with_history() {
    let (node, mut c, _ce, _se) = pubsub(10, &[("a/x", EVERY), ("a/y", EVERY)]);
    let x = node.publisher(0).unwrap();
    let y = node.publisher(1).unwrap();
    for i in 0..5u8 {
        x.publish(&[i]).unwrap();
    }
    let req = Delivery {
        history: Some(10),
        ..Delivery::default()
    };
    let granted = c.subscribe(0, &req, T).unwrap();
    assert_eq!(granted.reliability, Some(Reliability::Every));
    assert_eq!(granted.history, Some(3), "no more than offered");
    c.subscribe(1, &Delivery::default(), T).unwrap();
    assert_eq!(x.subscribers(), 1);
    // History: the last three.
    assert_eq!(
        recv_n(&mut c, 3),
        [(0, 2, vec![2]), (0, 3, vec![3]), (0, 4, vec![4])]
    );
    for i in 0..500u32 {
        x.publish(&i.to_le_bytes()).unwrap();
        y.publish(&[(i % 256) as u8; 100]).unwrap();
    }
    let got = recv_n(&mut c, 1000);
    let xs: Vec<u64> = got.iter().filter(|v| v.0 == 0).map(|v| v.1).collect();
    let ys: Vec<u64> = got.iter().filter(|v| v.0 == 1).map(|v| v.1).collect();
    assert_eq!(xs, (5..505).collect::<Vec<_>>());
    assert_eq!(ys, (0..500).collect::<Vec<_>>());
    assert!(c.recv(Duration::from_millis(200)).unwrap().is_none());
    // Unsubscribed: nothing more of it.
    c.unsubscribe(0).unwrap();
    let deadline = std::time::Instant::now() + T;
    while x.subscribers() > 0 {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    x.publish(&[9]).unwrap();
    y.publish(&[9]).unwrap();
    assert_eq!(recv_n(&mut c, 1), [(1, 500, vec![9])]);
}

/// "Latest only": values never go backwards and the last one always arrives.
#[test]
fn latest_only_ends_on_the_newest() {
    let (node, mut c, _ce, _se) = pubsub(20, &[("a/x", LATEST)]);
    let x = node.publisher(0).unwrap();
    c.subscribe(0, &Delivery::default(), T).unwrap();
    let big = vec![7u8; 200_000];
    for i in 0..300u64 {
        let mut v = big.clone();
        v[..8].copy_from_slice(&i.to_le_bytes());
        x.publish(&v).unwrap();
    }
    let mut last = None;
    while let Some(v) = c.recv(Duration::from_secs(2)).unwrap() {
        assert!(last.is_none_or(|l| v.seq > l), "{last:?} then {}", v.seq);
        assert_eq!(v.data[..8], v.seq.to_le_bytes());
        last = Some(v.seq);
    }
    assert_eq!(last, Some(299));
}

/// A subscriber asking for a quarter of the offered rate gets one value in four; asking for
/// "every value" of a "latest only" topic, or for a topic that doesn't exist, is refused.
#[test]
fn rates_and_refusals() {
    let (node, mut c, _ce, _se) = pubsub(30, &[("a/x", EVERY), ("a/y", LATEST)]);
    let x = node.publisher(0).unwrap();
    let req = Delivery {
        rate: Some(25),
        ..Delivery::default()
    };
    assert_eq!(c.subscribe(0, &req, T).unwrap().rate, Some(25));
    for i in 0..40u8 {
        x.publish(&[i]).unwrap();
    }
    let seqs: Vec<u64> = recv_n(&mut c, 10).iter().map(|v| v.1).collect();
    assert_eq!(seqs, (0..40).step_by(4).collect::<Vec<_>>());
    let every = Delivery {
        reliability: Some(Reliability::Every),
        ..Delivery::default()
    };
    let e = c.subscribe(1, &every, T).unwrap_err();
    assert!(e.to_string().contains("reason 3"), "{e}");
    let e = c.subscribe(9, &Delivery::default(), T).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    assert!(node.publisher(9).is_err());
}

/// A subscriber that doesn't read is dropped with reason BEHIND, and the publisher keeps
/// going for the others.
#[test]
fn a_subscriber_too_far_behind_is_dropped() {
    let (node, mut slow, client, _se) = pubsub(40, &[("a/x", EVERY)]);
    let x = node.publisher(0).unwrap();
    slow.subscribe(0, &Delivery::default(), T).unwrap();
    let mut fast = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    fast.subscribe(0, &Delivery::default(), T).unwrap();
    let v = vec![1u8; 256 * 1024];
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut sent = 0;
    while x.subscribers() == 2 {
        assert!(std::time::Instant::now() < deadline, "never dropped");
        let seq = x.publish(&v).unwrap();
        sent += 1;
        // The fast one keeps up: it has each value before the next is published, so only the
        // slow one can fall behind, however slow the machine.
        if x.subscribers() == 2 {
            let got = fast
                .recv(T)
                .unwrap()
                .expect("the fast subscriber fell behind");
            assert_eq!(got.seq, seq);
        }
    }
    assert!(fast.ended().is_empty());
    assert!(sent > 10);
    // REFUSED can arrive behind megabytes of queued values. Bound the time
    // without progress, allowing a slow runner to drain that finite backlog.
    let mut deadline = std::time::Instant::now() + T;
    let mut drained = 0;
    loop {
        if let Some(v) = slow.recv(Duration::from_millis(50)).unwrap() {
            assert_eq!(v.seq, drained);
            drained += 1;
            assert!(drained <= sent);
            deadline = std::time::Instant::now() + T;
        }
        let ended = slow.ended();
        if !ended.is_empty() {
            assert_eq!(ended, [(0, kin_net::graph::control::reason::BEHIND)]);
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no REFUSED");
    }
}

/// A sealed topic: history and values arrive in order and intact, sealed under the topic key,
/// and keep arriving across new epochs (whether a value or its epoch's key comes first).
#[test]
fn sealed_values_across_epochs() {
    let (node, mut c, _ce, _se) = serve(50, offering_sealed(&[("a/x", EVERY, 1)]));
    let x = node.publisher(0).unwrap();
    for i in 0..3u32 {
        x.publish(&i.to_le_bytes()).unwrap();
    }
    let req = Delivery {
        history: Some(3),
        ..Delivery::default()
    };
    c.subscribe(0, &req, T).unwrap();
    let mut want = Vec::new();
    for i in 0..3u32 {
        want.push((0, u64::from(i), i.to_le_bytes().to_vec()));
    }
    for i in 3..600u32 {
        if i % 150 == 0 {
            x.new_epoch().unwrap();
        }
        x.publish(&i.to_le_bytes()).unwrap();
        want.push((0, u64::from(i), i.to_le_bytes().to_vec()));
    }
    assert_eq!(recv_n(&mut c, 600), want);
    assert_eq!(c.refused_values(), 0);
    // A topic that isn't sealed has no epochs.
    let (plain, _c2, _ce2, _se2) = pubsub(52, &[("a/y", EVERY)]);
    assert!(plain.publisher(0).unwrap().new_epoch().is_err());
}

/// `seal` 2: values carry the node's signature, and the subscriber checks it.
#[test]
fn signed_sealed_values() {
    let (node, mut c, _ce, _se) = serve(54, offering_sealed(&[("a/cmd", LATEST, 2)]));
    let x = node.publisher(0).unwrap();
    c.subscribe(0, &Delivery::default(), T).unwrap();
    x.publish(b"go").unwrap();
    let v = c.recv(T).unwrap().expect("no value");
    assert_eq!((v.seq, &v.data[..]), (0, &b"go"[..]));
    x.new_epoch().unwrap();
    x.publish(b"stop").unwrap();
    let v = c.recv(T).unwrap().expect("no value");
    assert_eq!((v.seq, &v.data[..]), (1, &b"stop"[..]));
    assert_eq!(c.refused_values(), 0);
}

/// Three endpoints that each know the others' sockets.
fn three(seed: u8) -> (Endpoint, Endpoint, Endpoint) {
    let a = bind(seed, Vec::new());
    let b = bind(seed + 1, vec![lo(&a)]);
    let c = bind(seed + 2, vec![lo(&a), lo(&b)]);
    a.add_peer(lo(&b)).unwrap();
    a.add_peer(lo(&c)).unwrap();
    b.add_peer(lo(&c)).unwrap();
    (a, b, c)
}

fn running(ep: &Endpoint, catalog: Vec<u8>) -> GraphNode {
    let node = GraphNode::new(ep, catalog).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    node
}

/// A repeater passes a sealed topic on unchanged (§8.4): its subscribers get every value in
/// order, opened with keys from the publisher, including history kept by the repeater, values
/// after a new epoch and a signed topic.
#[test]
fn a_repeater_passes_sealed_values_on() {
    let (o, r, s) = three(160);
    let cat = offering_sealed(&[("a/x", EVERY, 1), ("a/y", EVERY, 2)]);
    let origin = running(&o, cat.clone());
    let repeater = running(&r, cat);
    for e in [&r, &s] {
        e.wait_announce(&origin.address(), T).unwrap();
    }
    s.wait_announce(&repeater.address(), T).unwrap();
    for t in [0, 1] {
        repeater.repeat(&origin.address(), t, T).unwrap();
    }
    let (x, y) = (origin.publisher(0).unwrap(), origin.publisher(1).unwrap());
    // The repeater is a subscriber at the publisher, not given the keys.
    assert_eq!(x.subscribers(), 1);
    assert!(repeater.publisher(0).unwrap().publish(b"no").is_err());
    for i in 0u64..5 {
        x.publish(&i.to_le_bytes()).unwrap();
    }
    // Give the values time to reach the repeater, which keeps the last 3.
    let rx = repeater.publisher(0).unwrap();
    thread::sleep(Duration::from_millis(500));
    let mut c = GraphClient::connect_network(&s, &repeater.address(), T).unwrap();
    c.subscribe(0, &EVERY, T).unwrap();
    c.subscribe(1, &EVERY, T).unwrap();
    // History from the repeater: the last 3 values of `x`.
    let mut got = Vec::new();
    while got.len() < 3 {
        let v = c.recv(T).unwrap().expect("history");
        assert_eq!(v.topic_id, 0);
        assert_eq!(v.data, v.seq.to_le_bytes());
        got.push(v.seq);
    }
    assert_eq!(got, [2, 3, 4]);
    // Live values, a new epoch, and a signed topic.
    for i in 5u64..10 {
        x.publish(&i.to_le_bytes()).unwrap();
        y.publish(&(i - 5).to_le_bytes()).unwrap();
        if i == 7 {
            x.new_epoch().unwrap();
        }
    }
    let mut seen = [Vec::new(), Vec::new()];
    while seen.iter().any(|v| v.len() < 5) {
        let v = c.recv(T).unwrap().expect("live value");
        assert_eq!(v.data, v.seq.to_le_bytes());
        seen[v.topic_id as usize].push(v.seq);
    }
    assert_eq!(seen[0], [5, 6, 7, 8, 9]);
    assert_eq!(seen[1], [0, 1, 2, 3, 4]);
    assert_eq!(c.refused_values(), 0);
    // The publisher sent each value once, to the repeater; the subscriber's session there only
    // carries keys.
    assert_eq!(x.subscribers(), 1);
    assert_eq!(rx.subscribers(), 1);
}

/// Only sealed topics are repeated.
#[test]
fn only_sealed_topics_are_repeated() {
    let (o, r, s) = three(170);
    let cat = offering_sealed(&[("a/x", EVERY, 1), ("a/plain", EVERY, 0)]);
    let origin = running(&o, cat.clone());
    let repeater = running(&r, cat);
    r.wait_announce(&origin.address(), T).unwrap();
    let e = repeater.repeat(&origin.address(), 1, T).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    repeater.repeat(&origin.address(), 0, T).unwrap();
    s.wait_announce(&repeater.address(), T).unwrap();
    let c = GraphClient::connect_network(&s, &repeater.address(), T).unwrap();
    drop(c);
}
