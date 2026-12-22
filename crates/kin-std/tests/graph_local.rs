//! The local path (`docs/spec/graph.md` §9): a node and a subscriber on the same machine.
#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{CatalogWriter, Delivery, Reliability, Topic};
use kin_net::graph::control::reason;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode, LOCAL_INLINE, MAX_SESSION_VALUE, Value};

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

fn offering(topics: &[(&str, Delivery, u8)]) -> Vec<u8> {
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
    rate: None,
    min_path_rate: None,
    history: Some(3),
    lifespan_ms: None,
};

const LATEST: Delivery = Delivery {
    reliability: Some(Reliability::Latest),
    history: None,
    ..EVERY
};

/// A node serving `topics`, and a client endpoint that has heard it.
fn serve(seed: u8, topics: &[(&str, Delivery, u8)]) -> (GraphNode, Endpoint, Endpoint) {
    let client = bind(seed, Vec::new());
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, client.local_addr().port()));
    let server = bind(seed + 1, vec![lo]);
    let node = GraphNode::new(&server, offering(topics)).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    client.wait_announce(&node.address(), T).unwrap();
    (node, client, server)
}

fn local(client: &Endpoint, node: &GraphNode) -> GraphClient {
    GraphClient::connect(client, &node.address(), T).unwrap()
}

fn value(len: usize, seq: u64) -> Vec<u8> {
    (0..len).map(|i| (i as u64 ^ seq) as u8).collect()
}

/// Small values and the history come inline, in order.
#[test]
fn small_values_come_on_the_local_path() {
    let (node, client, _s) = serve(10, &[("a/x", EVERY, 0)]);
    let x = node.publisher(0).unwrap();
    for i in 0..5 {
        x.publish(&value(100, i)).unwrap();
    }
    let mut c = local(&client, &node);
    c.subscribe(0, &EVERY, T).unwrap();
    assert!(c.is_local());
    for i in 5..10 {
        x.publish(&value(100, i)).unwrap();
    }
    // History (the last 3) first, then the new ones.
    for seq in 2..10 {
        let v = c.recv(T).unwrap().expect("no value");
        assert_eq!(v.seq, seq);
        assert!(!v.data.is_shared());
        assert_eq!(v.data, value(100, seq));
    }
}

/// Large values come in shared memory; buffers released by the subscriber are used again, so
/// the pool stays bounded however many values pass.
#[test]
fn large_values_come_in_shared_memory_and_buffers_are_reused() {
    let (node, client, _s) = serve(12, &[("cam/frame", EVERY, 0)]);
    let x = node.publisher(0).unwrap();
    let mut c = local(&client, &node);
    c.subscribe(0, &EVERY, T).unwrap();
    assert!(c.is_local());
    let len = 3 * LOCAL_INLINE + 5;
    for seq in 0..200 {
        // Dropping the previous value sends RELEASE. The node processes it
        // on another thread, which may not have run before the pool fills.
        // Probe with an unpublished loan so we still test regular publish.
        let deadline = Instant::now() + T;
        while !x.loan(len).unwrap().is_shared() {
            assert!(Instant::now() < deadline, "no free buffer at value {seq}");
            thread::sleep(Duration::from_millis(1));
        }
        x.publish(&value(len, seq)).unwrap();
        let v = c.recv(T).unwrap().expect("no value");
        assert_eq!(v.seq, seq);
        assert!(v.data.is_shared());
        assert_eq!(v.data.len(), len);
        assert!(v.data == value(len, seq), "value {seq} differs");
    }
    assert_eq!(x.subscribers(), 1);
}

/// A loaned buffer is filled in place and read in place: no copy on either side.
#[test]
fn loans_are_published_without_a_copy() {
    let (node, client, _s) = serve(14, &[("cam/frame", LATEST, 0)]);
    let x = node.publisher(0).unwrap();
    let mut c = local(&client, &node);
    c.subscribe(0, &LATEST, T).unwrap();
    let len = 1 << 20;
    for seq in 0..10 {
        let mut l = x.loan(len).unwrap();
        assert!(l.is_shared());
        l.copy_from_slice(&value(len, seq));
        assert_eq!(x.publish_loan(l).unwrap(), seq);
        let v = c.recv(T).unwrap().expect("no value");
        assert_eq!(v.seq, seq);
        assert!(v.data.is_shared() && v.data == value(len, seq));
    }
    // A loan dropped unpublished goes back to the pool: none is lost.
    for _ in 0..100 {
        drop(x.loan(len).unwrap());
    }
    assert!(x.loan(len).unwrap().is_shared());
}

/// A subscriber that holds every buffer: "latest only" values are skipped until it lets go.
#[test]
fn latest_values_are_skipped_while_the_subscriber_holds_every_buffer() {
    let (node, client, _s) = serve(16, &[("cam/frame", LATEST, 0)]);
    let x = node.publisher(0).unwrap();
    let mut c = local(&client, &node);
    c.subscribe(0, &LATEST, T).unwrap();
    let len = 2 * LOCAL_INLINE;
    let mut held: Vec<Value> = Vec::new();
    for seq in 0..100 {
        x.publish(&value(len, seq)).unwrap();
        while let Some(v) = c.recv(Duration::from_millis(20)).unwrap() {
            held.push(v);
        }
    }
    let n = held.len();
    assert!((8..100).contains(&n), "held {n}");
    assert!(c.ended().is_empty());
    drop(held);
    // Released: values come again.
    thread::sleep(Duration::from_millis(100));
    let seq = x.publish(&value(len, 1000)).unwrap();
    let v = c.recv(T).unwrap().expect("no value after release");
    assert_eq!(v.seq, seq);
}

/// A subscriber that holds every buffer of an "every value" topic is dropped (BEHIND).
#[test]
fn every_value_subscriber_holding_every_buffer_is_dropped() {
    let (node, client, _s) = serve(18, &[("cam/frame", EVERY, 0)]);
    let x = node.publisher(0).unwrap();
    let mut c = local(&client, &node);
    c.subscribe(0, &EVERY, T).unwrap();
    let len = 2 * LOCAL_INLINE;
    let mut held: Vec<Value> = Vec::new();
    let deadline = Instant::now() + T;
    while x.subscribers() == 1 {
        assert!(Instant::now() < deadline, "never dropped");
        x.publish(&value(len, 0)).unwrap();
        while let Some(v) = c.recv(Duration::from_millis(5)).unwrap() {
            held.push(v);
        }
    }
    let deadline = Instant::now() + T;
    loop {
        let ended = c.ended();
        if !ended.is_empty() {
            assert_eq!(ended, [(0, reason::BEHIND)]);
            break;
        }
        assert!(Instant::now() < deadline, "no REFUSED");
        let _ = c.recv(Duration::from_millis(20)).unwrap();
    }
}

/// A local and a network subscriber of the same topic, sealed: each gets every value.
#[test]
fn local_and_network_subscribers_together() {
    let (node, client, _s) = serve(20, &[("a/x", EVERY, 1)]);
    let x = node.publisher(0).unwrap();
    let mut near = local(&client, &node);
    near.subscribe(0, &EVERY, T).unwrap();
    let mut far = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    far.subscribe(0, &EVERY, T).unwrap();
    assert!(near.is_local() && !far.is_local());
    for (seq, len) in [(0u64, 10usize), (1, LOCAL_INLINE + 1), (2, 100_000)] {
        x.publish(&value(len, seq)).unwrap();
        for (i, c) in [&mut near, &mut far].into_iter().enumerate() {
            let v = c
                .recv(T)
                .unwrap()
                .unwrap_or_else(|| panic!("no value {seq} at {i}"));
            assert_eq!(v.seq, seq);
            assert!(v.data == value(len, seq));
        }
    }
}

/// Unsubscribing and subscribing again on the local path.
#[test]
fn unsubscribe_and_again() {
    let (node, client, _s) = serve(22, &[("a/x", LATEST, 0)]);
    let x = node.publisher(0).unwrap();
    let mut c = local(&client, &node);
    c.subscribe(0, &LATEST, T).unwrap();
    x.publish(&value(LOCAL_INLINE * 2, 0)).unwrap();
    let v = c.recv(T).unwrap().expect("no value");
    c.unsubscribe(0).unwrap();
    drop(v);
    c.subscribe(0, &LATEST, T).unwrap();
    let seq = x.publish(&value(LOCAL_INLINE * 2, 7)).unwrap();
    let v = c.recv(T).unwrap().expect("no value");
    assert_eq!(v.seq, seq);
    assert!(v.data == value(LOCAL_INLINE * 2, 7));
    let start = Instant::now();
    assert!(c.recv(Duration::from_millis(200)).unwrap().is_none());
    assert!(start.elapsed() >= Duration::from_millis(150));
}

/// A value larger than a session carries goes only on the local path; a subscriber in a
/// session is refused with TOO_LARGE.
#[test]
fn values_too_large_for_a_session_go_only_on_the_local_path() {
    let (node, client, _s) = serve(24, &[("cam/frame", LATEST, 0)]);
    let x = node.publisher(0).unwrap();
    let mut near = local(&client, &node);
    near.subscribe(0, &LATEST, T).unwrap();
    let mut far = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    far.subscribe(0, &LATEST, T).unwrap();
    let small = value(MAX_SESSION_VALUE, 0);
    x.publish(&small).unwrap();
    for c in [&mut near, &mut far] {
        assert!(c.recv(T).unwrap().expect("no value").data == small);
    }
    let big = value(MAX_SESSION_VALUE + 2048, 1);
    x.publish(&big).unwrap();
    let v = near.recv(T).unwrap().expect("no value");
    assert!(v.data.is_shared() && v.data == big);
    let deadline = Instant::now() + T;
    loop {
        assert!(far.recv(Duration::from_millis(50)).unwrap().is_none());
        let ended = far.ended();
        if !ended.is_empty() {
            assert_eq!(ended, [(0, reason::TOO_LARGE)]);
            break;
        }
        assert!(Instant::now() < deadline, "no REFUSED");
    }
    assert_eq!(x.subscribers(), 1);
}

/// Buffers a subscriber still held when its session closed are free again.
#[test]
fn a_closed_session_frees_what_it_held() {
    let (node, client, _s) = serve(26, &[("cam/frame", LATEST, 0)]);
    let x = node.publisher(0).unwrap();
    let len = 2 * LOCAL_INLINE;
    let mut c = local(&client, &node);
    c.subscribe(0, &LATEST, T).unwrap();
    let mut held: Vec<Value> = Vec::new();
    for seq in 0..100 {
        x.publish(&value(len, seq)).unwrap();
        while let Some(v) = c.recv(Duration::from_millis(20)).unwrap() {
            held.push(v);
        }
    }
    assert!(held.len() < 100, "the pool never filled");
    drop(c); // the session closes; the values are still held
    let deadline = Instant::now() + T;
    while x.subscribers() > 0 {
        assert!(Instant::now() < deadline, "the session never closed");
        thread::sleep(Duration::from_millis(10));
    }
    let mut c = local(&client, &node);
    c.subscribe(0, &LATEST, T).unwrap();
    for seq in 100..140 {
        x.publish(&value(len, seq)).unwrap();
        let v = c.recv(T).unwrap().expect("no value: buffers still held");
        assert_eq!(v.seq, seq);
    }
    drop(held);
}
