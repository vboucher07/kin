//! Site time (`docs/spec/graph.md` §11).

use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::Duration;

use kin_net::graph::catalog::{CatalogWriter, Delivery, Service, Topic};
use kin_net::graph::time;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode, SiteClock, now_stamp};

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

/// A catalog with the `kin/time` service (id 7) and one topic.
fn catalog() -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut w = CatalogWriter::new(&mut buf);
    w.service(&Service {
        name: time::SERVICE_NAME,
        service_id: 7,
        request_type: time::REQUEST_TYPE,
        reply_type: time::REPLY_TYPE,
    })
    .unwrap();
    w.topic(&Topic {
        name: "a/x",
        topic_id: 0,
        type_hash: [0; 16],
        offer: Delivery::default(),
        seal: 0,
    })
    .unwrap();
    w.finish().unwrap().to_vec()
}

#[test]
fn a_node_keeps_site_time_and_stamps_with_it() {
    let client = bind(80, Vec::new());
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, client.local_addr().port()));
    let server = bind(81, vec![lo]);
    let source = GraphNode::new(&server, catalog()).unwrap();
    let serving = source.clone();
    thread::spawn(move || serving.run());
    source.serve_time(Duration::from_micros(5)).unwrap();
    client.wait_announce(&source.address(), T).unwrap();

    let clock = SiteClock::sync(&client, &source.address(), Duration::from_millis(1), T).unwrap();
    // Same machine, same clock: the offset is within the error, which is well under the budget.
    let err = clock.error();
    assert!(err < Duration::from_millis(1), "{err:?}");
    let off = (clock.now() - now_stamp()).abs();
    assert!(off < 2_000_000, "offset {off} ns");

    // A node stamping in site time. On loopback the offset is about 0, so compare with the
    // clock rather than the system clock.
    let node = GraphNode::new(&client, catalog()).unwrap();
    node.set_clock(Some(clock.clone()));
    let p = node.publisher(0).unwrap();
    let other = bind(
        82,
        vec![SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            client.local_addr().port(),
        ))],
    );
    let serving = node.clone();
    thread::spawn(move || serving.run());
    other.wait_announce(&node.address(), T).unwrap();
    let mut c = GraphClient::connect_network(&other, &node.address(), T).unwrap();
    c.subscribe(
        0,
        &Delivery {
            history: Some(1),
            ..Delivery::default()
        },
        T,
    )
    .unwrap();
    // Values are published once someone listens: the topic keeps no history.
    let before = clock.now();
    p.publish(b"y").unwrap();
    let after = clock.now();
    let v = c.recv(T).unwrap().expect("no value");
    assert!(
        (before..=after).contains(&v.stamp),
        "{before} {} {after}",
        v.stamp
    );
}

#[test]
fn no_time_service() {
    let client = bind(84, Vec::new());
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, client.local_addr().port()));
    let server = bind(85, vec![lo]);
    let mut buf = [0u8; 64];
    let empty = CatalogWriter::new(&mut buf).finish().unwrap().to_vec();
    let node = GraphNode::new(&server, empty).unwrap();
    assert!(node.serve_time(Duration::ZERO).is_err());
    let serving = node.clone();
    thread::spawn(move || serving.run());
    client.wait_announce(&node.address(), T).unwrap();
    let e = SiteClock::sync(&client, &node.address(), Duration::from_millis(1), T).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
}
