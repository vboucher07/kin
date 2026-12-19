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
    cfg.driver = DriverOptions {
        threads: 1,
        broadcast: false,
        ..DriverOptions::default()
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
    let mut c = GraphClient::connect(&client, &node.address(), T).unwrap();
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
