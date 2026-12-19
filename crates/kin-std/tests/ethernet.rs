//! Raw Ethernet interfaces (`kin_std::iface::ethernet`) between two nodes on the two ends of a
//! veth pair. Needs `CAP_NET_RAW`, so it runs only when `KIN_TEST_ETH` names the pair:
//! `ip link add ve-a type veth peer name ve-b && ip link set ve-a up && ip link set ve-b up`,
//! then `KIN_TEST_ETH="ve-a ve-b"`.

use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::iface::ethernet::{DEFAULT_ETHERTYPE, EthernetConfig};
use kin_std::iface::{IfaceConfig, IfaceKind};

const APP: &str = "test.ethernet";
const T: Duration = Duration::from_secs(20);

fn bind(seed: u8, dev: &str) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = vec![IfaceConfig {
        name: "lan".into(),
        kind: IfaceKind::Ethernet(EthernetConfig {
            dev: dev.into(),
            ethertype: DEFAULT_ETHERTYPE,
        }),
        rate: Some(1_000_000_000),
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

#[test]
fn over_a_veth_pair() {
    let Some(devs) = std::env::var("KIN_TEST_ETH").ok() else {
        eprintln!("KIN_TEST_ETH not set: skipped");
        return;
    };
    let mut d = devs.split_whitespace();
    let (a, b) = (d.next().unwrap(), d.next().unwrap());
    let srv = bind(41, a);
    assert_eq!(srv.interfaces()[0].kind, "ethernet");
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let client = bind(42, b);
    client.wait_announce(&dest.address, T).unwrap();
    let len = 8 << 20;
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        s.write_all(&got.iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>())
            .unwrap();
        s.finish().unwrap();
        conn.wait_closed(Some(T)).unwrap();
    });
    let conn = client.connect(&dest.address, T).unwrap();
    let mut s = conn.open_stream().unwrap();
    let req: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
    s.write_all(&req).unwrap();
    s.finish().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), len);
    assert!(got.iter().zip(&req).all(|(g, r)| *g == r ^ 0x5a));
    conn.close().unwrap();
    h.join().unwrap();
}
