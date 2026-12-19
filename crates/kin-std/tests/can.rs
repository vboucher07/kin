//! CAN interfaces (`kin_std::iface::can`) between two nodes on one bus. Needs a SocketCAN
//! device, so it runs only when `KIN_TEST_CAN_DEV` names one (a `vcan` device with
//! `mtu 72` covers CAN FD: `ip link add vcan0 type vcan && ip link set vcan0 mtu 72 up`).

use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::iface::can::CanConfig;
use kin_std::iface::{IfaceConfig, IfaceKind};

const APP: &str = "test.can";
const T: Duration = Duration::from_secs(20);

fn bind(seed: u8, node: u8, fd: bool, dev: &str) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = vec![IfaceConfig {
        name: "bus".into(),
        kind: IfaceKind::Can(CanConfig {
            dev: dev.into(),
            node,
            fd,
            frame_len: if fd { 64 } else { 8 },
            // Each test on its own prefix, so they can share the device.
            prefix: if fd { 0x0B2 } else { 0x0B3 },
        }),
        rate: Some(if fd { 20_000_000 } else { 4_000_000 }),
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

fn exchange(fd: bool, len: usize) {
    let Some(dev) = std::env::var("KIN_TEST_CAN_DEV").ok() else {
        eprintln!("KIN_TEST_CAN_DEV not set: skipped");
        return;
    };
    let seed = if fd { 1 } else { 3 };
    let srv = bind(seed, 1, fd, &dev);
    assert_eq!(srv.interfaces()[0].kind, "can");
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let client = bind(seed + 1, 2, fd, &dev);
    client.wait_announce(&dest.address, T).unwrap();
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
    let req: Vec<u8> = (0..len).map(|i| (i * 17) as u8).collect();
    s.write_all(&req).unwrap();
    s.finish().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), len);
    assert!(got.iter().zip(&req).all(|(g, r)| *g == r ^ 0x5a));
    conn.close().unwrap();
    h.join().unwrap();
}

#[test]
fn over_can_fd() {
    exchange(true, 512 << 10);
}

#[test]
fn over_classic_can() {
    exchange(false, 64 << 10);
}
