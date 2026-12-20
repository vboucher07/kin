//! KISS interfaces (`kin_std::iface::kiss`) through a stand-in for a radio channel: a TCP
//! server that passes every byte one station sends to all the others, as TNCs on one
//! frequency would, optionally at a radio's speed.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::iface::kiss::{KissConfig, KissTarget};
use kin_std::iface::{IfaceConfig, IfaceKind};

const APP: &str = "test.kiss";

/// A channel for `stations` TNC connections; `bytes_per_sec` paces delivery (0: no limit).
fn channel(stations: usize, bytes_per_sec: u64) -> String {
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
        // One transmitter at a time, as on a radio channel.
        let air = Arc::new(Mutex::new(()));
        for (i, mut c) in conns.into_iter().enumerate() {
            let (outs, air) = (outs.clone(), air.clone());
            thread::spawn(move || {
                let mut b = [0u8; 512];
                while let Ok(k) = c.read(&mut b) {
                    if k == 0 {
                        break;
                    }
                    let _on_air = air.lock().unwrap();
                    if let Some(us) = (k as u64 * 1_000_000).checked_div(bytes_per_sec) {
                        thread::sleep(Duration::from_micros(us));
                    }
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

fn station(seed: u8, addr: &str, node: Option<u8>, rate: u64, mtu: Option<u16>) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = vec![IfaceConfig {
        name: "radio".into(),
        kind: IfaceKind::Kiss(KissConfig {
            target: KissTarget::Tcp(addr.into()),
            port: 0,
            node,
        }),
        rate: Some(rate),
        cost: None,
        relay: true,
        relay_share: None,
        relay_policy: kin_net::node::RelayPolicy::Cap,
        mtu,
        key_file: None,
        area: None,
        arq: false,
    }];
    Endpoint::bind(cfg).unwrap()
}

/// `srv` answers one stream with the bytes XORed; `client` checks the answer.
fn exchange(srv: Endpoint, client: &Endpoint, len: usize, t: Duration) {
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_secs(2))
        .unwrap();
    client.wait_announce(&dest.address, t).unwrap();
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(t).unwrap();
        let mut s = conn.accept_stream_timeout(t).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        s.write_all(&got.iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>())
            .unwrap();
        s.finish().unwrap();
        conn.wait_closed(Some(t)).unwrap();
    });
    let conn = client.connect(&dest.address, t).unwrap();
    let mut s = conn.open_stream().unwrap();
    let req: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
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
fn two_stations() {
    let ch = channel(2, 0);
    let (a, b) = (
        station(51, &ch, None, 10_000_000, None),
        station(52, &ch, None, 10_000_000, None),
    );
    exchange(a, &b, 256 << 10, Duration::from_secs(20));
}

#[test]
fn three_stations_with_addresses() {
    let ch = channel(3, 0);
    let a = station(53, &ch, Some(1), 10_000_000, None);
    let b = station(54, &ch, Some(2), 10_000_000, None);
    let _c = station(55, &ch, Some(3), 10_000_000, None);
    exchange(a, &b, 64 << 10, Duration::from_secs(20));
}

/// A 9600 bit/s channel (1200 bytes/s): the handshake, timers and retransmissions have to
/// cope with packets that take a quarter of a second on the air.
#[test]
fn slow_channel() {
    let ch = channel(2, 1_200);
    let t = Duration::from_secs(120);
    let a = station(56, &ch, None, 9_600, Some(256));
    let b = station(57, &ch, None, 9_600, Some(256));
    let start = Instant::now();
    exchange(a, &b, 8 << 10, t);
    eprintln!("8 KiB each way at 9600 bit/s: {:?}", start.elapsed());
}

/// Group values (graph.md §8.3): one frame on the channel reaches every station that joined
/// the group, and no other.
#[test]
fn group_values_reach_who_joined() {
    let ch = channel(4, 0);
    let a = station(61, &ch, Some(1), 10_000_000, None);
    let b = station(62, &ch, Some(2), 10_000_000, None);
    let c = station(63, &ch, Some(3), 10_000_000, None);
    let d = station(64, &ch, Some(4), 10_000_000, None);
    let g = [9u8; 8];
    let rb = b.join_group(g).unwrap();
    let rc = c.join_group(g).unwrap();
    // A second receiver of the same group on one endpoint gets its own copy.
    let rc2 = c.join_group(g).unwrap();
    let rd = d.join_group([8u8; 8]).unwrap();
    let max = a
        .group_capable(0)
        .unwrap()
        .expect("a radio channel carries group values");
    assert!(max >= 200, "{max}");
    for i in 0..5u8 {
        a.send_group(0, g, &[i; 40]).unwrap();
    }
    for r in [&rb, &rc, &rc2] {
        for i in 0..5u8 {
            let v = r
                .recv(Some(Duration::from_secs(5)))
                .unwrap()
                .expect("a group value");
            assert_eq!((v.iface, v.group, v.payload), (0, g, vec![i; 40]));
        }
    }
    assert_eq!(rd.recv(Some(Duration::from_millis(300))).unwrap(), None);
    // Too large for the interface.
    let err = a.send_group(0, g, &vec![0; max + 1]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    // Once its last receiver is gone, the endpoint has left the group.
    drop(rb);
    let rb = b.join_group([7u8; 8]).unwrap();
    a.send_group(0, g, b"late").unwrap();
    assert_eq!(
        rc.recv(Some(Duration::from_secs(5)))
            .unwrap()
            .map(|v| v.payload),
        Some(b"late".to_vec())
    );
    assert_eq!(rb.recv(Some(Duration::from_millis(300))).unwrap(), None);
    assert!(b.stats().unwrap().node.packets_dropped > 0);
}
