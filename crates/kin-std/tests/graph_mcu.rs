//! The microcontroller graph node (`kin_net::graph::mcu`, graph.md §15) on the no-heap `Node`
//! a firmware uses, driven over UDP in a thread, against an ordinary `GraphClient`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant as StdInstant};

use kin_net::graph::catalog::{self, CatalogWriter, Delivery, Reliability, Service, Topic};
use kin_net::graph::control::reason;
use kin_net::graph::mcu::McuGraph;
use kin_net::graph::service::status;
use kin_net::identity::{Address, Identity};
use kin_net::node::{IfaceParams, InlineFactory, Node, NodeConfig};
use kin_net::rng::Rng;
use kin_net::time::Instant;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{CallError, GraphClient};

#[path = "common/grant.rs"]
mod grant;

const T: Duration = Duration::from_secs(10);

/// As a firmware would size it: 4 sessions of 4 streams of 1 KiB.
type McuNode = Node<InlineFactory<1024, 4, 16, 8>, XorShift, 1, 4, 1, 8>;
type Graph = McuGraph<'static, 4, 4, 4, 2, 512>;

struct XorShift(u64);

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *b = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
    }
}

fn catalog() -> &'static [u8] {
    let mut buf = vec![0u8; 512];
    let mut w = CatalogWriter::new(&mut buf);
    // A sensor reading: latest only, at most 50 per second.
    w.topic(&Topic {
        name: "board/temp",
        topic_id: 0,
        type_hash: [1; 16],
        offer: Delivery {
            reliability: Some(Reliability::Latest),
            rate: Some(50),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap();
    // A counter: every value.
    w.topic(&Topic {
        name: "board/count",
        topic_id: 1,
        type_hash: [2; 16],
        offer: Delivery::default(),
        seal: 0,
    })
    .unwrap();
    w.service(&Service {
        name: "board/add",
        service_id: 7,
        request_type: [3; 16],
        reply_type: [4; 16],
    })
    .unwrap();
    let n = w.finish().unwrap().len();
    buf.truncate(n);
    Box::leak(buf.into_boxed_slice())
}

/// Runs the board: its node and graph over UDP, publishing every 10 ms, until `stop`.
fn board(sock: UdpSocket, peer: SocketAddr, stop: Arc<AtomicBool>) -> Address {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let mut cfg = NodeConfig::new();
            cfg.max_packet_size = 1200;
            // Peers open the control stream and one call at a time; values are ours.
            cfg.transport.max_streams_bidi = Some(2);
            cfg.transport.max_streams_uni = Some(0);
            let mut node: Box<McuNode> = Box::new(Node::new(
                Identity::from_seed(&[0x77; 32]),
                XorShift(0x1234_5678),
                InlineFactory,
                cfg,
            ));
            let _ = node.set_interface(0, IfaceParams::DEFAULT);
            let dest = node.add_destination(catalog::SERVICE_NAME).unwrap();
            tx.send(node.destination_address(dest).unwrap()).unwrap();
            let mut graph = Graph::new(catalog(), node.destination_address(dest).unwrap()).unwrap();
            let app = graph.app_data();
            let start = StdInstant::now();
            let now = || Instant(start.elapsed().as_micros() as u64);
            let (mut next_pub, mut next_announce, mut n) = (now(), now(), 0u32);
            let mut serve = |id: u64, req: &[u8], reply: &mut [u8]| -> Result<usize, u8> {
                if id != 7 || req.len() != 8 {
                    return Err(status::BAD_REQUEST);
                }
                let a = i32::from_le_bytes(req[..4].try_into().unwrap());
                let b = i32::from_le_bytes(req[4..].try_into().unwrap());
                reply[..4].copy_from_slice(&(a + b).to_le_bytes());
                Ok(4)
            };
            sock.set_read_timeout(Some(Duration::from_millis(1)))
                .unwrap();
            let (mut buf, mut out) = ([0u8; 2048], [0u8; 2048]);
            while !stop.load(Ordering::Relaxed) {
                if let Ok((k, _)) = sock.recv_from(&mut buf) {
                    node.handle_packet(now(), 0, 0, &mut buf[..k]);
                }
                if now() >= next_announce {
                    let _ = node.announce(now(), dest, &app);
                    next_announce = Instant(now().0 + 500_000);
                }
                if now() >= next_pub {
                    let stamp = start.elapsed().as_nanos() as i64;
                    graph.publish(&mut node, now(), 0, stamp, &n.to_le_bytes());
                    graph.publish(&mut node, now(), 1, stamp, &n.to_le_bytes());
                    n += 1;
                    next_pub = Instant(now().0 + 10_000);
                }
                while let Some(e) = node.poll_event() {
                    graph.handle(&mut node, &e, &mut serve);
                }
                while let Some(t) = node.poll_transmit(now(), &mut out) {
                    // One peer, whatever the destination.
                    let _ = (t.dest, sock.send_to(&out[..t.len], peer));
                }
            }
        })
        .unwrap();
    rx.recv().unwrap()
}

#[test]
fn a_board_publishes_and_serves() {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let board_addr = sock.local_addr().unwrap();
    let mut cfg = EndpointConfig::new([0x78; 32]);
    cfg.port = 0;
    cfg.peers = vec![board_addr];
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c.broadcast = false;
        c
    };
    let ep = Endpoint::bind(cfg).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()));
    let addr = board(sock, peer, stop.clone());

    // The announce carries the catalog hash, and the catalog comes over the control stream.
    let a = ep.wait_announce(&addr, T).unwrap();
    let mut c = GraphClient::connect(&ep, &addr, T).unwrap();
    let cat = c.catalog(T).unwrap();
    assert_eq!(cat, catalog());
    assert_eq!(
        catalog::hash_from_app_data(&a.app_data),
        Some(catalog::hash(catalog()))
    );

    // "Every value" of a "latest only" topic is refused; latest only is granted.
    let every = Delivery {
        reliability: Some(Reliability::Every),
        ..Delivery::default()
    };
    let e = c.subscribe(0, &every, T).unwrap_err();
    assert!(
        e.to_string()
            .ends_with(&format!("(reason {})", reason::DELIVERY)),
        "{e}"
    );
    // A topic the catalog doesn't have.
    let e = c.subscribe(5, &Delivery::default(), T).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    let g = c.subscribe(0, &Delivery::default(), T).unwrap();
    assert_eq!(g.reliability, Some(Reliability::Latest));
    assert_eq!(g.rate, Some(50));
    // The counter, every value, in order and without gaps.
    c.subscribe(1, &Delivery::default(), T).unwrap();
    let (mut temps, mut counts) = (Vec::new(), Vec::new());
    let deadline = StdInstant::now() + T;
    while (temps.len() < 20 || counts.len() < 100) && StdInstant::now() < deadline {
        if let Some(v) = c.recv(T).unwrap() {
            let x = u32::from_le_bytes(v.data[..4].try_into().unwrap());
            match v.topic_id {
                0 => temps.push((v.seq, x)),
                1 => counts.push((v.seq, x)),
                _ => panic!("topic {}", v.topic_id),
            }
        }
    }
    assert!(
        temps.len() >= 20 && counts.len() >= 100,
        "{} {}",
        temps.len(),
        counts.len()
    );
    assert!(
        counts.windows(2).all(|w| w[1].0 == w[0].0 + 1),
        "{counts:?}"
    );
    // At most 50 a second: the board publishes 100 and skips about every other one.
    assert!(temps.windows(2).all(|w| w[1].0 > w[0].0), "{temps:?}");

    // A call (while values keep coming), an unknown service, a bad request.
    let mut req = 40i32.to_le_bytes().to_vec();
    req.extend(2i32.to_le_bytes());
    assert_eq!(c.call(7, &req, T).unwrap(), 42i32.to_le_bytes());
    assert!(matches!(c.call(9, &req, T), Err(CallError::Unknown)));
    assert!(matches!(
        c.call(7, &req[..3], T),
        Err(CallError::BadRequest)
    ));
    // A subscription and a call with a grant, which the board doesn't check (graph.md §12).
    let reply = grant::subscribe_and_call(&ep, &addr, 1, 7, &req);
    assert_eq!(reply, 42i32.to_le_bytes());

    // After unsubscribing, the counter stops coming.
    c.unsubscribe(1).unwrap();
    c.unsubscribe(0).unwrap();
    thread::sleep(Duration::from_millis(200));
    while c.recv(Duration::from_millis(50)).unwrap().is_some() {}
    assert!(c.recv(Duration::from_millis(300)).unwrap().is_none());
    stop.store(true, Ordering::Relaxed);
}
