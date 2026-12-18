//! Areas and the DHT through `kin-std` (docs/milestone-5.md, M5 step 5): endpoints on
//! loopback configured like the daemon's config file (`area=`, `area-cert`, `global`), two
//! areas joined by a backbone link between their boundaries.
//!
//! ```text
//!   n1 ── ba ═══ bb ── n2        (─ area link, ═ backbone)
//! ```
//! n2's destination is global; n1 reaches it with no configuration, through ba's DHT lookup.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use kin_net::area::AreaCert;
use kin_net::identity::Identity;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{AreaSetup, Endpoint, EndpointConfig};
use kin_std::iface::{Broadcast, IfaceArea, IfaceConfig, IfaceKind};

const APP: &str = "test.areas";
const T: Duration = Duration::from_secs(10);

fn udp(name: &str, peers: Vec<SocketAddr>, area: Option<IfaceArea>) -> IfaceConfig {
    let mut c = IfaceConfig::udp_any(0);
    c.name = name.into();
    c.kind = IfaceKind::Udp {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        broadcast: Broadcast::Off,
        peers,
        peer_names: Vec::new(),
        keepalive: None,
        discover: None,
    };
    c.area = area;
    c
}

fn bind(seed: u8, ifaces: Vec<IfaceConfig>, area: AreaSetup) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = ifaces;
    cfg.area = area;
    cfg.driver = DriverOptions {
        threads: 1,
        ..DriverOptions::default()
    };
    Endpoint::bind(cfg).unwrap()
}

fn local(ep: &Endpoint, iface: usize) -> SocketAddr {
    ep.interfaces()[iface].local.unwrap()
}

fn cert(area_seed: u8, node_seed: u8) -> AreaCert {
    let area = Identity::from_seed(&[area_seed; 32]);
    AreaCert::issue(
        &area,
        &Identity::from_seed(&[node_seed; 32]).public_key(),
        u32::MAX,
    )
}

fn named(n: &str) -> Option<IfaceArea> {
    Some(IfaceArea::Named(n.into()))
}

struct World {
    ba: Endpoint,
    bb: Endpoint,
    n1: Endpoint,
    n2: Endpoint,
}

/// ba and bb get their backbone sockets first, then their area sockets; n1 and n2 point at
/// their boundary's area socket, and each boundary at its node's.
fn world(base: u8) -> World {
    let (sa, sb, s1, s2) = (base, base + 1, base + 2, base + 3);
    // Bind the boundaries with no peers on their area side first, to learn the ports.
    let n1 = bind(s1, vec![udp("lan", vec![], None)], AreaSetup::default());
    let n2_setup = AreaSetup {
        global: vec![APP.into()],
        ..AreaSetup::default()
    };
    let n2 = bind(s2, vec![udp("lan", vec![], None)], n2_setup);
    let bb_bb = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bb_port = bb_bb.local_addr().unwrap();
    drop(bb_bb);
    let ba = bind(
        sa,
        vec![
            udp("home", vec![local(&n1, 0)], named("home")),
            udp("bb", vec![bb_port], Some(IfaceArea::Backbone)),
        ],
        AreaSetup {
            cert: Some(cert(0xa1, sa)),
            ..AreaSetup::default()
        },
    );
    let mut bbc = udp("bb", vec![local(&ba, 1)], Some(IfaceArea::Backbone));
    if let IfaceKind::Udp { bind, .. } = &mut bbc.kind {
        *bind = bb_port;
    }
    let bb = bind(
        sb,
        vec![udp("friend", vec![local(&n2, 0)], named("friend")), bbc],
        AreaSetup {
            cert: Some(cert(0xb1, sb)),
            ..AreaSetup::default()
        },
    );
    n1.add_peer(local(&ba, 0)).unwrap();
    n2.add_peer(local(&bb, 0)).unwrap();
    World { ba, bb, n1, n2 }
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < T, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// n1 reaches n2's global destination in another area: status shows the areas, the boundary's
/// area route and DHT node; the session works; `trace` answers at every hop.
#[test]
fn cross_area_session_trace_and_status() {
    let w = world(0x10);
    let dest = w.n2.add_destination(APP).unwrap();
    w.n2.announce_every(&dest, b"", Duration::from_millis(300))
        .unwrap();
    // The boundaries hear each other's area announce; the nodes learn their area.
    wait("area routes", || {
        w.ba.status().unwrap().area.routes.len() == 1
            && w.bb.status().unwrap().area.routes.len() == 1
    });
    wait("n1's area", || w.n1.status().unwrap().area.area.is_some());
    wait("n2's area", || w.n2.status().unwrap().area.area.is_some());
    let s = w.ba.status().unwrap();
    assert!(s.area.boundary);
    assert_eq!(s.area.iface_areas, vec![1, kin_net::node::AREA_BACKBONE]);
    assert_eq!(s.area.area, Some(cert(0xa1, 0x10).area_id()));
    assert!(s.area.dht.is_some());
    assert_eq!(
        w.n1.status().unwrap().area.area,
        Some(cert(0xa1, 0x10).area_id())
    );
    // bb publishes n2's destination (global through `global APP`).
    wait("published", || {
        w.bb.status()
            .unwrap()
            .area
            .dht
            .is_some_and(|d| d.stats.published > 0)
    });
    // n1 never heard it; its path request makes ba look it up.
    assert!(
        !w.n1
            .status()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.address == dest.address)
    );
    let t0 = Instant::now();
    let c = {
        let mut r = Err(std::io::Error::other("not tried"));
        while t0.elapsed() < T {
            r = w.n1.connect(&dest.address, Duration::from_secs(2));
            if r.is_ok() {
                break;
            }
        }
        r.unwrap()
    };
    let srv = w.n2.accept_timeout(T).unwrap();
    c.send_datagram(b"hello across").unwrap();
    let mut buf = [0u8; 64];
    let n = srv.recv_datagram_timeout(&mut buf, T).unwrap();
    assert_eq!(&buf[..n], b"hello across");
    let d = w.ba.status().unwrap().area.dht.unwrap();
    assert!(d.stats.found >= 1, "{d:?}");
    // trace: ba, bb (relays), then n2.
    let mut hops = Vec::new();
    for ttl in 1..=3 {
        hops.push(c.trace(ttl, T).unwrap());
    }
    assert!(hops.iter().all(Option::is_some), "{hops:?}");
    assert!(
        !hops[0].unwrap().destination && !hops[1].unwrap().destination,
        "{hops:?}"
    );
    assert!(hops[2].unwrap().destination, "{hops:?}");
    // A lookup on a node without a DHT node is refused.
    assert!(w.n1.lookup_destination(&dest.address).is_err());
}

/// The config file's area directives parse into what the endpoint needs.
#[test]
fn config_file_area_directives() {
    use kin_std::iface::NetConfig;
    let c = NetConfig::parse(
        "area-cert ba.cert\narea-hint 203.0.113.5:4243\ndirect-links 4\ndht-key dht.key\n\
         global kin.web\nglobal kin.files\n\
         iface home udp bind=0.0.0.0:4243 area=home\n\
         iface bb udp bind=0.0.0.0:4244 area=backbone\n\
         iface lab udp bind=0.0.0.0:4245 area=lab\n\
         iface flat udp bind=0.0.0.0:4246\n",
    )
    .unwrap();
    assert_eq!(
        c.area_cert.as_deref(),
        Some(std::path::Path::new("ba.cert"))
    );
    assert_eq!(c.area_hint, Some("203.0.113.5:4243".parse().unwrap()));
    assert_eq!(c.direct_links, 4);
    assert_eq!(c.global, vec!["kin.web".to_string(), "kin.files".into()]);
    assert_eq!(
        kin_std::iface::area_numbers(&c.ifaces),
        vec![1, kin_net::node::AREA_BACKBONE, 2, 0]
    );
    // A boundary needs a backbone interface.
    let e = NetConfig::parse("area-cert x\niface a udp bind=0.0.0.0:1 area=home\n").unwrap_err();
    assert!(e[0].message.contains("backbone"), "{e:?}");
    let e = NetConfig::parse("iface a udp bind=0.0.0.0:1 area=Home\n").unwrap_err();
    assert!(e[0].message.contains("area"), "{e:?}");
    assert!(NetConfig::parse("dht maybe\n").is_err());
}
