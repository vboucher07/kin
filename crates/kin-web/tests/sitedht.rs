//! kin.web N7: a site found by its site ID alone from another area.
//!
//! ```text
//!   n1 ── ba ═══ bb ── n2        (─ area link, ═ backbone)
//! ```
//! Both boundaries run the DHT gateway. n2 serves a site: it puts the record through bb's
//! gateway and makes its `kin.web` global; n1 knows only the site ID: it gets the record
//! through ba's gateway, resolves the host and connects to n2. With version-2 addresses
//! the record carries n2's post-quantum ID, n2 puts its pq-dest
//! record through bb's gateway, and ba checks n2's locator against it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use kin_apps::web::base32_encode;
use kin_apps::web::names::{Label, Location, Serving, SiteRecord, Target};
use kin_crypto::ed25519::SigningKey;
use kin_net::area::AreaCert;
use kin_net::identity::Identity;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{AreaSetup, Endpoint, EndpointConfig};
use kin_std::iface::{Broadcast, IfaceArea, IfaceConfig, IfaceKind};
use kin_web::names::{Resolved, Store};
use kin_web::sitedht;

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
    bind_v(seed, ifaces, area, false)
}

fn bind_v(seed: u8, ifaces: Vec<IfaceConfig>, area: AreaSetup, address_v2: bool) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.address_v2 = address_v2;
    cfg.interfaces = ifaces;
    cfg.area = area;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c
    };
    Endpoint::bind(cfg).unwrap()
}

fn local(ep: &Endpoint, iface: usize) -> SocketAddr {
    ep.interfaces()[iface].local.unwrap()
}

fn boundary(seed: u8, area_seed: u8) -> AreaSetup {
    let area = Identity::from_seed(&[area_seed; 32]);
    {
        let mut c = AreaSetup::default();
        c.cert = Some(AreaCert::issue(
            &area,
            &Identity::from_seed(&[seed; 32]).public_key(),
            u32::MAX,
        ));
        c.site_check = Some(sitedht::check);
        c
    }
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < T, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn hears_gateway(ep: &Endpoint) -> bool {
    let h = kin_net::identity::NameHash::of(sitedht::SERVICE_DHT);
    ep.status().unwrap().routes.iter().any(|r| r.name_hash == h)
}

/// A record for site `seed` served by node key `node` (found by `mesh`), signed.
fn record(seed: u8, node: [u8; 32], version: u64) -> ([u8; 32], Vec<u8>) {
    record_pq(seed, node, None, version)
}

fn record_pq(
    seed: u8,
    node: [u8; 32],
    pq_id: Option<[u8; 32]>,
    version: u64,
) -> ([u8; 32], Vec<u8>) {
    let now = kin_web::names::now();
    let site = SigningKey::from_seed(&[seed; 32]).public_key();
    let r = SiteRecord {
        site,
        version,
        issued: now,
        expires: now + 3600,
        labels: vec![Label {
            name: String::new(),
            target: Target::Serve(vec![node]),
        }],
        serving: vec![Serving {
            key: node,
            weight: 1,
            expires: 0,
            locations: vec![Location::Mesh],
            pq_id,
        }],
        domains: Vec::new(),
        rotated_from: None,
        display: None,
        moved_to: None,
        graph: Vec::new(),
        time_source: None,
        types: None,
    };
    (r.id(), r.sign(&[seed; 32]))
}

#[test]
fn site_found_by_id_from_another_area() {
    run(0x30, false);
}

#[test]
fn site_served_by_a_version_2_node() {
    run(0x40, true);
}

fn run(base: u8, v2: bool) {
    let (sa, sb, s1, s2) = (base, base + 1, base + 2, base + 3);
    let n1 = bind(s1, vec![udp("lan", vec![], None)], AreaSetup::default());
    let n2 = bind_v(s2, vec![udp("lan", vec![], None)], AreaSetup::default(), v2);
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bb_port = probe.local_addr().unwrap();
    drop(probe);
    let ba = bind(
        sa,
        vec![
            udp(
                "home",
                vec![local(&n1, 0)],
                Some(IfaceArea::Named("home".into())),
            ),
            udp("bb", vec![bb_port], Some(IfaceArea::Backbone)),
        ],
        boundary(sa, 0xa1),
    );
    let mut bbc = udp("bb", vec![local(&ba, 1)], Some(IfaceArea::Backbone));
    if let IfaceKind::Udp { bind, .. } = &mut bbc.kind {
        *bind = bb_port;
    }
    let bb = bind(
        sb,
        vec![
            udp(
                "friend",
                vec![local(&n2, 0)],
                Some(IfaceArea::Named("friend".into())),
            ),
            bbc,
        ],
        boundary(sb, 0xb1),
    );
    n1.add_peer(local(&ba, 0)).unwrap();
    n2.add_peer(local(&bb, 0)).unwrap();
    for b in [&ba, &bb] {
        let ep = b.clone();
        std::thread::spawn(move || sitedht::serve_gateway(ep, Duration::from_millis(300)));
    }
    wait("the boundaries' area routes", || {
        ba.status().unwrap().area.routes.len() == 1 && bb.status().unwrap().area.routes.len() == 1
    });
    wait("n1 hears ba's gateway", || hears_gateway(&n1));
    wait("n2 hears bb's gateway", || hears_gateway(&n2));

    // n2 serves the site: kin.web global, the record put through bb's gateway.
    let node = Identity::from_seed(&[s2; 32]).public_key().0;
    let web = n2.add_destination(kin_apps::web::SERVICE_WEB).unwrap();
    n2.set_destination_global(&web, true).unwrap();
    n2.announce_every(&web, b"", Duration::from_millis(300))
        .unwrap();
    let pq_id = n2.pq_id().map(|p| p.0);
    assert_eq!(pq_id.is_some(), v2);
    let (id, rec) = record_pq(base ^ 0x5a, node, pq_id, 1);
    assert!(rec.len() <= sitedht::MAX_DHT_RECORD, "{} bytes", rec.len());
    let how = sitedht::put(&n2, &id, &rec).unwrap();
    assert!(how.contains("gateway"), "{how}");
    // A record that isn't the site's (stored under another site ID) is refused.
    let (other, _) = record(base ^ 0x5b, node, 1);
    assert!(sitedht::put(&n2, &other, &rec).is_err());

    // n1: by site ID alone.
    let got = sitedht::get(&n1, &id).unwrap();
    assert_eq!(got.as_deref(), Some(&rec[..]));
    assert_eq!(sitedht::get(&n1, &other).unwrap(), None);
    // The boundary itself looks up through its own DHT node.
    assert_eq!(sitedht::get(&ba, &id).unwrap().as_deref(), Some(&rec[..]));

    // The resolver: no cache, no hints → the DHT; then n2's kin.web across the areas.
    let dir = std::env::temp_dir().join(format!("kin-web-sitedht-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::in_dir(&dir);
    let host = base32_encode(&id);
    let r = kin_web::names::resolve(&n1, &host, &Default::default(), &store, None).unwrap();
    let Resolved::Site { site, serving, .. } = r else {
        panic!("not a site: {r:?}");
    };
    assert_eq!(site, id);
    assert_eq!(serving[0].key, node);
    assert_eq!(serving[0].pq_id, pq_id);
    if v2 {
        // n2's post-quantum record, through bb's gateway (a node without a DHT node).
        wait("n2 knows its area", || {
            n2.status().unwrap().area.area.is_some()
        });
        assert_eq!(sitedht::put_pq_dests(&n2).unwrap(), 1);
    }
    let (addr, c) = kin_web::names::connect_serving(&n1, &serving).unwrap();
    let _ = c.close();
    assert_eq!(addr, n2.address_of(kin_apps::web::SERVICE_WEB));
    let st = ba.status().unwrap().area.dht.unwrap().stats;
    assert_eq!(st.pq_refused, 0);
    assert_eq!(st.pq_matched, u64::from(v2), "{st:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
