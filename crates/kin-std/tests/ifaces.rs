//! Several interfaces per node (`kin_std::iface`, M3 step 1): TCP-only links, a server
//! reachable over UDP and TCP at once, two UDP sockets, and a TCP link that comes up late.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread;
use std::time::Duration;

use kin_net::identity::Address;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::iface::{Broadcast, IfaceConfig, IfaceKind};

const APP: &str = "test.ifaces";
const T: Duration = Duration::from_secs(10);

fn udp(name: &str, ip: [u8; 4], peers: Vec<SocketAddr>) -> IfaceConfig {
    IfaceConfig {
        name: name.into(),
        kind: IfaceKind::Udp {
            bind: SocketAddr::from((ip, 0)),
            broadcast: Broadcast::Off,
            peers,
            peer_names: Vec::new(),
            keepalive: None,
            discover: None,
        },
        rate: None,
        cost: None,
        relay: true,
        relay_share: None,
        relay_policy: kin_net::node::RelayPolicy::Cap,
        mtu: None,
        key_file: None,
        area: None,
        arq: false,
    }
}

fn tcp(name: &str, listen: Option<SocketAddr>, connect: &[String]) -> IfaceConfig {
    IfaceConfig {
        name: name.into(),
        kind: IfaceKind::Tcp {
            listen,
            connect: connect.to_vec(),
        },
        rate: None,
        cost: None,
        relay: true,
        relay_share: None,
        relay_policy: kin_net::node::RelayPolicy::Cap,
        mtu: None,
        key_file: None,
        area: None,
        arq: false,
    }
}

fn bind(seed: u8, threads: usize, ifaces: Vec<IfaceConfig>) -> Endpoint {
    bind_with(seed, threads, ifaces, None)
}

fn bind_with(
    seed: u8,
    threads: usize,
    ifaces: Vec<IfaceConfig>,
    configure_node: Option<fn(&mut kin_net::node::NodeConfig)>,
) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.configure_node = configure_node;
    cfg.interfaces = ifaces;
    cfg.driver = DriverOptions {
        threads,
        ..DriverOptions::default()
    };
    Endpoint::bind(cfg).unwrap()
}

fn local(ep: &Endpoint, iface: usize) -> SocketAddr {
    ep.interfaces()[iface].local.unwrap()
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u64).wrapping_mul(31) as u8 ^ tag)
        .collect()
}

/// Serves `n` connections: each sends a request stream, gets it back reversed-tagged.
fn serve(srv: Endpoint, n: usize) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut hs = Vec::new();
        for _ in 0..n {
            let conn = srv.accept_timeout(T).unwrap();
            hs.push(thread::spawn(move || {
                let mut s = conn.accept_stream_timeout(T).unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                let reply: Vec<u8> = got.iter().map(|b| b ^ 0x5a).collect();
                s.write_all(&reply).unwrap();
                s.finish().unwrap();
                conn.wait_closed(Some(T)).unwrap();
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        drop(srv);
    })
}

/// Connects to `addr`, sends `len` bytes and checks the reply.
fn exchange(c: &Endpoint, addr: &Address, tag: u8, len: usize) {
    let conn = c.connect(addr, T).unwrap();
    let mut s = conn.open_stream().unwrap();
    let req = pattern(tag, len);
    s.write_all(&req).unwrap();
    s.finish().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    let want: Vec<u8> = req.iter().map(|b| b ^ 0x5a).collect();
    assert!(got == want, "reply corrupted");
    conn.close().unwrap();
}

#[test]
fn tcp_only_link() {
    let srv = bind(
        1,
        1,
        vec![tcp("t", Some(SocketAddr::from(([127, 0, 0, 1], 0))), &[])],
    );
    let at = local(&srv, 0);
    assert_eq!(srv.interfaces()[0].kind, "tcp");
    assert_eq!(srv.local_addr(), at, "no UDP: local_addr is the listener");
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let client = bind(2, 1, vec![tcp("up", None, &[at.to_string()])]);
    let h = serve(srv, 1);
    let a = client.wait_announce(&dest.address, T).unwrap();
    assert_eq!(a.from, Some(at), "announce came over the TCP link");
    exchange(&client, &dest.address, 1, 3 << 20);
    h.join().unwrap();
}

#[test]
fn server_on_udp_and_tcp() {
    let udp_client = bind(3, 1, vec![udp("u", [127, 0, 0, 1], Vec::new())]);
    let srv = bind(
        4,
        3,
        vec![
            udp("lan", [127, 0, 0, 1], vec![local(&udp_client, 0)]),
            tcp("wan", Some(SocketAddr::from(([127, 0, 0, 1], 0))), &[]),
        ],
    );
    let names: Vec<&str> = srv.interfaces().iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["lan", "wan"]);
    // Loopback: 10 Gbit/s, cost 1.
    assert!(
        srv.interfaces()
            .iter()
            .all(|i| i.rate == 10_000_000_000 && i.cost == 1)
    );
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let tcp_client = bind(5, 1, vec![tcp("up", None, &[local(&srv, 1).to_string()])]);
    let h = serve(srv, 2);
    let t = thread::spawn({
        let addr = dest.address;
        move || {
            tcp_client.wait_announce(&addr, T).unwrap();
            exchange(&tcp_client, &addr, 2, 2 << 20);
        }
    });
    udp_client.wait_announce(&dest.address, T).unwrap();
    exchange(&udp_client, &dest.address, 3, 2 << 20);
    t.join().unwrap();
    h.join().unwrap();
}

#[test]
fn two_udp_sockets() {
    // Linux routes all of 127.0.0.0/8 on loopback; macOS only configures 127.0.0.1 by default,
    // so use a second ephemeral port on 127.0.0.1 there.
    let ip2 = if cfg!(target_os = "linux") {
        [127, 0, 0, 2]
    } else {
        [127, 0, 0, 1]
    };
    let c1 = bind(6, 1, vec![udp("u", [127, 0, 0, 1], Vec::new())]);
    let c2 = bind(7, 1, vec![udp("u", ip2, Vec::new())]);
    let srv = bind(
        8,
        1,
        vec![
            udp("a", [127, 0, 0, 1], vec![local(&c1, 0)]),
            udp("b", ip2, vec![local(&c2, 0)]),
        ],
    );
    let (a, b) = (local(&srv, 0), local(&srv, 1));
    assert_ne!(a, b);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let h = serve(srv, 2);
    assert_eq!(c1.wait_announce(&dest.address, T).unwrap().from, Some(a));
    assert_eq!(c2.wait_announce(&dest.address, T).unwrap().from, Some(b));
    exchange(&c1, &dest.address, 4, 1 << 20);
    exchange(&c2, &dest.address, 5, 1 << 20);
    h.join().unwrap();
}

#[test]
fn tcp_connector_waits_for_the_listener() {
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let at = SocketAddr::from(([127, 0, 0, 1], port));
    // Nothing listens yet: the connector retries (1 s, then 2 s).
    let client = bind(9, 1, vec![tcp("up", None, &[at.to_string()])]);
    thread::sleep(Duration::from_millis(300));
    let srv = bind(10, 1, vec![tcp("t", Some(at), &[])]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let h = serve(srv, 1);
    client.wait_announce(&dest.address, T).unwrap();
    exchange(&client, &dest.address, 6, 64 << 10);
    h.join().unwrap();
}

/// M3 step 3 over real sockets: a hub with one TCP listener relays the announce of a node on
/// one connection to the others (except back to the sender), and answers a late joiner's
/// path request from its table.
#[test]
fn hub_relays_announces_and_answers_path_requests() {
    let hub = bind(
        11,
        1,
        vec![tcp("t", Some(SocketAddr::from(([127, 0, 0, 1], 0))), &[])],
    );
    let at = local(&hub, 0);
    let a = bind(12, 1, vec![tcp("up", None, &[at.to_string()])]);
    let c = bind(13, 1, vec![tcp("up", None, &[at.to_string()])]);
    let dest = c.add_destination(APP).unwrap();
    c.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    hub.wait_announce(&dest.address, T).unwrap();
    // A was connected: the hub's relayed copy (or its answer to A's request) arrives.
    let got = a.wait_announce(&dest.address, T).unwrap();
    assert_eq!(got.from, Some(at), "heard through the hub");
    // C stops repeating (one last announce now, then hourly), so the late joiner can only learn
    // of it by asking. Before, a fresh copy relayed by the hub sometimes beat the request, and
    // `requests_answered` stayed 0 (about 1 run in 3).
    c.announce_every(&dest, b"", Duration::from_secs(3600))
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    // A late joiner asks and gets the hub's cached copy at once (no 30 s forwarding window).
    let d = bind(14, 1, vec![tcp("up", None, &[at.to_string()])]);
    let t0 = std::time::Instant::now();
    let got = d.wait_announce(&dest.address, T).unwrap();
    assert_eq!(got.from, Some(at));
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let s = hub.stats().unwrap().node;
    assert!(s.announces_relayed >= 1, "{s:?}");
    assert!(s.requests_answered >= 1, "{s:?}");
}

/// Sessions through a relay (M3 step 4): A and C only know the hub, which forwards the
/// handshake and the data by label switching. `threads` > 1 puts the relay's labels on
/// several shards.
fn sessions_through_tcp_hub(threads: usize) {
    let hub = bind(
        21,
        threads,
        vec![tcp("t", Some(SocketAddr::from(([127, 0, 0, 1], 0))), &[])],
    );
    let at = local(&hub, 0);
    let srv = bind(22, 1, vec![tcp("up", None, &[at.to_string()])]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    hub.wait_announce(&dest.address, T).unwrap();
    let h = serve(srv, 4);
    let a = bind(23, 1, vec![tcp("up", None, &[at.to_string()])]);
    for k in 0..4 {
        exchange(&a, &dest.address, k, 200_000);
    }
    h.join().unwrap();
    let s = hub.stats().unwrap().node;
    assert!(s.packets_relayed > 100, "{s:?}");
    assert_eq!(s.relay_refused, 0, "{s:?}");
}

#[test]
fn sessions_through_a_tcp_hub() {
    sessions_through_tcp_hub(1);
}

#[test]
fn sessions_through_a_sharded_tcp_hub() {
    sessions_through_tcp_hub(3);
}

/// The relay has one UDP socket (the driver's direct mode): it learns A and C from their
/// packets and forwards between them on the same socket.
#[test]
fn sessions_through_a_one_socket_udp_relay() {
    let relay = bind(31, 1, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let at = local(&relay, 0);
    let srv = bind(32, 1, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    relay.wait_announce(&dest.address, T).unwrap();
    let h = serve(srv, 2);
    let a = bind(33, 1, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    exchange(&a, &dest.address, 1, 300_000);
    exchange(&a, &dest.address, 2, 10);
    h.join().unwrap();
    let s = relay.stats().unwrap().node;
    assert!(s.packets_relayed > 100, "{s:?}");
}

/// `kin trace` (docs/milestone-4.5.md §3) over real sockets: TTL 1 is answered by the relay,
/// TTL 2 by the destination.
#[test]
fn trace_through_a_udp_relay() {
    let relay = bind(36, 1, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let at = local(&relay, 0);
    let srv = bind(37, 1, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    relay.wait_announce(&dest.address, T).unwrap();
    let a = bind(38, 1, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    a.wait_announce(&dest.address, T).unwrap();
    let c = a.connect(&dest.address, T).unwrap();
    let hop = c.trace(1, T).unwrap().expect("relay answers");
    assert!(!hop.destination, "{hop:?}");
    let hop = c.trace(2, T).unwrap().expect("destination answers");
    assert!(hop.destination, "{hop:?}");
    c.close().unwrap();
}

/// The same with sharded nodes (3 threads: 2 node shards): trace probes and answers go to the
/// shard that holds the session's or the relay label's link ID, not to shard 0.
#[test]
fn trace_through_a_sharded_udp_relay() {
    let relay = bind(46, 3, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let at = local(&relay, 0);
    let srv = bind(47, 3, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    relay.wait_announce(&dest.address, T).unwrap();
    let a = bind(48, 3, vec![udp("u", [127, 0, 0, 1], vec![at])]);
    a.wait_announce(&dest.address, T).unwrap();
    // Sessions land on both shards: trace each.
    for _ in 0..4 {
        let c = a.connect(&dest.address, T).unwrap();
        let hop = c.trace(1, T).unwrap().expect("relay answers");
        assert!(!hop.destination, "{hop:?}");
        let hop = c.trace(2, T).unwrap().expect("destination answers");
        assert!(hop.destination, "{hop:?}");
        c.close().unwrap();
    }
}

fn key_file(name: &str, key: Option<&[u8; 32]>) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("kin-ifaces-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    match key {
        Some(k) => {
            let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
            std::fs::write(&p, hex).unwrap();
        }
        None => {
            let _ = std::fs::remove_file(&p);
            kin_std::iface::netkey::NetKey::create(&p).unwrap();
        }
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn keyed(mut c: IfaceConfig, key: &std::path::Path) -> IfaceConfig {
    c.key_file = Some(key.to_path_buf());
    c
}

/// M3 step 6: a hub whose TCP interface has a network key relays sessions between nodes that
/// have the key; a node without it, or with another key, is cut off, and its announces never
/// reach the hub.
#[test]
fn network_key_on_a_tcp_hub() {
    let k = key_file("good", Some(&[0x42; 32]));
    let hub = bind(
        41,
        1,
        vec![keyed(
            tcp("t", Some(SocketAddr::from(([127, 0, 0, 1], 0))), &[]),
            &k,
        )],
    );
    assert!(hub.interfaces()[0].keyed);
    let at = local(&hub, 0);
    let srv = bind(42, 1, vec![keyed(tcp("up", None, &[at.to_string()]), &k)]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    hub.wait_announce(&dest.address, T).unwrap();
    let h = serve(srv, 1);

    // Strangers: no key, and another key. Their announces don't get through and their
    // sessions to `dest` fail.
    let other = key_file("other", None);
    for (seed, ifc) in [
        (43, tcp("up", None, &[at.to_string()])),
        (44, keyed(tcp("up", None, &[at.to_string()]), &other)),
    ] {
        let x = bind(seed, 1, vec![ifc]);
        let xd = x.add_destination(APP).unwrap();
        x.announce_every(&xd, b"", Duration::from_millis(100))
            .unwrap();
        assert!(
            hub.wait_announce(&xd.address, Duration::from_millis(1500))
                .is_err(),
            "stranger {seed}'s announce reached the hub"
        );
        assert!(
            x.connect(&dest.address, Duration::from_secs(2)).is_err(),
            "stranger {seed} got a session"
        );
    }

    let a = bind(45, 1, vec![keyed(tcp("up", None, &[at.to_string()]), &k)]);
    exchange(&a, &dest.address, 7, 200_000);
    h.join().unwrap();
    let s = hub.stats().unwrap().node;
    assert!(s.packets_relayed > 50, "{s:?}");
}

/// docs/milestone-4.5.md §7: a UDP relay with a network key. Every datagram carries the MAC:
/// nodes with the key get sessions through it (single- and multi-threaded), strangers get
/// nothing, and an unkeyed echo request goes unanswered (no reflection), while a keyed one
/// gets a keyed reply.
#[test]
fn network_key_on_a_udp_relay() {
    use kin_std::iface::netkey::{MAC_LEN, NetKey};
    let k = key_file("udp-good", Some(&[0x24; 32]));
    let hub = bind(51, 2, vec![keyed(udp("u", [127, 0, 0, 1], vec![]), &k)]);
    assert!(hub.interfaces()[0].keyed);
    let at = local(&hub, 0);
    let srv = bind(52, 1, vec![keyed(udp("u", [127, 0, 0, 1], vec![at]), &k)]);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    hub.wait_announce(&dest.address, T).unwrap();
    let h = serve(srv, 2);

    let other = key_file("udp-other", None);
    for (seed, ifc) in [
        (53, udp("u", [127, 0, 0, 1], vec![at])),
        (54, keyed(udp("u", [127, 0, 0, 1], vec![at]), &other)),
    ] {
        let x = bind(seed, 1, vec![ifc]);
        let xd = x.add_destination(APP).unwrap();
        x.announce_every(&xd, b"", Duration::from_millis(100))
            .unwrap();
        assert!(
            hub.wait_announce(&xd.address, Duration::from_millis(1500))
                .is_err(),
            "stranger {seed}'s announce reached the hub"
        );
        assert!(
            x.connect(&dest.address, Duration::from_secs(2)).is_err(),
            "stranger {seed} got a session"
        );
    }

    // Echo requests: unkeyed → silence; keyed → a keyed reply carrying our address.
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut req = [0u8; kin_net::wire::packet::ECHO_REQUEST_LEN];
    kin_net::wire::packet::write_echo_request(&mut req).unwrap();
    raw.send_to(&req, at).unwrap();
    let mut buf = [0u8; 64];
    assert!(raw.recv_from(&mut buf).is_err(), "unkeyed echo answered");
    let key = NetKey::new([0x24; 32]);
    let mut sealed = Vec::new();
    key.seal_into(&req, &mut sealed);
    raw.send_to(&sealed, at).unwrap();
    let (n, _) = raw.recv_from(&mut buf).expect("keyed echo answered");
    let body = key.open(&buf[..n]).expect("reply is keyed");
    assert!(
        n <= sealed.len(),
        "no amplification: {n} > {}",
        sealed.len()
    );
    assert!(n > MAC_LEN);
    let seen = kin_std::driver::decode_addr(kin_net::wire::packet::parse_echo_reply(body).unwrap());
    assert_eq!(seen, Some(raw.local_addr().unwrap()));

    for (seed, threads) in [(55, 1), (56, 3)] {
        let a = bind(
            seed,
            threads,
            vec![keyed(udp("u", [127, 0, 0, 1], vec![at]), &k)],
        );
        exchange(&a, &dest.address, seed, 300_000);
    }
    h.join().unwrap();
    let s = hub.stats().unwrap().node;
    assert!(s.packets_relayed > 100, "{s:?}");
}

/// M3 step 8 over real sockets: A downloads from the server through a UDP relay, the relay
/// dies, A's session ends within 3 s (path lost: A only receives, so it notices by probing
/// the silence), the relay comes back on the same port and A's [`Reconnecting`] session comes
/// back up through it.
#[test]
fn reconnect_after_the_relay_restarts() {
    use std::time::Instant;
    // Path repair off (milestone 4 §1): this pins the M3.5 close-and-reconnect path.
    let no_repair: Option<fn(&mut kin_net::node::NodeConfig)> = Some(|c| c.repair_ms = 0);
    let relay = bind(41, 1, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let at = local(&relay, 0);
    let srv = bind_with(42, 1, vec![udp("u", [127, 0, 0, 1], vec![at])], no_repair);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_secs(300))
        .unwrap();
    relay.wait_announce(&dest.address, T).unwrap();
    // The server sends until the session dies, on every session it accepts.
    let srv2 = srv.clone();
    thread::spawn(move || {
        while let Ok(conn) = srv2.accept() {
            thread::spawn(move || {
                let Ok(mut s) = conn.accept_stream_timeout(T) else {
                    return;
                };
                let chunk = pattern(9, 64 * 1024);
                while s.write_all(&chunk).is_ok() {}
            });
        }
    });
    let a = bind_with(43, 1, vec![udp("u", [127, 0, 0, 1], vec![at])], no_repair);
    let rc = a.reconnecting(&dest.address, 0, Duration::from_secs(20));
    let download = |rc: &kin_std::endpoint::Reconnecting, bytes: usize| -> io::Result<()> {
        let c = rc.get()?;
        let mut s = c.open_stream()?;
        s.write_all(b"go")?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0;
        while got < bytes {
            let n = s.read(&mut buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            got += n;
        }
        Ok(())
    };
    download(&rc, 4 << 20).unwrap();
    // Kill the relay mid-download.
    let killer = {
        let relay = relay.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            relay.shutdown();
            Instant::now()
        })
    };
    drop(relay);
    let err = download(&rc, usize::MAX).unwrap_err();
    let killed = killer.join().unwrap();
    let noticed = killed.elapsed();
    assert!(
        noticed <= Duration::from_secs(3),
        "noticed after {noticed:?} ({err})"
    );
    assert_eq!(
        rc.close_reason(),
        Some(kin_net::node::CloseReason::PathLost)
    );
    // Back on the same port, with the server as a static peer (as `m3-topo.sh` configures
    // relays): A's path request reaches the server, whose answer comes back through it.
    let mut cfg = EndpointConfig::new([41; 32]);
    cfg.interfaces = vec![udp("u", [127, 0, 0, 1], vec![local(&srv, 0)])];
    if let kin_std::iface::IfaceKind::Udp { bind, .. } = &mut cfg.interfaces[0].kind {
        *bind = at;
    }
    let relay = Endpoint::bind(cfg).unwrap();
    let back = Instant::now();
    download(&rc, 1 << 20).unwrap();
    assert_eq!(rc.connects(), 2);
    eprintln!(
        "noticed after {:.0} ms, reconnected and got 1 MiB {:.0} ms after the restart",
        noticed.as_secs_f64() * 1e3,
        back.elapsed().as_secs_f64() * 1e3
    );
    drop(relay);
}

/// Milestone 4 §1 (Q3) over real sockets: the client sits behind a NAT-like forwarder that
/// switches to a new outbound port mid-download (its old mapping gone). The server sees the
/// client's packets from a new address, validates it and moves the same session there; the
/// server application sees it in `Connection::path` (in process, or through the daemon).
#[test]
fn session_follows_a_nat_rebinding() {
    nat_rebinding(false);
}

#[test]
fn session_follows_a_nat_rebinding_daemon() {
    nat_rebinding(true);
}

fn nat_rebinding(daemon: bool) {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let lo = |s: &UdpSocket| s.local_addr().unwrap();
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let backs = Arc::new([
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ]);
    let (front_at, back_at) = (lo(&front), [lo(&backs[0]), lo(&backs[1])]);
    let client = bind(52, 1, vec![udp("u", [127, 0, 0, 1], vec![front_at])]);
    let client_at = local(&client, 0);
    let srv = bind(51, 1, vec![udp("u", [127, 0, 0, 1], vec![back_at[0]])]);
    let srv_at = local(&srv, 0);
    let current = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    // client → front → current back → server; server → back k → client while k is current.
    let mut hs = Vec::new();
    {
        let (front, backs, current, stop) =
            (front.clone(), backs.clone(), current.clone(), stop.clone());
        hs.push(thread::spawn(move || {
            front
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                if let Ok(n) = front.recv(&mut buf) {
                    let _ = backs[current.load(Ordering::Relaxed)].send_to(&buf[..n], srv_at);
                }
            }
        }));
    }
    for k in 0..2 {
        let (front, backs, current, stop) =
            (front.clone(), backs.clone(), current.clone(), stop.clone());
        hs.push(thread::spawn(move || {
            backs[k]
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                if let Ok(n) = backs[k].recv(&mut buf)
                    && current.load(Ordering::Relaxed) == k
                {
                    let _ = front.send_to(&buf[..n], client_at);
                }
            }
        }));
    }
    let sock = std::env::temp_dir()
        .join(format!("kin-ifaces-test-{}", std::process::id()))
        .join("d.sock");
    let (app, d) = if daemon {
        let d = kin_std::daemon::Daemon::start(
            srv.clone(),
            kin_std::daemon::DaemonConfig::new(sock.clone()),
        )
        .unwrap();
        (Endpoint::connect_daemon(d.path()).unwrap(), Some(d))
    } else {
        (srv.clone(), None)
    };
    let dest = app.add_destination(APP).unwrap();
    app.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    // The server application streams until the session dies.
    let (tx, rx) = std::sync::mpsc::channel();
    let app2 = app.clone();
    thread::spawn(move || {
        let conn = app2.accept().unwrap();
        let _ = tx.send(conn.clone());
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let chunk = pattern(3, 16 * 1024);
        while s.write_all(&chunk).is_ok() {}
    });
    client.wait_announce(&dest.address, T).unwrap();
    let conn = client.connect(&dest.address, T).unwrap();
    let mut s = conn.open_stream().unwrap();
    s.write_all(b"go").unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let mut read = |s: &mut kin_std::endpoint::Stream, bytes: usize| {
        let mut got = 0;
        while got < bytes {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "stream ended");
            got += n;
        }
    };
    read(&mut s, 1 << 20);
    let sconn = rx.recv_timeout(T).unwrap();
    assert_eq!(sconn.info().unwrap().remote, Some(back_at[0]));
    assert_eq!(sconn.path().repairs, 0);
    let t0 = std::time::Instant::now();
    current.store(1, Ordering::Relaxed);
    read(&mut s, 2 << 20);
    // (Only the new address reaches the client now, so the data came that way.)
    let st = srv.stats().unwrap().node;
    eprintln!(
        "2 MiB more {:?} after the rebinding; server: {} candidate(s), {} validated",
        t0.elapsed(),
        st.path_candidates,
        st.paths_validated
    );
    assert_eq!(st.paths_validated, 1);
    assert!(t0.elapsed() < Duration::from_secs(5));
    // The application sees the move (the daemon's PATH frame may still be on its way).
    let end = std::time::Instant::now() + T;
    while sconn.path().repairs == 0 && std::time::Instant::now() < end {
        thread::sleep(Duration::from_millis(10));
    }
    let p = sconn.path();
    assert_eq!(
        (p.repairing, p.repairs, p.remote),
        (false, 1, Some(back_at[1]))
    );
    assert_eq!(sconn.info().unwrap().remote, Some(back_at[1]));
    assert!(conn.close_reason().is_none());
    stop.store(true, Ordering::Relaxed);
    drop(conn);
    for h in hs {
        h.join().unwrap();
    }
    if let Some(d) = d {
        drop(sconn);
        drop(app);
        d.stop().unwrap();
        let _ = std::fs::remove_dir_all(sock.parent().unwrap());
    }
}

/// Milestone 4 Q6: a peer given by name (`peer=HOST:PORT`) is resolved and gets the
/// broadcasts, and a keepalive sends every peer an echo request that often.
#[test]
fn named_peer_and_keepalive() {
    use std::net::UdpSocket;
    let srv = bind(61, 1, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let srv_at = local(&srv, 0);
    let watcher = UdpSocket::bind("127.0.0.1:0").unwrap();
    let watch_at = watcher.local_addr().unwrap();
    let mut c = udp("u", [127, 0, 0, 1], vec![]);
    if let IfaceKind::Udp {
        peer_names,
        keepalive,
        ..
    } = &mut c.kind
    {
        *peer_names = vec![
            format!("localhost:{}", srv_at.port()),
            format!("localhost:{}", watch_at.port()),
        ];
        *keepalive = Some(Duration::from_millis(1000));
    }
    let client = bind(62, 1, vec![c]);
    let dest = client.add_destination(APP).unwrap();
    client
        .announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    // The server hears the announce: the name resolved.
    let a = srv.wait_announce(&dest.address, T).unwrap();
    assert_eq!(a.from, Some(local(&client, 0)));
    // The watcher gets the announces too, and keepalives (echo requests) about once a second.
    watcher
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let start = std::time::Instant::now();
    let (mut empty, mut other) = (0, 0);
    let mut buf = [0u8; 2048];
    while start.elapsed() < Duration::from_millis(2500) {
        match watcher.recv(&mut buf) {
            // Echo requests (Q7): control type, 20 bytes.
            Ok(20) if buf[0] >> 3 == 6 => empty += 1,
            Ok(_) => other += 1,
            Err(_) => {}
        }
    }
    eprintln!("watcher: {empty} keepalives, {other} other packets in 2.5 s");
    assert!((2..=4).contains(&empty), "{empty} keepalives");
    assert!(other > 0);
}

/// Milestone 4 Q7: two endpoints that only know a relay learn their addresses from its echo
/// replies, swap them in PATH_HINTs and punch: the session moves off the relay.
#[test]
fn hole_punch_moves_the_session_off_the_relay() {
    let relay = bind(71, 1, vec![udp("u", [127, 0, 0, 1], vec![])]);
    let at = local(&relay, 0);
    let ka = |mut c: IfaceConfig| {
        if let IfaceKind::Udp { keepalive, .. } = &mut c.kind {
            *keepalive = Some(Duration::from_millis(300));
        }
        c
    };
    let srv = bind(72, 1, vec![ka(udp("u", [127, 0, 0, 1], vec![at]))]);
    let srv_at = local(&srv, 0);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    let client = bind(73, 1, vec![ka(udp("u", [127, 0, 0, 1], vec![at]))]);
    let client_at = local(&client, 0);
    client.wait_announce(&dest.address, T).unwrap();
    let srv2 = srv.clone();
    let h = thread::spawn(move || {
        let conn = srv2.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut b = [0u8; 64];
        while s.read(&mut b).is_ok_and(|n| n > 0) {
            s.write_all(&b[..1]).unwrap();
        }
        conn
    });
    let t0 = std::time::Instant::now();
    let conn = client.connect(&dest.address, T).unwrap();
    // The session starts through the relay; on a fast machine the punch may already have moved it.
    // The client only knows the relay's address, so the server's address here also means it punched.
    let first = conn.info().unwrap().remote;
    assert!(first == Some(at) || first == Some(srv_at), "{first:?}");
    let mut s = conn.open_stream().unwrap();
    let mut b = [0u8; 1];
    let end = t0 + T;
    while conn.path().remote != Some(srv_at) && std::time::Instant::now() < end {
        s.write_all(b"x").unwrap();
        s.read_exact(&mut b).unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    let moved = t0.elapsed();
    let (cs, ss) = (client.stats().unwrap().node, srv.stats().unwrap().node);
    eprintln!(
        "direct after {moved:?}; punches received client {} server {}, validated {} / {}",
        cs.punches_received, ss.punches_received, cs.paths_validated, ss.paths_validated
    );
    assert_eq!(conn.path().remote, Some(srv_at));
    // Data keeps flowing with the relay gone.
    drop(relay);
    for _ in 0..20 {
        s.write_all(b"y").unwrap();
        s.read_exact(&mut b).unwrap();
    }
    s.finish().unwrap();
    let sconn = h.join().unwrap();
    assert_eq!(sconn.info().unwrap().remote, Some(client_at));
    assert!(conn.close_reason().is_none());
}

/// Whether multicast to the discovery group on `port` loops back on this host (it doesn't
/// behind a firewall that drops it, e.g. ufw's defaults).
fn multicast_loops(port: u16) -> bool {
    use kin_std::iface::discover::GROUP_V4;
    let r = std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
    if r.join_multicast_v4(&GROUP_V4, &std::net::Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        return false;
    }
    r.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if s.send_to(b"probe", (GROUP_V4, port)).is_err() {
        return false;
    }
    let mut b = [0u8; 8];
    r.recv_from(&mut b).is_ok()
}

/// docs/milestone-4.5.md §4: two nodes with the same network key and no peers (broadcast
/// off) find each other by LAN discovery and reach each other's destination within ~1 s; a
/// node with another key hears the beacons but is ignored, and ignores them.
#[test]
fn lan_discovery_finds_peers_with_the_same_key() {
    let port = 40_000 + (std::process::id() % 20_000) as u16;
    if !multicast_loops(port) {
        eprintln!("skipped: multicast doesn't loop back here (firewall?)");
        return;
    }
    let disc = |key: &std::path::Path| {
        let mut c = keyed(udp("lan", [0, 0, 0, 0], vec![]), key);
        if let IfaceKind::Udp { discover, .. } = &mut c.kind {
            *discover = Some(port);
        }
        c
    };
    let k = key_file("disc-good", Some(&[0x77; 32]));
    let other = key_file("disc-other", None);
    let a = bind(61, 1, vec![disc(&k)]);
    let dest = a.add_destination(APP).unwrap();
    a.announce_every(&dest, b"", Duration::from_secs(300))
        .unwrap();
    let h = serve(a, 1);
    let c = bind(63, 1, vec![disc(&other)]);
    let t0 = std::time::Instant::now();
    let b = bind(62, 3, vec![disc(&k)]);
    b.wait_announce(&dest.address, Duration::from_secs(3))
        .unwrap();
    let took = t0.elapsed();
    eprintln!("discovered and announced in {took:?}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
    exchange(&b, &dest.address, 9, 100_000);
    assert!(
        c.wait_announce(&dest.address, Duration::from_millis(1500))
            .is_err(),
        "another key's node got the announce"
    );
    h.join().unwrap();
}
