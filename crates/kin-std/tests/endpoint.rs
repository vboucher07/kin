//! In-process loopback tests of `kin_std::endpoint`: connect/accept, streams both ways,
//! datagrams, timeouts, close, several connections on a sharded server, and handles used from
//! several threads, messages with urgencies and deadlines.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::identity::Address;
use kin_net::node::CloseReason;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Connection, Destination, Endpoint, EndpointConfig, Message, MessageOpts};

const APP: &str = "test.endpoint";
const T: Duration = Duration::from_secs(10);

fn bind(seed: u8, threads: usize, peers: Vec<SocketAddr>) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = threads;
        c.broadcast = false;
        c
    };
    Endpoint::bind(cfg).unwrap()
}

fn lo(ep: &Endpoint) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
}

/// A server that announces `APP` to the given clients every 100 ms.
fn server(seed: u8, threads: usize, clients: &[&Endpoint]) -> (Endpoint, Destination) {
    let s = bind(seed, threads, clients.iter().map(|c| lo(c)).collect());
    let dest = s.add_destination(APP).unwrap();
    s.announce_every(&dest, b"hello", Duration::from_millis(100))
        .unwrap();
    (s, dest)
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u64).wrapping_mul(31) as u8 ^ tag)
        .collect()
}

fn connect(c: &Endpoint, addr: &Address) -> Connection {
    c.connect(addr, T).unwrap()
}

#[test]
fn streams_both_ways() {
    let client = bind(1, 1, Vec::new());
    let (srv, dest) = server(2, 1, &[&client]);
    let req = pattern(1, 3 << 20);
    let reply = pattern(2, 1 << 20);
    let (req2, reply2) = (req.clone(), reply.clone());
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let info = conn.info().unwrap();
        assert!(!info.initiator);
        assert_eq!(info.address, dest.address);
        assert!(info.peer_static.is_some());
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert!(got == req2, "request corrupted");
        s.write_all(&reply2).unwrap();
        s.finish().unwrap();
        // Wait for the client to close.
        conn.wait_closed(Some(T)).unwrap()
    });
    let a = client.wait_announce(&dest.address, T).unwrap();
    assert!(a.from.is_some());
    let conn = connect(&client, &dest.address);
    assert!(conn.info().unwrap().initiator);
    let mut s = conn.open_stream().unwrap();
    s.write_all(&req).unwrap();
    s.finish().unwrap();
    assert!(s.write(b"x").is_err(), "write after finish");
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert!(got == reply, "reply corrupted");
    let st = conn.stats().unwrap();
    assert!(st.transport.packets_sent > 0);
    conn.close().unwrap();
    assert_eq!(h.join().unwrap(), CloseReason::Remote(0));
}

#[test]
fn datagrams_echo() {
    let client = bind(3, 1, Vec::new());
    let (srv, dest) = server(4, 1, &[&client]);
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut buf = [0u8; 2048];
        loop {
            match conn.recv_datagram(&mut buf) {
                Ok(n) => conn.send_datagram(&buf[..n]).unwrap(),
                Err(_) => return,
            }
        }
    });
    let conn = connect(&client, &dest.address);
    let mut buf = [0u8; 2048];
    for i in 0..20u8 {
        let msg = [i; 100];
        conn.send_datagram(&msg).unwrap();
        let n = conn
            .recv_datagram_timeout(&mut buf, Duration::from_secs(2))
            .unwrap();
        assert_eq!(&buf[..n], &msg);
    }
    assert!(conn.try_recv_datagram(&mut buf).is_err());
    let big = vec![0u8; 5000];
    assert_eq!(
        conn.send_datagram(&big).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    drop(conn); // Last handle: closes the session, ending the server thread.
    h.join().unwrap();
}

#[test]
fn timeouts_and_try() {
    let client = bind(5, 1, Vec::new());
    let (srv, dest) = server(6, 1, &[&client]);
    assert_eq!(
        srv.try_accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let t0 = Instant::now();
    assert_eq!(
        srv.accept_timeout(Duration::from_millis(100))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(t0.elapsed() >= Duration::from_millis(100));
    // Nobody announces this address.
    let nobody = client.address_of("nobody.here");
    let e = client
        .connect(&nobody, Duration::from_millis(200))
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);

    let conn = connect(&client, &dest.address);
    let sconn = srv.accept_timeout(T).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        conn.try_recv_datagram(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        conn.recv_datagram_timeout(&mut buf, Duration::from_millis(50))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        sconn.try_accept_stream().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut s = conn.open_stream().unwrap();
    s.write_all(b"ping").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    assert_eq!(
        s.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    s.set_nonblocking(true);
    assert_eq!(
        s.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut ss = sconn.accept_stream_timeout(T).unwrap();
    let mut got = [0u8; 4];
    ss.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    // The fd exists and clear_ready doesn't block.
    #[cfg(unix)]
    assert!(conn.ready_fd().unwrap() >= 0);
    conn.clear_ready();
    #[cfg(unix)]
    assert!(srv.ready_fd().unwrap() >= 0);
    srv.clear_ready();
}

#[test]
fn close_is_seen_by_both_sides() {
    let client = bind(7, 1, Vec::new());
    let (srv, dest) = server(8, 1, &[&client]);
    let conn = connect(&client, &dest.address);
    let sconn = srv.accept_timeout(T).unwrap();
    let mut s = conn.open_stream().unwrap();
    s.write_all(b"partial").unwrap();
    s.flush().unwrap();
    let mut ss = sconn.accept_stream_timeout(T).unwrap();
    let mut got = [0u8; 7];
    ss.read_exact(&mut got).unwrap();
    sconn.close().unwrap();
    assert_eq!(sconn.wait_closed(Some(T)).unwrap(), CloseReason::Local(0));
    assert_eq!(conn.wait_closed(Some(T)).unwrap(), CloseReason::Remote(0));
    let e = s.write(b"more").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert!(s.read(&mut got).is_err());
    assert!(conn.open_stream().is_err());
    assert!(conn.send_datagram(b"x").is_err());
    // Endpoint shutdown: everything else fails cleanly.
    client.shutdown();
    assert_eq!(
        client
            .connect(&dest.address, Duration::from_millis(100))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

/// The peer goes silent (no CLOSE) while we only poll with `*_timeout` calls: the idle close
/// must surface as an error other than `TimedOut`, or such a loop never ends.
#[test]
fn idle_close_ends_timeout_polling() {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    fn quick(c: &mut kin_net::node::NodeConfig) {
        c.idle_timeout_ms = 600;
        c.keepalive_ms = 200;
    }
    let bind_quick = |seed: u8| {
        let mut cfg = EndpointConfig::new([seed; 32]);
        cfg.port = 0;
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 1;
            c.broadcast = false;
            c
        };
        cfg.configure_node = Some(quick);
        Endpoint::bind(cfg).unwrap()
    };
    let client = bind_quick(21);
    let srv = bind_quick(22);
    // A relay between the two that can go dark: each side only ever talks to it.
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    relay
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let (ca, sa) = (lo(&client), lo(&srv));
    // 1: drop everything, 2: stop.
    let dark = Arc::new(AtomicU8::new(0));
    let relay_thread = {
        let dark = dark.clone();
        thread::spawn(move || {
            let mut b = vec![0u8; 65_536];
            while dark.load(Ordering::Relaxed) < 2 {
                let Ok((n, from)) = relay.recv_from(&mut b) else {
                    continue;
                };
                if dark.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                let to = if from == sa { ca } else { sa };
                let _ = relay.send_to(&b[..n], to);
            }
        })
    };
    let dest = srv.add_destination(APP).unwrap();
    srv.add_peer(relay_addr).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let conn = connect(&client, &dest.address);
    let sconn = srv.accept_timeout(T).unwrap();
    conn.send_message(b"hi", MessageOpts::urgency(1)).unwrap();
    assert!(matches!(
        sconn.recv_message_timeout(T).unwrap(),
        Message::Data { .. }
    ));
    dark.store(1, Ordering::Relaxed);
    // The server keeps sending datagrams and polling, as `kin pipe recv` does.
    let t0 = Instant::now();
    let e = loop {
        assert!(t0.elapsed() < Duration::from_secs(5), "still open");
        let _ = sconn.send_datagram(b"probe");
        match sconn.recv_message_timeout(Duration::from_millis(50)) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => break e,
        }
    };
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted, "{e}");
    assert_eq!(sconn.close_reason(), Some(CloseReason::IdleTimeout));
    let mut buf = [0u8; 8];
    let e = sconn
        .recv_datagram_timeout(&mut buf, Duration::from_millis(50))
        .unwrap_err();
    assert_ne!(e.kind(), io::ErrorKind::TimedOut);
    dark.store(2, Ordering::Relaxed);
    relay_thread.join().unwrap();
}

/// Several clients at once against a sharded server; every stream byte-exact, and the
/// server handles each connection on its own thread.
fn many_clients(server_threads: usize) {
    const N: u8 = 4;
    const LEN: usize = 2 << 20;
    let clients: Vec<Endpoint> = (0..N).map(|i| bind(20 + i, 2, Vec::new())).collect();
    let refs: Vec<&Endpoint> = clients.iter().collect();
    let (srv, dest) = server(30, server_threads, &refs);
    assert_eq!(srv.shards(), server_threads.saturating_sub(1).max(1));
    let srv2 = srv.clone();
    let acceptor = thread::spawn(move || {
        let mut hs = Vec::new();
        for _ in 0..N {
            let conn = srv2.accept_timeout(T).unwrap();
            hs.push(thread::spawn(move || {
                let mut s = conn.accept_stream_timeout(T).unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                let tag = got[0];
                assert!(got == pattern(tag, LEN), "client {tag} corrupted");
                s.write_all(&[tag]).unwrap();
                s.finish().unwrap();
                conn.wait_closed(Some(T)).unwrap();
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
    });
    let hs: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            thread::spawn(move || {
                let conn = connect(&c, &dest.address);
                let tag = 100 + i as u8;
                let mut s = conn.open_stream().unwrap();
                s.write_all(&pattern(tag, LEN)).unwrap();
                s.finish().unwrap();
                let mut ack = Vec::new();
                s.read_to_end(&mut ack).unwrap();
                assert_eq!(ack, [tag]);
                conn.close().unwrap();
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    acceptor.join().unwrap();
    let st = srv.stats().unwrap();
    assert!(st.driver.packets_received > 0);
}

#[test]
fn many_clients_single_threaded_server() {
    many_clients(1);
}

#[test]
fn many_clients_sharded_server() {
    many_clients(4);
}

/// Several sessions from one client socket spread over a sharded server's shards (the shard
/// that the neighbour's initiations reach hands new sessions to the shards in turn), and each
/// carries its stream.
#[test]
fn one_clients_sessions_spread_over_shards() {
    const N: usize = 8;
    const LEN: usize = 256 << 10;
    let client = bind(40, 5, Vec::new());
    let (srv, dest) = server(41, 5, &[&client]);
    assert_eq!(srv.shards(), 4);
    let srv2 = srv.clone();
    let acceptor = thread::spawn(move || {
        let mut hs = Vec::new();
        for _ in 0..N {
            let conn = srv2.accept_timeout(T).unwrap();
            hs.push(thread::spawn(move || {
                let mut s = conn.accept_stream_timeout(T).unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                assert!(got == pattern(got[0], LEN), "session {} corrupted", got[0]);
                s.write_all(&[got[0]]).unwrap();
                s.finish().unwrap();
                conn.wait_closed(Some(T)).unwrap();
                conn.shard()
            }));
        }
        hs.into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let hs: Vec<_> = (0..N)
        .map(|i| {
            let c = client.clone();
            let dest = dest.address;
            thread::spawn(move || {
                let conn = connect(&c, &dest);
                let tag = 100 + i as u8;
                let mut s = conn.open_stream().unwrap();
                s.write_all(&pattern(tag, LEN)).unwrap();
                s.finish().unwrap();
                let mut ack = Vec::new();
                s.read_to_end(&mut ack).unwrap();
                assert_eq!(ack, [tag]);
                conn.close().unwrap();
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let mut shards = acceptor.join().unwrap();
    shards.sort();
    shards.dedup();
    assert_eq!(shards, [0, 1, 2, 3]);
}

/// One stream handle per thread: a reader and a writer at once (echo server), plus
/// datagrams from a third thread on the same connection.
#[test]
fn handles_across_threads() {
    let client = bind(40, 2, Vec::new());
    let (srv, dest) = server(41, 3, &[&client]);
    let echo = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let s = conn.accept_stream_timeout(T).unwrap();
        let mut r = s.try_clone().unwrap();
        let w = s;
        // Echo everything back, then finish.
        io::copy(&mut r, &mut &w).unwrap();
        w.finish().unwrap();
        drop((r, w));
        let mut buf = [0u8; 64];
        let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
        conn.send_datagram(&buf[..n]).unwrap();
        conn.wait_closed(Some(T)).unwrap();
    });
    let conn = connect(&client, &dest.address);
    let s = conn.open_stream().unwrap();
    let mut reader = s.try_clone().unwrap();
    let data = pattern(9, 5 << 20);
    let data2 = data.clone();
    let writer = thread::spawn(move || {
        let mut w = s;
        for chunk in data2.chunks(100_000) {
            w.write_all(chunk).unwrap();
        }
        w.finish().unwrap();
    });
    let conn2 = conn.clone();
    let dg = thread::spawn(move || {
        conn2.send_datagram(b"side").unwrap();
    });
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert!(got == data, "echo corrupted");
    writer.join().unwrap();
    dg.join().unwrap();
    let mut buf = [0u8; 64];
    let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
    assert_eq!(&buf[..n], b"side");
    drop(reader);
    drop(conn);
    echo.join().unwrap();
}

#[test]
fn announces_are_reported() {
    let client = bind(50, 1, Vec::new());
    let (_srv, dest) = server(51, 1, &[&client]);
    let a = client.next_announce(Some(T)).unwrap().unwrap();
    assert_eq!(a.address, dest.address);
    let list = client.announces().unwrap();
    assert!(list.iter().any(|x| x.address == dest.address));
}

/// Without `recvmmsg` the driver can't wait on an eventfd: it is woken by an empty datagram
/// to its own socket instead. Commands must still get through promptly.
#[test]
fn portable_io_wakes_driver() {
    let mut cfg = EndpointConfig::new([60; 32]);
    cfg.port = 0;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c.broadcast = false;
        c.batch = kin_std::sys::Config::PORTABLE;
        c
    };
    let client = Endpoint::bind(cfg.clone()).unwrap();
    cfg.seed = [61; 32];
    cfg.peers = vec![lo(&client)];
    let srv = Endpoint::bind(cfg).unwrap();
    let dest = srv.add_destination(APP).unwrap();
    srv.announce(&dest, b"").unwrap();
    let conn = connect(&client, &dest.address);
    let sconn = srv.accept_timeout(T).unwrap();
    // Each round trip needs both drivers woken out of an idle (1 s) wait.
    let t0 = Instant::now();
    let mut buf = [0u8; 16];
    for i in 0..10u8 {
        conn.send_datagram(&[i]).unwrap();
        let n = sconn.recv_datagram_timeout(&mut buf, T).unwrap();
        sconn.send_datagram(&buf[..n]).unwrap();
        conn.recv_datagram_timeout(&mut buf, T).unwrap();
    }
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

/// Message `i` of the message tests: a 4-byte index then a pattern; sizes from 1 packet to
/// a few hundred KiB.
fn message(i: u32) -> Vec<u8> {
    let len = [10usize, 1500, 40_000, 300_000][i as usize % 4] + i as usize;
    let mut m = i.to_le_bytes().to_vec();
    m.extend(pattern(i as u8, len));
    m
}

#[test]
fn messages_both_ways() {
    const N: u32 = 120;
    let client = bind(21, 1, Vec::new());
    let (srv, dest) = server(22, 2, &[&client]);
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut got = Vec::new();
        while got.len() < N as usize {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { stream, data } => got.push((stream, data)),
                m => panic!("unexpected {m:?}"),
            }
        }
        // Stream IDs follow the send order.
        got.sort_by_key(|g| g.0);
        for (i, (_, data)) in got.iter().enumerate() {
            assert!(*data == message(i as u32), "message {i} corrupted");
        }
        conn.send_message(b"done", MessageOpts::urgency(0)).unwrap();
        conn.wait_closed(Some(T)).unwrap()
    });
    let conn = connect(&client, &dest.address);
    assert_eq!(
        conn.try_recv_message().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    for i in 0..N {
        let opts = MessageOpts::urgency((i % 3) as u8);
        conn.send_message(&message(i), opts).unwrap();
    }
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"done"),
        m => panic!("unexpected {m:?}"),
    }
    let st = conn.stats().unwrap();
    assert_eq!((st.messages_expired, st.messages_failed), (0, 0));
    assert_eq!(conn.queued_messages(), 0);
    drop(conn);
    h.join().unwrap();
}

/// "Latest only" messages to a receiver that isn't reading yet: newer messages replace the
/// older ones (in the transport, or in the queue before it), so when it reads it gets few,
/// never one older than another, and the newest. Each was delivered, reset (and reported) or
/// replaced.
#[test]
fn latest_messages_replace_queued_ones() {
    const N: u32 = 300;
    let client = bind(25, 1, Vec::new());
    let (srv, dest) = server(26, 1, &[&client]);
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        go_rx.recv().unwrap();
        let (mut got, mut dropped) = (Vec::new(), 0);
        loop {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { data, .. } if data == b"end" => break,
                Message::Data { data, .. } => {
                    got.push(u32::from_le_bytes(data[..4].try_into().unwrap()))
                }
                Message::Dropped { error_code, .. } => {
                    assert_eq!(error_code, kin_net::stream::reset_code::SUPERSEDED);
                    dropped += 1;
                }
                m => panic!("unexpected {m:?}"),
            }
        }
        conn.send_message(b"ok", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (got, dropped)
    });
    let conn = connect(&client, &dest.address);
    for i in 0..N {
        let mut m = i.to_le_bytes().to_vec();
        m.resize(300_000, i as u8);
        conn.send_latest_message(&m, MessageOpts::default(), 1)
            .unwrap();
    }
    conn.send_latest_message(b"end", MessageOpts::urgency(7), 2)
        .unwrap();
    go_tx.send(()).unwrap();
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"ok"),
        m => panic!("unexpected {m:?}"),
    }
    let st = conn.stats().unwrap();
    drop(conn);
    let (got, dropped) = h.join().unwrap();
    assert_eq!(got.last(), Some(&(N - 1)), "{got:?}");
    assert!(got.windows(2).all(|w| w[0] < w[1]), "{got:?}");
    assert!(
        dropped <= st.transport.messages_superseded as usize,
        "{st:?}"
    );
    assert_eq!(
        got.len() + dropped + st.messages_superseded as usize,
        N as usize,
        "{dropped} dropped, {st:?}"
    );
}

#[test]
fn message_deadlines() {
    let client = bind(23, 1, Vec::new());
    let (srv, dest) = server(24, 1, &[&client]);
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let (mut data, mut dropped) = (Vec::new(), 0);
        loop {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { data: d, .. } if d == b"last" => break,
                Message::Data { data: d, .. } => data.push(d),
                Message::Dropped { error_code, .. } => {
                    assert_eq!(error_code, kin_net::stream::reset_code::EXPIRED);
                    dropped += 1;
                }
                m => panic!("unexpected {m:?}"),
            }
        }
        // "last" is more urgent than the large messages, so it can overtake the notices of the
        // last ones abandoned: collect those that are still on their way.
        while let Ok(m) = conn.recv_message_timeout(Duration::from_millis(300)) {
            match m {
                Message::Dropped { error_code, .. } => {
                    assert_eq!(error_code, kin_net::stream::reset_code::EXPIRED);
                    dropped += 1;
                }
                m => panic!("unexpected after last: {m:?}"),
            }
        }
        conn.send_message(b"ok", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (data, dropped)
    });
    let conn = connect(&client, &dest.address);
    // Already expired: dropped before reaching the transport.
    let past = MessageOpts {
        urgency: 1,
        deadline: Some(Instant::now()),
    };
    for i in 0..5 {
        conn.send_message(&message(i), past).unwrap();
    }
    // Large messages with a deadline far too short to deliver them all (9.6 MB within about
    // 1 ms of being queued would take ~10 GB/s): some or all are abandoned; whatever arrives
    // is intact.
    const LARGE: usize = 32;
    for i in 0..LARGE as u32 {
        let opts = MessageOpts::urgency(2).deadline_in(Duration::from_millis(1));
        conn.send_message(&message(4 * i + 3), opts).unwrap();
    }
    conn.send_message(b"last", MessageOpts::urgency(7)).unwrap();
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"ok"),
        m => panic!("unexpected {m:?}"),
    }
    let st = conn.stats().unwrap();
    drop(conn);
    let (data, dropped) = h.join().unwrap();
    assert!(st.messages_expired >= 5, "{st:?}");
    assert!(
        data.len() < LARGE,
        "every 300 KB message made its 1 ms deadline"
    );
    for d in &data {
        let i = u32::from_le_bytes(d[..4].try_into().unwrap());
        assert!(*d == message(i), "message {i} corrupted");
    }
    // Every drop seen here was abandoned by the transport. Not the converse: a message can
    // be abandoned while its last bytes are already on their way, and then still arrive.
    assert!(dropped <= st.transport.messages_expired as usize, "{st:?}");
    // Each large message was delivered, dropped here, or expired before reaching the transport.
    assert_eq!(
        data.len() + dropped + st.messages_expired as usize - 5,
        LARGE,
        "{st:?}"
    );
}

#[test]
fn urgency_and_datagram_deadlines() {
    let client = bind(25, 1, Vec::new());
    let (srv, dest) = server(26, 1, &[&client]);
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
        conn.send_datagram(&buf[..n]).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        got
    });
    let conn = connect(&client, &dest.address);
    let s = conn.open_stream().unwrap();
    s.set_urgency(6, false).unwrap();
    (&s).write_all(&pattern(9, 100_000)).unwrap();
    s.finish().unwrap();
    // Expired: dropped unsent. Then one that is echoed.
    let past = MessageOpts {
        urgency: 0,
        deadline: Some(Instant::now()),
    };
    conn.send_datagram_with(b"late", past).unwrap();
    let opts = MessageOpts::urgency(0).deadline_in(Duration::from_secs(5));
    conn.send_datagram_with(b"on time", opts).unwrap();
    let mut buf = [0u8; 64];
    let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
    assert_eq!(&buf[..n], b"on time");
    assert_eq!(conn.stats().unwrap().datagrams_dropped, 1);
    drop(s);
    drop(conn);
    assert!(h.join().unwrap() == pattern(9, 100_000));
}

#[test]
#[ignore = "benchmark: cargo test --release -p kin-std --test endpoint bench_pq_handshake -- --ignored --nocapture"]
fn bench_pq_handshake() {
    use kin_crypto::x25519::x25519_base;
    use kin_net::identity::{Identity, NameHash};
    use kin_net::noise::{Initiator, Responder, Suite};
    use kin_net::wire::packet::{KEM_RECORD_LEN, KEM_REPLY_HEADER_LEN, TransportParams};

    // 1. Handshake packet sizes & raw crypto time (initiator write_init + responder read_init +
    //    write_resp + initiator read_resp).
    let id_i = Identity::from_seed(&[0x11; 32]);
    let id_r = Identity::from_seed(&[0x22; 32]);
    let i_s = id_i.x25519_secret();
    let r_s = id_r.x25519_secret();
    let r_pub = x25519_base(&r_s);
    let (ek, dk) = id_r.ml_kem_keypair();
    let nh = NameHash::of(APP);
    let dest = [0xd5; 16];
    let link = [1, 2, 3, 4];
    let mut pbuf = [0u8; 64];
    let plen = {
        let mut p = TransportParams::new(&link);
        p.max_packet_size = Some(1350);
        p.initial_max_data = Some(16 << 20);
        p.initial_max_stream_data = Some(4 << 20);
        p.max_streams = Some(128);
        p.max_streams_uni = Some(128);
        p
    }
    .encode(&mut pbuf)
    .unwrap();

    eprintln!("=== Raw Noise handshake (200 iters, 4-byte link ID, PC transport params) ===");
    for suite in [
        Suite::ChaCha20Poly1305,
        Suite::Aes256Gcm,
        Suite::HybridChaCha20Poly1305,
        Suite::HybridAes256Gcm,
    ] {
        let mut init = [0u8; 1500];
        let mut resp = [0u8; 256];
        let mut pl = [0u8; 256];
        let mut init_len = 0;
        let mut resp_len = 0;
        let t0 = Instant::now();
        let iters = 200u32;
        for k in 0..iters {
            let e_i = [(k & 0xff) as u8 ^ 0x33; 32];
            let e_r = [(k & 0xff) as u8 ^ 0x44; 32];
            let kem_r = [(k & 0xff) as u8 ^ 0x55; 32];
            let mut ini = Initiator::new_with_suite(&i_s, &r_pub, &nh.0, e_i, suite);
            init_len = if suite.is_pq() {
                ini.write_init_pq(&ek, &kem_r, None, &pbuf[..plen], &mut init, &dest, &link, 0)
                    .unwrap()
            } else {
                ini.write_init(&pbuf[..plen], &mut init, &dest, &link, 0)
                    .unwrap()
            };
            let (pending, _, _) = Responder::read_init_pq(
                &r_s,
                Some((&ek, &dk)),
                &nh.0,
                &init[..init_len],
                &mut pl,
                true,
                false,
            )
            .unwrap();
            let (_, rn) = pending
                .write_resp(e_r, &pbuf[..plen], &link, &link, &mut resp)
                .unwrap();
            resp_len = rn;
            let _ = ini.read_resp(&resp[..rn], &link, &mut pl).unwrap();
        }
        let us = t0.elapsed().as_micros() as f64 / f64::from(iters);
        eprintln!(
            "  suite {:?} (wire {}): init={} B, resp={} B, total={} B, crypto={:.1} us",
            suite,
            suite as u8,
            init_len,
            resp_len,
            init_len + resp_len,
            us
        );
    }
    eprintln!(
        "  (cold PQ first contact adds KemRequest 29 B + KemReply {} B)",
        KEM_REPLY_HEADER_LEN + KEM_RECORD_LEN
    );

    // 2. End-to-end loopback UDP connect latency (50 warm / 20 cold connections each).
    eprintln!("=== Loopback UDP Endpoint::connect (median & mean) ===");
    fn cfg_suite0(c: &mut kin_net::node::NodeConfig) {
        c.pq = false;
        c.allow_aes_gcm = false;
        c.handshake_burst = 255;
        c.handshake_hop_burst = 255;
    }
    fn cfg_suite2(c: &mut kin_net::node::NodeConfig) {
        c.pq = false;
        c.allow_aes_gcm = true;
        c.handshake_burst = 255;
        c.handshake_hop_burst = 255;
    }
    fn cfg_suite1(c: &mut kin_net::node::NodeConfig) {
        c.pq = true;
        c.allow_aes_gcm = false;
        c.handshake_burst = 255;
        c.handshake_hop_burst = 255;
    }
    fn cfg_suite3(c: &mut kin_net::node::NodeConfig) {
        c.pq = true;
        c.allow_aes_gcm = true;
        c.handshake_burst = 255;
        c.handshake_hop_burst = 255;
    }
    let run_loopback = |label: &str, f: fn(&mut kin_net::node::NodeConfig), cold: bool| {
        if cold {
            let n_conns = 20;
            let mut samples = Vec::with_capacity(n_conns);
            for k in 0..n_conns {
                let mut cfg_c = EndpointConfig::new([100 + k as u8; 32]);
                cfg_c.port = 0;
                cfg_c.driver.broadcast = false;
                cfg_c.configure_node = Some(f);
                let client = Endpoint::bind(cfg_c).unwrap();

                let mut cfg_s = EndpointConfig::new([150 + k as u8; 32]);
                cfg_s.port = 0;
                cfg_s.peers = vec![lo(&client)];
                cfg_s.driver.broadcast = false;
                cfg_s.configure_node = Some(f);
                let srv = Endpoint::bind(cfg_s).unwrap();
                let dest = srv.add_destination(APP).unwrap();
                srv.announce_every(&dest, b"", Duration::from_millis(50))
                    .unwrap();
                client.wait_announce(&dest.address, T).unwrap();

                let h = thread::spawn(move || {
                    let c = srv.accept_timeout(T).unwrap();
                    let _ = c.wait_closed(Some(T));
                });
                let t0 = Instant::now();
                let c = client.connect(&dest.address, T).unwrap();
                samples.push(t0.elapsed().as_micros());
                c.close().unwrap();
                let _ = c.wait_closed(Some(T));
                h.join().unwrap();
            }
            samples.sort_unstable();
            let med = samples[samples.len() / 2];
            let mean = samples.iter().sum::<u128>() as f64 / samples.len() as f64;
            eprintln!("  {label}: median={med} us, mean={mean:.1} us (n={n_conns})");
            return;
        }
        let mut cfg_c = EndpointConfig::new([70; 32]);
        cfg_c.port = 0;
        cfg_c.driver.broadcast = false;
        cfg_c.configure_node = Some(f);
        let client = Endpoint::bind(cfg_c).unwrap();

        let mut cfg_s = EndpointConfig::new([71; 32]);
        cfg_s.port = 0;
        cfg_s.peers = vec![lo(&client)];
        cfg_s.driver.broadcast = false;
        cfg_s.configure_node = Some(f);
        let srv = Endpoint::bind(cfg_s).unwrap();
        let dest = srv.add_destination(APP).unwrap();
        srv.announce_every(&dest, b"", Duration::from_millis(50))
            .unwrap();
        client.wait_announce(&dest.address, T).unwrap();

        let n_conns = 50;
        let h = thread::spawn(move || {
            for _ in 0..n_conns + 1 {
                let c = srv.accept_timeout(T).unwrap();
                let _ = c.wait_closed(Some(T));
            }
        });
        let mut samples = Vec::with_capacity(n_conns);
        for i in 0..n_conns + 1 {
            let t0 = Instant::now();
            let c = client.connect(&dest.address, T).unwrap();
            let dt = t0.elapsed().as_micros();
            if i >= 1 {
                samples.push(dt);
            }
            c.close().unwrap();
            let _ = c.wait_closed(Some(T));
        }
        h.join().unwrap();
        samples.sort_unstable();
        let med = samples[samples.len() / 2];
        let mean = samples.iter().sum::<u128>() as f64 / samples.len() as f64;
        eprintln!("  {label}: median={med} us, mean={mean:.1} us (n={n_conns})");
    };

    run_loopback("suite 0 (classical ChaCha20)", cfg_suite0, false);
    run_loopback("suite 2 (classical AES-GCM)", cfg_suite2, false);
    run_loopback("suite 1 (hybrid PQ ChaCha20, cold)", cfg_suite1, true);
    run_loopback("suite 1 (hybrid PQ ChaCha20, warm)", cfg_suite1, false);
    run_loopback("suite 3 (hybrid PQ AES-GCM, cold)", cfg_suite3, true);
    run_loopback("suite 3 (hybrid PQ AES-GCM, warm)", cfg_suite3, false);
}

/// `address_v2` and `pq_auth` through the endpoint: version-2 addresses, the announcer's
/// post-quantum ID in `Announce`, and the initiator's in the responder's `ConnectionInfo`.
#[test]
fn pq_ids_through_the_endpoint() {
    use kin_net::identity::{Identity, NameHash};
    let (seed_c, seed_s) = ([81; 32], [82; 32]);
    let mut cfg_c = EndpointConfig::new(seed_c);
    cfg_c.port = 0;
    cfg_c.driver.broadcast = false;
    cfg_c.address_v2 = true;
    cfg_c.pq_auth = true;
    let client = Endpoint::bind(cfg_c).unwrap();

    let mut cfg_s = EndpointConfig::new(seed_s);
    cfg_s.port = 0;
    cfg_s.peers = vec![lo(&client)];
    cfg_s.driver.broadcast = false;
    cfg_s.address_v2 = true;
    let srv = Endpoint::bind(cfg_s).unwrap();
    let id_s = Identity::from_seed(&seed_s);
    let pq_s = id_s.pq_id();
    assert_eq!(srv.pq_id(), Some(pq_s));
    let dest = srv.add_destination(APP).unwrap();
    // The node, the endpoint and a peer all derive the same version-2 address.
    assert_eq!(dest.address, srv.address_of(APP));
    assert_eq!(
        dest.address,
        Address::derive_v2(&id_s.public_key(), &pq_s, &NameHash::of(APP))
    );
    assert_ne!(
        dest.address,
        Address::derive(&id_s.public_key(), &NameHash::of(APP))
    );
    srv.announce_every(&dest, b"", Duration::from_millis(50))
        .unwrap();
    let a = client.wait_announce(&dest.address, T).unwrap();
    assert_eq!(a.pq_id, Some(pq_s));

    let h = thread::spawn(move || {
        let c = srv.accept_timeout(T).unwrap();
        let info = c.info().unwrap();
        let _ = c.wait_closed(Some(T));
        info
    });
    // The ~2.5 KB initiation is fragmented to the 1 400-byte packet limit: an unkeyed UDP
    // interface has no MTU of its own.
    let c = client.connect(&dest.address, T).unwrap();
    c.close().unwrap();
    let info = h.join().unwrap();
    assert_eq!(info.peer_pq, Some(Identity::from_seed(&seed_c).pq_id()));
    assert!(info.peer_static.is_some());
}

#[test]
fn stream_reader_lowat_flushes_small_writes_promptly() {
    let client = bind(41, 1, Vec::new());
    let (srv, dest) = server(42, 2, &[&client]);
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        // Large read buffer (256 KiB): small back-to-back writes must still wake via the
        // interactive path and the short flush timer, without waiting for 256 KiB or FIN.
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = Vec::new();
        for _ in 0..3 {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
            s.write_all(&buf[..n]).unwrap();
        }
        let _ = conn.wait_closed(Some(T));
        got
    });
    let conn = connect(&client, &dest.address);
    let mut s = conn.open_stream().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut echo = [0u8; 64];
    for msg in [b"hello".as_slice(), b"world", b"again"] {
        let t0 = Instant::now();
        s.write_all(msg).unwrap();
        s.read_exact(&mut echo[..msg.len()]).unwrap();
        assert_eq!(&echo[..msg.len()], msg);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "small stream echo took {:?}",
            t0.elapsed()
        );
    }
    conn.close().unwrap();
    assert_eq!(h.join().unwrap(), b"helloworldagain");
}

#[test]
fn relay_with_lan_broadcast_and_distinct_udp_ports() {
    for threads in [1, 2] {
        let bind_lan = |seed, peers| {
            let mut cfg = EndpointConfig::new([seed; 32]);
            cfg.port = 0;
            cfg.peers = peers;
            cfg.driver.threads = threads;
            Endpoint::bind(cfg).unwrap()
        };
        let relay = bind_lan(41, Vec::new());
        let source = bind_lan(42, vec![lo(&relay)]);
        let client = bind_lan(43, vec![lo(&relay)]);
        let dest = source.add_destination(APP).unwrap();
        source.announce(&dest, b"via relay").unwrap();
        relay.wait_announce(&dest.address, T).unwrap();
        client.wait_announce(&dest.address, T).unwrap();
        let c = client.connect(&dest.address, T).unwrap();
        let s = source.accept_timeout(T).unwrap();
        c.send_datagram(b"hello").unwrap();
        let mut out = [0; 5];
        assert_eq!(s.recv_datagram_timeout(&mut out, T).unwrap(), 5);
        assert_eq!(&out, b"hello");
    }
}

/// A relay that carries sessions to a server with several node threads goes away: each
/// session re-routes through the other relay and goes on. The re-route initiation reaches
/// whichever thread the neighbour's packets go to, which isn't always the one holding the
/// session, so every thread gets it.
#[test]
fn sessions_on_every_shard_reroute_when_a_relay_goes() {
    const N: usize = 6;
    let r1 = bind(50, 1, Vec::new());
    let r2 = bind(51, 1, Vec::new());
    // One path per session, so that losing it needs a re-route: no multipath (sessions would
    // already have a second path through the other relay) and no keepalive echoes (without
    // their public address, the ends can't punch a direct path on loopback).
    let one_path = |seed, threads, peers: Vec<SocketAddr>| {
        let mut cfg = EndpointConfig::new([seed; 32]);
        let mut udp = kin_std::iface::IfaceConfig::udp_any(0);
        if let kin_std::iface::IfaceKind::Udp {
            bind,
            broadcast,
            peers: p,
            keepalive,
            ..
        } = &mut udp.kind
        {
            *bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            *broadcast = kin_std::iface::Broadcast::Off;
            *p = peers;
            *keepalive = None;
        }
        cfg.interfaces = vec![udp];
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = threads;
            c.broadcast = false;
            c
        };
        cfg.configure_node = Some(|c| c.multipath = false);
        Endpoint::bind(cfg).unwrap()
    };
    let client = one_path(52, 1, vec![lo(&r1), lo(&r2)]);
    let srv = one_path(53, 5, vec![lo(&r1), lo(&r2)]);
    assert_eq!(srv.shards(), 4);
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"two relays", Duration::from_millis(100))
        .unwrap();
    client.wait_announce(&dest.address, T).unwrap();
    let pairs: Vec<_> = (0..N)
        .map(|_| {
            let c = connect(&client, &dest.address);
            let s = srv.accept_timeout(T).unwrap();
            c.send_datagram(b"before").unwrap();
            let mut out = [0; 16];
            assert_eq!(s.recv_datagram_timeout(&mut out, T).unwrap(), 6);
            (c, s)
        })
        .collect();
    let mut shards: Vec<_> = pairs.iter().map(|(_, s)| s.shard()).collect();
    shards.sort();
    shards.dedup();
    assert!(shards.len() > 1, "all sessions on shard {shards:?}");
    // Drop the relay the sessions went through.
    let (busy, other) =
        if r1.stats().unwrap().node.packets_relayed >= r2.stats().unwrap().node.packets_relayed {
            (r1, r2)
        } else {
            (r2, r1)
        };
    busy.shutdown();
    drop(busy);
    for (i, (c, s)) in pairs.iter().enumerate() {
        let mut out = [0; 16];
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let _ = c.send_datagram(b"after");
            if s.recv_datagram_timeout(&mut out, Duration::from_millis(200))
                .is_ok_and(|n| &out[..n] == b"after")
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "session {i} (shard {}) didn't re-route",
                s.shard()
            );
        }
    }
    // Every session moved by a re-route.
    assert_eq!(srv.stats().unwrap().node.reroutes_accepted, N as u64);
    drop(other);
}
