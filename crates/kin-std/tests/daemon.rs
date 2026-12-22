//! The local daemon on temporary sockets: apps on two daemons (and a daemon app with an
//! in-process endpoint) doing connect/accept, streams and datagrams; cleanup when a client
//! disconnects; socket permissions; garbage on the socket; backpressure from a slow reader.

use kin_std::daemon::{LocalListener, LocalStream as UnixStream};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::node::CloseReason;
use kin_std::daemon::{Daemon, DaemonConfig};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Connection, Endpoint, EndpointConfig, Message, MessageOpts};

const APP: &str = "test.daemon";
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

fn lo(ep: &Endpoint) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
}

/// Two endpoints that unicast their announces to each other.
fn linked(a: u8, b: u8) -> (Endpoint, Endpoint) {
    let ea = bind(a, Vec::new());
    let eb = bind(b, vec![lo(&ea)]);
    ea.add_peer(lo(&eb)).unwrap();
    (ea, eb)
}

static N: AtomicUsize = AtomicUsize::new(0);

/// A fresh socket path in a directory that doesn't exist yet.
fn sock_path() -> PathBuf {
    let n = N.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir()
        .join(format!("kin-daemon-test-{}-{n}", std::process::id()))
        .join("d.sock")
}

fn start(ep: Endpoint) -> Daemon {
    Daemon::start(ep, DaemonConfig::new(sock_path())).unwrap()
}

fn cleanup(d: Daemon) {
    let dir = d.path().parent().unwrap().to_path_buf();
    d.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u64).wrapping_mul(31) as u8 ^ tag)
        .collect()
}

#[test]
fn two_daemons_streams_and_datagrams() {
    let (ea, eb) = linked(1, 2);
    let (da, db) = (start(ea), start(eb));
    let client = Endpoint::connect_daemon(da.path()).unwrap();
    let server = Endpoint::connect_daemon(db.path()).unwrap();
    let dest = server.add_destination(APP).unwrap();
    assert_eq!(dest.address, server.address_of(APP));
    server
        .announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let req = pattern(1, 9 << 20);
    let reply = pattern(2, 3 << 20);
    let (req2, reply2) = (req.clone(), reply.clone());
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        let info = conn.info().unwrap();
        assert!(!info.initiator);
        assert_eq!(info.address, dest.address);
        // Datagram echo on the side.
        let dg = conn.clone();
        let echo = thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok(n) = dg.recv_datagram(&mut b) {
                let _ = dg.send_datagram(&b[..n]);
            }
        });
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert!(got == req2, "request corrupted");
        s.write_all(&reply2).unwrap();
        s.finish().unwrap();
        let r = conn.wait_closed(Some(T)).unwrap();
        echo.join().unwrap();
        r
    });
    let a = client.wait_announce(&dest.address, T).unwrap();
    assert_eq!(a.address, dest.address);
    let conn = client.connect(&dest.address, T).unwrap();
    assert!(conn.info().unwrap().initiator);
    let mut buf = [0u8; 2048];
    for i in 0..10u8 {
        conn.send_datagram(&[i; 300]).unwrap();
        let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
        assert_eq!(&buf[..n], &[i; 300]);
    }
    let mut s = conn.open_stream().unwrap();
    let w = s.try_clone().unwrap();
    let req3 = req.clone();
    let writer = thread::spawn(move || {
        let mut w = w;
        w.write_all(&req3).unwrap();
        w.finish().unwrap();
    });
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    writer.join().unwrap();
    assert!(got == reply, "reply corrupted");
    let st = conn.stats().unwrap();
    assert!(st.transport.packets_sent > 0);
    assert!(client.stats().unwrap().sessions >= 1);
    conn.close().unwrap();
    assert_eq!(conn.wait_closed(Some(T)).unwrap(), CloseReason::Local(0));
    assert_eq!(h.join().unwrap(), CloseReason::Remote(0));
    drop((client, conn, s));
    cleanup(da);
    cleanup(db);
}

#[test]
fn daemon_client_with_in_process_endpoint() {
    let (ea, direct) = linked(3, 4);
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let dest = app.add_destination(APP).unwrap();
    app.announce_every(&dest, b"x", Duration::from_millis(100))
        .unwrap();
    let data = pattern(3, 5 << 20);
    let data2 = data.clone();
    let h = thread::spawn(move || {
        // The daemon app accepts and echoes.
        let conn = app.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert!(got == data2);
        s.write_all(&got).unwrap();
        s.finish().unwrap();
        conn.wait_closed(Some(T)).unwrap();
    });
    let conn = direct.connect(&dest.address, T).unwrap();
    let mut s = conn.open_stream().unwrap();
    s.write_all(&data).unwrap();
    s.finish().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert!(got == data, "echo corrupted");
    conn.close().unwrap();
    h.join().unwrap();
    cleanup(d);
}

/// `kin trace` through the daemon protocol (TRACE / TRACE_REPLY ops): both ends answer each
/// other's probe as the destination.
#[test]
fn trace_through_the_daemon() {
    let (ea, direct) = linked(5, 6);
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let dest = app.add_destination(APP).unwrap();
    app.announce_every(&dest, b"x", Duration::from_millis(100))
        .unwrap();
    let h = thread::spawn(move || {
        let conn = app.accept_timeout(T).unwrap();
        let hop = conn.trace(1, T).unwrap().expect("answered");
        assert!(hop.destination);
        conn.wait_closed(Some(T)).unwrap();
    });
    let conn = direct.connect(&dest.address, T).unwrap();
    let hop = conn.trace(1, T).unwrap().expect("answered");
    assert!(hop.destination);
    thread::sleep(Duration::from_millis(300));
    conn.close().unwrap();
    h.join().unwrap();
    cleanup(d);
}

#[test]
fn disconnect_releases_everything() {
    let (ea, direct) = linked(5, 6);
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let dest = app.add_destination(APP).unwrap();
    app.announce(&dest, b"").unwrap();
    // Another app can't take the name while it is held.
    let other = Endpoint::connect_daemon(d.path()).unwrap();
    assert_eq!(
        other.add_destination(APP).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    // ...nor announce it.
    assert!(other.announce(&dest, b"").is_err());
    let conn = direct.connect(&dest.address, T).unwrap();
    let incoming = app.accept_timeout(T).unwrap();
    let s = incoming.open_stream().unwrap();
    // The app goes away without closing anything: the daemon closes its session.
    app.shutdown();
    assert!(conn.wait_closed(Some(T)).is_ok(), "session not closed");
    drop((incoming, s, app));
    // The name is free again (once the daemon has seen the disconnect), and a new session
    // reaches the new owner.
    let end = std::time::Instant::now() + T;
    let dest2 = loop {
        match other.add_destination(APP) {
            Ok(d) => break d,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && std::time::Instant::now() < end => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(dest2.address, dest.address);
    let conn2 = direct.connect(&dest.address, T).unwrap();
    let got = other.accept_timeout(T).unwrap();
    assert_eq!(got.info().unwrap().address, dest.address);
    drop((conn2, got));
    cleanup(d);
}

#[test]
fn socket_is_private() {
    let d = start(bind(7, Vec::new()));
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(d.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir = std::fs::metadata(d.path().parent().unwrap()).unwrap();
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    }
    #[cfg(windows)]
    kin_std::identity_file::check_private(d.path()).unwrap();
    // A second daemon on the same path is refused; a stale socket is replaced.
    let path = d.path().to_path_buf();
    let e = Daemon::start(bind(8, Vec::new()), DaemonConfig::new(&path)).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
    let dir = path.parent().unwrap().to_path_buf();
    d.stop().unwrap();
    assert!(!path.exists());
    let _stale = LocalListener::bind(&path).unwrap();
    drop(_stale);
    let d = Daemon::start(bind(9, Vec::new()), DaemonConfig::new(&path)).unwrap();
    assert!(Endpoint::connect_daemon(&path).is_ok());
    d.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

fn hello() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&11u32.to_le_bytes());
    f.push(0x01);
    f.extend_from_slice(b"KIND");
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&(1u32 << 20).to_le_bytes());
    f
}

#[test]
fn garbage_on_the_socket() {
    let d = start(bind(10, Vec::new()));
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut rand = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..200 {
        let mut s = UnixStream::connect(d.path()).unwrap();
        // Set timeout before sending junk: on macOS, `setsockopt(SO_RCVTIMEO)` returns EINVAL
        // if the daemon already closed its end of the Unix socket.
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut junk = Vec::new();
        if round % 2 == 0 {
            junk.extend_from_slice(&hello());
        }
        let n = (rand() % 600) as usize;
        for _ in 0..n {
            junk.push(rand() as u8);
        }
        if round % 5 == 0 && junk.len() > 4 {
            // Plausible frame lengths and types, garbage bodies.
            let at = if round % 2 == 0 { 15 } else { 0 };
            if junk.len() > at + 5 {
                let len = (rand() % 64 + 1) as u32;
                junk[at..at + 4].copy_from_slice(&len.to_le_bytes());
                junk[at + 4] = [0x10, 0x20, 0x21, 0x22, 0x28][(rand() % 5) as usize];
            }
        }
        let _ = s.write_all(&junk);
        let _ = s.shutdown(std::net::Shutdown::Write);
        // Drain whatever comes back, until the daemon closes or we give up.
        let mut sink = [0u8; 4096];
        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
    }
    // An oversized length and an unknown frame type after a valid hello.
    for bad in [u32::MAX.to_le_bytes().to_vec(), vec![2, 0, 0, 0, 0xee, 0]] {
        let mut s = UnixStream::connect(d.path()).unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        s.write_all(&hello()).unwrap();
        s.write_all(&bad).unwrap();
        let mut all = Vec::new();
        // The daemon answers the hello, then hangs up.
        s.read_to_end(&mut all).unwrap();
        assert_eq!(all.get(4), Some(&0x02));
    }
    // Still serving.
    let ep = Endpoint::connect_daemon(d.path()).unwrap();
    ep.add_destination(APP).unwrap();
    drop(ep);
    cleanup(d);
}

#[test]
fn slow_reader_backpressure() {
    let (ea, direct) = linked(11, 12);
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let dest = app.add_destination(APP).unwrap();
    app.announce(&dest, b"").unwrap();
    let total = 96usize << 20;
    let written = Arc::new(AtomicU64::new(0));
    let w2 = written.clone();
    let sender = thread::spawn(move || {
        let conn = direct.connect(&dest.address, T).unwrap();
        let mut s = conn.open_stream().unwrap();
        let chunk = pattern(5, 1 << 20);
        for _ in 0..total >> 20 {
            s.write_all(&chunk).unwrap();
            w2.fetch_add(chunk.len() as u64, Ordering::SeqCst);
        }
        s.finish().unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        conn.close().unwrap();
    });
    let conn = app.accept_timeout(T).unwrap();
    let mut s = conn.accept_stream_timeout(T).unwrap();
    // Don't read: the sender must stall after a bounded amount (windows and queues along
    // the way: the app's and the daemon's 4 MiB, the daemon's stream queue, the transport
    // window, the sender's own queue), not run through the whole transfer. Wait until the
    // queues fill and `written` stays unchanged for 500 ms (under emulation filling the
    // initial buffers can take more than 2 s).
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stalled_at = written.load(Ordering::SeqCst);
    let mut quiet_since = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(100));
        let now_written = written.load(Ordering::SeqCst);
        if now_written != stalled_at {
            stalled_at = now_written;
            quiet_since = Instant::now();
        } else if stalled_at > 0 && quiet_since.elapsed() >= Duration::from_millis(500) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sender did not stall (at {stalled_at} bytes)"
        );
    }
    assert!(
        stalled_at < 48 << 20,
        "{stalled_at} bytes went out without being read"
    );
    assert!(s.readable() <= 4 << 20);
    // Now read slowly, then quickly: all data arrives intact.
    let chunk = pattern(5, 1 << 20);
    let mut buf = vec![0u8; 1 << 20];
    let mut got = 0usize;
    while got < total {
        let want = (total - got).min(buf.len());
        s.read_exact(&mut buf[..want]).unwrap();
        let off = got % chunk.len();
        assert!(
            buf[..want] == chunk[off..off + want],
            "data corrupted at {got}"
        );
        got += want;
        if got < 8 << 20 {
            thread::sleep(Duration::from_millis(20));
        }
    }
    assert_eq!(s.read(&mut buf).unwrap(), 0);
    s.finish().unwrap();
    sender.join().unwrap();
    drop((s, conn, app));
    cleanup(d);
}

// ---------------------------------------------------------------------------------------------
// Messages through the daemon (the in-process tests of tests/endpoint.rs, daemon on both ends)
// ---------------------------------------------------------------------------------------------

/// A client app and a server app, each on its own daemon, the server's destination announced.
fn msg_pair(
    a: u8,
    b: u8,
) -> (
    Daemon,
    Daemon,
    Endpoint,
    Endpoint,
    kin_std::endpoint::Destination,
) {
    let (ea, eb) = linked(a, b);
    let (da, db) = (start(ea), start(eb));
    let client = Endpoint::connect_daemon(da.path()).unwrap();
    let server = Endpoint::connect_daemon(db.path()).unwrap();
    let dest = server.add_destination(APP).unwrap();
    server
        .announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    (da, db, client, server, dest)
}

fn msg_connect(client: &Endpoint, dest: &kin_std::endpoint::Destination) -> Connection {
    client.wait_announce(&dest.address, T).unwrap();
    client.connect(&dest.address, T).unwrap()
}

/// Message `i`: a 4-byte index then a pattern; sizes from 1 packet to a few hundred KiB.
fn message(i: u32) -> Vec<u8> {
    let len = [10usize, 1500, 40_000, 300_000][i as usize % 4] + i as usize;
    let mut m = i.to_le_bytes().to_vec();
    m.extend(pattern(i as u8, len));
    m
}

#[test]
fn messages_both_ways() {
    const N: u32 = 120;
    let (da, db, client, server, dest) = msg_pair(21, 22);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        let mut got = Vec::new();
        while got.len() < N as usize {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { stream, data } => got.push((stream, data)),
                m => panic!("unexpected {m:?}"),
            }
        }
        got.sort_by_key(|g| g.0);
        for (i, (_, data)) in got.iter().enumerate() {
            assert!(*data == message(i as u32), "message {i} corrupted");
        }
        conn.send_message(b"done", MessageOpts::urgency(0)).unwrap();
        let r = conn.wait_closed(Some(T)).unwrap();
        (r, server)
    });
    let conn = msg_connect(&client, &dest);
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
    let (_, server) = h.join().unwrap();
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

/// "Latest only" messages through daemons: older ones are replaced or reset (code
/// SUPERSEDED), the receiver never sees one older than another it already has, and the newest
/// arrives.
#[test]
fn latest_messages_through_daemons() {
    const N: u32 = 200;
    let (da, db, client, server, dest) = msg_pair(29, 30);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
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
        (got, dropped, server)
    });
    let conn = msg_connect(&client, &dest);
    for i in 0..N {
        let mut m = i.to_le_bytes().to_vec();
        m.extend(pattern(i as u8, 300_000));
        conn.send_latest_message(&m, MessageOpts::default(), 1)
            .unwrap();
    }
    // A different key is never replaced by those.
    conn.send_latest_message(b"end", MessageOpts::urgency(7), 2)
        .unwrap();
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"ok"),
        m => panic!("unexpected {m:?}"),
    }
    let st = conn.stats().unwrap();
    drop(conn);
    let (got, dropped, server) = h.join().unwrap();
    assert_eq!(got.last(), Some(&(N - 1)), "{got:?}");
    assert!(got.windows(2).all(|w| w[0] < w[1]), "{got:?}");
    // Each one was delivered, reset by the transport (and reported to the receiver), or
    // replaced before the transport took it (here or at the daemon). How many were replaced
    // depends on how fast the path is.
    assert!(
        dropped <= st.transport.messages_superseded as usize,
        "{st:?}"
    );
    assert_eq!(
        got.len() + dropped + st.messages_superseded as usize,
        N as usize,
        "{dropped} dropped, {st:?}"
    );
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

#[test]
fn message_deadlines() {
    let (da, db, client, server, dest) = msg_pair(23, 24);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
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
        conn.send_message(b"ok", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (data, dropped, server)
    });
    let conn = msg_connect(&client, &dest);
    // Already expired: dropped before reaching the transport.
    let past = MessageOpts {
        urgency: 1,
        deadline: Some(Instant::now()),
    };
    for i in 0..5 {
        conn.send_message(&message(i), past).unwrap();
    }
    // Large messages with a deadline far too short to deliver them all: some or all are
    // abandoned (the receiver gets `Dropped`); whatever arrives is intact.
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
    let (data, dropped, server) = h.join().unwrap();
    assert!(st.messages_expired >= 5, "{st:?}");
    assert!(
        data.len() < LARGE,
        "every 300 KB message made its 1 ms deadline"
    );
    for d in &data {
        let i = u32::from_le_bytes(d[..4].try_into().unwrap());
        assert!(*d == message(i), "message {i} corrupted");
    }
    // Each one was delivered, dropped before the transport took it (here or at the daemon), or
    // abandoned by the transport and reported to the receiver. A message the transport abandons
    // while its last bytes are in flight can still arrive, so the receiver may see fewer
    // `Dropped` notices than the transport counted.
    assert!(dropped <= st.transport.messages_expired as usize, "{st:?}");
    assert_eq!(
        data.len() + dropped + st.messages_expired as usize - 5,
        LARGE,
        "{st:?}"
    );
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

#[test]
fn urgency_and_datagram_deadlines() {
    let (da, db, client, server, dest) = msg_pair(25, 26);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let mut buf = [0u8; 2048];
        let n = conn.recv_datagram_timeout(&mut buf, T).unwrap();
        conn.send_datagram(&buf[..n]).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (got, server)
    });
    let conn = msg_connect(&client, &dest);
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
    let (got, server) = h.join().unwrap();
    assert!(got == pattern(9, 100_000));
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

/// Urgent messages overtake queued less urgent ones.
#[test]
fn urgency_orders_messages() {
    let (da, db, client, server, dest) = msg_pair(27, 28);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        let mut order = Vec::with_capacity(16);
        for _ in 0..16 {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { data, .. } => order.push(data[0]),
                m => panic!("unexpected {m:?}"),
            }
        }
        conn.send_message(b"ack", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (order, server)
    });
    let conn = msg_connect(&client, &dest);
    // Fill the pipe with big low-urgency messages, then more urgent small ones; the urgent
    // ones overtake those still waiting.
    let big = vec![7u8; 1 << 20];
    for _ in 0..12 {
        conn.send_message(&big, MessageOpts::urgency(7)).unwrap();
    }
    for _ in 0..4 {
        conn.send_message(&[1u8; 100], MessageOpts::urgency(0))
            .unwrap();
    }
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"ack"),
        m => panic!("unexpected {m:?}"),
    }
    drop(conn);
    let (order, server) = h.join().unwrap();
    assert_eq!(order.len(), 16);
    assert_eq!(order.iter().filter(|&&b| b == 1).count(), 4);
    assert_eq!(order.iter().filter(|&&b| b == 7).count(), 12);
    let first_urgent = order.iter().position(|b| *b == 1).unwrap();
    assert!(
        first_urgent < 12,
        "urgent messages did not overtake: {order:?}"
    );
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

/// A live-media startup (`kin pipe` through two daemons): the receiver's first clock probe
/// and the sender's answer go out first, then a burst of frames with short deadlines. The
/// answer's ACK (after the peer's ACK delay) is the session's first bandwidth sample, a
/// tiny app-limited one; it must not throttle the burst, which arrives whole and on time.
#[test]
fn startup_burst_meets_deadlines() {
    const N: u32 = 40;
    let (da, db, client, server, dest) = msg_pair(33, 34);
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        conn.send_datagram(b"T12345678").unwrap();
        let (mut got, mut dropped) = (Vec::new(), 0);
        while got.len() + dropped < N as usize {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { data, .. } => {
                    got.push(u32::from_le_bytes(data[..4].try_into().unwrap()));
                }
                Message::Dropped { .. } => dropped += 1,
                m => panic!("unexpected {m:?}"),
            }
        }
        conn.send_message(b"done", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (got, server)
    });
    let conn = msg_connect(&client, &dest);
    let mut b = [0u8; 64];
    assert_eq!(conn.recv_datagram(&mut b).unwrap(), 9);
    conn.send_datagram(&[b'U'; 25]).unwrap();
    // Let the answer's ACK come back.
    thread::sleep(Duration::from_millis(60));
    let start = Instant::now();
    for i in 0..N {
        // The first frame is a keyframe, the rest 1-7 KB.
        let len = if i == 0 {
            9000
        } else {
            1000 + 150 * i as usize
        };
        let mut m = i.to_le_bytes().to_vec();
        m.extend(pattern(i as u8, len));
        let opts = MessageOpts::urgency(2).deadline_in(Duration::from_millis(200));
        conn.send_message(&m, opts).unwrap();
    }
    match conn.recv_message_timeout(T).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"done"),
        m => panic!("unexpected {m:?}"),
    }
    let took = start.elapsed();
    let st = conn.stats().unwrap();
    drop(conn);
    let (got, server) = h.join().unwrap();
    assert_eq!(
        (st.messages_expired, st.transport.messages_expired),
        (0, 0),
        "{st:?}"
    );
    assert_eq!(got, (0..N).collect::<Vec<_>>());
    assert!(took < Duration::from_millis(200), "burst took {took:?}");
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

#[test]
fn message_backpressure_cap() {
    let (da, db, client, server, dest) = msg_pair(29, 30);
    let (tx, rx) = std::sync::mpsc::channel();
    let h = thread::spawn(move || {
        let conn = server.accept_timeout(T).unwrap();
        // Don't read until told.
        let n: usize = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        let mut bytes = 0usize;
        for _ in 0..n {
            match conn.recv_message_timeout(T).unwrap() {
                Message::Data { data, .. } => bytes += data.len(),
                m => panic!("unexpected {m:?}"),
            }
        }
        conn.send_message(b"ack", MessageOpts::default()).unwrap();
        conn.wait_closed(Some(T)).unwrap();
        (bytes, server)
    });
    let conn = msg_connect(&client, &dest);
    let msg = pattern(3, 256 << 10);
    let (mut sent, mut idle) = (0usize, 0);
    while idle < 120 {
        match conn.try_send_message(&msg, MessageOpts::default()) {
            Ok(()) => {
                sent += 1;
                idle = 0;
            }
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                idle += 1;
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    let accepted = sent * msg.len();
    // Bounded: the app's queue, the daemon's window and queue, the transport, and the
    // other side's queues, not an unbounded buffer.
    assert!(accepted < 160 << 20, "{accepted} bytes accepted");
    assert!(accepted > 16 << 20, "{accepted} bytes accepted");
    // Waiting for room times out like in-process. Daemon credit refills in MSG_WINDOW / 2
    // (8 MiB = 32 messages here) chunks, so on a slow runner (e.g. QEMU) a refill may arrive
    // after the idle window above; keep sending up to the 160 MiB cap until backpressure blocks.
    let mut timed_out = false;
    while sent * msg.len() < 160 << 20 {
        match conn.send_message_timeout(&msg, MessageOpts::default(), Duration::from_millis(100)) {
            Ok(()) => sent += 1,
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                timed_out = true;
                break;
            }
        }
    }
    assert!(
        timed_out,
        "never hit backpressure before {} bytes",
        sent * msg.len()
    );
    let accepted = sent * msg.len();
    assert!(accepted < 160 << 20, "{accepted} bytes accepted");
    assert!(conn.queued_messages() > 0);
    // Everything accepted gets through once the receiver reads.
    tx.send(sent).unwrap();
    match conn.recv_message_timeout(Duration::from_secs(60)).unwrap() {
        Message::Data { data, .. } => assert_eq!(data, b"ack"),
        m => panic!("unexpected {m:?}"),
    }
    let st = conn.stats().unwrap();
    assert_eq!((st.messages_expired, st.messages_failed), (0, 0), "{st:?}");
    drop(conn);
    let (bytes, server) = h.join().unwrap_or_else(|_| panic!("receiver failed"));
    assert_eq!(bytes, accepted);
    drop((client, server));
    cleanup(da);
    cleanup(db);
}

/// A raw version-2 client: HELLO, a connection, then a message that breaks the credit rules
/// gets the client dropped; a version-1 session has no message frames.
#[test]
fn raw_protocol_limits_and_versions() {
    fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut f = ((body.len() + 1) as u32).to_le_bytes().to_vec();
        f.push(ty);
        f.extend_from_slice(body);
        f
    }
    fn read_frame(s: &mut UnixStream) -> io::Result<(u8, Vec<u8>)> {
        let mut h = [0u8; 4];
        s.read_exact(&mut h)?;
        let mut b = vec![0u8; u32::from_le_bytes(h) as usize];
        s.read_exact(&mut b)?;
        Ok((b[0], b[1..].to_vec()))
    }
    fn hello(version: u16) -> Vec<u8> {
        let mut b = b"KIND".to_vec();
        b.extend_from_slice(&version.to_le_bytes());
        b.extend_from_slice(&(1u32 << 20).to_le_bytes());
        if version >= 2 {
            b.extend_from_slice(&(16u32 << 20).to_le_bytes());
        }
        frame(0x01, &b)
    }
    let (da, db, _client, server, dest) = msg_pair(31, 32);
    let _ = (&db, &server);
    thread::sleep(Duration::from_millis(500));
    // Version 2: the answer carries the message window.
    let mut s = UnixStream::connect(da.path()).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s.write_all(&hello(2)).unwrap();
    let (ty, body) = read_frame(&mut s).unwrap();
    assert_eq!((ty, u16::from_le_bytes([body[0], body[1]])), (0x02, 2));
    let w = u32::from_le_bytes(body[body.len() - 4..].try_into().unwrap());
    assert_eq!(w, 16 << 20);
    // Connect.
    let mut req = 1u32.to_le_bytes().to_vec();
    req.push(5);
    req.extend_from_slice(&dest.address.0);
    req.extend_from_slice(&5000u64.to_le_bytes());
    s.write_all(&frame(0x10, &req)).unwrap();
    let conn = loop {
        let (ty, body) = read_frame(&mut s).unwrap();
        if ty == 0x11 {
            assert_eq!(body[4], 0, "connect failed");
            break u32::from_le_bytes(body[5..9].try_into().unwrap());
        }
    };
    // A message larger than the window: protocol error, the socket is closed.
    let mut m = conn.to_le_bytes().to_vec();
    m.push(1 | 2);
    m.push(3);
    m.extend_from_slice(&u64::MAX.to_le_bytes());
    m.extend_from_slice(&((16u32 << 20) + 1).to_le_bytes());
    s.write_all(&frame(0x40, &m)).unwrap();
    while read_frame(&mut s).is_ok() {}
    // Version 1: answered with version 1 and no message window; message frames are refused.
    let mut s = UnixStream::connect(da.path()).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s.write_all(&hello(1)).unwrap();
    let (ty, body) = read_frame(&mut s).unwrap();
    assert_eq!((ty, u16::from_le_bytes([body[0], body[1]])), (0x02, 1));
    assert_eq!(body.len(), 2 + 32 + 7 + 4, "{body:?}");
    let mut m = 1u32.to_le_bytes().to_vec();
    m.push(1 | 2);
    s.write_all(&frame(0x40, &m)).unwrap();
    // Nothing but heard-announce events (0x30, from other tests' nodes) before the close.
    while let Ok((ty, _)) = read_frame(&mut s) {
        assert_eq!(ty, 0x30, "only announce events before the close");
    }
    // A client newer than the daemon gets the daemon's version.
    let mut s = UnixStream::connect(da.path()).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    let mut h = hello(2);
    h[5 + 4] = 9;
    s.write_all(&h).unwrap();
    let (ty, body) = read_frame(&mut s).unwrap();
    assert_eq!(
        (ty, u16::from_le_bytes([body[0], body[1]])),
        (0x02, kin_std::daemon::proto::VERSION)
    );
    drop((_client, server));
    cleanup(da);
    cleanup(db);
}

/// A daemon that only speaks version 1 closes the socket on a newer HELLO; the client
/// falls back to version 1 instead of failing.
#[test]
fn falls_back_to_version_1() {
    let path = sock_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let l = LocalListener::bind(&path).unwrap();
    let h = thread::spawn(move || {
        let mut versions = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = l.accept().unwrap();
            let mut f = [0u8; 15];
            s.read_exact(&mut f[..4 + 11]).unwrap();
            let v = u16::from_le_bytes([f[9], f[10]]);
            versions.push(v);
            if v != 1 {
                // A newer HELLO is longer: drain it, then hang up.
                continue;
            }
            let mut body = vec![0x02];
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&[7u8; 32]);
            body.push(0);
            body.extend_from_slice(&(1u32 << 20).to_le_bytes());
            let mut out = (body.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(&body);
            s.write_all(&out).unwrap();
            thread::sleep(Duration::from_millis(500));
        }
        versions
    });
    let ep = Endpoint::connect_daemon(&path).unwrap();
    assert_eq!(ep.public_key().0, [7u8; 32]);
    assert_eq!(h.join().unwrap(), vec![kin_std::daemon::proto::VERSION, 1]);
    drop(ep);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// `status` over the socket, `remove_destination` (the op and on disconnect) and
/// path requests from a daemon client.
#[test]
fn status_remove_destination_and_path_requests() {
    let (ea, direct) = linked(11, 12);
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let far = direct.add_destination("test.far").unwrap();
    direct.announce(&far, b"").unwrap();
    app.wait_announce(&far.address, T).unwrap();

    // The daemon's path table, interfaces and counters come back through the socket.
    let s = app.status().unwrap();
    assert!(s.relay, "relaying is on by default");
    assert!(!s.interfaces.is_empty());
    let r = s
        .routes
        .iter()
        .find(|r| r.address == far.address)
        .expect("route to the far destination");
    assert_eq!((r.hops, r.next_hop), (1, Some(lo(&direct))));
    assert!(s.relayed.is_empty());
    assert_eq!(s.stats.sessions, 0);

    // remove_destination frees the name at once and the node stops answering for it (as a
    // relay it then has no route for its old address, so `direct` hears `path refused`).
    let dest = app.add_destination(APP).unwrap();
    app.announce_every(&dest, b"", Duration::from_millis(200))
        .unwrap();
    direct.wait_announce(&dest.address, T).unwrap();
    app.remove_destination(&dest).unwrap();
    assert_eq!(
        app.remove_destination(&dest).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let e = direct
        .connect(&dest.address, Duration::from_millis(1500))
        .unwrap_err();
    assert!(
        matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut
        ),
        "{e}"
    );
    let other = Endpoint::connect_daemon(d.path()).unwrap();
    let dest2 = other.add_destination(APP).unwrap();
    assert_eq!(dest2.address, dest.address);

    // A daemon client's wait_announce sends path requests: a second daemon that never heard
    // `far` learns it from `direct`, which re-announces when asked.
    let late = bind(13, vec![lo(&direct)]);
    direct.add_peer(lo(&late)).unwrap();
    let d2 = start(late);
    let app2 = Endpoint::connect_daemon(d2.path()).unwrap();
    let t0 = Instant::now();
    app2.wait_announce(&far.address, T).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());

    // A disconnecting app's destinations leave the node: `other`'s name is gone with it.
    other.shutdown();
    drop(other);
    let end = Instant::now() + T;
    while direct
        .connect(&dest.address, Duration::from_millis(300))
        .is_ok()
    {
        assert!(Instant::now() < end, "still answering after disconnect");
    }
    let third = Endpoint::connect_daemon(d.path()).unwrap();
    let end = Instant::now() + T;
    loop {
        match third.add_destination(APP) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < end => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("{e}"),
        }
    }
    drop((app, app2, third));
    cleanup(d2);
    cleanup(d);
}

#[test]
fn system_config_group_and_directory_modes() {
    let mut cfg = DaemonConfig::new(sock_path());
    cfg.mode = 0o660;
    cfg.dir_mode = 0o755;
    #[cfg(unix)]
    {
        // Our own primary group: allowed without privileges.
        let gid = std::fs::metadata("/proc/self").map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.gid()
        });
        cfg.group = gid.ok();
    }
    let d = Daemon::start(bind(14, Vec::new()), cfg).unwrap();
    #[cfg(unix)]
    {
        let m = std::fs::metadata(d.path()).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o660);
        let dir = std::fs::metadata(d.path().parent().unwrap()).unwrap();
        assert_eq!(dir.permissions().mode() & 0o777, 0o755);
    }
    let sys = DaemonConfig::system();
    assert_eq!(sys.socket, PathBuf::from(kin_std::daemon::SYSTEM_SOCKET));
    assert_eq!((sys.mode, sys.dir_mode), (0o660, 0o755));
    cleanup(d);
}

/// Protocol version 3: a daemon with version-2 addresses gives its apps its post-quantum ID
/// (`HELLO_OK`) and the initiator's in each incoming connection's info.
#[test]
fn pq_ids_through_the_daemon() {
    use kin_net::identity::{Identity, NameHash};
    let mk = |seed: u8, peers: Vec<SocketAddr>, v2: bool| {
        let mut cfg = EndpointConfig::new([seed; 32]);
        cfg.port = 0;
        cfg.peers = peers;
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 1;
            c.broadcast = false;
            c
        };
        cfg.address_v2 = v2;
        cfg.pq_auth = true;
        Endpoint::bind(cfg).unwrap()
    };
    let client = mk(31, Vec::new(), false);
    let ea = mk(32, vec![lo(&client)], true);
    client.add_peer(lo(&ea)).unwrap();
    let d = start(ea);
    let app = Endpoint::connect_daemon(d.path()).unwrap();
    let id = Identity::from_seed(&[32; 32]);
    assert_eq!(app.pq_id(), Some(id.pq_id()));
    let dest = app.add_destination(APP).unwrap();
    assert_eq!(
        dest.address,
        kin_net::identity::Address::derive_v2(&id.public_key(), &id.pq_id(), &NameHash::of(APP))
    );
    app.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    let h = thread::spawn(move || {
        let conn = app.accept_timeout(T).unwrap();
        let info = conn.info().unwrap();
        let _ = conn.wait_closed(Some(T));
        info
    });
    let a = client.wait_announce(&dest.address, T).unwrap();
    assert_eq!(a.pq_id, Some(id.pq_id()));
    let conn = client.connect(&dest.address, T).unwrap();
    conn.close().unwrap();
    let info = h.join().unwrap();
    assert_eq!(info.peer_pq, Some(Identity::from_seed(&[31; 32]).pq_id()));
    cleanup(d);
}
