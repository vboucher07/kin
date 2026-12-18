//! Stress tests on real sockets (docs/stress-tests.md, the `E` entries): many connections at
//! once, connect/close churn with leak checks, garbage floods, a server that dies.
//! The fast ones are normal tests; `cargo test --release -p kin-std --test stress_endpoint --
//! --include-ignored --nocapture` also runs the slow ones (the tests take a lock, so they run one
//! at a time).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Destination, Endpoint, EndpointConfig};

/// E6 and E7 count the process's fds and threads, so the tests in this file run one at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const APP: &str = "stress.endpoint";
const T: Duration = Duration::from_secs(20);

fn bind(seed: u8, threads: usize, peers: Vec<SocketAddr>) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = DriverOptions {
        threads,
        broadcast: false,
        ..DriverOptions::default()
    };
    Endpoint::bind(cfg).unwrap()
}

fn lo(ep: &Endpoint) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
}

fn server(seed: u8, threads: usize, clients: &[&Endpoint]) -> (Endpoint, Destination) {
    let s = bind(seed, threads, clients.iter().map(|c| lo(c)).collect());
    let dest = s.add_destination(APP).unwrap();
    s.announce_every(&dest, b"s", Duration::from_millis(200))
        .unwrap();
    (s, dest)
}

fn pattern(tag: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u64).wrapping_mul(31) ^ tag) as u8)
        .collect()
}

fn fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .or_else(|_| std::fs::read_dir("/dev/fd"))
        .map(|d| d.count())
        .unwrap_or(0)
}

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|d| d.count())
        .unwrap_or(0)
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS"))
                .map(|l| l.split_whitespace().nth(1).unwrap().parse().unwrap())
        })
        .unwrap_or(0)
}

/// Server echoes every stream back (reads to FIN, writes it back, finishes).
fn echo_server(srv: Endpoint, stop: Arc<AtomicBool>) -> thread::JoinHandle<u64> {
    thread::spawn(move || {
        let mut n = 0;
        let srv = Arc::new(srv);
        let mut hs = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let Ok(conn) = srv.accept_timeout(Duration::from_millis(200)) else {
                continue;
            };
            n += 1;
            hs.push(thread::spawn(move || {
                while let Ok(mut s) = conn.accept_stream_timeout(Duration::from_secs(5)) {
                    let mut buf = Vec::new();
                    if s.read_to_end(&mut buf).is_err() {
                        return;
                    }
                    if s.write_all(&buf).is_err() || s.finish().is_err() {
                        return;
                    }
                }
                let _ = conn.wait_closed(Some(Duration::from_secs(5)));
            }));
            hs.retain(|h| !h.is_finished());
        }
        for h in hs {
            let _ = h.join();
        }
        n
    })
}

#[test]
#[ignore = "stress"]
fn e1_many_concurrent_connections() {
    let _serial = serial();
    // 8 clients × 40 connections, each echoing 3 × 64 KiB through a 4-thread server.
    let clients: Vec<Endpoint> = (0..8).map(|i| bind(10 + i, 1, Vec::new())).collect();
    let refs: Vec<&Endpoint> = clients.iter().collect();
    let (srv, dest) = server(2, 4, &refs);
    for c in &clients {
        c.wait_announce(&dest.address, T).unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let h = echo_server(srv, stop.clone());
    let ok = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let t0 = Instant::now();
    let clients: Vec<Arc<Endpoint>> = clients.into_iter().map(Arc::new).collect();
    let mut hs = Vec::new();
    for (ci, c) in clients.iter().enumerate() {
        for k in 0..40u64 {
            let (c, ok, errs) = (c.clone(), ok.clone(), errs.clone());
            let addr = dest.address;
            hs.push(thread::spawn(move || {
                let r = (|| -> std::io::Result<()> {
                    let conn = c.connect(&addr, T)?;
                    for j in 0..3 {
                        let data = pattern(ci as u64 * 1000 + k * 10 + j, 64 << 10);
                        let mut s = conn.open_stream()?;
                        s.set_read_timeout(Some(T))?;
                        s.write_all(&data)?;
                        s.finish()?;
                        let mut back = Vec::new();
                        s.read_to_end(&mut back)?;
                        if back != data {
                            return Err(std::io::Error::other("echo mismatch"));
                        }
                    }
                    conn.close()
                })();
                match r {
                    Ok(()) => {
                        ok.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => errs.lock().unwrap().push(format!("c{ci}#{k}: {e}")),
                }
            }));
        }
    }
    for h in hs {
        h.join().unwrap();
    }
    let el = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    let accepted = h.join().unwrap();
    let errs = errs.lock().unwrap();
    let mut kinds: std::collections::BTreeMap<String, u32> = Default::default();
    for e in errs.iter() {
        *kinds
            .entry(e.split(": ").nth(1).unwrap_or("").to_string())
            .or_default() += 1;
    }
    eprintln!(
        "STRESS E1 320 concurrent connections: {} ok, {} failed {kinds:?}, accepted {accepted}, {:.1} s",
        ok.load(Ordering::Relaxed),
        errs.len(),
        el.as_secs_f64()
    );
    assert!(errs.is_empty());
}

#[test]
#[ignore = "stress"]
fn e2_connect_close_churn_leaks() {
    let _serial = serial();
    let client = bind(20, 1, Vec::new());
    let (srv, dest) = server(21, 2, &[&client]);
    client.wait_announce(&dest.address, T).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let h = echo_server(srv, stop.clone());
    let mut samples = Vec::new();
    let mut fails = 0;
    let t0 = Instant::now();
    for k in 0..3000u64 {
        let r = (|| -> std::io::Result<()> {
            let conn = client.connect(&dest.address, T)?;
            let mut s = conn.open_stream()?;
            s.set_read_timeout(Some(T))?;
            s.write_all(b"ping")?;
            s.finish()?;
            let mut b = Vec::new();
            s.read_to_end(&mut b)?;
            conn.close()
        })();
        if r.is_err() {
            fails += 1;
        }
        if k % 500 == 0 || k == 2999 {
            samples.push((
                k,
                fds(),
                threads(),
                rss_kb(),
                client.stats().ok().map(|s| format!("{s:?}").len()),
            ));
        }
    }
    let el = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    h.join().unwrap();
    eprintln!(
        "STRESS E2 3000 connect/echo/close: {fails} failed in {:.1} s; (iter, fds, threads, rss KiB): {:?}",
        el.as_secs_f64(),
        samples
            .iter()
            .map(|s| (s.0, s.1, s.2, s.3))
            .collect::<Vec<_>>()
    );
    assert_eq!(fails, 0);
    let (f0, t0_, r0) = (samples[1].1, samples[1].2, samples[1].3);
    let last = samples.last().unwrap();
    assert!(
        last.1 <= f0 + 4 && last.2 <= t0_ + 2,
        "fd/thread leak: {samples:?}"
    );
    assert!(last.3 < r0 + 50_000, "RSS grew {r0} → {} KiB", last.3);
}

#[test]
fn e3_udp_garbage_flood_during_transfer() {
    let _serial = serial();
    let client = bind(30, 1, Vec::new());
    let (srv, dest) = server(31, 2, &[&client]);
    client.wait_announce(&dest.address, T).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let srv_addr = lo(&srv);
    let cl_addr = lo(&client);
    let h = echo_server(srv, stop.clone());
    let flood_stop = Arc::new(AtomicBool::new(false));
    let fs = flood_stop.clone();
    let sent = Arc::new(AtomicU64::new(0));
    let sent2 = sent.clone();
    let flood = thread::spawn(move || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut buf = [0u8; 1500];
        while !fs.load(Ordering::Relaxed) {
            for _ in 0..64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let len = (x % 1400) as usize + 1;
                for (i, b) in buf[..len].iter_mut().enumerate() {
                    *b = (x >> (i % 8 * 8)) as u8 ^ i as u8;
                }
                buf[0] = (x >> 40) as u8 % 6;
                let _ = s.send_to(&buf[..len], if x & 1 == 0 { srv_addr } else { cl_addr });
                sent2.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let t0 = Instant::now();
    let r = (|| -> std::io::Result<()> {
        let conn = client.connect(&dest.address, T)?;
        for j in 0..4 {
            let data = pattern(j, 4 << 20);
            let mut s = conn.open_stream()?;
            s.set_read_timeout(Some(T))?;
            s.write_all(&data)?;
            s.finish()?;
            let mut back = Vec::new();
            s.read_to_end(&mut back)?;
            if back != data {
                return Err(std::io::Error::other("echo mismatch"));
            }
        }
        conn.close()
    })();
    let el = t0.elapsed();
    flood_stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    h.join().unwrap();
    eprintln!(
        "STRESS E3 garbage flood: {} junk packets; 4 × 4 MiB echo → {r:?} in {:.1} s",
        sent.load(Ordering::Relaxed),
        el.as_secs_f64()
    );
    assert!(r.is_ok());
}

/// A UDP proxy between a client and a server; `cut` stops it forwarding (the server is gone
/// without a word). Returns (address the client should use, address the server should use).
fn proxy(client: SocketAddr, server: SocketAddr, cut: Arc<AtomicBool>) -> (SocketAddr, SocketAddr) {
    let a = UdpSocket::bind("127.0.0.1:0").unwrap(); // the client talks to this
    let b = UdpSocket::bind("127.0.0.1:0").unwrap(); // the server talks to this
    let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    for (rx, tx, to) in [
        (a.try_clone().unwrap(), b.try_clone().unwrap(), server),
        (b, a, client),
    ] {
        let cut = cut.clone();
        rx.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if let Ok((n, _)) = rx.recv_from(&mut buf)
                    && !cut.load(Ordering::Relaxed)
                {
                    let _ = tx.send_to(&buf[..n], to);
                }
            }
        });
    }
    (aa, ba)
}

#[test]
#[ignore = "stress"]
fn e4_server_gone_reconnecting() {
    let _serial = serial();
    // The server vanishes without closing (its traffic stops): how long until a busy and an
    // idle connection notice, and how long `Reconnecting::get` keeps trying (give_up 20 s).
    let mut out = Vec::new();
    for busy in [true, false] {
        let client = bind(40, 1, Vec::new());
        let srv = bind(41, 1, Vec::new());
        let cut = Arc::new(AtomicBool::new(false));
        let (for_client, for_server) = proxy(lo(&client), lo(&srv), cut.clone());
        client.add_peer(for_client).unwrap();
        srv.add_peer(for_server).unwrap();
        let dest = srv.add_destination(APP).unwrap();
        srv.announce_every(&dest, b"s", Duration::from_millis(200))
            .unwrap();
        client.wait_announce(&dest.address, T).unwrap();
        let rc = client.reconnecting(&dest.address, 0, Duration::from_secs(20));
        let srv = Arc::new(srv);
        let s2 = srv.clone();
        let acc = thread::spawn(move || s2.accept_timeout(T));
        let conn = rc.get().unwrap();
        let sconn = acc.join().unwrap().unwrap();
        let mut st = conn.open_stream().unwrap();
        st.write_all(&[1u8; 100_000]).unwrap();
        thread::sleep(Duration::from_millis(300));
        cut.store(true, Ordering::Relaxed);
        let t0 = Instant::now();
        let w = busy.then(|| {
            thread::spawn(move || {
                let _ = st.write_all(&vec![2u8; 64 << 20]);
            })
        });
        let why = conn.wait_closed(Some(Duration::from_secs(90)));
        let noticed = t0.elapsed();
        let t1 = Instant::now();
        let again = rc.get();
        let gave_up = t1.elapsed();
        if let Some(w) = w {
            let _ = w.join();
        }
        out.push(format!(
            "{}: closed {why:?} after {:.1} s; Reconnecting::get → {:?} after {:.1} s",
            if busy { "busy" } else { "idle" },
            noticed.as_secs_f64(),
            again.as_ref().map(|_| ()).map_err(|e| e.to_string()),
            gave_up.as_secs_f64()
        ));
        drop(sconn);
    }
    eprintln!("STRESS E4 server gone (traffic cut): {out:?}");
}

#[test]
fn e5_slow_reader_many_streams() {
    let _serial = serial();
    // One connection, 200 streams of 1 MiB written at once; the reader is slow (sleeps).
    let client = bind(50, 1, Vec::new());
    let (srv, dest) = server(51, 1, &[&client]);
    client.wait_announce(&dest.address, T).unwrap();
    let srv = Arc::new(srv);
    let s2 = srv.clone();
    let reader = thread::spawn(move || -> Result<u64, String> {
        let conn = s2.accept_timeout(T).map_err(|e| e.to_string())?;
        let mut total = 0;
        for _ in 0..200 {
            let mut s = conn.accept_stream_timeout(T).map_err(|e| e.to_string())?;
            let mut b = vec![0u8; 16 << 10];
            loop {
                let n = s.read(&mut b).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                thread::sleep(Duration::from_micros(200));
            }
        }
        Ok(total)
    });
    let conn = client.connect(&dest.address, T).unwrap();
    let t0 = Instant::now();
    let mut ws = Vec::new();
    let conn = Arc::new(conn);
    for k in 0..200u64 {
        let c = conn.clone();
        ws.push(thread::spawn(move || -> std::io::Result<()> {
            let mut s = c.open_stream()?;
            s.set_write_timeout(Some(Duration::from_secs(120)))?;
            s.write_all(&pattern(k, 1 << 20))?;
            s.finish()
        }));
    }
    let mut kinds: std::collections::BTreeMap<String, u32> = Default::default();
    for r in ws.into_iter().map(|h| h.join().unwrap()) {
        if let Err(e) = r {
            *kinds.entry(e.to_string()).or_default() += 1;
        }
    }
    let werr: u32 = kinds.values().sum();
    eprintln!("E5 writer errors: {kinds:?}");
    let got = reader.join().unwrap();
    eprintln!(
        "STRESS E5 200 streams × 1 MiB to a slow reader: {werr} writer errors, reader {got:?} in {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    assert_eq!(werr, 0);
    assert_eq!(got, Ok(200 << 20));
}

fn tcp_iface(listen: Option<SocketAddr>, connect: &[String]) -> kin_std::iface::IfaceConfig {
    kin_std::iface::IfaceConfig {
        name: "t".into(),
        kind: kin_std::iface::IfaceKind::Tcp {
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

#[test]
fn e6_tcp_interface_abuse() {
    let _serial = serial();
    // A server with a TCP listener; meanwhile: 300 idle connections held open, 1000
    // connect/garbage/close cycles, and a legit TCP client echoing 3 × 1 MiB.
    let mut cfg = EndpointConfig::new([60; 32]);
    cfg.interfaces = vec![tcp_iface(
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        &[],
    )];
    let srv = Endpoint::bind(cfg).unwrap();
    let at = srv.interfaces()[0].local.unwrap();
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"s", Duration::from_millis(200))
        .unwrap();
    let (fd0, th0) = (fds(), threads());
    let mut idle = Vec::new();
    for _ in 0..300 {
        if let Ok(s) = std::net::TcpStream::connect(at) {
            idle.push(s);
        }
    }
    thread::sleep(Duration::from_millis(500));
    let (fd1, th1) = (fds(), threads());
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let abuser = thread::spawn(move || {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut n = 0;
        while !st.load(Ordering::Relaxed) && n < 1000 {
            n += 1;
            let Ok(mut s) = std::net::TcpStream::connect(at) else {
                continue;
            };
            let mut junk = Vec::new();
            for _ in 0..(x % 3000) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                junk.push(x as u8);
            }
            if n % 3 == 0 {
                junk[..2].copy_from_slice(&u16::MAX.to_le_bytes()); // a huge frame that never comes
            }
            let _ = s.write_all(&junk);
        }
        n
    });
    let srv = Arc::new(srv);
    let s2 = srv.clone();
    let e6_budget = Duration::from_secs(60);
    let echo = thread::spawn(move || -> std::io::Result<()> {
        let conn = s2.accept_timeout(e6_budget)?;
        while let Ok(mut s) = conn.accept_stream_timeout(Duration::from_secs(15)) {
            let mut b = Vec::new();
            s.read_to_end(&mut b)?;
            s.write_all(&b)?;
            s.finish()?;
        }
        Ok(())
    });
    let mut ccfg = EndpointConfig::new([61; 32]);
    ccfg.interfaces = vec![tcp_iface(None, &[at.to_string()])];
    let client = Endpoint::bind(ccfg).unwrap();
    let t0 = Instant::now();
    let r = (|| -> std::io::Result<()> {
        client.wait_announce(&dest.address, e6_budget)?;
        let conn = loop {
            match client.connect(&dest.address, T) {
                Ok(c) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut && t0.elapsed() < e6_budget => {}
                Err(e) => return Err(e),
            }
        };
        for j in 0..3 {
            let data = pattern(j, 1 << 20);
            let mut s = conn.open_stream()?;
            s.set_read_timeout(Some(e6_budget))?;
            s.write_all(&data)?;
            s.finish()?;
            let mut back = Vec::new();
            s.read_to_end(&mut back)?;
            if back != data {
                return Err(std::io::Error::other("mismatch"));
            }
        }
        conn.close()
    })();
    let el = t0.elapsed();
    let cycles = abuser.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = echo.join();
    let (fd2, th2) = (fds(), threads());
    drop(idle);
    // The legit client's own endpoint (its threads and sockets) isn't the server's to free.
    drop(client);
    thread::sleep(Duration::from_secs(2));
    let (fd3, th3) = (fds(), threads());
    eprintln!(
        "STRESS E6 TCP abuse: legit echo {r:?} in {:.1} s; {cycles} garbage cycles; (fds, threads) before {:?}, 300 idle {:?}, after abuse {:?}, idle closed {:?}",
        el.as_secs_f64(),
        (fd0, th0),
        (fd1, th1),
        (fd2, th2),
        (fd3, th3)
    );
    assert!(r.is_ok());
    assert!(fd3 <= fd0 + 10 && th3 <= th0 + 4, "leak");
    // Milestone 3.5 step 6 (B6): one reader per interface and at most 64 connections, so at
    // most 64 writers, however many connect (it was two threads per connection).
    assert!(
        th1 <= th0 + 64 + 2,
        "threads with 300 idle connections: {th1}"
    );
}

#[test]
fn e7_daemon_many_and_stuck_clients() {
    let _serial = serial();
    use kin_std::daemon::{Daemon, DaemonConfig};
    use std::os::unix::net::UnixStream;
    let path = std::env::temp_dir()
        .join(format!("kin-stress-{}", std::process::id()))
        .join("d.sock");
    let ep = bind(70, 1, Vec::new());
    let d = Daemon::start(ep, DaemonConfig::new(path.clone())).unwrap();
    let (fd0, th0) = (fds(), threads());
    let hello = {
        let mut f = Vec::new();
        f.extend_from_slice(&11u32.to_le_bytes());
        f.push(0x01);
        f.extend_from_slice(b"KIND");
        f.extend_from_slice(&1u16.to_le_bytes());
        f.extend_from_slice(&(1u32 << 20).to_le_bytes());
        f
    };
    // 300 clients that say hello and then never read; 100 that send half a frame.
    let mut held = Vec::new();
    for k in 0..400 {
        match UnixStream::connect(&path) {
            Ok(mut s) => {
                if k < 300 {
                    let _ = s.write_all(&hello);
                } else {
                    let _ = s.write_all(&hello);
                    let _ = s.write_all(&[200, 0, 0, 0, 0x10, 1, 2]);
                }
                held.push(s);
            }
            Err(e) => {
                eprintln!("connect {k}: {e}");
                break;
            }
        }
    }
    thread::sleep(Duration::from_millis(500));
    let (fd1, th1) = (fds(), threads());
    // A real app still works through the daemon.
    let t0 = Instant::now();
    let r = (|| -> std::io::Result<()> {
        let app = Endpoint::connect_daemon(&path)?;
        let dst = app.add_destination(APP)?;
        app.announce(&dst, b"x")?;
        Ok(())
    })();
    let el = t0.elapsed();
    drop(held);
    thread::sleep(Duration::from_secs(2));
    let (fd2, th2) = (fds(), threads());
    eprintln!(
        "STRESS E7 daemon: {} held clients; app during → {r:?} in {:.2} s; (fds, threads) before {:?}, held {:?}, released {:?}",
        400,
        el.as_secs_f64(),
        (fd0, th0),
        (fd1, th1),
        (fd2, th2)
    );
    drop(d);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
    assert!(r.is_ok());
    assert!(fd2 <= fd0 + 10 && th2 <= th0 + 4, "leak");
}
