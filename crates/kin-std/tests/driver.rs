//! Loopback transfers through `kin_std::driver`: single-threaded, and a sharded server
//! with several clients (sessions spread over node threads, byte-exact delivery).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant as StdInstant};

use kin_net::identity::{Address, Identity, NameHash};
use kin_net::node::{Event, SessionId};
use kin_std::driver::{Driver, DriverOptions, Runner};

const APP: &str = "test.driver";

fn opts(threads: usize) -> DriverOptions {
    {
        let mut c = DriverOptions::default();
        c.threads = threads;
        c.broadcast = false;
        c
    }
}

fn pattern(client: u8, off: u64) -> u8 {
    (off.wrapping_mul(31) as u8) ^ client
}

/// Server shard: checks every stream byte against the sender's pattern (the first byte of a
/// stream names the client), answers FIN with FIN, and records (shard, client, bytes).
fn serve(d: &mut Driver<'_>, stop: &AtomicBool, done: &Mutex<Vec<(usize, u8, u64)>>) {
    let dest = d.node.add_destination(APP).unwrap();
    let mut streams: HashMap<(SessionId, u64), (Option<u8>, u64)> = HashMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut announced = StdInstant::now() - Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        if announced.elapsed() > Duration::from_millis(100) {
            let now = d.now();
            d.node.announce(now, dest, b"").unwrap();
            announced = StdInstant::now();
        }
        d.run_once(Duration::from_millis(10)).unwrap();
        while let Some(e) = d.node.poll_event() {
            match e {
                Event::StreamOpened(s, st) => {
                    streams.insert((s, st), (None, 0));
                }
                Event::StreamReadable(s) => {
                    let ids: Vec<_> = streams.keys().filter(|k| k.0 == s).copied().collect();
                    for (s, st) in ids {
                        while let Ok(r) = d.node.stream_read(s, st, &mut buf) {
                            let e = streams.get_mut(&(s, st)).unwrap();
                            for &b in &buf[..r.len] {
                                let c = *e.0.get_or_insert(b);
                                assert_eq!(b, pattern(c, e.1), "byte {} from client {c}", e.1);
                                e.1 += 1;
                            }
                            if r.fin {
                                d.node.stream_finish(s, st).unwrap();
                                done.lock()
                                    .unwrap()
                                    .push((d.shard(), e.0.unwrap_or(0), e.1));
                                break;
                            }
                            if r.len == 0 {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Client: sends `size` pattern bytes (starting with its own ID) and waits for the FIN back.
fn send(d: &mut Driver<'_>, to: &Address, client: u8, size: u64) {
    let start = StdInstant::now();
    while d.node.announces().all(|e| e.address != *to) {
        assert!(start.elapsed() < Duration::from_secs(10), "no announce");
        d.run_once(Duration::from_millis(10)).unwrap();
        while d.node.poll_event().is_some() {}
    }
    let s = d.node.connect(d.now(), to).unwrap();
    'up: loop {
        assert!(start.elapsed() < Duration::from_secs(10), "no handshake");
        d.run_once(Duration::from_millis(10)).unwrap();
        while let Some(e) = d.node.poll_event() {
            if e == Event::SessionUp(s) {
                break 'up;
            }
        }
    }
    let st = d.node.open_stream(s).unwrap();
    let data: Vec<u8> = (0..size).map(|i| pattern(client, i)).collect();
    let mut off = 0;
    let mut fin = false;
    let mut rbuf = [0u8; 16];
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "transfer stalled"
        );
        if off < data.len() {
            off += d.node.stream_write(s, st, &data[off..]).unwrap();
        }
        if off == data.len() && !fin {
            d.node.stream_finish(s, st).unwrap();
            fin = true;
        }
        d.run_once(Duration::from_millis(10)).unwrap();
        while d.node.poll_event().is_some() {}
        if fin && d.node.stream_read(s, st, &mut rbuf).unwrap().fin {
            return;
        }
    }
}

/// `clients` clients (each `client_threads`) send `size` bytes to a server with
/// `server_threads`; returns the server's (shard, client, bytes) records.
fn transfer(
    server_threads: usize,
    clients: usize,
    client_threads: usize,
    size: u64,
) -> Vec<(usize, u8, u64)> {
    let lo = Ipv4Addr::LOCALHOST;
    let cl: Vec<Runner> = (0..clients)
        .map(|i| Runner::bind([10 + i as u8; 32], 0, Vec::new(), opts(client_threads)).unwrap())
        .collect();
    let peers = cl
        .iter()
        .map(|r| SocketAddr::from((lo, r.local_addr().unwrap().port())))
        .collect();
    let seed = [1u8; 32];
    let id = Identity::from_seed(&seed);
    let addr = Address::derive_v2(&id.public_key(), &id.pq_id(), &NameHash::of(APP));
    let server = Runner::bind(seed, 0, peers, opts(server_threads)).unwrap();
    let server_sock = SocketAddr::from((lo, server.local_addr().unwrap().port()));
    let stop = AtomicBool::new(false);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|sc| {
        let srv = sc.spawn(|| server.run(|d| serve(d, &stop, &done)));
        let hs: Vec<_> = cl
            .into_iter()
            .enumerate()
            .map(|(i, mut r)| {
                r.static_peers.push(server_sock);
                sc.spawn(move || r.run(|d| send(d, &addr, i as u8 + 1, size)))
            })
            .collect();
        // Stop the server even if a client panicked, so the scope can end.
        let ok = hs.into_iter().all(|h| h.join().is_ok());
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert!(ok, "a client failed");
    });
    let mut v = done.into_inner().unwrap();
    v.sort_by_key(|r| r.1);
    v
}

#[test]
fn single_threaded_transfer() {
    let v = transfer(1, 1, 1, 3 << 20);
    assert_eq!(v, vec![(0, 1, 3 << 20)]);
}

#[test]
fn sharded_server_spreads_sessions() {
    // 1 receive thread + 3 shards; clients pipelined (receive thread + 1 shard).
    let v = transfer(4, 3, 2, 2 << 20);
    assert_eq!(v.len(), 3);
    for (i, r) in v.iter().enumerate() {
        assert_eq!((r.1, r.2), (i as u8 + 1, 2 << 20));
    }
    // New peers are assigned round robin, so three clients use three shards.
    let mut shards: Vec<_> = v.iter().map(|r| r.0).collect();
    shards.sort();
    assert_eq!(shards, vec![0, 1, 2]);
}
