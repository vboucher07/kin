//! Loopback tests and benchmark for `kin_std::sys` (batched UDP I/O).

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kin_std::sys::{BatchSocket, Config, RecvBuffers, Transmit};

const LINUX: bool = cfg!(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
));

fn bind() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn sock(cfg: Config) -> BatchSocket {
    BatchSocket::with_config(bind(), cfg)
}

const NO_GSO: Config = Config {
    batch_syscalls: true,
    gso: false,
    gro: false,
};

/// Payload `len` bytes: 4-byte sequence number then a pattern derived from it.
fn payload(seq: u32, len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..len).map(|i| (seq as usize * 7 + i) as u8).collect();
    v[..4].copy_from_slice(&seq.to_be_bytes());
    v
}

/// Receives until `want` packets arrived (or 2 s pass).
fn recv_n(s: &BatchSocket, bufs: &mut RecvBuffers, want: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while out.len() < want && Instant::now() < deadline {
        s.recv_batch(bufs, Some(Duration::from_millis(100)))
            .unwrap();
        out.extend(bufs.iter().map(|(a, d)| (a, d.to_vec())));
    }
    out
}

/// Sends everything, skipping (and recording) transmits that fail.
fn send_all(s: &BatchSocket, txs: &[Transmit<'_>]) -> Vec<(usize, io::Error)> {
    let mut errors = Vec::new();
    let mut i = 0;
    while i < txs.len() {
        match s.send_batch(&txs[i..]) {
            Ok(n) => {
                assert!(n > 0);
                i += n;
            }
            Err(e) => {
                errors.push((i, e));
                i += 1;
            }
        }
    }
    errors
}

#[test]
fn print_capabilities() {
    let caps = BatchSocket::new(bind()).capabilities();
    println!("capabilities: {caps:?}");
    if LINUX {
        assert!(caps.sendmmsg && caps.recvmmsg);
    }
    assert_eq!(
        BatchSocket::portable(bind()).capabilities(),
        Default::default()
    );
}

/// Mixed sizes and destinations, every sender/receiver path combination: each receiver gets
/// exactly its packets, intact and in order.
#[test]
fn mixed_batches_all_paths() {
    let configs = [Config::KERNEL, NO_GSO, Config::PORTABLE];
    // (receiver index, size, count): runs of equal sizes (coalescable), short tails, singles.
    let runs: &[(usize, usize, usize)] = &[
        (0, 1200, 5),
        (0, 700, 1),
        (1, 100, 3),
        (0, 1200, 2),
        (1, 1400, 12),
        (1, 1400, 1),
        (0, 4, 1),
        (1, 9, 2),
        (0, 1000, 1),
        (1, 1000, 1),
        (0, 1000, 1),
        (0, 300, 20),
        (1, 1472, 3),
        (1, 50, 1),
    ];
    for tx_cfg in configs {
        for rx_cfg in configs {
            let tx = sock(tx_cfg);
            let rx = [sock(rx_cfg), sock(rx_cfg)];
            let dests = [rx[0].local_addr().unwrap(), rx[1].local_addr().unwrap()];
            let me = tx.local_addr().unwrap();
            let mut seq = [0u32; 2];
            let mut bufs = RecvBuffers::new(16);
            for round in 0..3 {
                let mut expected: [Vec<Vec<u8>>; 2] = Default::default();
                let mut payloads = Vec::new();
                for &(r, size, count) in runs {
                    for _ in 0..count {
                        let p = payload(seq[r] + round * 1000, size);
                        seq[r] += 1;
                        expected[r].push(p.clone());
                        payloads.push((r, p));
                    }
                }
                let txs: Vec<_> = payloads
                    .iter()
                    .map(|(r, p)| Transmit::new(dests[*r], p))
                    .collect();
                let errors = send_all(&tx, &txs);
                assert!(errors.is_empty(), "{errors:?}");
                for r in 0..2 {
                    let got = recv_n(&rx[r], &mut bufs, expected[r].len());
                    assert!(got.iter().all(|(a, _)| *a == me));
                    let got: Vec<_> = got.into_iter().map(|(_, d)| d).collect();
                    let ctx = format!("tx {tx_cfg:?} rx {rx_cfg:?} receiver {r} round {round}");
                    assert_eq!(got.len(), expected[r].len(), "{ctx}");
                    assert!(got == expected[r], "{ctx}");
                }
            }
        }
    }
}

/// A pre-built GSO buffer of N equal segments arrives as N datagrams at a plain socket.
#[test]
fn gso_send_arrives_as_datagrams() {
    let tx = BatchSocket::new(bind());
    if LINUX {
        println!("sender caps: {:?}", tx.capabilities());
    }
    let rx = bind();
    rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let data: Vec<u8> = (0..10).flat_map(|i| payload(i, 1000)).collect();
    let n = tx
        .send_batch(&[Transmit {
            dest: rx.local_addr().unwrap(),
            data: &data,
            segment_size: Some(1000),
        }])
        .unwrap();
    assert_eq!(n, 1);
    let mut buf = [0u8; 65536];
    for i in 0..10 {
        let (len, from) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(from, tx.local_addr().unwrap());
        assert_eq!(&buf[..len], &payload(i, 1000)[..]);
    }
}

/// GSO bursts to a GRO receiver arrive coalesced and are split back into the right packets.
#[test]
fn gro_receive_splits() {
    let tx = BatchSocket::new(bind());
    let rx = BatchSocket::new(bind());
    let caps = (tx.capabilities(), rx.capabilities());
    let dest = rx.local_addr().unwrap();
    // A pre-built buffer: 20 segments of 1200 plus a 500-byte tail.
    let mut data: Vec<u8> = (0..20).flat_map(|i| payload(i, 1200)).collect();
    data.extend(payload(20, 500));
    tx.send_batch(&[Transmit {
        dest,
        data: &data,
        segment_size: Some(1200),
    }])
    .unwrap();
    let mut bufs = RecvBuffers::new(8);
    let got = recv_n(&rx, &mut bufs, 21);
    assert_eq!(got.len(), 21);
    for (i, (from, d)) in got.iter().enumerate() {
        assert_eq!(*from, tx.local_addr().unwrap());
        let len = if i == 20 { 500 } else { 1200 };
        assert_eq!(d, &payload(i as u32, len));
    }
    if caps.0.gso && caps.1.gro {
        assert_eq!(bufs.messages(), 1, "expected one coalesced GRO message");
    }

    // Separate transmits of equal size are coalesced by send_batch itself.
    let ps: Vec<_> = (0..10).map(|i| payload(i, 1000)).collect();
    let txs: Vec<_> = ps.iter().map(|p| Transmit::new(dest, p)).collect();
    assert_eq!(tx.send_batch(&txs).unwrap(), 10);
    let got = recv_n(&rx, &mut bufs, 10);
    assert_eq!(got.into_iter().map(|g| g.1).collect::<Vec<_>>(), ps);
    if caps.0.gso && caps.1.gro {
        assert_eq!(bufs.messages(), 1);
    }
}

/// GRO needs full-size slots.
#[test]
fn gro_requires_large_slots() {
    let rx = BatchSocket::new(bind());
    let mut small = RecvBuffers::with_slot_size(4, 2048);
    let r = rx.recv_batch(&mut small, Some(Duration::ZERO));
    if rx.capabilities().gro {
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    } else {
        assert_eq!(r.unwrap(), 0);
    }
}

/// Timeouts: zero polls, a short timeout returns Ok(0), on every path.
#[test]
fn recv_timeouts() {
    for cfg in [Config::KERNEL, NO_GSO, Config::PORTABLE] {
        let rx = sock(cfg);
        let mut bufs = RecvBuffers::new(4);
        assert_eq!(rx.recv_batch(&mut bufs, Some(Duration::ZERO)).unwrap(), 0);
        let t = Instant::now();
        assert_eq!(
            rx.recv_batch(&mut bufs, Some(Duration::from_millis(30)))
                .unwrap(),
            0
        );
        assert!(t.elapsed() >= Duration::from_millis(25));
        // Still works after a poll switched modes.
        let tx = bind();
        tx.send_to(b"hello", rx.local_addr().unwrap()).unwrap();
        assert_eq!(recv_n(&rx, &mut bufs, 1)[0].1, b"hello");
    }
}

/// A failing transmit stops the batch at that index: earlier ones are reported sent, the
/// failing one returns `Err` when it heads the slice, and the rest go out on the next call.
#[test]
fn error_mid_batch_is_reported_not_lost() {
    for cfg in [Config::KERNEL, NO_GSO, Config::PORTABLE] {
        let tx = sock(cfg);
        let rx = sock(cfg);
        let good = rx.local_addr().unwrap();
        let port0: SocketAddr = "127.0.0.1:0".parse().unwrap(); // EINVAL on Linux
        let v6: SocketAddr = "[::1]:9".parse().unwrap(); // EAFNOSUPPORT on an IPv4 socket
        // BSD/macOS allow UDP sendto port 0, so use an IPv6 destination on an IPv4 socket there.
        let bad_first = if cfg!(target_os = "linux") { port0 } else { v6 };
        let ps: Vec<_> = (0..9).map(|i| payload(i, 800)).collect();
        let dests = [good, good, good, bad_first, bad_first, good, v6, good, good];
        let txs: Vec<_> = ps
            .iter()
            .zip(dests)
            .map(|(p, d)| Transmit::new(d, p))
            .collect();
        assert_eq!(tx.send_batch(&txs).unwrap(), 3, "{cfg:?}");
        let err = tx.send_batch(&txs[3..]).unwrap_err();
        if cfg!(target_os = "linux") {
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let errors = send_all(&tx, &txs[3..]);
        let idx: Vec<_> = errors.iter().map(|e| e.0 + 3).collect();
        assert_eq!(idx, [3, 4, 6], "{cfg:?}");
        let want = [0, 1, 2, 5, 7, 8];
        let mut bufs = RecvBuffers::new(16);
        let got = recv_n(&rx, &mut bufs, want.len());
        let got: Vec<_> = got.into_iter().map(|g| g.1).collect();
        let want: Vec<_> = want.iter().map(|&i| ps[i].clone()).collect();
        assert_eq!(got, want, "{cfg:?}");
    }
}

/// Invalid pre-built GSO transmits are rejected with `InvalidInput` at their index.
#[test]
fn invalid_gso_transmit() {
    let tx = BatchSocket::new(bind());
    let rx = bind();
    let dest = rx.local_addr().unwrap();
    let data = vec![0u8; 65 * 100];
    let bad = Transmit {
        dest,
        data: &data,
        segment_size: Some(100), // 65 segments > MAX_GSO_SEGMENTS
    };
    let ok = Transmit::new(dest, b"x");
    assert_eq!(tx.send_batch(&[ok, bad, ok]).unwrap(), 1);
    assert_eq!(
        tx.send_batch(&[bad, ok]).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let zero = Transmit {
        segment_size: Some(0),
        ..ok
    };
    assert!(tx.send_batch(&[zero]).is_err());
}

// --- Benchmark ------------------------------------------------------------------------------

const PKT: usize = 1400;
const BATCH: usize = 64;

struct Stats {
    sent: u64,
    recvd: u64,
    msgs: u64,
    secs: f64,
}

/// Runs a sender for `dur` and a receiver until the sender stopped and the socket is idle.
fn bench(
    dur: Duration,
    send: impl FnOnce(&AtomicBool) -> u64 + Send + 'static,
    recv: impl FnOnce(&AtomicBool) -> (u64, u64, f64) + Send + 'static,
) -> Stats {
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let r = thread::spawn(move || recv(&s2));
    thread::sleep(Duration::from_millis(50));
    let s3 = stop.clone();
    let stop_sender = Arc::new(AtomicBool::new(false));
    let ss = stop_sender.clone();
    let sender = thread::spawn(move || send(&ss));
    thread::sleep(dur);
    stop_sender.store(true, Ordering::Relaxed);
    let sent = sender.join().unwrap();
    s3.store(true, Ordering::Relaxed);
    let (recvd, msgs, secs) = r.join().unwrap();
    Stats {
        sent,
        recvd,
        msgs,
        secs,
    }
}

/// Receive loop shared by the BatchSocket modes: returns (packets, kernel messages, seconds
/// from first to last packet).
fn batch_receiver(rx: BatchSocket) -> impl FnOnce(&AtomicBool) -> (u64, u64, f64) + Send {
    move |stop| {
        let mut bufs = RecvBuffers::new(BATCH);
        let (mut n, mut msgs) = (0u64, 0u64);
        let mut first = None;
        let mut last = Instant::now();
        loop {
            let k = rx
                .recv_batch(&mut bufs, Some(Duration::from_millis(100)))
                .unwrap();
            if k == 0 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            first.get_or_insert_with(Instant::now);
            last = Instant::now();
            n += k as u64;
            msgs += bufs.messages() as u64;
            assert!(bufs.iter().all(|(_, d)| d.len() == PKT));
        }
        let secs = first.map_or(0.0, |f| (last - f).as_secs_f64());
        (n, msgs, secs)
    }
}

fn batch_sender(
    tx: BatchSocket,
    dest: SocketAddr,
) -> impl FnOnce(&AtomicBool) -> u64 + Send + 'static {
    move |stop| {
        let pkts: Vec<Vec<u8>> = (0..BATCH).map(|i| payload(i as u32, PKT)).collect();
        let txs: Vec<_> = pkts.iter().map(|p| Transmit::new(dest, p)).collect();
        let mut sent = 0u64;
        while !stop.load(Ordering::Relaxed) {
            sent += tx.send_batch(&txs).unwrap() as u64;
        }
        sent
    }
}

#[test]
#[ignore = "benchmark: cargo test --release -p kin-std --test batch -- --ignored --nocapture"]
fn bench_loopback() {
    let dur = Duration::from_secs(2);
    let row = |name: &str, s: Stats| {
        let pps = s.recvd as f64 / s.secs.max(1e-9);
        println!(
            "{name:<24} {:>10.0} pkt/s {:>9.1} MB/s  loss {:>5.1}%  pkts/msg {:>5.1}",
            pps,
            pps * PKT as f64 / 1e6,
            100.0 * (1.0 - s.recvd as f64 / s.sent.max(1) as f64),
            s.recvd as f64 / s.msgs.max(1) as f64,
        );
    };
    println!("loopback, {PKT}-byte packets, 1 sender + 1 receiver thread, {dur:?} each");

    // 1. plain std send_to / recv_from.
    let rx = bind();
    rx.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let dest = rx.local_addr().unwrap();
    let tx = bind();
    let s = bench(
        dur,
        move |stop| {
            let p = payload(0, PKT);
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..BATCH {
                    tx.send_to(&p, dest).unwrap();
                }
                n += BATCH as u64;
            }
            n
        },
        move |stop| {
            let mut buf = [0u8; 2048];
            let mut n = 0u64;
            let mut first = None;
            let mut last = Instant::now();
            loop {
                match rx.recv_from(&mut buf) {
                    Ok(_) => {
                        first.get_or_insert_with(Instant::now);
                        last = Instant::now();
                        n += 1;
                    }
                    Err(_) if stop.load(Ordering::Relaxed) => break,
                    Err(_) => {}
                }
            }
            (n, n, first.map_or(0.0, |f| (last - f).as_secs_f64()))
        },
    );
    row("send_to/recv_from", s);

    // 2..4: BatchSocket modes.
    let modes = [
        ("sendmmsg/recvmmsg", NO_GSO, NO_GSO),
        ("GSO -> recvmmsg", Config::KERNEL, NO_GSO),
        ("GSO/GRO", Config::KERNEL, Config::KERNEL),
    ];
    for (name, tcfg, rcfg) in modes {
        let rx = sock(rcfg);
        let tx = sock(tcfg);
        println!(
            "  {name}: tx {:?} rx {:?}",
            tx.capabilities(),
            rx.capabilities()
        );
        let dest = rx.local_addr().unwrap();
        row(name, bench(dur, batch_sender(tx, dest), batch_receiver(rx)));
    }
}
