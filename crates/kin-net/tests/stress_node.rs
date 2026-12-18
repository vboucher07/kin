//! Small stress tests on one or two nodes (docs/stress-tests.md, the `S` entries): hostile
//! input, API misuse, time edges and table limits. They run in both builds (with and without
//! `relay`) as part of the normal tests; `--nocapture` shows their `STRESS` lines.

#![allow(dead_code)]

use std::collections::VecDeque;

use kin_net::announce::build_announce;
use kin_net::identity::{Address, Identity, NameHash};
use kin_net::node::{Dest, Event, IfaceParams, MessageOpts, NodeConfig, SessionId, StdNode};
use kin_net::rng::Rng;
use kin_net::time::Instant;
use kin_net::wire::packet::{PacketType, peek_type};

const APP: &str = "stress.app";

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

type N = StdNode<XorShift>;

/// Two nodes on one link (1 ms each way), node 1 serving `APP`.
struct Pair {
    n: [Box<N>; 2],
    addr: [Address; 2],
    dest: [kin_net::node::DestinationId; 2],
    now: u64,
    q: VecDeque<(u64, usize, Vec<u8>)>,
    ev: [Vec<Event>; 2],
    buf: Vec<u8>,
    /// Every packet that crossed the link.
    seen: Vec<Vec<u8>>,
}

impl Pair {
    fn new(seed: u64, cfg: NodeConfig) -> Pair {
        let mk = |i: u64| {
            let mut n = N::new_std(
                Identity::from_seed(&[i as u8 + 1; 32]),
                XorShift(seed ^ ((i + 1) * 0x9e37)),
                cfg,
            );
            n.set_interface(0, IfaceParams::DEFAULT).unwrap();
            let d = n.add_destination(APP).unwrap();
            (n, d)
        };
        let (a, da) = mk(0);
        let (b, db) = mk(1);
        let addr = [
            a.destination_address(da).unwrap(),
            b.destination_address(db).unwrap(),
        ];
        let mut p = Pair {
            n: [a, b],
            addr,
            dest: [da, db],
            now: 1_000,
            q: VecDeque::new(),
            ev: [vec![], vec![]],
            buf: vec![0; 2048],
            seen: vec![],
        };
        for i in 0..2 {
            p.n[i].announce(Instant(p.now), p.dest[i], b"x").unwrap();
        }
        p.run(200);
        p
    }

    fn flush(&mut self) {
        for i in 0..2 {
            while let Some(t) = self.n[i].poll_transmit(Instant(self.now), &mut self.buf) {
                let d = self.buf[..t.len].to_vec();
                if !matches!(t.dest, Dest::Unicast(p) if usize::from(p) == i) {
                    self.seen.push(d.clone());
                    self.q.push_back((self.now + 1_000, 1 - i, d));
                }
            }
            while let Some(e) = self.n[i].poll_event() {
                self.ev[i].push(e);
            }
        }
    }

    fn step(&mut self) {
        self.flush();
        let mut next = self.q.front().map(|x| x.0);
        for n in &self.n {
            if let Some(t) = n.poll_timeout() {
                next = Some(next.map_or(t.0, |x: u64| x.min(t.0)));
            }
        }
        self.now = next.unwrap_or(self.now + 1_000_000).max(self.now + 1);
        for n in self.n.iter_mut() {
            if n.poll_timeout().is_some_and(|t| t.0 <= self.now) {
                n.handle_timeout(Instant(self.now));
            }
        }
        while self.q.front().is_some_and(|x| x.0 <= self.now) {
            let (_, to, mut d) = self.q.pop_front().unwrap();
            self.n[to].handle_packet(Instant(self.now), 0, (1 - to) as u16, &mut d);
        }
        self.flush();
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms * 1000;
        while self.now < end {
            self.step();
        }
    }

    fn connect(&mut self) -> (SessionId, SessionId) {
        let sa = self.n[0].connect(Instant(self.now), &self.addr[1]).unwrap();
        let mut sb = None;
        let mut ua = false;
        for _ in 0..10_000 {
            self.step();
            for e in std::mem::take(&mut self.ev[0]) {
                ua |= matches!(e, Event::SessionUp(s) if s == sa);
            }
            for e in std::mem::take(&mut self.ev[1]) {
                if let Event::SessionUp(s) = e {
                    sb = Some(s);
                }
            }
            if ua && let Some(b) = sb {
                return (sa, b);
            }
        }
        panic!("no session");
    }

    /// Echo check: `a` sends a datagram, `b` must get it within 1 s.
    fn alive(&mut self, sa: SessionId, sb: SessionId) -> bool {
        if self.n[0].send_datagram(sa, b"ping").is_err() {
            return false;
        }
        let end = self.now + 1_000_000;
        let mut b = [0u8; 64];
        while self.now < end {
            self.step();
            if self.n[1].recv_datagram(sb, &mut b).is_some() {
                return true;
            }
        }
        false
    }
}

fn mutate(r: &mut XorShift, p: &mut Vec<u8>, pool: &[Vec<u8>]) {
    if p.is_empty() {
        p.push(r.next() as u8);
        return;
    }
    match r.below(8) {
        0 => {
            let i = r.below(p.len() as u64) as usize;
            p[i] ^= 1 << r.below(8);
        }
        1 => p.truncate(r.below(p.len() as u64) as usize),
        2 => {
            let i = r.below(p.len() as u64) as usize;
            p[i] = [0, 0xff, 0x7f, 0x80, 1][r.below(5) as usize];
        }
        3 => {
            let o = &pool[r.below(pool.len() as u64) as usize];
            let cut = r.below(p.len().min(o.len()) as u64 + 1) as usize;
            *p = [&p[..cut], &o[cut.min(o.len())..]].concat();
        }
        4 => p.extend((0..r.below(200)).map(|_| r.next() as u8)),
        5 => p[0] = r.next() as u8,
        6 => {
            let n = r.below(p.len() as u64) as usize;
            p.drain(..n);
        }
        _ => {
            let len = r.below(1600) as usize;
            *p = (0..len).map(|_| r.next() as u8).collect();
        }
    }
}

// ------------------------------------------------------------------ S1: hostile input

#[test]
fn s1_fuzz_live_pair() {
    // 300 000 mutated packets into both ends of a live session (and the relay path in the
    // relay build); then the session must still carry data and a new one must connect.
    let mut p = Pair::new(1, NodeConfig::new());
    let (sa, sb) = p.connect();
    let st = p.n[0].open_stream(sa).unwrap();
    p.n[0].stream_write(sa, st, &[5u8; 50_000]).unwrap();
    p.n[0]
        .send_message(sa, &[6u8; 3000], MessageOpts::default())
        .unwrap();
    let _ = p.n[0].request_path(Instant(p.now), &Address([9; 16]));
    p.run(500);
    let pool = p.seen.clone();
    let mut r = XorShift(42);
    let mut out = vec![0u8; 2048];
    for k in 0..300_000u64 {
        let mut d = pool[r.below(pool.len() as u64) as usize].clone();
        for _ in 0..1 + r.below(3) {
            mutate(&mut r, &mut d, &pool);
        }
        let to = (k % 2) as usize;
        let now = Instant(p.now);
        #[cfg(feature = "relay")]
        {
            use kin_net::node::Relayed;
            if let Relayed::No = p.n[to].relay_packet(now, 0, (1 - to) as u16, &d, &mut out) {
                p.n[to].handle_packet(now, 0, (1 - to) as u16, &mut d);
            }
        }
        #[cfg(not(feature = "relay"))]
        p.n[to].handle_packet(now, 0, (1 - to) as u16, &mut d);
        if k % 1000 == 0 {
            p.step();
        }
    }
    let _ = &mut out;
    p.run(100);
    let alive = p.alive(sa, sb);
    let closes: Vec<_> =
        p.ev.iter()
            .flatten()
            .filter(|e| matches!(e, Event::SessionClosed(..)))
            .collect();
    eprintln!(
        "STRESS S1 fuzz live pair: pool {} packets, 300 000 mutated; session alive {alive}; closes {closes:?}; stats {:?} / {:?}",
        pool.len(),
        p.n[0].stats(),
        p.n[1].stats()
    );
    assert!(alive);
    let (_a2, _b2) = p.connect();
}

#[test]
fn s1b_random_bytes_into_fresh_node() {
    // Pure random packets of every length with every type byte, into a node with no state.
    let mut n = N::new_std(
        Identity::from_seed(&[3; 32]),
        XorShift(3),
        NodeConfig::new(),
    );
    n.set_interface(0, IfaceParams::DEFAULT).unwrap();
    n.add_destination(APP).unwrap();
    let mut r = XorShift(99);
    let mut buf = vec![0u8; 2048];
    let mut sent = 0u64;
    for k in 0..1_000_000u64 {
        let len = (r.below(1600)) as usize;
        let mut d: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        if !d.is_empty() {
            d[0] = (k % 256) as u8;
        }
        n.handle_packet(Instant(k), 0, (k % 7) as u16, &mut d);
        if k % 100 == 0 {
            n.handle_timeout(Instant(k));
            while n.poll_transmit(Instant(k), &mut buf).is_some() {
                sent += 1;
            }
            while n.poll_event().is_some() {}
        }
    }
    eprintln!(
        "STRESS S1b 1M random packets into a fresh node: {sent} packets sent back, stats {:?}",
        n.stats()
    );
}

#[test]
fn s1c_handshake_flood() {
    // A stranger floods valid-looking handshake initiations (replayed captures with
    // random ephemeral keys): the node must rate-limit, and a real client must still connect.
    let mut p = Pair::new(2, NodeConfig::new());
    let sa = p.n[0].connect(Instant(p.now), &p.addr[1]).unwrap();
    p.flush();
    let init =
        p.q.iter()
            .find(|x| {
                matches!(peek_type(&x.2), Ok(t) if t.packet_type == PacketType::HandshakeInit)
                    || (x.2.first() == Some(&0x37)
                        && x.2.get(1) == Some(&kin_net::node::KIND_SEALED_HOP))
            })
            .map(|x| x.2.clone());
    let _ = p.n[0].close(sa);
    p.q.clear();
    let Some(init) = init else {
        eprintln!(
            "STRESS S1c: no initiation captured (type byte layout?) seen {:?}",
            p.seen.iter().map(|d| d[0]).collect::<Vec<_>>()
        );
        return;
    };
    let mut r = XorShift(7);
    let t0 = p.now;
    for k in 0..20_000u64 {
        let mut d = init.clone();
        // Overwrite a 32-byte window after the header with random bytes (the ephemeral key).
        let off = 3 + 16 + 4;
        for b in d.iter_mut().skip(off).take(32) {
            *b = r.next() as u8;
        }
        p.n[1].handle_packet(Instant(p.now + k * 50), 0, 0, &mut d);
    }
    p.now += 1_000_000;
    let mut sent = 0;
    while p.n[1].poll_transmit(Instant(p.now), &mut p.buf).is_some() {
        sent += 1;
    }
    p.q.clear();
    let s = p.n[1].stats();
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.connect())).is_ok();
    eprintln!(
        "STRESS S1c handshake flood: 20 000 forged initiations in 1 s → {sent} packets back, rate limited {}, dropped {}; real client connects {ok} ({} ms)",
        s.handshakes_rate_limited,
        s.packets_dropped,
        (p.now - t0) / 1000
    );
    assert!(ok);
}

// ------------------------------------------------------------------ S2: API misuse

#[test]
fn s2_api_misuse() {
    let mut p = Pair::new(3, NodeConfig::new());
    let (sa, sb) = p.connect();
    let mut log = Vec::new();
    macro_rules! t {
        ($name:expr, $e:expr) => {{
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $e));
            log.push(format!(
                "{}: {}",
                $name,
                match r {
                    Ok(v) => format!("{v:?}"),
                    Err(_) => "PANIC".into(),
                }
            ));
        }};
    }
    let n = &mut p.n;
    let now = Instant(p.now);
    let mut buf = [0u8; 4096];
    t!(
        "stream_write unknown stream 999",
        n[0].stream_write(sa, 999, b"x")
    );
    t!(
        "stream_write peer-initiated id 1 not opened",
        n[0].stream_write(sa, 1, b"x")
    );
    t!(
        "stream_read never opened 4",
        n[0].stream_read(sa, 4, &mut buf).map(|r| r.len)
    );
    t!(
        "stream_read u64::MAX",
        n[0].stream_read(sa, u64::MAX, &mut buf).map(|r| r.len)
    );
    t!(
        "stream_write u64::MAX",
        n[0].stream_write(sa, u64::MAX, b"x")
    );
    let st = n[0].open_stream(sa).unwrap();
    t!("write 0 bytes", n[0].stream_write(sa, st, b""));
    t!(
        "read into 0-byte buf",
        n[0].stream_read(sa, st, &mut []).map(|r| r.len)
    );
    t!("finish", n[0].stream_finish(sa, st));
    t!("finish again", n[0].stream_finish(sa, st));
    t!("write after finish", n[0].stream_write(sa, st, b"x"));
    t!("reset after finish", n[0].reset_stream(sa, st, 7));
    t!("reset again", n[0].reset_stream(sa, st, 7));
    t!("stop_sending own send-only?", n[0].stop_sending(sa, st, 1));
    t!("urgency 255", n[0].set_stream_urgency(sa, st, 255, true));
    t!("datagram 0 bytes", n[0].send_datagram(sa, b""));
    t!("datagram 1500 bytes", n[0].send_datagram(sa, &[0u8; 1500]));
    t!("datagram 64 KiB", n[0].send_datagram(sa, &[0u8; 65536]));
    t!(
        "message 0 bytes",
        n[0].send_message(sa, b"", MessageOpts::default())
    );
    t!(
        "message 16 MiB",
        n[0].send_message(sa, &vec![0u8; 16 << 20], MessageOpts::default())
    );
    t!(
        "message urgency 200",
        n[0].send_message(
            sa,
            b"x",
            MessageOpts {
                urgency: 200,
                ..Default::default()
            }
        )
    );
    t!(
        "message deadline in past",
        n[0].send_message(
            sa,
            b"x",
            MessageOpts {
                deadline: Some(Instant(0)),
                ..Default::default()
            }
        )
    );
    t!("refuse unknown message", n[1].refuse_message(sb, 12345));
    t!("read_message unknown", n[1].read_message(sb, 3, &mut buf));
    t!(
        "announce app data 64",
        n[0].announce(now, p.dest[0], &[1u8; 64])
    );
    t!(
        "announce app data 65",
        n[0].announce(now, p.dest[0], &[1u8; 65])
    );
    t!(
        "announce app data 10 KiB",
        n[0].announce(now, p.dest[0], &[1u8; 10_000])
    );
    t!(
        "connect to own address",
        n[0].connect(now, &p.addr[0]).map(|_| ())
    );
    t!(
        "connect to unknown address",
        n[0].connect(now, &Address([7; 16])).map(|_| ())
    );
    t!(
        "connect min rate u64::MAX",
        n[0].connect_min_rate(now, &p.addr[1], u64::MAX).map(|_| ())
    );
    t!(
        "set_interface 15",
        n[0].set_interface(15, IfaceParams::DEFAULT)
    );
    t!(
        "set_interface 16",
        n[0].set_interface(16, IfaceParams::DEFAULT)
    );
    t!(
        "set_interface 255",
        n[0].set_interface(255, IfaceParams::DEFAULT)
    );
    t!("interface(200)", n[0].interface(200).cost);
    t!(
        "set_interface mtu 0",
        n[0].set_interface(
            1,
            IfaceParams {
                mtu: 0,
                ..IfaceParams::DEFAULT
            }
        )
    );
    t!(
        "set_interface mtu 10",
        n[0].set_interface(
            2,
            IfaceParams {
                mtu: 10,
                ..IfaceParams::DEFAULT
            }
        )
    );
    t!(
        "set_interface rate 0",
        n[0].set_interface(
            3,
            IfaceParams {
                rate: 0,
                ..IfaceParams::DEFAULT
            }
        )
    );
    t!(
        "set_interface cost u64::MAX",
        n[0].set_interface(
            4,
            IfaceParams {
                cost: u64::MAX,
                ..IfaceParams::DEFAULT
            }
        )
    );
    t!(
        "handle_packet on iface 200",
        n[0].handle_packet(now, 200, 9, &mut [4u8; 26])
    );
    t!(
        "handle_packet on iface 15 (mtu 10 iface 2)",
        n[0].handle_packet(now, 2, 9, &mut [4u8; 26])
    );
    t!("request_path own", n[0].request_path(now, &p.addr[0]));
    t!(
        "request_path x200",
        (0..200)
            .map(|k| n[0].request_path(now, &Address([k as u8; 16])).is_ok())
            .filter(|x| *x)
            .count()
    );
    let mut added = 0;
    for k in 0..20 {
        if n[0].add_destination(&format!("app.{k}")).is_ok() {
            added += 1;
        }
    }
    log.push(format!("add_destination x20: {added} ok"));
    t!(
        "add_destination same name twice",
        n[0].add_destination(APP).map(|_| ())
    );
    t!(
        "add_destination empty name",
        n[1].add_destination("").map(|_| ())
    );
    t!(
        "add_destination 10 KiB name",
        n[1].add_destination(&"a".repeat(10_000)).map(|_| ())
    );
    t!("remove_destination twice", {
        let _ = n[0].remove_destination(p.dest[0]);
        n[0].remove_destination(p.dest[0])
    });
    t!(
        "destination_address removed",
        n[0].destination_address(p.dest[0])
    );
    t!(
        "announce removed destination",
        n[0].announce(now, p.dest[0], b"")
    );
    t!("close", n[0].close(sa));
    t!("close twice", n[0].close(sa));
    t!(
        "stream_write closed session",
        n[0].stream_write(sa, st, b"x")
    );
    t!("session_info closed", n[0].session_info(sa).is_some());
    t!("recv_datagram closed", n[0].recv_datagram(sa, &mut buf));
    t!(
        "handle id from_raw garbage",
        n[0].close(SessionId::from_raw(0xffff_ffff))
    );
    p.run(2_000);
    t!("peer side after close", p.n[1].session_info(sb).is_some());
    t!(
        "connect after many request_path",
        p.n[0].connect(Instant(p.now), &p.addr[1]).map(|_| ())
    );
    let panics = log.iter().filter(|l| l.ends_with("PANIC")).count();
    eprintln!(
        "STRESS S2 API misuse ({panics} panics):\n  {}",
        log.join("\n  ")
    );
    assert_eq!(panics, 0);
}

#[test]
fn s2b_session_and_stream_limits() {
    let mut p = Pair::new(4, NodeConfig::new());
    let mut ok = 0;
    let mut err = None;
    for _ in 0..100 {
        match p.n[0].connect(Instant(p.now), &p.addr[1]) {
            Ok(_) => ok += 1,
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    let mut ups = Vec::new();
    for _ in 0..6 {
        p.run(5_000);
        ups.push(
            p.ev[0]
                .iter()
                .filter(|e| matches!(e, Event::SessionUp(_)))
                .count(),
        );
    }
    eprintln!("S2b: SessionUp at the client every 5 s: {ups:?}");
    let up0 = p.ev[0]
        .iter()
        .filter(|e| matches!(e, Event::SessionUp(_)))
        .count();
    let up1 = p.ev[1]
        .iter()
        .filter(|e| matches!(e, Event::SessionUp(_)))
        .count();
    let cl = p.ev[0]
        .iter()
        .filter(|e| matches!(e, Event::SessionClosed(..)))
        .count();
    // Streams: open until refused on one session.
    let mut q = Pair::new(5, NodeConfig::new());
    let (sa, _sb) = q.connect();
    let mut streams = 0u64;
    let mut serr = None;
    for _ in 0..100_000 {
        match q.n[0].open_stream(sa) {
            Ok(st) => {
                streams += 1;
                let _ = q.n[0].stream_write(sa, st, b"hello");
            }
            Err(e) => {
                serr = Some(e);
                break;
            }
        }
        if streams.is_multiple_of(100) {
            q.step();
        }
    }
    q.run(2_000);
    let opened_at_peer = q.ev[1]
        .iter()
        .filter(|e| matches!(e, Event::StreamOpened(..)))
        .count();
    let closed =
        q.ev.iter()
            .flatten()
            .filter(|e| matches!(e, Event::SessionClosed(..)))
            .count();
    eprintln!(
        "STRESS S2b limits: {ok} connects ok then {err:?}; up {up0}/{up1}, closed {cl}; streams opened {streams} then {serr:?}, peer saw {opened_at_peer} opened, closes {closed}, events dropped {}",
        q.n[1].stats().events_dropped
    );
}

// ------------------------------------------------------------------ S3: time edges

#[test]
fn s3_time_edges() {
    let mut log = Vec::new();
    for (name, jump) in [
        ("+1 day", 86_400_000_000u64),
        ("+30 days", 2_592_000_000_000),
        ("+2^40 µs", 1 << 40),
        ("near u64::MAX/2", u64::MAX / 2),
    ] {
        let mut p = Pair::new(6, NodeConfig::new());
        let (sa, sb) = p.connect();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            p.now = p.now.saturating_add(jump);
            p.step();
            p.run(100);
            let closed = p.ev[0]
                .iter()
                .any(|e| matches!(e, Event::SessionClosed(..)));
            // After a jump the session is idle-timed-out; reconnect must work.
            for i in 0..2 {
                p.n[i].announce(Instant(p.now), p.dest[i], b"x").unwrap();
            }
            p.run(100);
            let (a2, b2) = p.connect();
            (closed, p.alive(a2, b2))
        }));
        log.push(format!("{name}: {:?}", r.map_err(|_| "PANIC")));
        let _ = (sa, sb);
    }
    // Time going backwards.
    let mut p = Pair::new(7, NodeConfig::new());
    let (sa, sb) = p.connect();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let st = p.n[0].open_stream(sa).unwrap();
        p.n[0].stream_write(sa, st, &[1u8; 100_000]).unwrap();
        p.run(5);
        p.now -= 500_000; // the clock steps back 0.5 s
        p.run(200);
        p.now = 10; // back to boot time
        for i in 0..2 {
            p.n[i].handle_timeout(Instant(p.now));
        }
        p.run(200);
        p.alive(sa, sb)
    }));
    log.push(format!("time backwards: {:?}", r.map_err(|_| "PANIC")));
    let panics = log.iter().filter(|l| l.contains("PANIC")).count();
    eprintln!("STRESS S3 time edges:\n  {}", log.join("\n  "));
    assert_eq!(panics, 0);
}

// ------------------------------------------------------------------ S4: table limits

/// Regular since milestone 3.5 step 5 (B5: entries in use are pinned, and a neighbour holds
/// at most a quarter of the table).
#[test]
fn s4_path_table_flood() {
    // 5000 valid announces from distinct identities: the table stays bounded, existing
    // routes in use keep working, and the latest ones are reachable.
    let mut p = Pair::new(8, NodeConfig::new());
    let (sa, sb) = p.connect();
    let mut pkt = [0u8; 512];
    // A destination heard from another neighbour (peer 7), not in use: the flood comes from
    // peer 0, which is over its share once the table is full, so it may only evict its own.
    let other = Identity::from_seed(&[0x77; 32]);
    let len = build_announce(&other, &NameHash::of("other"), 1, b"", &mut pkt).unwrap();
    p.n[1].handle_packet(Instant(p.now), 0, 7, &mut pkt[..len].to_vec());
    let other_addr = Address::derive(&other.public_key(), &NameHash::of("other"));
    for k in 0..5000u32 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&k.to_le_bytes());
        seed[4] = 0xee;
        let id = Identity::from_seed(&seed);
        let len = build_announce(&id, &NameHash::of("flood"), 1, b"", &mut pkt).unwrap();
        p.n[1].handle_packet(Instant(p.now), 0, 0, &mut pkt[..len].to_vec());
        if k % 50 == 0 {
            p.step();
        }
    }
    p.run(1_000);
    let entries = p.n[1].announces().count();
    let has_other = p.n[1].announces().any(|e| e.address == other_addr);
    let has_a = p.n[1].announces().any(|e| e.address == p.addr[0]);
    let alive = p.alive(sa, sb);
    // A new session in the other direction (needs node 0's entry at node 1).
    let back = p.n[1].connect(Instant(p.now), &p.addr[0]).map(|_| ());
    p.run(500);
    eprintln!(
        "STRESS S4 path flood: 5000 announces → {entries} entries, node 0 still known {has_a}, session alive {alive}, new connect back {back:?}, stats {:?}",
        p.n[1].stats()
    );
    assert!(alive);
    assert!(has_a && back.is_ok());
    assert!(has_other);
}

#[test]
fn s5_announce_edges() {
    let mut p = Pair::new(9, NodeConfig::new());
    let id = Identity::from_seed(&[0x55; 32]);
    let nh = NameHash::of("edge");
    let mut pkt = [0u8; 512];
    let mut heard = |p: &mut Pair, seq: u64, app: &[u8], tweak: &dyn Fn(&mut Vec<u8>)| {
        let len = build_announce(&id, &nh, seq, app, &mut pkt).unwrap_or(0);
        let mut d = pkt[..len].to_vec();
        tweak(&mut d);
        p.ev[1].clear();
        p.n[1].handle_packet(Instant(p.now), 0, 0, &mut d);
        p.flush();
        p.ev[1]
            .iter()
            .any(|e| matches!(e, Event::AnnounceHeard { .. }))
    };
    let mut log = Vec::new();
    log.push(format!("seq 5: {}", heard(&mut p, 5, b"", &|_| {})));
    log.push(format!("seq 5 replay: {}", heard(&mut p, 5, b"", &|_| {})));
    log.push(format!("seq 4 (older): {}", heard(&mut p, 4, b"", &|_| {})));
    log.push(format!(
        "seq u64::MAX: {}",
        heard(&mut p, u64::MAX, b"", &|_| {})
    ));
    log.push(format!(
        "seq 6 after MAX: {}",
        heard(&mut p, 6, b"", &|_| {})
    ));
    log.push(format!(
        "app data 64: {}",
        heard(&mut p, u64::MAX, &[1; 64], &|_| {})
    ));
    for hops in [31u8, 32, 33, 63, 0x80, 0x40] {
        let id2 = Identity::from_seed(&[hops; 32]);
        let len = build_announce(&id2, &nh, 1, b"", &mut pkt).unwrap();
        let mut d = pkt[..len].to_vec();
        // The metric is the last 3 bytes: hops, cost, rate (see wire docs); set hops.
        let n = d.len();
        d[n - 3] = hops;
        p.ev[1].clear();
        p.n[1].handle_packet(Instant(p.now), 0, 0, &mut d);
        p.flush();
        log.push(format!(
            "hops byte {hops:#x}: heard {}",
            p.ev[1]
                .iter()
                .any(|e| matches!(e, Event::AnnounceHeard { .. }))
        ));
    }
    eprintln!("STRESS S5 announce edges:\n  {}", log.join("\n  "));
}
