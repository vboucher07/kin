//! Multi-node simulation: several `Node`s on one simulated broadcast segment (seeded loss and
//! jitter), driven through the public sans-I/O API only. Peer IDs are node indices.

use std::collections::BinaryHeap;

use kin_net::announce::build_announce;
use kin_net::identity::{Address, Identity, NameHash};
use kin_net::node::{
    CloseReason, Dest, Error, Event, IfaceParams, InlineFactory, MessageOpts, Node, NodeConfig,
    SessionId, StdNode,
};
use kin_net::rng::Rng;
use kin_net::stream::{DatagramError, StreamError, reset_code};
use kin_net::time::Instant;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
}

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

const APP: &str = "test.app";

#[derive(PartialEq, Eq)]
struct Pkt {
    at: u64,
    seq: u64,
    from: usize,
    to: usize,
    data: Vec<u8>,
}
impl Ord for Pkt {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (o.at, o.seq).cmp(&(self.at, self.seq))
    }
}
impl PartialOrd for Pkt {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

type TestNode = StdNode<XorShift>;

struct Sim {
    nodes: Vec<Box<TestNode>>,
    addrs: Vec<Address>,
    /// Simulated time, µs.
    now: u64,
    rng: XorShift,
    loss: f64,
    delay_ms: u64,
    heap: BinaryHeap<Pkt>,
    seq: u64,
    events: Vec<Vec<Event>>,
    /// Nodes whose packets (in and out) are all dropped.
    down: Vec<bool>,
    /// Unicasts addressed to peer `.0` are delivered to node `.1` instead.
    redirect: Option<(usize, usize)>,
    /// Node `.0` changed address (roaming): its packets arrive from peer ID `.1`, unicasts to
    /// `.1` reach it, and unicasts to its old ID are lost.
    moved: Option<(usize, u16)>,
    buf: Vec<u8>,
    last_at: Vec<Vec<u64>>,
    /// Reserved hop packets sent (docs/spec/transport.md §7.1).
    reserved_hops: usize,
}

/// A hop packet with a reserved sub-kind (`grease_hop_kind`).
fn is_reserved_hop(data: &[u8]) -> bool {
    let hop = kin_net::wire::packet::TypeByte {
        packet_type: kin_net::wire::packet::PacketType::Control,
        flags: kin_net::wire::packet::CONTROL_HOP,
    }
    .to_byte();
    data.len() >= 3 && data[0] == hop && data[1] % 31 == 27
}

impl Sim {
    fn new(n: usize, loss: f64, seed: u64) -> Sim {
        Sim::with_config(n, loss, seed, NodeConfig::new())
    }

    fn with_config(n: usize, loss: f64, seed: u64, cfg: NodeConfig) -> Sim {
        let mut nodes = Vec::new();
        let mut addrs = Vec::new();
        for i in 0..n {
            let id = Identity::from_seed(&[i as u8 + 1; 32]);
            let mut node = TestNode::new_std(id, XorShift(seed ^ ((i as u64 + 1) * 0x9e37)), cfg);
            let d = node.add_destination(APP).unwrap();
            addrs.push(node.destination_address(d).unwrap());
            node.announce(Instant(0), d, b"hi").unwrap();
            nodes.push(node);
        }
        let mut s = Sim {
            nodes,
            addrs,
            now: 0,
            rng: XorShift(seed),
            loss,
            delay_ms: 2,
            heap: BinaryHeap::new(),
            seq: 0,
            events: vec![Vec::new(); n],
            down: vec![false; n],
            redirect: None,
            moved: None,
            buf: vec![0u8; 2048],
            last_at: vec![vec![0; n]; n],
            reserved_hops: 0,
        };
        s.flush();
        s
    }

    fn send(&mut self, from: usize, to: usize, data: &[u8]) {
        if is_reserved_hop(data) {
            self.reserved_hops += 1;
        }
        if self.down[from] || self.down[to] || self.rng.chance(self.loss) {
            return;
        }
        self.seq += 1;
        // Up to 1 ms of jitter, but per-pair FIFO (reordering is covered by the stream tests).
        let jitter = self.rng.next() % 2;
        let at = (self.now + (self.delay_ms + jitter) * 1000).max(self.last_at[from][to]);
        self.last_at[from][to] = at;
        self.heap.push(Pkt {
            at,
            seq: self.seq,
            from,
            to,
            data: data.to_vec(),
        });
    }

    /// Drains every node's transmits and events.
    fn flush(&mut self) {
        let now = Instant(self.now);
        for i in 0..self.nodes.len() {
            while let Some(t) = self.nodes[i].poll_transmit(now, &mut self.buf) {
                let data = self.buf[..t.len].to_vec();
                match t.dest {
                    Dest::Broadcast => {
                        for j in 0..self.nodes.len() {
                            if j != i {
                                self.send(i, j, &data);
                            }
                        }
                    }
                    Dest::Iface { except } => {
                        for j in 0..self.nodes.len() {
                            if j != i && Some(j as u16) != except {
                                self.send(i, j, &data);
                            }
                        }
                    }
                    Dest::Unicast(p) => {
                        let mut to = usize::from(p);
                        if let Some((a, b)) = self.redirect
                            && a == to
                        {
                            to = b;
                        }
                        match self.moved {
                            Some((m, id)) if p == id => to = m,
                            Some((m, _)) if to == m => continue,
                            _ => {}
                        }
                        if to < self.nodes.len() {
                            self.send(i, to, &data);
                        }
                    }
                }
            }
            while let Some(e) = self.nodes[i].poll_event() {
                self.events[i].push(e);
            }
        }
    }

    /// Advances to the next arrival or timer and processes it.
    fn step(&mut self) {
        let mut next = self.heap.peek().map(|p| p.at);
        for n in &self.nodes {
            if let Some(t) = n.poll_timeout() {
                next = Some(next.map_or(t.0, |x| x.min(t.0)));
            }
        }
        self.now = next.unwrap_or(self.now + 1_000_000).max(self.now + 1);
        let now = Instant(self.now);
        for n in self.nodes.iter_mut() {
            if n.poll_timeout().is_some_and(|t| t <= now) {
                n.handle_timeout(now);
            }
        }
        while self.heap.peek().is_some_and(|p| p.at <= self.now) {
            let mut p = self.heap.pop().unwrap();
            if !self.down[p.to] {
                let from = match self.moved {
                    Some((m, id)) if p.from == m => id,
                    _ => p.from as u16,
                };
                self.nodes[p.to].handle_packet(now, 0, from, &mut p.data);
            }
        }
        self.flush();
    }

    /// Steps (calling `f` after each step) until `f` returns true; panics after `limit_ms`.
    fn run_until(&mut self, limit_ms: u64, mut f: impl FnMut(&mut Sim) -> bool) {
        let end = self.now + limit_ms * 1000;
        while !f(self) {
            assert!(self.now < end, "timed out at {} ms", self.now / 1000);
            self.step();
        }
    }

    fn run_for(&mut self, ms: u64) {
        let end = self.now + ms * 1000;
        while self.now < end {
            self.step();
        }
    }

    fn take_up(&mut self, i: usize) -> Option<SessionId> {
        let k = self.events[i]
            .iter()
            .position(|e| matches!(e, Event::SessionUp(_)))?;
        match self.events[i].remove(k) {
            Event::SessionUp(s) => Some(s),
            _ => None,
        }
    }

    fn closed(&self, i: usize) -> Option<CloseReason> {
        self.events[i].iter().find_map(|e| match e {
            Event::SessionClosed(_, r) => Some(*r),
            _ => None,
        })
    }

    /// Node `a` connects to node `b`; returns both session handles.
    fn connect(&mut self, a: usize, b: usize) -> (SessionId, SessionId) {
        let addr = self.addrs[b];
        let sa = self.nodes[a].connect(Instant(self.now), &addr).unwrap();
        self.flush();
        let mut ua = None;
        let mut ub = None;
        self.run_until(60_000, |s| {
            ua = ua.or_else(|| s.take_up(a));
            ub = ub.or_else(|| s.take_up(b));
            ua.is_some() && ub.is_some()
        });
        assert_eq!(ua, Some(sa));
        (sa, ub.unwrap())
    }
}

fn pattern(i: u64) -> u8 {
    (i.wrapping_mul(0x9e37_79b9) >> 13) as u8 ^ (i as u8)
}

#[test]
fn announces_heard_and_verified() {
    let mut sim = Sim::new(3, 0.0, 1);
    sim.run_for(20);
    for i in 0..3 {
        let heard: Vec<Address> = sim.events[i]
            .iter()
            .filter_map(|e| match e {
                Event::AnnounceHeard {
                    address,
                    name_hash,
                    peer,
                    ..
                } => {
                    assert_eq!(*name_hash, NameHash::of(APP));
                    assert_eq!(sim.addrs[usize::from(*peer)], *address);
                    Some(*address)
                }
                _ => None,
            })
            .collect();
        assert_eq!(heard.len(), 2, "node {i}");
        for (j, a) in sim.addrs.iter().enumerate().take(3) {
            assert_eq!(heard.contains(a), i != j);
        }
        assert_eq!(sim.nodes[i].announces().count(), 2);
    }
    // Re-announcing with a higher sequence refreshes; repeats of old packets don't.
    let d = kin_net::node::DestinationId(0);
    sim.nodes[0].announce(Instant(sim.now), d, b"").unwrap();
    sim.flush();
    sim.run_for(10);
    let n = sim.events[1]
        .iter()
        .filter(|e| matches!(e, Event::AnnounceHeard { .. }))
        .count();
    assert_eq!(n, 3);
}

#[test]
fn announce_sequences_above_2_pow_63_are_ignored() {
    // M3.5 Q9: a u64::MAX sequence would make every later announce look old.
    let mut sim = Sim::new(2, 0.0, 3);
    sim.run_for(10);
    let id = Identity::from_seed(&[0x67; 32]);
    let mut pkt = [0u8; 256];
    let before = sim.nodes[0].announces().count();
    for seq in [u64::MAX, 1 << 63] {
        let len = build_announce(&id, &NameHash::of(APP), seq, b"", &mut pkt).unwrap();
        sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut pkt[..len]);
    }
    assert_eq!(sim.nodes[0].announces().count(), before);
    // An MCU-style sequence (boot 5) is still accepted.
    let len = build_announce(&id, &NameHash::of(APP), 5 << 40, b"", &mut pkt).unwrap();
    sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut pkt[..len]);
    assert_eq!(sim.nodes[0].announces().count(), before + 1);
}

#[test]
fn forged_announce_ignored() {
    let mut sim = Sim::new(2, 0.0, 2);
    sim.run_for(10);
    let mallory = Identity::from_seed(&[0x66; 32]);
    let mut pkt = [0u8; 256];
    let len = build_announce(&mallory, &NameHash::of(APP), 5, b"", &mut pkt).unwrap();
    let before = sim.nodes[0].stats().packets_dropped;
    // Flip one bit in the signature (just before the 3-byte path metric), then in the key.
    for pos in [len - 4, 5] {
        let mut p = pkt;
        p[pos] ^= 1;
        sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut p[..len]);
    }
    // Truncated, and garbage type bytes.
    sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut { pkt }[..len - 1]);
    sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut [0xff, 1, 2, 3]);
    sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut []);
    assert_eq!(sim.nodes[0].stats().packets_dropped, before + 5);
    sim.flush();
    assert!(!sim.events[0].iter().any(
        |e| matches!(e, Event::AnnounceHeard { peer: 1, address, .. } if *address != sim.addrs[1])
    ));
    assert_eq!(sim.nodes[0].announces().count(), 1);
    // The intact one is accepted.
    sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut pkt[..len]);
    assert_eq!(sim.nodes[0].announces().count(), 2);
}

/// Messages through the node API: delivered ones raise `Event::Message` and are read whole;
/// one whose deadline passed before it could be sent raises `Event::MessageDropped`.
#[test]
fn messages_and_drops() {
    let mut sim = Sim::new(2, 0.0, 9);
    sim.run_for(10);
    let (a, b) = sim.connect(0, 1);
    let big: Vec<u8> = (0..50_000u64).map(pattern).collect();
    let now = Instant(sim.now);
    let m1 = sim.nodes[0]
        .send_message(a, &big, MessageOpts::default())
        .unwrap();
    let m2 = sim.nodes[0]
        .send_message(a, b"too late", {
            let mut c = MessageOpts::default();
            c.urgency = 1;
            c.deadline = Some(now);
            c
        })
        .unwrap();
    let m3 = sim.nodes[0]
        .send_message(a, b"urgent", {
            let mut c = MessageOpts::default();
            c.urgency = 0;
            c.deadline = Some(now.add_ms(500));
            c
        })
        .unwrap();
    sim.flush();
    sim.run_until(2000, |s| {
        s.events[1]
            .iter()
            .filter(|e| matches!(e, Event::Message { .. } | Event::MessageDropped { .. }))
            .count()
            == 3
    });
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    for e in std::mem::take(&mut sim.events[1]) {
        match e {
            Event::Message {
                session,
                stream,
                len,
            } => {
                assert_eq!(session, b);
                let n = sim.nodes[1].read_message(b, stream, &mut buf).unwrap();
                assert_eq!(n as u64, len);
                got.push((stream, buf[..n].to_vec()));
            }
            Event::MessageDropped {
                session,
                stream,
                error_code,
            } => {
                assert_eq!((session, stream, error_code), (b, m2, reset_code::EXPIRED));
                got.push((stream, Vec::new()));
            }
            _ => {}
        }
    }
    got.sort();
    assert_eq!(
        got,
        [
            (m1, big.clone()),
            (m2, Vec::new()),
            (m3, b"urgent".to_vec())
        ]
    );
    assert_eq!(
        sim.nodes[1].read_message(b, m1, &mut buf),
        Err(Error::Stream(StreamError::UnknownStream))
    );
    // Ordinary streams take an urgency too.
    let st = sim.nodes[0].open_stream(a).unwrap();
    sim.nodes[0].set_stream_urgency(a, st, 6, false).unwrap();
    assert_eq!(sim.nodes[0].session_stats(a).unwrap().messages_expired, 1);
}

#[test]
fn connect_and_datagram() {
    let mut sim = Sim::new(3, 0.0, 3);
    sim.run_for(10);
    let (a, b) = sim.connect(0, 2);
    let ia = sim.nodes[0].session_info(a).unwrap();
    assert!(ia.initiator && ia.established);
    assert_eq!(ia.address, sim.addrs[2]);
    let ib = sim.nodes[2].session_info(b).unwrap();
    assert!(!ib.initiator);
    assert_eq!(ib.address, sim.addrs[2]);
    assert_eq!(ib.peer, 0);
    assert_eq!(
        ib.peer_static,
        sim.nodes[0].identity().public_key().x25519()
    );
    // Node 1 saw none of it.
    assert!(sim.take_up(1).is_none());

    sim.nodes[0].send_datagram(a, b"hello").unwrap();
    sim.flush();
    sim.run_until(1000, |s| {
        s.events[2]
            .iter()
            .any(|e| matches!(e, Event::Datagram(x) if *x == b))
    });
    let mut buf = [0u8; 64];
    let n = sim.nodes[2].recv_datagram(b, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    assert!(sim.nodes[2].recv_datagram(b, &mut buf).is_none());
    // And back.
    sim.nodes[2].send_datagram(b, b"world").unwrap();
    sim.flush();
    sim.run_until(1000, |s| {
        s.events[0]
            .iter()
            .any(|e| matches!(e, Event::Datagram(x) if *x == a))
    });
    let n = sim.nodes[0].recv_datagram(a, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"world");

    sim.nodes[0].close(a).unwrap();
    sim.flush();
    sim.run_until(1000, |s| s.closed(0).is_some() && s.closed(2).is_some());
    assert_eq!(sim.closed(0), Some(CloseReason::Local(0)));
    assert_eq!(sim.closed(2), Some(CloseReason::Remote(0)));
    assert!(sim.nodes[0].session_info(a).is_none());
}

/// A datagram travels in one packet, so a small path MTU (LoRa: 251) bounds it: one that
/// can't fit is refused with `TooLarge` rather than queued forever.
#[test]
fn datagram_bounded_by_path_mtu() {
    let mut sim = Sim::new(3, 0.0, 3);
    sim.nodes[2]
        .set_interface(0, {
            let mut c = IfaceParams::DEFAULT;
            c.mtu = 251;
            c
        })
        .unwrap();
    sim.run_for(10);
    let (a, b) = sim.connect(0, 2);
    for (n, id) in [(0, a), (2, b)] {
        let max = sim.nodes[n].max_datagram_len(id).unwrap();
        assert!((180..251).contains(&max), "node {n}: {max}");
        let big = vec![7u8; max + 1];
        assert!(matches!(
            sim.nodes[n].send_datagram(id, &big),
            Err(Error::Datagram(DatagramError::TooLarge))
        ));
    }
    let max = sim.nodes[2].max_datagram_len(b).unwrap();
    sim.nodes[2].send_datagram(b, &vec![7u8; max]).unwrap();
    sim.flush();
    sim.run_until(1000, |s| {
        s.events[0]
            .iter()
            .any(|e| matches!(e, Event::Datagram(x) if *x == a))
    });
    let mut buf = [0u8; 512];
    assert_eq!(sim.nodes[0].recv_datagram(a, &mut buf), Some(max));
}

fn transfer(loss: f64, seed: u64) {
    const TOTAL: u64 = 1 << 20;
    let mut sim = Sim::new(2, loss, seed);
    sim.run_for(10);
    // Make sure both announces got through despite loss.
    while sim.nodes[0].announces().count() == 0 {
        sim.nodes[1]
            .announce(Instant(sim.now), kin_net::node::DestinationId(0), b"")
            .unwrap();
        sim.flush();
        sim.run_for(10);
    }
    let (a, b) = sim.connect(0, 1);
    let sid = sim.nodes[0].open_stream(a).unwrap();
    let mut written = 0u64;
    let mut finished = false;
    let mut received = 0u64;
    let mut b_stream = None;
    let mut b_fin = false;
    let mut a_done = false;
    let mut chunk = vec![0u8; 64 * 1024];
    let start = sim.now;
    sim.run_until(120_000, |s| {
        // Sender.
        while written < TOTAL {
            let n = ((TOTAL - written) as usize).min(chunk.len());
            for (k, c) in chunk[..n].iter_mut().enumerate() {
                *c = pattern(written + k as u64);
            }
            let w = s.nodes[0].stream_write(a, sid, &chunk[..n]).unwrap();
            written += w as u64;
            if w < n {
                break;
            }
        }
        if written == TOTAL && !finished {
            s.nodes[0].stream_finish(a, sid).unwrap();
            finished = true;
        }
        // Receiver.
        for e in std::mem::take(&mut s.events[1]) {
            if let Event::StreamOpened(x, st) = e {
                assert_eq!(x, b);
                assert_eq!(st, sid);
                b_stream = Some(st);
            }
        }
        if let Some(st) = b_stream
            && !b_fin
        {
            loop {
                let r = s.nodes[1].stream_read(b, st, &mut chunk).unwrap();
                for (k, &c) in chunk[..r.len].iter().enumerate() {
                    assert_eq!(
                        c,
                        pattern(received + k as u64),
                        "byte {}",
                        received + k as u64
                    );
                }
                received += r.len as u64;
                if r.fin {
                    b_fin = true;
                    s.nodes[1].stream_finish(b, st).unwrap();
                }
                if r.len == 0 || r.fin {
                    break;
                }
            }
        }
        // Sender waits for the receiver's FIN (application-level "got it all").
        if finished && !a_done {
            let r = s.nodes[0].stream_read(a, sid, &mut chunk).unwrap();
            if r.fin {
                a_done = true;
            }
        }
        s.flush();
        a_done
    });
    assert_eq!(received, TOTAL);
    let st = sim.nodes[0].session_stats(a).unwrap();
    println!(
        "loss {loss}: 1 MiB in {} simulated ms, {} packets, {} lost, {} retransmitted bytes",
        (sim.now - start) / 1000,
        st.packets_sent,
        st.packets_lost,
        st.bytes_retransmitted
    );
    if loss > 0.0 {
        assert!(st.packets_lost > 0);
    } else {
        assert_eq!(st.packets_lost, 0);
    }
}

#[test]
fn stream_transfer_lossless() {
    transfer(0.0, 4);
}

#[test]
fn stream_transfer_5_percent_loss() {
    transfer(0.05, 5);
    transfer(0.05, 6);
}

#[test]
fn keepalive_then_idle_timeout() {
    let mut sim = Sim::new(2, 0.0, 7);
    sim.run_for(10);
    let (a, _b) = sim.connect(0, 1);
    // Idle but connected: keepalives hold the session for minutes.
    sim.run_for(180_000);
    assert_eq!(sim.closed(0), None);
    assert_eq!(sim.closed(1), None);
    assert!(sim.nodes[0].session_stats(a).unwrap().packets_sent >= 180 / 15);
    // Node 1 disappears: the next keepalive goes unanswered, so the path is declared lost
    // (`path_lost_ms` after the last packet heard and 4 probe timeouts), well before the
    // idle timeout.
    sim.down[1] = true;
    let t0 = sim.now;
    sim.run_until(120_000, |s| s.closed(0).is_some());
    assert_eq!(sim.closed(0), Some(CloseReason::PathLost));
    let took = (sim.now - t0) / 1000;
    assert!((1_000..=20_000).contains(&took), "closed after {took} ms");
}

#[test]
fn idle_timeout_without_path_loss_detection() {
    let mut cfg = NodeConfig::new();
    cfg.path_lost_ms = 0;
    let mut sim = Sim::with_config(2, 0.0, 7, cfg);
    sim.run_for(10);
    let (_a, _b) = sim.connect(0, 1);
    sim.run_for(30_000);
    sim.down[1] = true;
    let t0 = sim.now;
    sim.run_until(120_000, |s| s.closed(0).is_some());
    assert_eq!(sim.closed(0), Some(CloseReason::IdleTimeout));
    let took = (sim.now - t0) / 1000;
    assert!(
        (45_000..=61_000).contains(&took),
        "idle close after {took} ms"
    );
}

#[test]
fn handshake_for_unknown_destination_ignored() {
    let mut sim = Sim::new(3, 0.0, 8);
    sim.run_for(10);
    // Node 0 tries to reach node 2, but its packets land at node 1, which doesn't host that
    // destination.
    sim.redirect = Some((2, 1));
    sim.down[2] = true;
    let dropped = sim.nodes[1].stats().packets_dropped;
    let a = sim.nodes[0]
        .connect(Instant(sim.now), &sim.addrs[2])
        .unwrap();
    sim.flush();
    sim.run_until(60_000, |s| s.closed(0).is_some());
    assert_eq!(
        sim.events[0].last(),
        Some(&Event::SessionClosed(a, CloseReason::HandshakeTimeout))
    );
    assert!(sim.take_up(1).is_none());
    assert_eq!(sim.nodes[1].stats().packets_dropped, dropped + 5);
    // Unknown address: nothing to connect to.
    assert!(
        sim.nodes[0]
            .connect(Instant(sim.now), &Address([9; 16]))
            .is_err()
    );
}

#[test]
fn handshakes_rate_limited_per_peer() {
    let mut sim = Sim::new(2, 0.0, 9);
    sim.run_for(10);
    for _ in 0..10 {
        sim.nodes[0]
            .connect(Instant(sim.now), &sim.addrs[1])
            .unwrap();
    }
    sim.flush();
    // 1 RTT for the coalesced on-demand KEM fetch + 1 RTT for the burst of 10 PQ initiations.
    sim.run_for(12);
    // The burst (4) is accepted, the rest are refused until tokens refill.
    assert_eq!(sim.nodes[1].stats().handshakes_rate_limited, 6);
    let ups = sim.events[1]
        .iter()
        .filter(|e| matches!(e, Event::SessionUp(_)))
        .count();
    assert_eq!(ups, 4);
    // Retransmissions get through later.
    sim.run_for(20_000);
    let ups = sim.events[0]
        .iter()
        .filter(|e| matches!(e, Event::SessionUp(_)))
        .count();
    assert_eq!(ups, 10);
}

/// The MCU configuration (inline buffers, 1-byte link IDs, 64-packet replay window) talks to
/// the PC one.
#[test]
fn mcu_node_interoperates() {
    type Mcu = Node<InlineFactory<1024, 2, 16, 8>, XorShift, 1, 2, 1, 4>;
    let mut cfg = NodeConfig::new();
    cfg.link_id_len = 1;
    let mut mcu = Box::new(Mcu::new(
        Identity::from_seed(&[0x55; 32]),
        XorShift(77),
        InlineFactory,
        cfg,
    ));
    let d = mcu.add_destination("sensor").unwrap();
    mcu.announce(Instant(0), d, b"").unwrap();
    let mut pc = TestNode::new_std(
        Identity::from_seed(&[0x56; 32]),
        XorShift(78),
        NodeConfig::new(),
    );
    let mut buf = vec![0u8; 2048];
    let mut now = 0;
    let mut pc_events = Vec::new();
    let mut mcu_events = Vec::new();
    let mut pump =
        |mcu: &mut Mcu, pc: &mut TestNode, now: u64, pe: &mut Vec<Event>, me: &mut Vec<Event>| {
            let t = Instant::from_ms(now);
            for _ in 0..1000 {
                let mut any = false;
                while let Some(x) = mcu.poll_transmit(t, &mut buf) {
                    pc.handle_packet(t, 0, 0, &mut buf[..x.len]);
                    any = true;
                }
                while let Some(x) = pc.poll_transmit(t, &mut buf) {
                    mcu.handle_packet(t, 0, 0, &mut buf[..x.len]);
                    any = true;
                }
                pe.extend(std::iter::from_fn(|| pc.poll_event()));
                me.extend(std::iter::from_fn(|| mcu.poll_event()));
                if !any {
                    break;
                }
            }
        };
    pump(&mut mcu, &mut pc, now, &mut pc_events, &mut mcu_events);
    let addr = mcu.destination_address(d).unwrap();
    let s = pc.connect(Instant::from_ms(now), &addr).unwrap();
    pump(&mut mcu, &mut pc, now, &mut pc_events, &mut mcu_events);
    assert!(pc_events.contains(&Event::SessionUp(s)));
    let m = mcu_events
        .iter()
        .find_map(|e| match e {
            Event::SessionUp(x) => Some(*x),
            _ => None,
        })
        .unwrap();
    // 10 KB from the PC through the MCU's 1 KB window.
    let st = pc.open_stream(s).unwrap();
    let data: Vec<u8> = (0..10_000u64).map(pattern).collect();
    let (mut w, mut got) = (0, Vec::new());
    let mut rbuf = [0u8; 300];
    let mut mst = None;
    while got.len() < data.len() {
        now += 5;
        if w < data.len() {
            w += pc.stream_write(s, st, &data[w..]).unwrap();
        }
        pc.handle_timeout(Instant::from_ms(now));
        mcu.handle_timeout(Instant::from_ms(now));
        pump(&mut mcu, &mut pc, now, &mut pc_events, &mut mcu_events);
        for e in mcu_events.drain(..) {
            if let Event::StreamOpened(_, x) = e {
                mst = Some(x);
            }
        }
        if let Some(x) = mst {
            loop {
                let r = mcu.stream_read(m, x, &mut rbuf).unwrap();
                got.extend_from_slice(&rbuf[..r.len]);
                if r.len == 0 {
                    break;
                }
            }
        }
        assert!(now < 60_000);
    }
    assert_eq!(got, data);
}

/// With `link_id_shard = (count, index)` every link ID the node picks, as seen in the first
/// byte after the type byte of handshake responses and data packets addressed to it, is
/// `index` modulo `count`.
#[test]
fn link_ids_follow_shard() {
    /// Pumps packets both ways at `now`; checks every packet towards `a` that carries a link
    /// ID (data, handshake response) and returns how many.
    fn pump(a: &mut TestNode, b: &mut TestNode, now: Instant, shard: (u8, u8)) -> usize {
        let mut buf = vec![0u8; 2048];
        let mut seen = 0;
        for _ in 0..8 {
            while let Some(t) = a.poll_transmit(now, &mut buf) {
                b.handle_packet(now, 0, 0, &mut buf[..t.len]);
            }
            while let Some(t) = b.poll_transmit(now, &mut buf) {
                let ty = (buf[0] >> 3) & 7;
                if ty == 0 || ty == 2 {
                    assert_eq!(buf[1] % shard.0, shard.1, "packet type {ty}");
                    seen += 1;
                }
                a.handle_packet(now, 0, 0, &mut buf[..t.len]);
            }
        }
        seen
    }
    for shard in [(3u8, 2u8), (4, 0), (7, 6), (128, 127)] {
        let mut cfg = NodeConfig::new();
        cfg.link_id_shard = shard;
        let mut a = TestNode::new_std(Identity::from_seed(&[1; 32]), XorShift(11), cfg);
        let mut b = TestNode::new_std(
            Identity::from_seed(&[2; 32]),
            XorShift(22),
            NodeConfig::new(),
        );
        let da = a.add_destination(APP).unwrap();
        let db = b.add_destination(APP).unwrap();
        let addr_a = a.destination_address(da).unwrap();
        let addr_b = b.destination_address(db).unwrap();
        a.announce(Instant(0), da, b"").unwrap();
        b.announce(Instant(0), db, b"").unwrap();
        let mut seen = pump(&mut a, &mut b, Instant(0), shard);
        for i in 0..20u64 {
            // Seconds apart, so the handshake rate limiter never kicks in.
            let now = Instant::from_ms(1000 * (i + 1));
            if i % 2 == 0 {
                a.connect(now, &addr_b).unwrap();
            } else {
                b.connect(now, &addr_a).unwrap();
            }
            seen += pump(&mut a, &mut b, now, shard);
            // A datagram from `b` on every session it has: a data packet towards `a`.
            let mut ups = Vec::new();
            while let Some(e) = b.poll_event() {
                if let Event::SessionUp(s) = e {
                    ups.push(s);
                }
            }
            for s in ups {
                b.send_datagram(s, b"x").unwrap();
            }
            seen += pump(&mut a, &mut b, now, shard);
            while a.poll_event().is_some() {}
        }
        // 10 handshake responses plus 20 datagram packets at least.
        assert!(seen >= 30, "only {seen} packets checked");
    }
}

/// The peer vanishes (no CLOSE) while it was streaming deadline messages to us and we were
/// only sending datagrams (or nothing): the idle timeout must still close the session.
#[test]
fn idle_timeout_after_peer_vanishes_mid_stream() {
    // Node 0 receives; it initiated the session or accepted it.
    for (probes, initiator, seed) in [(true, false, 11), (false, true, 12)] {
        // Path repair off: this pins how fast the loss is noticed; with it
        // on, the session waits `repair_ms` more before closing.
        let mut cfg = NodeConfig::new();
        cfg.repair_ms = 0;
        let mut sim = Sim::with_config(2, 0.0, seed, cfg);
        sim.delay_ms = 25;
        sim.run_for(10);
        let (a, b) = if initiator {
            sim.connect(0, 1)
        } else {
            let (b, a) = sim.connect(1, 0);
            (a, b)
        };
        let frame = vec![0x47u8; 30_000];
        let mut buf = vec![0u8; 64 * 1024];
        let mut tick = 0u64;
        let step = |sim: &mut Sim, tick: &mut u64, sending: bool, buf: &mut Vec<u8>| {
            // Every ~16.7 ms node 1 sends a frame; every 100 ms node 0 a probe datagram.
            let t = sim.now / 16_667;
            if t != *tick {
                *tick = t;
                if sending {
                    let now = Instant(sim.now);
                    let _ = sim.nodes[1].send_message(b, &frame, {
                        let mut c = MessageOpts::default();
                        c.urgency = 2;
                        c.deadline = Some(now.add_ms(200));
                        c
                    });
                }
                if probes && t.is_multiple_of(6) {
                    let _ = sim.nodes[0].send_datagram(a, b"T12345678");
                }
                sim.flush();
            }
            for e in std::mem::take(&mut sim.events[0]) {
                match e {
                    Event::Message { stream, .. } => {
                        let _ = sim.nodes[0].read_message(a, stream, buf);
                    }
                    Event::Datagram(_) => while sim.nodes[0].recv_datagram(a, buf).is_some() {},
                    Event::SessionClosed(..) => sim.events[0].push(e),
                    _ => {}
                }
            }
            sim.step();
        };
        let end = sim.now + 5_000_000;
        while sim.now < end {
            step(&mut sim, &mut tick, true, &mut buf);
        }
        sim.down[1] = true;
        let t0 = sim.now;
        while sim.closed(0).is_none() {
            assert!(
                sim.now - t0 < 200_000_000,
                "probes {probes}: still open after 200 s"
            );
            step(&mut sim, &mut tick, false, &mut buf);
        }
        // The receiver probes the silence, so the path is declared lost long before the
        // idle timeout.
        let took = (sim.now - t0) / 1000;
        assert_eq!(sim.closed(0), Some(CloseReason::PathLost));
        assert!(took <= 3_000, "probes {probes}: closed after {took} ms");
    }
}

/// M3 wire: the initiation carries the requested minimum rate and our link ID as the reverse
/// label, and a relay's refusal (label = that link ID) ends the pending handshake at once.
#[test]
fn min_rate_sent_and_path_refused_closes_the_handshake() {
    use kin_net::wire::packet::{HandshakeInit, PathRefused, RefuseReason};
    use kin_net::wire::rate;
    let mut cfg = NodeConfig::new();
    cfg.pq_auth = false;
    let mut sim = Sim::with_config(2, 0.0, 12, cfg);
    sim.run_for(10);
    #[cfg(feature = "pq")]
    {
        let addr = sim.addrs[1];
        assert!(sim.nodes[0].request_kem(Instant(sim.now), &addr));
        sim.flush();
        sim.run_for(20);
    }
    let now = Instant(sim.now);
    let a = sim.nodes[0]
        .connect_min_rate(now, &sim.addrs[1], 5_000_000)
        .unwrap();
    let mut buf = [0u8; 2048];
    let t = sim.nodes[0].poll_transmit(now, &mut buf).unwrap();
    // Initiation is hop-sealed to node 1's X25519 key on the wire; unseal it with
    // node 1's secret to inspect the inner HandshakeInit fields.
    let mut plain = [0u8; 2048];
    let r_sk = Identity::from_seed(&[2u8; 32]).x25519_secret();
    let r_pk = kin_crypto::x25519::x25519_base(&r_sk);
    let n = kin_net::node::unseal_hop(&r_sk, &r_pk, &buf[..t.len], &mut plain)
        .expect("hop-sealed initiation");
    let init = HandshakeInit::parse(&plain[..n]).unwrap();
    assert_eq!(init.hops, 0);
    assert_eq!(init.min_rate, rate::encode_ceil(5_000_000));
    assert!(rate::decode(init.min_rate) >= 5_000_000);
    assert_eq!(init.destination, &sim.addrs[1].0);
    let label = init.reverse_label.to_vec();
    assert_eq!(label.len(), NodeConfig::new().link_id_len);

    let mut refusal = [0u8; 16];
    // A refusal for someone else's label is dropped and changes nothing.
    let mut other = label.clone();
    other[label.len() - 1] ^= 1;
    let n = PathRefused {
        label: &other,
        reason: RefuseReason::Busy,
    }
    .write(&mut refusal)
    .unwrap();
    let dropped = sim.nodes[0].stats().packets_dropped;
    sim.nodes[0].handle_packet(now, 0, 1, &mut refusal[..n]);
    assert_eq!(sim.nodes[0].stats().packets_dropped, dropped + 1);
    sim.flush();
    assert!(sim.closed(0).is_none());
    // Ours closes the session with the reason.
    let n = PathRefused {
        label: &label,
        reason: RefuseReason::MinRate,
    }
    .write(&mut refusal)
    .unwrap();
    sim.nodes[0].handle_packet(now, 0, 1, &mut refusal[..n]);
    sim.flush();
    assert_eq!(
        sim.events[0].last(),
        Some(&Event::SessionClosed(
            a,
            CloseReason::PathRefused(RefuseReason::MinRate)
        ))
    );
    // A plain connect asks for any rate, and still comes up end to end.
    let mut sim = Sim::new(2, 0.0, 13);
    sim.run_for(10);
    sim.connect(0, 1);
}

#[test]
fn removed_destination_refuses_sessions_and_stops_announcing() {
    let mut sim = Sim::new(2, 0.0, 21);
    sim.run_for(10);
    let d = kin_net::node::DestinationId(0);
    sim.nodes[1].remove_destination(d).unwrap();
    assert!(sim.nodes[1].remove_destination(d).is_err());
    assert!(sim.nodes[1].destination_address(d).is_none());
    assert!(sim.nodes[1].announce(Instant(sim.now), d, b"").is_err());
    // Node 0 still knows the address, but node 1 no longer answers for it.
    let a = sim.nodes[0]
        .connect(Instant(sim.now), &sim.addrs[1])
        .unwrap();
    sim.flush();
    sim.run_until(60_000, |s| s.closed(0).is_some());
    assert_eq!(
        sim.events[0].last(),
        Some(&Event::SessionClosed(a, CloseReason::HandshakeTimeout))
    );
    assert!(sim.take_up(1).is_none());
    // The failed handshake marked the route broken: no new attempt until an announce.
    assert_eq!(
        sim.nodes[0].connect(Instant(sim.now), &sim.addrs[1]),
        Err(kin_net::node::Error::UnknownDestination)
    );
    // Added again and announced: back in business (same address, a free ID).
    let d2 = sim.nodes[1].add_destination(APP).unwrap();
    assert_eq!(sim.nodes[1].destination_address(d2), Some(sim.addrs[1]));
    sim.nodes[1].announce(Instant(sim.now), d2, b"").unwrap();
    sim.flush();
    sim.run_for(100);
    sim.connect(0, 1);
}

/// A destination answers a path request for itself by broadcast and also straight to the peer
/// that asked, which a broadcast may not reach (a UDP client that only knows the node).
#[test]
fn own_path_request_answered_to_the_requester() {
    use kin_net::node::Dest;
    use kin_net::wire::packet::{Announce, PathRequest};
    let mut sim = Sim::new(2, 0.0, 22);
    sim.run_for(10);
    let now = Instant(sim.now + 2_000);
    let mut req = [0u8; 64];
    let n = PathRequest {
        hops: 0,
        destination: &sim.addrs[1].0,
        request_id: &[7; kin_net::wire::packet::REQUEST_ID_LEN],
    }
    .write(&mut req)
    .unwrap();
    sim.nodes[1].handle_packet(now, 0, 9, &mut req[..n]);
    let mut buf = [0u8; 2048];
    let mut dests = Vec::new();
    while let Some(t) = sim.nodes[1].poll_transmit(now, &mut buf) {
        if Announce::parse(&buf[..t.len]).is_ok() {
            dests.push(t.dest);
        }
    }
    assert_eq!(dests, [Dest::Broadcast, Dest::Unicast(9)]);
}

/// The peer's address changes mid-transfer (a laptop leaving the LAN). The
/// session moves to the new address after one probe round trip, on the same session, and
/// sends nothing more there than 3× what came from it before that.
#[test]
fn peer_address_change_moves_the_session() {
    for mover in [0usize, 1] {
        let mut sim = Sim::new(2, 0.0, 60 + mover as u64);
        sim.run_for(10);
        let (a, b) = sim.connect(0, 1);
        let sid = sim.nodes[0].open_stream(a).unwrap();
        let chunk = vec![5u8; 16 * 1024];
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        let mut pump = |sim: &mut Sim, got: &mut usize| {
            let _ = sim.nodes[0].stream_write(a, sid, &chunk);
            while let Ok(r) = sim.nodes[1].stream_read(b, sid, &mut buf) {
                if r.len == 0 {
                    break;
                }
                *got += r.len;
            }
            sim.events[1].clear();
            sim.flush();
        };
        sim.run_until(1_000, |sim| {
            pump(sim, &mut got);
            got > 256 << 10
        });
        sim.moved = Some((mover, 77));
        let before = got;
        let t0 = sim.now;
        let other = 1 - mover;
        sim.run_until(5_000, |sim| {
            pump(sim, &mut got);
            sim.nodes[other].stats().paths_validated == 1
        });
        let took = (sim.now - t0) / 1000;
        sim.run_until(5_000, |sim| {
            pump(sim, &mut got);
            got > before + (1 << 20)
        });
        let s = if other == 0 { a } else { b };
        let info = sim.nodes[other].session_info(s).unwrap();
        eprintln!("mover {mover}: moved after {took} ms");
        assert_eq!(usize::from(info.peer), 77);
        assert!(took < 1_000, "{took} ms");
        assert!(sim.closed(0).is_none() && sim.closed(1).is_none());
    }
}

/// Q3: someone re-sending the peer's packets from another address doesn't move the session:
/// the probes there go unanswered, the session stays, and at most 3× what was injected is
/// sent there.
#[test]
fn copied_packets_from_another_address_do_not_move_the_session() {
    let mut sim = Sim::new(3, 0.0, 70);
    sim.run_for(10);
    let (a, b) = sim.connect(0, 1);
    sim.run_for(100);
    // Node 2 re-sends one of 0's packets to 1, as itself. It's a duplicate (the packet number
    // was seen): dropped before any path logic. A fresh packet number needs the key.
    sim.nodes[0].send_datagram(a, b"hello").unwrap();
    let now = Instant(sim.now);
    let mut out = vec![0u8; 2048];
    let t = sim.nodes[0].poll_transmit(now, &mut out).unwrap();
    let pkt = out[..t.len].to_vec();
    sim.send(0, 1, &pkt);
    sim.run_for(50);
    sim.send(2, 1, &pkt);
    sim.run_for(50);
    assert_eq!(sim.nodes[1].stats().path_candidates, 0);
    // Delivered from 2 first instead (the real one never arrives): a candidate, probed, never
    // validated; the session keeps its path.
    sim.nodes[0].send_datagram(a, b"hello").unwrap();
    let t = sim.nodes[0]
        .poll_transmit(Instant(sim.now), &mut out)
        .unwrap();
    let pkt = out[..t.len].to_vec();
    sim.down[2] = true; // probes to 2 go nowhere
    sim.nodes[1].handle_packet(Instant(sim.now), 0, 2, &mut pkt.clone());
    sim.flush();
    sim.down[2] = false;
    sim.run_for(6_000);
    let st = sim.nodes[1].stats();
    assert_eq!((st.path_candidates, st.paths_validated), (1, 0));
    assert_eq!(usize::from(sim.nodes[1].session_info(b).unwrap().peer), 0);
    assert!(sim.closed(0).is_none() && sim.closed(1).is_none());
}

/// An endpoint (any build) learns its area from a boundary's `kin.area` announce and fills the
/// area ID into its global announces; a bad certificate
/// teaches it nothing.
#[test]
fn endpoint_learns_its_area_for_global_announces() {
    use kin_net::announce::build_announce_area;
    use kin_net::area::{AREA_APP_NAME, AreaCert, AreaInfo, MAX_AREA_APP};
    use kin_net::wire::packet::Announce;

    let mut cfg = NodeConfig::new();
    cfg.global = true;
    let mut n = TestNode::new_std(Identity::from_seed(&[0x31; 32]), XorShift(9), cfg);
    let d = n.add_destination(APP).unwrap();
    let local = n.add_destination("test.local").unwrap();
    n.set_destination_global(local, false).unwrap();
    let mut buf = vec![0u8; 2048];
    let mut announced = |n: &mut TestNode, now: u64| {
        let mut out = Vec::new();
        while let Some(t) = n.poll_transmit(Instant(now), &mut buf) {
            if let Ok(a) = Announce::parse(&buf[..t.len]) {
                out.push((*a.name_hash, a.area.copied()));
            }
        }
        out
    };
    n.announce(Instant(1), d, b"").unwrap();
    n.announce(Instant(1), local, b"").unwrap();
    // No area yet: both go out local.
    assert!(announced(&mut n, 1).iter().all(|(_, a)| a.is_none()));

    let area_key = Identity::from_seed(&[0xa0; 32]);
    let boundary = Identity::from_seed(&[0xb0; 32]);
    let rtr_area = |cert: &AreaCert, seq: u64| {
        let mut app = [0u8; MAX_AREA_APP];
        let k = AreaInfo {
            cert: *cert,
            flags: 0,
            grant: None,
            pq_hash: None,
            hint: &[],
        }
        .write(&mut app)
        .unwrap();
        let mut pkt = vec![0u8; 400];
        let len = build_announce_area(
            &boundary,
            &NameHash::of(AREA_APP_NAME),
            seq,
            Some(&cert.area_id().0),
            &app[..k],
            &mut pkt,
        )
        .unwrap();
        pkt.truncate(len);
        pkt
    };
    // Signed by another key than the area's: rejected by relay builds (an endpoint build
    // takes the boundary-signed area ID without checking the certificate; relays never pass
    // such an announce on).
    let mut forged = AreaCert::issue(&area_key, &boundary.public_key(), u32::MAX);
    forged.area_key = Identity::from_seed(&[0xa1; 32]).public_key();
    let rejected = u64::from(cfg!(feature = "relay"));
    if cfg!(feature = "relay") {
        n.handle_packet(Instant(2), 0, 1, &mut rtr_area(&forged, 1));
        assert_eq!((n.area(), n.stats().area_rejected), (None, 1));
    }
    // A local announce under the kin.area name is rejected by every build.
    let mut pkt = vec![0u8; 400];
    let len = kin_net::announce::build_announce(
        &boundary,
        &NameHash::of(AREA_APP_NAME),
        1,
        b"",
        &mut pkt,
    )
    .unwrap();
    n.handle_packet(Instant(2), 0, 1, &mut pkt[..len]);
    assert_eq!((n.area(), n.stats().area_rejected), (None, rejected + 1));

    let cert = AreaCert::issue(&area_key, &boundary.public_key(), u32::MAX);
    n.handle_packet(Instant(3), 0, 1, &mut rtr_area(&cert, 2));
    assert_eq!(n.area(), Some(cert.area_id()));
    // The global destination is announced again, now with the area; the local one isn't.
    let out = announced(&mut n, 3);
    assert_eq!(out, vec![(NameHash::of(APP).0, Some(cert.area_id().0))]);
    // Repeats change nothing (no re-announce).
    n.handle_packet(Instant(4), 0, 1, &mut rtr_area(&cert, 2));
    assert!(announced(&mut n, 4).is_empty());
    assert_eq!(n.stats().area_rejected, rejected + 1);
    // Made global after its announce: announced again at once (a server turning global, e.g.
    // `kin serve-web --site`), with the area; setting the same value again changes nothing.
    n.set_destination_global(local, true).unwrap();
    assert_eq!(
        announced(&mut n, 4),
        vec![(NameHash::of("test.local").0, Some(cert.area_id().0))]
    );
    n.set_destination_global(local, true).unwrap();
    assert!(announced(&mut n, 4).is_empty());
    // A boundary certificate needs the relay feature, and must be for this node.
    let mine = AreaCert::issue(&area_key, &n.identity().public_key(), u32::MAX);
    let r = n.set_area_cert(Instant(5), &mine, 0, &[]);
    assert_eq!(r.is_ok(), cfg!(feature = "relay"));
    assert_eq!(
        n.set_area_cert(Instant(5), &cert, 0, &[]),
        Err(Error::InvalidCert)
    );
}

/// The RP2040 firmware's node (firmware/rp2040): the MCU generics, 512-byte packets, a
/// USB and a UART interface, relaying on with 4-byte link IDs. A PC connects over interface 0
/// and pings it with a datagram. On the board this handshake hung (2026-11-23).
#[cfg(feature = "relay")]
#[test]
fn rp2040_firmware_node_accepts_a_session() {
    use kin_net::node::{IfaceParams, Relayed};
    type Fw = Node<InlineFactory<1024, 2, 16, 8>, XorShift, 1, 4, 1, 8>;
    for relay in [false, true] {
        let mut cfg = NodeConfig::new();
        cfg.max_packet_size = 512;
        cfg.link_id_len = if relay { 4 } else { 1 };
        cfg.relay = relay;
        cfg.relay_sessions = relay;
        let mut fw = Box::new(Fw::new(
            Identity::from_seed(&[0x61; 32]),
            XorShift(91),
            InlineFactory,
            cfg,
        ));
        for (iface, bps) in [(0u8, 4_000_000u64), (1, 92_160)] {
            let mut ip = IfaceParams::DEFAULT;
            ip.cost = 1 + 100_000_000 / bps;
            ip.rate = kin_net::wire::rate::encode_floor(bps);
            ip.shared = false;
            fw.set_interface(iface, ip).unwrap();
        }
        let d = fw.add_destination("kin.node").unwrap();
        fw.announce(Instant(0), d, b"rp2040").unwrap();
        let mut pc = TestNode::new_std(
            Identity::from_seed(&[0x62; 32]),
            XorShift(92),
            NodeConfig::new(),
        );
        let mut buf = vec![0u8; 2048];
        let mut out = vec![0u8; 2048];
        let mut pump = |fw: &mut Fw, pc: &mut TestNode, now: u64| {
            let t = Instant::from_ms(now);
            for round in 0.. {
                assert!(round < 1000, "relay={relay}: packets never stop");
                let mut any = false;
                while let Some(x) = fw.poll_transmit(t, &mut buf) {
                    if x.iface == 0 || matches!(x.dest, kin_net::node::Dest::Broadcast) {
                        pc.handle_packet(t, 0, 0, &mut buf[..x.len]);
                    }
                    any = true;
                }
                while let Some(x) = pc.poll_transmit(t, &mut buf) {
                    let n = x.len;
                    match fw.relay_packet(t, 0, 0, &buf[..n], &mut out) {
                        Relayed::No => fw.handle_packet(t, 0, 0, &mut buf[..n]),
                        r => panic!("relay={relay}: relayed our own session: {r:?}"),
                    }
                    any = true;
                }
                while fw.poll_event().is_some() {}
                // The firmware asks for its next wake-up on every pass.
                let _ = fw.poll_timeout();
                if !any {
                    break;
                }
            }
        };
        pump(&mut fw, &mut pc, 0);
        let addr = fw.destination_address(d).unwrap();
        let s = pc.connect(Instant::from_ms(0), &addr).unwrap();
        let mut up = false;
        for now in (0..5_000).step_by(10) {
            pc.handle_timeout(Instant::from_ms(now));
            fw.handle_timeout(Instant::from_ms(now));
            pump(&mut fw, &mut pc, now);
            while let Some(e) = pc.poll_event() {
                up |= e == Event::SessionUp(s);
            }
            if up {
                break;
            }
        }
        assert!(up, "relay={relay}: no session");
    }
}

/// End-to-end suite negotiation through `Node` announces and handshakes:
/// - Both allow AES-GCM (and CPU/build has hardware AES): suite 2.
/// - Either side disables AES-GCM (or build has no hardware AES): suite 0 by design.
#[test]
fn node_suite_negotiation() {
    use kin_net::noise::Suite;
    let hw = kin_crypto::aes_gcm::has_hardware_aes();
    let pq_cases: &[(bool, bool)] = if cfg!(feature = "pq") {
        &[(false, false), (true, false), (false, true), (true, true)]
    } else {
        &[(false, false)]
    };
    for &(i_pq, r_pq) in pq_cases {
        for (i_aes, r_aes) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut cfg_i = NodeConfig::new();
            cfg_i.allow_aes_gcm = i_aes;
            cfg_i.pq = i_pq;
            let mut cfg_r = NodeConfig::new();
            cfg_r.allow_aes_gcm = r_aes;
            cfg_r.pq = r_pq;

            let mut ini = TestNode::new_std(Identity::from_seed(&[0x71; 32]), XorShift(101), cfg_i);
            let mut resp =
                TestNode::new_std(Identity::from_seed(&[0x72; 32]), XorShift(102), cfg_r);

            let d = resp.add_destination(APP).unwrap();
            resp.announce(Instant(0), d, b"").unwrap();
            let addr = resp.destination_address(d).unwrap();

            let mut buf = vec![0u8; 2048];
            let mut pump = |a: &mut TestNode, b: &mut TestNode, now: u64| {
                let t = Instant::from_ms(now);
                for _ in 0..200 {
                    let mut any = false;
                    while let Some(x) = a.poll_transmit(t, &mut buf) {
                        b.handle_packet(t, 0, 0, &mut buf[..x.len]);
                        any = true;
                    }
                    while let Some(x) = b.poll_transmit(t, &mut buf) {
                        a.handle_packet(t, 0, 0, &mut buf[..x.len]);
                        any = true;
                    }
                    if !any {
                        break;
                    }
                }
            };

            pump(&mut resp, &mut ini, 0);
            let si = ini.connect(Instant::from_ms(1), &addr).unwrap();
            pump(&mut ini, &mut resp, 1);

            let mut sr = None;
            while let Some(ev) = resp.poll_event() {
                if let Event::SessionUp(session) = ev {
                    sr = Some(session);
                }
            }
            let sr = sr.expect("responder session up");

            let want = match (i_pq && r_pq, hw && i_aes && r_aes) {
                (true, true) => Suite::HybridAuthAes256Gcm,
                (true, false) => Suite::HybridAuthChaCha20Poly1305,
                (false, true) => Suite::Aes256Gcm,
                (false, false) => Suite::ChaCha20Poly1305,
            };
            assert_eq!(
                ini.session_suite(si),
                Some(want),
                "i_pq={i_pq} r_pq={r_pq} i_aes={i_aes} r_aes={r_aes}"
            );
            assert_eq!(
                resp.session_suite(sr),
                Some(want),
                "i_pq={i_pq} r_pq={r_pq} i_aes={i_aes} r_aes={r_aes}"
            );

            // Verify data flows cleanly both ways under the negotiated suite.
            ini.send_datagram(si, b"hello-suite").unwrap();
            pump(&mut ini, &mut resp, 2);
            let mut got = [0u8; 64];
            let n = resp.recv_datagram(sr, &mut got).unwrap();
            assert_eq!(&got[..n], b"hello-suite");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Early data

const UNIX0: u64 = 1_800_000_000_000;

/// Gives node `i` a wall clock `skew_ms` off the true one.
fn set_clock(sim: &mut Sim, i: usize, skew_ms: i64) {
    let now = Instant(sim.now);
    let unix = (UNIX0 as i64 + (sim.now / 1000) as i64 + skew_ms) as u64;
    sim.nodes[i].set_unix_time(now, unix);
}

fn datagrams(sim: &mut Sim, i: usize, s: SessionId) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    while let Some(n) = sim.nodes[i].recv_datagram(s, &mut buf) {
        out.push(buf[..n].to_vec());
    }
    out
}

/// Node 0 connects to node 1 with `req` as early data; node 1 answers each datagram it gets
/// with "reply". Returns how long until node 0 had the reply (ms), and every datagram node 1
/// got (run on for a second after the reply, so late duplicates would show).
fn early_exchange(sim: &mut Sim, req: &[u8]) -> (u64, Vec<Vec<u8>>) {
    let start = sim.now;
    let addr = sim.addrs[1];
    let a = sim.nodes[0]
        .connect_early(Instant(sim.now), &addr, 0, req)
        .unwrap();
    sim.flush();
    let mut got = Vec::new();
    let mut b = None;
    let mut reply_at = None;
    let end = sim.now + 5_000_000;
    while sim.now < end && reply_at.is_none_or(|t| sim.now < t + 1_000_000) {
        sim.step();
        b = b.or_else(|| sim.take_up(1));
        if let Some(b) = b {
            let new = datagrams(sim, 1, b);
            for _ in &new {
                sim.nodes[1].send_datagram(b, b"reply").unwrap();
            }
            sim.flush();
            got.extend(new);
        }
        if reply_at.is_none() && sim.take_up(0) == Some(a) || reply_at.is_none() {
            let r = datagrams(sim, 0, a);
            if !r.is_empty() {
                assert_eq!(r, [b"reply".to_vec()]);
                reply_at = Some(sim.now);
            }
        }
    }
    let at = reply_at.expect("no reply");
    ((at - start) / 1000, got)
}

fn early_sim(delay_ms: u64, cfg1: NodeConfig) -> Sim {
    // Early data is disabled under suite 5/7 (`pq_auth`); test it on suite 1/3.
    let mut cfg0 = NodeConfig::new();
    cfg0.pq_auth = false;
    let mut sim = Sim::with_config(2, 0.0, 41, cfg0);
    sim.delay_ms = delay_ms;
    // Node 1 with its own config (re-made, then announced).
    // A new identity: node 0 must hear this node's announce (its flags), not the old one's.
    let id = Identity::from_seed(&[42u8; 32]);
    let mut n1 = TestNode::new_std(id, XorShift(77), cfg1);
    let d = n1.add_destination(APP).unwrap();
    sim.addrs[1] = n1.destination_address(d).unwrap();
    n1.announce(Instant(sim.now), d, b"hi").unwrap();
    sim.nodes[1] = n1;
    sim.flush();
    // Pre-fetch the peer's KEM key so 0-RTT tests measure the steady-state (cached-key) 1-RTT
    // handshake with PQ enabled.
    #[cfg(feature = "pq")]
    {
        sim.run_for(delay_ms * 2 + 10);
        let addr = sim.addrs[1];
        sim.nodes[0].request_kem(Instant(sim.now), &addr);
        sim.flush();
        sim.run_for(delay_ms * 3 + 10);
    }
    sim
}

#[test]
fn early_data_answers_in_one_round_trip() {
    let mut sim = early_sim(20, NodeConfig::new());
    set_clock(&mut sim, 0, 0);
    set_clock(&mut sim, 1, 0);
    // Early data is accepted one window after the responder learns the time.
    sim.run_for(kin_net::node::EARLY_WINDOW_MS + 100);
    let (ms, got) = early_exchange(&mut sim, b"request");
    assert_eq!(got, [b"request".to_vec()]);
    // 20 ms each way (plus up to 1 ms of jitter): one round trip.
    assert!(ms <= 43, "reply after {ms} ms");
    assert_eq!(sim.nodes[1].stats().early_accepted, 1);
    assert_eq!(sim.nodes[1].stats().early_refused, 0);
    eprintln!("early data: reply after {ms} ms (40 ms round trip)");

    // Without early data: the request waits for the handshake, two round trips.
    let addr = sim.addrs[1];
    let start = sim.now;
    let a = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    sim.run_until(5_000, |s| s.take_up(0) == Some(a));
    sim.nodes[0].send_datagram(a, b"request").unwrap();
    sim.flush();
    let mut b = None;
    let mut done = None;
    sim.run_until(5_000, |s| {
        b = b.or_else(|| s.take_up(1));
        if let Some(b) = b {
            for _ in datagrams(s, 1, b) {
                s.nodes[1].send_datagram(b, b"reply").unwrap();
                s.flush();
            }
        }
        if !datagrams(s, 0, a).is_empty() {
            done = Some(s.now);
        }
        done.is_some()
    });
    let plain = (done.unwrap() - start) / 1000;
    assert!(plain >= 80, "plain {plain} ms");
    eprintln!("without: reply after {plain} ms");
}

#[test]
fn early_data_without_a_responder_clock_comes_after_the_handshake() {
    let mut sim = early_sim(20, NodeConfig::new());
    set_clock(&mut sim, 0, 0);
    sim.run_for(100);
    let (ms, got) = early_exchange(&mut sim, b"request");
    // Delivered once, after the handshake.
    assert_eq!(got, [b"request".to_vec()]);
    assert!(ms >= 80, "{ms}");
    assert_eq!(sim.nodes[1].stats().early_refused, 1);
}

#[test]
fn early_data_from_a_far_off_clock_is_refused_and_resent() {
    let mut sim = early_sim(20, NodeConfig::new());
    set_clock(&mut sim, 0, 30_000);
    set_clock(&mut sim, 1, 0);
    sim.run_for(kin_net::node::EARLY_WINDOW_MS + 100);
    let (_, got) = early_exchange(&mut sim, b"request");
    assert_eq!(got, [b"request".to_vec()]);
    assert_eq!(sim.nodes[1].stats().early_refused, 1);
    assert_eq!(sim.nodes[1].stats().early_accepted, 0);
}

#[test]
fn early_data_to_a_destination_without_it_is_not_sent_early() {
    let mut cfg = NodeConfig::new();
    cfg.early_data = false;
    let mut sim = early_sim(20, cfg);
    set_clock(&mut sim, 0, 0);
    set_clock(&mut sim, 1, 0);
    sim.run_for(kin_net::node::EARLY_WINDOW_MS + 100);
    let (_, got) = early_exchange(&mut sim, b"request");
    assert_eq!(got, [b"request".to_vec()]);
    // Not offered at all (an older node would fail the handshake on it).
    let st = sim.nodes[1].stats();
    assert_eq!((st.early_accepted, st.early_refused), (0, 0));
}

#[test]
fn a_replayed_initiation_delivers_no_early_data() {
    let mut sim = early_sim(20, NodeConfig::new());
    set_clock(&mut sim, 0, 0);
    set_clock(&mut sim, 1, 0);
    sim.run_for(kin_net::node::EARLY_WINDOW_MS + 100);
    let addr = sim.addrs[1];
    let a = sim.nodes[0]
        .connect_early(Instant(sim.now), &addr, 0, b"pay 5")
        .unwrap();
    sim.flush();
    // An eavesdropper records the initiation: in clear, or sealed to the next hop (a `CONTROL_HOP`
    // packet of kind 4, sent once node 0 knows node 1's key). Either way it is a packet node 1
    // takes again as it is.
    let is_init = |d: &[u8]| match d {
        [t, ..] if (t >> 3) & 0x7 == 1 => true,
        [t, 4, ..] => (t >> 3) & 0x7 == 6 && t & 0x7 == 7,
        _ => false,
    };
    let init = sim
        .heap
        .iter()
        .find(|p| p.from == 0 && p.to == 1 && is_init(&p.data))
        .map(|p| p.data.clone())
        .expect("initiation in flight");
    let mut b = None;
    sim.run_until(2_000, |s| {
        b = b.or_else(|| s.take_up(1));
        b.is_some()
    });
    assert_eq!(datagrams(&mut sim, 1, b.unwrap()), [b"pay 5".to_vec()]);
    let replay = |sim: &mut Sim| {
        let mut p = init.clone();
        sim.nodes[1].handle_packet(Instant(sim.now), 0, 0, &mut p);
        sim.flush();
        sim.run_for(200);
        while let Some(s) = sim.take_up(1) {
            assert!(
                datagrams(sim, 1, s).is_empty(),
                "replay delivered early data"
            );
        }
    };
    // While the session lives, a replay is a retransmitted initiation: answered, nothing more.
    sim.run_for(3_000);
    replay(&mut sim);
    // Once it is gone, a replay is a new handshake (Noise IK's first message is replayable):
    // the filter refuses its early data.
    sim.nodes[0].close(a).unwrap();
    sim.flush();
    sim.run_until(2_000, |s| s.closed(1).is_some());
    replay(&mut sim);
    let st = sim.nodes[1].stats();
    assert_eq!((st.early_accepted, st.early_refused), (1, 1));
}

#[cfg(feature = "pq")]
#[test]
fn pq_cold_fetches_kem_and_warm_reuses_cache() {
    use kin_net::noise::Suite;
    let mut sim = Sim::new(2, 0.0, 77);
    sim.delay_ms = 20;
    sim.run_for(100);
    let addr = sim.addrs[1];

    // Cold connect: 1 RTT for on-demand KemRequest/KemReply + 1 RTT for PQ HandshakeInit/Resp.
    let t0 = sim.now;
    let s0 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    let (mut u0, mut u1) = (None, None);
    sim.run_until(2_000, |s| {
        u0 = u0.or_else(|| s.take_up(0));
        u1 = u1.or_else(|| s.take_up(1));
        u0.is_some() && u1.is_some()
    });
    let cold_ms = (sim.now - t0) / 1000;
    assert_eq!(u0, Some(s0));
    let want = if kin_crypto::aes_gcm::has_hardware_aes() {
        Suite::HybridAuthAes256Gcm
    } else {
        Suite::HybridAuthChaCha20Poly1305
    };
    assert_eq!(sim.nodes[0].session_suite(s0), Some(want));
    assert_eq!(sim.nodes[1].session_suite(u1.unwrap()), Some(want));
    assert!(
        (78..=90).contains(&cold_ms),
        "cold PQ connect took {cold_ms} ms"
    );

    // Warm connect: KEM key is cached, so it takes 1 RTT (~40 ms) with zero KemRequest packets.
    let t1 = sim.now;
    let s2 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    assert!(
        sim.heap
            .iter()
            .filter(|p| p.from == 0 && p.to == 1)
            .all(|p| p.data.first().is_some_and(|b| (*b >> 3) & 7 != 4)),
        "warm connect should not send KemRequest"
    );
    let (mut u2, mut u3) = (None, None);
    sim.run_until(2_000, |s| {
        u2 = u2.or_else(|| s.take_up(0));
        u3 = u3.or_else(|| s.take_up(1));
        u2.is_some() && u3.is_some()
    });
    let warm_ms = (sim.now - t1) / 1000;
    assert_eq!(u2, Some(s2));
    assert_eq!(sim.nodes[0].session_suite(s2), Some(want));
    assert_eq!(sim.nodes[1].session_suite(u3.unwrap()), Some(want));
    assert!(warm_ms <= 45, "warm PQ connect took {warm_ms} ms");
}

#[cfg(feature = "pq")]
#[test]
fn pq_required_refuses_classical_and_rejects_tampered_kem() {
    use kin_net::node::Error;
    use kin_net::wire::packet::PATH_FLAG_KEM_REPLY;

    let mut cfg_r = NodeConfig::new();
    cfg_r.pq_required = true;
    let mut sim = early_sim(10, cfg_r);
    // Classical-only peer cannot connect to a `CAP_PQ_REQUIRED` destination.
    let mut cfg_c = NodeConfig::new();
    cfg_c.pq = false;
    let mut classical = TestNode::new_std(Identity::from_seed(&[0x99; 32]), XorShift(99), cfg_c);
    let mut buf = vec![0u8; 2048];
    let d = sim.nodes[1].add_destination("pq.only").unwrap();
    let pq_addr = sim.nodes[1].destination_address(d).unwrap();
    sim.nodes[1].announce(Instant(sim.now), d, b"").unwrap();
    while let Some(t) = sim.nodes[1].poll_transmit(Instant(sim.now), &mut buf) {
        classical.handle_packet(Instant(sim.now), 0, 1, &mut buf[..t.len]);
    }
    assert_eq!(
        classical.connect(Instant(sim.now), &pq_addr),
        Err(Error::InvalidKey)
    );

    // Tampered KemReply from an attacker is rejected; authentic retry establishes a PQ session.
    let mut cfg_i = NodeConfig::new();
    cfg_i.handshake_retry_ms = 200;
    let mut sim = Sim::new(2, 0.0, 88);
    sim.nodes[0] = TestNode::new_std(Identity::from_seed(&[1; 32]), XorShift(11), cfg_i);
    sim.nodes[1] = TestNode::new_std(Identity::from_seed(&[2; 32]), XorShift(22), cfg_r);
    let d = sim.nodes[1].add_destination(APP).unwrap();
    sim.addrs[1] = sim.nodes[1].destination_address(d).unwrap();
    sim.nodes[1].announce(Instant(sim.now), d, b"").unwrap();
    sim.flush();
    sim.run_for(20);
    let addr = sim.addrs[1];
    let s0 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    // Corrupt the first KemReply in flight.
    let mut corrupted = false;
    let (mut u0, mut u1) = (None, None);
    sim.run_until(5_000, |s| {
        if !corrupted {
            let mut pkts: Vec<_> = std::mem::take(&mut s.heap).into_vec();
            for p in &mut pkts {
                if p.from == 1
                    && p.to == 0
                    && p.data
                        .first()
                        .is_some_and(|b| (*b >> 3) & 7 == 4 && (*b & 0b111) == PATH_FLAG_KEM_REPLY)
                {
                    p.data[20] ^= 0xff;
                    corrupted = true;
                    break;
                }
            }
            s.heap = pkts.into();
        }
        u0 = u0.or_else(|| s.take_up(0));
        u1 = u1.or_else(|| s.take_up(1));
        u0.is_some() && u1.is_some()
    });
    assert!(corrupted);
    assert_eq!(u0, Some(s0));
    assert!(sim.nodes[0].session_suite(s0).unwrap().is_pq());
    assert!(sim.nodes[1].session_suite(u1.unwrap()).unwrap().is_pq());
}

#[test]
fn node_slot_in_place_handshake_and_data() {
    use kin_net::node::NodeSlot;
    type SlotNode = NodeSlot<InlineFactory<1024, 2, 16, 8>, XorShift, 1, 4, 2, 8>;

    let mut slot_a = SlotNode::new(XorShift(0), InlineFactory);
    let mut slot_b = SlotNode::new(XorShift(0), InlineFactory);
    let a = slot_a.init(
        Identity::from_seed(&[11; 32]),
        XorShift(11),
        NodeConfig::new(),
    );
    let b = slot_b.init(
        Identity::from_seed(&[22; 32]),
        XorShift(22),
        NodeConfig::new(),
    );

    let mut now = Instant::from_ms(1_000);
    let d = b.add_destination("kin.node").unwrap();
    let addr = b.destination_address(d).unwrap();
    b.announce(now, d, b"").unwrap();

    let mut pkt = [0u8; 1500];
    let tx = b.poll_transmit(now, &mut pkt).unwrap();
    a.handle_packet(now, 0, 1, &mut pkt[..tx.len]);
    let sid_a = a.connect(now, &addr).unwrap();

    let mut sid_b = None;
    let mut up_a = false;
    for _ in 0..32 {
        now = now.add_ms(5);
        while let Some(tx) = a.poll_transmit(now, &mut pkt) {
            b.handle_packet(now, 0, 1, &mut pkt[..tx.len]);
        }
        while let Some(tx) = b.poll_transmit(now, &mut pkt) {
            a.handle_packet(now, 0, 1, &mut pkt[..tx.len]);
        }
        while let Some(ev) = a.poll_event() {
            if ev == Event::SessionUp(sid_a) {
                up_a = true;
            }
        }
        while let Some(ev) = b.poll_event() {
            if let Event::SessionUp(s) = ev {
                sid_b = Some(s);
            }
        }
        if up_a && sid_b.is_some() {
            break;
        }
    }
    let sid_b = sid_b.expect("responder session up");
    assert!(up_a);

    a.send_datagram(sid_a, b"in-place").unwrap();
    let tx = a.poll_transmit(now, &mut pkt).unwrap();
    b.handle_packet(now, 0, 1, &mut pkt[..tx.len]);
    let mut got = [0u8; 32];
    let n = b.recv_datagram(sid_b, &mut got).unwrap();
    assert_eq!(&got[..n], b"in-place");
}

#[test]
#[should_panic(expected = "NodeSlot::init called twice")]
fn node_slot_double_init_panics() {
    use kin_net::node::NodeSlot;
    type SlotNode = NodeSlot<InlineFactory<1024, 2, 16, 8>, XorShift, 1, 4, 2, 8>;
    let mut slot = SlotNode::new(XorShift(0), InlineFactory);
    let _ = slot.init(
        Identity::from_seed(&[1; 32]),
        XorShift(1),
        NodeConfig::new(),
    );
    let _ = slot.init(
        Identity::from_seed(&[2; 32]),
        XorShift(2),
        NodeConfig::new(),
    );
}

/// Version-2 addresses and the suites that authenticate the initiator with ML-KEM too:
/// over 1 400-byte links the ~2.5 KB initiation goes as fragments,
/// the session uses suite 5 or 7, and the responder learns the initiator's post-quantum ID.
#[cfg(feature = "pq")]
#[test]
fn pq_auth_over_v2_addresses_end_to_end() {
    use kin_net::identity::PqId;
    use kin_net::noise::Suite;

    let pq_id_of = |seed: u8| {
        let id = Identity::from_seed(&[seed; 32]);
        PqId::of(id.ml_kem_keypair().0.as_bytes(), &id.dsa_hash())
    };
    let mut cfg = NodeConfig::new();
    cfg.address_v2 = true;
    cfg.pq_auth = true;
    for initiator_auth in [true, false] {
        let mut cfg_i = cfg;
        cfg_i.pq_auth = initiator_auth;
        let mut sim = Sim::new(2, 0.0, 91);
        sim.nodes[0] = TestNode::new_std(Identity::from_seed(&[1; 32]), XorShift(11), cfg_i);
        sim.nodes[1] = TestNode::new_std(Identity::from_seed(&[2; 32]), XorShift(22), cfg);
        for node in &mut sim.nodes {
            node.set_interface(0, {
                let mut c = IfaceParams::DEFAULT;
                c.mtu = 1400;
                c
            })
            .unwrap();
        }
        let d = sim.nodes[1].add_destination(APP).unwrap();
        let addr = sim.nodes[1].destination_address(d).unwrap();
        let pk1 = Identity::from_seed(&[2; 32]).public_key();
        assert_eq!(
            addr,
            Address::derive_v2(&pk1, &pq_id_of(2), &NameHash::of(APP))
        );
        assert_ne!(addr, Address::derive(&pk1, &NameHash::of(APP)));
        sim.addrs[1] = addr;
        sim.nodes[1].announce(Instant(sim.now), d, b"").unwrap();
        sim.flush();
        sim.run_for(20);

        let s0 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
        sim.flush();
        let (mut u0, mut u1) = (None, None);
        let (mut frags, mut largest) = (0, 0);
        sim.run_until(5_000, |s| {
            for p in s.heap.iter().filter(|p| p.from == 0) {
                largest = largest.max(p.data.len());
                let b = p.data[0];
                if (b >> 3) & 7 == 4 && b & 0b111 == kin_net::wire::packet::PATH_FLAG_FRAG {
                    frags += 1;
                }
            }
            u0 = u0.or_else(|| s.take_up(0));
            u1 = u1.or_else(|| s.take_up(1));
            u0.is_some() && u1.is_some()
        });
        assert_eq!(u0, Some(s0), "initiator_auth={initiator_auth}");
        assert!(largest <= 1400, "a {largest} B packet on a 1 400 B link");
        assert_eq!(frags > 0, initiator_auth, "fragments seen: {frags}");
        let u1 = u1.unwrap();
        let aes = kin_crypto::aes_gcm::has_hardware_aes();
        let want = if initiator_auth {
            Suite::HybridAuthChaCha20Poly1305
        } else {
            Suite::HybridChaCha20Poly1305
        }
        .with_aes_gcm(aes);
        assert_eq!(sim.nodes[0].session_suite(s0), Some(want));
        assert_eq!(sim.nodes[1].session_suite(u1), Some(want));
        let info = sim.nodes[1].session_info(u1).unwrap();
        assert_eq!(info.peer_pq, initiator_auth.then(|| pq_id_of(1)));

        sim.nodes[0].send_datagram(s0, b"post-quantum").unwrap();
        sim.flush();
        sim.run_for(200);
        assert_eq!(datagrams(&mut sim, 1, u1), vec![b"post-quantum".to_vec()]);
    }
}

/// Post-quantum announces: a chained version-2 destination's
/// announce carries its slot's token (+32 B), and a node that heard it refuses a newer
/// sequence signed with the destination's own Ed25519 key (what a quantum attacker could do)
/// unless the token continues the chain.
#[cfg(feature = "pq")]
#[test]
fn chained_announces_refuse_forged_sequences() {
    use kin_net::announce::{build_announce_caps, build_announce_chain};
    use kin_net::wire::packet::{
        ANNOUNCE_CAP_PQ, ANNOUNCE_CAP_PQ_AUTH, Announce, CHAIN_SLOT_MS, PathMetric,
    };

    let mut cfg = NodeConfig::new();
    cfg.address_v2 = true;
    cfg.announce_chain = true;
    let mut sim = Sim::new(2, 0.0, 93);
    sim.nodes[1] = TestNode::new_std(Identity::from_seed(&[2; 32]), XorShift(22), cfg);
    let d = sim.nodes[1].add_destination(APP).unwrap();
    let addr = sim.nodes[1].destination_address(d).unwrap();
    sim.addrs[1] = addr;
    sim.nodes[1].announce(Instant(sim.now), d, b"").unwrap();
    sim.flush();
    sim.run_for(20);
    let entry = |sim: &Sim| {
        *sim.nodes[0]
            .announces()
            .find(|e| e.address == addr)
            .unwrap()
    };
    let e = entry(&sim);
    assert_eq!(e.sequence % CHAIN_SLOT_MS, 0);
    let token = e.chain().expect("a chain token");
    // 117 B + capability byte + post-quantum ID + token.
    let mut buf = [0u8; 512];
    let n = e.write_packet(&mut buf, &PathMetric::ORIGIN).unwrap();
    assert_eq!(n, 117 + 1 + 32 + 32);
    assert_eq!(Announce::parse(&buf[..n]).unwrap().chain, Some(&token));

    // The attacker signs with the destination's key: a wrong token, no token, an old token.
    let id = Identity::from_seed(&[2; 32]);
    let pq_id = e.pq_id().unwrap();
    let caps = ANNOUNCE_CAP_PQ | ANNOUNCE_CAP_PQ_AUTH;
    let next = e.sequence + CHAIN_SLOT_MS;
    let mut forged = |chain: Option<&[u8; 32]>| {
        let mut p = [0u8; 512];
        let n = if chain.is_some() {
            build_announce_chain(
                &id,
                &NameHash::of(APP),
                next,
                None,
                caps,
                Some(&pq_id),
                chain,
                b"",
                &mut p,
            )
        } else {
            build_announce_caps(
                &id,
                &NameHash::of(APP),
                next,
                None,
                caps,
                Some(&pq_id),
                b"",
                &mut p,
            )
        }
        .unwrap();
        sim.nodes[0].handle_packet(Instant(sim.now), 0, 1, &mut p[..n]);
    };
    forged(Some(&[0; 32]));
    forged(None);
    forged(Some(&token));
    let s = sim.nodes[0].stats();
    assert_eq!(s.chain_refused, 3);
    assert_eq!(entry(&sim).sequence, e.sequence);

    // The destination's next slot is taken.
    sim.run_for(9_000);
    sim.nodes[1].announce(Instant(sim.now), d, b"").unwrap();
    sim.flush();
    sim.run_for(20);
    let e2 = entry(&sim);
    assert!(e2.sequence > e.sequence);
    assert_ne!(e2.chain(), Some(token));
    assert_eq!(sim.nodes[0].stats().chain_refused, 3);
}

#[test]
fn handle_timeout_skips_rng_when_no_own_area_due() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use kin_net::identity::Identity;
    use kin_net::node::{NodeConfig, StdNode};
    use kin_net::rng::Rng;

    struct CountingRng<'a> {
        calls: &'a AtomicUsize,
        state: u64,
    }
    impl Rng for CountingRng<'_> {
        fn fill_bytes(&mut self, buf: &mut [u8]) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            for b in buf {
                self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.state >> 33) as u8;
            }
        }
    }

    let calls = AtomicUsize::new(0);
    let mut node = StdNode::new_std(
        Identity::from_seed(&[9; 32]),
        CountingRng {
            calls: &calls,
            state: 1,
        },
        NodeConfig::default(),
    );
    let before = calls.load(Ordering::Relaxed);
    for t in 1..=100 {
        node.handle_timeout(Instant(t * 10));
    }
    assert_eq!(
        calls.load(Ordering::Relaxed),
        before,
        "handle_timeout must not draw randomness when no own-area announce is due"
    );
}

#[test]
fn transmit_batch_and_recv_batch_deliver_stream() {
    use kin_net::node::{Dest, Transmit};

    let mut sim = Sim::new(2, 0.0, 1);
    sim.run_for(50);

    let addr = sim.addrs[1];
    let s0 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    sim.run_for(100);
    let s1 = sim.events[1]
        .iter()
        .find_map(|e| match *e {
            Event::SessionUp(id) => Some(id),
            _ => None,
        })
        .expect("responder session up");

    let stream = sim.nodes[0].open_stream(s0).unwrap();
    let payload: Vec<u8> = (0..32_768).map(|i| (i % 251) as u8).collect();
    let mut off = 0;
    let mut got = Vec::new();
    let stride = sim.nodes[0].config().max_packet_size;
    let mut tx_buf = vec![0u8; 32 * stride];
    let mut txs = [Transmit {
        iface: 0,
        dest: Dest::Broadcast,
        len: 0,
    }; 32];
    let mut seals: Vec<Option<kin_net::session::SealJob>> = (0..32).map(|_| None).collect();
    let mut max_batch = 0usize;

    for step in 0..40 {
        let now = Instant(sim.now + step * 5_000);
        if off < payload.len() {
            off += sim.nodes[0]
                .stream_write(s0, stream, &payload[off..])
                .unwrap();
        }
        // Alternate sealed and unsealed batch polling to exercise both paths.
        let n = if step % 2 == 0 {
            sim.nodes[0].poll_transmit_batch(now, &mut tx_buf, stride, &mut txs)
        } else {
            seals.fill_with(|| None);
            let n = sim.nodes[0].poll_transmit_unsealed_batch(
                now,
                &mut tx_buf,
                stride,
                &mut txs,
                &mut seals,
            );
            for k in 0..n {
                if let Some(s) = seals[k].take() {
                    let len = txs[k].len;
                    s.seal(&mut tx_buf[k * stride..k * stride + len]);
                }
            }
            n
        };
        max_batch = max_batch.max(n);
        let _ = sim.nodes[0].poll_timeout();

        // Deliver the whole burst to node 1 via RecvBatch.
        {
            let mut batch = sim.nodes[1].recv_batch(now);
            for (k, t) in txs[..n].iter().enumerate() {
                batch.handle_packet(0, 0, &mut tx_buf[k * stride..k * stride + t.len]);
            }
            batch.finish();
        }
        // Check cached poll_timeout on both nodes (debug builds assert exact match).
        let _ = sim.nodes[1].poll_timeout();
        // Send any ACKs back from node 1 to node 0 via batch APIs too.
        let ack_n = sim.nodes[1].poll_transmit_batch(now, &mut tx_buf, stride, &mut txs);
        if ack_n > 0 {
            let mut batch = sim.nodes[0].recv_batch(now);
            for (k, t) in txs[..ack_n].iter().enumerate() {
                batch.handle_packet(0, 1, &mut tx_buf[k * stride..k * stride + t.len]);
            }
            batch.finish();
        }
        let mut rbuf = [0u8; 4096];
        loop {
            match sim.nodes[1].stream_read(s1, stream, &mut rbuf) {
                Ok(r) if r.len > 0 => got.extend_from_slice(&rbuf[..r.len]),
                _ => break,
            }
        }
        if got.len() == payload.len() {
            break;
        }
    }
    assert!(
        max_batch > 1,
        "expected multi-packet batch, got {max_batch}"
    );
    assert_eq!(got, payload);
}

#[test]
fn batch_seal_spans_and_recv_data_spans_deliver_stream() {
    use kin_net::node::{Dest, Transmit};
    use kin_net::session::SealJob;

    let mut sim = Sim::new(2, 0.0, 7);
    sim.run_for(50);

    let addr = sim.addrs[1];
    let s0 = sim.nodes[0].connect(Instant(sim.now), &addr).unwrap();
    sim.flush();
    sim.run_for(100);
    let s1 = sim.events[1]
        .iter()
        .find_map(|e| match *e {
            Event::SessionUp(id) => Some(id),
            _ => None,
        })
        .expect("responder session up");

    let stream = sim.nodes[0].open_stream(s0).unwrap();
    let payload: Vec<u8> = (0..65_536).map(|i| ((i * 31) % 251) as u8).collect();
    let mut off = 0;
    let mut got = Vec::new();
    let stride = sim.nodes[0].config().max_packet_size;
    let mut tx_buf = vec![0u8; 32 * stride];
    let mut txs = [Transmit {
        iface: 0,
        dest: Dest::Broadcast,
        len: 0,
    }; 32];
    let mut seals: Vec<Option<SealJob>> = (0..32).map(|_| None).collect();
    let mut seal_list: Vec<(usize, usize, SealJob)> = Vec::new();
    let mut spans = [(0usize, 0usize); 32];
    let mut max_batch = 0usize;

    for step in 0..80 {
        let now = Instant(sim.now + step * 5_000);
        if off < payload.len() {
            off += sim.nodes[0]
                .stream_write(s0, stream, &payload[off..])
                .unwrap();
        }
        seals.fill_with(|| None);
        let n = sim.nodes[0].poll_transmit_unsealed_batch(
            now,
            &mut tx_buf,
            stride,
            &mut txs,
            &mut seals,
        );
        seal_list.clear();
        for k in 0..n {
            spans[k] = (k * stride, txs[k].len);
            if let Some(s) = seals[k].take() {
                seal_list.push((k * stride, txs[k].len, s));
            }
        }
        SealJob::seal_spans(&mut tx_buf, &seal_list);
        max_batch = max_batch.max(n);
        let _ = sim.nodes[0].poll_timeout();

        if n > 0 {
            let mut batch = sim.nodes[1].recv_batch(now);
            batch.handle_data_spans(0, 0, &mut tx_buf, &spans[..n]);
            batch.finish();
        }
        let _ = sim.nodes[1].poll_timeout();

        let ack_n = sim.nodes[1].poll_transmit_batch(now, &mut tx_buf, stride, &mut txs);
        if ack_n > 0 {
            for k in 0..ack_n {
                spans[k] = (k * stride, txs[k].len);
            }
            let mut batch = sim.nodes[0].recv_batch(now);
            batch.handle_data_spans(0, 1, &mut tx_buf, &spans[..ack_n]);
            batch.finish();
        }
        let mut rbuf = [0u8; 4096];
        loop {
            match sim.nodes[1].stream_read(s1, stream, &mut rbuf) {
                Ok(r) if r.len > 0 => got.extend_from_slice(&rbuf[..r.len]),
                _ => break,
            }
        }
        if got.len() == payload.len() {
            break;
        }
    }
    assert!(
        max_batch > 1,
        "expected multi-packet batch, got {max_batch}"
    );
    assert_eq!(got, payload);
}

/// Reserved values (docs/spec/transport.md §7.1): nodes send reserved hop packets with some
/// liveness probes, and a node receiving them, or a reserved transport parameter in every
/// handshake, keeps working. With `grease` off, none are sent.
#[test]
fn reserved_values_are_sent_and_ignored() {
    for grease in [true, false] {
        let mut cfg = NodeConfig::new();
        cfg.grease = grease;
        let mut sim = Sim::with_config(3, 0.0, 70, cfg);
        sim.run_for(10);
        let (a, b) = sim.connect(0, 1);
        // Quiet for 10 minutes: liveness probes between the neighbours.
        sim.run_for(600_000);
        if grease {
            assert!(sim.reserved_hops > 0, "no reserved hop packet sent");
        } else {
            assert_eq!(sim.reserved_hops, 0);
        }
        // Reserved hop packets of every sub-kind, straight to node 1: dropped, not counted.
        let dropped = sim.nodes[1].stats().packets_dropped;
        let hop = kin_net::wire::packet::TypeByte {
            packet_type: kin_net::wire::packet::PacketType::Control,
            flags: kin_net::wire::packet::CONTROL_HOP,
        }
        .to_byte();
        for n in 0..8 {
            let mut p = [
                hop,
                kin_net::wire::packet::grease_hop_kind(n),
                1,
                2,
                3,
                4,
                5,
            ];
            sim.nodes[1].handle_packet(Instant(sim.now), 0, 0, &mut p[..3 + usize::from(n % 4)]);
        }
        assert_eq!(sim.nodes[1].stats().packets_dropped, dropped);
        // The session still carries data both ways.
        sim.nodes[0].send_datagram(a, b"after").unwrap();
        sim.nodes[1].send_datagram(b, b"back").unwrap();
        sim.flush();
        sim.run_for(100);
        assert!(sim.closed(0).is_none() && sim.closed(1).is_none());
        let mut buf = [0u8; 64];
        assert_eq!(sim.nodes[1].recv_datagram(b, &mut buf), Some(5));
        assert_eq!(sim.nodes[0].recv_datagram(a, &mut buf), Some(4));
    }
}
