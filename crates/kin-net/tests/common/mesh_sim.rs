// The N-node simulator shared by `mesh.rs` and `stress_mesh.rs` (included, not a module).

use std::collections::BinaryHeap;

use kin_net::identity::{Address, Identity};
use kin_net::node::{
    CloseReason, Dest, DestinationId, Event, IfaceId, IfaceParams, NodeConfig, Relayed, SessionId,
    StdNode, Transmit,
};
use kin_net::relay::RelayPolicy;
use kin_net::rng::Rng;
use kin_net::time::Instant;
use kin_net::wire::packet::RefuseReason;
use kin_net::wire::packet::{PacketType, peek_type};
use kin_net::wire::rate;

const APP: &str = "mesh.test";

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

type TestNode = StdNode<XorShift>;

#[derive(PartialEq, Eq)]
struct Pkt {
    at: u64,
    seq: u64,
    to: usize,
    iface: IfaceId,
    from: usize,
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

struct Seg {
    /// `(node, its interface ID on this segment)`.
    members: Vec<(usize, IfaceId)>,
    delay_us: u64,
    /// Announces sent onto this segment.
    announces: u64,
    /// Capacity (bit/s) for segments below 1 Gbit/s: one packet at a time (a shared medium),
    /// queued up to [`QUEUE_PACKETS`] full packets' worth, then dropped.
    bps: Option<u64>,
    busy_until: u64,
    /// Packets dropped by the full queue.
    queue_drops: u64,
    /// A radio channel: who hears whom (symmetric pairs); `None` = everyone hears everyone.
    hears: Option<Vec<(usize, usize)>>,
    /// Largest frame the medium carries; bigger ones are lost.
    mtu: Option<usize>,
    mtu_drops: u64,
    /// Largest frame it carried.
    largest: usize,
    /// The members' interface parameters (to set them again on a restarted node).
    params: IfaceParams,
    /// Faults (stress tests): per-delivery chance in parts per million of loss, duplication
    /// and a flipped byte; extra random delay up to `reorder_us`; `cut` drops everything.
    loss_ppm: u64,
    dup_ppm: u64,
    corrupt_ppm: u64,
    reorder_us: u64,
    cut: bool,
    /// Packets sent by these nodes are lost (a one-way failure).
    mute: Vec<usize>,
    /// Deliveries hit by each fault.
    lost: u64,
    duped: u64,
    corrupted: u64,
    /// Every corruption: `(time µs, from, to, packet type byte, flipped byte index, length)`.
    corrupt_log: Vec<(u64, usize, usize, u8, usize, usize)>,
}

/// Transmit buffer: room for jumbo frames (9 000-byte packets, plus a relay's growth).
const SIM_BUF: usize = 9216;

/// Queue length of a segment with a capacity, in full-size packets.
const QUEUE_PACKETS: u64 = 32;

struct Mesh {
    nodes: Vec<Box<TestNode>>,
    addrs: Vec<Address>,
    dests: Vec<DestinationId>,
    segs: Vec<Seg>,
    /// node → interface → segment.
    seg_of: Vec<Vec<usize>>,
    down: Vec<bool>,
    now: u64,
    seq: u64,
    heap: BinaryHeap<Pkt>,
    rng: XorShift,
    buf: Vec<u8>,
    events: Vec<Vec<Event>>,
    cfgs: Vec<NodeConfig>,
    seed: u64,
    /// A test's own timer (e.g. a retry loop), so `step` doesn't jump past it.
    wake: Option<u64>,
    /// Record every packet put on a segment in [`Mesh::captured`] (from, seg, to, bytes).
    capture: bool,
    captured: Vec<(usize, usize, usize, Vec<u8>)>,
    /// Node `.0` changed address (roaming): its packets arrive from peer ID `.1`, unicasts to
    /// `.1` reach it, and unicasts to its old ID are lost.
    moved: Option<(usize, u16)>,
}

fn link(cost: u64, bps: u64) -> IfaceParams {
    IfaceParams {
        cost,
        rate: rate::encode_floor(bps),
        relay: true,
        shared: true,
        relay_share: IfaceParams::default_share(bps),
        mtu: u16::MAX,
        relay_policy: RelayPolicy::Cap,
        area: 0,
        arq: false,
        prefix_depth: 0,
    }
}

impl Mesh {
    /// `n` relay nodes (relay off for the indices in `no_relay`), no segments yet.
    fn new(n: usize, seed: u64, no_relay: &[usize]) -> Mesh {
        Mesh::with_config(n, seed, |i, cfg| {
            cfg.relay = !no_relay.contains(&i);
            cfg.relay_sessions = cfg.relay;
        })
    }

    /// `n` nodes, each configured by `f(index, config)` (relaying on unless `f` turns it off).
    fn with_config(n: usize, seed: u64, f: impl Fn(usize, &mut NodeConfig)) -> Mesh {
        let mut nodes = Vec::new();
        let mut addrs = Vec::new();
        let mut dests = Vec::new();
        let mut cfgs = Vec::new();
        for i in 0..n {
            let mut cfg = NodeConfig::new();
            cfg.relay = true;
            cfg.relay_sessions = true;
            f(i, &mut cfg);
            cfgs.push(cfg);
            let id = Identity::from_seed(&[i as u8 + 1; 32]);
            let mut node = TestNode::new_std(id, XorShift(seed ^ ((i as u64 + 1) * 0x9e37)), cfg);
            let d = node.add_destination(APP).unwrap();
            addrs.push(node.destination_address(d).unwrap());
            dests.push(d);
            nodes.push(node);
        }
        Mesh {
            nodes,
            addrs,
            dests,
            segs: Vec::new(),
            seg_of: vec![Vec::new(); n],
            down: vec![false; n],
            now: 0,
            seq: 0,
            heap: BinaryHeap::new(),
            rng: XorShift(seed | 1),
            buf: vec![0u8; SIM_BUF],
            events: vec![Vec::new(); n],
            cfgs,
            seed,
            wake: None,
            capture: false,
            captured: Vec::new(),
            moved: None,
        }
    }

    /// Node `i` crashes, and its neighbours' drivers notice at once (a TCP link closing):
    /// they call `Node::neighbour_lost` for it.
    #[allow(dead_code)]
    fn kill(&mut self, i: usize) {
        self.down[i] = true;
        let now = Instant(self.now);
        for &s in &self.seg_of[i] {
            for &(j, k) in &self.segs[s].members {
                if j != i && !self.down[j] {
                    self.nodes[j].neighbour_lost(now, k, i as u16);
                }
            }
        }
    }

    /// Node `i` comes back after a crash: same identity and interfaces, nothing else (no
    /// routes, sessions or labels). It doesn't announce; call [`Self::announce`].
    fn restart(&mut self, i: usize) {
        let id = Identity::from_seed(&[i as u8 + 1; 32]);
        let rng = XorShift(self.seed ^ ((i as u64 + 1) * 0x9e37) ^ self.now);
        let mut node = TestNode::new_std(id, rng, self.cfgs[i]);
        self.dests[i] = node.add_destination(APP).unwrap();
        for (k, &s) in self.seg_of[i].iter().enumerate() {
            node.set_interface(k as IfaceId, self.segs[s].params)
                .unwrap();
        }
        self.nodes[i] = node;
        self.events[i].clear();
        self.down[i] = false;
    }

    /// Joins `members` with one segment; each gets a new interface with `params`.
    fn join(&mut self, members: &[usize], params: IfaceParams, delay_ms: u64) -> usize {
        let s = self.segs.len();
        let mut m = Vec::new();
        for &i in members {
            let k = self.seg_of[i].len() as IfaceId;
            self.seg_of[i].push(s);
            self.nodes[i].set_interface(k, params).unwrap();
            m.push((i, k));
        }
        self.segs.push(Seg {
            members: m,
            delay_us: delay_ms * 1000,
            announces: 0,
            bps: Some(rate::decode(params.rate)).filter(|&b| b < 1_000_000_000),
            busy_until: 0,
            queue_drops: 0,
            hears: None,
            mtu: None,
            mtu_drops: 0,
            largest: 0,
            params,
            loss_ppm: 0,
            dup_ppm: 0,
            corrupt_ppm: 0,
            reorder_us: 0,
            cut: false,
            mute: Vec::new(),
            lost: 0,
            duped: 0,
            corrupted: 0,
            corrupt_log: Vec::new(),
        });
        s
    }

    /// A radio channel: all `members` on one interface each, but only the `hears` pairs reach
    /// each other (hidden nodes), frames up to `mtu` bytes.
    fn radio(
        &mut self,
        members: &[usize],
        params: IfaceParams,
        delay_ms: u64,
        hears: &[(usize, usize)],
        mtu: usize,
    ) -> usize {
        let s = self.join(members, params, delay_ms);
        self.segs[s].hears = Some(hears.to_vec());
        self.segs[s].mtu = Some(mtu);
        s
    }

    /// A line `0 - 1 - … - n-1` of point-to-point links.
    fn line(n: usize, seed: u64) -> Mesh {
        let mut m = Mesh::new(n, seed, &[]);
        for i in 0..n - 1 {
            m.join(&[i, i + 1], link(1, 1_000_000_000), 1);
        }
        m
    }

    fn announce(&mut self, i: usize) {
        let d = self.dests[i];
        self.nodes[i].announce(Instant(self.now), d, b"hi").unwrap();
    }

    fn announce_all(&mut self) {
        for i in 0..self.nodes.len() {
            self.announce(i);
        }
    }

    fn put(&mut self, from: usize, seg: usize, to: usize, data: &[u8], tx_us: u64) {
        if self.down[from] || self.down[to] {
            return;
        }
        let iface = self.segs[seg]
            .members
            .iter()
            .find(|m| m.0 == to)
            .map(|m| m.1)
            .unwrap();
        if self.segs[seg].cut || self.segs[seg].mute.contains(&from) {
            return;
        }
        if self.capture {
            self.captured.push((from, seg, to, data.to_vec()));
        }
        let copies = if self.chance(self.segs[seg].loss_ppm) {
            self.segs[seg].lost += 1;
            0
        } else if self.chance(self.segs[seg].dup_ppm) {
            self.segs[seg].duped += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            let mut data = data.to_vec();
            if !data.is_empty() && self.chance(self.segs[seg].corrupt_ppm) {
                self.segs[seg].corrupted += 1;
                let k = (self.rng.next() % data.len() as u64) as usize;
                let first = data[0];
                data[k] ^= 1 << (self.rng.next() % 8);
                let n = self.now;
                self.segs[seg]
                    .corrupt_log
                    .push((n, from, to, first, k, data.len()));
            }
            self.seq += 1;
            let mut jitter = self.rng.next() % 200;
            if self.segs[seg].reorder_us > 0 {
                jitter += self.rng.next() % self.segs[seg].reorder_us;
            }
            self.heap.push(Pkt {
                at: self.now + tx_us + self.segs[seg].delay_us + jitter,
                seq: self.seq,
                to,
                iface,
                from,
                data,
            });
        }
    }

    fn chance(&mut self, ppm: u64) -> bool {
        ppm > 0 && self.rng.next() % 1_000_000 < ppm
    }

    fn deliver(&mut self, from: usize, t: Transmit) {
        let data = self.buf[..t.len].to_vec();

        let is_announce =
            matches!(peek_type(&data), Ok(tb) if tb.packet_type == PacketType::Announce);
        let segs: Vec<usize> = match t.dest {
            Dest::Broadcast => self.seg_of[from].clone(),
            _ => vec![self.seg_of[from][usize::from(t.iface)]],
        };
        for s in segs {
            if self.segs[s].mtu.is_some_and(|m| data.len() > m) {
                self.segs[s].mtu_drops += 1;
                continue;
            }
            self.segs[s].largest = self.segs[s].largest.max(data.len());
            // Serialisation on a segment with a capacity.
            let mut tx_us = 0;
            if let Some(bps) = self.segs[s].bps {
                let seg = &mut self.segs[s];
                let start = seg.busy_until.max(self.now);
                // Radios have short queues: at most 2 s of airtime, but always room for 4
                // frames (on a link of a few hundred bit/s one frame takes seconds).
                let frame = seg.mtu.unwrap_or(1400) as u64;
                let limit = (QUEUE_PACKETS * 1400 * 8 * 1_000_000 / bps)
                    .min(2_000_000)
                    .max(4 * frame * 8 * 1_000_000 / bps);
                if start - self.now > limit {
                    seg.queue_drops += 1;
                    continue;
                }
                seg.busy_until = start + data.len() as u64 * 8 * 1_000_000 / bps;
                tx_us = seg.busy_until - self.now;
            }
            if is_announce && !matches!(t.dest, Dest::Unicast(_)) && !self.down[from] {
                self.segs[s].announces += 1;
            }
            let members: Vec<usize> = self.segs[s].members.iter().map(|m| m.0).collect();
            for to in members {
                let ok = match t.dest {
                    Dest::Broadcast => to != from,
                    Dest::Iface { except } => to != from && Some(to as u16) != except,
                    Dest::Unicast(p) => match self.moved {
                        Some((m, id)) if p == id => to == m,
                        Some((m, _)) if usize::from(p) == m => false,
                        _ => to == usize::from(p),
                    },
                } && self.segs[s].hears.as_ref().is_none_or(|h| {
                    h.iter()
                        .any(|&(x, y)| (x, y) == (from, to) || (y, x) == (from, to))
                });
                if ok {
                    self.put(from, s, to, &data, tx_us);
                }
            }
        }
    }

    fn flush(&mut self) {
        let now = Instant(self.now);
        for i in 0..self.nodes.len() {
            while let Some(t) = self.nodes[i].poll_transmit(now, &mut self.buf) {
                self.deliver(i, t);
            }
            while let Some(e) = self.nodes[i].poll_event() {
                self.events[i].push(e);
            }
        }
    }

    fn step(&mut self) {
        let mut next = self.heap.peek().map(|p| p.at);
        if let Some(w) = self.wake.filter(|&w| w > self.now) {
            next = Some(next.map_or(w, |x| x.min(w)));
        }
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
                // A relay forwards first; anything else is for the node itself.
                let mut out = vec![0u8; SIM_BUF];
                let from = match self.moved {
                    Some((m, id)) if p.from == m => id,
                    _ => p.from as u16,
                };
                match self.nodes[p.to].relay_packet(now, p.iface, from, &p.data, &mut out) {
                    Relayed::Send(t) => {
                        self.buf[..t.len].copy_from_slice(&out[..t.len]);
                        self.deliver(p.to, t);
                    }
                    Relayed::Dropped | Relayed::Queued => {}
                    Relayed::No => self.nodes[p.to].handle_packet(now, p.iface, from, &mut p.data),
                }
            }
        }
        self.flush();
    }

    fn run_until(&mut self, limit_ms: u64, mut f: impl FnMut(&mut Mesh) -> bool) {
        self.flush();
        let end = self.now + limit_ms * 1000;
        while !f(self) {
            assert!(self.now < end, "timed out at {} ms", self.now / 1000);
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

    fn closed(&self, i: usize) -> Option<(SessionId, CloseReason)> {
        self.events[i].iter().find_map(|e| match e {
            Event::SessionClosed(s, r) => Some((*s, *r)),
            _ => None,
        })
    }

    /// `a` connects to `b`'s destination (asking for `min_rate` bit/s); returns both handles.
    fn connect(&mut self, a: usize, b: usize, min_rate: u64) -> (SessionId, SessionId) {
        let addr = self.addrs[b];
        let sa = self.nodes[a]
            .connect_min_rate(Instant(self.now), &addr, min_rate)
            .unwrap();
        let (mut ua, mut ub) = (None, None);
        self.run_until(30_000, |m| {
            ua = ua.or_else(|| m.take_up(a));
            ub = ub.or_else(|| m.take_up(b));
            ua.is_some() && ub.is_some()
        });
        assert_eq!(ua, Some(sa));
        (sa, ub.unwrap())
    }

    /// Streams `len` bytes from `a` (session `sa`) to `b` (session `sb`) and checks them.
    fn transfer(&mut self, a: usize, sa: SessionId, b: usize, sb: SessionId, len: u64) {
        self.transfer_with(a, sa, b, sb, len, |_| {});
    }

    /// [`Self::transfer`], calling `hook` at every step; returns the longest time (µs) `b`'s
    /// application waited between two reads that delivered data.
    fn transfer_with(
        &mut self,
        a: usize,
        sa: SessionId,
        b: usize,
        sb: SessionId,
        len: u64,
        mut hook: impl FnMut(&mut Self),
    ) -> u64 {
        let (mut last_rx, mut max_gap) = (self.now, 0u64);
        let sid = self.nodes[a].open_stream(sa).unwrap();
        let (mut written, mut received, mut finished, mut done) = (0u64, 0u64, false, false);
        let mut chunk = vec![0u8; 32 * 1024];
        let mut bs = None;
        self.run_until(120_000, |m| {
            hook(m);
            while written < len {
                let n = ((len - written) as usize).min(chunk.len());
                for (k, c) in chunk[..n].iter_mut().enumerate() {
                    *c = (written + k as u64).wrapping_mul(7) as u8;
                }
                let w = m.nodes[a].stream_write(sa, sid, &chunk[..n]).unwrap();
                written += w as u64;
                if w < n {
                    break;
                }
            }
            if written == len && !finished {
                m.nodes[a].stream_finish(sa, sid).unwrap();
                finished = true;
            }
            for e in std::mem::take(&mut m.events[b]) {
                if let Event::StreamOpened(x, st) = e {
                    assert_eq!(x, sb);
                    bs = Some(st);
                }
            }
            if let Some(st) = bs {
                loop {
                    let r = m.nodes[b].stream_read(sb, st, &mut chunk).unwrap();
                    for (k, &c) in chunk[..r.len].iter().enumerate() {
                        assert_eq!(c, (received + k as u64).wrapping_mul(7) as u8);
                    }
                    received += r.len as u64;
                    if r.len > 0 {
                        max_gap = max_gap.max(m.now - last_rx);
                        last_rx = m.now;
                    }
                    if r.fin {
                        done = true;
                    }
                    if r.len == 0 || r.fin {
                        break;
                    }
                }
            }
            m.flush();
            done
        });
        assert_eq!(received, len);
        max_gap
    }

    fn run_for(&mut self, ms: u64) {
        self.flush();
        let end = self.now + ms * 1000;
        // Stop at `end`, not at the next event after it (that can be seconds later).
        let wake = self.wake;
        while self.now < end {
            self.wake = Some(wake.filter(|&w| w > self.now).map_or(end, |w| w.min(end)));
            self.step();
        }
        self.wake = wake;
    }

    /// Node `i`'s entry for node `j`'s destination: `(hops, cost, next-hop node)`.
    fn route(&self, i: usize, j: usize) -> Option<(u8, u64, usize)> {
        self.nodes[i]
            .announces()
            .find(|e| e.address == self.addrs[j])
            .map(|e| (e.hops, e.cost, usize::from(e.peer)))
    }

    /// Follows next hops from `i` towards `j`: the walk must reach `j` in exactly the hop
    /// count `i` has stored, and every node on the way must have a route (no loops, no holes).
    fn check_walk(&self, i: usize, j: usize) {
        let (hops, _, _) = self.route(i, j).unwrap();
        let mut at = i;
        for step in 0..hops {
            let (h, _, next) = self
                .route(at, j)
                .unwrap_or_else(|| panic!("{i}→{j}: node {at} has no route"));
            assert_eq!(h, hops - step, "{i}→{j}: hop count at node {at}");
            at = next;
        }
        assert_eq!(at, j, "{i}→{j}: walk ended at {at}");
    }
}
