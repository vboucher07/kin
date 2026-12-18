// The scale simulator (docs/milestone-5.md §6): thousands of `StdNode`s on a generated topology.
// Included, not a module, after `mesh_sim.rs` (it reuses `XorShift`, `TestNode`, `Pkt`, `link`
// and `APP`). `mesh_sim.rs`'s `Mesh` scans every node on every step, which is fine for tens of
// nodes; this one keeps timers in a heap and only touches the node an event is for.
//
// Cost control: the dev-only `verify-memo` feature (turned on by this crate's dev-dependency)
// makes each distinct signature a real check once per process. Per-node signature checks are
// counted from `kin_crypto::verify_memo::calls()` around each packet.
//
// Topology (`Topology::generate`): `areas` random meshes of `area_size` nodes, the first
// `boundaries` nodes of each being boundaries; a backbone mesh over all boundaries plus
// `relays` extra backbone-only nodes. A flat network (step 0) just uses every link; step 7 can
// split the same structure by `area_of` and treat `backbone` edges as the level-2 mesh.

use std::cmp::Reverse;
use std::collections::HashSet;

/// Announce period of the simulated platform (kin-std: 5 minutes).
const ANNOUNCE_PERIOD_US: u64 = 300_000_000;
/// How long a node's neighbours take to notice it died (their driver's link keepalive, or a
/// TCP connection closing): then they call `Node::neighbour_lost`.
const LOST_DETECT_US: u64 = 1_000_000;
/// Most interfaces a node may use (`MAX_NODE_IFACES` is 16; keep some slack).
const MAX_DEGREE: usize = 15;

#[derive(Clone, Copy, Debug)]
struct TopoParams {
    areas: usize,
    area_size: usize,
    /// Mean in-area degree.
    degree: usize,
    /// Boundary nodes per area (the first ones of the area).
    boundaries: usize,
    /// Mean degree of the backbone mesh (over boundaries and relays).
    backbone_degree: usize,
    /// Extra nodes that sit on the backbone only.
    relays: usize,
    /// Share of backbone links that are slow (radio-like, 50 kbit/s), in percent.
    slow_pct: u64,
    /// Area 0 is a stub (step 7): one boundary, whose only backbone link is a slow (50 kbit/s)
    /// one to a relay, counted in [`ScaleSim::link_bytes`].
    stub: bool,
}

impl TopoParams {
    /// A flat network of about `n` nodes: areas of 50 (2 boundaries each), no extra relays.
    fn flat(n: usize) -> TopoParams {
        TopoParams {
            areas: n.div_ceil(50),
            area_size: 50,
            degree: 4,
            boundaries: 2,
            backbone_degree: 3,
            relays: 0,
            slow_pct: 0,
            stub: false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Edge {
    a: usize,
    b: usize,
    delay_ms: u64,
    bps: u64,
    cost: u64,
    /// A level-2 link (boundary or relay to boundary or relay).
    backbone: bool,
    /// Maximum hierarchical [`Location`] depth allowed on a backbone link (0 = unfiltered).
    prefix_depth: u8,
    /// Counted in [`ScaleSim::link_bytes`].
    watch: bool,
}

#[derive(Debug)]
struct Topology {
    n: usize,
    /// The area of each node; `None` for backbone relays.
    area_of: Vec<Option<usize>>,
    boundaries: Vec<usize>,
    relays: Vec<usize>,
    edges: Vec<Edge>,
}

impl Topology {
    fn generate(p: TopoParams, seed: u64) -> Topology {
        let mut rng = XorShift(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let n = p.areas * p.area_size + p.relays;
        let mut area_of = vec![None; n];
        let mut deg = vec![0usize; n];
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        let mut edges: Vec<Edge> = Vec::new();
        let mut boundaries = Vec::new();
        let mut add = |edges: &mut Vec<Edge>,
                       deg: &mut Vec<usize>,
                       a: usize,
                       b: usize,
                       delay_ms: u64,
                       bps: u64,
                       cost: u64,
                       backbone: bool|
         -> bool {
            let k = (a.min(b), a.max(b));
            if a == b || deg[a] >= MAX_DEGREE || deg[b] >= MAX_DEGREE || !seen.insert(k) {
                return false;
            }
            deg[a] += 1;
            deg[b] += 1;
            edges.push(Edge {
                a,
                b,
                delay_ms,
                bps,
                cost,
                backbone,
                prefix_depth: 0,
                watch: false,
            });
            true
        };
        for a in 0..p.areas {
            let base = a * p.area_size;
            for j in 0..p.area_size {
                area_of[base + j] = Some(a);
                if j < p.boundaries && !(p.stub && a == 0 && j > 0) {
                    boundaries.push(base + j);
                }
            }
            // A random tree first (connected), then random extra links up to the degree.
            for j in 1..p.area_size {
                loop {
                    let k = (rng.next() % j as u64) as usize;
                    let d = 1 + rng.next() % 9;
                    if add(
                        &mut edges,
                        &mut deg,
                        base + j,
                        base + k,
                        d,
                        1_000_000_000,
                        1,
                        false,
                    ) {
                        break;
                    }
                }
            }
            let want = p.area_size * p.degree / 2;
            let mut tries = 0;
            while edges
                .iter()
                .filter(|e| !e.backbone && e.a / p.area_size == a && e.a < p.areas * p.area_size)
                .count()
                < want
                && tries < want * 20
            {
                tries += 1;
                let x = base + (rng.next() % p.area_size as u64) as usize;
                let y = base + (rng.next() % p.area_size as u64) as usize;
                let d = 1 + rng.next() % 9;
                add(&mut edges, &mut deg, x, y, d, 1_000_000_000, 1, false);
            }
        }
        let relays: Vec<usize> = (p.areas * p.area_size..n).collect();
        let stub = p.stub.then_some(0usize);
        let bb: Vec<usize> = boundaries
            .iter()
            .chain(relays.iter())
            .copied()
            .filter(|&b| Some(b) != stub)
            .collect();
        let mut bb_link = |edges: &mut Vec<Edge>,
                           deg: &mut Vec<usize>,
                           rng: &mut XorShift,
                           x: usize,
                           y: usize| {
            let slow = rng.next() % 100 < p.slow_pct;
            let (d, bps, cost) = if slow {
                (100 + rng.next() % 200, 50_000, 10)
            } else {
                (30 + rng.next() % 41, 1_000_000_000, 1)
            };
            add(edges, deg, x, y, d, bps, cost, true)
        };
        // Backbone: a random tree over the backbone nodes, then extra links.
        for j in 1..bb.len() {
            for _ in 0..50 {
                let k = (rng.next() % j as u64) as usize;
                if bb_link(&mut edges, &mut deg, &mut rng, bb[j], bb[k]) {
                    break;
                }
            }
        }
        let want = bb.len() * p.backbone_degree / 2;
        let mut have = edges.iter().filter(|e| e.backbone).count();
        let mut tries = 0;
        while have < want && tries < want * 20 && bb.len() > 2 {
            tries += 1;
            let x = bb[(rng.next() % bb.len() as u64) as usize];
            let y = bb[(rng.next() % bb.len() as u64) as usize];
            if bb_link(&mut edges, &mut deg, &mut rng, x, y) {
                have += 1;
            }
        }
        if let Some(s) = stub {
            // The stub area's only way out: one slow link to a backbone relay.
            let r = relays.first().copied().unwrap_or(bb[0]);
            assert!(add(&mut edges, &mut deg, s, r, 150, 50_000, 10, true));
            edges.last_mut().unwrap().watch = true;
        }
        Topology {
            n,
            area_of,
            boundaries,
            relays,
            edges,
        }
    }

    fn mean_degree(&self) -> f64 {
        2.0 * self.edges.len() as f64 / self.n as f64
    }
}

/// Per-node counters (since the last [`ScaleSim::reset_counters`]).
#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    /// Packets and bytes received, by packet type (0 data, 1 init, 2 resp, 3 announce,
    /// 4 path request/refusal, 6 control).
    rx_pkts: [u64; 8],
    rx_bytes: [u64; 8],
    /// Ed25519 verifications the node asked for.
    sig_checks: u64,
}

const T_ANNOUNCE: usize = 3;
const T_PATH: usize = 4;

#[derive(Clone, Copy)]
struct Link {
    peer: usize,
    peer_if: IfaceId,
    delay_us: u64,
    params: IfaceParams,
    /// A level-2 link (an area-scoped network marks it `AREA_BACKBONE`).
    backbone: bool,
    bps: u64,
    /// Cut (roaming, a node moved away): nothing passes.
    cut: bool,
    /// Counted in [`ScaleSim::link_bytes`].
    watch: bool,
}

/// What a DHT node the simulator plays a Sybil does with requests addressed to it (step 3's
/// roles, `tests/dht_sim.rs`): it answers PINGs (so it gets into tables), and
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sybil {
    Honest,
    /// drops every other request;
    Drop,
    /// answers every lookup with the Sybils closest to the target, and says STORED to stores it
    /// throws away.
    Misroute,
}

struct ScaleSim {
    topo: Topology,
    nodes: Vec<Box<TestNode>>,
    addrs: Vec<Address>,
    dests: Vec<DestinationId>,
    seeds: Vec<[u8; 32]>,
    cfg: NodeConfig,
    /// node → interface → link.
    links: Vec<Vec<Link>>,
    down: Vec<bool>,
    /// Nodes that never announce on their own (late joiners that only ask).
    quiet: Vec<bool>,
    now: u64,
    seq: u64,
    heap: BinaryHeap<Pkt>,
    /// Node timers `(due, node)`; valid only when equal to `timer_at[node]`.
    timers: BinaryHeap<Reverse<(u64, usize)>>,
    timer_at: Vec<Option<u64>>,
    /// Periodic announces `(due, node)`.
    announce_q: BinaryHeap<Reverse<(u64, usize)>>,
    /// Neighbours noticing a dead node: (when, dead node, neighbour, its interface).
    lost_q: BinaryHeap<Reverse<(u64, usize, usize, IfaceId)>>,
    /// Whether drivers report dead neighbours (`Node::neighbour_lost`); off: as before M5 step 7.
    report_lost: bool,
    announcing: bool,
    rng: XorShift,
    buf: Vec<u8>,
    counters: Vec<Counters>,
    /// Nodes whose events are kept (the others' are dropped): `(time µs, event)`.
    watch: Vec<bool>,
    events: Vec<Vec<(u64, Event)>>,
    /// Packets delivered to nodes since the start (the work done).
    deliveries: u64,
    /// Area-scoped network (M5): boundaries' certificates, optional hierarchical grants, global destinations.
    certs: Vec<Option<kin_net::area::AreaCert>>,
    grants: Vec<Option<kin_net::area::LocationGrant>>,
    global: Vec<bool>,
    /// Backbone nodes that run a DHT node with no area of their own (`dht=on`).
    dht_on: Vec<bool>,
    sybil: Vec<Sybil>,
    sybil_contacts: Vec<kin_net::dht::Contact>,
    /// node → interface → when the link is free again (serialization at the link's rate).
    busy: Vec<Vec<u64>>,
    /// Bytes sent over watched links by packet type: `[from the area side, to it]` (the
    /// stub's boundary is the edge's `a`).
    link_bytes: [[u64; 8]; 2],
    /// Requests the Sybils dropped or answered falsely.
    sybil_hits: u64,
    /// Type-5 envelopes over watched links by DHT op, `[from the area side, to it]`.
    link_ops: [[u64; 8]; 2],
}

impl ScaleSim {
    fn new(topo: Topology, seed: u64) -> ScaleSim {
        let n = topo.n;
        let mut cfg = NodeConfig::new();
        cfg.relay = true;
        cfg.relay_sessions = true;
        let mut links: Vec<Vec<Link>> = vec![Vec::new(); n];
        for e in &topo.edges {
            let mut params = link(e.cost, e.bps);
            params.prefix_depth = e.prefix_depth;
            let (ka, kb) = (links[e.a].len() as IfaceId, links[e.b].len() as IfaceId);
            links[e.a].push(Link {
                peer: e.b,
                peer_if: kb,
                delay_us: e.delay_ms * 1000,
                params,
                backbone: e.backbone,
                bps: e.bps,
                cut: false,
                watch: e.watch,
            });
            links[e.b].push(Link {
                peer: e.a,
                peer_if: ka,
                delay_us: e.delay_ms * 1000,
                params,
                backbone: e.backbone,
                bps: e.bps,
                cut: false,
                watch: e.watch,
            });
        }
        let busy = links.iter().map(|l| vec![0; l.len()]).collect();
        let mut sim = ScaleSim {
            topo,
            nodes: Vec::with_capacity(n),
            addrs: Vec::with_capacity(n),
            dests: Vec::with_capacity(n),
            seeds: Vec::with_capacity(n),
            cfg,
            links,
            down: vec![false; n],
            quiet: vec![false; n],
            now: 0,
            seq: 0,
            heap: BinaryHeap::new(),
            timers: BinaryHeap::new(),
            timer_at: vec![None; n],
            announce_q: BinaryHeap::new(),
            lost_q: BinaryHeap::new(),
            report_lost: true,
            announcing: false,
            rng: XorShift(seed | 1),
            buf: vec![0u8; 2048],
            counters: vec![Counters::default(); n],
            watch: vec![false; n],
            events: vec![Vec::new(); n],
            deliveries: 0,
            certs: vec![None; n],
            grants: vec![None; n],
            global: vec![false; n],
            dht_on: vec![false; n],
            sybil: vec![Sybil::Honest; n],
            sybil_contacts: Vec::new(),
            busy,
            link_bytes: [[0; 8]; 2],
            sybil_hits: 0,
            link_ops: [[0; 8]; 2],
        };
        for i in 0..n {
            let mut s = [0u8; 32];
            XorShift(seed ^ ((i as u64 + 1) * 0x9e37_79b9)).fill_bytes(&mut s);
            sim.seeds.push(s);
            let node = sim.make_node(i);
            let d = sim.nodes.len();
            let mut node = node;
            let dest = node.add_destination(APP).unwrap();
            sim.addrs.push(node.destination_address(dest).unwrap());
            sim.dests.push(dest);
            let _ = d;
            sim.nodes.push(node);
        }
        sim
    }

    fn make_node(&self, i: usize) -> Box<TestNode> {
        let id = Identity::from_seed(&self.seeds[i]);
        let rng =
            XorShift(self.seeds[i][0] as u64 ^ (self.now.wrapping_add(i as u64 + 1) * 0x9e37));
        let mut node = TestNode::new_std(id, rng, self.cfg);
        for (k, l) in self.links[i].iter().enumerate() {
            node.set_interface(k as IfaceId, l.params).unwrap();
        }
        if let Some(c) = self.certs.get(i).copied().flatten() {
            if let Some(g) = self.grants.get(i).copied().flatten() {
                node.set_area_location(Instant(self.now), &c, &g, 0, &[])
                    .unwrap();
            } else {
                node.set_area_cert(Instant(self.now), &c, 0, &[]).unwrap();
            }
        }
        if self.dht_on[i] {
            node.start_dht(Instant(self.now)).unwrap();
        }
        node
    }

    /// The same topology as an area-scoped network (docs/milestone-5.md §7 scenario S): each
    /// area's boundaries hold a certificate of its area key, backbone links are backbone
    /// interfaces, and `global_pct` % of the non-boundary nodes' destinations are global.
    fn new_areas(topo: Topology, seed: u64, global_pct: u64) -> ScaleSim {
        ScaleSim::new_areas_with(topo, seed, global_pct, &[])
    }

    /// [`Self::new_areas`], with `sybils` (backbone relays) running a DHT node that plays the
    /// given role.
    fn new_areas_with(
        topo: Topology,
        seed: u64,
        global_pct: u64,
        sybils: &[(usize, Sybil)],
    ) -> ScaleSim {
        let mut sim = ScaleSim::new(topo, seed);
        for &(i, role) in sybils {
            sim.dht_on[i] = true;
            sim.sybil[i] = role;
        }
        sim.cfg.unix_epoch_ms = 1_800_000_000_000;
        for links in sim.links.iter_mut() {
            for l in links.iter_mut() {
                if l.backbone {
                    l.params.area = kin_net::node::AREA_BACKBONE;
                }
            }
        }
        let n = sim.n();
        let mut keys = std::collections::HashMap::new();
        for &b in &sim.topo.boundaries {
            let a = sim.topo.area_of[b].unwrap();
            let key = keys.entry(a).or_insert_with(|| {
                Identity::from_seed(&[
                    (a % 251) as u8,
                    (a / 251) as u8,
                    0xaa,
                    0x55,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    1,
                ])
            });
            let pk = Identity::from_seed(&sim.seeds[b]).public_key();
            sim.certs[b] = Some(kin_net::area::AreaCert::issue(key, &pk, u32::MAX));
        }
        for i in 0..n {
            let boundary = sim.certs[i].is_some();
            sim.global[i] =
                !boundary && sim.topo.area_of[i].is_some() && sim.rng.next() % 100 < global_pct;
        }
        for i in 0..n {
            let mut node = sim.make_node(i);
            let d = node.add_destination(APP).unwrap();
            node.set_destination_global(d, sim.global[i]).unwrap();
            sim.dests[i] = d;
            sim.nodes[i] = node;
        }
        sim.sybil_contacts = (0..n)
            .filter(|&i| sim.sybil[i] != Sybil::Honest)
            .filter_map(|i| sim.nodes[i].dht().map(|d| d.contact()))
            .collect();
        sim
    }

    /// A new link between live nodes `a` and `b` (a node moving, a direct backbone link).
    fn add_link(&mut self, a: usize, b: usize, delay_ms: u64, bps: u64, cost: u64, backbone: bool) {
        let mut params = link(cost, bps);
        if backbone {
            params.area = kin_net::node::AREA_BACKBONE;
        }
        let (ka, kb) = (self.links[a].len(), self.links[b].len());
        for (x, y, ky) in [(a, b, kb), (b, a, ka)] {
            self.links[x].push(Link {
                peer: y,
                peer_if: ky as IfaceId,
                delay_us: delay_ms * 1000,
                params,
                backbone,
                bps,
                cut: false,
                watch: false,
            });
            self.busy[x].push(0);
            let k = self.links[x].len() - 1;
            self.nodes[x].set_interface(k as IfaceId, params).unwrap();
            self.pump(x);
        }
    }

    /// Cuts every link of `i` (it moved away, or its link died).
    fn cut_links(&mut self, i: usize) {
        for k in 0..self.links[i].len() {
            let l = self.links[i][k];
            self.links[i][k].cut = true;
            self.links[l.peer][usize::from(l.peer_if)].cut = true;
        }
    }

    /// A Sybil's DHT node got envelope `pk`: `true` if the Sybil dealt with it (dropped, or a
    /// misleading answer sent), `false` to let its node handle it.
    fn sybil_intercept(&mut self, to: usize, iface: IfaceId, data: &[u8]) -> bool {
        use kin_net::dht::wire::{self, Message, NodeList, Rpc};
        let role = self.sybil[to];
        let Some(me) = self.nodes[to].dht().map(|d| d.contact()) else {
            return false;
        };
        let Ok(env) = wire::parse_envelope(data) else {
            return false;
        };
        let Ok(m) = wire::parse_message(env.body) else {
            return false;
        };
        if env.to.id != me.id || matches!(m.rpc, Rpc::Ping) || !m.rpc.is_request() {
            return false;
        }
        self.sybil_hits += 1;
        if role == Sybil::Drop {
            return true;
        }
        let mut s = self.sybil_contacts.clone();
        let rpc = match m.rpc {
            Rpc::FindNode { target, .. } | Rpc::FindValue { key: target, .. } => {
                s.sort_by_key(|c| target.distance(&c.id));
                s.retain(|c| c.id != me.id);
                s.truncate(wire::MAX_NODES);
                Rpc::Nodes(NodeList::Slice(&s))
            }
            _ => Rpc::Stored(wire::stored::OK),
        };
        let mut buf = vec![0u8; wire::MAX_ENVELOPE + 64];
        let Ok(n) = wire::write_message(
            &mut buf,
            &env.from,
            &me,
            &Message {
                request_id: m.request_id,
                rpc,
            },
        ) else {
            return true;
        };
        let mut out = [0u8; 2048];
        if let Relayed::Send(t) =
            self.nodes[to].relay_packet(Instant(self.now), iface, u16::MAX, &buf[..n], &mut out)
        {
            self.buf[..t.len].copy_from_slice(&out[..t.len]);
            self.deliver(to, t);
        }
        true
    }

    fn n(&self) -> usize {
        self.topo.n
    }

    fn reset_counters(&mut self) {
        self.counters
            .iter_mut()
            .for_each(|c| *c = Counters::default());
    }

    /// Every node announces now and every 5 minutes after, from a random phase.
    fn start_announcing(&mut self) {
        self.announcing = true;
        for i in 0..self.n() {
            let phase = self.rng.next() % ANNOUNCE_PERIOD_US;
            self.announce_q.push(Reverse((self.now + phase, i)));
        }
    }

    /// Node `i` leaves (a crash): packets to and from it are lost, its announces stop.
    fn kill(&mut self, i: usize) {
        self.down[i] = true;
        for l in &self.links[i] {
            if !l.cut && self.report_lost {
                self.lost_q
                    .push(Reverse((self.now + LOST_DETECT_US, i, l.peer, l.peer_if)));
            }
        }
    }

    /// Node `i` comes back with the same identity and links but no routes or sessions, and
    /// announces at once.
    fn revive(&mut self, i: usize) {
        let mut node = self.make_node(i);
        self.dests[i] = node.add_destination(APP).unwrap();
        node.set_destination_global(self.dests[i], self.global[i])
            .unwrap();
        self.nodes[i] = node;
        self.timer_at[i] = None;
        self.down[i] = false;
        self.events[i].clear();
        self.busy[i].iter_mut().for_each(|b| *b = 0);
        self.announce(i);
    }

    /// Churn: `leave` random live nodes go down, `join` random down nodes come back.
    fn churn(&mut self, leave: usize, join: usize) {
        for _ in 0..leave {
            let i = (self.rng.next() % self.n() as u64) as usize;
            self.kill(i);
        }
        for _ in 0..join {
            let i = (self.rng.next() % self.n() as u64) as usize;
            if self.down[i] {
                self.revive(i);
            }
        }
    }

    fn announce(&mut self, i: usize) {
        let d = self.dests[i];
        self.nodes[i].announce(Instant(self.now), d, b"hi").unwrap();
        self.pump(i);
    }

    fn jitter(&mut self) -> u64 {
        self.rng.next() % 200
    }

    fn deliver(&mut self, from: usize, t: Transmit) {
        if self.down[from] {
            return;
        }
        let data = &self.buf[..t.len];
        let ifaces: Vec<usize> = match t.dest {
            Dest::Broadcast => (0..self.links[from].len()).collect(),
            _ => vec![usize::from(t.iface)],
        };
        for k in ifaces {
            let Some(&l) = self.links[from].get(k) else {
                continue;
            };
            let ok = match t.dest {
                Dest::Broadcast => true,
                Dest::Iface { except } => Some(l.peer as u16) != except,
                Dest::Unicast(p) => l.peer == usize::from(p),
            };
            if !ok || self.down[l.peer] || l.cut {
                continue;
            }
            if l.watch {
                let ty = peek_type(data).map_or(0, |tb| tb.packet_type as usize) & 7;
                let dir = usize::from(self.topo.area_of[from].is_none());
                self.link_bytes[dir][ty] += data.len() as u64;
                if ty == 5
                    && let Ok(env) = kin_net::dht::wire::parse_envelope(data)
                    && let Ok(m) = kin_net::dht::wire::parse_message(env.body)
                {
                    self.link_ops[dir][usize::from(m.rpc.op() & 7)] += 1;
                }
            }
            // Serialized at the link's rate, behind what it is already sending.
            let tx = data.len() as u64 * 8 * 1_000_000 / l.bps.max(1);
            let start = self.busy[from][k].max(self.now);
            self.busy[from][k] = start + tx;
            self.seq += 1;
            let at = start + tx + l.delay_us + self.rng.next() % 200;
            self.heap.push(Pkt {
                at,
                seq: self.seq,
                to: l.peer,
                iface: l.peer_if,
                from,
                data: data.to_vec(),
            });
        }
    }

    /// Sends what node `i` has queued, keeps or drops its events, re-arms its timer.
    fn pump(&mut self, i: usize) {
        let now = Instant(self.now);
        while let Some(t) = self.nodes[i].poll_transmit(now, &mut self.buf) {
            self.deliver(i, t);
        }
        while let Some(e) = self.nodes[i].poll_event() {
            if self.watch[i] {
                self.events[i].push((self.now, e));
            }
        }
        let due = self.nodes[i].poll_timeout().map(|t| t.0.max(self.now));
        if due != self.timer_at[i] {
            self.timer_at[i] = due;
            if let Some(d) = due {
                self.timers.push(Reverse((d, i)));
            }
        }
    }

    /// Runs the simulation up to `end` µs (absolute), or until `stop` says so (checked after
    /// every event).
    fn run_until(&mut self, end: u64, mut stop: impl FnMut(&mut ScaleSim) -> bool) {
        let (mut same, mut at) = (0u64, u64::MAX);
        let debug = std::env::var_os("SCALE_DEBUG").is_some();
        loop {
            if debug {
                let nx = [
                    self.heap.peek().map(|p| p.at),
                    self.timers.peek().map(|r| r.0.0),
                ]
                .into_iter()
                .flatten()
                .min();
                if nx == Some(at) {
                    same += 1;
                    if same > 1_000_000 {
                        let p = self.heap.peek().map(|p| {
                            (
                                p.to,
                                p.from,
                                p.data.len(),
                                peek_type(&p.data).map(|t| t.packet_type as u8),
                            )
                        });
                        let t = self.timers.peek().map(|r| r.0);
                        panic!(
                            "stuck at {at}: packet {p:?} timer {t:?} heap {} ",
                            self.heap.len()
                        );
                    }
                } else {
                    same = 0;
                    at = nx.unwrap_or(u64::MAX);
                }
            }
            let p = self.heap.peek().map(|p| p.at);
            let t = self.timers.peek().map(|r| r.0.0);
            let a = self.announce_q.peek().map(|r| r.0.0);
            let l = self.lost_q.peek().map(|r| r.0.0);
            let next = [p, t, a, l].into_iter().flatten().min();
            let Some(next) = next.filter(|&x| x <= end) else {
                self.now = self.now.max(end);
                return;
            };
            self.now = self.now.max(next);
            let now = Instant(self.now);
            if l == Some(next) {
                let Reverse((_, dead, nb, k)) = self.lost_q.pop().unwrap();
                if self.down[dead] && !self.down[nb] {
                    self.nodes[nb].neighbour_lost(now, k, dead as u16);
                    self.pump(nb);
                }
            } else if p == Some(next) {
                let mut pk = self.heap.pop().unwrap();
                if self.down[pk.to] {
                    continue;
                }
                self.deliveries += 1;
                let to = pk.to;
                let ty = (pk.data.first().copied().unwrap_or(0) & 7) as usize;
                // The type is in the low bits of the type byte (`TypeByte::parse`).
                let ty = peek_type(&pk.data).map_or(ty, |tb| tb.packet_type as usize);
                let c = &mut self.counters[to];
                c.rx_pkts[ty & 7] += 1;
                c.rx_bytes[ty & 7] += pk.data.len() as u64;
                let calls = kin_crypto::verify_memo::calls();
                if ty == 5
                    && self.sybil[to] != Sybil::Honest
                    && self.sybil_intercept(to, pk.iface, &pk.data)
                {
                    self.pump(to);
                    continue;
                }
                let mut out = [0u8; 2048];
                let from = pk.from as u16;
                match self.nodes[to].relay_packet(now, pk.iface, from, &pk.data, &mut out) {
                    Relayed::Send(t) => {
                        self.buf[..t.len].copy_from_slice(&out[..t.len]);
                        self.deliver(to, t);
                    }
                    Relayed::Dropped | Relayed::Queued => {}
                    Relayed::No => self.nodes[to].handle_packet(now, pk.iface, from, &mut pk.data),
                }
                self.counters[to].sig_checks += kin_crypto::verify_memo::calls() - calls;
                self.pump(to);
            } else if t == Some(next) {
                let Reverse((due, i)) = self.timers.pop().unwrap();
                if self.timer_at[i] != Some(due) {
                    continue;
                }
                self.timer_at[i] = None;
                // A dead node's timers stop (it comes back as a new node).
                if self.down[i] {
                    continue;
                }
                self.nodes[i].handle_timeout(now);
                self.pump(i);
            } else {
                let Reverse((_, i)) = self.announce_q.pop().unwrap();
                if self.announcing {
                    if !self.down[i] && !self.quiet[i] {
                        self.announce(i);
                    }
                    self.announce_q
                        .push(Reverse((self.now + ANNOUNCE_PERIOD_US, i)));
                }
            }
            if stop(self) {
                return;
            }
        }
    }

    fn run_for(&mut self, ms: u64) {
        self.run_until(self.now + ms * 1000, |_| false);
    }

    fn table_len(&self, i: usize) -> usize {
        self.nodes[i].announces().count()
    }

    /// Whether `i` has a usable route to `j` (a broken entry makes `connect` fail).
    fn knows(&self, i: usize, j: usize) -> bool {
        self.nodes[i]
            .announces()
            .any(|e| e.address == self.addrs[j] && !e.broken)
    }

    /// `a` connects to `x` as a node that has not heard it would: path request (repeated every
    /// second, as a client would), then the handshake. `cold` first restarts `a` with an empty
    /// table. Times are ms from the start; `None` if it didn't happen in 10 s.
    fn trial(&mut self, a: usize, x: usize, cold: bool) -> Trial {
        if cold {
            self.revive_silent(a);
        }
        self.watch[a] = true;
        self.watch[x] = true;
        self.events[a].clear();
        self.events[x].clear();
        let addr = self.addrs[x];
        let t0 = self.now;
        let mut heard = self.knows(a, x).then_some(0);
        for _ in 0..10 {
            if heard.is_some() {
                break;
            }
            let now = Instant(self.now);
            self.nodes[a].request_path(now, &addr).unwrap();
            self.pump(a);
            let end = self.now + 1_000_000;
            self.run_until(end, |s| s.knows(a, x));
            if self.knows(a, x) {
                heard = Some((self.now - t0) / 1000);
            }
        }
        let mut up = None;
        if heard.is_some() {
            let now = Instant(self.now);
            let c = self.nodes[a].connect(now, &addr);
            if std::env::var("SCALE_DEBUG").is_ok() {
                eprintln!("trial {a}->{x}: connect {:?}", c.as_ref().map(|_| ()));
            }
            if let Ok(sid) = c {
                self.pump(a);
                let end = self.now + 10_000_000;
                self.run_until(end, |s| {
                    s.events[a]
                        .iter()
                        .any(|(_, e)| matches!(e, Event::SessionUp(_)))
                });
                if let Some((t, _)) = self.events[a]
                    .iter()
                    .find(|(_, e)| matches!(e, Event::SessionUp(_)))
                {
                    up = Some((*t - t0) / 1000);
                }
                if std::env::var("SCALE_DEBUG").is_ok() {
                    eprintln!(
                        "  up={up:?} events={:?}",
                        self.events[a]
                            .iter()
                            .map(|(t, e)| (
                                *t / 1000,
                                format!("{e:?}").chars().take(120).collect::<String>()
                            ))
                            .collect::<Vec<_>>()
                    );
                }
                let _ = self.nodes[a].close(sid);
                self.pump(a);
                self.run_for(500);
            }
        }
        self.watch[a] = false;
        self.watch[x] = false;
        Trial {
            heard_ms: heard,
            up_ms: up,
        }
    }

    /// `a` reaches `x` as a client would: a path request, a connect (its handshake retried
    /// until the node gives up), and again a second later if it fails, until a session is up;
    /// the ms that took (the session is closed again), or `None` after `limit_ms`.
    fn reach(&mut self, a: usize, x: usize, limit_ms: u64) -> Option<u64> {
        self.watch[a] = true;
        let addr = self.addrs[x];
        let t0 = self.now;
        let mut got = None;
        while self.now - t0 < limit_ms * 1000 {
            self.nodes[a]
                .request_path(Instant(self.now), &addr)
                .unwrap();
            self.pump(a);
            self.run_for(200);
            self.events[a].clear();
            let Ok(sid) = self.nodes[a].connect(Instant(self.now), &addr) else {
                self.run_for(800);
                continue;
            };
            self.pump(a);
            let end = self.now + 20_000_000;
            self.run_until(end, |s| {
                s.events[a].iter().any(|(_, e)| {
                    matches!(e, Event::SessionUp(x) | Event::SessionClosed(x, _) if *x == sid)
                })
            });
            let up = self.events[a]
                .iter()
                .any(|(_, e)| matches!(e, Event::SessionUp(x) if *x == sid));
            let _ = self.nodes[a].close(sid);
            self.pump(a);
            if up {
                got = Some((self.now - t0) / 1000);
                break;
            }
            self.run_for(800);
        }
        self.watch[a] = false;
        self.run_for(300);
        got
    }

    /// Node `x` moves to area `to`: its links are cut, and it gets `links` new ones to random
    /// ordinary nodes there and starts again (a device carried to another network); the
    /// caller makes it announce. Returns false if it couldn't be linked.
    fn move_to_area(&mut self, x: usize, to: usize, links: usize) -> bool {
        let members: Vec<usize> = (0..self.n())
            .filter(|&i| {
                self.topo.area_of[i] == Some(to) && self.certs[i].is_none() && !self.down[i]
            })
            .filter(|&i| self.links[i].len() < MAX_DEGREE)
            .collect();
        if members.len() < links || self.links[x].len() + links > MAX_DEGREE {
            return false;
        }
        self.cut_links(x);
        let mut picked = Vec::new();
        while picked.len() < links {
            let y = members[(self.rng.next() % members.len() as u64) as usize];
            if !picked.contains(&y) {
                picked.push(y);
                self.add_link(x, y, 5, 1_000_000_000, 1, false);
            }
        }
        self.topo.area_of[x] = Some(to);
        self.revive_silent(x);
        true
    }

    /// Like [`Self::revive`] but doesn't announce.
    fn revive_silent(&mut self, i: usize) {
        let mut node = self.make_node(i);
        self.dests[i] = node.add_destination(APP).unwrap();
        node.set_destination_global(self.dests[i], self.global[i])
            .unwrap();
        self.nodes[i] = node;
        self.timer_at[i] = None;
        self.down[i] = false;
        self.events[i].clear();
        self.pump(i);
    }
}

#[derive(Clone, Copy, Debug)]
struct Trial {
    heard_ms: Option<u64>,
    up_ms: Option<u64>,
}

/// Resident set size in bytes (Linux; 0 elsewhere).
fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(0, |p| p * 4096)
}

fn percentile(v: &mut [u64], p: usize) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[(v.len() - 1) * p / 100])
}

/// One row of the §1 baseline table.
#[derive(Debug, Default)]
struct Baseline {
    n: usize,
    edges: usize,
    mean_degree: f64,
    /// Per node, extrapolated to one hour from the measured window.
    announce_bytes_h: f64,
    announce_pkts_h: f64,
    all_rx_bytes_h: f64,
    sig_checks_h: f64,
    table_mean: f64,
    table_p50: u64,
    table_max: u64,
    /// Share of nodes whose path table is full (2 048).
    at_cap_pct: f64,
    /// `(trials, connected, heard p50/p95 ms, up p50/p95 ms)`.
    cold: TrialStats,
    miss: TrialStats,
    rss_per_node: u64,
    node_size: usize,
    wall_s: f64,
    deliveries: u64,
    real_verifications: u64,
}

#[derive(Debug, Default)]
struct TrialStats {
    trials: usize,
    heard: usize,
    up: usize,
    heard_p50: Option<u64>,
    heard_p95: Option<u64>,
    up_p50: Option<u64>,
    up_p95: Option<u64>,
}

fn trial_stats(ts: &[Trial]) -> TrialStats {
    let mut h: Vec<u64> = ts.iter().filter_map(|t| t.heard_ms).collect();
    let mut u: Vec<u64> = ts.iter().filter_map(|t| t.up_ms).collect();
    TrialStats {
        trials: ts.len(),
        heard: h.len(),
        up: u.len(),
        heard_p50: percentile(&mut h, 50),
        heard_p95: percentile(&mut h, 95),
        up_p50: percentile(&mut u, 50),
        up_p95: percentile(&mut u, 95),
    }
}

/// Runs a flat network of about `n` nodes: `warm_periods` announce periods of warm-up, one
/// measured period, then connect trials. Prints progress to stderr when `verbose`.
fn flat_baseline(n: usize, seed: u64, warm_periods: u64, trials: usize, verbose: bool) -> Baseline {
    let wall = std::time::Instant::now();
    let rss0 = rss_bytes();
    let topo = Topology::generate(TopoParams::flat(n), seed);
    let (edges, mean_degree) = (topo.edges.len(), topo.mean_degree());
    let mut sim = ScaleSim::new(topo, seed);
    let n = sim.n();
    let rss_build = rss_bytes();
    if verbose {
        eprintln!(
            "  built {n} nodes, {edges} links in {:.1}s",
            wall.elapsed().as_secs_f64()
        );
    }
    // Late joiners for the cold-start trials: absent (and silent) until their trial, so no
    // node holds a route through them (a restarted relay would leave stale ones, which is a
    // different test).
    let mut late: Vec<usize> = Vec::new();
    while late.len() < trials.min(n / 10) {
        let i = (sim.rng.next() % n as u64) as usize;
        if !late.contains(&i) {
            late.push(i);
            sim.kill(i);
            sim.quiet[i] = true;
        }
    }
    sim.start_announcing();
    for p in 0..warm_periods {
        sim.run_for(ANNOUNCE_PERIOD_US / 1000);
        if verbose {
            eprintln!(
                "  warm-up {}/{warm_periods} done, {} deliveries, {:.0}s",
                p + 1,
                sim.deliveries,
                wall.elapsed().as_secs_f64()
            );
        }
    }
    sim.reset_counters();
    let window_us = ANNOUNCE_PERIOD_US;
    sim.run_for(window_us / 1000);
    let scale = 3_600_000_000.0 / window_us as f64 / n as f64;
    let sum = |f: &dyn Fn(&Counters) -> u64| sim.counters.iter().map(f).sum::<u64>() as f64 * scale;
    let mut b = Baseline {
        n,
        edges,
        mean_degree,
        announce_bytes_h: sum(&|c| c.rx_bytes[T_ANNOUNCE]),
        announce_pkts_h: sum(&|c| c.rx_pkts[T_ANNOUNCE]),
        all_rx_bytes_h: sum(&|c| c.rx_bytes.iter().sum()),
        sig_checks_h: sum(&|c| c.sig_checks),
        ..Baseline::default()
    };
    let mut sizes: Vec<u64> = (0..n).map(|i| sim.table_len(i) as u64).collect();
    b.table_mean = sizes.iter().sum::<u64>() as f64 / n as f64;
    b.at_cap_pct = 100.0 * sizes.iter().filter(|&&s| s >= 2048).count() as f64 / n as f64;
    b.table_max = *sizes.iter().max().unwrap();
    b.table_p50 = percentile(&mut sizes, 50).unwrap();
    b.rss_per_node = rss_bytes().saturating_sub(rss0) / n as u64;
    let _ = rss_build;
    b.node_size = std::mem::size_of::<TestNode>();
    if verbose {
        eprintln!("  measured; table mean {:.0}; trials…", b.table_mean);
    }
    // Connect trials: a cold start (empty table), and a node that hasn't heard `x` (if any).
    let mut cold = Vec::new();
    let mut miss = Vec::new();
    for &a in &late {
        let x = (sim.rng.next() % n as u64) as usize;
        if sim.down[x] || sim.quiet[x] {
            continue;
        }
        cold.push(sim.trial(a, x, true));
    }
    for _ in 0..trials {
        let a = (sim.rng.next() % n as u64) as usize;
        if sim.down[a] || sim.quiet[a] {
            continue;
        }
        let mut x = None;
        for _ in 0..50 {
            let c = (sim.rng.next() % n as u64) as usize;
            if c != a && !sim.down[c] && !sim.quiet[c] && !sim.knows(a, c) {
                x = Some(c);
                break;
            }
        }
        if let Some(x) = x {
            miss.push(sim.trial(a, x, false));
        }
    }
    b.cold = trial_stats(&cold);
    b.miss = trial_stats(&miss);
    b.wall_s = wall.elapsed().as_secs_f64();
    b.deliveries = sim.deliveries;
    b.real_verifications = kin_crypto::verify_memo::misses();
    b
}

fn print_baseline_header() {
    println!(
        "{:>5} {:>6} {:>4} | {:>10} {:>9} {:>9} | {:>6} {:>6} {:>6} {:>5} | {:>13} {:>13} | {:>13} {:>13} | {:>7} {:>6}",
        "nodes",
        "links",
        "deg",
        "ann KB/h",
        "ann pkt/h",
        "sigs/h",
        "tbl avg",
        "tbl p50",
        "tbl max",
        "cap%",
        "cold heard ms",
        "cold conn ms",
        "miss heard ms",
        "miss conn ms",
        "KB/node",
        "wall s"
    );
}

fn print_baseline(b: &Baseline) {
    let f = |s: &TrialStats, up: bool| {
        let (n, p50, p95) = if up {
            (s.up, s.up_p50, s.up_p95)
        } else {
            (s.heard, s.heard_p50, s.heard_p95)
        };
        match p50 {
            Some(p50) => format!("{}/{} {}/{}", n, s.trials, p50, p95.unwrap()),
            None => format!("{}/{} -", n, s.trials),
        }
    };
    println!(
        "{:>5} {:>6} {:>4.1} | {:>10.0} {:>9.0} {:>9.0} | {:>6.0} {:>6} {:>6} {:>5.0} | {:>13} {:>13} | {:>13} {:>13} | {:>7} {:>6.0}",
        b.n,
        b.edges,
        b.mean_degree,
        b.announce_bytes_h / 1024.0,
        b.announce_pkts_h,
        b.sig_checks_h,
        b.table_mean,
        b.table_p50,
        b.table_max,
        b.at_cap_pct,
        f(&b.cold, false),
        f(&b.cold, true),
        f(&b.miss, false),
        f(&b.miss, true),
        b.rss_per_node / 1024,
        b.wall_s
    );
}

/// Scenario S of docs/milestone-5.md §7 (or a smaller one): the §1 per-node figures for
/// non-boundary nodes, table sizes, the DHT work, and cross-area connects to global
/// destinations never heard.
#[derive(Debug, Default)]
struct AreaRun {
    n: usize,
    areas: usize,
    boundaries: usize,
    relays: usize,
    sybils: usize,
    sybil_hits: u64,
    globals: usize,
    /// Per non-boundary node per hour.
    announce_bytes_h: f64,
    sig_checks_h: f64,
    all_rx_bytes_h: f64,
    /// Per boundary per hour: everything received, type-5 envelopes, signature checks.
    bnd_rx_bytes_h: f64,
    bnd_env_bytes_h: f64,
    bnd_sig_checks_h: f64,
    /// Per backbone relay per hour: everything, announces (area announces), signature checks.
    relay_rx_bytes_h: f64,
    relay_ann_bytes_h: f64,
    relay_sig_checks_h: f64,
    table_mean: f64,
    table_max: u64,
    /// Backbone relays: per-area route table.
    relay_area_table_max: u64,
    published: u64,
    dht_lookups: u64,
    dht_found: u64,
    cross: TrialStats,
    /// Churn: DHT nodes that left and came back during the trials; trials skipped because an
    /// end's area had no live boundary.
    churn_left: usize,
    churn_joined: usize,
    skipped: usize,
    /// Connects to non-global destinations in another area: tried, came up.
    nonglobal: (usize, usize),
    /// Bytes per hour over the stub's slow link, `[from the stub, to it]`: all, announces,
    /// type-5 envelopes.
    stub_link_h: [(f64, f64, f64); 2],
    /// Trials from the stub area out, and into it.
    stub_out: TrialStats,
    stub_in: TrialStats,
    wall_s: f64,
}

fn bnds_of(is_b: &[bool]) -> Vec<usize> {
    (0..is_b.len()).filter(|&i| is_b[i]).collect()
}

/// What [`area_scenario`] adds to the plain scenario (step 7).
#[derive(Clone, Copy, Debug)]
struct AreaOpts {
    global_pct: u64,
    /// Extra backbone DHT nodes playing Sybils, as a share of all DHT nodes.
    sybil_pct: u64,
    sybil: Sybil,
    /// DHT nodes (boundaries) leaving per hour, in percent; as many come back. The trials are
    /// spread over the hour.
    churn_pct_h: u64,
    nonglobal_trials: usize,
    /// Simulated time between two connect trials.
    trial_gap_ms: u64,
}

impl Default for AreaOpts {
    fn default() -> AreaOpts {
        AreaOpts {
            global_pct: 10,
            sybil_pct: 0,
            sybil: Sybil::Honest,
            churn_pct_h: 0,
            nonglobal_trials: 0,
            trial_gap_ms: 0,
        }
    }
}

fn area_scenario(
    p: TopoParams,
    seed: u64,
    warm_periods: u64,
    trials: usize,
    verbose: bool,
) -> AreaRun {
    area_scenario_opts(p, seed, warm_periods, trials, verbose, AreaOpts::default())
}

fn area_scenario_opts(
    mut p: TopoParams,
    seed: u64,
    warm_periods: u64,
    trials: usize,
    verbose: bool,
    o: AreaOpts,
) -> AreaRun {
    let wall = std::time::Instant::now();
    let honest_dht = p.areas * p.boundaries;
    let n_sybil = if o.sybil == Sybil::Honest {
        0
    } else {
        honest_dht * o.sybil_pct as usize / (100 - o.sybil_pct as usize)
    };
    p.relays += n_sybil;
    let topo = Topology::generate(p, seed);
    // The Sybils are the last relays.
    let sybils: Vec<(usize, Sybil)> = topo.relays[topo.relays.len() - n_sybil..]
        .iter()
        .map(|&i| (i, o.sybil))
        .collect();
    let mut sim = ScaleSim::new_areas_with(topo, seed, o.global_pct, &sybils);
    let n = sim.n();
    let is_b: Vec<bool> = (0..n).map(|i| sim.certs[i].is_some()).collect();
    let relays: Vec<usize> = sim
        .topo
        .relays
        .iter()
        .copied()
        .filter(|&i| sim.sybil[i] == Sybil::Honest)
        .collect();
    if verbose {
        eprintln!(
            "  built {n} nodes ({n_sybil} Sybils) in {:.1}s",
            wall.elapsed().as_secs_f64()
        );
    }
    sim.start_announcing();
    for k in 0..warm_periods {
        sim.run_for(ANNOUNCE_PERIOD_US / 1000);
        if verbose {
            eprintln!(
                "  warm-up {}/{warm_periods}, {:.0}s",
                k + 1,
                wall.elapsed().as_secs_f64()
            );
        }
    }
    // Measured over `SCALE_WINDOW` announce periods (default 1; 12 = an hour, with the DHT's
    // 30-minute republishing in it).
    let window: u64 = std::env::var("SCALE_WINDOW")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    sim.reset_counters();
    sim.link_bytes = [[0; 8]; 2];
    let t_window = sim.now;
    sim.run_for(window * ANNOUNCE_PERIOD_US / 1000);
    let per_h = 3_600_000_000.0 / (window * ANNOUNCE_PERIOD_US) as f64;
    let avg = |sim: &ScaleSim, sel: &dyn Fn(usize) -> bool, f: &dyn Fn(&Counters) -> u64| {
        let v: Vec<u64> = (0..n)
            .filter(|&i| sel(i))
            .map(|i| f(&sim.counters[i]))
            .collect();
        v.iter().sum::<u64>() as f64 / v.len().max(1) as f64 * per_h
    };
    let area_of = sim.topo.area_of.clone();
    let ordinary = |i: usize| !is_b[i] && area_of[i].is_some();
    let bnd = |i: usize| is_b[i];
    let relay = |i: usize| area_of[i].is_none() && sim.sybil[i] == Sybil::Honest;
    let mut r = AreaRun {
        n,
        areas: p.areas,
        boundaries: is_b.iter().filter(|&&b| b).count(),
        relays: relays.len(),
        sybils: n_sybil,
        globals: sim.global.iter().filter(|&&g| g).count(),
        announce_bytes_h: avg(&sim, &ordinary, &|c| c.rx_bytes[T_ANNOUNCE]),
        sig_checks_h: avg(&sim, &ordinary, &|c| c.sig_checks),
        all_rx_bytes_h: avg(&sim, &ordinary, &|c| c.rx_bytes.iter().sum()),
        bnd_rx_bytes_h: avg(&sim, &bnd, &|c| c.rx_bytes.iter().sum()),
        bnd_env_bytes_h: avg(&sim, &bnd, &|c| c.rx_bytes[5]),
        bnd_sig_checks_h: avg(&sim, &bnd, &|c| c.sig_checks),
        relay_rx_bytes_h: avg(&sim, &relay, &|c| c.rx_bytes.iter().sum()),
        relay_ann_bytes_h: avg(&sim, &relay, &|c| c.rx_bytes[T_ANNOUNCE]),
        relay_sig_checks_h: avg(&sim, &relay, &|c| c.sig_checks),
        ..AreaRun::default()
    };
    let sizes: Vec<u64> = (0..n)
        .filter(|&i| ordinary(i))
        .map(|i| sim.table_len(i) as u64)
        .collect();
    r.table_mean = sizes.iter().sum::<u64>() as f64 / sizes.len().max(1) as f64;
    r.table_max = sizes.iter().copied().max().unwrap_or(0);
    r.relay_area_table_max = relays
        .iter()
        .map(|&i| sim.nodes[i].area_routes().count() as u64)
        .max()
        .unwrap_or(0);
    for node in &sim.nodes {
        if let Some(s) = node.boundary_stats() {
            r.published += s.published;
        }
    }
    if verbose {
        eprintln!("  measured, {:.0}s; trials…", wall.elapsed().as_secs_f64());
    }
    if p.stub && verbose {
        let st = sim.topo.boundaries[0];
        let r0 = sim.topo.relays[0];
        let full = |i: usize| sim.nodes[i].stats().relay_queue_full;
        let qf: u64 = relays.iter().map(|&i| full(i)).sum::<u64>()
            + bnds_of(&is_b).iter().map(|&i| full(i)).sum::<u64>();
        eprintln!(
            "  stub boundary {st}: area routes {}, relay {r0} queue-full {}, all backbone queue-full {qf}",
            sim.nodes[st].area_routes().count(),
            full(r0),
        );
        if std::env::var("SCALE_DEBUG").is_ok() {
            eprintln!("  relay stats {:?}", sim.nodes[r0].stats());
            eprintln!("  stub stats {:?}", sim.nodes[st].stats());
            eprintln!("  stub link bytes {:?}", sim.link_bytes);
        }
    }
    let lookups0: (u64, u64) = sim
        .nodes
        .iter()
        .filter_map(|x| x.boundary_stats())
        .fold((0, 0), |a, s| (a.0 + s.lookups, a.1 + s.found));
    // Cross-area connects: an ordinary node to a global destination in another area it
    // hasn't heard.
    let bnds: Vec<usize> = (0..n).filter(|&i| is_b[i]).collect();
    let live_bnd =
        |sim: &ScaleSim, a: Option<usize>| bnds.iter().any(|&b| area_of[b] == a && !sim.down[b]);
    let pick = |sim: &mut ScaleSim,
                from: &dyn Fn(usize) -> bool,
                to: &dyn Fn(&ScaleSim, usize, usize) -> bool| {
        for _ in 0..10_000 {
            let a = (sim.rng.next() % n as u64) as usize;
            if !ordinary(a) || sim.down[a] || !from(a) {
                continue;
            }
            for _ in 0..200 {
                let x = (sim.rng.next() % n as u64) as usize;
                if area_of[x] != area_of[a] && !sim.down[x] && to(sim, a, x) && !sim.knows(a, x) {
                    return Some((a, x));
                }
            }
        }
        None
    };
    let is_global = |sim: &ScaleSim, _a: usize, x: usize| sim.global[x];
    let mut ts = Vec::new();
    let (mut out_ts, mut in_ts) = (Vec::new(), Vec::new());
    let churn_per_h = r.boundaries * o.churn_pct_h as usize / 100;
    let periods = if churn_per_h > 0 { 12 } else { 1 };
    let mut gone: std::collections::VecDeque<usize> = Default::default();
    for k in 0..periods {
        let end = sim.now + ANNOUNCE_PERIOD_US;
        if churn_per_h > 0 {
            // Those that left last period come back (empty: no records, a new DHT table);
            // this period's share leaves.
            for _ in 0..gone.len() {
                let b = gone.pop_front().unwrap();
                sim.revive(b);
                r.churn_joined += 1;
            }
            let leave = churn_per_h * (k + 1) / periods - churn_per_h * k / periods;
            while gone.len() < leave {
                let b = bnds[(sim.rng.next() % bnds.len() as u64) as usize];
                if !sim.down[b] {
                    sim.kill(b);
                    gone.push_back(b);
                    r.churn_left += 1;
                }
            }
        }
        let want = trials * (k + 1) / periods - trials * k / periods;
        for t in 0..want {
            let Some((a, x)) = (if p.stub {
                if t % 2 == 0 {
                    pick(&mut sim, &|a| area_of[a] == Some(0), &is_global)
                } else {
                    pick(&mut sim, &|a| area_of[a] != Some(0), &|s, _, x| {
                        s.global[x] && area_of[x] == Some(0)
                    })
                }
            } else {
                pick(&mut sim, &|_| true, &is_global)
            }) else {
                r.skipped += 1;
                continue;
            };
            if !live_bnd(&sim, area_of[a]) || !live_bnd(&sim, area_of[x]) {
                r.skipped += 1;
                continue;
            }
            let tr = sim.trial(a, x, false);
            sim.run_for(o.trial_gap_ms);
            if p.stub {
                if area_of[a] == Some(0) {
                    out_ts.push(tr)
                } else {
                    in_ts.push(tr)
                }
            }
            ts.push(tr);
        }
        if churn_per_h > 0 {
            sim.run_until(end, |_| false);
            if verbose {
                eprintln!(
                    "  churn hour {}/12: {} left, {} back, {}/{} up so far, {:.0}s",
                    k + 1,
                    r.churn_left,
                    r.churn_joined,
                    ts.iter().filter(|t: &&Trial| t.up_ms.is_some()).count(),
                    ts.len(),
                    wall.elapsed().as_secs_f64()
                );
            }
        }
    }
    for _ in 0..o.nonglobal_trials {
        if let Some((a, x)) = pick(&mut sim, &|_| true, &|s, _, x| {
            !s.global[x] && !is_b[x] && area_of[x].is_some()
        }) {
            let tr = sim.trial(a, x, false);
            r.nonglobal.0 += 1;
            r.nonglobal.1 += usize::from(tr.up_ms.is_some());
        }
    }
    for node in &sim.nodes {
        if let Some(s) = node.boundary_stats() {
            r.dht_lookups += s.lookups;
            r.dht_found += s.found;
        }
    }
    if p.stub && std::env::var("SCALE_DEBUG").is_ok() {
        let st = sim.topo.boundaries[0];
        eprintln!(
            "  after trials: stub boundary {:?}, DHT table {}",
            sim.nodes[st].boundary_stats(),
            sim.nodes[st].dht().map_or(0, |d| d.table().len())
        );
        eprintln!(
            "  stub link bytes since the window {:?}; DHT ops (ping pong find_node nodes find_value value store stored) {:?}",
            sim.link_bytes, sim.link_ops
        );
        eprintln!("  relay stats {:?}", sim.nodes[sim.topo.relays[0]].stats());
    }
    r.dht_lookups -= lookups0.0.min(r.dht_lookups);
    r.dht_found -= lookups0.1.min(r.dht_found);
    // The slow link: from the measured window to the end of the trials (lookups included).
    let link_h = 3_600_000_000.0 / (sim.now - t_window).max(1) as f64;
    for d in 0..2 {
        let b = &sim.link_bytes[d];
        r.stub_link_h[d] = (
            b.iter().sum::<u64>() as f64 * link_h,
            b[T_ANNOUNCE] as f64 * link_h,
            b[5] as f64 * link_h,
        );
    }
    r.sybil_hits = sim.sybil_hits;
    r.cross = trial_stats(&ts);
    r.stub_out = trial_stats(&out_ts);
    r.stub_in = trial_stats(&in_ts);
    r.wall_s = wall.elapsed().as_secs_f64();
    r
}

fn print_area_run(r: &AreaRun) {
    println!(
        "scenario: {} nodes = {} areas, {} boundaries, {} backbone relays, {} global destinations",
        r.n, r.areas, r.boundaries, r.relays, r.globals
    );
    println!(
        "  non-boundary node: announces {:.1} KB/h, {:.0} sig checks/h, all rx {:.1} KB/h, table mean {:.1} max {}",
        r.announce_bytes_h / 1024.0,
        r.sig_checks_h,
        r.all_rx_bytes_h / 1024.0,
        r.table_mean,
        r.table_max
    );
    println!(
        "  boundary: rx {:.1} KB/h (type 5 {:.1} KB/h), {:.0} sig checks/h; backbone relay: rx {:.1} KB/h, {:.0} sig checks/h, area table max {}",
        r.bnd_rx_bytes_h / 1024.0,
        r.bnd_env_bytes_h / 1024.0,
        r.bnd_sig_checks_h,
        r.relay_rx_bytes_h / 1024.0,
        r.relay_sig_checks_h,
        r.relay_area_table_max
    );
    println!(
        "  backbone relay announces rx {:.1} KB/h; Sybil DHT nodes {} (requests dropped or misanswered {})",
        r.relay_ann_bytes_h / 1024.0,
        r.sybils,
        r.sybil_hits
    );
    let c = &r.cross;
    println!(
        "  locators published {}, DHT lookups in the trials {} (found {}); cross-area connects {}/{} up, heard p50/p95 {:?}/{:?} ms, up p50/p95 {:?}/{:?} ms; wall {:.0} s",
        r.published,
        r.dht_lookups,
        r.dht_found,
        c.up,
        c.trials,
        c.heard_p50,
        c.heard_p95,
        c.up_p50,
        c.up_p95,
        r.wall_s
    );
    if r.churn_left > 0 || r.skipped > 0 {
        println!(
            "  churn: {} DHT nodes left, {} came back; {} trials skipped (an area with no live boundary)",
            r.churn_left, r.churn_joined, r.skipped
        );
    }
    if r.nonglobal.0 > 0 {
        println!(
            "  non-global destinations in another area: {}/{} came up",
            r.nonglobal.1, r.nonglobal.0
        );
    }
    if r.stub_out.trials + r.stub_in.trials > 0 {
        let [o, i] = r.stub_link_h;
        println!(
            "  stub's slow link (50 kbit/s, window + trials): out {:.1} KB/h (announces {:.1}, type 5 {:.1}), in {:.1} KB/h (announces {:.1}, type 5 {:.1}); 2 % of the link = 439.5 KB/h each way",
            o.0 / 1024.0,
            o.1 / 1024.0,
            o.2 / 1024.0,
            i.0 / 1024.0,
            i.1 / 1024.0,
            i.2 / 1024.0
        );
        let (a, b) = (&r.stub_out, &r.stub_in);
        println!(
            "  from the stub area {}/{} up (p95 {:?} ms), into it {}/{} up (p95 {:?} ms)",
            a.up, a.trials, a.up_p95, b.up, b.trials, b.up_p95
        );
    }
}

/// Parameters for a 3-tier hierarchical location network (`region.provider.area`,
/// docs/milestone-5.5.md §9).
#[derive(Clone, Copy, Debug)]
struct HierParams {
    /// Total regions (`1..=regions`), all instantiated in the Tier-1 global core.
    regions: usize,
    /// Providers per region (`R.1..=R.providers_per_region`).
    providers_per_region: usize,
    /// Leaf areas per provider (`R.P.1..=R.P.leaves_per_provider`).
    leaves_per_provider: usize,
    /// Number of regions whose full `providers_per_region` Tier-2 mesh is instantiated.
    active_regions: usize,
    /// Number of providers per active region whose full `leaves_per_provider` Tier-3 mesh is instantiated.
    active_providers_per_region: usize,
    /// Redundant border / boundary relays per prefix / leaf area (1 or 2).
    boundaries: usize,
    /// Global endpoints placed in distinct leaf areas inside each active provider.
    endpoints_per_active_provider: usize,
    /// Install signed inter-region path segments (plus cheaper forged & out-of-policy decoys)
    /// on active leaf boundaries (docs/milestone-5.5.md §9, `m55-signed-paths`).
    signed_paths: bool,
}

#[derive(Debug)]
struct HierRun {
    total_leaf_areas: usize,
    simulated_nodes: usize,
    t1_table_max: usize,
    t2_table_max: usize,
    t3_table_max: usize,
    bb_table_max: usize,
    leaked_prefixes: usize,
    path_seg_routed: u64,
    path_seg_rejected: u64,
    cross: TrialStats,
    wall_s: f64,
}

/// Runs a 3-tier hierarchical location network with real `Node` relays, real Ed25519 `AreaCert` +
/// `LocationGrant` delegation, real `prefix_depth` filtering, and real DHT identity → location
/// lookups across same-provider, cross-provider, and cross-region pairs.
fn hierarchical_location_scenario(p: HierParams, seed: u64, trials: usize) -> HierRun {
    use kin_net::area::{AreaCert, AreaId, Location, LocationGrant};

    let t0 = std::time::Instant::now();
    let mut rng = XorShift(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut edges: Vec<Edge> = Vec::new();
    let mut deg: Vec<usize> = Vec::new();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    let mut area_of: Vec<Option<usize>> = Vec::new();
    let mut boundaries: Vec<usize> = Vec::new();
    let mut tier: Vec<u8> = Vec::new(); // 1=T1, 2=T2, 3=T3, 0=endpoint
    let mut node_loc: Vec<Option<Location>> = Vec::new();

    let alloc_node = |deg: &mut Vec<usize>,
                      area_of: &mut Vec<Option<usize>>,
                      tier: &mut Vec<u8>,
                      node_loc: &mut Vec<Option<Location>>,
                      t: u8,
                      loc: Option<Location>,
                      a_idx: Option<usize>|
     -> usize {
        let id = deg.len();
        deg.push(0);
        area_of.push(a_idx);
        tier.push(t);
        node_loc.push(loc);
        id
    };

    #[allow(clippy::too_many_arguments)]
    fn add_edge(
        edges: &mut Vec<Edge>,
        deg: &mut [usize],
        seen: &mut HashSet<(usize, usize)>,
        a: usize,
        b: usize,
        delay_ms: u64,
        backbone: bool,
        prefix_depth: u8,
    ) -> bool {
        let k = (a.min(b), a.max(b));
        if a == b || deg[a] >= MAX_DEGREE || deg[b] >= MAX_DEGREE || !seen.insert(k) {
            return false;
        }
        deg[a] += 1;
        deg[b] += 1;
        edges.push(Edge {
            a,
            b,
            delay_ms,
            bps: 1_000_000_000,
            cost: 1,
            backbone,
            prefix_depth,
            watch: false,
        });
        true
    }

    // Connects a slice of nodes into a connected ring + random chords up to ~4 links per node,
    // all on a backbone layer with `prefix_depth`.
    let connect_mesh = |edges: &mut Vec<Edge>,
                        deg: &mut [usize],
                        seen: &mut HashSet<(usize, usize)>,
                        nodes: &[usize],
                        d_min: u64,
                        d_span: u64,
                        prefix_depth: u8,
                        rng: &mut XorShift| {
        let m = nodes.len();
        if m < 2 {
            return;
        }
        // Spanning ring ensures 2-edge connectivity.
        for i in 0..m {
            let a = nodes[i];
            let b = nodes[(i + 1) % m];
            let d = d_min + rng.next() % d_span.max(1);
            add_edge(edges, deg, seen, a, b, d, true, prefix_depth);
        }
        // Random chords (target degree ~4 within this layer).
        if m > 3 {
            for &a in nodes {
                for _ in 0..2 {
                    let b = nodes[(rng.next() % m as u64) as usize];
                    let d = d_min + rng.next() % d_span.max(1);
                    add_edge(edges, deg, seen, a, b, d, true, prefix_depth);
                }
            }
        }
    };

    // 1. Tier-1 Regional Border Relays for ALL `p.regions` regions.
    let mut t1_by_region: Vec<Vec<usize>> = Vec::with_capacity(p.regions);
    let mut all_t1: Vec<usize> = Vec::new();
    for r in 1..=p.regions {
        let loc = Location::region(r as u16).unwrap();
        let mut group = Vec::new();
        for _ in 0..p.boundaries {
            let idx = alloc_node(&mut deg, &mut area_of, &mut tier, &mut node_loc, 1, Some(loc), None);
            boundaries.push(idx);
            group.push(idx);
            all_t1.push(idx);
        }
        t1_by_region.push(group);
    }
    connect_mesh(&mut edges, &mut deg, &mut seen, &all_t1, 15, 25, 1, &mut rng);

    // 2. Tier-2 Provider Border Relays for `p.active_regions` regions (full `providers_per_region` each).
    let mut endpoints: Vec<(usize, Location)> = Vec::new();
    let mut next_leaf_idx = 0usize;
    for r in 1..=p.active_regions.min(p.regions) {
        let mut region_mesh: Vec<usize> = t1_by_region[r - 1].clone();
        let mut t2_by_prov: Vec<Vec<usize>> = Vec::with_capacity(p.providers_per_region);
        for pr in 1..=p.providers_per_region {
            let loc = Location::provider(r as u16, pr as u16).unwrap();
            let mut group = Vec::new();
            for _ in 0..p.boundaries {
                let idx = alloc_node(&mut deg, &mut area_of, &mut tier, &mut node_loc, 2, Some(loc), None);
                boundaries.push(idx);
                group.push(idx);
                region_mesh.push(idx);
            }
            t2_by_prov.push(group);
        }
        connect_mesh(&mut edges, &mut deg, &mut seen, &region_mesh, 5, 10, 2, &mut rng);

        // 3. Tier-3 Leaf Area Boundaries for `p.active_providers_per_region` providers
        //    (full `leaves_per_provider` each).
        for pr in 1..=p.active_providers_per_region.min(p.providers_per_region) {
            let mut prov_mesh: Vec<usize> = t2_by_prov[pr - 1].clone();
            let step = (p.leaves_per_provider / p.endpoints_per_active_provider.max(1)).max(1);
            let mut eps_placed = 0usize;
            for lf in 1..=p.leaves_per_provider {
                let loc = Location::area(r as u16, pr as u16, lf as u16).unwrap();
                let a_id = next_leaf_idx;
                next_leaf_idx += 1;
                let mut leaf_bnds = Vec::new();
                for _ in 0..p.boundaries {
                    let idx = alloc_node(
                        &mut deg,
                        &mut area_of,
                        &mut tier,
                        &mut node_loc,
                        3,
                        Some(loc),
                        Some(a_id),
                    );
                    boundaries.push(idx);
                    leaf_bnds.push(idx);
                    prov_mesh.push(idx);
                }
                if eps_placed < p.endpoints_per_active_provider && (lf - 1) % step == 0 {
                    let ep = alloc_node(
                        &mut deg,
                        &mut area_of,
                        &mut tier,
                        &mut node_loc,
                        0,
                        Some(loc),
                        Some(a_id),
                    );
                    for &b in &leaf_bnds {
                        add_edge(&mut edges, &mut deg, &mut seen, ep, b, 2, false, 0);
                    }
                    endpoints.push((ep, loc));
                    eps_placed += 1;
                }
            }
            connect_mesh(&mut edges, &mut deg, &mut seen, &prov_mesh, 2, 4, 3, &mut rng);
        }
    }

    let n = deg.len();
    let topo = Topology {
        n,
        area_of,
        boundaries: boundaries.clone(),
        relays: Vec::new(),
        edges,
    };
    let mut sim = ScaleSim::new(topo, seed);
    sim.cfg.unix_epoch_ms = 1_800_000_000_000;
    for links in sim.links.iter_mut() {
        for l in links.iter_mut() {
            if l.backbone {
                l.params.area = kin_net::node::AREA_BACKBONE;
            }
        }
    }

    // Issue hierarchical keys, AreaCerts, and LocationGrants: root -> region -> provider -> leaf.
    let key_for = |tag: u8, r: u16, pr: u16, lf: u16| -> Identity {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[1..3].copy_from_slice(&r.to_be_bytes());
        s[3..5].copy_from_slice(&pr.to_be_bytes());
        s[5..7].copy_from_slice(&lf.to_be_bytes());
        s[31] = 0x5a;
        Identity::from_seed(&s)
    };
    for &b in &boundaries {
        let loc = node_loc[b].unwrap();
        let (parent_key, area_key) = match loc.depth {
            1 => (key_for(0, 0, 0, 0), key_for(1, loc.region, 0, 0)),
            2 => (
                key_for(1, loc.region, 0, 0),
                key_for(2, loc.region, loc.provider, 0),
            ),
            _ => (
                key_for(2, loc.region, loc.provider, 0),
                key_for(3, loc.region, loc.provider, loc.area),
            ),
        };
        let pk = Identity::from_seed(&sim.seeds[b]).public_key();
        sim.certs[b] = Some(AreaCert::issue(&area_key, &pk, u32::MAX));
        sim.grants[b] = Some(LocationGrant::issue(
            &parent_key,
            &area_key.public_key(),
            loc,
            u32::MAX,
        ));
    }
    for &(ep, _) in &endpoints {
        sim.global[ep] = true;
    }
    for i in 0..n {
        let mut node = sim.make_node(i);
        let d = node.add_destination(APP).unwrap();
        node.set_destination_global(d, sim.global[i]).unwrap();
        sim.dests[i] = d;
        sim.nodes[i] = node;
    }

    // Warm up: boundaries announce prefixes, endpoints learn their locations, DHT bootstraps and
    // publishes endpoint locators.
    sim.start_announcing();
    sim.run_for(2 * ANNOUNCE_PERIOD_US / 1000);

    // Optional signed inter-region path segments (`m55-signed-paths`): install valid direct and
    // transit segments on active Tier-3 leaf boundaries, plus cheaper forged and out-of-policy
    // decoy segments to verify none of the decoys are ever accepted or selected.
    if p.signed_paths {
        use kin_net::path_seg::{PathSegment, TransitPolicy};
        let active_r = p.active_regions.min(p.regions);
        let transit_r = if p.regions >= 3 { 3u16 } else { 1u16 };
        let rogue_key = key_for(0xee, 99, 99, 99);
        let now = Instant(sim.now);
        for i in 0..n {
            if tier[i] != 3 {
                continue;
            }
            let my_loc = node_loc[i].unwrap();
            let my_r = my_loc.region;
            let k_src = key_for(1, my_r, 0, 0);
            for dst_r in 1..=active_r as u16 {
                if dst_r == my_r {
                    continue;
                }
                let k_dst = key_for(1, dst_r, 0, 0);
                let l_src = Location::region(my_r).unwrap();
                let l_dst = Location::region(dst_r).unwrap();
                // Valid signed segment (direct or via region 3).
                let mut valid = if p.regions >= 3 && transit_r != my_r && transit_r != dst_r {
                    let l_tr = Location::region(transit_r).unwrap();
                    let k_tr = key_for(1, transit_r, 0, 0);
                    let mut s = PathSegment::start(
                        &k_src,
                        l_src,
                        Some(l_tr),
                        TransitPolicy::TRANSIT_ANY,
                        10,
                        u32::MAX,
                    );
                    s.extend(
                        &k_tr,
                        l_tr,
                        Some(l_dst),
                        TransitPolicy::TRANSIT_ANY,
                        10,
                        u32::MAX,
                    )
                    .unwrap();
                    s.extend(
                        &k_dst,
                        l_dst,
                        None,
                        TransitPolicy::TRANSIT_ANY,
                        10,
                        u32::MAX,
                    )
                    .unwrap();
                    s
                } else {
                    let mut s = PathSegment::start(
                        &k_src,
                        l_src,
                        Some(l_dst),
                        TransitPolicy::TRANSIT_ANY,
                        10,
                        u32::MAX,
                    );
                    s.extend(
                        &k_dst,
                        l_dst,
                        None,
                        TransitPolicy::TRANSIT_ANY,
                        10,
                        u32::MAX,
                    )
                    .unwrap();
                    s
                };
                sim.nodes[i].add_path_segment(now, &valid).unwrap();
                // Cheaper out-of-policy decoy (NO_TRANSIT on transit hop): accepted into table
                // as syntactically valid but must NEVER be selected for cross-region traffic.
                if p.regions >= 3 && transit_r != my_r && transit_r != dst_r {
                    let l_tr = Location::region(transit_r).unwrap();
                    let k_tr = key_for(1, transit_r, 0, 0);
                    let mut decoy_pol = PathSegment::start(
                        &k_src,
                        l_src,
                        Some(l_tr),
                        TransitPolicy::TRANSIT_ANY,
                        1,
                        u32::MAX,
                    );
                    decoy_pol
                        .extend(
                            &k_tr,
                            l_tr,
                            Some(l_dst),
                            TransitPolicy::NO_TRANSIT,
                            1,
                            u32::MAX,
                        )
                        .unwrap();
                    decoy_pol
                        .extend(
                            &k_dst,
                            l_dst,
                            None,
                            TransitPolicy::TRANSIT_ANY,
                            1,
                            u32::MAX,
                        )
                        .unwrap();
                    sim.nodes[i].add_path_segment(now, &decoy_pol).unwrap();
                }
                // Cheaper forged wrong-key decoy: must be rejected by add_path_segment.
                let mut forged = PathSegment::start(
                    &rogue_key,
                    l_src,
                    Some(l_dst),
                    TransitPolicy::TRANSIT_ANY,
                    1,
                    u32::MAX,
                );
                forged
                    .extend(
                        &k_dst,
                        l_dst,
                        None,
                        TransitPolicy::TRANSIT_ANY,
                        1,
                        u32::MAX,
                    )
                    .unwrap();
                assert!(sim.nodes[i].add_path_segment(now, &forged).is_err());
                let _ = &mut valid;
            }
        }
    }

    // Check backbone table sizes and verify zero prefix leakage across tiers.
    let (mut t1_max, mut t2_max, mut t3_max, mut leaked) = (0usize, 0usize, 0usize, 0usize);
    for i in 0..n {
        let cnt = sim.nodes[i].bb_area_count();
        match tier[i] {
            1 => {
                t1_max = t1_max.max(cnt);
                let my_r = node_loc[i].unwrap().region;
                for e in sim.nodes[i].area_routes() {
                    if let Some(loc) = e.area().and_then(|a| Location::from_area_id(&AreaId(a)))
                        && (loc.depth == 3 || (loc.depth == 2 && loc.region != my_r))
                    {
                        leaked += 1;
                    }
                }
            }
            2 => {
                t2_max = t2_max.max(cnt);
                let my_loc = node_loc[i].unwrap();
                for e in sim.nodes[i].area_routes() {
                    if let Some(loc) = e.area().and_then(|a| Location::from_area_id(&AreaId(a)))
                        && ((loc.depth == 2 && loc.region != my_loc.region)
                            || (loc.depth == 3
                                && (loc.region != my_loc.region
                                    || loc.provider != my_loc.provider)))
                    {
                        leaked += 1;
                    }
                }
            }
            3 => {
                t3_max = t3_max.max(cnt);
                let my_loc = node_loc[i].unwrap();
                for e in sim.nodes[i].area_routes() {
                    if let Some(loc) = e.area().and_then(|a| Location::from_area_id(&AreaId(a)))
                        && ((loc.depth == 2 && loc.region != my_loc.region)
                            || (loc.depth == 3
                                && (loc.region != my_loc.region
                                    || loc.provider != my_loc.provider)))
                    {
                        leaked += 1;
                    }
                }
            }
            _ => {}
        }
    }

    // Run cross-area connect trials across endpoints (mixing same-provider, cross-provider, and
    // cross-region pairs).
    let mut results = Vec::with_capacity(trials);
    for t in 0..trials {
        let a_idx = (sim.rng.next() % endpoints.len() as u64) as usize;
        let mut b_idx = (sim.rng.next() % endpoints.len() as u64) as usize;
        // Ensure distinct leaf areas; bias half the trials to cross-region pairs.
        for _ in 0..32 {
            let (la, lb) = (endpoints[a_idx].1, endpoints[b_idx].1);
            let want_cross_region = t % 2 == 0;
            if la != lb && (!want_cross_region || la.region != lb.region) {
                break;
            }
            b_idx = (b_idx + 1) % endpoints.len();
        }
        let (a, x) = (endpoints[a_idx].0, endpoints[b_idx].0);
        results.push(sim.trial(a, x, false));
        sim.run_for(200);
    }

    let path_seg_routed: u64 = sim.nodes.iter().map(|n| n.stats().path_seg_routed).sum();
    let path_seg_rejected: u64 = sim.nodes.iter().map(|n| n.stats().path_seg_rejected).sum();

    HierRun {
        total_leaf_areas: p.regions * p.providers_per_region * p.leaves_per_provider,
        simulated_nodes: n,
        t1_table_max: t1_max,
        t2_table_max: t2_max,
        t3_table_max: t3_max,
        bb_table_max: t1_max.max(t2_max).max(t3_max),
        leaked_prefixes: leaked,
        path_seg_routed,
        path_seg_rejected,
        cross: trial_stats(&results),
        wall_s: t0.elapsed().as_secs_f64(),
    }
}
