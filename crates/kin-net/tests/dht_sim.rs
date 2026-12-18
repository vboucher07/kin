//! In-process simulation of a DHT of boundaries (docs/milestone-5.md §3, step 3): 200 and 5 000
//! nodes, all directly connected, envelopes delivered through an event queue with 50 ± 20 ms of
//! latency. Scenarios: a healthy network, churn (10 % of the nodes leave and as many join over an
//! hour), and 20 % Sybil nodes that drop or misroute requests. Each prints lookup success, RPC
//! rounds, requests and latency.
//!
//! The 200-node runs are ordinary tests; the 5 000-node ones are `#[ignore = "scale"]`:
//! `cargo test --release -p retirust --test dht_sim -- --ignored --nocapture`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use kin_net::area::AreaCert;
use kin_net::dht::AreaId;
use kin_net::dht::record::{AreaVerifier, global_announce_bytes as build_global_announce};

fn area_id(k: &kin_net::identity::PublicKey) -> AreaId {
    AreaId::of(k)
}

fn build_area_cert(
    area: &Identity,
    boundary: &kin_net::identity::PublicKey,
    expires: u32,
) -> [u8; kin_net::area::CERT_LEN] {
    AreaCert::issue(area, boundary, expires).to_bytes()
}
use kin_net::dht::record::{self, KIND_LOCATOR};
use kin_net::dht::wire::{self, Message, NodeList, Rpc};
use kin_net::dht::{Contact, Dht, DhtConfig, DhtId, Event, LookupId};
use kin_net::identity::{Address, Identity, NameHash};
use kin_net::rng::Rng;
use kin_net::time::Instant;

const UNIX: u64 = 1_800_000_000;
const MS: u64 = 1000;
const MIN: u64 = 60 * 1000 * MS;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Honest,
    /// Answers PINGs (so it gets into tables), drops every other request.
    SybilDrop,
    /// Answers PINGs, answers every lookup with the Sybils closest to the target, and claims to
    /// store records it throws away.
    SybilMisroute,
}

struct SimNode {
    dht: Dht<AreaVerifier>,
    id: Identity,
    area_key: Identity,
    role: Role,
    up: bool,
    timer: Option<Instant>,
}

struct Sim {
    nodes: Vec<SimNode>,
    by_id: HashMap<DhtId, usize>,
    sybils: Vec<Contact>,
    now: Instant,
    rng: XorShift,
    seq: u64,
    /// (time, seq) → delivery; and timer entries (time, seq, node) with `usize::MAX` packets.
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    packets: HashMap<u64, (usize, usize, Vec<u8>)>,
    lookups: HashMap<(usize, LookupId), Option<Done>>,
    delivered: u64,
}

#[derive(Clone, Copy, Debug)]
struct Done {
    found: bool,
    rounds: u16,
    rpcs: u32,
    latency_ms: u64,
}

impl Sim {
    fn new(seed: u64) -> Sim {
        Sim {
            nodes: Vec::new(),
            by_id: HashMap::new(),
            sybils: Vec::new(),
            now: Instant(0),
            rng: XorShift(seed),
            seq: 0,
            queue: BinaryHeap::new(),
            packets: HashMap::new(),
            lookups: HashMap::new(),
            delivered: 0,
        }
    }

    fn add(&mut self, role: Role) -> usize {
        let i = self.nodes.len();
        let mut seed = [0u8; 32];
        self.rng.fill_bytes(&mut seed);
        let id = Identity::from_seed(&seed);
        self.rng.fill_bytes(&mut seed);
        let area_key = Identity::from_seed(&seed);
        let area = area_id(&area_key.public_key());
        let dht = Dht::new(
            id.public_key(),
            area,
            DhtConfig::default(),
            AreaVerifier::default(),
            self.now,
            UNIX,
        );
        let c = dht.contact();
        self.by_id.insert(c.id, i);
        if role != Role::Honest {
            self.sybils.push(c);
        }
        self.nodes.push(SimNode {
            dht,
            id,
            area_key,
            role,
            up: true,
            timer: None,
        });
        i
    }

    /// Gives node `i` `n` random live contacts, as its first area announces would.
    fn seed_contacts(&mut self, i: usize, n: usize) {
        let live: Vec<usize> = (0..self.nodes.len())
            .filter(|&j| j != i && self.nodes[j].up)
            .collect();
        for _ in 0..n {
            let j = live[self.rng.below(live.len())];
            let pk = self.nodes[j].id.public_key();
            let area = self.nodes[j].dht.contact().area;
            let now = self.now;
            self.nodes[i].dht.add_contact(&pk, area, j as u32, now);
        }
    }

    fn push(&mut self, at: u64, node: usize, pkt: Option<(usize, Vec<u8>)>) {
        self.seq += 1;
        if let Some((from, p)) = pkt {
            self.packets.insert(self.seq, (node, from, p));
        }
        self.queue.push(Reverse((at, self.seq, node)));
    }

    /// Moves node `i`'s output into the queue and re-arms its timer.
    fn flush(&mut self, i: usize) {
        while let Some(t) = self.nodes[i].dht.poll_transmit() {
            let Some(&to) = self.by_id.get(&t.to.id) else {
                continue;
            };
            let delay = 30 * MS + self.rng.below(40_001) as u64;
            let at = self.now.as_us() + delay;
            self.push(at, to, Some((i, t.packet)));
        }
        while let Some(e) = self.nodes[i].dht.poll_event() {
            if let Event::Lookup(r) = e
                && let Some(slot) = self.lookups.get_mut(&(i, r.id))
            {
                let started = slot.map(|d| d.latency_ms).unwrap_or(0);
                *slot = Some(Done {
                    found: r.value.is_some(),
                    rounds: r.rounds,
                    rpcs: r.rpcs,
                    latency_ms: self.now.as_ms() - started,
                });
            }
        }
        let t = self.nodes[i].dht.poll_timeout();
        if t != self.nodes[i].timer {
            self.nodes[i].timer = t;
            if let Some(t) = t {
                self.push(t.as_us().max(self.now.as_us()), i, None);
            }
        }
    }

    fn run_until(&mut self, until_us: u64) {
        while let Some(&Reverse((at, seq, node))) = self.queue.peek() {
            if at > until_us {
                break;
            }
            self.queue.pop();
            self.now = Instant(at);
            let pkt = self.packets.remove(&seq);
            if !self.nodes[node].up {
                continue;
            }
            match pkt {
                Some((_, from, p)) => {
                    self.delivered += 1;
                    self.deliver(node, from, &p);
                }
                None => {
                    // A timer entry: run it only if it is still the node's current deadline.
                    if self.nodes[node].timer != Some(Instant(at)) {
                        continue;
                    }
                    self.nodes[node].timer = None;
                    let n = &mut self.nodes[node];
                    n.dht.handle_timeout(self.now, &n.id, &mut self.rng);
                }
            }
            self.flush(node);
        }
        self.now = Instant(until_us.max(self.now.as_us()));
    }

    fn deliver(&mut self, node: usize, from: usize, p: &[u8]) {
        let role = self.nodes[node].role;
        if role != Role::Honest
            && let Ok(env) = wire::parse_envelope(p)
            && let Ok(m) = wire::parse_message(env.body)
            && !matches!(m.rpc, Rpc::Ping)
            && m.rpc.is_request()
        {
            if role == Role::SybilDrop {
                return;
            }
            let reply = match m.rpc {
                Rpc::FindNode { target, .. } | Rpc::FindValue { key: target, .. } => {
                    let mut s = self.sybils.clone();
                    s.sort_by_key(|c| target.distance(&c.id));
                    s.retain(|c| c.id != self.nodes[node].dht.contact().id);
                    s.truncate(8);
                    let mut buf = vec![0u8; 1200];
                    let me = self.nodes[node].dht.contact();
                    let n = wire::write_message(
                        &mut buf,
                        &env.from,
                        &me,
                        &Message {
                            request_id: m.request_id,
                            rpc: Rpc::Nodes(NodeList::Slice(&s)),
                        },
                    )
                    .unwrap();
                    buf.truncate(n);
                    buf
                }
                _ => {
                    let mut buf = vec![0u8; 100];
                    let me = self.nodes[node].dht.contact();
                    let n = wire::write_message(
                        &mut buf,
                        &env.from,
                        &me,
                        &Message {
                            request_id: m.request_id,
                            rpc: Rpc::Stored(wire::stored::OK),
                        },
                    )
                    .unwrap();
                    buf.truncate(n);
                    buf
                }
            };
            let Some(&to) = self.by_id.get(&env.from.id) else {
                return;
            };
            let at = self.now.as_us() + 50 * MS;
            self.push(at, to, Some((node, reply)));
            return;
        }
        let n = &mut self.nodes[node];
        n.dht
            .handle_packet(self.now, from as u32, p, &n.id, &mut self.rng);
    }

    fn bootstrap(&mut self, i: usize) {
        let now = self.now;
        let n = &mut self.nodes[i];
        n.dht.bootstrap(now, &mut self.rng);
        self.flush(i);
    }

    /// Publishes a locator for a new global destination in node `i`'s area.
    fn publish(&mut self, i: usize) -> DhtId {
        let mut seed = [0u8; 32];
        self.rng.fill_bytes(&mut seed);
        let dest = Identity::from_seed(&seed);
        let area = self.nodes[i].dht.contact().area;
        let name = NameHash::of("sim");
        let ann = build_global_announce(&dest, &name, 1, &area, b"");
        let n = &self.nodes[i];
        let cert = build_area_cert(&n.area_key, &n.id.public_key(), u32::MAX).to_vec();
        let now = self.now;
        let n = &mut self.nodes[i];
        let key = n
            .dht
            .publish_locator(now, &n.id, &mut self.rng, ann, cert)
            .unwrap();
        assert_eq!(key.0, Address::derive(&dest.public_key(), &name).0);
        self.flush(i);
        key
    }

    fn find(&mut self, i: usize, key: DhtId) {
        let now = self.now;
        let id = self.nodes[i]
            .dht
            .find_value(now, &mut self.rng, KIND_LOCATOR, key);
        // Remember the start time in the slot until the result replaces it.
        self.lookups.insert(
            (i, id),
            Some(Done {
                found: false,
                rounds: 0,
                rpcs: 0,
                latency_ms: now.as_ms(),
            }),
        );
        self.lookups
            .get_mut(&(i, id))
            .unwrap()
            .as_mut()
            .unwrap()
            .rounds = u16::MAX;
        self.flush(i);
    }

    fn live_honest(&self) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|&i| self.nodes[i].up && self.nodes[i].role == Role::Honest)
            .collect()
    }
}

struct Scenario {
    nodes: usize,
    sybil: f64,
    sybil_role: Role,
    churn: bool,
    records: usize,
    lookups: usize,
}

#[derive(Debug)]
struct Report {
    success: f64,
    lookups: usize,
    rounds_mean: f64,
    rounds_p95: u16,
    rpcs_mean: f64,
    latency_p95_ms: u64,
    stored_ok: f64,
}

fn run(s: &Scenario, seed: u64) -> Report {
    let mut sim = Sim::new(seed);
    let n_sybil = (s.nodes as f64 * s.sybil).round() as usize;
    for i in 0..s.nodes {
        // Sybils spread evenly through the node list.
        let sybil =
            n_sybil > 0 && i % (s.nodes / n_sybil).max(1) == 0 && sim.sybils.len() < n_sybil;
        sim.add(if sybil { s.sybil_role } else { Role::Honest });
    }
    // Joining: 8 contacts from area announces each, bootstraps spread over 20 s.
    for i in 0..s.nodes {
        sim.seed_contacts(i, 8);
    }
    for i in 0..s.nodes {
        let at = sim.rng.below(20_000) as u64 * MS;
        sim.run_until(at.max(sim.now.as_us()));
        sim.bootstrap(i);
    }
    sim.run_until(120_000 * MS);

    // Publishing.
    let honest = sim.live_honest();
    let mut keys: Vec<(usize, DhtId)> = Vec::new();
    for _ in 0..s.records {
        let p = honest[sim.rng.below(honest.len())];
        let k = sim.publish(p);
        keys.push((p, k));
        let t = sim.now.as_us() + 100 * MS;
        sim.run_until(t);
    }
    sim.run_until(sim.now.as_us() + 20_000 * MS);
    let mut stored = 0usize;
    for (_, k) in &keys {
        let holders = sim
            .nodes
            .iter()
            .filter(|n| n.up && n.dht.store().get(sim.now, KIND_LOCATOR, k).is_some())
            .count();
        stored += holders.min(4);
    }
    let stored_ok = stored as f64 / (4 * keys.len()) as f64;

    if s.churn {
        // An hour with 10 % of the nodes leaving and as many joining, in 10 steps.
        let per_step = (s.nodes / 100).max(1);
        for _ in 0..10 {
            let live = sim.live_honest();
            for _ in 0..per_step {
                let v = live[sim.rng.below(live.len())];
                sim.nodes[v].up = false;
            }
            for _ in 0..per_step {
                let j = sim.add(Role::Honest);
                sim.seed_contacts(j, 8);
                sim.bootstrap(j);
            }
            sim.run_until(sim.now.as_us() + 6 * MIN);
        }
        // Records of publishers that left are legitimately gone soon; don't count them.
        keys.retain(|(p, _)| sim.nodes[*p].up);
    }

    // Lookups from random live honest nodes, spread over 60 s.
    let askers = sim.live_honest();
    for _ in 0..s.lookups {
        let a = askers[sim.rng.below(askers.len())];
        let k = keys[sim.rng.below(keys.len())].1;
        sim.find(a, k);
        let t = sim.now.as_us() + 60_000 * MS / s.lookups as u64;
        sim.run_until(t);
    }
    sim.run_until(sim.now.as_us() + 20_000 * MS);

    let done: Vec<Done> = sim.lookups.values().map(|d| d.unwrap()).collect();
    assert!(
        done.iter().all(|d| d.rounds != u16::MAX),
        "a lookup never ended"
    );
    let ok: Vec<&Done> = done.iter().filter(|d| d.found).collect();
    let mut rounds: Vec<u16> = ok.iter().map(|d| d.rounds).collect();
    rounds.sort_unstable();
    let mut lat: Vec<u64> = ok.iter().map(|d| d.latency_ms).collect();
    lat.sort_unstable();
    let p95 = |n: usize| (n * 95 / 100).min(n.saturating_sub(1));
    Report {
        success: ok.len() as f64 / done.len() as f64,
        lookups: done.len(),
        rounds_mean: rounds.iter().map(|&r| f64::from(r)).sum::<f64>() / rounds.len().max(1) as f64,
        rounds_p95: rounds.get(p95(rounds.len())).copied().unwrap_or(0),
        rpcs_mean: done.iter().map(|d| f64::from(d.rpcs)).sum::<f64>() / done.len() as f64,
        latency_p95_ms: lat.get(p95(lat.len())).copied().unwrap_or(0),
        stored_ok,
    }
}

fn check(name: &str, s: Scenario, min_success: f64) {
    let r = run(&s, 0x9e37_79b9_7f4a_7c15);
    println!(
        "{name}: {:.1} % of {} lookups found, rounds mean {:.2} p95 {}, {:.1} RPCs/lookup, p95 {} ms, {:.1} % of replicas stored",
        r.success * 100.0,
        r.lookups,
        r.rounds_mean,
        r.rounds_p95,
        r.rpcs_mean,
        r.latency_p95_ms,
        r.stored_ok * 100.0
    );
    assert!(r.success >= min_success, "{name}: {r:?}");
}

fn healthy(nodes: usize) -> Scenario {
    Scenario {
        nodes,
        sybil: 0.0,
        sybil_role: Role::Honest,
        churn: false,
        records: 100,
        lookups: 300,
    }
}

#[test]
fn sim_200_healthy() {
    check("200 healthy", healthy(200), 0.99);
}

#[test]
fn sim_200_churn() {
    check(
        "200 churn",
        Scenario {
            churn: true,
            ..healthy(200)
        },
        0.99,
    );
}

#[test]
fn sim_200_sybil_drop() {
    check(
        "200 sybil drop 20 %",
        Scenario {
            sybil: 0.2,
            sybil_role: Role::SybilDrop,
            ..healthy(200)
        },
        0.95,
    );
}

#[test]
fn sim_200_sybil_misroute() {
    check(
        "200 sybil misroute 20 %",
        Scenario {
            sybil: 0.2,
            sybil_role: Role::SybilMisroute,
            ..healthy(200)
        },
        0.95,
    );
}

#[test]
#[ignore = "scale"]
fn sim_5000_healthy() {
    check(
        "5000 healthy",
        Scenario {
            records: 200,
            lookups: 1000,
            ..healthy(5000)
        },
        0.99,
    );
}

#[test]
#[ignore = "scale"]
fn sim_5000_churn() {
    check(
        "5000 churn",
        Scenario {
            churn: true,
            records: 200,
            lookups: 1000,
            ..healthy(5000)
        },
        0.99,
    );
}

#[test]
#[ignore = "scale"]
fn sim_5000_sybil_drop() {
    check(
        "5000 sybil drop 20 %",
        Scenario {
            sybil: 0.2,
            sybil_role: Role::SybilDrop,
            records: 200,
            lookups: 1000,
            ..healthy(5000)
        },
        0.95,
    );
}

#[test]
#[ignore = "scale"]
fn sim_5000_sybil_misroute() {
    check(
        "5000 sybil misroute 20 %",
        Scenario {
            sybil: 0.2,
            sybil_role: Role::SybilMisroute,
            records: 200,
            lookups: 1000,
            ..healthy(5000)
        },
        0.95,
    );
}

/// Record checks hold for what the sim stores (guards the harness itself).
#[test]
fn sim_records_verify() {
    let mut sim = Sim::new(7);
    for _ in 0..3 {
        sim.add(Role::Honest);
    }
    let k = sim.publish(0);
    let r = sim.nodes[0]
        .dht
        .store()
        .get(sim.now, KIND_LOCATOR, &k)
        .unwrap();
    assert!(record::verify_locator(&AreaVerifier::default(), &k, &r.bytes, UNIX, 7200).is_ok());
}
