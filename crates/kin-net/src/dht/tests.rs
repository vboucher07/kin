//! Small in-process networks of [`Dht`] nodes (the 200 / 5 000-node runs are in
//! `tests/dht_sim.rs`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::record::AreaVerifier;
use super::record::tests::{area_id, build_area_cert, build_global_announce};
use super::*;
use crate::identity::NameHash;

const UNIX: u64 = 1_800_000_000;

struct XorShift(u64);

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
    }
}

struct Node {
    dht: Dht<AreaVerifier>,
    id: Identity,
    area_key: Identity,
    up: bool,
}

struct Net {
    nodes: Vec<Node>,
    by_id: BTreeMap<DhtId, usize>,
    by_area: BTreeMap<AreaId, usize>,
    now: Instant,
    rng: XorShift,
    queue: VecDeque<(usize, usize, Vec<u8>)>,
    events: Vec<(usize, Event)>,
    /// Called on every packet in flight; returns false to drop it.
    filter: fn(usize, usize, &mut Vec<u8>) -> bool,
}

impl Net {
    fn new(n: usize, cfg: DhtConfig) -> Net {
        let mut net = Net {
            nodes: Vec::new(),
            by_id: BTreeMap::new(),
            by_area: BTreeMap::new(),
            now: Instant(0),
            rng: XorShift(0x1234_5678),
            queue: VecDeque::new(),
            events: Vec::new(),
            filter: |_, _, _| true,
        };
        for i in 0..n {
            net.add(i, cfg);
        }
        net
    }

    fn add(&mut self, i: usize, cfg: DhtConfig) -> usize {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let id = Identity::from_seed(&seed);
        seed[31] = 1;
        let area_key = Identity::from_seed(&seed);
        let area = area_id(&area_key.public_key());
        let dht = Dht::new(
            id.public_key(),
            area,
            cfg,
            AreaVerifier::default(),
            self.now,
            UNIX,
        );
        let idx = self.nodes.len();
        self.by_id.insert(dht.contact().id, idx);
        self.by_area.insert(area, idx);
        self.nodes.push(Node {
            dht,
            id,
            area_key,
            up: true,
        });
        idx
    }

    /// Neighbour IDs are node indexes: every node is directly connected.
    fn link(&mut self, a: usize, b: usize) {
        let pk = self.nodes[b].id.public_key();
        let area = self.nodes[b].dht.contact().area;
        let now = self.now;
        self.nodes[a].dht.add_contact(&pk, area, b as u32, now);
    }

    fn collect(&mut self) {
        for i in 0..self.nodes.len() {
            while let Some(t) = self.nodes[i].dht.poll_transmit() {
                let to = if t.to.id == DhtId::ANY {
                    self.by_area.get(&t.to.area).copied()
                } else {
                    self.by_id.get(&t.to.id).copied()
                };
                if let Some(to) = to {
                    self.queue.push_back((to, i, t.packet));
                }
            }
            while let Some(e) = self.nodes[i].dht.poll_event() {
                self.events.push((i, e));
            }
        }
    }

    fn run_for(&mut self, ms: u64) {
        let until = self.now.add_ms(ms);
        loop {
            self.collect();
            if self.queue.is_empty() {
                let next = self
                    .nodes
                    .iter()
                    .filter(|n| n.up)
                    .filter_map(|n| n.dht.poll_timeout())
                    .min()
                    .unwrap_or(until);
                if next > until {
                    self.now = until;
                    return;
                }
                self.now = self.now.max(next);
            } else {
                self.now = self.now.add_ms(10);
                let batch: Vec<_> = self.queue.drain(..).collect();
                for (to, from, mut pkt) in batch {
                    if !self.nodes[to].up || !(self.filter)(to, from, &mut pkt) {
                        continue;
                    }
                    let n = &mut self.nodes[to];
                    n.dht
                        .handle_packet(self.now, from as u32, &pkt, &n.id, &mut self.rng);
                }
            }
            let now = self.now;
            for n in self.nodes.iter_mut().filter(|n| n.up) {
                if n.dht.poll_timeout().is_some_and(|t| t <= now) {
                    n.dht.handle_timeout(now, &n.id, &mut self.rng);
                }
            }
        }
    }

    /// Builds a global destination in node `i`'s area and its announce + `i`'s certificate.
    fn destination(&self, i: usize, seq: u64, tag: u8) -> (Vec<u8>, Vec<u8>, DhtId) {
        let dest = Identity::from_seed(&[tag; 32]);
        let n = &self.nodes[i];
        let area = n.dht.contact().area;
        let ann = build_global_announce(&dest, &NameHash::of("app"), seq, &area, b"hello");
        let cert = build_area_cert(&n.area_key, &n.id.public_key(), u32::MAX).to_vec();
        let addr = crate::identity::Address::derive(&dest.public_key(), &NameHash::of("app"));
        (ann, cert, DhtId(addr.0))
    }

    fn take_lookup(&mut self, node: usize, id: LookupId) -> Option<LookupResult> {
        let i = self
            .events
            .iter()
            .position(|(n, e)| *n == node && matches!(e, Event::Lookup(r) if r.id == id))?;
        match self.events.remove(i).1 {
            Event::Lookup(r) => Some(r),
            Event::Published(_) => None,
        }
    }

    fn joined(n: usize, cfg: DhtConfig) -> Net {
        let mut net = Net::new(n, cfg);
        for i in 1..n {
            net.link(i, 0);
        }
        for i in 0..n {
            let now = net.now;
            let n = &mut net.nodes[i];
            n.dht.bootstrap(now, &mut net.rng);
            net.run_for(200);
        }
        net.run_for(20_000);
        net
    }
}

#[test]
fn small_network_publishes_and_finds() {
    let mut net = Net::joined(30, DhtConfig::default());
    for n in &net.nodes {
        assert!(n.dht.table().len() >= 8, "table {}", n.dht.table().len());
    }
    let (ann, cert, key) = net.destination(3, 1, 0xd1);
    let now = net.now;
    let n = &mut net.nodes[3];
    assert_eq!(
        n.dht.publish_locator(now, &n.id, &mut net.rng, ann, cert),
        Ok(key)
    );
    net.run_for(10_000);
    let published: Vec<_> = net
        .events
        .iter()
        .filter_map(|(i, e)| match e {
            Event::Published(p) if *i == 3 => Some(*p),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1);
    assert_eq!((published[0].stored, published[0].tried), (4, 4));
    // The 4 closest nodes hold it.
    let mut ids: Vec<_> = net.nodes.iter().map(|n| n.dht.contact().id).collect();
    ids.sort_by_key(|id| key.distance(id));
    for id in &ids[..4] {
        let i = net.by_id[id];
        assert!(
            net.nodes[i]
                .dht
                .store()
                .get(net.now, KIND_LOCATOR, &key)
                .is_some()
        );
    }
    // Anyone finds it.
    for asker in [0, 17, 29] {
        let now = net.now;
        let id = net.nodes[asker]
            .dht
            .find_value(now, &mut net.rng, KIND_LOCATOR, key);
        net.run_for(10_000);
        let r = net.take_lookup(asker, id).unwrap();
        let v = r.value.expect("found");
        assert!(
            record::verify_locator(&AreaVerifier::default(), &key, &v, UNIX + 100, 7200).is_ok()
        );
        assert!(!r.timed_out);
    }
    // A node lookup returns the k closest nodes.
    let now = net.now;
    let id = net.nodes[5].dht.find_node(now, &mut net.rng, key);
    net.run_for(10_000);
    let r = net.take_lookup(5, id).unwrap();
    let got: Vec<_> = r.closest.iter().map(|c| c.id).collect();
    let expect: Vec<_> = ids
        .iter()
        .filter(|id| **id != net.nodes[5].dht.contact().id)
        .take(8)
        .copied()
        .collect();
    assert_eq!(got, expect);
}

#[test]
fn republish_resigns_and_records_expire() {
    let mut net = Net::joined(12, DhtConfig::default());
    let (ann, cert, key) = net.destination(2, 1, 0xd2);
    let now = net.now;
    let n = &mut net.nodes[2];
    n.dht
        .publish_locator(now, &n.id, &mut net.rng, ann, cert)
        .unwrap();
    net.run_for(5_000);
    let holder = (0..12)
        .find(|&i| {
            i != 2
                && net.nodes[i]
                    .dht
                    .store()
                    .get(net.now, KIND_LOCATOR, &key)
                    .is_some()
        })
        .unwrap();
    let first = net.nodes[holder]
        .dht
        .store()
        .get(net.now, KIND_LOCATOR, &key)
        .unwrap()
        .bytes
        .clone();
    // 30 min later: republished with a newer published_at.
    net.run_for(30 * 60 * 1000 + 5_000);
    let second = net.nodes[holder]
        .dht
        .store()
        .get(net.now, KIND_LOCATOR, &key)
        .unwrap()
        .bytes
        .clone();
    assert_ne!(first, second);
    let loc = record::parse_locator(&second).unwrap();
    assert!(loc.entries[0].published_at >= UNIX + 1800);
    // Stop republishing: gone after the 2 h lifetime.
    net.nodes[2].dht.unpublish(KIND_LOCATOR, &key);
    net.run_for(2 * 3600 * 1000 + 120_000);
    assert!(
        net.nodes
            .iter()
            .all(|n| n.dht.store().get(net.now, KIND_LOCATOR, &key).is_none())
    );
}

#[test]
fn forged_and_spoofed_pongs_are_ignored() {
    let mut net = Net::new(3, DhtConfig::default());
    let b = net.nodes[1].dht.contact();
    // Node 0 pings 1; the PONG is corrupted in flight (signature or key).
    net.filter = |_, _, pkt| {
        if let Ok(env) = wire::parse_envelope(pkt)
            && let Ok(m) = wire::parse_message(env.body)
            && matches!(m.rpc, Rpc::Pong { .. })
        {
            let n = pkt.len();
            pkt[n - 1] ^= 1;
        }
        true
    };
    let now = net.now;
    net.nodes[0].dht.ping(now, &mut net.rng, b);
    net.run_for(5_000);
    assert!(net.nodes[0].dht.table().is_empty());
    // A valid PONG from a node claiming another's ID (node 2 answers as "1").
    net.filter = |_, _, _| true;
    let rid = [9u8; 8];
    net.nodes[0].dht.pending.insert(
        rid,
        Pending {
            to: b,
            deadline: Instant(u64::MAX),
            purpose: Purpose::Verify,
        },
    );
    let sig = net.nodes[2].id.sign(&pong_message(&rid, &b.area));
    let pk = net.nodes[2].id.public_key().0;
    let mut buf = [0u8; 300];
    let me = net.nodes[0].dht.contact();
    let len = write_message(
        &mut buf,
        &me,
        &b,
        &Message {
            request_id: rid,
            rpc: Rpc::Pong {
                public_key: &pk,
                signature: &sig,
            },
        },
    )
    .unwrap();
    let n0 = &mut net.nodes[0];
    n0.dht
        .handle_packet(now, 2, &buf[..len], &n0.id, &mut net.rng);
    assert!(n0.dht.table().is_empty());
    // An unmatched request ID is dropped before any check.
    let dropped = n0.dht.stats().dropped;
    buf[51] ^= 1;
    n0.dht
        .handle_packet(now, 2, &buf[..len], &n0.id, &mut net.rng);
    assert_eq!(n0.dht.stats().dropped, dropped + 1);
    // The honest PONG works, also when only the area is known (bootstrap by area ID).
    net.nodes[0].dht.pending.clear();
    let any = Contact {
        id: DhtId::ANY,
        area: b.area,
    };
    let now = net.now;
    net.nodes[0].dht.ping(now, &mut net.rng, any);
    net.run_for(1_000);
    assert_eq!(
        net.nodes[0].dht.table().get(&b.id).map(|e| e.neighbour),
        Some(1)
    );
}

#[test]
fn unknown_requesters_are_verified_before_joining() {
    let mut net = Net::new(2, DhtConfig::default());
    let b = net.nodes[1].dht.contact();
    // Node 1 knows 0 (from an area announce) and looks something up: node 0 answers, PINGs
    // node 1 back and adds it once the PONG checks out.
    net.link(1, 0);
    let now = net.now;
    net.nodes[1]
        .dht
        .find_node(now, &mut net.rng, DhtId([7; 16]));
    net.run_for(3_000);
    assert!(net.nodes[0].dht.table().get(&b.id).is_some());
    assert_eq!(net.nodes[0].dht.stats().pongs_verified, 1);
}

#[test]
fn too_big_values_and_dead_replicas() {
    let cfg = DhtConfig {
        max_packet: 300,
        ..DhtConfig::default()
    };
    let mut net = Net::joined(16, DhtConfig::default());
    let (ann, cert, key) = net.destination(4, 1, 0xd3);
    let now = net.now;
    let n = &mut net.nodes[4];
    n.dht
        .publish_locator(now, &n.id, &mut net.rng, ann, cert)
        .unwrap();
    net.run_for(5_000);
    // A node whose path MTU is 300 B: every replica answers "too big".
    let small = net.add(100, cfg);
    net.link(small, 0);
    let now = net.now;
    net.nodes[small].dht.bootstrap(now, &mut net.rng);
    net.run_for(10_000);
    let now = net.now;
    let id = net.nodes[small]
        .dht
        .find_value(now, &mut net.rng, KIND_LOCATOR, key);
    net.run_for(10_000);
    let r = net.take_lookup(small, id).unwrap();
    assert!(r.value.is_none() && r.too_big);
    // Two of the four replicas die: the value is still found.
    let mut ids: Vec<_> = (0..16).map(|i| net.nodes[i].dht.contact().id).collect();
    ids.sort_by_key(|id| key.distance(id));
    for id in &ids[..2] {
        let i = net.by_id[id];
        net.nodes[i].up = false;
    }
    let asker = (0..16).find(|&i| net.nodes[i].up && i != 4).unwrap();
    let now = net.now;
    let id = net.nodes[asker]
        .dht
        .find_value(now, &mut net.rng, KIND_LOCATOR, key);
    net.run_for(10_000);
    let r = net.take_lookup(asker, id).unwrap();
    assert!(r.value.is_some());
}

#[test]
fn bad_stores_are_refused() {
    let mut net = Net::joined(6, DhtConfig::default());
    let (ann, cert, key) = net.destination(1, 1, 0xd4);
    // Publishing a locator for another area's certificate fails locally.
    let other_cert = net.destination(2, 1, 0xd4).1;
    let now = net.now;
    let n = &mut net.nodes[1];
    assert_eq!(
        n.dht
            .publish_locator(now, &n.id, &mut net.rng, ann.clone(), other_cert),
        Err(PublishError::Invalid)
    );
    // A STORE of a forged record gets INVALID back.
    let mut rec = {
        let unix = UNIX;
        let a = AreaVerifier::default().global_announce(&ann).unwrap();
        let sig = record::sign_locator_entry(&net.nodes[1].id, &a.address, &a.area, unix);
        record::build_locator(
            &ann,
            &[EntryRef {
                cert: &cert,
                published_at: unix,
                signature: &sig,
            }],
        )
        .unwrap()
    };
    let last = rec.len() - 1;
    rec[last] ^= 1;
    let to = net.nodes[0].dht.contact();
    let n1 = &mut net.nodes[1];
    n1.dht.request(
        now,
        &mut net.rng,
        to,
        Purpose::Store { op: 999 },
        Rpc::Store {
            kind: KIND_LOCATOR,
            key,
            record: &rec,
        },
    );
    let t = n1.dht.poll_transmit().unwrap();
    let n0 = &mut net.nodes[0];
    n0.dht
        .handle_packet(now, 1, &t.packet, &n0.id, &mut net.rng);
    let reply = n0.dht.poll_transmit().unwrap();
    let m = wire::parse_message(wire::parse_envelope(&reply.packet).unwrap().body).unwrap();
    assert_eq!(m.rpc, Rpc::Stored(wire::stored::INVALID));
    assert!(n0.dht.store().is_empty());
}

/// Requests claiming one sender area are answered at most `reply_burst` at once, then
/// `replies_per_area_s` a second (a spoofed sender area can't aim this node's replies at an
/// area); other areas keep their own budget.
#[test]
fn replies_are_limited_per_sender_area() {
    let mut net = Net::new(1, DhtConfig::default());
    let me = net.nodes[0].dht.contact();
    let req = |area: u8, k: u8| {
        let from = Contact {
            id: DhtId([k.wrapping_add(1); 16]),
            area: AreaId([area; 8]),
        };
        let msg = Message {
            request_id: [k; 8],
            rpc: Rpc::FindNode {
                target: DhtId([9; 16]),
                max_reply: 1200,
            },
        };
        let mut buf = alloc::vec![0u8; 200];
        let n = wire::write_message(&mut buf, &me, &from, &msg).unwrap();
        buf.truncate(n);
        buf
    };
    let answered = |net: &mut Net, area: u8, count: u8| {
        let mut n = 0;
        for k in 0..count {
            let p = req(area, k);
            let now = net.now;
            let node = &mut net.nodes[0];
            node.dht.handle_packet(now, 1, &p, &node.id, &mut net.rng);
            while let Some(t) = node.dht.poll_transmit() {
                let env = wire::parse_envelope(&t.packet).unwrap();
                let is_reply = matches!(wire::parse_message(env.body).unwrap().rpc, Rpc::Nodes(_));
                n += usize::from(is_reply && t.to.area == AreaId([area; 8]));
            }
        }
        n
    };
    assert_eq!(answered(&mut net, 1, 100), 40);
    assert_eq!(answered(&mut net, 2, 10), 10);
    net.now = net.now.add_ms(500);
    assert_eq!(answered(&mut net, 1, 100), 10);
    assert_eq!(net.nodes[0].dht.stats().rate_limited, 150);
}

/// Post-quantum records (6–7 KB) are stored and found in parts, also when parts are lost.
#[cfg(feature = "pq")]
#[test]
fn large_records_move_in_parts() {
    use super::pq::{
        KIND_PQ_AREA, KIND_PQ_DEST, area_hash_of, build_area, build_dest, pq_area_key,
    };
    let mut net = Net::joined(20, DhtConfig::default());
    let dest = Identity::from_seed(&[0x51; 32]);
    let nh = NameHash::of("app");
    let area = net.nodes[2].dht.contact().area;
    let ah = area_hash_of(&net.nodes[2].area_key);
    let rec = build_dest(&dest, &nh, &area, Some(&ah), None, UNIX - 5, UNIX + 86_400);
    let addr = crate::identity::Address::derive_v2(&dest.public_key(), &dest.pq_id(), &nh);
    let key = DhtId(addr.0);
    let now = net.now;
    let n = &mut net.nodes[2];
    n.dht
        .publish(now, &mut net.rng, KIND_PQ_DEST, key, rec.clone())
        .unwrap();
    // A pq-area too, for two of the area's (made-up) boundaries.
    let bs = [net.nodes[2].id.public_key(), net.nodes[3].id.public_key()];
    let area_rec = build_area(&net.nodes[2].area_key, &bs, UNIX - 5, UNIX + 86_400).unwrap();
    let akey = DhtId(pq_area_key(&ah));
    let now = net.now;
    let n = &mut net.nodes[2];
    n.dht
        .publish(now, &mut net.rng, KIND_PQ_AREA, akey, area_rec.clone())
        .unwrap();
    net.run_for(10_000);
    let published: Vec<_> = net
        .events
        .iter()
        .filter_map(|(i, e)| match e {
            Event::Published(p) if *i == 2 => Some(*p),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 2);
    for p in &published {
        assert_eq!((p.stored, p.tried), (4, 4), "{p:?}");
    }
    let holders = net
        .nodes
        .iter()
        .filter(|n| n.dht.store().get(net.now, KIND_PQ_DEST, &key).is_some())
        .count();
    assert_eq!(holders, 4);
    for (kind, k, want) in [(KIND_PQ_DEST, key, &rec), (KIND_PQ_AREA, akey, &area_rec)] {
        let now = net.now;
        let id = net.nodes[11].dht.find_value(now, &mut net.rng, kind, k);
        net.run_for(10_000);
        let r = net.take_lookup(11, id).unwrap();
        assert_eq!(r.value.as_ref(), Some(want));
        assert!(!r.timed_out);
    }
    // Two replicas lose every part after the first: the lookup gives up on them (and on
    // their late parts) and gets the record from another.
    static LOSSY: [core::sync::atomic::AtomicUsize; 2] =
        [const { core::sync::atomic::AtomicUsize::new(usize::MAX) }; 2];
    let mut ids: Vec<_> = net.nodes.iter().map(|n| n.dht.contact().id).collect();
    ids.sort_by_key(|id| key.distance(id));
    for (i, l) in LOSSY.iter().enumerate() {
        l.store(net.by_id[&ids[i]], core::sync::atomic::Ordering::Relaxed);
    }
    net.filter = |_, from, pkt| {
        let lossy = LOSSY
            .iter()
            .any(|l| l.load(core::sync::atomic::Ordering::Relaxed) == from);
        let later_part = parse_envelope(pkt)
            .ok()
            .and_then(|e| parse_message(e.body).ok())
            .is_some_and(|m| matches!(m.rpc, Rpc::Part(p) if p.index > 0));
        !(lossy && later_part)
    };
    let now = net.now;
    let id = net.nodes[17]
        .dht
        .find_value(now, &mut net.rng, KIND_PQ_DEST, key);
    net.run_for(20_000);
    let r = net.take_lookup(17, id).unwrap();
    assert_eq!(r.value.as_ref(), Some(&rec));
    assert!(r.rpcs > 0, "not a remote lookup");
    net.filter = |_, _, _| true;
    // A forged record (bad signature) is refused by the replicas.
    let mut bad = rec.clone();
    bad[100] ^= 1;
    let mut s = Store::new(StoreLimits {
        max_records: 8,
        per_publisher_hour: 64,
        max_publishers: 4,
        lifetime_ms: 7_200_000,
        max_large_records: 1,
    });
    let me = DhtId([0; 16]);
    let pubr = DhtId([1; 16]);
    let v = AreaVerifier::default();
    let d = wire::record_digest(&bad);
    let mut last = 0;
    for i in 0..wire::part_count(bad.len()) as u8 {
        let p = Part::of(&bad, d, i).unwrap();
        last = s.put_part(net.now, UNIX, &me, KIND_PQ_DEST, &key, &p, &pubr, &v);
    }
    assert_eq!(last, wire::stored::INVALID);
    // The good one, in any order, with a part repeated; a third record doesn't fit
    // (max_large_records 1) unless closer.
    let d = wire::record_digest(&rec);
    let n = wire::part_count(rec.len()) as u8;
    let mut statuses = Vec::new();
    for i in (0..n).rev().chain([0]) {
        let p = Part::of(&rec, d, i).unwrap();
        statuses.push(s.put_part(net.now, UNIX, &me, KIND_PQ_DEST, &key, &p, &pubr, &v));
    }
    assert_eq!(
        statuses[..n as usize - 1],
        alloc::vec![wire::stored::PART; n as usize - 1][..]
    );
    assert_eq!(statuses[n as usize - 1], wire::stored::OK);
    assert_eq!(s.partials(), 1); // The repeated part 0 started a new copy: it expires.
    assert_eq!(
        s.put(net.now, UNIX, &me, KIND_PQ_AREA, &akey, &area_rec, None, &v),
        if me.distance(&akey) < me.distance(&key) {
            wire::stored::OK
        } else {
            wire::stored::FULL
        }
    );
    // Parts of two versions don't mix: a part with another digest restarts the record.
    let other = build_dest(&dest, &nh, &area, None, None, UNIX - 4, UNIX + 86_400);
    let od = wire::record_digest(&other);
    let p0 = Part::of(&other, od, 0).unwrap();
    assert_eq!(
        s.put_part(
            net.now,
            UNIX,
            &me,
            KIND_PQ_DEST,
            &key,
            &p0,
            &DhtId([2; 16]),
            &v
        ),
        wire::stored::PART
    );
    let p1 = Part::of(&rec, d, 1).unwrap();
    assert_eq!(
        s.put_part(
            net.now,
            UNIX,
            &me,
            KIND_PQ_DEST,
            &key,
            &p1,
            &DhtId([2; 16]),
            &v
        ),
        wire::stored::PART
    );
}
