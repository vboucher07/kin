//! Boundaries on the N-node simulator: three areas over a
//! multi-relay backbone; cross-area connects resolved through the DHT run by the boundaries,
//! publishing, admission of backbone initiations, a destination moving areas, a boundary dying,
//! the miss cache and lookup limits, forged locators, the `dht-key` MAC and a direct backbone
//! link opened from a contact hint.

#![cfg(all(feature = "relay", feature = "dht"))]
#![allow(dead_code, unused_imports)]

include!("common/mesh_sim.rs");

use kin_net::area::{AreaCert, AreaId};
use kin_net::dht::record::{
    EntryRef, KIND_LOCATOR, build_locator, global_announce_bytes, sign_locator_entry,
};
use kin_net::dht::wire::{Message, Rpc, write_message};
use kin_net::dht::{Contact, DhtId};
use kin_net::identity::NameHash;
use kin_net::node::{AREA_BACKBONE, Error, SiteLookup};

const A0: usize = 0; // endpoint in area A
const A1: usize = 1; // relay in area A
const BA: usize = 2; // boundary of A
const B0: usize = 3; // endpoint in area B
const B1: usize = 4; // relay in area B, its destination is NOT global
const BB1: usize = 5; // boundaries of B
const BB2: usize = 6;
const C0: usize = 7; // endpoint in area C
const BC: usize = 8; // boundary of C
const R1: usize = 9; // backbone relays
const R2: usize = 10;
const R3: usize = 11;
const X: usize = 12; // a global destination that moves from A to C
const N: usize = 13;

const UNIX_MS: u64 = 1_800_000_000_000;

fn area_key(k: u8) -> Identity {
    Identity::from_seed(&[0xa0 + k; 32])
}

fn node_id(i: usize) -> Identity {
    Identity::from_seed(&[i as u8 + 1; 32])
}

fn bb_link(cost: u64) -> IfaceParams {
    {
        let mut c = link(cost, 1_000_000_000);
        c.area = AREA_BACKBONE;
        c
    }
}

struct World {
    m: Mesh,
    ids: [AreaId; 3],
    /// X's links into area A and area C (the second one cut at first).
    x_a: usize,
    x_c: usize,
    /// A direct backbone link BA – BC, cut at first.
    direct: usize,
}

/// Areas A (A0 – A1 – BA, X on A1), B (B0 – B1 – BB1/BB2), C (C0 – BC, X's second link to BC);
/// backbone
/// BA – R1 – R2 – BB1, R1 – R3, R2 – R3 – BB2, R3 – BC; a direct BA – BC link (cut).
fn world(seed: u64, key: Option<[u8; 32]>) -> World {
    world_with(seed, key, |_, _| {})
}

/// [`world`] with each node's config changed by `f` too.
fn world_with(seed: u64, key: Option<[u8; 32]>, f: impl Fn(usize, &mut NodeConfig)) -> World {
    let mut m = Mesh::with_config(N, seed, |i, cfg| {
        cfg.unix_epoch_ms = UNIX_MS;
        cfg.global = i != B1;
        f(i, cfg);
    });
    let l = link(1, 1_000_000_000);
    m.join(&[A0, A1], l, 1);
    m.join(&[A1, BA], l, 1);
    let x_a = m.join(&[X, A1], l, 1);
    m.join(&[B0, B1], l, 1);
    m.join(&[B1, BB1], l, 1);
    m.join(&[B1, BB2], l, 1);
    m.join(&[C0, BC], l, 1);
    let x_c = m.join(&[X, BC], l, 1);
    m.segs[x_c].cut = true;
    m.join(&[BA, R1], bb_link(5), 5);
    m.join(&[R1, R2], bb_link(5), 5);
    m.join(&[R2, BB1], bb_link(5), 5);
    m.join(&[R1, R3], bb_link(5), 5);
    m.join(&[R2, R3], bb_link(5), 5);
    m.join(&[R3, BB2], bb_link(5), 5);
    m.join(&[R3, BC], bb_link(5), 5);
    let direct = m.join(&[BA, BC], bb_link(2), 2);
    m.segs[direct].cut = true;
    let now = Instant(m.now);
    let mut ids = [AreaId::default(); 3];
    for (b, k) in [(BA, 0u8), (BB1, 1), (BB2, 1), (BC, 2)] {
        let cert = AreaCert::issue(&area_key(k), &node_id(b).public_key(), u32::MAX);
        ids[usize::from(k)] = cert.area_id();
        m.nodes[b].set_dht_key(key);
        m.nodes[b].set_site_verifier(Some(toy_site_check));
        let hint: &[u8] = if b == BC {
            &[10, 0, 0, 8, 0x10, 0x93]
        } else {
            &[]
        };
        m.nodes[b].set_area_cert(now, &cert, 0, hint).unwrap();
    }
    m.announce_all();
    // Area announces, global re-announces, DHT bootstrap and publishing.
    m.run_for(10_000);
    World {
        m,
        ids,
        x_a,
        x_c,
        direct,
    }
}

fn known(m: &Mesh, i: usize, j: usize) -> bool {
    m.nodes[i].announces().any(|e| e.address == m.addrs[j])
}

/// `a` asks for `b` (path requests every second, as a client would) until it hears it.
fn resolve(m: &mut Mesh, a: usize, b: usize, limit_ms: u64) -> Option<u64> {
    let t0 = m.now;
    let addr = m.addrs[b];
    while m.now - t0 < limit_ms * 1000 {
        m.nodes[a].request_path(Instant(m.now), &addr).unwrap();
        let end = m.now + 1_000_000;
        while m.now < end && !known(m, a, b) {
            m.run_for(10);
        }
        if known(m, a, b) {
            return Some((m.now - t0) / 1000);
        }
    }
    None
}

fn stats(m: &Mesh, i: usize) -> kin_net::node::BoundaryStats {
    m.nodes[i].boundary_stats().unwrap()
}

/// A boundary that receives an initiation's fragments out of order doesn't take the first
/// fragment for a retransmission (which would look the destination up again).
#[test]
fn reordered_fragments_are_not_a_retry() {
    for seed in 1..=8 {
        let mut w = world(seed, None);
        let m = &mut w.m;
        let a_side =
            |s: &Seg| s.members.iter().any(|x| x.0 == A1) && s.members.iter().any(|x| x.0 == BA);
        for s in m.segs.iter_mut().filter(|s| a_side(s)) {
            s.reorder_us = 3_000;
        }
        resolve(m, A0, B0, 5_000).expect("A0 resolves B0");
        let (sa, sb) = m.connect(A0, B0, 0);
        m.transfer(A0, sa, B0, sb, 10_000);
        assert_eq!(stats(m, BA).rechecks, 0, "seed {seed}");
    }
}

/// An endpoint in A reaches an endpoint in B with no configuration: its path request makes
/// A's boundary look B0 up in the DHT, the answer comes back with the backbone route's metric,
/// the session crosses two backbone relays. Nobody outside B heard B0's announce.
#[test]
fn cross_area_connect_via_dht() {
    let mut w = world(1, None);
    let m = &mut w.m;
    for b in [BA, BB1, BB2, BC] {
        let d = m.nodes[b].dht().unwrap();
        assert!(d.table().len() >= 2, "boundary {b} has DHT contacts");
        assert!(stats(m, b).published > 0, "boundary {b} published");
    }
    // B's boundaries published B0, BB1, BB2 (global), not B1.
    assert!(!known(m, A0, B0) && !known(m, BA, B0));
    let ms = resolve(m, A0, B0, 5_000).expect("A0 resolves B0");
    assert!(ms < 1_500, "resolved in {ms} ms");
    let e = *m.nodes[A0]
        .announces()
        .find(|e| e.address == m.addrs[B0])
        .unwrap();
    assert_eq!(e.area(), Some(w.ids[1].0));
    // Cost: the in-area hops plus the backbone route (3 backbone links of cost 5 at least).
    assert!(e.cost >= 15, "cost {}", e.cost);
    assert_eq!(stats(m, BA).found, 1);
    let (sa, sb) = m.connect(A0, B0, 0);
    m.transfer(A0, sa, B0, sb, 200_000);
    for r in [R1, R2] {
        assert_eq!(m.nodes[r].announces().count(), 0, "backbone relay {r}");
        assert!(m.nodes[r].area_routes().count() <= 4);
    }
    // A1 asking next is answered from BA's table (no new lookup).
    assert!(resolve(m, A1, B0, 2_000).is_some());
    assert_eq!(stats(m, BA).lookups, 1);
    // And C0 reaches A0 the same way.
    assert!(resolve(m, C0, A0, 5_000).is_some());
    let (sc, sa2) = m.connect(C0, A0, 0);
    m.transfer(C0, sc, A0, sa2, 50_000);
}

/// A non-global destination is never published, so a lookup misses (and the miss is cached);
/// an initiation for it that reaches B anyway (a forged global announce) is refused by B's
/// boundary with `no route`.
#[test]
fn non_global_destination_is_refused() {
    let mut w = world(2, None);
    let m = &mut w.m;
    assert!(resolve(m, A0, B1, 3_000).is_none());
    m.run_for(8_000);
    let s = stats(m, BA);
    assert_eq!((s.lookups, s.found, s.not_found), (1, 0, 1));
    // Asked again within 30 s: a cached miss, no lookup.
    m.nodes[A0]
        .request_path(Instant(m.now), &m.addrs[B1].clone())
        .unwrap();
    m.run_for(500);
    let s2 = stats(m, BA);
    assert_eq!(s2.lookups, 1);
    assert_eq!(s2.miss_cached, s.miss_cached + 1);
    // Someone holding B1's key forges a global announce for it; BA takes it as remote.
    let forged = {
        let id = node_id(B1);
        let mut buf = vec![0u8; 256];
        #[cfg(feature = "pq")]
        let pq = Some(id.pq_id());
        #[cfg(not(feature = "pq"))]
        let pq = None;
        let n = kin_net::announce::build_announce_caps(
            &id,
            &NameHash::of(APP),
            1 << 41,
            Some(&w.ids[1].0),
            0,
            pq.as_ref(),
            b"hi",
            &mut buf,
        )
        .unwrap();
        buf.truncate(n);
        buf
    };
    m.nodes[BA]
        .add_remote_destination(Instant(m.now), &forged)
        .unwrap();
    let refused_before = m.nodes[BB1].stats().relay_refused + m.nodes[BB2].stats().relay_refused;
    let addr = m.addrs[B1];
    m.nodes[BA].connect(Instant(m.now), &addr).unwrap();
    m.run_until(10_000, |m| m.closed(BA).is_some());
    let (_, reason) = m.closed(BA).unwrap();
    assert!(
        matches!(reason, CloseReason::PathRefused(RefuseReason::NoRoute)),
        "{reason:?}"
    );
    let refused = m.nodes[BB1].stats().relay_refused + m.nodes[BB2].stats().relay_refused;
    assert!(refused > refused_before);
    assert!(m.take_up(B1).is_none());
}

/// A destination moves from A to C: it learns C's area, announces with it (newer sequence),
/// C's boundary publishes it, and a fresh lookup finds it in C (the newest sequence wins over
/// A's boundary's older locator) within seconds of its announce.
#[test]
fn destination_moves_areas() {
    let mut w = world(3, None);
    let m = &mut w.m;
    assert!(resolve(m, B0, X, 5_000).is_some());
    let (s1, _) = m.connect(B0, X, 0);
    m.nodes[B0].close(s1).unwrap();
    m.run_for(1_000);
    // X moves: off A1, onto C0, as a fresh node (no area yet) that announces at once.
    m.segs[w.x_a].cut = true;
    m.segs[w.x_c].cut = false;
    m.restart(X);
    m.nodes[BC].reannounce_area();
    m.run_for(200);
    assert_eq!(m.nodes[X].area(), Some(w.ids[2]));
    m.announce(X);
    let t0 = m.now;
    m.run_for(100);
    // B's boundaries (with a cached locator) look again; the newest sequence wins.
    let addr = m.addrs[X];
    let mut found = None;
    while m.now - t0 < 5_000_000 {
        for b in [BB1, BB2] {
            m.nodes[b]
                .lookup_destination(Instant(m.now), &addr)
                .unwrap();
        }
        m.run_for(500);
        let area = m.nodes[BB1]
            .announces()
            .find(|e| e.address == addr)
            .and_then(|e| e.area());
        if area == Some(w.ids[2].0) {
            found = Some((m.now - t0) / 1000);
            break;
        }
    }
    let ms = found.expect("X found in C");
    assert!(ms < 5_000, "{ms} ms");
    // The boundary reaches X in its new area. (B's in-area nodes keep their answer, area A,
    // until it goes stale: an open item.)
    let (s2, sx) = m.connect(BB1, X, 0);
    m.transfer(BB1, s2, X, sx, 20_000);
}

/// One of B's two boundaries dies during a session from A: the session repairs through the
/// other one (M4), and new connects go through it.
#[test]
fn boundary_dies_and_the_other_takes_over() {
    let mut w = world(4, None);
    let m = &mut w.m;
    assert!(resolve(m, A0, B0, 5_000).is_some());
    let (sa, sb) = m.connect(A0, B0, 0);
    m.transfer(A0, sa, B0, sb, 50_000);
    // Which boundary carries it?
    let via = if m.nodes[BB1].relay_labels() > 0 {
        BB1
    } else {
        BB2
    };
    let other = if via == BB1 { BB2 } else { BB1 };
    assert!(m.nodes[via].relay_labels() >= 2);
    m.kill(via);
    // Keep sending: the session notices, repairs and carries on through the other boundary.
    m.transfer(A0, sa, B0, sb, 50_000);
    assert!(m.closed(A0).is_none(), "{:?}", m.closed(A0));
    assert!(
        m.nodes[other].relay_labels() >= 2,
        "repaired through {other}"
    );
    // A new connect from A1 (fresh) uses the other boundary at once.
    assert!(resolve(m, A1, B0, 5_000).is_some());
    let t0 = m.now;
    let (s2, _) = m.connect(A1, B0, 0);
    let ms = (m.now - t0) / 1000;
    let _ = s2;
    assert!(ms < 2_000, "new connect took {ms} ms");
}

/// Path requests for many unknown destinations from one neighbour: at most 4 lookups a second
/// (the rest are counted as limited), and a repeat within 30 s is a cached miss.
#[test]
fn miss_cache_and_lookup_limits() {
    let mut w = world(5, None);
    let m = &mut w.m;
    let addr = |k: u8| Address([k.wrapping_add(1); 16]);
    let before = stats(m, BA);
    for k in 0..20u8 {
        m.nodes[A1].request_path(Instant(m.now), &addr(k)).unwrap();
    }
    m.run_for(500);
    let s = stats(m, BA);
    // 20 asked at once (A1's relay queue passes on 16 of them): a burst of 4 lookups.
    assert_eq!(s.lookups - before.lookups, 4, "{s:?}");
    assert!(s.limited - before.limited >= 10, "{s:?}");
    m.run_for(10_000);
    let s = stats(m, BA);
    let missed = s.not_found - before.not_found;
    assert_eq!(missed, s.lookups - before.lookups);
    // All 20 again, 3 a second (under the limit): the misses are cached, the rest looked up.
    for k in 0..20u8 {
        m.nodes[A1].request_path(Instant(m.now), &addr(k)).unwrap();
        m.run_for(300);
    }
    m.run_for(10_000);
    let s2 = stats(m, BA);
    assert_eq!(s2.miss_cached - s.miss_cached, missed, "{s2:?}");
    assert_eq!(s2.lookups - s.lookups, 20 - missed, "{s2:?}");
    assert_eq!(s2.limited, s.limited);
    // After 30 s every one is looked up again.
    m.run_for(30_000);
    for k in 0..20u8 {
        m.nodes[A1].request_path(Instant(m.now), &addr(k)).unwrap();
        m.run_for(300);
    }
    let s3 = stats(m, BA);
    assert_eq!(s3.lookups - s2.lookups, 20, "{s3:?}");
    assert_eq!(s3.miss_cached, s2.miss_cached);
}

/// A rogue boundary of its own area (a valid certificate for area Z) stores a locator claiming
/// B0 is in Z: every replica refuses it (the certificate's area isn't the announce's), and
/// lookups still find B0 in B.
#[test]
fn forged_locators_are_refused() {
    let mut w = world(6, None);
    let m = &mut w.m;
    let rogue = node_id(R3);
    let zkey = area_key(9);
    let zcert = AreaCert::issue(&zkey, &rogue.public_key(), u32::MAX).to_bytes();
    let z = AreaId::of(&zkey.public_key());
    let unix = (UNIX_MS + m.now / 1000) / 1000;
    let addr = m.addrs[B0];
    // B0's real announce (area B), entries signed by the rogue under its Z certificate; and
    // a made-up announce claiming area Z, signed by someone else's key.
    let real = global_announce_bytes(&node_id(B0), &NameHash::of(APP), 1 << 42, &w.ids[1], b"hi");
    let fake = global_announce_bytes(&rogue, &NameHash::of(APP), 1 << 42, &z, b"hi");
    let mut recs = Vec::new();
    for ann in [&real, &fake] {
        let sig = sign_locator_entry(&rogue, &addr, &z, unix);
        let e = [EntryRef {
            cert: &zcert,
            published_at: unix,
            signature: &sig,
        }];
        recs.push(build_locator(ann, &e).unwrap());
    }
    // STOREs from R3 (a backbone relay) to every boundary's DHT node.
    let seg = m.seg_of[R3][0];
    for &b in &[BA, BB1, BB2, BC] {
        let to = m.nodes[b].dht().unwrap().contact();
        let from = Contact {
            id: DhtId::of_key(&rogue.public_key()),
            area: z,
        };
        for rec in &recs {
            let msg = Message {
                request_id: [7; 8],
                rpc: Rpc::Store {
                    kind: KIND_LOCATOR,
                    key: DhtId(addr.0),
                    record: rec,
                },
            };
            let mut buf = vec![0u8; 1400];
            let n = write_message(&mut buf, &to, &from, &msg).unwrap();
            // Injected on R3's first backbone link, toward the boundary's area.
            let peer = m.segs[seg]
                .members
                .iter()
                .map(|x| x.0)
                .find(|&p| p != R3)
                .unwrap();
            m.put(R3, seg, peer, &buf[..n], 0);
        }
    }
    m.run_for(2_000);
    for &b in &[BA, BB1, BB2, BC] {
        let st = m.nodes[b].dht().unwrap().store();
        let r = st.get(Instant(m.now), KIND_LOCATOR, &DhtId(addr.0));
        if let Some(r) = r {
            // Only the genuine locator (B's boundaries' entries) may be there.
            let l = kin_net::dht::record::parse_locator(&r.bytes).unwrap();
            assert!(
                l.entries.iter().all(|e| e.cert != &zcert[..]),
                "boundary {b}"
            );
        }
    }
    let ms = resolve(m, A0, B0, 5_000).expect("still found");
    let _ = ms;
    let e = m.nodes[A0].announces().find(|e| e.address == addr).unwrap();
    assert_eq!(e.area(), Some(w.ids[1].0));
}

/// A private DHT: with the same `dht-key` on every boundary everything works; a boundary
/// without it can't talk to the others (its envelopes fail their MAC).
#[test]
fn dht_key_closes_the_dht() {
    let key = [0x42; 32];
    let mut w = world(7, Some(key));
    let m = &mut w.m;
    assert!(resolve(m, A0, B0, 5_000).is_some());
    for b in [BA, BB1, BB2, BC] {
        assert_eq!(stats(m, b).bad_mac, 0);
    }
    // C's boundary loses the key (a stranger): nobody accepts its envelopes, so its lookups
    // get no answer.
    m.nodes[BC].set_dht_key(None);
    let before: u64 = [BA, BB1, BB2].iter().map(|&b| stats(m, b).bad_mac).sum();
    let found = stats(m, BC).found;
    let addr = Address([0x77; 16]);
    m.nodes[BC]
        .lookup_destination(Instant(m.now), &addr)
        .unwrap();
    m.run_for(10_000);
    let after: u64 = [BA, BB1, BB2].iter().map(|&b| stats(m, b).bad_mac).sum();
    assert!(after > before, "{before} → {after}");
    assert_eq!(stats(m, BC).found, found);
}

/// C's boundary advertises an IP contact hint; A's boundary sees it, a direct link opens (the
/// driver's job, here un-cutting a segment) and after one area announce each way both route to
/// the other area over it, being cheaper than the routed backbone.
#[test]
fn direct_link_from_contact_hint() {
    let mut w = world(8, None);
    let m = &mut w.m;
    let hints: Vec<(AreaId, Vec<u8>)> = m.nodes[BA]
        .area_hints()
        .map(|(a, _, h)| (a, h.to_vec()))
        .collect();
    assert_eq!(hints, vec![(w.ids[2], vec![10, 0, 0, 8, 0x10, 0x93])]);
    let before = m.nodes[BA].area_route(&w.ids[2]).unwrap();
    assert!(before.hops >= 3);
    m.segs[w.direct].cut = false;
    m.nodes[BA].reannounce_area();
    m.run_for(500);
    let ba_iface = (m.seg_of[BA].iter().position(|&s| s == w.direct).unwrap()) as u8;
    let bc_iface = (m.seg_of[BC].iter().position(|&s| s == w.direct).unwrap()) as u8;
    let r = m.nodes[BA].area_route(&w.ids[2]).unwrap();
    assert_eq!((r.iface, r.hops), (ba_iface, 1));
    let r = m.nodes[BC].area_route(&w.ids[0]).unwrap();
    assert_eq!((r.iface, r.hops), (bc_iface, 1));
    // Sessions and DHT traffic between A and C take it.
    assert!(resolve(m, A0, C0, 5_000).is_some());
    let (sa, sc) = m.connect(A0, C0, 0);
    m.transfer(A0, sa, C0, sc, 50_000);
    assert_eq!(m.nodes[R1].relay_labels() + m.nodes[R3].relay_labels(), 0);
}

/// The same direct link, but dearer than the routed backbone (cost 50 against 15): it isn't
/// chosen while the backbone works. When a relay on the routed path dies, its neighbours'
/// drivers report it, C's boundary announces its area again, and A routes to C over the
/// direct link ("direct IP vs routed backbone").
#[test]
fn dear_direct_link_is_a_spare() {
    let mut w = world(9, None);
    let m = &mut w.m;
    let ba_iface = (m.seg_of[BA].iter().position(|&s| s == w.direct).unwrap()) as u8;
    let bc_iface = (m.seg_of[BC].iter().position(|&s| s == w.direct).unwrap()) as u8;
    for (b, k) in [(BA, ba_iface), (BC, bc_iface)] {
        m.nodes[b].set_interface(k, bb_link(50)).unwrap();
    }
    m.segs[w.direct].params = bb_link(50);
    m.segs[w.direct].cut = false;
    m.nodes[BA].reannounce_area();
    m.nodes[BC].reannounce_area();
    m.run_for(500);
    let r = m.nodes[BA].area_route(&w.ids[2]).unwrap();
    assert!(r.iface != ba_iface && r.hops >= 3, "{r:?}");
    assert!(resolve(m, A0, C0, 5_000).is_some());
    let (sa, sc) = m.connect(A0, C0, 0);
    m.transfer(A0, sa, C0, sc, 20_000);
    assert!(m.nodes[R3].relay_labels() >= 2);
    m.nodes[A0].close(sa).unwrap();
    m.run_for(500);
    // R3 dies: the routed backbone between A and C is gone.
    m.kill(R3);
    m.run_for(500);
    let r = m.nodes[BA].area_route(&w.ids[2]).unwrap();
    assert_eq!((r.iface, r.hops), (ba_iface, 1));
    let (sa, sc) = m.connect(A1, C0, 0);
    m.transfer(A1, sa, C0, sc, 20_000);
}

/// `kin trace` across areas: every hop of a session from A0 to B0 answers, the
/// boundaries and backbone relays included, and the last one is the destination.
#[test]
fn trace_crosses_boundaries() {
    let mut w = world(7, None);
    let m = &mut w.m;
    resolve(m, A0, B0, 5_000).expect("A0 resolves B0");
    let (sa, _sb) = m.connect(A0, B0, 0);
    let mut hops = Vec::new();
    for ttl in 1..=8u8 {
        m.run_for(1_100); // the relays' trace budget
        let p = m.nodes[A0].trace(sa, ttl).unwrap();
        m.run_for(300);
        let hop = m.nodes[A0].trace_reply(p);
        hops.push(hop);
        if hop.is_some_and(|h| h.destination) {
            break;
        }
    }
    assert!(
        hops.iter().all(Option::is_some),
        "every hop answers: {hops:?}"
    );
    assert!(hops.last().unwrap().unwrap().destination, "{hops:?}");
    // A1, BA, R1, R2, BB1, B1, then B0.
    assert_eq!(hops.len(), 7, "{hops:?}");
}

/// `a` tries to reach `b` as a client would: a path request, a connect, and again a second
/// later if refused, until a session is up (`Some(ms)`) or `limit_ms` passes.
fn reach(m: &mut Mesh, a: usize, b: usize, limit_ms: u64) -> Option<u64> {
    let t0 = m.now;
    let addr = m.addrs[b];
    while m.now - t0 < limit_ms * 1000 {
        m.nodes[a].request_path(Instant(m.now), &addr).unwrap();
        m.run_for(200);
        m.events[a].clear();
        let Ok(s) = m.nodes[a].connect(Instant(m.now), &addr) else {
            m.run_for(800);
            continue;
        };
        let mut up = false;
        m.run_until(3_000, |m| {
            up = m.events[a]
                .iter()
                .any(|e| matches!(e, Event::SessionUp(x) if *x == s));
            up || m.closed(a).is_some_and(|(x, _)| x == s)
        });
        if up {
            return Some((m.now - t0) / 1000);
        }
        m.run_for(800);
    }
    None
}

/// A global destination that goes away (its app stops) and comes back: the initiation
/// refused meanwhile must not leave the remote route at A's boundary broken for good; the
/// next path request looks it up again and the connect works.
#[test]
fn destination_comes_back_after_refusal() {
    let mut w = world(9, None);
    let m = &mut w.m;
    assert!(reach(m, A0, B0, 5_000).is_some(), "first connect");
    // B0's app stops: its destination is gone; a connect is refused (by B's boundary).
    let d = m.dests[B0];
    m.nodes[B0].remove_destination(d).unwrap();
    m.run_for(2_000);
    assert!(reach(m, A0, B0, 3_000).is_none(), "refused while gone");
    // It comes back (same address) and announces.
    m.dests[B0] = m.nodes[B0].add_destination(APP).unwrap();
    m.announce(B0);
    m.run_for(5_000);
    let ms = reach(m, A0, B0, 20_000).expect("reachable again");
    assert!(ms < 5_000, "reachable again after {ms} ms");
}

/// A stand-in for kin.web site records (kin-web checks the real ones): `"TSITE" ‖ site ID 32 ‖
/// version u64 LE ‖ padding`, valid when stored under the site ID's key.
fn toy_site_check(key: &DhtId, rec: &[u8], _unix: u64) -> Option<u64> {
    let id: [u8; 32] = rec.get(5..37)?.try_into().ok()?;
    (rec.starts_with(b"TSITE") && kin_net::dht::record::site_key(&id) == *key)
        .then(|| u64::from_le_bytes(rec[37..45].try_into().unwrap()))
}

fn toy_site(id: u8, version: u64, len: usize) -> ([u8; 32], Vec<u8>) {
    let site = [id; 32];
    let mut r = b"TSITE".to_vec();
    r.extend_from_slice(&site);
    r.extend_from_slice(&version.to_le_bytes());
    r.resize(len.max(r.len()), 0);
    (site, r)
}

fn find_site(m: &mut Mesh, at: usize, site: &[u8; 32]) -> SiteLookup {
    m.nodes[at].find_site(Instant(m.now), site).unwrap();
    let mut r = SiteLookup::Running;
    m.run_until(20_000, |m| {
        r = m.nodes[at].site_result(site).unwrap();
        r != SiteLookup::Running
    });
    r
}

/// kin.web N7: a site record published by area B's boundary is found from area C's,
/// the newest version wins, unverifiable and oversized records are refused, and a node without
/// a DHT node can't publish or look up.
#[test]
fn site_records_across_areas() {
    let mut w = world(11, None);
    let m = &mut w.m;
    let now = Instant(m.now);
    let (site, v1) = toy_site(0x51, 1, 300);
    m.nodes[BB1].publish_site(now, &site, &v1).unwrap();
    m.run_for(3_000);
    assert_eq!(find_site(m, BC, &site), SiteLookup::Found(v1.clone()));
    // A result is handed out once.
    assert_eq!(m.nodes[BC].site_result(&site), None);
    // A newer version replaces it.
    let (_, v2) = toy_site(0x51, 2, 300);
    m.nodes[BB2]
        .publish_site(Instant(m.now), &site, &v2)
        .unwrap();
    m.run_for(3_000);
    assert_eq!(find_site(m, BA, &site), SiteLookup::Found(v2.clone()));
    // An unknown site.
    assert_eq!(find_site(m, BA, &[0x77; 32]), SiteLookup::NotFound);
    // Refused at the publisher: not verifying for that site, over 1 KiB.
    let (_, bad) = toy_site(0x52, 1, 100);
    let now = Instant(m.now);
    assert_eq!(
        m.nodes[BB1].publish_site(now, &[0x53; 32], &bad),
        Err(Error::InvalidKey)
    );
    let (big_site, big) = toy_site(0x54, 1, 1100);
    assert_eq!(
        m.nodes[BB1].publish_site(now, &big_site, &big),
        Err(Error::AppDataTooLarge)
    );
    // An endpoint runs no DHT node.
    assert_eq!(
        m.nodes[A0].publish_site(now, &site, &v1),
        Err(Error::UnknownDestination)
    );
    assert_eq!(
        m.nodes[A0].find_site(now, &site),
        Err(Error::UnknownDestination)
    );
    // Unpublished, the stored copies stay until they expire (the record lifetime).
    m.nodes[BB1].unpublish_site(&site);
    m.nodes[BB2].unpublish_site(&site);
    assert!(matches!(find_site(m, BC, &site), SiteLookup::Found(_)));
}

/// The site verifier applies to a DHT node already running: `kin daemon` with `dht on` and an
/// area certificate starts its DHT node when the node is built, before it sets the verifier
/// (found in a real deployment: every site record was refused there).
#[test]
fn site_verifier_reaches_a_running_dht_node() {
    let mut w = world(12, None);
    let m = &mut w.m;
    let (site, v1) = toy_site(0x61, 1, 300);
    m.nodes[BB1].set_site_verifier(None);
    assert_eq!(
        m.nodes[BB1].publish_site(Instant(m.now), &site, &v1),
        Err(Error::InvalidKey)
    );
    m.nodes[BB1].set_site_verifier(Some(toy_site_check));
    m.nodes[BB1]
        .publish_site(Instant(m.now), &site, &v1)
        .unwrap();
    m.run_for(3_000);
    assert_eq!(find_site(m, BA, &site), SiteLookup::Found(v1));
}

/// Post-quantum records: area B gets a pq-area record
/// listing its two boundaries, BB1 has a version-2 address and publishes its pq-dest. A's
/// boundary checks what it resolves: BB1's locator matches its records; B0 (no pq-dest) in B,
/// whose area announce now requires one, is refused; C0 in C (no pq-area) still resolves; and
/// a boundary set to `Require` refuses everyone without a pq-dest.
#[test]
fn pq_records_gate_locators() {
    use kin_net::dht::pq::{KIND_PQ_AREA, KIND_PQ_DEST, area_hash_of, build_area, pq_area_key};
    use kin_net::node::PqRecords;
    let mut w = world_with(41, None, |i, cfg| {
        cfg.address_v2 = i == BB1;
        if i == BC {
            cfg.pq_records = PqRecords::Require;
        }
    });
    let m = &mut w.m;
    let unix = UNIX_MS / 1000;
    let bs = [node_id(BB1).public_key(), node_id(BB2).public_key()];
    let rec = build_area(&area_key(1), &bs, unix - 10, unix + 86_400).unwrap();
    let now = Instant(m.now);
    // Only a listed boundary of the right area takes it.
    assert_eq!(
        m.nodes[BA].set_area_pq(now, rec.clone()),
        Err(Error::InvalidCert)
    );
    let other = build_area(&area_key(1), &[node_id(BB2).public_key()], unix, unix + 9).unwrap();
    assert_eq!(
        m.nodes[BB1].set_area_pq(now, other),
        Err(Error::InvalidCert)
    );
    for b in [BB1, BB2] {
        m.nodes[b].set_area_pq(now, rec.clone()).unwrap();
    }
    let ah = area_hash_of(&area_key(1));
    assert_eq!(m.nodes[BB1].area_pq_hash(), Some(ah));
    m.run_for(10_000);
    // B's nodes learn the area hash from the area announce: the next hop at once, those
    // further away within one area-announce period (relays forward a changed announce only
    // at the rate of the periodic ones).
    assert_eq!(m.nodes[B1].area_pq_hash(), Some(ah));
    m.run_for(kin_net::node::AREA_ANNOUNCE_MS);
    assert_eq!(m.nodes[B0].area_pq_hash(), Some(ah));
    assert_eq!(m.nodes[A0].area_pq_hash(), None);
    // Once at start (no area hash), again with it.
    assert_eq!(stats(m, BB1).pq_published, 2);
    let key = DhtId(m.addrs[BB1].0);
    let holders = (0..N)
        .filter(|&i| {
            m.nodes[i].dht().is_some_and(|d| {
                d.store().get(Instant(m.now), KIND_PQ_DEST, &key).is_some()
                    && d.store()
                        .get(Instant(m.now), KIND_PQ_AREA, &DhtId(pq_area_key(&ah)))
                        .is_some()
            })
        })
        .count();
    assert!(holders >= 1, "pq records stored");

    assert!(resolve(m, A0, BB1, 10_000).is_some(), "A0 resolves BB1");
    let s = stats(m, BA);
    assert_eq!((s.pq_matched, s.pq_refused), (1, 0), "{s:?}");
    assert!(s.pq_lookups >= 2);
    let (sa, sb) = m.connect(A0, BB1, 0);
    m.transfer(A0, sa, BB1, sb, 20_000);

    assert!(resolve(m, A0, B0, 5_000).is_none(), "B0 has no pq-dest");
    assert_eq!(stats(m, BA).pq_refused, 1);

    assert!(resolve(m, A0, C0, 5_000).is_some(), "C requires nothing");
    assert_eq!(stats(m, BA).pq_refused, 1);

    // BC requires a pq-dest of everyone: A0 has none, BB1 does.
    assert!(resolve(m, C0, A0, 5_000).is_none());
    assert!(stats(m, BC).pq_refused >= 1);
    assert!(resolve(m, C0, BB1, 10_000).is_some());
    assert_eq!(stats(m, BC).pq_matched, 1);
}
