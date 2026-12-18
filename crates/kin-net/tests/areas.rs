//! Areas and the retirust backbone (docs/milestone-5.md §2, §4; steps 1–2), on the N-node
//! simulator: scoped flooding, `kin.area` announces and area IDs, backbone routes per area,
//! initiations routed by area ID, global announces, and certificate checks.

#![cfg(feature = "relay")]
#![allow(dead_code, unused_imports)]

include!("common/mesh_sim.rs");

use kin_net::announce::{build_announce_area, build_announce_caps};
use kin_net::area::{
    AREA_APP_NAME, AREA_FLAG_LOCATION, AreaCert, AreaId, AreaInfo, CERT_LEN, GRANT_LEN, Location,
    LocationGrant,
};
use kin_net::identity::NameHash;
use kin_net::node::AREA_BACKBONE;
use kin_net::path_seg::{PathSegment, TransitPolicy, write_source_path};

// Node indices of [`World`].
const A0: usize = 0; // endpoint in area A
const A1: usize = 1; // relay in area A
const BA: usize = 2; // boundary of A
const B0: usize = 3; // endpoint in area B
const B1: usize = 4; // relay in area B
const BB: usize = 5; // boundary of B
const R1: usize = 6; // backbone relays
const R2: usize = 7;
const BC: usize = 8; // boundary of C (no area interface of its own)
const X: usize = 9; // a misconfigured node on the backbone that floods ordinary announces

fn area_key(k: u8) -> Identity {
    Identity::from_seed(&[0xa0 + k; 32])
}

fn node_id(i: usize) -> Identity {
    Identity::from_seed(&[i as u8 + 1; 32])
}

fn bb_link() -> IfaceParams {
    IfaceParams {
        area: AREA_BACKBONE,
        ..link(1, 1_000_000_000)
    }
}

/// Areas A (A0 – A1 – BA) and B (B0 – B1 – BB), boundary BC of C, backbone
/// BA – R1 – R2 – BB and R1 – BC, and X on R2's backbone link. Every node has its global `APP`
/// destination and announces it; the boundaries hold certificates.
fn world(seed: u64, unix_ms: u64) -> (Mesh, [AreaId; 3]) {
    // Every destination is global (only global ones are admitted from the backbone).
    let mut m = Mesh::with_config(10, seed, |_, cfg| {
        cfg.unix_epoch_ms = unix_ms;
        cfg.global = true;
    });
    let l = link(1, 1_000_000_000);
    m.join(&[A0, A1], l, 1);
    m.join(&[A1, BA], l, 1);
    m.join(&[B0, B1], l, 1);
    m.join(&[B1, BB], l, 1);
    m.join(&[BA, R1], bb_link(), 5);
    m.join(&[R1, R2], bb_link(), 5);
    m.join(&[R2, BB], bb_link(), 5);
    m.join(&[R1, BC], bb_link(), 5);
    // X thinks its link is an ordinary one.
    m.join(&[R2, X], bb_link(), 1);
    m.nodes[X].set_interface(0, l).unwrap();
    let now = Instant(m.now);
    let mut ids = [AreaId([0; 8]); 3];
    for (k, b) in [BA, BB, BC].into_iter().enumerate() {
        let cert = AreaCert::issue(&area_key(k as u8), &node_id(b).public_key(), u32::MAX);
        ids[k] = cert.area_id();
        m.nodes[b].set_area_cert(now, &cert, 0, &[]).unwrap();
    }
    m.announce_all();
    m.run_for(2000);
    (m, ids)
}

fn heard(m: &Mesh, i: usize, j: usize) -> bool {
    m.route(i, j).is_some()
}

/// Announces stay in their area, the backbone carries only area announces, every node learns
/// its area ID, and the backbone path table holds one entry per boundary.
#[test]
fn announces_stay_in_their_area() {
    let (m, ids) = world(1, 0);
    for (i, peers) in [(A0, [A1, BA]), (B0, [B1, BB])] {
        for j in peers {
            assert!(heard(&m, i, j), "{i} hears {j}");
        }
    }
    for (i, j) in [(A0, B0), (A0, BB), (B0, BA), (BA, BB), (BA, B0), (BB, A1)] {
        assert!(!heard(&m, i, j), "{i} must not hear {j}");
    }
    // Backbone relays know no destination at all, only areas; X's announces never got in.
    for r in [R1, R2] {
        assert_eq!(m.nodes[r].announces().count(), 0, "relay {r}");
        let mut areas: Vec<[u8; 8]> = m.nodes[r].area_routes().filter_map(|e| e.area()).collect();
        areas.sort();
        let mut want: Vec<[u8; 8]> = ids.iter().map(|a| a.0).collect();
        want.sort();
        assert_eq!(areas, want, "relay {r}");
        assert_eq!(m.nodes[r].area(), None);
    }
    assert!(m.nodes[R2].stats().scope_dropped > 0);
    // Area IDs: from the certificate on boundaries, from the kin.area announce elsewhere.
    for (i, k) in [
        (A0, 0),
        (A1, 0),
        (BA, 0),
        (B0, 1),
        (B1, 1),
        (BB, 1),
        (BC, 2),
    ] {
        assert_eq!(m.nodes[i].area(), Some(ids[k]), "node {i}");
    }
    // The in-area relay knows its boundary's area announce; the boundary's routes to the
    // other areas go over R1.
    let a = m.nodes[BA].area_route(&ids[1]).expect("route to B");
    assert_eq!((usize::from(a.peer), a.hops), (R1, 3));
    let c = m.nodes[BB].area_route(&ids[2]).expect("route to C");
    assert_eq!((usize::from(c.peer), c.hops), (R2, 3));
    assert!(m.nodes[A0].area_route(&ids[1]).is_none());
    // A flat network: nobody has an area, nothing is dropped for scope.
    let mut flat = Mesh::line(4, 2);
    flat.announce_all();
    flat.run_for(1000);
    for n in flat.nodes.iter().take(4) {
        assert_eq!(n.area(), None);
        assert_eq!(n.stats().scope_dropped, 0);
        assert_eq!(n.announces().count(), 3);
    }
}

/// Global destinations (step 2) carry their area ID, filled in from the kin.area announce
/// heard, and a destination announced before the area was known goes out again as global.
#[test]
fn global_announces_carry_the_area() {
    let mut m = Mesh::with_config(10, 3, |i, cfg| cfg.global = i == A0);
    let l = link(1, 1_000_000_000);
    m.join(&[A0, A1], l, 1);
    m.join(&[A1, BA], l, 1);
    m.join(&[BA, R1], bb_link(), 5);
    // Before any area: local.
    m.announce(A0);
    m.announce(BA);
    m.run_for(500);
    let e = *m.nodes[A1]
        .announces()
        .find(|e| e.address == m.addrs[A0])
        .unwrap();
    assert_eq!(e.area(), None);
    let cert = AreaCert::issue(&area_key(0), &node_id(BA).public_key(), u32::MAX);
    m.nodes[BA]
        .set_area_cert(Instant(m.now), &cert, 0, &[])
        .unwrap();
    // BA's own destination is made global now.
    let d = m.dests[BA];
    m.nodes[BA].set_destination_global(d, true).unwrap();
    m.announce(BA);
    m.run_for(500);
    let id = cert.area_id().0;
    let e = *m.nodes[A1]
        .announces()
        .find(|e| e.address == m.addrs[A0])
        .unwrap();
    assert_eq!(e.area(), Some(id));
    let e = *m.nodes[A1]
        .announces()
        .find(|e| e.address == m.addrs[BA])
        .unwrap();
    assert_eq!(e.area(), Some(id));
    // A local destination stays local.
    let a1 = m.addrs[A1];
    m.announce(A1);
    m.run_for(500);
    assert_eq!(
        m.nodes[A0]
            .announces()
            .find(|e| e.address == a1)
            .unwrap()
            .area(),
        None
    );
    // R1 (backbone) saw only the area announce.
    assert_eq!(m.nodes[R1].announces().count(), 0);
    assert_eq!(m.nodes[R1].area_routes().count(), 1);
}

/// The global announce of node `i`'s destination in area `area`, as a boundary would get it
/// from the DHT (step 4).
fn global_announce_for(id: &Identity, area: &AreaId, seq: u64, app_data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    #[cfg(feature = "pq")]
    let pq = Some(id.pq_id());
    #[cfg(not(feature = "pq"))]
    let pq = None;
    let n = build_announce_caps(
        id,
        &NameHash::of(APP),
        seq,
        Some(&area.0),
        0,
        pq.as_ref(),
        app_data,
        &mut buf,
    )
    .unwrap();
    buf.truncate(n);
    buf
}

fn global_announce(i: usize, area: &AreaId, seq: u64) -> Vec<u8> {
    global_announce_for(&node_id(i), area, seq, b"hi")
}

/// A boundary connects to a destination hosted on another area's boundary, by area ID: the
/// backbone relays route the initiation by area and switch labels as usual.
#[test]
fn session_to_a_boundary_destination_by_area() {
    let (mut m, ids) = world(4, 0);
    let now = Instant(m.now);
    let addr = m.nodes[BA]
        .add_remote_destination(now, &global_announce(BB, &ids[1], 1 << 40))
        .unwrap();
    assert_eq!(addr, m.addrs[BB]);
    m.capture = true;
    let (sa, sb) = m.connect(BA, BB, 0);
    m.transfer(BA, sa, BB, sb, 200_000);
    for r in [R1, R2] {
        assert!(m.nodes[r].relay_labels() >= 2, "relay {r}");
        assert_eq!(m.nodes[r].announces().count(), 0);
    }
    // The initiation crossed the backbone hop-sealed to R2, carrying the area flag and B's area ID
    // inside the envelope (M5.5 §2.6).
    let r2_sk = node_id(R2).x25519_secret();
    let r2_pk = kin_crypto::x25519::x25519_base(&r2_sk);
    let mut plain = [0u8; 512];
    let inner_len = m
        .captured
        .iter()
        .find_map(|(from, _, to, d)| {
            if (*from, *to) != (R1, R2) {
                return None;
            }
            if let Some(n) = kin_net::node::unseal_hop(&r2_sk, &r2_pk, d, &mut plain) {
                return Some(n);
            }
            if peek_type(d).is_ok_and(|t| t.packet_type == PacketType::HandshakeInit) {
                plain[..d.len()].copy_from_slice(d);
                return Some(d.len());
            }
            None
        })
        .expect("initiation on R1 → R2");
    let (h, _) = kin_net::wire::packet::InitHeader::parse(&plain[..inner_len]).unwrap();
    assert_eq!(h.area, Some(&ids[1].0));
    // No route to an unknown area: refused at once.
    let mut no = m.nodes[BA].add_remote_destination(now, &global_announce(B0, &AreaId([9; 8]), 1));
    assert_eq!(no, Err(kin_net::node::Error::UnknownDestination));
    // A local (non-global) announce can't be added either.
    let mut buf = vec![0u8; 256];
    let n =
        build_announce_area(&node_id(B0), &NameHash::of(APP), 1, None, b"hi", &mut buf).unwrap();
    no = m.nodes[BA].add_remote_destination(now, &buf[..n]);
    assert_eq!(no, Err(kin_net::node::Error::UnknownDestination));
}

/// An endpoint deep in area A reaches an endpoint deep in area B: its path request is answered
/// by its boundary (which knows the destination as a remote one), the boundary sends the
/// initiation into the backbone with B's area ID, B's boundary routes it by destination.
#[test]
fn endpoint_to_endpoint_across_areas() {
    let (mut m, ids) = world(5, 0);
    let now = Instant(m.now);
    m.nodes[BA]
        .add_remote_destination(now, &global_announce(B0, &ids[1], 1 << 40))
        .unwrap();
    let target = m.addrs[B0];
    m.nodes[A0].request_path(now, &target).unwrap();
    m.run_for(500);
    let e = *m.nodes[A0]
        .announces()
        .find(|e| e.address == target)
        .unwrap();
    assert_eq!((usize::from(e.peer), e.area()), (A1, Some(ids[1].0)));
    let (sa, sb) = m.connect(A0, B0, 0);
    m.transfer(A0, sa, B0, sb, 300_000);
    m.transfer(B0, sb, A0, sa, 100_000);
    for r in [A1, BA, R1, R2, BB, B1] {
        assert!(m.nodes[r].relay_labels() >= 2, "relay {r}");
    }
    // B's in-area nodes never heard anything from A.
    assert!(!heard(&m, B1, A0) && !heard(&m, BB, A0));
}

/// A backbone initiation without an area ID, or one for an area nobody announced, is refused;
/// an ordinary initiation is never routed out of its area onto the backbone.
#[test]
fn backbone_refuses_what_it_cannot_route() {
    let (mut m, _) = world(6, 0);
    // X (on R2's backbone link) knows nothing, but R2 refuses even an initiation it could
    // read: no area ID on the backbone.
    let now = Instant(m.now);
    let before = m.nodes[R2].stats().relay_refused;
    // A initiation for BB's destination from X, written by hand (no area flag).
    let mut pkt = vec![0u8; 200];
    let hl = kin_net::wire::packet::write_handshake_init_header(
        &mut pkt,
        0,
        0,
        [255, 255],
        u16::MAX,
        &m.addrs[BB].0,
        &[1, 2, 3, 4],
    )
    .unwrap();
    pkt.truncate(hl + 32 + 48 + 16);
    let seg = m.seg_of[X][0];
    m.put(X, seg, R2, &pkt, 0);
    // The same with the area flag for an unknown area.
    let mut with = pkt.clone();
    with.resize(pkt.len() + 8, 0);
    let n = kin_net::wire::packet::insert_init_area(&mut with, pkt.len(), &[7; 8]).unwrap();
    m.put(X, seg, R2, &with[..n], 0);
    m.run_for(100);
    let _ = now;
    assert_eq!(m.nodes[R2].stats().relay_refused, before + 2);
    assert_eq!(m.nodes[R2].relay_labels(), 0);
}

/// Area announces with a bad certificate are dropped everywhere: wrong area key signature,
/// expired, issued to another node, or naming another area than the announce.
#[test]
fn forged_and_expired_certificates_are_rejected() {
    let unix_ms = 1_800_000_000_000;
    let (mut m, ids) = world(7, unix_ms);
    let rogue = node_id(X);
    let now_s = (unix_ms / 1000) as u32;
    let good = AreaCert::issue(&area_key(5), &rogue.public_key(), u32::MAX);
    let mut forged = good;
    forged.expires -= 1; // signature no longer matches
    let expired = AreaCert::issue(&area_key(5), &rogue.public_key(), now_s - 10);
    let other = AreaCert::issue(&area_key(5), &node_id(R1).public_key(), u32::MAX);
    // set_area_cert checks the same.
    let at = Instant(m.now);
    for c in [&forged, &expired, &other] {
        assert_eq!(
            m.nodes[X].set_area_cert(at, c, 0, &[]),
            Err(kin_net::node::Error::InvalidCert)
        );
    }
    let nh = NameHash::of(AREA_APP_NAME);
    let mut cases: Vec<(AreaCert, [u8; 8])> = vec![
        (forged, forged.area_id().0),
        (expired, expired.area_id().0),
        (other, other.area_id().0),
        // A valid certificate, but the announce claims B's area.
        (good, ids[1].0),
    ];
    // And a valid one, which must get through.
    cases.push((good, good.area_id().0));
    let seg_bb = m.seg_of[X][0];
    let seg_a = m.seg_of[A0][0];
    let mut seq = 1u64 << 41;
    for (k, (cert, area)) in cases.iter().enumerate() {
        let mut app = [0u8; CERT_LEN + 1];
        let n = AreaInfo {
            cert: *cert,
            flags: 0,
            grant: None,
            pq_hash: None,
            hint: &[],
        }
        .write(&mut app)
        .unwrap();
        let mut buf = vec![0u8; 400];
        seq += 1;
        let len = build_announce_area(&rogue, &nh, seq, Some(area), &app[..n], &mut buf).unwrap();
        m.put(X, seg_bb, R2, &buf[..len], 0);
        // Inside area A, from A1's side.
        m.put(A1, seg_a, A0, &buf[..len], 0);
        m.run_for(200);
        let want = if k < 4 { 0 } else { 1 };
        let rogue_id = good.area_id().0;
        let routes = |i: usize| {
            m.nodes[i]
                .area_routes()
                .filter(|e| e.area() == Some(rogue_id))
                .count()
        };
        assert_eq!(routes(R2), want, "case {k} on R2");
        assert_eq!(routes(R1), want, "case {k} flooded to R1");
        assert_eq!(
            m.nodes[R2].stats().area_rejected,
            (k as u64 + 1).min(4),
            "case {k}"
        );
        // A0 keeps its own area, until a valid certificate from a nearer boundary (A1's
        // side: cost 1 against BA's 2) moves it.
        let area = if k < 4 { ids[0] } else { good.area_id() };
        assert_eq!(m.nodes[A0].area(), Some(area), "case {k}");
    }
    assert_eq!(m.nodes[A0].stats().area_rejected, 4);
}

fn bb_link_depth(depth: u8) -> IfaceParams {
    IfaceParams {
        area: AREA_BACKBONE,
        prefix_depth: depth,
        ..link(1, 1_000_000_000)
    }
}

/// Three-tier hierarchical locations (docs/milestone-5.5.md §9):
/// - Region 1 (`1`): `REG1` — `P11` (`1.1`) — {`L111` (`1.1.1`) — `E111`, `L112` (`1.1.2`) — `E112`},
///   and `P12` (`1.2`) — `L121` (`1.2.1`) — `E121`.
/// - Region 2 (`2`): `REG2` — `P21` (`2.1`) — `L211` (`2.1.1`) — `E211`.
///
/// Prefix filtering keeps depth-3 leaves inside their provider and depth-2 providers inside
/// their region; longest-prefix match routes sessions across same-provider, cross-provider,
/// and cross-region pairs; forged location grants are rejected.
#[test]
fn hierarchical_location_prefix_summarization_and_routing() {
    const REG1: usize = 0;
    const REG2: usize = 1;
    const P11: usize = 2;
    const P12: usize = 3;
    const P21: usize = 4;
    const L111: usize = 5;
    const L112: usize = 6;
    const L121: usize = 7;
    const L211: usize = 8;
    const E111: usize = 9;
    const E112: usize = 10;
    const E121: usize = 11;
    const E211: usize = 12;

    let unix_ms = 1_800_000_000_000;
    let mut m = Mesh::with_config(13, 19, |_, cfg| {
        cfg.unix_epoch_ms = unix_ms;
        cfg.global = true;
    });
    let local = link(1, 1_000_000_000);
    // Global core (depth 1 only).
    m.join(&[REG1, REG2], bb_link_depth(1), 20);
    // Intra-region backbones (depth <= 2).
    m.join(&[REG1, P11, P12], bb_link_depth(2), 5);
    m.join(&[REG2, P21], bb_link_depth(2), 5);
    // Provider backbones (depth <= 3).
    m.join(&[P11, L111, L112], bb_link_depth(3), 2);
    m.join(&[P12, L121], bb_link_depth(3), 2);
    m.join(&[P21, L211], bb_link_depth(3), 2);
    // Leaf areas.
    m.join(&[L111, E111], local, 1);
    m.join(&[L112, E112], local, 1);
    m.join(&[L121, E121], local, 1);
    m.join(&[L211, E211], local, 1);

    // Authority key hierarchy: root -> regions -> providers -> leaves.
    let root_key = Identity::from_seed(&[0x50; 32]);
    let reg1_key = Identity::from_seed(&[0x51; 32]);
    let reg2_key = Identity::from_seed(&[0x52; 32]);
    let p11_key = Identity::from_seed(&[0x53; 32]);
    let p12_key = Identity::from_seed(&[0x54; 32]);
    let p21_key = Identity::from_seed(&[0x55; 32]);
    let l111_key = Identity::from_seed(&[0x56; 32]);
    let l112_key = Identity::from_seed(&[0x57; 32]);
    let l121_key = Identity::from_seed(&[0x58; 32]);
    let l211_key = Identity::from_seed(&[0x59; 32]);

    let loc_r1 = Location::region(1).unwrap();
    let loc_r2 = Location::region(2).unwrap();
    let loc_p11 = Location::provider(1, 1).unwrap();
    let loc_p12 = Location::provider(1, 2).unwrap();
    let loc_p21 = Location::provider(2, 1).unwrap();
    let loc_111 = Location::area(1, 1, 1).unwrap();
    let loc_112 = Location::area(1, 1, 2).unwrap();
    let loc_121 = Location::area(1, 2, 1).unwrap();
    let loc_211 = Location::area(2, 1, 1).unwrap();

    let now = Instant(m.now);
    let assign = |m: &mut Mesh, idx: usize, parent: &Identity, area_k: &Identity, loc: Location| {
        let cert = AreaCert::issue(area_k, &m.nodes[idx].identity().public_key(), u32::MAX);
        let grant = LocationGrant::issue(parent, &area_k.public_key(), loc, u32::MAX);
        m.nodes[idx]
            .set_area_location(now, &cert, &grant, 0, &[])
            .unwrap();
    };
    assign(&mut m, REG1, &root_key, &reg1_key, loc_r1);
    assign(&mut m, REG2, &root_key, &reg2_key, loc_r2);
    assign(&mut m, P11, &reg1_key, &p11_key, loc_p11);
    assign(&mut m, P12, &reg1_key, &p12_key, loc_p12);
    assign(&mut m, P21, &reg2_key, &p21_key, loc_p21);
    assign(&mut m, L111, &p11_key, &l111_key, loc_111);
    assign(&mut m, L112, &p11_key, &l112_key, loc_112);
    assign(&mut m, L121, &p12_key, &l121_key, loc_121);
    assign(&mut m, L211, &p21_key, &l211_key, loc_211);

    m.announce_all();
    m.run_for(500);

    // Leaf endpoints learn their hierarchical location as their AreaId.
    assert_eq!(m.nodes[E111].area(), Some(loc_111.to_area_id()));
    assert_eq!(m.nodes[E112].area(), Some(loc_112.to_area_id()));
    assert_eq!(m.nodes[E121].area(), Some(loc_121.to_area_id()));
    assert_eq!(m.nodes[E211].area(), Some(loc_211.to_area_id()));

    let held_locs = |m: &Mesh, idx: usize| -> Vec<Location> {
        let mut v: Vec<_> = m.nodes[idx]
            .area_routes()
            .filter_map(|e| e.area().and_then(|a| Location::from_area_id(&AreaId(a))))
            .collect();
        v.sort();
        v
    };
    // REG1 sees only region 2 + region 1's providers (no leaves, no region 2 providers).
    assert_eq!(held_locs(&m, REG1), vec![loc_r2, loc_p11, loc_p12]);
    // REG2 sees only region 1 + region 2's provider.
    assert_eq!(held_locs(&m, REG2), vec![loc_r1, loc_p21]);
    // P11 sees regions 1 & 2, region 1's peer provider 1.2, and ONLY its own leaves 1.1.1 & 1.1.2.
    assert_eq!(
        held_locs(&m, P11),
        vec![loc_r1, loc_r2, loc_p12, loc_111, loc_112]
    );
    // L111 sees regions 1 & 2, providers 1.1 & 1.2, and sibling leaf 1.1.2 (never 1.2.1 or 2.1.1).
    assert_eq!(
        held_locs(&m, L111),
        vec![loc_r1, loc_r2, loc_p11, loc_p12, loc_112]
    );

    // Longest-prefix routing works across all 3 tiers:
    // same-provider (1.1.1 -> 1.1.2), cross-provider (1.1.1 -> 1.2.1), cross-region (1.1.1 -> 2.1.1).
    for (target_ep, target_loc) in [(E112, loc_112), (E121, loc_121), (E211, loc_211)] {
        let ann = global_announce_for(
            m.nodes[target_ep].identity(),
            &target_loc.to_area_id(),
            1 << 40,
            b"",
        );
        let now = Instant(m.now);
        m.nodes[L111].add_remote_destination(now, &ann).unwrap();
        let dst = m.addrs[target_ep];
        m.nodes[E111].request_path(now, &dst).unwrap();
        m.run_for(50);
        let (sa, sb) = m.connect(E111, target_ep, 0);
        m.transfer(E111, sa, target_ep, sb, 8_000);
    }

    // Forged location grant (bad signature, expired, or claiming a different location) is rejected.
    let rogue_key = Identity::from_seed(&[0x99; 32]);
    let rogue_cert = AreaCert::issue(&rogue_key, &m.nodes[L111].identity().public_key(), u32::MAX);
    let mut bad_grant = LocationGrant::issue(&p11_key, &rogue_key.public_key(), loc_211, u32::MAX);
    bad_grant.expires -= 1;
    assert_eq!(
        m.nodes[L111].set_area_location(Instant(m.now), &rogue_cert, &bad_grant, 0, &[]),
        Err(kin_net::node::Error::InvalidCert)
    );
    let mut app = [0u8; CERT_LEN + 1 + GRANT_LEN];
    let n = AreaInfo {
        cert: rogue_cert,
        flags: AREA_FLAG_LOCATION,
        grant: Some(bad_grant),
        pq_hash: None,
        hint: &[],
    }
    .write(&mut app)
    .unwrap();
    let mut pkt = vec![0u8; 400];
    let len = build_announce_area(
        m.nodes[L111].identity(),
        &NameHash::of(AREA_APP_NAME),
        1 << 42,
        Some(&loc_211.to_area_id().0),
        &app[..n],
        &mut pkt,
    )
    .unwrap();
    let before = m.nodes[P11].stats().area_rejected;
    let seg = m.seg_of[L111][0];
    m.put(L111, seg, P11, &pkt[..len], 0);
    m.run_for(100);
    assert_eq!(m.nodes[P11].stats().area_rejected, before + 1);
}

/// With the `dht` feature, boundaries configured with [`Node::set_area_location`] publish and
/// resolve global destinations across hierarchical regions through the DHT (identity → location).
#[cfg(feature = "dht")]
#[test]
fn hierarchical_location_dht_lookup_across_regions() {
    const REG1: usize = 0;
    const REG2: usize = 1;
    const P11: usize = 2;
    const P21: usize = 3;
    const L111: usize = 4;
    const L211: usize = 5;
    const E111: usize = 6;
    const E211: usize = 7;

    let unix_ms = 1_800_000_000_000;
    let mut m = Mesh::with_config(8, 23, |_, cfg| {
        cfg.unix_epoch_ms = unix_ms;
        cfg.global = true;
    });
    let local = link(1, 1_000_000_000);
    m.join(&[REG1, REG2], bb_link_depth(1), 15);
    m.join(&[REG1, P11], bb_link_depth(2), 5);
    m.join(&[REG2, P21], bb_link_depth(2), 5);
    m.join(&[P11, L111], bb_link_depth(3), 2);
    m.join(&[P21, L211], bb_link_depth(3), 2);
    m.join(&[L111, E111], local, 1);
    m.join(&[L211, E211], local, 1);

    let root_key = Identity::from_seed(&[0x60; 32]);
    let reg1_key = Identity::from_seed(&[0x61; 32]);
    let reg2_key = Identity::from_seed(&[0x62; 32]);
    let p11_key = Identity::from_seed(&[0x63; 32]);
    let p21_key = Identity::from_seed(&[0x64; 32]);
    let l111_key = Identity::from_seed(&[0x65; 32]);
    let l211_key = Identity::from_seed(&[0x66; 32]);

    let now = Instant(m.now);
    let assign = |m: &mut Mesh, idx: usize, parent: &Identity, area_k: &Identity, loc: Location| {
        let cert = AreaCert::issue(area_k, &m.nodes[idx].identity().public_key(), u32::MAX);
        let grant = LocationGrant::issue(parent, &area_k.public_key(), loc, u32::MAX);
        m.nodes[idx]
            .set_area_location(now, &cert, &grant, 0, &[])
            .unwrap();
    };
    assign(
        &mut m,
        REG1,
        &root_key,
        &reg1_key,
        Location::region(1).unwrap(),
    );
    assign(
        &mut m,
        REG2,
        &root_key,
        &reg2_key,
        Location::region(2).unwrap(),
    );
    assign(
        &mut m,
        P11,
        &reg1_key,
        &p11_key,
        Location::provider(1, 1).unwrap(),
    );
    assign(
        &mut m,
        P21,
        &reg2_key,
        &p21_key,
        Location::provider(2, 1).unwrap(),
    );
    assign(
        &mut m,
        L111,
        &p11_key,
        &l111_key,
        Location::area(1, 1, 1).unwrap(),
    );
    assign(
        &mut m,
        L211,
        &p21_key,
        &l211_key,
        Location::area(2, 1, 1).unwrap(),
    );

    m.announce_all();
    // Let boundaries bootstrap the DHT and publish E111 & E211 locators.
    m.run_for(5_000);

    // E111 asks for E211 with NO add_remote_destination: L111 resolves E211's location via DHT!
    let dst = m.addrs[E211];
    m.nodes[E111].request_path(Instant(m.now), &dst).unwrap();
    m.run_for(2_000);
    let (sa, sb) = m.connect(E111, E211, 0);
    m.transfer(E111, sa, E211, sb, 8_000);
}

/// SCION-like signed path segments (docs/milestone-5.5.md §9, `m55-signed-paths`):
/// - Sender chooses a cheaper valid signed path (`1 -> 3 -> 2`) over a more expensive direct
///   backbone path (`1 -> 2`), and traffic flows through `REG3`.
/// - Out-of-policy segments (`NO_TRANSIT`, `SAME_REGION`, `CUSTOMER_ONLY`) are never selected.
/// - Forged, tampered, expired, wrong-key, and locally-disallowed segments are rejected both
///   at the sender (`add_path_segment`) and at transit relays even when injected raw on the wire.
#[test]
fn signed_path_sender_choice_and_policy_enforcement() {
    const REG1: usize = 0;
    const REG2: usize = 1;
    const REG3: usize = 2;
    const P11: usize = 3;
    const P21: usize = 4;
    const L111: usize = 5;
    const L211: usize = 6;
    const E111: usize = 7;
    const E211: usize = 8;

    let unix_ms = 1_800_000_000_000;
    let now_s = (unix_ms / 1000) as u32;
    let mut m = Mesh::with_config(9, 41, |_, cfg| {
        cfg.unix_epoch_ms = unix_ms;
        cfg.global = true;
    });
    let local = link(1, 1_000_000_000);
    // Triangle global core (depth 1): REG1-REG2 direct, REG1-REG3, REG3-REG2.
    m.join(&[REG1, REG2], bb_link_depth(1), 15);
    m.join(&[REG1, REG3], bb_link_depth(1), 10);
    m.join(&[REG3, REG2], bb_link_depth(1), 10);
    // Intra-region (depth 2) and provider (depth 3) backbones.
    m.join(&[REG1, P11], bb_link_depth(2), 5);
    m.join(&[REG2, P21], bb_link_depth(2), 5);
    m.join(&[P11, L111], bb_link_depth(3), 2);
    m.join(&[P21, L211], bb_link_depth(3), 2);
    // Leaf areas.
    m.join(&[L111, E111], local, 1);
    m.join(&[L211, E211], local, 1);

    let root_key = Identity::from_seed(&[0x70; 32]);
    let reg1_key = Identity::from_seed(&[0x71; 32]);
    let reg2_key = Identity::from_seed(&[0x72; 32]);
    let reg3_key = Identity::from_seed(&[0x73; 32]);
    let p11_key = Identity::from_seed(&[0x74; 32]);
    let p21_key = Identity::from_seed(&[0x75; 32]);
    let l111_key = Identity::from_seed(&[0x76; 32]);
    let l211_key = Identity::from_seed(&[0x77; 32]);

    let loc_r1 = Location::region(1).unwrap();
    let loc_r2 = Location::region(2).unwrap();
    let loc_r3 = Location::region(3).unwrap();
    let loc_p11 = Location::provider(1, 1).unwrap();
    let loc_p21 = Location::provider(2, 1).unwrap();
    let loc_111 = Location::area(1, 1, 1).unwrap();
    let loc_211 = Location::area(2, 1, 1).unwrap();

    let now = Instant(m.now);
    let assign = |m: &mut Mesh, idx: usize, parent: &Identity, area_k: &Identity, loc: Location| {
        let cert = AreaCert::issue(area_k, &m.nodes[idx].identity().public_key(), u32::MAX);
        let grant = LocationGrant::issue(parent, &area_k.public_key(), loc, u32::MAX);
        m.nodes[idx]
            .set_area_location(now, &cert, &grant, 0, &[])
            .unwrap();
    };
    assign(&mut m, REG1, &root_key, &reg1_key, loc_r1);
    assign(&mut m, REG2, &root_key, &reg2_key, loc_r2);
    assign(&mut m, REG3, &root_key, &reg3_key, loc_r3);
    assign(&mut m, P11, &reg1_key, &p11_key, loc_p11);
    assign(&mut m, P21, &reg2_key, &p21_key, loc_p21);
    assign(&mut m, L111, &p11_key, &l111_key, loc_111);
    assign(&mut m, L211, &p21_key, &l211_key, loc_211);

    m.announce_all();
    m.run_for(500);

    // Give L111 E211's signed global announce (as DHT lookup delivers).
    let ann = global_announce_for(
        m.nodes[E211].identity(),
        &loc_211.to_area_id(),
        1 << 40,
        b"",
    );
    m.nodes[L111]
        .add_remote_destination(Instant(m.now), &ann)
        .unwrap();
    m.nodes[E111]
        .request_path(Instant(m.now), &m.addrs[E211])
        .unwrap();
    m.run_for(100);

    // Build two valid segments: expensive direct (1 -> 2, cost 100) vs cheap transit (1 -> 3 -> 2, cost 30).
    let mut seg_direct = PathSegment::start(
        &reg1_key,
        loc_r1,
        Some(loc_r2),
        TransitPolicy::TRANSIT_ANY,
        50,
        u32::MAX,
    );
    seg_direct
        .extend(
            &reg2_key,
            loc_r2,
            None,
            TransitPolicy::TRANSIT_ANY,
            50,
            u32::MAX,
        )
        .unwrap();

    let mut seg_via_r3 = PathSegment::start(
        &reg1_key,
        loc_r1,
        Some(loc_r3),
        TransitPolicy::TRANSIT_ANY,
        10,
        u32::MAX,
    );
    seg_via_r3
        .extend(
            &reg3_key,
            loc_r3,
            Some(loc_r2),
            TransitPolicy::TRANSIT_ANY,
            10,
            u32::MAX,
        )
        .unwrap();
    seg_via_r3
        .extend(
            &reg2_key,
            loc_r2,
            None,
            TransitPolicy::TRANSIT_ANY,
            10,
            u32::MAX,
        )
        .unwrap();

    let t = Instant(m.now);
    m.nodes[L111].add_path_segment(t, &seg_direct).unwrap();
    m.nodes[L111].add_path_segment(t, &seg_via_r3).unwrap();
    assert_eq!(
        m.nodes[L111].select_path_segment(t, loc_111, loc_211),
        Some(seg_via_r3)
    );

    // 1. Connect E111 -> E211: sender's boundary chooses 1 -> 3 -> 2; traffic crosses REG3.
    let (sa, sb) = m.connect(E111, E211, 0);
    m.transfer(E111, sa, E211, sb, 8_000);
    assert!(
        m.nodes[REG3].stats().path_seg_routed >= 1,
        "REG3 did not carry the chosen signed path"
    );
    assert!(m.nodes[REG3].relay_labels() >= 2);
    let _ = m.nodes[E111].close(sa);
    m.run_for(200);

    // 2. Out-of-policy segments (NO_TRANSIT, SAME_REGION, CUSTOMER_ONLY) are cheaper but NEVER chosen.
    m.nodes[L111].clear_path_segments();
    m.nodes[L111]
        .add_path_segment(Instant(m.now), &seg_direct)
        .unwrap();
    for pol in [
        TransitPolicy::NO_TRANSIT,
        TransitPolicy::SAME_REGION,
        TransitPolicy::CUSTOMER_ONLY,
    ] {
        let mut s = PathSegment::start(
            &reg1_key,
            loc_r1,
            Some(loc_r3),
            TransitPolicy::TRANSIT_ANY,
            1,
            u32::MAX,
        );
        s.extend(&reg3_key, loc_r3, Some(loc_r2), pol, 1, u32::MAX)
            .unwrap();
        s.extend(
            &reg2_key,
            loc_r2,
            None,
            TransitPolicy::TRANSIT_ANY,
            1,
            u32::MAX,
        )
        .unwrap();
        m.nodes[L111].add_path_segment(Instant(m.now), &s).unwrap();
    }
    assert_eq!(
        m.nodes[L111].select_path_segment(Instant(m.now), loc_111, loc_211),
        Some(seg_direct),
        "out-of-policy segment must never be selected"
    );
    let r3_routed_before = m.nodes[REG3].stats().path_seg_routed;
    let (sa2, sb2) = m.connect(E111, E211, 0);
    m.transfer(E111, sa2, E211, sb2, 4_000);
    assert_eq!(
        m.nodes[REG3].stats().path_seg_routed,
        r3_routed_before,
        "REG3 should not have been used when all its segments are out-of-policy"
    );
    let _ = m.nodes[E111].close(sa2);
    m.run_for(200);

    // 3. Forged, expired, and wrong-key segments are rejected by add_path_segment.
    let rogue_key = Identity::from_seed(&[0x9e; 32]);
    let mut wrong_key_seg = PathSegment::start(
        &reg1_key,
        loc_r1,
        Some(loc_r3),
        TransitPolicy::TRANSIT_ANY,
        1,
        u32::MAX,
    );
    wrong_key_seg
        .extend(
            &rogue_key,
            loc_r3,
            Some(loc_r2),
            TransitPolicy::TRANSIT_ANY,
            1,
            u32::MAX,
        )
        .unwrap();
    wrong_key_seg
        .extend(
            &reg2_key,
            loc_r2,
            None,
            TransitPolicy::TRANSIT_ANY,
            1,
            u32::MAX,
        )
        .unwrap();

    let mut expired_seg = PathSegment::start(
        &reg1_key,
        loc_r1,
        Some(loc_r2),
        TransitPolicy::TRANSIT_ANY,
        1,
        now_s - 10,
    );
    expired_seg
        .extend(
            &reg2_key,
            loc_r2,
            None,
            TransitPolicy::TRANSIT_ANY,
            1,
            u32::MAX,
        )
        .unwrap();

    let mut tampered_bytes = [0u8; kin_net::path_seg::MAX_SEGMENT_BYTES];
    let sn = seg_via_r3.write(&mut tampered_bytes).unwrap();
    tampered_bytes[sn - 1] ^= 0xff;
    let tampered_seg = PathSegment::parse(&tampered_bytes[..sn]).unwrap();

    let rej_before = m.nodes[L111].stats().path_seg_rejected;
    for bad in [&wrong_key_seg, &expired_seg, &tampered_seg] {
        assert_eq!(
            m.nodes[L111].add_path_segment(Instant(m.now), bad),
            Err(kin_net::node::Error::InvalidCert)
        );
    }
    assert_eq!(m.nodes[L111].stats().path_seg_rejected, rej_before + 3);

    // 4. Malicious sender injects raw KIND_SOURCE_PATH directly into REG3:
    //    (a) wrong-key segment, (b) tampered signature, (c) valid segment after REG3 sets NO_TRANSIT.
    let mut inner = vec![0u8; 200];
    let hl = kin_net::wire::packet::write_handshake_init_header_area(
        &mut inner,
        1,
        0,
        [200, 200],
        1400,
        &m.addrs[E211].0,
        Some(&loc_211.to_area_id().0),
        &[0xaa, 0xbb, 0xcc, 0xdd],
    )
    .unwrap();
    inner.truncate(hl + 97);

    let seg_r1_r3 = m.seg_of[REG1][1];
    let r3_rej_0 = m.nodes[REG3].stats().path_seg_rejected;
    let r3_routed_0 = m.nodes[REG3].stats().path_seg_routed;
    let mut pkt = vec![0u8; 1350];

    // (a) Wrong area key for REG3
    let n = write_source_path(1, loc_111, loc_211, &wrong_key_seg, &inner, &mut pkt).unwrap();
    m.put(REG1, seg_r1_r3, REG3, &pkt[..n], 0);
    // (b) Tampered signature
    let n = write_source_path(1, loc_111, loc_211, &tampered_seg, &inner, &mut pkt).unwrap();
    m.put(REG1, seg_r1_r3, REG3, &pkt[..n], 0);
    // (c) Validly signed segment, but REG3's local transit policy is NO_TRANSIT
    m.nodes[REG3].set_transit_policy(TransitPolicy::NO_TRANSIT);
    let n = write_source_path(1, loc_111, loc_211, &seg_via_r3, &inner, &mut pkt).unwrap();
    m.put(REG1, seg_r1_r3, REG3, &pkt[..n], 0);
    m.run_for(100);

    assert_eq!(m.nodes[REG3].stats().path_seg_rejected, r3_rej_0 + 3);
    assert_eq!(
        m.nodes[REG3].stats().path_seg_routed,
        r3_routed_0,
        "REG3 must never forward forged or out-of-policy segments"
    );
}
