//! N-node simulator for multi-hop: nodes with several interfaces,
//! joined by segments (a LAN or a point-to-point link) with their own delay, loss and
//! interface parameters. Peer IDs are node indices. Driven through the public sans-I/O API.
//!
//! Covers the path table (announce relaying with delay, cancel on overhear, rate limits and
//! hop limit, path requests, expiry) and sessions through relays (label switching, route
//! choice by minimum rate, refusals).

#![cfg(feature = "relay")]

include!("common/mesh_sim.rs");

#[test]
fn line_converges_with_hop_counts() {
    let mut m = Mesh::line(6, 1);
    m.announce_all();
    m.run_for(1000);
    for i in 0..6 {
        assert_eq!(m.nodes[i].announces().count(), 5, "node {i}");
        for j in 0..6 {
            if i != j {
                let (hops, cost, next) = m.route(i, j).unwrap();
                assert_eq!(usize::from(hops), i.abs_diff(j));
                assert_eq!(cost, i.abs_diff(j) as u64);
                assert_eq!(next, if j > i { i + 1 } else { i - 1 });
                m.check_walk(i, j);
            }
        }
    }
    // Each relay sent each foreign announce at most once per interface.
    for (i, n) in m.nodes.iter().enumerate().take(5).skip(1) {
        assert!(n.stats().announces_relayed <= 5 * 2, "node {i}");
    }
}

/// Diamond A–B–D / A–C–D: the B side is cheap but narrow, the C side dear but wide, and the
/// dear one arrives first. A ends up with B as the route and C as the wide route.
#[test]
fn diamond_picks_cheapest_and_keeps_widest() {
    let mut m = Mesh::new(4, 2, &[]);
    let (a, b, c, d) = (0, 1, 2, 3);
    m.join(&[a, b], link(1, 1_000_000_000), 1);
    m.join(&[b, d], link(1, 1_000_000), 30); // narrow and slow to cross
    m.join(&[a, c], link(1, 1_000_000_000), 1);
    m.join(&[c, d], link(10, 1_000_000_000), 1);
    m.announce(d);
    m.run_for(500);
    let e = *m.nodes[a]
        .announces()
        .find(|e| e.address == m.addrs[d])
        .unwrap();
    assert_eq!((usize::from(e.peer), e.cost, e.hops), (b, 2, 2));
    assert_eq!(e.rate, rate::encode_floor(1_000_000));
    let w = e.wide.expect("wide route via C");
    assert_eq!(
        (usize::from(w.peer), w.cost, w.rate),
        (c, 11, rate::encode_floor(1_000_000_000))
    );
}

#[test]
fn hop_limit_stops_announces() {
    let mut m = Mesh::line(35, 3);
    m.announce(34);
    m.announce(31);
    m.run_for(3000);
    // 34 is 34 links from node 0, 31 is 31.
    assert!(m.route(0, 34).is_none());
    assert_eq!(m.route(1, 34).map(|r| r.0), None); // 33 links
    assert_eq!(m.route(2, 34).map(|r| r.0), Some(32));
    assert_eq!(m.route(0, 31).map(|r| r.0), Some(31));
}

/// A ring keeps announcing every 5 s for a minute: routes stay loop-free and consistent, and
/// the per-destination forwarding interval caps relay traffic.
#[test]
fn ring_is_loop_free_and_rate_limited() {
    let n = 6;
    let mut m = Mesh::new(n, 4, &[]);
    for i in 0..n {
        m.join(&[i, (i + 1) % n], link(1, 1_000_000_000), 1 + i as u64);
    }
    for _ in 0..13 {
        m.announce_all();
        m.run_for(5000);
    }
    for i in 0..n {
        for j in 0..n {
            if i != j {
                let (hops, ..) = m.route(i, j).unwrap();
                let d = i.abs_diff(j);
                assert_eq!(usize::from(hops), d.min(n - d), "{i}→{j}");
                m.check_walk(i, j);
            }
        }
    }
    // Per relay: 5 foreign destinations × 2 interfaces × (first sight + one refresh per 30 s in
    // 65 s + a few same-sequence improvements). Without the limit it would be ~13 per pair.
    for (i, node) in m.nodes.iter().enumerate().take(n) {
        let r = node.stats().announces_relayed;
        eprintln!("ring node {i}: {r} announces relayed");
        assert!(r <= 5 * 2 * 5, "node {i} relayed {r}");
    }
}

/// Three relays bridge a segment where node 4 announces onto a LAN with node 0. The first to
/// fire relays it; the others hear that copy on the LAN and cancel theirs.
#[test]
fn cancel_on_overhear() {
    let mut total = 0;
    for seed in 0..20 {
        let mut m = Mesh::new(5, 100 + seed, &[]);
        m.join(&[1, 2, 3, 4], link(1, 1_000_000_000), 1);
        let lan = m.join(&[0, 1, 2, 3], link(1, 1_000_000_000), 1);
        m.announce(4);
        m.run_for(200);
        assert_eq!(m.route(0, 4).map(|r| r.0), Some(2));
        let sent = m.segs[lan].announces;
        assert!((1..=3).contains(&sent));
        total += sent;
    }
    eprintln!("cancel on overhear: {total} copies on the LAN in 20 runs");
    // Only near-simultaneous timers (within the 1 ms LAN delay out of 20 ms) both go.
    assert!(
        total <= 30,
        "{total} relayed copies in 20 runs (3 each without cancelling)"
    );
}

/// Receiving on one UDP interface does not imply a shared broadcast
/// segment. Suppress a cached reply only when both peers share it.
#[cfg(feature = "std")]
#[test]
fn path_request_on_mixed_segment() {
    for (requester, next_hop) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut m = Mesh::new(3, 156, &[0, 2]);
        m.join(&[0, 1, 2], link(1, 1_000_000_000), 1);
        m.down[0] = true;
        m.announce(2);
        m.run_for(100);
        assert!(m.route(1, 2).is_some());
        // Reassigning a peer ID must also clear its old exception.
        m.nodes[1].set_peer_on_segment(0, 0, false);
        m.nodes[1].set_peer_on_segment(0, 0, requester);
        m.nodes[1].set_peer_on_segment(0, 2, next_hop);
        m.down[0] = false;
        m.down[2] = true;
        m.nodes[0]
            .request_path(Instant(m.now), &m.addrs[2])
            .unwrap();
        m.run_for(200);
        assert_eq!(m.route(0, 2).is_some(), !(requester && next_hop));
    }
}

/// A late joiner asks for a destination it missed: the first relay answers from its table, so
/// the request goes no further.
#[test]
fn path_request_answered_from_a_relay_table() {
    let mut m = Mesh::line(4, 5);
    m.down[0] = true;
    m.announce_all();
    m.run_for(500);
    m.down[0] = false;
    assert!(m.route(0, 3).is_none());
    let now = Instant(m.now);
    let target = m.addrs[3];
    m.nodes[0].request_path(now, &target).unwrap();
    // A second call within a second does nothing.
    m.nodes[0].request_path(now, &target).unwrap();
    m.run_for(200);
    assert_eq!(m.route(0, 3).map(|r| (r.0, r.2)), Some((3, 1)));
    assert_eq!(m.nodes[1].stats().requests_answered, 1);
    assert_eq!(m.nodes[2].stats().requests_relayed, 0);
    assert_eq!(m.nodes[3].stats().requests_answered, 0);
}

/// Nobody on the way knows the destination: the request reaches it, it announces again, and
/// the relay that passed the request hands the announce back.
#[test]
fn path_request_reaches_the_destination() {
    let mut m = Mesh::line(3, 6);
    m.down[1] = true;
    m.announce(2);
    m.run_for(100);
    m.down[1] = false;
    assert!(m.route(1, 2).is_none());
    let target = m.addrs[2];
    m.nodes[0].request_path(Instant(m.now), &target).unwrap();
    m.run_for(200);
    assert_eq!(m.route(0, 2).map(|r| (r.0, r.2)), Some((2, 1)));
    assert_eq!(m.nodes[1].stats().requests_relayed, 1);
    assert_eq!(m.nodes[2].stats().requests_answered, 1);
    // A destination that never announced stays silent.
    let mut m = Mesh::line(2, 7);
    let target = m.addrs[1];
    m.nodes[0].request_path(Instant(0), &target).unwrap();
    m.run_for(200);
    assert!(m.route(0, 1).is_none());
    assert_eq!(m.nodes[1].stats().requests_answered, 0);
}

#[test]
fn non_relays_and_relay_off_interfaces_forward_nothing() {
    let mut m = Mesh::new(3, 8, &[1]);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    m.join(&[1, 2], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(500);
    assert!(m.route(0, 2).is_none() && m.route(2, 0).is_none());
    assert!(m.route(0, 1).is_some());
    // A relay whose far interface has relaying off.
    let mut m = Mesh::new(3, 9, &[]);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    let mut off = link(1, 1_000_000_000);
    off.relay = false;
    m.join(&[1, 2], off, 1);
    m.announce_all();
    m.run_for(500);
    assert!(m.route(2, 0).is_none());
    assert!(m.route(0, 2).is_some()); // 2's announce came in on the off side, left on the on side
}

#[test]
fn routes_expire_without_refresh() {
    let mut m = Mesh::line(3, 10);
    m.announce(2);
    m.run_for(100);
    assert!(m.route(0, 2).is_some());
    let expiry = NodeConfig::new().route_expiry_ms;
    m.run_for(expiry - 20_000);
    assert!(m.route(0, 2).is_some());
    m.run_for(40_000);
    assert!(m.route(0, 2).is_none() && m.route(1, 2).is_none());
}

// ---------------------------------------------------------------------------------------------
// Step 4: sessions through relays
// ---------------------------------------------------------------------------------------------

/// Injects `data` at node `to` as if node `from` sent it on segment `seg`.
fn inject(m: &mut Mesh, seg: usize, from: usize, to: usize, data: Vec<u8>) {
    let iface = m.segs[seg].members.iter().find(|x| x.0 == to).unwrap().1;
    m.seq += 1;
    let (at, seq) = (m.now + 1, m.seq);
    m.heap.push(Pkt {
        at,
        seq,
        to,
        iface,
        from,
        data,
    });
}

/// A relay's labels can't be re-pointed or removed by
/// anyone but the hops they're bound to, and a paired label never changes. Node 3 shares the
/// LAN between relay 1 and node 2 and knows the session's labels.
#[test]
fn relay_labels_resist_forged_responses_and_refusals() {
    use kin_net::wire::packet::{PathRefused, write_handshake_resp_header};
    let mut m = Mesh::new(4, 61, &[]);
    let a = m.join(&[0, 1], link(1, 1_000_000_000), 1);
    let lan = m.join(&[1, 2, 3], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(3_000);
    let (sa, sb) = m.connect(0, 2, 0);
    let now = Instant(m.now);
    let ls: Vec<_> = m.nodes[1].relayed(now).collect();
    assert_eq!(ls.len(), 2);
    // The reverse label (towards 0) is the one whose packets go out on interface 0.
    let lr = ls.iter().find(|l| l.to.iface == 0).unwrap().label;
    let lf = ls.iter().find(|l| l.to.iface == 1).unwrap().label;
    let mut buf = [0u8; 256];
    // A response for the paired reverse label: from the stranger, and from the right hop
    // with another forward label. Then refusals for both labels.
    for from in [3, 2] {
        let n = write_handshake_resp_header(&mut buf, &lr, &[9, 9, 9, 9], 255, 1400).unwrap();
        let mut p = buf[..n].to_vec();
        p.extend_from_slice(&[0u8; 48]);
        inject(&mut m, lan, from, 1, p);
        for label in [lr, lf] {
            let n = PathRefused {
                label: &label,
                reason: RefuseReason::Busy,
            }
            .write(&mut buf)
            .unwrap();
            inject(&mut m, lan, from, 1, buf[..n].to_vec());
        }
    }
    // Data for the forward label from the stranger (the right label, the wrong hop) and from
    // the other side.
    let mut d = vec![0u8; 60];
    d[1..5].copy_from_slice(&lf);
    inject(&mut m, lan, 3, 1, d.clone());
    inject(&mut m, a, 0, 1, {
        d[1..5].copy_from_slice(&lr);
        d
    });
    m.run_for(100);
    let after: Vec<_> = m.nodes[1].relayed(Instant(m.now)).collect();
    assert_eq!(after.len(), 2, "labels removed");
    for l in &ls {
        let x = after.iter().find(|x| x.label == l.label).unwrap();
        assert_eq!(x.to, l.to, "label re-pointed");
    }
    m.transfer(0, sa, 2, sb, 256 << 10);
    assert!(m.closed(0).is_none() && m.closed(2).is_none());
}

/// Milestone 3.5 step 2's dead-next-hop rule must not fire on healthy sessions: a transfer
/// that ends, then an idle spell with keepalives (the initiator's goes out after 15 s of
/// nothing from the far side).
#[test]
fn idle_relayed_session_keeps_the_relay_route() {
    // A slow far link, so the relay's check falls between the initiator's keepalive (the
    // first packet after the idle spell) and the reply.
    let mut m = Mesh::new(3, 73, &[]);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    m.join(&[1, 2], link(1, 1_000_000_000), 300);
    m.announce_all();
    m.run_for(5_000);
    let (sa, sb) = m.connect(0, 2, 0);
    m.transfer(0, sa, 2, sb, 64 << 10);
    m.run_for(40_000);
    let e = m.nodes[1]
        .announces()
        .find(|e| e.address == m.addrs[2])
        .unwrap();
    assert!(!e.broken);
    assert!(m.closed(0).is_none());
}

/// Milestone 3.5 step 3 (stress finding L1): initiators behind one relay don't share one
/// small handshake bucket. 20 clients connect at once and all are up within a second (with a
/// bucket of 4 per hop, most waited for retries).
#[test]
fn many_initiators_behind_one_relay_connect_at_once() {
    let clients = 20;
    let (relay, srv) = (clients, clients + 1);
    let mut m = Mesh::new(
        clients + 2,
        75,
        &(0..clients).chain([srv]).collect::<Vec<_>>(),
    );
    m.join(
        &(0..=clients).collect::<Vec<_>>(),
        link(1, 1_000_000_000),
        1,
    );
    m.join(&[relay, srv], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(5_000);
    let t0 = m.now;
    let ids: Vec<_> = (0..clients)
        .map(|c| m.nodes[c].connect(Instant(m.now), &m.addrs[srv]).unwrap())
        .collect();
    let mut up = vec![false; clients];
    m.run_until(10_000, |m| {
        for c in 0..clients {
            up[c] |= m.events[c]
                .iter()
                .any(|e| matches!(e, Event::SessionUp(s) if *s == ids[c]));
        }
        up.iter().all(|&u| u)
    });
    assert!(m.now - t0 < 1_000_000, "{} ms", (m.now - t0) / 1000);
}

/// Milestone 3.5 step 4 (the M1h start-of-session failures): a bit flip in the response's
/// clear-text forward label on its way to the relay makes the relay label every data packet
/// wrongly; the response still authenticates, so only the responder can notice. It
/// recognises its own session under the wrong label and the transfer completes.
#[test]
fn corrupted_forward_label_in_the_response() {
    for bit in 0..8 {
        let mut m = Mesh::line(3, 77);
        m.announce_all();
        m.run_for(3_000);
        let addr = m.addrs[2];
        let sa = m.nodes[0].connect(Instant(m.now), &addr).unwrap();
        m.flush();
        let mut flipped = false;
        m.run_until(5_000, |m| {
            if !flipped {
                let pkts = std::mem::take(&mut m.heap).into_vec();
                for mut p in pkts {
                    if p.from == 2 && p.to == 1 && (p.data[0] >> 3) & 7 == 2 {
                        // type, label (4 bytes), then the forward label.
                        p.data[5] ^= 1 << bit;
                        flipped = true;
                    }
                    m.heap.push(p);
                }
            }
            m.events[0]
                .iter()
                .any(|e| matches!(e, Event::SessionUp(s) if *s == sa))
        });
        assert!(flipped);
        let sb = m.take_up(2).unwrap();
        let _ = m.take_up(0);
        m.transfer(0, sa, 2, sb, 128 << 10);
        assert!(m.closed(0).is_none(), "bit {bit}");
    }
}

/// Stress finding B1 by corruption: every single-bit flip of a relayed data packet's type
/// byte, delivered to the relay, leaves the session working (one flip used to turn it into a
/// response that re-pointed the label).
#[test]
fn flipped_type_byte_cannot_break_a_relayed_session() {
    for bit in 0..8 {
        let mut m = Mesh::line(3, 71);
        m.announce_all();
        m.run_for(3_000);
        let (sa, sb) = m.connect(0, 2, 0);
        m.nodes[0].send_datagram(sa, &[1u8; 1000]).unwrap();
        m.flush();
        let p = m
            .heap
            .iter()
            .find(|p| p.from == 0 && p.to == 1 && p.data.len() > 1000)
            .unwrap();
        // (The datagram itself is delivered too; 2 drains it below.)
        let mut d = p.data.clone();
        d[0] ^= 1 << bit;
        inject(&mut m, 0, 0, 1, d);
        m.run_for(200);
        while m.nodes[2].recv_datagram(sb, &mut [0u8; 2048]).is_some() {}
        m.events[2].clear();
        m.transfer(0, sa, 2, sb, 128 << 10);
        assert!(m.closed(0).is_none(), "bit {bit}");
    }
}

/// 0 – 1 – 2 – 3: a session from 0 to 3 through two relays, data both ways. The relays hold
/// two labels each, never decrypt, and drop the labels after the idle timeout.
#[test]
fn session_through_two_relays() {
    let mut m = Mesh::line(4, 20);
    m.announce_all();
    m.run_for(500);
    let (a, b) = m.connect(0, 3, 0);
    assert_eq!(usize::from(m.nodes[0].session_info(a).unwrap().peer), 1);
    assert_eq!(m.nodes[1].relay_labels(), 2);
    assert_eq!(m.nodes[2].relay_labels(), 2);
    m.transfer(0, a, 3, b, 300_000);
    m.transfer(3, b, 0, a, 100_000);
    m.nodes[0].send_datagram(a, b"ping").unwrap();
    m.run_for(50);
    let mut buf = [0u8; 16];
    assert_eq!(m.nodes[3].recv_datagram(b, &mut buf), Some(4));
    assert!(m.nodes[1].stats().packets_relayed > 200);
    assert_eq!(m.nodes[1].stats().relay_refused, 0);
    // What `kin status` shows: two linked directions, the 0 → 3 one carrying the 300 kB.
    let now = Instant(m.now);
    let dirs: Vec<_> = m.nodes[1].relayed(now).collect();
    assert_eq!(dirs.len(), 2);
    assert_eq!(dirs[0].pair, Some(dirs[1].label));
    assert_eq!(dirs[1].pair, Some(dirs[0].label));
    let total: u64 = dirs.iter().map(|d| d.bytes).sum();
    let to3 = dirs.iter().find(|d| usize::from(d.to.peer) == 2).unwrap();
    assert!(to3.bytes > 300_000 && to3.bytes < total, "{dirs:?}");
    let idle = NodeConfig::new().idle_timeout_ms;
    assert!(
        dirs.iter().all(|d| d.packets > 0 && d.idle_ms < idle),
        "{dirs:?}"
    );
    // Close, then the labels go once idle.
    m.nodes[0].close(a).unwrap();
    m.run_until(5_000, |m| m.closed(3).is_some());
    m.run_for(NodeConfig::new().idle_timeout_ms + 15_000);
    assert_eq!(m.nodes[1].relay_labels(), 0);
    assert_eq!(m.nodes[2].relay_labels(), 0);
}

/// `kin trace`: probes with TTL 1, 2, 3 are answered by the first
/// relay, the second, and the far end, from either side; a relay answers at most 10 per second.
#[test]
fn trace_probes_answered_per_hop() {
    let mut m = Mesh::line(4, 20);
    m.announce_all();
    m.run_for(500);
    let (a, b) = m.connect(0, 3, 0);
    for (from, id) in [(0, a), (3, b)] {
        for ttl in 1..=4u8 {
            let p = m.nodes[from].trace(id, ttl).unwrap();
            m.run_for(200);
            let hop = m.nodes[from].trace_reply(p).unwrap_or_else(|| {
                panic!(
                    "from {from} ttl {ttl}: no answer, relayed {} {}",
                    m.nodes[1].stats().packets_relayed,
                    m.nodes[3].stats().packets_dropped
                )
            });
            assert_eq!(hop.destination, ttl >= 3, "from {from}, ttl {ttl}: {hop:?}");
            assert_eq!(m.nodes[from].trace_reply(p), None, "taken once");
        }
    }
    // The budget: 12 probes for the first relay within a second (in rounds of 4, the
    // answers the sender remembers), 10 answered.
    m.run_for(1_100);
    let mut answered = 0;
    for _ in 0..3 {
        let probes: Vec<_> = (0..4)
            .map(|_| {
                let p = m.nodes[0].trace(a, 1).unwrap();
                m.run_for(1);
                p
            })
            .collect();
        m.run_for(50);
        answered += probes
            .iter()
            .filter(|&&p| m.nodes[0].trace_reply(p).is_some())
            .count();
    }
    assert_eq!(answered, 10);
    assert!(m.nodes[1].stats().packets_relayed > 0);
    // The session is unharmed.
    m.transfer(0, a, 3, b, 50_000);
}

/// Several sessions through one relay at once, both directions, plus a direct one.
#[test]
fn many_sessions_share_a_relay() {
    // 0, 1 on one side of relay 2; 3, 4 on the other.
    let mut m = Mesh::new(5, 21, &[0, 1, 3, 4]);
    m.join(&[0, 1, 2], link(1, 1_000_000_000), 1);
    m.join(&[2, 3, 4], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(500);
    let s1 = m.connect(0, 3, 0);
    let s2 = m.connect(4, 1, 0);
    let s3 = m.connect(1, 4, 0);
    let s4 = m.connect(0, 1, 0); // same LAN: direct
    assert_eq!(m.nodes[2].relay_labels(), 6);
    m.transfer(0, s1.0, 3, s1.1, 50_000);
    m.transfer(4, s2.0, 1, s2.1, 50_000);
    m.transfer(1, s3.0, 4, s3.1, 50_000);
    m.transfer(0, s4.0, 1, s4.1, 50_000);
}

/// A diamond: a session asking for more than the cheap side's 1 Mbit/s goes the wide way;
/// asking for more than any route carries fails locally.
#[test]
fn min_rate_picks_the_wide_route() {
    let mut m = Mesh::new(4, 22, &[]);
    let (a, b, c, d) = (0, 1, 2, 3);
    m.join(&[a, b], link(1, 1_000_000_000), 1);
    m.join(&[b, d], link(1, 1_000_000), 30);
    m.join(&[a, c], link(1, 1_000_000_000), 1);
    m.join(&[c, d], link(10, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(2_000);
    let (s, _) = m.connect(a, d, 0);
    assert_eq!(usize::from(m.nodes[a].session_info(s).unwrap().peer), b);
    let (s, sd) = m.connect(a, d, 50_000_000);
    assert_eq!(usize::from(m.nodes[a].session_info(s).unwrap().peer), c);
    m.transfer(a, s, d, sd, 100_000);
    let addr = m.addrs[d];
    assert!(
        m.nodes[a]
            .connect_min_rate(Instant(m.now), &addr, 5_000_000_000)
            .is_err()
    );
}

/// A relay that can't forward (here: its outgoing interface stopped relaying) answers with a
/// refusal, and the initiator gets `PathRefused(NoRoute)` in one round trip, not a timeout.
#[test]
fn relay_without_route_refuses() {
    let mut m = Mesh::line(3, 23);
    m.announce_all();
    m.run_for(500);
    let mut p = link(1, 1_000_000_000);
    p.relay = false;
    m.nodes[1].set_interface(1, p).unwrap();
    let addr = m.addrs[2];
    let start = m.now;
    let s = m.nodes[0].connect(Instant(m.now), &addr).unwrap();
    m.run_until(2_000, |m| m.closed(0).is_some());
    assert_eq!(
        m.closed(0),
        Some((s, CloseReason::PathRefused(RefuseReason::NoRoute)))
    );
    assert_eq!(m.nodes[1].stats().relay_refused, 1);
    assert_eq!(m.nodes[1].relay_labels(), 0);
    assert!(m.now - start < 100_000, "refused within a round trip");
}

/// The refusal comes back from two hops away through the first relay's label.
#[test]
fn refusal_travels_back_through_relays() {
    let mut m = Mesh::line(4, 24);
    m.announce_all();
    m.run_for(500);
    let mut p = link(1, 1_000_000_000);
    p.relay = false;
    m.nodes[2].set_interface(1, p).unwrap();
    let addr = m.addrs[3];
    let s = m.nodes[0].connect(Instant(m.now), &addr).unwrap();
    m.run_until(2_000, |m| m.closed(0).is_some());
    assert_eq!(
        m.closed(0),
        Some((s, CloseReason::PathRefused(RefuseReason::NoRoute)))
    );
    assert_eq!(m.nodes[2].stats().relay_refused, 1);
    assert_eq!(m.nodes[1].relay_labels(), 0, "the refusal freed the label");
}

// ---------------------------------------------------------------------------------------------
// Step 4b: admission and relay budgets
// ---------------------------------------------------------------------------------------------

/// A (bulk) and C (sensor) on a fast LAN with relay R; R reaches B over a 1 Mbit/s link.
/// A streams to B for `secs` while C sends a 40-byte datagram every 200 ms. Returns (bulk
/// bit/s at B, worst sensor one-way delay in ms, sensor datagrams lost, R's stats, link queue
/// drops).
fn bulk_and_sensor(share: u8, secs: u64) -> (u64, u64, u64, kin_net::node::NodeStats, u64) {
    let (a, c, r, b) = (0, 1, 2, 3);
    let mut m = Mesh::new(4, 40, &[a, b, c]);
    m.join(&[a, c, r], link(1, 1_000_000_000), 1);
    let mut slow = link(101, 1_000_000);
    slow.relay_share = share;
    let seg = m.join(&[r, b], slow, 5);
    m.announce_all();
    m.run_for(2_000);
    let (sa, sb) = m.connect(a, b, 0);
    let (sc, sbc) = m.connect(c, b, 0);
    let sid = m.nodes[a].open_stream(sa).unwrap();
    let chunk = vec![0x42u8; 16 * 1024];
    let mut bs = None;
    let mut got = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    let (mut sent, mut recv, mut worst) = (0u64, 0u64, 0u64);
    let mut next_ping = m.now;
    let start = m.now;
    let end = m.now + secs * 1_000_000;
    let mut measure_from = None;
    m.run_until(secs * 1000 + 1000, |m| {
        while m.nodes[a].stream_write(sa, sid, &chunk).unwrap() == chunk.len() {}
        if m.now >= next_ping && m.now < end {
            let mut d = [0u8; 40];
            d[..8].copy_from_slice(&m.now.to_le_bytes());
            if m.nodes[c].send_datagram(sc, &d).is_ok() {
                sent += 1;
            }
            next_ping += 200_000;
        }
        for e in std::mem::take(&mut m.events[b]) {
            if let Event::StreamOpened(x, st) = e
                && x == sb
            {
                bs = Some(st);
            }
        }
        if let Some(st) = bs {
            loop {
                let rd = m.nodes[b].stream_read(sb, st, &mut buf).unwrap();
                // Measure the steady state: the second half.
                if m.now >= start + (end - start) / 2 {
                    measure_from.get_or_insert((m.now, got));
                }
                got += rd.len as u64;
                if rd.len == 0 {
                    break;
                }
            }
        }
        let mut d = [0u8; 64];
        while let Some(n) = m.nodes[b].recv_datagram(sbc, &mut d) {
            assert_eq!(n, 40);
            let t = u64::from_le_bytes(d[..8].try_into().unwrap());
            worst = worst.max((m.now - t) / 1000);
            recv += 1;
        }
        m.flush();
        m.now >= end + 1_000_000
    });
    let (t0, g0) = measure_from.unwrap();
    let rate = (got - g0) * 8 * 1_000_000 / (end - t0);
    (
        rate,
        worst,
        sent - recv,
        m.nodes[r].stats(),
        m.segs[seg].queue_drops,
    )
}

/// The budget at work: with the default 10 % share on a 1 Mbit/s link, relayed bulk is held
/// to ~100 kbit/s (the sender paces at the path rate the handshake reported) and the sensor's
/// datagrams arrive with no queueing delay and no loss. With
/// a 100 % share the bulk fills the link's queue, and the sensor waits behind it.
#[test]
fn relay_budget_keeps_bulk_off_a_slow_link() {
    let (rate, worst, lost, st, qdrops) = bulk_and_sensor(10, 30);
    println!(
        "share 10 %: bulk {rate} bit/s, sensor worst {worst} ms, lost {lost}, relay dropped {}, \
         link queue drops {qdrops}",
        st.relay_dropped
    );
    // The handshake told the sender the relay forwards ~100 kbit/s that way, so it paces at
    // that and the relay has little to drop.
    assert!((50_000..=110_000).contains(&rate), "bulk at {rate} bit/s");
    assert_eq!(lost, 0, "sensor datagrams lost");
    assert!(worst < 60, "sensor delay {worst} ms");
    let (rate, worst_full, _, st, _) = bulk_and_sensor(100, 30);
    println!(
        "share 100 %: bulk {rate} bit/s, sensor worst {worst_full} ms, relay dropped {}",
        st.relay_dropped
    );
    assert!(rate > 500_000, "bulk at {rate} bit/s");
    assert_eq!(st.relay_dropped, 0);
    assert!(worst_full > worst, "{worst_full} vs {worst}");
}

/// Admission: R's 1 Mbit/s link to B keeps 10 % (~95 kbit/s) for relayed sessions. A session
/// asking for 50 kbit/s fits, a second one doesn't (`Busy`) until the first one's labels
/// expire, and one asking for 200 kbit/s never does (`MinRate`), though the link itself
/// carries it.
#[test]
fn admission_by_minimum_rate() {
    let (a, r, b) = (0, 1, 2);
    let mut m = Mesh::new(3, 41, &[a, b]);
    m.join(&[a, r], link(1, 1_000_000_000), 1);
    m.join(&[r, b], link(101, 1_000_000), 5);
    m.announce_all();
    m.run_for(2_000);
    let addr = m.addrs[b];
    let refused = |m: &mut Mesh, bps: u64| {
        m.events[a].clear();
        let s = m.nodes[a]
            .connect_min_rate(Instant(m.now), &addr, bps)
            .unwrap();
        m.run_until(2_000, |m| m.closed(a).is_some());
        let (id, why) = m.closed(a).unwrap();
        assert_eq!(id, s);
        why
    };
    let (s1, _) = m.connect(a, b, 50_000);
    assert_eq!(
        refused(&mut m, 50_000),
        CloseReason::PathRefused(RefuseReason::Busy)
    );
    assert_eq!(
        refused(&mut m, 200_000),
        CloseReason::PathRefused(RefuseReason::MinRate)
    );
    // Sessions with no minimum rate are always admitted (the budget still polices them).
    let (s0, _) = m.connect(a, b, 0);
    // Two handshakes were refused; with suite 5/7 each initiation fragments into 2 packets.
    assert!(m.nodes[r].stats().relay_refused >= 2);
    // Close the first; once R's labels for it expire, the reservation is free again.
    m.nodes[a].close(s1).unwrap();
    m.nodes[a].close(s0).unwrap();
    m.run_for(NodeConfig::new().idle_timeout_ms + 15_000);
    m.events[a].clear();
    m.events[b].clear();
    m.connect(a, b, 50_000);
}

/// Announces relayed onto a slow link share 2 % of its rate (100 bit/s on 5 kbit/s): a burst
/// of a few goes at once, the rest trickle out, nearest destinations first.
#[test]
fn announce_budget_on_a_slow_link() {
    // Far nodes 0..5 behind relay M (5); near nodes 6..11 and fillers 14..20 on R (12);
    // R – S (13) at 5 kbit/s.
    let (mid, r, s) = (5, 12, 13);
    let fillers: Vec<usize> = (14..20).collect();
    let mut no_relay: Vec<usize> = (0..5).chain(6..11).chain(fillers.clone()).collect();
    no_relay.push(s);
    let mut m = Mesh::new(20, 42, &no_relay);
    m.join(&[0, 1, 2, 3, 4, mid], link(1, 1_000_000_000), 1);
    m.join(&[mid, r], link(1, 1_000_000_000), 1);
    let mut lan: Vec<usize> = (6..11).chain(fillers.clone()).collect();
    lan.push(r);
    m.join(&lan, link(1, 1_000_000_000), 1);
    let seg = m.join(&[r, s], link(20_001, 5_000), 20);
    // Fillers use up the burst; then the far ones queue, then the near ones, which still go
    // first.
    for &i in &fillers {
        m.announce(i);
    }
    m.run_for(500);
    let burst = m.segs[seg].announces;
    assert!((4..=7).contains(&burst), "{burst} announces in the burst");
    for i in 0..5 {
        m.announce(i);
    }
    m.run_for(500);
    for i in 6..11 {
        m.announce(i);
    }
    m.run_for(1_000);
    assert!(
        m.segs[seg].announces <= burst + 1,
        "the budget holds the rest back"
    );
    m.run_for(300_000);
    let heard = |m: &Mesh, i: usize| {
        m.nodes[s]
            .announces()
            .find(|e| e.address == m.addrs[i])
            .map(|e| e.last_heard.0 / 1000)
    };
    let far: Vec<u64> = (0..5).filter_map(|i| heard(&m, i)).collect();
    let near: Vec<u64> = (6..11).filter_map(|i| heard(&m, i)).collect();
    println!("far {far:?} near {near:?} (ms)");
    assert_eq!(
        (far.len(), near.len()),
        (5, 5),
        "all got through eventually"
    );
    assert!(
        near.iter().max() < far.iter().min(),
        "near ones first: near {near:?} far {far:?}"
    );
    // 2 % of 5 kbit/s is one ~120-byte announce per ~10 s.
    let span = far.iter().max().unwrap() - near.iter().min().unwrap();
    assert!(span > 60_000, "trickled over {span} ms");
}

// ---------------------------------------------------------------------------------------------
// A home network with a LoRa-class radio reaching tiny devices several radio hops away
// ---------------------------------------------------------------------------------------------

/// Home LAN: H0, H1 (1 Gbit/s) and gateway G. G also has a 5 kbit/s radio (255-byte frames,
/// hidden nodes): G hears D1, D1 hears D2, D2 hears D3, D3 hears D4 and L (a laptop with a
/// radio). Tiny devices D1–D4 use 200-byte packets; L and the home nodes 1400.
struct Field {
    m: Mesh,
    radio: usize,
}

const H0: usize = 0;
const H1: usize = 1;
const G: usize = 2;
const D: [usize; 4] = [3, 4, 5, 6];
const L: usize = 7;

fn field() -> Field {
    let mut m = Mesh::with_config(8, 50, |i, cfg| {
        if D.contains(&i) {
            cfg.max_packet_size = 200;
        }
        if i == H0 || i == H1 || i == L {
            cfg.relay = false;
            cfg.relay_sessions = false;
        }
    });
    m.join(&[H0, H1, G], link(1, 1_000_000_000), 1);
    let mut r = link(20_001, 5_000);
    r.shared = false; // hidden nodes: what one hears, others may not
    r.mtu = 255;
    let pairs = [
        (G, D[0]),
        (D[0], D[1]),
        (D[1], D[2]),
        (D[2], D[3]),
        (D[2], L),
    ];
    let radio = m.radio(&[G, D[0], D[1], D[2], D[3], L], r, 20, &pairs, 255);
    // Stagger the initial announces slightly: eight 150 B v2 announces at t=0 would overflow
    // the simulator's 2 s shared-channel queue cap on the 5 kbit/s radio.
    for i in 0..8 {
        m.announce(i);
        m.run_for(500);
    }
    m.run_for(120_000);
    Field { m, radio }
}

#[test]
fn field_routes_across_radio_hops() {
    let Field { m, .. } = field();
    // Home sees the far device 5 hops away, through G; the far device sees home.
    assert_eq!(m.route(H0, D[3]).map(|r| (r.0, r.2)), Some((5, G)));
    assert_eq!(m.route(D[3], H0).map(|r| (r.0, r.2)), Some((5, D[2])));
    m.check_walk(H0, D[3]);
    m.check_walk(D[3], H1);
}

#[test]
fn field_session_home_to_far_device() {
    let Field { mut m, radio } = field();
    let (a, b) = m.connect(H0, D[3], 0);
    m.transfer(H0, a, D[3], b, 2_000);
    m.transfer(D[3], b, H0, a, 2_000);
    assert_eq!(m.segs[radio].mtu_drops, 0);
}

#[test]
fn field_session_home_to_laptop_on_the_radio() {
    let Field { mut m, radio } = field();
    let (a, b) = m.connect(H0, L, 0);
    m.transfer(H0, a, L, b, 2_000);
    assert_eq!(m.segs[radio].mtu_drops, 0);
}

/// Jumbo frames: two nodes configured for 9 000-byte packets fill
/// the segment between them that carries such frames, and still send only default-size
/// packets to a node that keeps the default.
#[test]
fn jumbo_frames_fill_the_path() {
    let mut m = Mesh::with_config(3, 77, |i, cfg| {
        if i < 2 {
            cfg.max_packet_size = 9000;
        }
    });
    let mut j = link(1, 10_000_000_000);
    j.mtu = 9000;
    let jumbo = m.join(&[0, 1], j, 1);
    let mut p = link(1, 10_000_000_000);
    p.mtu = 1400;
    let plain = m.join(&[1, 2], p, 1);
    m.announce_all();
    m.run_for(5_000);
    let (a, b) = m.connect(0, 1, 0);
    m.transfer(0, a, 1, b, 200_000);
    m.transfer(1, b, 0, a, 200_000);
    let big = m.segs[jumbo].largest;
    assert!(big > 8_000 && big <= 9000, "largest jumbo frame {big}");
    let (c, d) = m.connect(1, 2, 0);
    m.transfer(1, c, 2, d, 50_000);
    m.transfer(2, d, 1, c, 50_000);
    let small = m.segs[plain].largest;
    assert!(small <= 1400, "largest default frame {small}");
    assert_eq!(m.segs[jumbo].mtu_drops + m.segs[plain].mtu_drops, 0);
}

/// Saturated streams `(from, from's session, to, to's session)` for `secs`; returns each one's
/// goodput in bit/s over the second half.
fn flows(m: &mut Mesh, f: &[(usize, SessionId, usize, SessionId)], secs: u64) -> Vec<u64> {
    let sids: Vec<_> = f
        .iter()
        .map(|&(a, sa, _, _)| m.nodes[a].open_stream(sa).unwrap())
        .collect();
    let chunk = vec![0x33u8; 4096];
    let mut buf = vec![0u8; 64 * 1024];
    let mut rx_stream: Vec<Option<_>> = vec![None; f.len()];
    let mut got = vec![0u64; f.len()];
    let mut at_half = vec![0u64; f.len()];
    let start = m.now;
    let half = start + secs * 500_000;
    let end = start + secs * 1_000_000;
    let mut halved = false;
    m.run_until(secs * 1000 + 1000, |m| {
        for (k, &(a, sa, _, _)) in f.iter().enumerate() {
            while m.nodes[a].stream_write(sa, sids[k], &chunk).unwrap() == chunk.len() {}
        }
        for &(_, _, b, _) in f {
            let evs = std::mem::take(&mut m.events[b]);
            for e in evs {
                if let Event::StreamOpened(x, st) = e {
                    if let Some(k) = f.iter().position(|fl| fl.2 == b && fl.3 == x) {
                        rx_stream[k] = Some(st);
                    }
                } else {
                    m.events[b].push(e);
                }
            }
        }
        for (k, &(_, _, b, sb)) in f.iter().enumerate() {
            if let Some(st) = rx_stream[k] {
                loop {
                    let r = m.nodes[b].stream_read(sb, st, &mut buf).unwrap();
                    got[k] += r.len as u64;
                    if r.len == 0 {
                        break;
                    }
                }
            }
        }
        if !halved && m.now >= half {
            at_half.clone_from(&got);
            halved = true;
        }
        m.flush();
        m.now >= end
    });
    let span = (end - half) as f64 / 1e6;
    got.iter()
        .zip(&at_half)
        .map(|(g, h)| ((g - h) as f64 * 8.0 / span) as u64)
        .collect()
}

/// A tiny relay R on a 5 kbit/s radio hop (configured at the ~3 kbit/s it delivers) to the
/// gateway G (and home H behind it); a farther
/// device X reaches R over its own radio link. R may send its own bulk data to H, and X's may
/// go through R. Returns (R's own bit/s, X's relayed bit/s).
fn relay_policy_run(policy: RelayPolicy, share: u8, own: bool, relayed: bool) -> (u64, u64) {
    let (h, g, r, x) = (0, 1, 2, 3);
    let mut m = Mesh::with_config(4, 60, |i, cfg| {
        if i == r || i == x {
            cfg.max_packet_size = 200;
        }
        if i == h || i == x {
            cfg.relay = false;
            cfg.relay_sessions = false;
        }
    });
    m.join(&[h, g], link(1, 1_000_000_000), 1);
    // A 5 kbit/s half-duplex channel delivers ~3 kbit/s of data (acks, headers): configured
    // at that, as `rate=` should be, so shares are shares of what the link really carries.
    let mut up = link(20_001, 3_000);
    up.mtu = 255;
    up.relay_share = share;
    up.relay_policy = policy;
    let seg = m.join(&[g, r], up, 20);
    m.segs[seg].bps = Some(5_000);
    let mut far = link(1_001, 100_000);
    far.mtu = 255;
    m.join(&[r, x], far, 20);
    m.announce_all();
    m.run_for(60_000);
    let mut f = Vec::new();
    if relayed {
        let (sx, shx) = m.connect(x, h, 0);
        f.push((x, sx, h, shx));
    }
    if own {
        let (sr, shr) = m.connect(r, h, 0);
        f.push((r, sr, h, shr));
    }
    let rates = flows(&mut m, &f, 240);
    let own_rate = if own { rates[f.len() - 1] } else { 0 };
    let relayed_rate = if relayed { rates[0] } else { 0 };
    (own_rate, relayed_rate)
}

/// The ways a relay can share its slow uplink, with the relay's own bulk traffic competing against
/// a relayed bulk session from a farther device.
#[test]
fn relay_policies_on_a_tiny_radio_relay() {
    let (alone, _) = relay_policy_run(RelayPolicy::Cap, 10, true, false);
    println!("relay's own traffic alone: {alone} bit/s");
    let mut rows = Vec::new();
    for (name, policy, share) in [
        ("cap 10 %", RelayPolicy::Cap, 10),
        ("own first", RelayPolicy::Share, 0),
        ("share 50 %", RelayPolicy::Share, 50),
    ] {
        let (_, idle) = relay_policy_run(policy, share, false, true);
        let (own, relayed) = relay_policy_run(policy, share, true, true);
        println!(
            "{name:>10}: relay idle → relayed {idle} bit/s; relay busy → own {own} bit/s, \
             relayed {relayed} bit/s"
        );
        rows.push((name, idle, own, relayed));
    }
    let (_, cap_idle, cap_own, cap_relayed) = rows[0];
    let (_, of_idle, of_own, _) = rows[1];
    let (_, sh_idle, sh_own, sh_relayed) = rows[2];
    // Cap: relayed held to ~10 % of 3 kbit/s whether or not the relay is busy; own traffic
    // keeps nearly all it gets alone.
    assert!(cap_idle < 400 && cap_relayed < 400, "{rows:?}");
    assert!(cap_own * 10 > alone * 8, "{rows:?}");
    // Own first: relayed gets most of an idle link; with the relay busy, its own traffic
    // gets nearly what it gets alone (relayed only takes what's left).
    assert!(of_idle > alone * 8 / 10, "{rows:?}");
    assert!(of_own * 10 > alone * 8, "{rows:?}");
    // 50 %: an idle link is all relayed; a busy one splits roughly evenly.
    assert!(sh_idle > alone * 8 / 10, "{rows:?}");
    assert!(
        sh_relayed * 3 > sh_own * 2 && sh_own * 3 > sh_relayed * 2,
        "{rows:?}"
    );
}

/// Announce load: 10 relays (a ring with two chords) and 125 hosts with 8 destinations
/// each, 1000 destinations in all, re-announced every 5 min (the default period) at random offsets,
/// for three periods. Every relay must learn a loop-free route to every destination, and
/// relay links must carry at most one announce per destination per 30 s window each way.
/// Hosts hang off their relay on a link the relay doesn't forward onto, so the simulator
/// doesn't spend its time verifying 125 × 1000 signatures on leaves.
#[test]
fn announce_load_1000_destinations() {
    const RELAYS: usize = 10;
    const HOSTS: usize = 125;
    const PERIOD_US: u64 = 300_000_000;
    const PERIODS: u64 = 3;
    let hosts: Vec<usize> = (RELAYS..RELAYS + HOSTS).collect();
    let mut m = Mesh::new(RELAYS + HOSTS, 9, &hosts);
    let fast = link(1, 1_000_000_000);
    let mut core_links = Vec::new();
    for i in 0..RELAYS {
        core_links.push(m.join(&[i, (i + 1) % RELAYS], fast, 1));
    }
    core_links.push(m.join(&[0, 5], fast, 1));
    core_links.push(m.join(&[2, 7], fast, 1));
    let mut leaf = fast;
    leaf.relay = false;
    let mut dests = Vec::new(); // (node, destination, address)
    for h in RELAYS..RELAYS + HOSTS {
        m.join(&[(h - RELAYS) % RELAYS, h], leaf, 1);
        dests.push((h, m.dests[h], m.addrs[h]));
        for k in 1..8 {
            let d = m.nodes[h].add_destination(&format!("load.{k}")).unwrap();
            dests.push((h, d, m.nodes[h].destination_address(d).unwrap()));
        }
    }
    assert_eq!(dests.len(), 1000);
    // Each destination's offset within the period.
    let mut sched: Vec<(u64, usize)> = (0..dests.len())
        .map(|k| (m.rng.next() % PERIOD_US, k))
        .collect();
    sched.sort();
    for p in 0..PERIODS {
        for &(off, k) in &sched {
            let t = p * PERIOD_US + off;
            while m.now < t {
                m.step();
            }
            let (h, d, _) = dests[k];
            m.nodes[h].announce(Instant(m.now), d, b"x").unwrap();
            m.flush();
        }
    }
    m.run_for(30_000);
    for r in 0..RELAYS {
        let known = dests
            .iter()
            .filter(|(_, _, a)| m.nodes[r].announces().any(|e| e.address == *a))
            .count();
        assert_eq!(known, 1000, "relay {r} knows {known} destinations");
        // Walk a sample to its host: no loops, hop counts consistent.
        for &(h, _, a) in dests.iter().step_by(97) {
            let e = m.nodes[r].announces().find(|e| e.address == a).unwrap();
            let (mut at, mut hops) = (r, e.hops);
            while at != h {
                let e = m.nodes[at].announces().find(|e| e.address == a).unwrap();
                assert_eq!(e.hops, hops, "relay {r} → {a}: hop count at {at}");
                at = usize::from(e.peer);
                hops -= 1;
            }
            assert_eq!(hops, 0);
        }
    }
    // Per relay link: announces each way ≤ destinations × 30 s windows in the run.
    let secs = m.now / 1_000_000;
    let windows = secs.div_ceil(30);
    let worst = core_links
        .iter()
        .map(|&s| m.segs[s].announces)
        .max()
        .unwrap();
    let relayed: u64 = (0..RELAYS)
        .map(|r| m.nodes[r].stats().announces_relayed)
        .sum();
    eprintln!(
        "announce load: {secs} s simulated, busiest relay link {worst} announces \
         ({:.3} per destination per 30 s each way), {relayed} relayed in all",
        worst as f64 / 2.0 / 1000.0 / windows as f64
    );
    assert!(worst <= 2 * 1000 * windows, "{worst}");
}

/// `a` streams to `b` (or `b` to `a` when `reverse`) on session `(sa, sb)` until `kill` goes
/// down 300 ms in, then runs until both ends have closed. With `chatter` the receiving side
/// also sends a datagram every 100 ms (like `kin pipe`'s clock probes). Returns the reasons
/// and how long after the kill each end closed (ms).
fn kill_mid_transfer(
    m: &mut Mesh,
    (a, sa): (usize, SessionId),
    (b, sb): (usize, SessionId),
    reverse: bool,
    chatter: bool,
    kill: usize,
) -> ((CloseReason, u64), (CloseReason, u64)) {
    let (tx, stx) = if reverse { (b, sb) } else { (a, sa) };
    let sid = m.nodes[tx].open_stream(stx).unwrap();
    let chunk = vec![7u8; 16 * 1024];
    let mut buf = vec![0u8; 64 * 1024];
    let start = m.now;
    let mut killed_at = None;
    let (mut ca, mut cb) = (None, None);
    let rx = if reverse { (a, sa) } else { (b, sb) };
    let mut next_chat = m.now;
    m.run_until(30_000, |m| {
        let _ = m.nodes[tx].stream_write(stx, sid, &chunk);
        if chatter && m.now >= next_chat {
            let _ = m.nodes[rx.0].send_datagram(rx.1, b"T12345678");
            next_chat = m.now + 100_000;
            m.wake = Some(next_chat);
        }
        for (i, s) in [(a, sa), (b, sb)] {
            for e in std::mem::take(&mut m.events[i]) {
                match e {
                    Event::StreamOpened(_, st) => {
                        while m.nodes[i]
                            .stream_read(s, st, &mut buf)
                            .is_ok_and(|r| r.len > 0)
                        {}
                    }
                    Event::SessionClosed(x, r) if x == s => {
                        let k = killed_at.expect("closed before the kill");
                        let t = (r, (m.now - k) / 1000);
                        if i == a { ca = Some(t) } else { cb = Some(t) }
                    }
                    _ => {}
                }
            }
        }
        // Drain whatever arrived on streams opened earlier.
        for st in 0..64u64 {
            while m.nodes[rx.0]
                .stream_read(rx.1, st, &mut buf)
                .is_ok_and(|r| r.len > 0)
            {}
        }
        if killed_at.is_none() && m.now - start >= 300_000 {
            m.down[kill] = true;
            killed_at = Some(m.now);
        }
        m.flush();
        ca.is_some() && cb.is_some()
    });
    (ca.unwrap(), cb.unwrap())
}

/// `a` connects to `b` the way `Endpoint::connect` does: on `UnknownDestination` it asks for
/// a path and tries again every 50 ms. Returns the session and the time it took (ms).
fn reconnect(m: &mut Mesh, a: usize, b: usize, limit_ms: u64) -> (SessionId, u64) {
    let start = m.now;
    let addr = m.addrs[b];
    let mut sa = None;
    let mut next_try = m.now;
    m.run_until(limit_ms, |m| {
        if sa.is_none() && m.now >= next_try {
            let now = Instant(m.now);
            match m.nodes[a].connect_min_rate(now, &addr, 0) {
                Ok(s) => sa = Some(s),
                Err(kin_net::node::Error::UnknownDestination) => {
                    m.nodes[a].request_path(now, &addr).unwrap();
                    next_try = m.now + 50_000;
                    m.wake = Some(next_try);
                }
                Err(e) => panic!("{e:?}"),
            }
            m.flush();
        }
        sa.is_some() && m.take_up(a) == sa
    });
    (sa.unwrap(), (m.now - start) / 1000)
}

/// A line of `n` nodes with path repair off (`repair_ms` 0).
fn line_no_repair(n: usize, seed: u64) -> Mesh {
    let mut m = Mesh::with_config(n, seed, |_, c| c.repair_ms = 0);
    for i in 0..n - 1 {
        m.join(&[i, i + 1], link(1, 1_000_000_000), 1);
    }
    m
}

#[test]
fn relay_dies_mid_transfer_then_restarts() {
    // Path repair off: this is the M3.5 close-and-reconnect behaviour.
    let mut m = line_no_repair(3, 30);
    m.announce_all();
    m.run_for(500);
    let (a, b) = m.connect(0, 2, 0);
    let ((ra, ta), (rb, tb)) = kill_mid_transfer(&mut m, (0, a), (2, b), false, false, 1);
    // The session ends within 3 s on both sides (the receiver notices by probing).
    assert_eq!((ra, rb), (CloseReason::PathLost, CloseReason::PathLost));
    eprintln!("closed after: sender {ta} ms, receiver {tb} ms");
    assert!(ta <= 3000 && tb <= 3000, "sender {ta} ms, receiver {tb} ms");
    // The route through the dead relay is gone: connecting asks for a path instead.
    let e = *m.nodes[0]
        .announces()
        .find(|e| e.address == m.addrs[2])
        .unwrap();
    assert!(e.broken);
    m.run_for(2000);
    m.restart(1);
    m.announce(1);
    // Reconnect within 1 s of the relay announcing.
    let (s, t) = reconnect(&mut m, 0, 2, 5000);
    eprintln!("reconnected after {t} ms");
    assert!(t <= 1000, "reconnected after {t} ms");
    assert_eq!(usize::from(m.nodes[0].session_info(s).unwrap().peer), 1);
    let sb = m.take_up(2).unwrap();
    m.transfer(0, s, 2, sb, 200_000);
}

#[test]
fn receiving_initiator_notices_a_dead_relay() {
    // 0 connects but only receives (like rtv): it has nothing unacknowledged of its own, or
    // only small periodic datagrams (like `kin pipe recv`), each of which pushes the probe
    // timer back.
    for chatter in [false, true] {
        let mut m = line_no_repair(3, 31);
        m.announce_all();
        m.run_for(500);
        let (a, b) = m.connect(0, 2, 0);
        let ((ra, ta), (rb, tb)) = kill_mid_transfer(&mut m, (0, a), (2, b), true, chatter, 1);
        assert_eq!((ra, rb), (CloseReason::PathLost, CloseReason::PathLost));
        eprintln!("chatter {chatter}: closed after: receiver {ta} ms, sender {tb} ms");
        assert!(ta <= 3000 && tb <= 3000, "receiver {ta} ms, sender {tb} ms");
    }
}

#[test]
fn diamond_reconnects_through_the_other_relay() {
    // Path repair and multipath off: with multipath the session already uses both relays, and
    // with repair it moves instead (stress_mesh M14).
    let mut m = Mesh::with_config(4, 32, |_, c| {
        c.repair_ms = 0;
        c.multipath = false;
    });
    let (a, b, c, d) = (0, 1, 2, 3);
    m.join(&[a, b], link(1, 1_000_000_000), 1);
    m.join(&[b, d], link(1, 1_000_000_000), 1);
    m.join(&[a, c], link(1, 1_000_000_000), 1);
    m.join(&[c, d], link(2, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(500);
    assert_eq!(m.route(a, d).map(|r| r.2), Some(b));
    let (sa, sd) = m.connect(a, d, 0);
    let ((ra, ta), (rd, td)) = kill_mid_transfer(&mut m, (a, sa), (d, sd), false, false, b);
    assert_eq!((ra, rd), (CloseReason::PathLost, CloseReason::PathLost));
    eprintln!("closed after: {ta} / {td} ms");
    assert!(ta <= 3000 && td <= 3000, "{ta} / {td} ms");
    // C answers the path request from its table; the new session goes through it.
    let (s, t) = reconnect(&mut m, a, d, 5000);
    eprintln!("reconnected after {t} ms");
    assert!(t <= 1000, "reconnected after {t} ms");
    assert_eq!(usize::from(m.nodes[a].session_info(s).unwrap().peer), c);
    let s2 = m.take_up(d).unwrap();
    m.transfer(a, s, d, s2, 200_000);
}

#[test]
fn quiet_periodic_sender_is_not_probed() {
    let mut m = Mesh::line(2, 33);
    m.announce_all();
    m.run_for(500);
    let (a, b) = m.connect(0, 1, 0);
    // A datagram every 1.5 s for 30 s: the receiver probes only the first silences (before
    // it knows the period), not after each message.
    for _ in 0..20 {
        m.nodes[0].send_datagram(a, b"temp=21.5").unwrap();
        m.run_for(1500);
    }
    let pings = m.nodes[1].session_stats(b).unwrap().packets_sent;
    eprintln!("receiver sent {pings} packets");
    assert!(pings <= 25, "receiver sent {pings} packets");
    assert!(m.closed(0).is_none() && m.closed(1).is_none());
}

/// A re-route initiation seen on the wire can't be replayed, and one with
/// a forged counter or MAC is ignored; the repaired session carries on.
#[test]
fn reroute_replay_and_forgery_are_ignored() {
    // Multipath off so the session stays single-path and repairs via a replace re-route when
    // relay 1 dies; clear-text re-route so this test can mutate the inner counter and MAC bytes.
    let mut m = Mesh::with_config(4, 44, |_, c| {
        c.multipath = false;
        c.hide_destination = false;
    });
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    m.join(&[1, 3], link(1, 1_000_000_000), 1);
    m.join(&[0, 2], link(10, 100_000_000), 2);
    let last = m.join(&[2, 3], link(10, 100_000_000), 2);
    m.announce_all();
    m.run_for(500);
    let (sa, sb) = m.connect(0, 3, 0);
    let sid = m.nodes[0].open_stream(sa).unwrap();
    let chunk = vec![1u8; 16 * 1024];
    let mut buf = vec![0u8; 64 * 1024];
    m.capture = true;
    m.down[1] = true;
    let mut pump = |m: &mut Mesh| {
        let _ = m.nodes[0].stream_write(sa, sid, &chunk);
        for e in std::mem::take(&mut m.events[3]) {
            if let Event::StreamOpened(_, st) = e {
                while m.nodes[3]
                    .stream_read(sb, st, &mut buf)
                    .is_ok_and(|r| r.len > 0)
                {}
            }
        }
        while m.nodes[3]
            .stream_read(sb, sid, &mut buf)
            .is_ok_and(|r| r.len > 0)
        {}
        m.flush();
    };
    m.run_until(20_000, |m| {
        pump(m);
        m.nodes[0].stats().reroutes_done == 1
    });
    let reroute = |p: &&(usize, usize, usize, Vec<u8>)| {
        p.2 == 3 && (p.3[0] >> 3) & 7 == 1 && p.3[1] & 0x40 != 0
    };
    let pkt = m
        .captured
        .iter()
        .find(reroute)
        .expect("a re-route reached 3")
        .3
        .clone();
    let accepted = m.nodes[3].stats().reroutes_accepted;
    assert_eq!(accepted, 1);
    let n = pkt.len();
    // The same packet again, the counter bumped (the token no longer matches), the MAC flipped.
    let mut bumped = pkt.clone();
    bumped[n - 20] = bumped[n - 20].wrapping_add(1);
    let mut flipped = pkt.clone();
    flipped[n - 1] ^= 1;
    for p in [pkt, bumped, flipped] {
        inject(&mut m, last, 2, 3, p);
        let end = m.now + 200_000;
        m.run_until(1_000, |m| {
            pump(m);
            m.wake = Some(end);
            m.now >= end
        });
    }
    assert_eq!(m.nodes[3].stats().reroutes_accepted, accepted);
    assert!(m.closed(0).is_none() && m.closed(3).is_none());
    // Still moving data on the new path (the receiver keeps acknowledging).
    let before = m.nodes[3].session_stats(sb).unwrap().packets_sent;
    let end = m.now + 1_000_000;
    m.run_until(2_000, |m| {
        pump(m);
        m.wake = Some(end);
        m.now >= end
    });
    assert!(m.nodes[3].session_stats(sb).unwrap().packets_sent > before + 10);
}

/// Milestone 4 Q7: hole punching. A session relayed through 1, and a direct segment between 0
/// and 2 that no announce has crossed (like two NATed nodes). The test plays the drivers:
/// each node's "public address" is its index; on a PATH_HINT it sends the node's punch over
/// the direct segment. Both ends validate the direct path and move to it; then the relay can
/// die without the session noticing.
#[test]
fn hole_punch_moves_a_relayed_session_to_a_direct_path() {
    let mut m = Mesh::line(3, 48);
    m.announce_all();
    m.run_for(500);
    let (sa, sb) = m.connect(0, 2, 0);
    let direct = m.join(&[0, 2], link(1, 1_000_000_000), 1);
    let iface_of = |m: &Mesh, n: usize| m.segs[direct].members.iter().find(|x| x.0 == n).unwrap().1;
    assert_eq!(usize::from(m.nodes[0].session_info(sa).unwrap().peer), 1);
    m.nodes[0].set_public_address(Instant(m.now), &[0]);
    m.nodes[2].set_public_address(Instant(m.now), &[2]);
    let mut punched = 0;
    let end = m.now + 5_000_000;
    m.run_until(6_000, |m| {
        for (n, s) in [(0, sa), (2, sb)] {
            for e in std::mem::take(&mut m.events[n]) {
                if e == Event::PathHint(s) {
                    let to = usize::from(m.nodes[n].path_hint(s).unwrap()[0]);
                    let mut b = [0u8; 64];
                    let k = m.nodes[n].punch_packet(s, &mut b).unwrap();
                    inject(m, direct, n, to, b[..k].to_vec());
                    punched += 1;
                }
            }
        }
        m.wake = Some(end);
        let (i0, i2) = (
            m.nodes[0].session_info(sa).unwrap(),
            m.nodes[2].session_info(sb).unwrap(),
        );
        (usize::from(i0.peer), usize::from(i2.peer)) == (2, 0) || m.now >= end
    });
    let (i0, i2) = (
        m.nodes[0].session_info(sa).unwrap(),
        m.nodes[2].session_info(sb).unwrap(),
    );
    eprintln!(
        "punches {punched}; 0 → peer {} iface {}, 2 → peer {} iface {}; received {} / {}",
        i0.peer,
        i0.iface,
        i2.peer,
        i2.iface,
        m.nodes[0].stats().punches_received,
        m.nodes[2].stats().punches_received
    );
    assert_eq!((usize::from(i0.peer), i0.iface), (2, iface_of(&m, 0)));
    assert_eq!((usize::from(i2.peer), i2.iface), (0, iface_of(&m, 2)));
    // The relay dies: nothing to repair, data flows directly.
    m.down[1] = true;
    m.transfer(0, sa, 2, sb, 500_000);
    assert_eq!(m.nodes[0].stats().reroutes_sent, 0);
    assert!(m.closed(0).is_none() && m.closed(2).is_none());
}

/// A punch with a wrong token, or for another link ID, is ignored (Q7).
#[test]
fn forged_punches_are_ignored() {
    let mut m = Mesh::line(3, 49);
    m.announce_all();
    m.run_for(500);
    let (sa, sb) = m.connect(0, 2, 0);
    let direct = m.join(&[0, 2], link(1, 1_000_000_000), 1);
    m.nodes[0].set_public_address(Instant(m.now), &[0]);
    m.nodes[2].set_public_address(Instant(m.now), &[2]);
    let end = m.now + 3_000_000;
    m.run_until(3_000, |m| {
        m.wake = Some(end);
        m.now >= end
    });
    assert!(m.nodes[0].path_hint(sa).is_some() && m.nodes[2].path_hint(sb).is_some());
    let mut b = [0u8; 64];
    let k = m.nodes[0].punch_packet(sa, &mut b).unwrap();
    for bad in [k - 1, 1] {
        let mut p = b[..k].to_vec();
        p[bad] ^= 1;
        inject(&mut m, direct, 0, 2, p);
    }
    m.run_for(2_000);
    assert_eq!(m.nodes[2].stats().punches_received, 0);
    assert_eq!(m.nodes[2].stats().path_candidates, 0);
    assert_eq!(usize::from(m.nodes[2].session_info(sb).unwrap().peer), 1);
}

/// A line of `hops` 1 Mbit/s, 20 ms radio hops with `loss_ppm` each; `arq(i)` says whether
/// node `i` turns hop recovery on. Moves 512 KiB from one end to the other and returns the
/// share of one hop's capacity (rate × (1 - loss)) achieved.
fn lossy_radio_line(hops: usize, loss_ppm: u64, seed: u64, arq: impl Fn(usize) -> bool) -> f64 {
    let mut m = Mesh::new(hops + 1, seed, &[]);
    let mut segs = Vec::new();
    for i in 0..hops {
        let mut p = link(1, 1_000_000);
        p.relay_share = 100;
        let s = m.join(&[i, i + 1], p, 20);
        segs.push(s);
    }
    // Per node and interface (the joins above gave every node its interfaces in order).
    for i in 0..=hops {
        for k in 0..m.seg_of[i].len() {
            let mut p = m.segs[m.seg_of[i][k]].params;
            p.arq = arq(i);
            m.nodes[i].set_interface(k as IfaceId, p).unwrap();
        }
    }
    m.announce_all();
    m.run_for(8_000);
    for &s in &segs {
        m.segs[s].loss_ppm = loss_ppm;
    }
    let (sa, sb) = m.connect(0, hops, 0);
    let t0 = m.now;
    let len = 512 * 1024;
    m.transfer(0, sa, hops, sb, len);
    let secs = (m.now - t0) as f64 / 1e6;
    len as f64 / secs / (1_000_000.0 / 8.0 * (1.0 - loss_ppm as f64 / 1e6))
}

#[test]
fn hop_recovery_keeps_lossy_radio_hops_from_adding_up() {
    // Three hops at 10 % each lose 27 % end to end: without hop recovery
    // the transfer crawls; with it, each hop looks ~1 % lossy.
    let with = lossy_radio_line(3, 100_000, 2, |_| true);
    let without = lossy_radio_line(3, 100_000, 2, |_| false);
    eprintln!(
        "3 hops at 10 %: {with:.2} of a hop's capacity with hop recovery, {without:.2} without"
    );
    assert!(with > 0.6, "{with}");
    assert!(with > 2.0 * without, "{with} vs {without}");
}

#[test]
fn hop_recovery_needs_only_the_sender_to_turn_it_on() {
    // Only the relays send wrapped frames; the endpoints (arq off) still acknowledge them.
    let e = lossy_radio_line(2, 50_000, 3, |i| i == 1);
    assert!(e > 0.5, "{e}");
}

#[test]
fn hop_recovery_costs_little_on_a_clean_link() {
    let with = lossy_radio_line(2, 0, 5, |_| true);
    let without = lossy_radio_line(2, 0, 5, |_| false);
    assert!(with > 0.95 * without, "{with} vs {without}");
}

#[test]
fn hop_recovery_flag_propagates_across_relays() {
    // 0 --(clean, arq off)-- 1 --(arq on)-- 2: neither endpoint has arq=on on its own
    // interface facing the other, yet the relay sets HOP_FLAG_ARQ on the relayed announce so
    // node 0 learns the path recovers per hop and carries it into the handshake.
    let mut m = Mesh::new(3, 7, &[]);
    let mut clean = link(1, 1_000_000);
    clean.relay_share = 100;
    clean.arq = false;
    let mut radio = link(1, 20_000);
    radio.relay_share = 100;
    radio.arq = true;
    m.join(&[0, 1], clean, 20);
    let s1 = m.join(&[1, 2], radio, 200);
    // Turn arq off on node 2's interface too, so only relay 1 has arq=on.
    let mut radio_off = radio;
    radio_off.arq = false;
    m.nodes[2].set_interface(0, radio_off).unwrap();
    m.announce_all();
    m.run_for(8_000);

    // Relay 1 saw node 2 over its arq=on interface and relayed HOP_FLAG_ARQ to node 0.
    assert!(
        m.nodes[0]
            .announces()
            .find(|e| e.address == m.addrs[2])
            .unwrap()
            .arq,
        "node 0 should learn arq=true from relayed announce"
    );
    // Node 0's own hop to node 1 has arq=off.
    assert!(
        !m.nodes[0]
            .announces()
            .find(|e| e.address == m.addrs[1])
            .unwrap()
            .arq,
        "clean 1-hop route should not set arq"
    );
    // Data transfer across the lossy radio hop completes cleanly.
    m.segs[s1].loss_ppm = 100_000;
    let (sa, sb) = m.connect(0, 2, 0);
    m.transfer(0, sa, 2, sb, 32 * 1024);
}

/// Two 40 bit/s hops (LoRa-like frames of 255 B). The session's timers follow the path's rate: it
/// connects within 2 minutes, carries a 1-byte reading a minute, and stays up through an idle hour
/// at under 0.44 bit/s a link.
#[test]
fn forty_bit_per_second_links_connect_and_stay_up() {
    let mut m = Mesh::new(3, 1, &[]);
    m.capture = true;
    let mut p = link(1, 40);
    p.mtu = 255;
    p.relay_share = 100;
    for i in 0..2 {
        let s = m.join(&[i, i + 1], p, 50);
        m.segs[s].mtu = Some(255);
    }
    m.announce_all();
    m.run_until(600_000, |m| m.route(0, 2).is_some());
    let t0 = m.now;
    let addr = m.addrs[2];
    let sa = m.nodes[0].connect(Instant(m.now), &addr).unwrap();
    let (mut ua, mut ub) = (None, None);
    m.run_until(300_000, |m| {
        ua = ua.or_else(|| m.take_up(0));
        ub = ub.or_else(|| m.take_up(2));
        ua.is_some() && ub.is_some()
    });
    assert_eq!(ua, Some(sa));
    let sb = ub.unwrap();
    let connect_s = (m.now - t0) / 1_000_000;
    assert!(connect_s <= 120, "connected after {connect_s} s");
    let mut buf = [0u8; 16];
    for k in 0..3u8 {
        m.nodes[0].send_datagram(sa, &[k]).unwrap();
        m.run_for(60_000);
        assert_eq!(
            m.nodes[2].recv_datagram(sb, &mut buf),
            Some(1),
            "reading {k}"
        );
        assert_eq!(buf[0], k);
    }
    let bytes = |m: &Mesh| m.captured.iter().map(|c| c.3.len()).sum::<usize>();
    let b0 = bytes(&m);
    m.run_for(3_600_000);
    let per_link = (bytes(&m) - b0) as f64 * 8.0 / 3600.0 / 2.0;
    eprintln!("40 bit/s idle: {per_link:.3} bit/s a link");
    assert!(per_link <= 0.44, "{per_link} bit/s idle");
    assert_eq!(m.closed(0), None);
    assert_eq!(m.closed(2), None);
    // Still carries a reading after the idle hour.
    m.nodes[0].send_datagram(sa, &[9]).unwrap();
    m.run_for(60_000);
    assert_eq!(m.nodes[2].recv_datagram(sb, &mut buf), Some(1));
}

/// A neighbour on a link with no signal of its own (UDP, LoRa) that dies silently is found by
/// liveness probes and reported like a closed TCP link.
fn liveness_period_ms(bps: u64) -> u64 {
    // As `node::liveness::period_ms`: 125 × a 64-byte probe and answer, at least 1 s.
    (125 * 64 * 8000 / bps).max(1000)
}

#[test]
fn a_dead_fast_neighbour_is_found_within_five_seconds() {
    let mut m = Mesh::new(3, 1, &[]);
    for i in 0..2 {
        m.join(&[i, i + 1], link(1, 100_000_000), 1);
    }
    m.announce_all();
    m.run_until(60_000, |m| {
        m.route(0, 2).is_some() && m.route(2, 0).is_some()
    });
    m.run_for(20_000);
    assert_eq!(m.nodes[0].stats().neighbours_lost, 0);
    // A power cut: nothing tells its neighbours, unlike `Mesh::kill`.
    m.down[1] = true;
    let t0 = m.now;
    m.run_until(60_000, |m| m.nodes[0].stats().neighbours_lost > 0);
    let ms = (m.now - t0) / 1000;
    eprintln!("100 Mbit/s neighbour died: reported after {ms} ms");
    assert!(ms <= 5_000, "reported after {ms} ms");
    // The routes through it are broken.
    assert!(m.nodes[0].announces().all(|e| e.broken || e.peer != 1));
}

/// On a 40 bit/s line a probe costs ~0.3 bit/s; the relay of a session dies and the session
/// ends (PathLost, nothing to re-route to) after 4 probe periods (~1.8 h), not the 3 h idle
/// timeout.
#[test]
fn a_dead_relay_on_a_forty_bit_line_ends_its_sessions() {
    let mut m = Mesh::new(3, 1, &[]);
    let mut p = link(1, 40);
    p.mtu = 255;
    p.relay_share = 100;
    for i in 0..2 {
        let s = m.join(&[i, i + 1], p, 50);
        m.segs[s].mtu = Some(255);
    }
    m.announce_all();
    m.run_until(600_000, |m| m.route(0, 2).is_some());
    let addr = m.addrs[2];
    let sa = m.nodes[0].connect(Instant(m.now), &addr).unwrap();
    let (mut ua, mut ub) = (None, None);
    m.run_until(300_000, |m| {
        ua = ua.or_else(|| m.take_up(0));
        ub = ub.or_else(|| m.take_up(2));
        ua.is_some() && ub.is_some()
    });
    assert_eq!(ua, Some(sa));
    m.run_for(600_000);
    assert_eq!(m.closed(0), None);
    m.down[1] = true;
    let t0 = m.now;
    let period = liveness_period_ms(40);
    m.run_until(5 * period, |m| m.nodes[0].stats().neighbours_lost > 0);
    let ms = (m.now - t0) / 1000;
    eprintln!("40 bit/s relay died: reported after {} s", ms / 1000);
    assert!(
        ms <= 4 * period + period / 10,
        "reported after {} s",
        ms / 1000
    );
    m.run_until(600_000, |m| m.closed(0).is_some());
    eprintln!("  session closed after {} s", (m.now - t0) / 1_000_000);
    assert_eq!(m.closed(0), Some((sa, CloseReason::PathLost)));
}

/// Seeds the multipath tests run, comparing the medians: one run's stalls and throughput
/// depend on where its losses fall, and a single seed sits near the thresholds either way.
/// Odd: the links' losses come from `seed | 1`.
const MULTIPATH_SEEDS: [u64; 3] = [3, 5, 7];
const MULTIPATH_RELAYED_SEEDS: [u64; 3] = [11, 13, 15];

fn median(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Two nodes joined by `links` 100 Mbit/s links (5 and 10 ms). The initiator takes the second
/// direct link as a second path. `cut`: link 1 is cut this many ms into the transfer. Returns
/// Mbit/s, the longest wait between deliveries (ms), and node 0's stats.
fn multipath_run(
    seed: u64,
    links: usize,
    len: u64,
    cut: Option<u64>,
) -> (u64, u64, kin_net::node::NodeStats) {
    // No reserved hop packets (NodeConfig::grease): each extra packet shifts the simulator's
    // loss and jitter draws, and these runs compare stalls of a few seeds with a 20 ms margin.
    let mut m = Mesh::with_config(2, seed, |_, cfg| cfg.grease = false);
    let segs: Vec<usize> = (0..links)
        .map(|k| m.join(&[0, 1], link(1, 100_000_000), 5 + 5 * k as u64))
        .collect();
    m.announce_all();
    m.run_for(2_000);
    let (sa, sb) = m.connect(0, 1, 0);
    // The initiator takes the second link at its next session timer.
    m.run_for(1_050);
    let t0 = m.now;
    let gap = m.transfer_with(0, sa, 1, sb, len, |m| {
        if let Some(c) = cut
            && m.now - t0 >= c * 1000
        {
            m.segs[segs[1]].cut = true;
        }
    });
    let mbit = len * 8 / (m.now - t0);
    if std::env::var("V").is_ok() {
        for (n, sid) in [(0, sa), (1, sb)] {
            let st = m.nodes[n].session_stats(sid).unwrap();
            let ns = m.nodes[n].stats();
            eprintln!(
                "node {n}: suspected {} ptos {} lost {} spurious {} srtt {} us | added {} promoted {}",
                st.paths_suspected,
                st.ptos,
                st.packets_lost,
                st.spurious_losses,
                st.srtt_us,
                ns.paths_added,
                ns.paths_promoted
            );
        }
    }
    (mbit, gap / 1000, m.nodes[0].stats())
}

#[test]
fn multipath_two_links_add_up() {
    let len = 64 << 20;
    let (mut ones, mut twos) = (Vec::new(), Vec::new());
    for seed in MULTIPATH_SEEDS {
        let (one, g1, _) = multipath_run(seed, 1, len, None);
        let (two, g2, st) = multipath_run(seed, 2, len, None);
        eprintln!(
            "seed {seed}: one link: {one} Mbit/s (longest stall {g1} ms), two links: {two} Mbit/s ({g2} ms; paths added {})",
            st.paths_added
        );
        assert_eq!(st.paths_added, 1);
        ones.push(one);
        twos.push(two);
    }
    let (one, two) = (median(ones), median(twos));
    // These segments are shared media (data and ACKs take turns): one carries 88 Mbit/s of
    // 100, and ACKs of each path's data cost airtime on both. The 180 Mbit/s target is
    // measured on full-duplex links (`tests/stream.rs` `multipath_two_paths_add_up`, the
    // bench).
    assert!(two * 10 >= one * 17, "two links: {two} Mbit/s, one: {one}");
}

#[test]
fn multipath_a_cut_link_stalls_briefly() {
    let len = 64 << 20;
    // This simulator's links drop from a short queue: even one link has stalls of loss
    // recovery (~200 ms). The cut must not add a longer one (the transport test
    // `multipath_a_dying_path_stalls_briefly` measures the cut alone, on clean links).
    let (mut bases, mut gaps) = (Vec::new(), Vec::new());
    for seed in MULTIPATH_SEEDS {
        let (_, base, _) = multipath_run(seed, 1, len, None);
        let (mbit, gap, st) = multipath_run(seed, 2, len, Some(1_200));
        eprintln!(
            "seed {seed}: link 1 cut at 1.2 s: {mbit} Mbit/s, longest stall {gap} ms (one link: {base} ms)"
        );
        assert_eq!(st.paths_added, 1);
        bases.push(base);
        gaps.push(gap);
    }
    let (base, gap) = (median(bases), median(gaps));
    assert!(
        gap <= base + 20,
        "stalled {gap} ms (median; one link: {base} ms)"
    );
}

/// Two endpoints (0 and `relays + 1`) joined by `relays` disjoint 100 Mbit/s relayed routes (each
/// relay on its own pair of segments, `relay_share = 100`). `cut`: `(relay_index, at_ms)` cuts that
/// relay's segments `at_ms` into the transfer.
fn multipath_relayed_run(
    seed: u64,
    relays: usize,
    len: u64,
    cut: Option<(usize, u64)>,
) -> (u64, u64, kin_net::node::NodeStats, kin_net::node::NodeStats) {
    let dst = relays + 1;
    // No reserved hop packets (NodeConfig::grease): each extra packet shifts the simulator's
    // loss and jitter draws, and these runs compare stalls of a few seeds with a 20 ms margin.
    let mut m = Mesh::with_config(dst + 1, seed, |i, cfg| {
        cfg.relay = i != 0 && i != dst;
        cfg.relay_sessions = cfg.relay;
        cfg.grease = false;
    });
    let mut relay_segs: Vec<Vec<usize>> = Vec::with_capacity(relays + 1);
    relay_segs.push(Vec::new());
    for r in 1..=relays {
        let mut p = link(1, 100_000_000);
        p.relay_share = 100;
        let d = 5 + 3 * (r as u64 - 1);
        let s1 = m.join(&[0, r], p, d);
        let s2 = m.join(&[r, dst], p, d);
        relay_segs.push(vec![s1, s2]);
    }
    m.announce_all();
    m.run_for(3_000);
    let (sa, sb) = m.connect(0, dst, 0);
    // Let the initiator send the add-path re-route over the second relay and receive its reply.
    m.run_for(1_000);
    let t0 = m.now;
    let gap = m.transfer_with(0, sa, dst, sb, len, |m| {
        if let Some((r, c)) = cut
            && m.now - t0 >= c * 1000
        {
            for &s in &relay_segs[r] {
                m.segs[s].cut = true;
            }
        }
    });
    let mbit = len * 8 / (m.now - t0);
    (mbit, gap / 1000, m.nodes[0].stats(), m.nodes[dst].stats())
}

#[test]
fn multipath_two_relayed_routes_add_up() {
    let len = 64 << 20;
    let (mut ones, mut twos) = (Vec::new(), Vec::new());
    for seed in MULTIPATH_RELAYED_SEEDS {
        let (one, g1, _, _) = multipath_relayed_run(seed, 1, len, None);
        let (two, g2, st_a, st_b) = multipath_relayed_run(seed, 2, len, None);
        eprintln!(
            "seed {seed}: one relayed route: {one} Mbit/s (longest stall {g1} ms), two relayed routes: {two} Mbit/s ({g2} ms; paths added {} / {})",
            st_a.paths_added, st_b.paths_added
        );
        assert_eq!(st_a.paths_added, 1);
        assert_eq!(st_b.paths_added, 1);
        ones.push(one);
        twos.push(two);
    }
    let (one, two) = (median(ones), median(twos));
    assert!(
        two * 10 >= one * 17,
        "two relayed routes: {two} Mbit/s, one: {one}"
    );
}

#[test]
fn multipath_a_dying_relayed_route_stalls_briefly() {
    let len = 64 << 20;
    let mut v: [Vec<u64>; 4] = Default::default();
    let mut promoted = 0;
    for seed in MULTIPATH_RELAYED_SEEDS {
        let (_, base, _, _) = multipath_relayed_run(seed, 1, len, None);
        let (_, uncut_two, _, _) = multipath_relayed_run(seed, 2, len, None);
        // Second relayed route dies mid-transfer: primary carries on seamlessly.
        let (mbit2, gap2, st_a2, st_b2) = multipath_relayed_run(seed, 2, len, Some((2, 1_000)));
        eprintln!(
            "seed {seed}: second relayed route cut at 1.0 s: {mbit2} Mbit/s, longest stall {gap2} ms (one route: {base} ms, two uncut: {uncut_two} ms)"
        );
        assert_eq!(st_a2.paths_added, 1);
        assert_eq!(st_b2.paths_added, 1);
        // Primary relayed route dies mid-transfer: second route is promoted and carries on.
        let (mbit1, gap1, st_a1, st_b1) = multipath_relayed_run(seed, 2, len, Some((1, 1_000)));
        eprintln!(
            "seed {seed}: primary relayed route cut at 1.0 s: {mbit1} Mbit/s, longest stall {gap1} ms (promoted {} / {})",
            st_a1.paths_promoted, st_b1.paths_promoted
        );
        assert_eq!(st_a1.paths_added, 1);
        assert_eq!(st_b1.paths_added, 1);
        // (Whether relay 1 carries the session's primary path depends on the seed.)
        promoted += st_a1.paths_promoted;
        for (k, x) in [base, uncut_two, gap2, gap1].into_iter().enumerate() {
            v[k].push(x);
        }
    }
    assert!(promoted >= 1, "no run promoted the second route");
    let [base, uncut_two, gap2, gap1] = v.map(median);
    let ceiling = base.max(uncut_two) + 20;
    assert!(
        gap2 <= ceiling,
        "second route cut stalled {gap2} ms (medians; one route: {base} ms, two uncut: {uncut_two} ms)"
    );
    assert!(
        gap1 <= ceiling,
        "primary route cut stalled {gap1} ms (medians; one route: {base} ms, two uncut: {uncut_two} ms)"
    );
}

#[test]
fn hidden_destination_absent_on_access_link_and_falls_back_on_tight_mtu() {
    // 1. Multi-hop relayed path through a pure relay (no local destination on relay 1):
    //    0 --(access link)-- 1 (pure relay) -- 2 (destination)
    //    After announces settle, 0 has learned relay 1's hop key via the one-time liveness key
    //    exchange, so the destination address must NEVER appear in clear on the access link
    //    during connect OR stream transfer.
    let mut m = Mesh::new(3, 61, &[0, 2]);
    let access = m.join(&[0, 1], link(1, 100_000_000), 2);
    m.join(&[1, 2], link(1, 100_000_000), 2);
    m.announce_all();
    m.run_for(500);
    let dest = m.addrs[2].0;
    m.capture = true;
    let (sa, sb) = m.connect(0, 2, 0);
    m.transfer(0, sa, 2, sb, 8_192);
    let access_pkts: Vec<_> = m
        .captured
        .iter()
        .filter(|(from, seg, _, _)| *from == 0 && *seg == access)
        .collect();
    assert!(
        access_pkts
            .iter()
            .any(|(_, _, _, d)| d.first() == Some(&0x37)
                && d.get(1) == Some(&kin_net::node::KIND_SEALED_HOP)),
        "expected a hop-sealed initiation on the access link"
    );
    assert!(
        access_pkts
            .iter()
            .all(|(_, _, _, d)| !d.windows(dest.len()).any(|w| w == dest)),
        "destination address leaked in clear on the access link!"
    );

    // 2. Direct 1-hop path: destination address is also hidden on the wire from packet 1.
    let mut d = Mesh::new(2, 62, &[0, 1]);
    let seg = d.join(&[0, 1], link(1, 100_000_000), 2);
    d.announce_all();
    d.run_for(200);
    let dest1 = d.addrs[1].0;
    d.capture = true;
    let (da, db) = d.connect(0, 1, 0);
    d.transfer(0, da, 1, db, 4_096);
    assert!(
        d.captured
            .iter()
            .filter(|(from, s, _, _)| *from == 0 && *s == seg)
            .all(|(_, _, _, p)| !p.windows(dest1.len()).any(|w| w == dest1)),
        "destination address leaked in clear on direct link!"
    );

    // 3. Fallback when first-hop MTU cannot fit +50 B hop seal: falls back to clear-text
    //    HandshakeInit cleanly with 0 MTU drops.
    let mut t = Mesh::new(3, 63, &[0, 2]);
    let mut tight = link(10, 1_000_000);
    tight.mtu = 180;
    let s_tight = t.radio(&[0, 1], tight, 5, &[(0, 1)], 180);
    t.join(&[1, 2], link(1, 100_000_000), 2);
    t.announce_all();
    t.run_for(500);
    let (ta, tb) = t.connect(0, 2, 0);
    t.transfer(0, ta, 2, tb, 2_048);
    assert_eq!(t.segs[s_tight].mtu_drops, 0);
}

#[cfg(feature = "pq")]
#[test]
fn pq_small_mtu_path_falls_back_or_fragments_when_required() {
    // Topology: 0 --(1 Gbit/s, NO_MTU)-- 1 (relay) --(100 kbit/s, 251-byte LoRa MTU)-- 2
    let run = |pq_required: bool, initiator: usize, responder: usize| {
        let mut m = Mesh::with_config(3, 91, |i, cfg| {
            if i == 0 || i == 2 {
                cfg.relay = false;
                cfg.relay_sessions = false;
                cfg.pq_required = pq_required;
            }
        });
        m.join(&[0, 1], link(1, 1_000_000_000), 2);
        let mut lora = link(100, 100_000);
        lora.mtu = 251;
        let s_lora = m.radio(&[1, 2], lora, 10, &[(1, 2)], 251);
        m.announce_all();
        m.run_for(5_000);
        let (sa, sb) = m.connect(initiator, responder, 0);
        m.transfer(initiator, sa, responder, sb, 4_096);
        m.transfer(responder, sb, initiator, sa, 4_096);
        assert_eq!(m.segs[s_lora].mtu_drops, 0, "MTU drops on small-MTU hop");
        (
            m.nodes[initiator].session_suite(sa).unwrap(),
            m.nodes[responder].session_suite(sb).unwrap(),
        )
    };

    // Case A (Q2): pq_required=false, initiator has large first-hop MTU -> relay returns
    // PathRefused(TooBig) -> automatic fallback to classical suite (0 or 2).
    let (si, sr) = run(false, 0, 2);
    assert_eq!(si, sr);
    assert!(!si.is_pq(), "expected classical fallback, got {si:?}");

    // Case B (Q2): pq_required=true, initiator has large first-hop MTU -> relay returns
    // PathRefused(TooBig) -> initiator refuses downgrade and fragments PQ via HandshakeFrag.
    let (si, sr) = run(true, 0, 2);
    assert_eq!(si, sr);
    assert!(si.is_pq(), "expected fragmented PQ handshake, got {si:?}");

    // Case C (Q2): pq_required=true, initiator's own first hop has 251-byte MTU -> fragments
    // PQ immediately without needing a TooBig round trip.
    let (si, sr) = run(true, 2, 0);
    assert_eq!(si, sr);
    assert!(si.is_pq(), "expected direct fragmented PQ, got {si:?}");
}

#[test]
fn rebooted_endpoint_refreshes_two_hop_route() {
    let mut m = Mesh::line(3, 1);
    m.run_for(60_000);
    m.announce(2);
    m.run_for(1000);
    let sequence = |m: &Mesh| {
        m.nodes[0]
            .announces()
            .find(|e| e.address == m.addrs[2])
            .unwrap()
            .sequence
    };
    let old = sequence(&m);
    m.cfgs[2].announce_epoch = 1 << 40;
    m.restart(2);
    // The MCU's local clock starts over even though the mesh clock keeps running.
    m.nodes[2]
        .announce(Instant(1), m.dests[2], b"back")
        .unwrap();
    m.run_for(1000);
    assert!(sequence(&m) > old);
    m.connect(0, 2, 0);
}
