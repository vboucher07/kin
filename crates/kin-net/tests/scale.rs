//! Scale simulator tests (docs/milestone-5.md §6, step 0). The fast one checks the simulator on
//! 200 nodes; the `#[ignore = "scale"]` ones print the §1 flat baseline at 1 000 / 2 000 /
//! 5 000 nodes: `cargo test --release -p retirust --features relay --test scale -- --include-ignored
//! --nocapture`. `cargo run --release -p retirust --features relay --example scale` prints the
//! same table.

#![cfg(feature = "relay")]
#![allow(dead_code, unused_imports)]

include!("common/mesh_sim.rs");
include!("common/scale_sim.rs");

#[test]
fn small_flat_network_converges() {
    let b = flat_baseline(200, 1, 1, 4, false);
    print_baseline_header();
    print_baseline(&b);
    assert_eq!(b.n, 200);
    // A flat network of 200 hears everything; every announce is checked by every node.
    assert!(b.table_mean > 190.0, "table {}", b.table_mean);
    assert!(b.sig_checks_h > 0.0 && b.announce_bytes_h > 0.0);
    assert_eq!(b.cold.up, b.cold.trials, "cold connects: {:?}", b.cold);
}

/// The step-0 finding (docs/milestone-5.md §7): in a warm flat network, a relay others route
/// through restarts cold (down 2 s, back with no routes, silent); then nodes whose route to a
/// destination went through it connect to it. Returns (connects up, trials).
fn relay_restart_run(n: usize, seed: u64, report_lost: bool) -> (usize, usize) {
    let topo = Topology::generate(TopoParams::flat(n), seed);
    let mut sim = ScaleSim::new(topo, seed);
    sim.report_lost = report_lost;
    sim.start_announcing();
    sim.run_for(2 * ANNOUNCE_PERIOD_US / 1000);
    let (mut up, mut trials) = (0, 0);
    for _ in 0..10 {
        // The busiest relay: the next hop of the most routes, sampled over 40 nodes.
        let mut uses = vec![0usize; n];
        for _ in 0..40 {
            let i = (sim.rng.next() % n as u64) as usize;
            for e in sim.nodes[i].announces().filter(|e| e.route().hops > 1) {
                uses[usize::from(e.peer)] += 1;
            }
        }
        let r = (0..n).max_by_key(|&k| uses[k]).unwrap();
        // Pairs routing through it.
        let mut pairs = Vec::new();
        for _ in 0..2000 {
            let a = (sim.rng.next() % n as u64) as usize;
            if a == r {
                continue;
            }
            let via: Vec<usize> = sim.nodes[a]
                .announces()
                .filter(|e| usize::from(e.peer) == r && e.route().hops > 2)
                .filter_map(|e| sim.addrs.iter().position(|x| *x == e.address))
                .collect();
            if let Some(&x) = via.first() {
                pairs.push((a, x));
            }
            if pairs.len() == 5 {
                break;
            }
        }
        sim.kill(r);
        sim.run_for(2_000);
        sim.revive_silent(r);
        for (a, x) in pairs {
            trials += 1;
            if sim.trial(a, x, false).up_ms.is_some() {
                up += 1;
            }
        }
        sim.run_for(30_000);
    }
    (up, trials)
}

/// The step-0 triage at 1 000 nodes: with the driver reporting the dead relay
/// (`Node::neighbour_lost`), and without (as found in step 0).
#[test]
#[ignore = "scale"]
fn relay_restart_flat() {
    let (up, n) = relay_restart_run(1000, 3, true);
    let (up0, n0) = relay_restart_run(1000, 3, false);
    println!(
        "relay restart, flat 1 000: connects through it up {up}/{n} (neighbour_lost), {up0}/{n0} (without)"
    );
    assert!(up * 100 >= n * 95, "{up}/{n}");
}

#[test]
fn topology_is_connected_and_seeded() {
    let p = TopoParams {
        areas: 4,
        area_size: 30,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 6,
        slow_pct: 20,
        stub: false,
    };
    let t = Topology::generate(p, 7);
    let u = Topology::generate(p, 7);
    assert_eq!(t.edges.len(), u.edges.len());
    assert_eq!(t.n, 126);
    assert_eq!(t.boundaries.len(), 8);
    // Connected: flood from node 0.
    let mut adj = vec![Vec::new(); t.n];
    for e in &t.edges {
        adj[e.a].push(e.b);
        adj[e.b].push(e.a);
    }
    let mut seen = vec![false; t.n];
    let mut stack = vec![0];
    seen[0] = true;
    while let Some(x) = stack.pop() {
        for &y in &adj[x] {
            if !seen[y] {
                seen[y] = true;
                stack.push(y);
            }
        }
    }
    assert!(seen.iter().all(|&s| s));
    assert!(adj.iter().all(|a| a.len() <= MAX_DEGREE));
    assert!(t.edges.iter().any(|e| e.backbone && e.bps < 1_000_000));
}

fn scale_row(n: usize) {
    let b = flat_baseline(n, 42, 2, 30, true);
    print_baseline_header();
    print_baseline(&b);
    println!(
        "SCALE n={} node_size={}B deliveries={} real_verifications={}",
        b.n, b.node_size, b.deliveries, b.real_verifications
    );
}

#[test]
#[ignore = "scale"]
fn scale_flat_1000() {
    scale_row(1000);
}

#[test]
#[ignore = "scale"]
fn scale_flat_2000() {
    scale_row(2000);
}

#[test]
#[ignore = "scale"]
fn scale_flat_5000() {
    scale_row(5000);
}

/// A small area-scoped network (10 areas × 30): cross-area connects through the DHT work,
/// and an ordinary node hears only its area.
#[test]
fn small_area_network_connects_across_areas() {
    let p = TopoParams {
        areas: 10,
        area_size: 30,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 6,
        slow_pct: 0,
        stub: false,
    };
    let r = area_scenario(p, 3, 1, 10, false);
    print_area_run(&r);
    assert!(r.table_max <= 30 + 10, "table {}", r.table_max);
    assert!(r.relay_area_table_max <= 20);
    assert_eq!(r.cross.up, r.cross.trials, "{:?}", r.cross);
}

/// Scenario S (docs/milestone-5.md §7): 100 areas × 50, 2 boundaries each, a 30-relay
/// backbone, 10 % global: `cargo test --release -p retirust --features relay --test scale --
/// --ignored scenario_s --nocapture`.
#[test]
#[ignore = "scale"]
fn scenario_s() {
    let p = TopoParams {
        areas: 100,
        area_size: 50,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 30,
        slow_pct: 0,
        stub: false,
    };
    let o = AreaOpts {
        nonglobal_trials: 20,
        ..AreaOpts::default()
    };
    let r = area_scenario_opts(p, 42, 2, 100, true, o);
    print_area_run(&r);
    assert_eq!(r.nonglobal, (20, 0), "non-global destinations reached");
    // §7 targets, against the flat 5 000-node baseline (§1: 22 924 announce KB/h, 81 356
    // signature checks/h per node).
    assert!(
        r.announce_bytes_h / 1024.0 * 50.0 <= 22_924.0,
        "announce KB/h {:.1}",
        r.announce_bytes_h / 1024.0
    );
    assert!(
        r.sig_checks_h * 50.0 <= 81_356.0,
        "sig checks/h {:.0}",
        r.sig_checks_h
    );
    assert!(r.table_max <= 50 + 10, "table max {}", r.table_max);
    assert!(
        r.relay_area_table_max as usize <= 2 * p.areas,
        "relay area table {}",
        r.relay_area_table_max
    );
    assert!(r.cross.up * 100 >= r.cross.trials * 99, "{:?}", r.cross);
    assert!(r.cross.up_p95.is_some_and(|ms| ms < 1500), "{:?}", r.cross);
}

fn scenario_s_params() -> TopoParams {
    TopoParams {
        areas: 100,
        area_size: 50,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 30,
        slow_pct: 0,
        stub: false,
    }
}

fn sybil_run(role: Sybil) -> AreaRun {
    let o = AreaOpts {
        sybil_pct: 20,
        sybil: role,
        ..AreaOpts::default()
    };
    let r = area_scenario_opts(scenario_s_params(), 42, 2, 100, true, o);
    print_area_run(&r);
    assert_eq!(r.sybils, 50);
    assert!(r.cross.up * 100 >= r.cross.trials * 95, "{:?}", r.cross);
    r
}

/// §7: scenario S with 20 % of the DHT nodes Sybils (50 more backbone DHT nodes) that drop
/// every request but PINGs: ≥ 95 % of cross-area connects succeed.
#[test]
#[ignore = "scale"]
fn scenario_s_sybil_drop() {
    sybil_run(Sybil::Drop);
}

/// Same, with Sybils that answer every lookup with other Sybils and swallow stores.
#[test]
#[ignore = "scale"]
fn scenario_s_sybil_misroute() {
    sybil_run(Sybil::Misroute);
}

/// §7: scenario S while 10 % of the DHT nodes (boundaries) leave each hour and as many come back
/// empty; the 100 connects are spread over the hour: ≥ 99 % succeed.
#[test]
#[ignore = "scale"]
fn scenario_s_churn() {
    let o = AreaOpts {
        churn_pct_h: 10,
        ..AreaOpts::default()
    };
    let r = area_scenario_opts(scenario_s_params(), 42, 2, 100, true, o);
    print_area_run(&r);
    assert_eq!(r.churn_left, 20);
    assert!(r.cross.up * 100 >= r.cross.trials * 99, "{:?}", r.cross);
}

/// §7: scenario S where one area's only way to the backbone is a 50 kbit/s link: connects out
/// of it and into it succeed, and the area announces and DHT envelopes on that link stay
/// within the 2 % announce budget each way. Its boundary runs its DHT node in client mode
/// and routes areas it hasn't heard to its one backbone neighbour.
#[test]
#[ignore = "scale"]
fn scenario_s_slow_link() {
    let p = TopoParams {
        stub: true,
        ..scenario_s_params()
    };
    // One connect every 30 s: the stub's lookups (about 1.5 KB of replies each) share the
    // 1 kbit/s budget with the area announces.
    let o = AreaOpts {
        trial_gap_ms: 30_000,
        ..AreaOpts::default()
    };
    let r = area_scenario_opts(p, 42, 2, 40, true, o);
    print_area_run(&r);
    let budget = 50_000.0 / 8.0 * 3600.0 * 0.02;
    for (all, ann, env) in r.stub_link_h {
        assert!(
            ann + env <= budget * 1.05,
            "announces {ann:.0} + envelopes {env:.0} B/h over {budget:.0}"
        );
        let _ = all;
    }
    assert_eq!(r.stub_out.up, r.stub_out.trials, "{:?}", r.stub_out);
    assert_eq!(r.stub_in.up, r.stub_in.trials, "{:?}", r.stub_in);
}

/// §7: a backbone with 1 000 areas (of 5 nodes, 2 boundaries each) and 100 relays: the area
/// announce load per backbone relay, and area tables within 2 048.
#[test]
#[ignore = "scale"]
fn backbone_1000_areas() {
    let p = TopoParams {
        areas: 1000,
        area_size: 5,
        degree: 2,
        boundaries: 2,
        backbone_degree: 3,
        relays: 100,
        slow_pct: 0,
        stub: false,
    };
    let r = area_scenario_opts(p, 42, 2, 50, true, AreaOpts::default());
    print_area_run(&r);
    assert!(r.relay_area_table_max <= 2048, "{}", r.relay_area_table_max);
    assert!(r.cross.up * 100 >= r.cross.trials * 99, "{:?}", r.cross);
}

/// Roaming (§7 "destination moves areas"): `moves` times, a global destination that an
/// ordinary node in a third area has just reached moves to another area and announces there;
/// the ms until that node reaches it again (as a client would: path request, connect, again a
/// second later).
fn roam_run(p: TopoParams, seed: u64, moves: usize, verbose: bool) -> Vec<Option<u64>> {
    let topo = Topology::generate(p, seed);
    let mut sim = ScaleSim::new_areas(topo, seed, 10);
    let n = sim.n();
    sim.start_announcing();
    sim.run_for(2 * ANNOUNCE_PERIOD_US / 1000);
    let ordinary =
        |s: &ScaleSim, i: usize| s.certs[i].is_none() && s.topo.area_of[i].is_some() && !s.down[i];
    let mut out = Vec::new();
    while out.len() < moves {
        let x = (sim.rng.next() % n as u64) as usize;
        let c = (sim.rng.next() % n as u64) as usize;
        let to = (sim.rng.next() % p.areas as u64) as usize;
        let (ax, ac) = (sim.topo.area_of[x], sim.topo.area_of[c]);
        if !sim.global[x]
            || !ordinary(&sim, x)
            || !ordinary(&sim, c)
            || ax == ac
            || Some(to) == ax
            || Some(to) == ac
        {
            continue;
        }
        if sim.reach(c, x, 10_000).is_none() {
            if verbose {
                eprintln!("  {c} can't reach {x} before the move; skipped");
            }
            continue;
        }
        if !sim.move_to_area(x, to, 2) {
            continue;
        }
        let t_ann = sim.now;
        sim.announce(x);
        // From the announce.
        let since = (sim.now - t_ann) / 1000;
        let ms = sim.reach(c, x, 60_000).map(|ms| ms + since);
        if verbose {
            eprintln!(
                "  move {}: {x} area {:?} -> {to}, reached from {c} (area {:?}) after {ms:?} ms",
                out.len(),
                ax,
                ac
            );
        }
        out.push(ms);
    }
    out
}

fn roam_report(r: &[Option<u64>]) -> (usize, Option<u64>, Option<u64>) {
    let mut v: Vec<u64> = r.iter().flatten().copied().collect();
    let ok = v.len();
    (ok, percentile(&mut v.clone(), 50), percentile(&mut v, 95))
}

/// A small roaming run (10 areas × 30): every moved destination is reachable again.
#[test]
fn small_roaming() {
    let p = TopoParams {
        areas: 10,
        area_size: 30,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 6,
        slow_pct: 0,
        stub: false,
    };
    let r = roam_run(p, 5, 5, std::env::var("SCALE_DEBUG").is_ok());
    let (ok, p50, p95) = roam_report(&r);
    println!(
        "roaming: {ok}/{} reached again, p50 {p50:?} p95 {p95:?} ms",
        r.len()
    );
    assert_eq!(ok, r.len(), "{r:?}");
}

/// §7 roaming on scenario S: 20 moves; reachable again < 5 s after the announce.
#[test]
#[ignore = "scale"]
fn scenario_s_roaming() {
    let moves = std::env::var("ROAM_MOVES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let r = roam_run(scenario_s_params(), 42, moves, true);
    let (ok, p50, p95) = roam_report(&r);
    println!(
        "roaming: {ok}/{} reached again, p50 {p50:?} p95 {p95:?} ms",
        r.len()
    );
    assert_eq!(ok, r.len(), "{r:?}");
    assert!(p95.is_some_and(|ms| ms < 5_000), "p95 {p95:?}");
}

#[derive(Debug, Default)]
struct DeathRun {
    sessions: usize,
    /// Sessions that repaired and carried messages again: ms after the kill to the first
    /// message through the other boundary.
    repaired_ms: Vec<u64>,
    closed: usize,
    /// New connects into the dead boundary's area right after: ms to up (`None`: failed).
    new_connects: Vec<Option<u64>>,
}

/// §7 "one boundary of an area dies", `sessions` times: a cross-area session (into area B)
/// sends a message every 100 ms; the boundary of B carrying it dies; the session must repair
/// through B's other boundary (M4) and go on, and a new connect from a fresh node into B
/// comes up within 2 s. The boundary then comes back before the next round.
fn boundary_death_run(p: TopoParams, seed: u64, sessions: usize, verbose: bool) -> DeathRun {
    use kin_net::stream::MessageOpts;
    let topo = Topology::generate(p, seed);
    let mut sim = ScaleSim::new_areas(topo, seed, 10);
    let n = sim.n();
    sim.start_announcing();
    sim.run_for(2 * ANNOUNCE_PERIOD_US / 1000);
    let ordinary =
        |s: &ScaleSim, i: usize| s.certs[i].is_none() && s.topo.area_of[i].is_some() && !s.down[i];
    let bnds_of = |s: &ScaleSim, a: Option<usize>| -> Vec<usize> {
        (0..s.n())
            .filter(|&b| s.certs[b].is_some() && s.topo.area_of[b] == a)
            .collect()
    };
    let mut r = DeathRun::default();
    let mut buf = [0u8; 256];
    while r.sessions < sessions {
        let a = (sim.rng.next() % n as u64) as usize;
        let x = (sim.rng.next() % n as u64) as usize;
        let (aa, ax) = (sim.topo.area_of[a], sim.topo.area_of[x]);
        if !ordinary(&sim, a) || !ordinary(&sim, x) || !sim.global[x] || aa == ax {
            continue;
        }
        if sim.reach(a, x, 10_000).is_none() {
            continue;
        }
        sim.watch[a] = true;
        sim.watch[x] = true;
        sim.events[a].clear();
        sim.events[x].clear();
        let Ok(sa) = sim.nodes[a].connect(Instant(sim.now), &sim.addrs[x]) else {
            continue;
        };
        sim.pump(a);
        let end = sim.now + 10_000_000;
        sim.run_until(end, |s| {
            s.events[a]
                .iter()
                .any(|(_, e)| matches!(e, Event::SessionUp(_)))
        });
        if !sim.events[a]
            .iter()
            .any(|(_, e)| matches!(e, Event::SessionUp(_)))
        {
            continue;
        }
        // Traffic for 2 s, then the boundary of B carrying it (the one with relay labels: only
        // this session is open) dies; 15 s more.
        let mut victim = None;
        let mut t_kill = 0;
        let mut first_after = None;
        for step in 0..170 {
            if step == 20 {
                let bs = bnds_of(&sim, ax);
                let v = bs
                    .iter()
                    .copied()
                    .max_by_key(|&b| sim.nodes[b].relay_labels())
                    .unwrap();
                sim.kill(v);
                victim = Some(v);
                t_kill = sim.now;
            }
            let _ = sim.nodes[a].send_message(sa, &[7u8; 100], MessageOpts::default());
            sim.pump(a);
            for (_, e) in std::mem::take(&mut sim.events[x]) {
                if let Event::Message {
                    session, stream, ..
                } = e
                {
                    let _ = sim.nodes[x].read_message(session, stream, &mut buf);
                    // A message sent after the kill (the first ~2 s worth were in flight or
                    // lost on the dead path).
                    if victim.is_some() && first_after.is_none() && sim.now - t_kill > 500_000 {
                        first_after = Some((sim.now - t_kill) / 1000);
                    }
                }
            }
            sim.run_for(100);
        }
        let v = victim.unwrap();
        let closed = sim.events[a]
            .iter()
            .any(|(_, e)| matches!(e, Event::SessionClosed(s, _) if *s == sa));
        if closed {
            r.closed += 1;
        } else if let Some(ms) = first_after {
            r.repaired_ms.push(ms);
        }
        let _ = sim.nodes[a].close(sa);
        sim.pump(a);
        if verbose {
            let ev: Vec<String> = sim.events[a]
                .iter()
                .filter(|(_, e)| {
                    matches!(
                        e,
                        Event::PathRepairing(_) | Event::PathRepaired(_) | Event::SessionClosed(..)
                    )
                })
                .map(|(t, e)| format!("{}:{e:?}", (*t as i64 - t_kill as i64) / 1000))
                .collect();
            eprintln!(
                "  {a} -> {x}: boundary {v} died; messages again after {first_after:?} ms, closed {closed}; {ev:?}"
            );
        }
        sim.watch[a] = false;
        sim.watch[x] = false;
        // A new connect into B from a node that never heard x.
        let a2 = loop {
            let a2 = (sim.rng.next() % n as u64) as usize;
            if ordinary(&sim, a2) && sim.topo.area_of[a2] != ax && !sim.knows(a2, x) {
                break a2;
            }
        };
        let t = sim.trial(a2, x, false);
        r.new_connects.push(t.up_ms);
        r.sessions += 1;
        // The boundary comes back; the backbone settles.
        sim.revive(v);
        sim.run_for(10_000);
    }
    r
}

fn death_report(r: &DeathRun) {
    let mut v = r.repaired_ms.clone();
    let mut nc: Vec<u64> = r.new_connects.iter().flatten().copied().collect();
    println!(
        "boundary death: {} sessions, {} repaired and carried on (message after p50 {:?} p95 {:?} ms), {} closed; new connects {}/{} up, p95 {:?} ms",
        r.sessions,
        r.repaired_ms.len(),
        percentile(&mut v.clone(), 50),
        percentile(&mut v, 95),
        r.closed,
        nc.len(),
        r.new_connects.len(),
        percentile(&mut nc, 95)
    );
}

/// A small boundary-death run (10 areas × 30, 3 sessions).
#[test]
fn small_boundary_death() {
    let p = TopoParams {
        areas: 10,
        area_size: 30,
        degree: 4,
        boundaries: 2,
        backbone_degree: 3,
        relays: 6,
        slow_pct: 0,
        stub: false,
    };
    let r = boundary_death_run(p, 7, 3, std::env::var("SCALE_DEBUG").is_ok());
    death_report(&r);
    assert_eq!(r.repaired_ms.len(), r.sessions, "{r:?}");
    assert!(r.new_connects.iter().all(Option::is_some), "{r:?}");
    let mut nc: Vec<u64> = r.new_connects.iter().flatten().copied().collect();
    assert!(
        percentile(&mut nc, 50).is_some_and(|ms| ms < 2_000),
        "{r:?}"
    );
}

/// §7 on scenario S: 20 sessions, each into a different area whose carrying boundary dies.
#[test]
#[ignore = "scale"]
fn scenario_s_boundary_death() {
    let r = boundary_death_run(scenario_s_params(), 42, 20, true);
    death_report(&r);
    assert_eq!(r.repaired_ms.len(), r.sessions, "{r:?}");
    assert!(r.new_connects.iter().all(Option::is_some), "{r:?}");
    let mut nc: Vec<u64> = r.new_connects.iter().flatten().copied().collect();
    assert!(
        percentile(&mut nc, 50).is_some_and(|ms| ms < 2_000),
        "{r:?}"
    );
}

/// Fast hierarchical location scale test (4 regions × 4 providers × 4 leaves = 64 areas).
#[test]
fn small_hierarchical_location_network() {
    let p = HierParams {
        regions: 4,
        providers_per_region: 4,
        leaves_per_provider: 4,
        active_regions: 2,
        active_providers_per_region: 2,
        boundaries: 2,
        endpoints_per_active_provider: 2,
        signed_paths: false,
    };
    let r = hierarchical_location_scenario(p, 11, 10);
    println!(
        "hier {} areas ({} nodes): tables max T1={} T2={} T3={} (leaked {}); cross {}/{} up, p50={:?} p95={:?} ms, wall {:.1}s",
        r.total_leaf_areas,
        r.simulated_nodes,
        r.t1_table_max,
        r.t2_table_max,
        r.t3_table_max,
        r.leaked_prefixes,
        r.cross.up,
        r.cross.trials,
        r.cross.up_p50,
        r.cross.up_p95,
        r.wall_s
    );
    assert_eq!(r.leaked_prefixes, 0);
    assert!(r.bb_table_max <= 32, "bb_table_max {}", r.bb_table_max);
    assert_eq!(r.cross.up, r.cross.trials, "{:?}", r.cross);
}

/// M5.5 §9 target: 100 000 leaf areas (20 regions × 50 providers × 100 leaves) with 2 redundant
/// borders/boundaries per prefix; every backbone relay keeps ≤ 1 000 entries and cross-area
/// connects succeed ≥ 99 % with p95 within 1.5× of M5's (1.38 s Scenario S / 2.2 s 1 000-area).
#[test]
#[ignore = "scale"]
fn location_100k_areas() {
    let p = HierParams {
        regions: 20,
        providers_per_region: 50,
        leaves_per_provider: 100,
        active_regions: 2,
        active_providers_per_region: 2,
        boundaries: 2,
        endpoints_per_active_provider: 10,
        signed_paths: false,
    };
    let r = hierarchical_location_scenario(p, 42, 100);
    println!(
        "LOCATION 100K ({} leaf areas, {} simulated nodes): tables max T1={} T2={} T3={} overall={} (leaked {}); cross-area connects {}/{} up, heard p50/p95 {:?}/{:?} ms, up p50/p95 {:?}/{:?} ms, wall {:.1}s",
        r.total_leaf_areas,
        r.simulated_nodes,
        r.t1_table_max,
        r.t2_table_max,
        r.t3_table_max,
        r.bb_table_max,
        r.leaked_prefixes,
        r.cross.up,
        r.cross.trials,
        r.cross.heard_p50,
        r.cross.heard_p95,
        r.cross.up_p50,
        r.cross.up_p95,
        r.wall_s
    );
    assert_eq!(r.total_leaf_areas, 100_000);
    assert_eq!(r.leaked_prefixes, 0, "prefixes leaked across tiers");
    assert!(
        r.bb_table_max <= 1_000,
        "backbone table {} > 1 000",
        r.bb_table_max
    );
    assert!(
        r.cross.up * 100 >= r.cross.trials * 99,
        "cross-area connects {}/{} < 99%",
        r.cross.up,
        r.cross.trials
    );
    // M5 Scenario S p95 = 1 380 ms (1.5× = 2 070 ms); M5 1 000-area p95 = 2 200 ms.
    assert!(
        r.cross.up_p95.is_some_and(|ms| ms <= 2_070),
        "p95 {:?} ms > 2 070 ms (1.5x M5 Scenario S)",
        r.cross.up_p95
    );
}

/// Fast signed-path scale test (4 regions × 4 providers × 4 leaves = 64 areas) with valid
/// inter-region segments plus cheaper forged and out-of-policy decoys.
#[test]
fn small_signed_paths_network() {
    let p = HierParams {
        regions: 4,
        providers_per_region: 4,
        leaves_per_provider: 4,
        active_regions: 2,
        active_providers_per_region: 2,
        boundaries: 2,
        endpoints_per_active_provider: 2,
        signed_paths: true,
    };
    let r = hierarchical_location_scenario(p, 17, 10);
    println!(
        "signed-paths {} areas ({} nodes): tables max {} (leaked {}); routed={} rejected={}; cross {}/{} up, p50={:?} p95={:?} ms, wall {:.1}s",
        r.total_leaf_areas,
        r.simulated_nodes,
        r.bb_table_max,
        r.leaked_prefixes,
        r.path_seg_routed,
        r.path_seg_rejected,
        r.cross.up,
        r.cross.trials,
        r.cross.up_p50,
        r.cross.up_p95,
        r.wall_s
    );
    assert_eq!(r.leaked_prefixes, 0);
    assert!(
        r.path_seg_routed > 0,
        "expected signed path segments to carry cross-region connects"
    );
    assert!(
        r.path_seg_rejected > 0,
        "expected forged decoy segments to be rejected"
    );
    assert_eq!(r.cross.up, r.cross.trials, "{:?}", r.cross);
}

/// M5.5 §9 (part 2) target: 100 000 leaf areas with signed inter-region path segments, forged
/// and out-of-policy decoys rejected, backbone tables ≤ 1 000, connect rate ≥ 99 %, p95 ≤ 2 070 ms.
#[test]
#[ignore = "scale"]
fn signed_paths_100k_areas() {
    let p = HierParams {
        regions: 20,
        providers_per_region: 50,
        leaves_per_provider: 100,
        active_regions: 2,
        active_providers_per_region: 2,
        boundaries: 2,
        endpoints_per_active_provider: 10,
        signed_paths: true,
    };
    let r = hierarchical_location_scenario(p, 42, 100);
    println!(
        "SIGNED-PATHS 100K ({} leaf areas, {} simulated nodes): tables max T1={} T2={} T3={} overall={} (leaked {}); routed={} rejected={}; cross {}/{} up, heard p50/p95 {:?}/{:?} ms, up p50/p95 {:?}/{:?} ms, wall {:.1}s",
        r.total_leaf_areas,
        r.simulated_nodes,
        r.t1_table_max,
        r.t2_table_max,
        r.t3_table_max,
        r.bb_table_max,
        r.leaked_prefixes,
        r.path_seg_routed,
        r.path_seg_rejected,
        r.cross.up,
        r.cross.trials,
        r.cross.heard_p50,
        r.cross.heard_p95,
        r.cross.up_p50,
        r.cross.up_p95,
        r.wall_s
    );
    assert_eq!(r.total_leaf_areas, 100_000);
    assert_eq!(r.leaked_prefixes, 0);
    assert!(
        r.bb_table_max <= 1_000,
        "backbone table {} > 1 000",
        r.bb_table_max
    );
    assert!(r.path_seg_routed > 0);
    assert!(r.path_seg_rejected > 0);
    assert!(
        r.cross.up * 100 >= r.cross.trials * 99,
        "cross-area connects {}/{} < 99%",
        r.cross.up,
        r.cross.trials
    );
    assert!(
        r.cross.up_p95.is_some_and(|ms| ms <= 2_070),
        "p95 {:?} ms > 2 070 ms",
        r.cross.up_p95
    );
}
