//! Stress tests on the N-node simulator (docs/stress-tests.md, the `M` entries): faulty
//! links, random topologies, churn, partitions, floods, exhaustion and long uptime. Meant to
//! find bugs. The fast ones are normal tests; the slow or known-failing ones are
//! `#[ignore = "stress"]`: `cargo test --release -p retirust --features relay --test stress_mesh --
//! --include-ignored --nocapture` runs all. Each prints a `STRESS` line with what it measured.

#![cfg(feature = "relay")]
#![allow(dead_code, unused_imports)]

include!("common/mesh_sim.rs");

/// How a transfer ended.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// All bytes arrived intact, after this many simulated ms.
    Done(u64),
    /// Time ran out with this many bytes delivered.
    Stuck(u64),
    /// A side closed the session.
    Closed(usize, CloseReason, u64),
}

/// Streams `len` bytes `a → b` like [`Mesh::transfer`] but reports instead of panicking
/// (except on corrupted data, which is always a bug).
fn xfer(
    m: &mut Mesh,
    (a, sa): (usize, SessionId),
    (b, sb): (usize, SessionId),
    len: u64,
    limit_ms: u64,
) -> Outcome {
    let Ok(sid) = m.nodes[a].open_stream(sa) else {
        return Outcome::Closed(a, CloseReason::Error, 0);
    };
    let (mut written, mut received, mut finished) = (0u64, 0u64, false);
    let mut chunk = vec![0u8; 32 * 1024];
    let mut bs = None;
    let start = m.now;
    let end = m.now + limit_ms * 1000;
    m.flush();
    loop {
        while written < len {
            let n = ((len - written) as usize).min(chunk.len());
            for (k, c) in chunk[..n].iter_mut().enumerate() {
                *c = (written + k as u64).wrapping_mul(7) as u8;
            }
            let Ok(w) = m.nodes[a].stream_write(sa, sid, &chunk[..n]) else {
                break;
            };
            written += w as u64;
            if w < n {
                break;
            }
        }
        if written == len && !finished && m.nodes[a].stream_finish(sa, sid).is_ok() {
            finished = true;
        }
        for i in [a, b] {
            for e in std::mem::take(&mut m.events[i]) {
                match e {
                    Event::StreamOpened(x, st) if i == b && x == sb => bs = Some(st),
                    Event::SessionClosed(x, r) if (i == a && x == sa) || (i == b && x == sb) => {
                        return Outcome::Closed(i, r, received);
                    }
                    _ => {}
                }
            }
        }
        if let Some(st) = bs {
            while let Ok(r) = m.nodes[b].stream_read(sb, st, &mut chunk) {
                for (k, &c) in chunk[..r.len].iter().enumerate() {
                    assert_eq!(
                        c,
                        (received + k as u64).wrapping_mul(7) as u8,
                        "corrupt byte at {}",
                        received + k as u64
                    );
                }
                received += r.len as u64;
                if r.fin {
                    assert_eq!(received, len, "FIN before all data");
                    return Outcome::Done((m.now - start) / 1000);
                }
                if r.len == 0 {
                    break;
                }
            }
        }
        if m.now >= end {
            return Outcome::Stuck(received);
        }
        m.step();
    }
}

/// Like [`Mesh::connect`] but returns `None` on a close or after `limit_ms`.
fn try_connect(
    m: &mut Mesh,
    a: usize,
    b: usize,
    limit_ms: u64,
) -> Result<(SessionId, SessionId), String> {
    let addr = m.addrs[b];
    let sa = m.nodes[a]
        .connect_min_rate(Instant(m.now), &addr, 0)
        .map_err(|e| format!("connect: {e:?}"))?;
    let (mut ua, mut ub) = (None, None);
    let end = m.now + limit_ms * 1000;
    m.flush();
    loop {
        if ua.is_none()
            && let Some(k) = m.events[a]
                .iter()
                .position(|e| matches!(e, Event::SessionUp(s) if *s == sa))
        {
            m.events[a].remove(k);
            ua = Some(sa);
        }
        // The responder's handle: the newest SessionUp whose peer is `a`'s node.
        if ub.is_none() {
            let id_a = m.nodes[a].identity().public_key().x25519();
            if let Some(k) = m.events[b].iter().position(|e| matches!(e, Event::SessionUp(s) if m.nodes[b].session_info(*s).is_some_and(|i| id_a.is_some() && i.peer_static == id_a)))
                && let Event::SessionUp(s) = m.events[b].remove(k) {
                    ub = Some(s);
                }
        }
        if let (Some(x), Some(y)) = (ua, ub) {
            return Ok((x, y));
        }
        let closed = m.events[a].iter().find_map(|e| match e {
            Event::SessionClosed(s, r) if *s == sa => Some(*r),
            _ => None,
        });
        if let Some(r) = closed {
            m.events[a].retain(|e| !matches!(e, Event::SessionClosed(x, _) if *x == sa));
            return Err(format!("closed {r:?}"));
        }
        if m.now >= end {
            return Err("timeout".into());
        }
        m.step();
    }
}

/// Connects like an app with `Reconnecting`: a path request when the destination is unknown,
/// and a new try after a reconnectable close, until `limit_ms`.
fn connect_retry(
    m: &mut Mesh,
    a: usize,
    b: usize,
    limit_ms: u64,
) -> Result<(SessionId, SessionId), String> {
    let end = m.now + limit_ms * 1000;
    let mut last = String::new();
    while m.now < end {
        let left = (end - m.now) / 1000;
        match try_connect(m, a, b, left.min(15_000)) {
            Ok(x) => return Ok(x),
            Err(e) => {
                if e.contains("UnknownDestination") {
                    let addr = m.addrs[b];
                    let _ = m.nodes[a].request_path(Instant(m.now), &addr);
                    m.run_for(500);
                } else if e.contains("closed") && !e.contains("Local") && !e.contains("Remote") {
                    m.run_for(200);
                } else if e != "timeout" {
                    return Err(e);
                }
                last = e;
            }
        }
    }
    Err(format!("gave up, last: {last}"))
}

fn line_mesh(n: usize, seed: u64, f: impl Fn(&mut Seg)) -> Mesh {
    let mut m = Mesh::line(n, seed);
    for s in &mut m.segs {
        f(s);
    }
    m.announce_all();
    m.run_for(5_000);
    m
}

fn rand_below(r: &mut XorShift, n: u64) -> u64 {
    r.next() % n
}

/// A random connected graph: a random spanning tree plus `extra` random links, with random
/// rates (50 kbit/s – 1 Gbit/s) and delays (0–30 ms).
fn random_mesh(n: usize, extra: usize, seed: u64) -> Mesh {
    let mut m = Mesh::new(n, seed, &[]);
    let mut r = XorShift(seed.wrapping_mul(0x9e37_79b9) | 1);
    let rates = [50_000u64, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000];
    let mut pairs = Vec::new();
    for i in 1..n {
        let j = rand_below(&mut r, i as u64) as usize;
        pairs.push((i, j));
    }
    for _ in 0..extra {
        let i = rand_below(&mut r, n as u64) as usize;
        let j = rand_below(&mut r, n as u64) as usize;
        if i != j && !pairs.contains(&(i, j)) && !pairs.contains(&(j, i)) {
            pairs.push((i, j));
        }
    }
    for (i, j) in pairs {
        // Each node has at most MAX_NODE_IFACES interfaces.
        if m.seg_of[i].len() >= 15 || m.seg_of[j].len() >= 15 {
            continue;
        }
        let bps = rates[rand_below(&mut r, rates.len() as u64) as usize];
        let delay = rand_below(&mut r, 30);
        m.join(&[i, j], link(1_000_000_000 / bps.max(1), bps), delay);
    }
    m
}

// ---------------------------------------------------------------- M1: faulty links

fn faulty_line(name: &str, seeds: u64, len: u64, f: impl Fn(&mut Seg) + Copy) {
    let mut done = Vec::new();
    let mut bad = Vec::new();
    for seed in (1..=seeds).map(|k| 2 * k + 1) {
        let mut m = line_mesh(3, seed, f);
        match connect_retry(&mut m, 0, 2, 60_000) {
            Ok((sa, sb)) => match xfer(&mut m, (0, sa), (2, sb), len, 300_000) {
                Outcome::Done(ms) => done.push(ms),
                o => bad.push(format!("seed {seed}: {o:?}")),
            },
            Err(e) => bad.push(format!("seed {seed}: connect {e}")),
        }
    }
    done.sort();
    let med = done.get(done.len() / 2).copied().unwrap_or(0);
    eprintln!(
        "STRESS {name}: {}/{seeds} done, median {med} ms, max {:?} ms; failures: {bad:?}",
        done.len(),
        done.last()
    );
    assert!(bad.is_empty(), "{name}: {bad:?}");
}

#[test]
fn m1a_loss_1pct() {
    faulty_line("M1a loss 1%", 10, 2 << 20, |s| s.loss_ppm = 10_000);
}

#[test]
fn m1b_loss_5pct() {
    faulty_line("M1b loss 5%", 10, 2 << 20, |s| s.loss_ppm = 50_000);
}

/// The M1c seeds that ended as `PathLost` before milestone 3.5 step 4 (B4), as a regular
/// test.
#[test]
fn m1c_loss_20pct_failed_seeds() {
    for seed in [5, 11] {
        let mut m = line_mesh(3, seed, |s| s.loss_ppm = 200_000);
        let (sa, sb) = connect_retry(&mut m, 0, 2, 60_000).unwrap();
        let o = xfer(&mut m, (0, sa), (2, sb), 1 << 20, 300_000);
        assert!(matches!(o, Outcome::Done(_)), "seed {seed}: {o:?}");
    }
}

#[test]
fn m1c_loss_20pct() {
    faulty_line("M1c loss 20%", 10, 1 << 20, |s| s.loss_ppm = 200_000);
}

#[test]
#[ignore = "stress"]
fn m1d_loss_40pct() {
    faulty_line("M1d loss 40%", 5, 256 << 10, |s| s.loss_ppm = 400_000);
}

#[test]
fn m1e_duplicates_10pct() {
    faulty_line("M1e dup 10%", 10, 2 << 20, |s| s.dup_ppm = 100_000);
}

/// 0–20 ms of reordering per hop (milestone 3.5 step 7, L2): 2 MiB took 4.5 s before
/// (spurious losses and a window sized from min_rtt), 0.38 s with the same mean delay and no
/// reordering.
#[test]
fn m1f_reorder_regular() {
    for seed in [3, 5] {
        let mut m = line_mesh(3, seed, |s| s.reorder_us = 20_000);
        let (sa, sb) = connect_retry(&mut m, 0, 2, 60_000).unwrap();
        let o = xfer(&mut m, (0, sa), (2, sb), 2 << 20, 300_000);
        assert!(
            matches!(o, Outcome::Done(ms) if ms < 1500),
            "seed {seed}: {o:?}"
        );
    }
}

#[test]
fn m1f_reorder_20ms() {
    faulty_line("M1f reorder 0-20 ms", 10, 2 << 20, |s| {
        s.reorder_us = 20_000
    });
}

#[test]
fn m1g_corrupt_1pct() {
    faulty_line("M1g corrupt 1%", 10, 2 << 20, |s| s.corrupt_ppm = 10_000);
}

#[test]
fn m1h_corrupt_10pct() {
    faulty_line("M1h corrupt 10%", 10, 1 << 20, |s| s.corrupt_ppm = 100_000);
}

/// Debug aid: flip each bit of the first 24 bytes of one captured packet of each kind, inject
/// it at the relay (and at the far end), and see which flips kill a live session.
#[test]
fn m1g_bitflip_scan() {
    let mut fatal = Vec::new();
    let mut kinds = std::collections::BTreeSet::new();
    // Capture one packet per (direction, type byte) on a live transfer.
    let mut m = line_mesh(3, 1, |_| {});
    let (sa, _sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
    let st = m.nodes[0].open_stream(sa).unwrap();
    // The bytes `xfer` sends: the injected sessions are identical (same seed, same keys), so a
    // flip the receiver can undo (a label it recognises since milestone 3.5 step 4) delivers
    // the captured data, which must then be what the transfer expects there.
    let data: Vec<u8> = (0..200_000u64).map(|k| k.wrapping_mul(7) as u8).collect();
    m.nodes[0].stream_write(sa, st, &data).unwrap();
    m.flush();
    let mut samples: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for _ in 0..200 {
        for p in m.heap.iter() {
            if kinds.insert((p.from, p.to, p.data[0], p.data.len() > 200)) {
                samples.push((p.from, p.to, p.data.clone()));
            }
        }
        m.step();
    }
    for (from, to, pkt) in samples {
        for byte in 0..pkt.len().min(24) {
            for bit in 0..8 {
                let mut m = line_mesh(3, 1, |_| {});
                let (sa, sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
                // Inject the flipped copy to the same receiver it went to.
                let mut d = pkt.clone();
                d[byte] ^= 1 << bit;
                let seg = m.seg_of[to]
                    .iter()
                    .copied()
                    .find(|&s| m.segs[s].members.iter().any(|x| x.0 == from))
                    .unwrap();
                let iface = m.segs[seg].members.iter().find(|x| x.0 == to).unwrap().1;
                m.seq += 1;
                let at = m.now + 1;
                m.heap.push(Pkt {
                    at,
                    seq: m.seq,
                    to,
                    iface,
                    from,
                    data: d,
                });
                let o = xfer(&mut m, (0, sa), (2, sb), 256 << 10, 10_000);
                if !matches!(o, Outcome::Done(_)) {
                    fatal.push(format!(
                        "{from}->{to} type {:#04x} len {} byte {byte} bit {bit}: {o:?}",
                        pkt[0],
                        pkt.len()
                    ));
                }
            }
        }
    }
    eprintln!(
        "STRESS bitflip scan: {} fatal flips:\n  {}",
        fatal.len(),
        fatal.join("\n  ")
    );
}

#[test]
fn m1i_everything() {
    faulty_line(
        "M1i 5% loss+5% dup+20 ms reorder+2% corrupt",
        10,
        1 << 20,
        |s| {
            s.loss_ppm = 50_000;
            s.dup_ppm = 50_000;
            s.reorder_us = 20_000;
            s.corrupt_ppm = 20_000;
        },
    );
}

#[test]
fn m1j_slow_lossy_radio() {
    // 50 kbit/s with 10 % loss and a small MTU: a LoRa-ish hop between two LANs.
    let mut bad = Vec::new();
    let mut done = Vec::new();
    for seed in 1..=5 {
        let mut m = Mesh::new(4, seed, &[]);
        m.join(&[0, 1], link(1, 1_000_000_000), 1);
        let mut p = link(20_000, 50_000);
        p.mtu = 255;
        let r = m.join(&[1, 2], p, 20);
        m.segs[r].loss_ppm = 100_000;
        m.segs[r].mtu = Some(255);
        m.join(&[2, 3], link(1, 1_000_000_000), 1);
        m.announce_all();
        m.run_for(30_000);
        match connect_retry(&mut m, 0, 3, 120_000) {
            Ok((sa, sb)) => match xfer(&mut m, (0, sa), (3, sb), 32 << 10, 600_000) {
                Outcome::Done(ms) => done.push(ms),
                o => bad.push(format!(
                    "seed {seed}: {o:?} (mtu drops {})",
                    m.segs[r].mtu_drops
                )),
            },
            Err(e) => bad.push(format!(
                "seed {seed}: connect {e} (mtu drops {})",
                m.segs[r].mtu_drops
            )),
        }
    }
    eprintln!("STRESS M1j slow lossy radio 32 KiB: done {done:?} ms; failures {bad:?}");
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn m1k_one_way_failure() {
    // The far end goes deaf-mute one way only (its sends are lost): both sides must close
    // (PathLost on a fast path) rather than hang.
    let mut m = line_mesh(3, 7, |_| {});
    let (sa, sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
    m.segs[1].mute.push(2);
    let o = xfer(&mut m, (0, sa), (2, sb), 64 << 20, 120_000);
    eprintln!(
        "STRESS M1k one-way failure (2's sends lost): {o:?} at {} ms",
        m.now / 1000
    );
    assert!(
        matches!(o, Outcome::Closed(_, CloseReason::PathLost, _)),
        "{o:?}"
    );
}

// ---------------------------------------------------------------- M2: random topologies

/// Follows next hops from `i` to `j`: `Ok(hops walked)`, or why it failed (hole or loop).
fn walk(m: &Mesh, i: usize, j: usize) -> Result<usize, String> {
    let mut at = i;
    let mut seen = vec![i];
    for k in 0..64 {
        if at == j {
            return Ok(k);
        }
        let Some((_, _, next)) = m.route(at, j) else {
            return Err(format!("hole at {at}"));
        };
        if seen.contains(&next) {
            seen.push(next);
            return Err(format!("loop {seen:?}"));
        }
        seen.push(next);
        at = next;
    }
    Err("too long".into())
}

#[test]
#[ignore = "stress"]
fn m2_random_topologies_converge_and_carry() {
    // Per graph: after 2 min (one announce each), then after 10 more min with an announce
    // round every minute: missing routes, holes, loops, and hop counts that don't match the
    // walk (stale). Then 3 sessions between random pairs.
    let mut fails = Vec::new();
    let mut table = Vec::new();
    for seed in 1..=20u64 {
        let n = 6 + (seed as usize * 7) % 25;
        let mut m = random_mesh(n, n / 2, seed);
        m.announce_all();
        m.run_for(120_000);
        let census = |m: &Mesh| {
            let (mut missing, mut holes, mut loops, mut stale) = (0, 0, 0, 0);
            for i in 0..n {
                for j in 0..n {
                    if i == j {
                        continue;
                    }
                    match m.route(i, j) {
                        None => missing += 1,
                        Some((h, _, _)) => match walk(m, i, j) {
                            Ok(k) if k != usize::from(h) => stale += 1,
                            Ok(_) => {}
                            Err(e) if e.starts_with("loop") => loops += 1,
                            Err(_) => holes += 1,
                        },
                    }
                }
            }
            (missing, holes, loops, stale)
        };
        let early = census(&m);
        for _ in 0..10 {
            m.announce_all();
            m.run_for(60_000);
        }
        let late = census(&m);
        let slow = m
            .segs
            .iter()
            .filter(|s| s.bps.is_some_and(|b| b <= 50_000))
            .count();
        table.push(format!("seed {seed:2} n {n:2} slow links {slow}: (missing, holes, loops, stale) 2 min {early:?} → 12 min {late:?}"));
        if late.0 + late.1 + late.2 > 0 {
            fails.push(format!("seed {seed}: {late:?}"));
        }
        let mut r = XorShift(seed | 1);
        for _ in 0..3 {
            let a = rand_below(&mut r, n as u64) as usize;
            let b = (a + 1 + rand_below(&mut r, n as u64 - 1) as usize) % n;
            match connect_retry(&mut m, a, b, 60_000) {
                Ok((sa, sb)) => {
                    let o = xfer(&mut m, (a, sa), (b, sb), 64 << 10, 300_000);
                    if !matches!(o, Outcome::Done(_)) {
                        fails.push(format!("seed {seed} n {n}: {a}→{b} transfer {o:?}"));
                    }
                }
                Err(e) => fails.push(format!("seed {seed} n {n}: {a}→{b} connect {e}")),
            }
        }
    }
    eprintln!(
        "STRESS M2 random topologies: {} failures {fails:?}\n  {}",
        fails.len(),
        table.join("\n  ")
    );
    assert!(fails.is_empty());
}

// ---------------------------------------------------------------- M3: churn

#[test]
#[ignore = "stress"]
fn m3_churn() {
    // 15 nodes; every 3 s a random relay crashes or comes back; sessions start between random
    // pairs and stream; at the end everything comes back, and every pair must connect.
    let n = 15;
    let mut m = random_mesh(n, 10, 99);
    m.announce_all();
    m.run_for(30_000);
    let mut r = XorShift(1234);
    let mut opened = 0u64;
    let mut ups = 0u64;
    let mut closes: std::collections::BTreeMap<String, u64> = Default::default();
    let mut live: Vec<(usize, SessionId, u64)> = Vec::new();
    let chunk = vec![1u8; 8192];
    let mut buf = vec![0u8; 65536];
    let end = m.now + 600_000_000;
    let mut next_churn = m.now;
    while m.now < end {
        if m.now >= next_churn {
            next_churn = m.now + 3_000_000;
            m.wake = Some(next_churn);
            let i = rand_below(&mut r, n as u64) as usize;
            if m.down[i] {
                m.restart(i);
                m.announce(i);
            } else if m.down.iter().filter(|d| **d).count() < 4 {
                m.down[i] = true;
            }
            let a = rand_below(&mut r, n as u64) as usize;
            let b = (a + 1 + rand_below(&mut r, n as u64 - 1) as usize) % n;
            if !m.down[a] && m.nodes[a].connect(Instant(m.now), &m.addrs[b]).is_ok() {
                opened += 1;
            }
            if rand_below(&mut r, 4) == 0 {
                for k in 0..n {
                    if !m.down[k] {
                        m.announce(k);
                    }
                }
            }
        }
        for i in 0..n {
            for e in std::mem::take(&mut m.events[i]) {
                match e {
                    Event::SessionUp(s) => {
                        ups += 1;
                        if let Ok(st) = m.nodes[i].open_stream(s) {
                            live.push((i, s, st));
                        }
                    }
                    Event::SessionClosed(s, why) => {
                        *closes.entry(format!("{why:?}")).or_default() += 1;
                        live.retain(|l| !(l.0 == i && l.1 == s));
                    }
                    Event::StreamOpened(s, st) => {
                        while m.nodes[i]
                            .stream_read(s, st, &mut buf)
                            .is_ok_and(|x| x.len > 0)
                        {}
                    }
                    Event::StreamReadable(s) => {
                        for st in 0..16 {
                            while m.nodes[i]
                                .stream_read(s, st, &mut buf)
                                .is_ok_and(|x| x.len > 0)
                            {}
                        }
                    }
                    _ => {}
                }
            }
        }
        live.retain(|l| !m.down[l.0]);
        for &(i, s, st) in &live {
            let _ = m.nodes[i].stream_write(s, st, &chunk);
        }
        m.step();
    }
    // Heal: everyone up and announcing, then every pair from node 0 and a few more connect.
    for i in 0..n {
        if m.down[i] {
            m.restart(i);
        }
    }
    for i in 0..n {
        let _ = m.nodes[i].announce(Instant(m.now), m.dests[i], b"hi");
    }
    m.run_for(30_000);
    let sessions: Vec<u64> = (0..n).map(|i| m.nodes[i].stats().packets_dropped).collect();
    let mut fails = Vec::new();
    for b in 1..n {
        for a in [0usize, n - 1] {
            if a == b {
                continue;
            }
            if let Err(e) = connect_retry(&mut m, a, b, 30_000) {
                fails.push(format!("{a}→{b}: {e}"));
            }
        }
    }
    eprintln!(
        "STRESS M3 churn 600 s: {opened} connects, {ups} SessionUp, closes {closes:?}, packets dropped per node {sessions:?}, relay labels {:?}; after heal failures: {fails:?}",
        (0..n)
            .map(|i| m.nodes[i].relay_labels())
            .collect::<Vec<_>>()
    );
    assert!(fails.is_empty(), "{fails:?}");
}

// ---------------------------------------------------------------- M4: partition and heal

#[test]
fn m4_partition_and_heal() {
    // Two LANs of 4 joined by a single 2-relay bridge; cut the bridge for 90 s (longer than
    // the route expiry? no: a minute and a half), then heal and connect across.
    let mut m = Mesh::new(8, 5, &[]);
    m.join(&[0, 1, 2, 3], link(1, 1_000_000_000), 1);
    m.join(&[4, 5, 6, 7], link(1, 1_000_000_000), 1);
    let bridge = m.join(&[3, 4], link(10, 100_000_000), 5);
    m.announce_all();
    m.run_for(10_000);
    let (sa, sb) = try_connect(&mut m, 0, 7, 10_000).unwrap();
    m.segs[bridge].cut = true;
    let o = xfer(&mut m, (0, sa), (7, sb), 1 << 30, 60_000);
    let cut_close = format!("{o:?}");
    m.run_for(90_000);
    let during = connect_retry(&mut m, 0, 7, 15_000);
    m.segs[bridge].cut = false;
    // No re-announce: the healed side must be found through path requests / periodic announces.
    let t0 = m.now;
    let mut after = Err(String::new());
    for _ in 0..20 {
        after = connect_retry(&mut m, 0, 7, 10_000);
        if after.is_ok() {
            break;
        }
    }
    eprintln!(
        "STRESS M4 partition: transfer at cut → {cut_close}; connect during cut → {:?}; after heal → {:?} in {} ms",
        during.as_ref().map(|_| "ok"),
        after.as_ref().map(|_| "ok"),
        (m.now - t0) / 1000
    );
    assert!(during.is_err());
    assert!(after.is_ok());
}

// ---------------------------------------------------------------- M5: far relay dies (B3)

/// Fast: a regular test since milestone 3.5 step 2 (relays fail a route whose next hop went
/// quiet while the initiator kept sending).
#[test]
fn m5_far_relay_dies() {
    // 0 - 1 - 2 - 3 - 4 with a parallel slower path 1 - 5 - 3. Session 0 → 4, relay 2 dies.
    // Relay 1 still routes via 2 until it sees the hop is dead; since M4 the session moves to
    // 1 - 5 - 3 (a re-route through relay 1 again) and the transfer finishes on it.
    let mut m = Mesh::new(6, 3, &[]);
    for (a, b) in [(0, 1), (1, 2), (2, 3), (3, 4)] {
        m.join(&[a, b], link(1, 1_000_000_000), 1);
    }
    m.join(&[1, 5], link(10, 100_000_000), 2);
    m.join(&[5, 3], link(10, 100_000_000), 2);
    m.announce_all();
    m.run_for(10_000);
    let (sa, sb) = try_connect(&mut m, 0, 4, 10_000).unwrap();
    m.down[2] = true;
    let killed = m.now;
    let o = xfer(&mut m, (0, sa), (4, sb), 64 << 20, 30_000);
    let st = m.nodes[0].stats();
    eprintln!(
        "STRESS M5 far relay dies: session {o:?} {} ms after the kill; reroutes sent {}, done {} (route at 1: {:?})",
        (m.now - killed) / 1000,
        st.reroutes_sent,
        st.reroutes_done,
        m.route(1, 4)
    );
    assert!(matches!(o, Outcome::Done(_)), "{o:?}");
    assert_eq!(st.reroutes_done, 1);
}

// ---------------------------------------------------------------- M14: path repair (M4 §1)

/// The relay a session goes through dies mid-transfer; a detour exists. The session moves to
/// it (a re-route, no new handshake) and the transfer finishes on the same session.
#[test]
fn m14_relay_dies_session_repairs() {
    // 0 - 1 - 3 cheap, 0 - 2 - 3 a detour. Multipath off so the session stays single-path and
    // exercises repair re-routing when relay 1 dies.
    let mut m = Mesh::with_config(4, 41, |_, c| c.multipath = false);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    m.join(&[1, 3], link(1, 1_000_000_000), 1);
    m.join(&[0, 2], link(10, 100_000_000), 2);
    m.join(&[2, 3], link(10, 100_000_000), 2);
    m.announce_all();
    m.run_for(5_000);
    let (sa, sb) = try_connect(&mut m, 0, 3, 10_000).unwrap();
    assert_eq!(m.route(0, 3).map(|r| r.2), Some(1), "via relay 1 first");
    m.down[1] = true;
    let t0 = m.now;
    let o = xfer(&mut m, (0, sa), (3, sb), 4 << 20, 30_000);
    let (a, b) = (m.nodes[0].stats(), m.nodes[3].stats());
    eprintln!(
        "STRESS M14 relay dies, session repairs: {o:?} in {} ms; reroutes sent {}, done {}, accepted {}",
        (m.now - t0) / 1000,
        a.reroutes_sent,
        a.reroutes_done,
        b.reroutes_accepted
    );
    assert!(matches!(o, Outcome::Done(_)), "{o:?}");
    assert_eq!((a.reroutes_done, b.reroutes_accepted), (1, 1));
    assert!(m.closed(0).is_none() && m.closed(3).is_none());
}

/// Nowhere to go: the session waits `repair_ms` after the path is lost, then closes
/// (`PathLost`) on both sides.
#[test]
fn m14b_no_detour_closes_after_repair_ms() {
    let mut m = line_mesh(3, 43, |_| {});
    let (sa, sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
    m.down[1] = true;
    let t0 = m.now;
    let o = xfer(&mut m, (0, sa), (2, sb), 1 << 30, 60_000);
    let secs = (m.now - t0) / 1_000_000;
    eprintln!("STRESS M14b no detour: {o:?} after {secs} s");
    assert!(
        matches!(o, Outcome::Closed(_, CloseReason::PathLost, _)),
        "{o:?}"
    );
    assert!((10..20).contains(&secs), "{secs} s");
}

/// Three relays in parallel; the one in use dies, then the next one: two repairs in a row on
/// the same session.
#[test]
fn m14c_repeated_repairs() {
    // Multipath off so each dead relay exercises a single-path repair re-route.
    let mut m = Mesh::with_config(5, 45, |_, c| c.multipath = false);
    for (r, cost) in [(1, 1), (2, 5), (4, 10)] {
        m.join(&[0, r], link(cost, 1_000_000_000), 1);
        m.join(&[r, 3], link(cost, 1_000_000_000), 1);
    }
    m.announce_all();
    m.run_for(5_000);
    let (sa, sb) = try_connect(&mut m, 0, 3, 10_000).unwrap();
    let mut out = Vec::new();
    let mut alive = vec![1, 2, 4];
    for _ in 0..2 {
        let via = usize::from(m.nodes[0].session_info(sa).unwrap().peer);
        alive.retain(|&r| r != via);
        m.down[via] = true;
        let t0 = m.now;
        let o = xfer(&mut m, (0, sa), (3, sb), 2 << 20, 30_000);
        out.push(format!(
            "relay {via} died: {o:?} in {} ms",
            (m.now - t0) / 1000
        ));
        assert!(matches!(o, Outcome::Done(_)), "{out:?}");
    }
    let st = m.nodes[0].stats();
    eprintln!(
        "STRESS M14c repeated repairs: {out:?}; reroutes done {}",
        st.reroutes_done
    );
    assert_eq!(st.reroutes_done, 2);
    // A repair takes the first announce that mends the broken route, through either relay left:
    // which one depends on forwarding jitter. After two deaths only one relay is left.
    assert_eq!(
        usize::from(m.nodes[0].session_info(sa).unwrap().peer),
        alive[0]
    );
}

/// M14 with 3 % loss on every link: the re-route (or its response) can be lost; it is resent
/// every `handshake_retry_ms` with a new counter until one gets through.
#[test]
fn m14d_repair_under_loss() {
    let mut done = 0;
    let mut out = Vec::new();
    for seed in 0..5 {
        let mut m = Mesh::with_config(4, 50 + seed, |_, c| c.multipath = false);
        m.join(&[0, 1], link(1, 1_000_000_000), 1);
        m.join(&[1, 3], link(1, 1_000_000_000), 1);
        m.join(&[0, 2], link(10, 100_000_000), 2);
        m.join(&[2, 3], link(10, 100_000_000), 2);
        m.announce_all();
        m.run_for(5_000);
        let (sa, sb) = try_connect(&mut m, 0, 3, 10_000).unwrap();
        for s in &mut m.segs {
            s.loss_ppm = 30_000;
        }
        m.down[1] = true;
        let t0 = m.now;
        let o = xfer(&mut m, (0, sa), (3, sb), 2 << 20, 60_000);
        let st = m.nodes[0].stats();
        out.push(format!(
            "{o:?} in {} ms, {} re-routes sent",
            (m.now - t0) / 1000,
            st.reroutes_sent
        ));
        if matches!(o, Outcome::Done(_)) {
            done += 1;
        }
    }
    eprintln!("STRESS M14d repair under 3 % loss: {out:?}");
    assert_eq!(done, 5, "{out:?}");
}

/// M4 Q6: the initiator behind a relay changes address (a laptop moving networks) mid-
/// transfer. The relay drops its packets from the new address (the labels are bound to the
/// old one); told by its driver (`local_address_changed`), the session re-routes at once and
/// finishes. Without that, the loss shows first (~2 s), then it repairs.
#[test]
fn m15_initiator_changes_address_behind_a_relay() {
    let mut out = Vec::new();
    for told in [true, false] {
        let mut m = line_mesh(3, 47, |_| {});
        let (sa, sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
        let o = xfer(&mut m, (0, sa), (2, sb), 1 << 20, 10_000);
        assert!(matches!(o, Outcome::Done(_)), "{o:?}");
        m.moved = Some((0, 90));
        if told {
            m.nodes[0].local_address_changed(Instant(m.now));
        }
        let t0 = m.now;
        let o = xfer(&mut m, (0, sa), (2, sb), 4 << 20, 30_000);
        let took = (m.now - t0) / 1000;
        out.push(format!(
            "told {told}: {o:?} in {took} ms, reroutes {}",
            m.nodes[0].stats().reroutes_done
        ));
        assert!(matches!(o, Outcome::Done(_)), "{out:?}");
        if told {
            assert!(took < 1_500, "{out:?}");
        }
    }
    eprintln!("STRESS M15 initiator changes address behind a relay: {out:?}");
}

/// M4 §4 "migration under 5 % loss": the initiator changes address mid-transfer with 5 % loss
/// on every link, 5 seeds each: directly connected and not told (Q3 path validation moves the
/// session) and behind a relay (told by its driver, it re-routes). Every transfer must finish on the same
/// session.
#[test]
fn m16_migration_under_loss() {
    let mut out = Vec::new();
    let mut done = 0;
    for (n, name) in [(2, "direct"), (3, "relayed")] {
        for seed in 0..5 {
            let mut m = line_mesh(n, 60 + seed, |s| s.loss_ppm = 50_000);
            let Ok((sa, sb)) = connect_retry(&mut m, 0, n - 1, 30_000) else {
                out.push(format!("{name} {seed}: no session"));
                continue;
            };
            let o = xfer(&mut m, (0, sa), (n - 1, sb), 1 << 20, 30_000);
            assert!(matches!(o, Outcome::Done(_)), "{o:?}");
            m.moved = Some((0, 90));
            if n == 3 {
                // Behind a relay the driver tells it; directly, the peer validates the new address.
                m.nodes[0].local_address_changed(Instant(m.now));
            }
            let t0 = m.now;
            let o = xfer(&mut m, (0, sa), (n - 1, sb), 2 << 20, 60_000);
            let (a, b) = (m.nodes[0].stats(), m.nodes[n - 1].stats());
            out.push(format!(
                "{name} {seed}: {o:?} in {} ms (validated {}, re-routes {})",
                (m.now - t0) / 1000,
                b.paths_validated + a.paths_validated,
                a.reroutes_done
            ));
            if matches!(o, Outcome::Done(_)) {
                done += 1;
            }
        }
    }
    eprintln!("STRESS M16 migration under 5 % loss: {out:?}");
    assert_eq!(done, 10, "{out:?}");
}

// ---------------------------------------------------------------- M6: destination gone

#[test]
fn m6_destination_gone() {
    // The destination itself crashes (not a relay): how does each kind of session end?
    let mut out = Vec::new();
    for (name, bulk) in [("idle", false), ("sending", true)] {
        let mut m = line_mesh(3, 11, |_| {});
        let (sa, sb) = try_connect(&mut m, 0, 2, 10_000).unwrap();
        m.down[2] = true;
        let t0 = m.now;
        let o = if bulk {
            xfer(&mut m, (0, sa), (2, sb), 1 << 30, 200_000)
        } else {
            let mut c = None;
            m.run_until(200_000, |m| {
                c = m.closed(0);
                c.is_some()
            });
            let (_, r) = c.unwrap();
            Outcome::Closed(0, r, 0)
        };
        out.push(format!("{name}: {o:?} after {} ms", (m.now - t0) / 1000));
        let again = connect_retry(&mut m, 0, 2, 15_000);
        out.push(format!("{name}: connect again → {:?}", again.map(|_| ())));
    }
    eprintln!("STRESS M6 destination gone: {out:?}");
}

// ---------------------------------------------------------------- M7: label exhaustion

#[test]
#[allow(clippy::needless_range_loop)]
fn m7_relay_label_exhaustion() {
    // 20 clients on one side of a relay, 1 server on the other; each client opens 60 sessions
    // (1200 relayed sessions vs 1024 labels = 512 sessions). Then all close, and new ones work.
    let clients = 20;
    let srv = clients + 1;
    let relay = clients;
    let mut m = Mesh::new(
        clients + 2,
        21,
        &(0..clients).chain([srv]).collect::<Vec<_>>(),
    );
    let lan: Vec<usize> = (0..=clients).collect();
    m.join(&lan, link(1, 1_000_000_000), 1);
    m.join(&[relay, srv], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(10_000);
    let mut asked = 0;
    let mut ids: Vec<Vec<SessionId>> = vec![Vec::new(); clients];
    let mut errs: std::collections::BTreeMap<String, u64> = Default::default();
    for c in 0..clients {
        for _ in 0..60 {
            match m.nodes[c].connect(Instant(m.now), &m.addrs[srv]) {
                Ok(s) => {
                    asked += 1;
                    ids[c].push(s);
                }
                Err(e) => *errs.entry(format!("{e:?}")).or_default() += 1,
            }
        }
    }
    m.run_for(20_000);
    let mut ups = 0;
    let mut closes: std::collections::BTreeMap<String, u64> = Default::default();
    for c in 0..clients {
        for e in std::mem::take(&mut m.events[c]) {
            match e {
                Event::SessionUp(_) => ups += 1,
                Event::SessionClosed(_, r) => *closes.entry(format!("{r:?}")).or_default() += 1,
                _ => {}
            }
        }
    }
    let srv_up = m.events[srv]
        .iter()
        .filter(|e| matches!(e, Event::SessionUp(_)))
        .count();
    let labels = m.nodes[relay].relay_labels();
    // Close everything on the clients.
    for c in 0..clients {
        for &id in &ids[c] {
            let _ = m.nodes[c].close(id);
        }
    }
    m.events[srv].clear();
    m.run_for(70_000);
    let labels_after = m.nodes[relay].relay_labels();
    let srv_sessions = m.events[srv]
        .iter()
        .filter(|e| matches!(e, Event::SessionClosed(..)))
        .count();
    let again = try_connect(&mut m, 0, srv, 10_000);
    eprintln!(
        "STRESS M7 label exhaustion: {asked} connects accepted locally (errors {errs:?}), {ups} up at clients, {srv_up} up at server, closes {closes:?}, relay labels {labels}; after closing all: labels {labels_after}, server saw {srv_sessions} closes, new connect {:?}",
        again.as_ref().map(|_| ())
    );
    // Idle relayed sessions (keepalives, closes) must not make the relay drop its route.
    assert!(again.is_ok());
}

// ---------------------------------------------------------------- M8: announce storm

#[test]
fn m8_announce_storm() {
    // 60 nodes on 6 LANs bridged in a ring of relays, each announcing every 2 s for 2 min.
    let n = 60;
    let mut m = Mesh::new(n, 31, &[]);
    for l in 0..6 {
        let members: Vec<usize> = (l * 10..l * 10 + 10).collect();
        m.join(&members, link(1, 1_000_000_000), 1);
    }
    for l in 0..6 {
        m.join(&[l * 10, ((l + 1) % 6) * 10 + 1], link(5, 10_000_000), 5);
    }
    let start = m.now;
    while m.now < start + 120_000_000 {
        m.announce_all();
        m.run_for(2_000);
    }
    m.run_for(30_000);
    let total: u64 = m.segs.iter().map(|s| s.announces).sum();
    let qd: u64 = m.segs.iter().map(|s| s.queue_drops).sum();
    let mut missing = 0;
    for i in 0..n {
        for j in 0..n {
            if i != j && m.route(i, j).is_none() {
                missing += 1;
            }
        }
    }
    eprintln!(
        "STRESS M8 announce storm: {total} announces on segments, {qd} queue drops, {missing} missing routes of {}",
        n * (n - 1)
    );
    assert_eq!(missing, 0);
}

// ---------------------------------------------------------------- M9: hostile peer

/// Captures every packet in flight for `ms`.
fn capture(m: &mut Mesh, ms: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let end = m.now + ms * 1000;
    m.flush();
    while m.now < end {
        out.extend(m.heap.iter().map(|p| p.data.clone()));
        m.step();
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn m9a_path_request_flood() {
    // An attacker (node 9) on a LAN with 8 relays sends 20 000 path requests for random and
    // real destinations: how many packets does the mesh send because of them?
    let mut m = Mesh::new(10, 41, &[9]);
    let lan: Vec<usize> = (0..10).collect();
    m.join(&lan, link(1, 1_000_000_000), 1);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    m.announce_all();
    m.run_for(10_000);
    let before: u64 = m.segs.iter().map(|s| s.announces).sum();
    let sent_before = m.seq;
    let mut r = XorShift(77);
    for k in 0..20_000u64 {
        let mut p = vec![4u8 << 3, 0];
        let mut d = [0u8; 16];
        if k % 2 == 0 {
            d = m.addrs[(k % 9) as usize].0;
        } else {
            r.fill_bytes(&mut d);
        }
        p.extend_from_slice(&d);
        let mut id = [0u8; 8];
        r.fill_bytes(&mut id);
        p.extend_from_slice(&id);
        for (to, iface) in m.segs[0].members.clone() {
            if to != 9 {
                m.seq += 1;
                m.heap.push(Pkt {
                    at: m.now + 1 + k * 50,
                    seq: m.seq,
                    to,
                    iface,
                    from: 9,
                    data: p.clone(),
                });
            }
        }
    }
    m.run_for(2_000);
    let pkts = m.seq - sent_before - 20_000 * 9;
    let ann = m.segs.iter().map(|s| s.announces).sum::<u64>() - before;
    let ok = try_connect(&mut m, 2, 8, 5_000).map(|_| ());
    eprintln!(
        "STRESS M9a path-request flood: 20 000 requests (1 s) → {pkts} packets sent by the mesh ({ann} announces); legit connect during/after → {ok:?}"
    );
    assert!(ok.is_ok());
}

#[test]
fn m9b_mutated_replay_during_transfer() {
    // Capture real traffic, then replay mutated copies (bit flips, truncations, label
    // overwrites, splices) into every node while a transfer runs. Must not panic, and the
    // transfer must finish.
    let mut m = line_mesh(4, 51, |_| {});
    let (sa, sb) = try_connect(&mut m, 0, 3, 10_000).unwrap();
    let st = m.nodes[0].open_stream(sa).unwrap();
    m.nodes[0].stream_write(sa, st, &[9u8; 30_000]).unwrap();
    m.announce_all();
    let _ = m.nodes[0].request_path(Instant(m.now), &m.addrs[3]);
    let caps = capture(&mut m, 2_000);
    let mut r = XorShift(5);
    let mut injected = 0u64;
    let (sa2, sb2) = try_connect(&mut m, 0, 3, 10_000).unwrap();
    // Inject between steps.
    let base_seq = m.seq;
    for k in 0..50_000u64 {
        let mut p = caps[(r.next() % caps.len() as u64) as usize].clone();
        match r.next() % 6 {
            0 => {
                let i = (r.next() % p.len() as u64) as usize;
                p[i] ^= 1 << (r.next() % 8);
            }
            1 => p.truncate((r.next() % p.len() as u64) as usize),
            2 => {
                for b in p.iter_mut().skip(1).take(4) {
                    *b = r.next() as u8;
                }
            }
            3 => {
                let o = &caps[(r.next() % caps.len() as u64) as usize];
                let cut = (r.next() % p.len().min(o.len()) as u64) as usize;
                p = [&p[..cut], &o[cut..]].concat();
            }
            4 => p.extend((0..r.next() % 64).map(|_| r.next() as u8)),
            _ => {
                let i = (r.next() % p.len() as u64) as usize;
                p[i] = [0, 0xff, 0x7f, 0x80][(r.next() % 4) as usize];
            }
        }
        let to = (r.next() % 4) as usize;
        let seg = m.seg_of[to][(r.next() % m.seg_of[to].len() as u64) as usize];
        let iface = m.segs[seg].members.iter().find(|x| x.0 == to).unwrap().1;
        let from = m.segs[seg].members.iter().find(|x| x.0 != to).unwrap().0;
        m.seq += 1;
        m.heap.push(Pkt {
            at: m.now + k * 20,
            seq: m.seq,
            to,
            iface,
            from,
            data: p,
        });
        injected += 1;
    }
    let _ = base_seq;
    let o = xfer(&mut m, (0, sa2), (3, sb2), 8 << 20, 120_000);
    let stats: Vec<_> = (0..4).map(|i| m.nodes[i].stats()).collect();
    eprintln!(
        "STRESS M9b mutated replay: {} captured, {injected} injected over 1 s; transfer {o:?}; first session alive: {}; stats {:?}",
        caps.len(),
        m.nodes[0].session_info(sa).is_some(),
        stats
    );
    assert!(matches!(o, Outcome::Done(_)), "{o:?}");
    let _ = sb;
}

// ---------------------------------------------------------------- M10: MTU mismatch

/// A link too small for a handshake (milestone 3.5 §7, L5): the relay before it refuses with
/// `TooBig` at once (it used to time out after 5 drops for size), and an endpoint whose own
/// link is too small fails `connect` itself.
#[test]
fn small_mtu_fails_fast() {
    let mut m = Mesh::new(3, 61, &[]);
    m.join(&[0, 1], link(1, 1_000_000_000), 1);
    let mut p = link(100, 1_000_000);
    // Fits a v2 announce (151 B with "hi"), still too small for a handshake (~154 B).
    p.mtu = 152;
    m.radio(&[1, 2], p, 5, &[(1, 2)], 152);
    m.announce_all();
    m.run_for(10_000);
    let start = m.now;
    let e = try_connect(&mut m, 0, 2, 30_000).unwrap_err();
    assert!(e.contains("PathRefused(TooBig)"), "{e}");
    assert!(m.now - start < 1_000_000, "took {} µs", m.now - start);
    // From the radio side the first hop is the small link.
    let addr = m.addrs[0];
    let r = m.nodes[2].connect(Instant(m.now), &addr);
    assert_eq!(r.err(), Some(kin_net::node::Error::PathMtuTooSmall));
}

#[test]
fn m10_mtu_steps() {
    // LAN (MTU 1500 packets) → relay → radio with a 200 / 300 / 500 byte MTU → endpoint.
    let mut out = Vec::new();
    for mtu in [150usize, 200, 300, 500] {
        let mut m = Mesh::new(3, 61, &[]);
        m.join(&[0, 1], link(1, 1_000_000_000), 1);
        let mut p = link(100, 1_000_000);
        p.mtu = mtu as u16;
        let r = m.radio(&[1, 2], p, 5, &[(1, 2)], mtu);
        m.announce_all();
        m.run_for(10_000);
        let res = match try_connect(&mut m, 0, 2, 30_000) {
            Ok((sa, sb)) => format!("{:?}", xfer(&mut m, (0, sa), (2, sb), 64 << 10, 120_000)),
            Err(e) => format!("connect {e}"),
        };
        out.push(format!(
            "mtu {mtu}: {res} (mtu drops {})",
            m.segs[r].mtu_drops
        ));
    }
    eprintln!("STRESS M10 MTU steps: {out:#?}");
}

// ---------------------------------------------------------------- M11: many streams, messages

#[test]
fn m11_many_streams_and_messages() {
    let mut m = line_mesh(2, 71, |s| s.loss_ppm = 20_000);
    let (sa, sb) = try_connect(&mut m, 0, 1, 10_000).unwrap();
    let total = 3000u64;
    let mut opened = 0u64;
    let mut open_err = None;
    let mut fins = 0u64;
    let mut bytes = 0u64;
    let mut msgs = 0u64;
    let mut msg_sent = 0u64;
    let mut buf = vec![0u8; 65536];
    let mut pending: Vec<u64> = Vec::new();
    let end = m.now + 300_000_000;
    let mut seen = std::collections::HashSet::new();
    let mut draining = Vec::new();
    m.flush();
    while m.now < end && (fins < opened || opened < total) {
        while opened < total {
            match m.nodes[0].open_stream(sa) {
                Ok(st) => {
                    opened += 1;
                    pending.push(st);
                    let _ = m.nodes[0].set_stream_urgency(
                        sa,
                        st,
                        (opened % 8) as u8,
                        opened.is_multiple_of(3),
                    );
                }
                Err(e) => {
                    open_err = Some(format!("{e:?}"));
                    break;
                }
            }
        }
        pending.retain(|&st| {
            let data = vec![(st & 0xff) as u8; 500 + (st as usize * 37) % 3000];
            let wrote = m.nodes[0]
                .stream_write(sa, st, &data)
                .is_ok_and(|w| w == data.len());
            let finished = wrote && m.nodes[0].stream_finish(sa, st).is_ok();
            if finished {
                draining.push(st);
            }
            wrote && !finished
        });
        // Like a real application, read the peer's (empty) answer to the end: the slot is
        // freed only once its FIN has been read.
        draining.retain(|&st| {
            m.nodes[0]
                .stream_read(sa, st, &mut buf)
                .is_ok_and(|r| !r.fin)
        });
        if msg_sent < 500
            && m.nodes[0]
                .send_message(sa, &[3u8; 1800], Default::default())
                .is_ok()
        {
            msg_sent += 1;
        }
        for e in std::mem::take(&mut m.events[1]) {
            match e {
                Event::StreamOpened(_, st) => {
                    seen.insert(st);
                }
                Event::Message { stream, .. } => {
                    if m.nodes[1].read_message(sb, stream, &mut buf).is_ok() {
                        msgs += 1;
                    }
                }
                Event::SessionClosed(_, r) => panic!("closed {r:?}"),
                _ => {}
            }
        }
        let ids: Vec<u64> = seen.iter().copied().collect();
        for st in ids {
            loop {
                match m.nodes[1].stream_read(sb, st, &mut buf) {
                    Ok(r) => {
                        bytes += r.len as u64;
                        if r.fin {
                            fins += 1;
                            seen.remove(&st);
                            let _ = m.nodes[1].stream_finish(sb, st);
                            break;
                        }
                        if r.len == 0 {
                            break;
                        }
                    }
                    Err(_) => {
                        seen.remove(&st);
                        break;
                    }
                }
            }
        }
        m.step();
    }
    eprintln!(
        "STRESS M11 many streams: opened {opened}/{total} (last error {open_err:?}), {fins} FINs read, {bytes} B, messages {msgs}/{msg_sent} at {} s",
        m.now / 1_000_000
    );
    assert_eq!(fins, opened);
}

// ---------------------------------------------------------------- M12: long uptime

#[test]
fn m12_one_day_uptime() {
    // A line of 4 for 24 simulated hours: announces every 10 min, a short session every
    // 30 min, a node restart every 3 h. Tables must stay bounded and sessions keep working.
    let mut m = line_mesh(4, 81, |_| {});
    let mut fails = Vec::new();
    let mut r = XorShift(3);
    for half_hour in 0..48u64 {
        for _ in 0..3 {
            m.announce_all();
            m.run_for(600_000);
        }
        if half_hour % 6 == 5 {
            let k = (r.next() % 4) as usize;
            m.restart(k);
            m.announce(k);
            m.run_for(5_000);
        }
        let a = (r.next() % 4) as usize;
        let b = (a + 1 + (r.next() % 3) as usize) % 4;
        if std::env::var("M12_DEBUG").is_ok() {
            let routes: Vec<Vec<Option<(u8, u64, usize)>>> = (0..4)
                .map(|i| {
                    (0..4)
                        .map(|j| if i == j { None } else { m.route(i, j) })
                        .collect()
                })
                .collect();
            eprintln!("t={} min {a}->{b}: routes {routes:?}", m.now / 60_000_000);
        }
        match connect_retry(&mut m, a, b, 30_000) {
            Ok((sa, sb)) => {
                let o = xfer(&mut m, (a, sa), (b, sb), 256 << 10, 60_000);
                if !matches!(o, Outcome::Done(_)) {
                    fails.push(format!("h{}: {a}→{b} {o:?}", half_hour / 2));
                }
                let _ = m.nodes[a].close(sa);
            }
            Err(e) => {
                if std::env::var("M12_DEBUG").is_ok() {
                    for i in 0..4 {
                        eprintln!(
                            "  node {i}: {:?} labels {} relayed {:?}",
                            m.nodes[i].stats(),
                            m.nodes[i].relay_labels(),
                            m.nodes[i].relayed(Instant(m.now)).count()
                        );
                    }
                    eprintln!("  events at {a}: {:?}", m.events[a]);
                    eprintln!("  events at {b}: {:?}", m.events[b]);
                }
                fails.push(format!("h{}: {a}→{b} connect {e}", half_hour / 2))
            }
        }
    }
    let ann: Vec<usize> = (0..4).map(|i| m.nodes[i].announces().count()).collect();
    let sess: Vec<u64> = (0..4).map(|i| m.nodes[i].stats().packets_dropped).collect();
    let labels: Vec<usize> = (0..4).map(|i| m.nodes[i].relay_labels()).collect();
    eprintln!(
        "STRESS M12 24 h uptime: path entries {ann:?}, packets dropped {sess:?}, labels {labels:?}; failures {fails:?}"
    );
    assert!(fails.is_empty());
}

/// M12's failure alone: the relay next to the destination restarts (empty tables, no
/// announce yet), then the far end connects through it. Fast: a regular test since
/// milestone 3.5 step 2 (B2: the refusal fails the route, the relay asks the network).
#[test]
fn m12b_connect_through_restarted_relay() {
    let mut m = line_mesh(4, 81, |_| {});
    m.restart(1);
    m.run_for(5_000);
    let t0 = m.now;
    let sa = m.nodes[3].connect(Instant(m.now), &m.addrs[0]).unwrap();
    let mut log = Vec::new();
    let mut up = false;
    m.run_until(120_000, |m| {
        for e in std::mem::take(&mut m.events[3]) {
            if matches!(e, Event::SessionUp(_) | Event::SessionClosed(..)) {
                log.push(format!("{} ms {e:?}", (m.now - t0) / 1000));
            }
            up |= matches!(e, Event::SessionUp(s) if s == sa);
            if matches!(e, Event::SessionClosed(s, _) if s == sa) {
                return true;
            }
        }
        up
    });
    let t1 = m.now;
    let again =
        connect_retry(&mut m, 3, 0, 30_000).map(|_| format!("ok after {} ms", (m.now - t1) / 1000));
    log.push(format!("retry: {again:?}"));
    let info = m.nodes[3].session_info(sa).map(|i| format!("{i:?}"));
    eprintln!(
        "STRESS M12b connect through a restarted relay: {log:?} at {} ms; relay 1 refused {}, labels at 2: {}; info {info:?}",
        (m.now - t0) / 1000,
        m.nodes[1].stats().relay_refused,
        m.nodes[2].relay_labels()
    );
    assert!(again.is_ok());
    // One path request round trip after the refusal (the harness waits 500 ms for it).
    assert!(m.now - t1 < 2_000_000, "{log:?}");
}

// ---------------------------------------------------------------- M13: relay flapping

#[test]
#[ignore = "stress"]
fn m13_relay_flapping() {
    // The only relay on a line of 3 crashes for 1 s every 5 s; the client reconnects whenever
    // its session closes with a reconnectable reason and keeps sending 4 MB per session.
    let mut m = line_mesh(3, 91, |_| {});
    let mut sessions = 0;
    let mut done = 0;
    let mut outcomes: std::collections::BTreeMap<String, u64> = Default::default();
    let start = m.now;
    let mut next_flap = m.now + 5_000_000;
    while m.now < start + 300_000_000 {
        if m.now >= next_flap {
            m.down[1] = true;
            m.run_for(1_000);
            m.restart(1);
            next_flap = m.now + 5_000_000;
        }
        match connect_retry(&mut m, 0, 2, 5_000) {
            Ok((sa, sb)) => {
                sessions += 1;
                let lim = (next_flap.saturating_sub(m.now) / 1000).max(1);
                match xfer(&mut m, (0, sa), (2, sb), 4 << 20, lim + 4_000) {
                    Outcome::Done(_) => done += 1,
                    o => {
                        *outcomes
                            .entry(format!("{:?}", std::mem::discriminant(&o)))
                            .or_default() += 1
                    }
                }
                let _ = m.nodes[0].close(sa);
                m.events[2].clear();
            }
            Err(e) => *outcomes.entry(e).or_default() += 1,
        }
        if m.now >= next_flap {
            continue;
        }
    }
    eprintln!(
        "STRESS M13 relay flapping 300 s: {sessions} sessions, {done} transfers done, other {outcomes:?}"
    );
}
