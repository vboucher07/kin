//! Slow-link experiment (docs/milestone-5.5.md §6): a line of `HOPS` (default 1) links of `BPS`
//! bit/s (default 40, 255-byte frames). Prints when routes and the session come up, how many
//! of ten 1-byte readings (one a minute) arrive, and the bytes on the wire in an idle hour.
//!
//! `BPS=40 HOPS=2 cargo test --release -p retirust --features relay,dht,alloc --test slow_exp
//! -- --ignored --nocapture`
#![allow(dead_code, unused_imports)]
include!("common/mesh_sim.rs");

#[test]
#[ignore = "experiment"]
fn slow_exp() {
    let bps: u64 = std::env::var("BPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    let hops: usize = std::env::var("HOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut m = Mesh::new(hops + 1, 1, &[]);
    m.capture = true;
    let mut p = link(1, bps);
    p.mtu = 255;
    p.relay_share = 100;
    let mut s = 0;
    for i in 0..hops {
        s = m.join(&[i, i + 1], p, 50);
        m.segs[s].mtu = Some(255);
    }
    let last = hops;
    m.announce_all();
    let t0 = m.now;
    // Wait until 0 has 1's announce.
    let addr = m.addrs[last];
    for _ in 0..60 {
        if m.route(0, last).is_some() {
            break;
        }
        m.run_for(10_000);
    }
    let sg = &m.segs[s];
    eprintln!(
        "seg: announces {} queue_drops {} mtu_drops {} lost {} captured {:?}",
        sg.announces,
        sg.queue_drops,
        sg.mtu_drops,
        sg.lost,
        m.captured
            .iter()
            .map(|c| (c.0, c.3.len(), c.3[0]))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "route after {:.0} s, {} B on the wire",
        (m.now - t0) as f64 / 1e6,
        m.captured.iter().map(|c| c.3.len()).sum::<usize>()
    );
    let t1 = m.now;
    let sa = m.nodes[0]
        .connect_min_rate(Instant(m.now), &addr, 0)
        .unwrap();
    let mut up = None;
    let mut closed = None;
    m.run_until(3_600_000, |m| {
        up = up.or_else(|| m.take_up(0));
        let _ = m.take_up(last);
        closed = m.closed(0);
        up.is_some() || closed.is_some()
    });
    eprintln!(
        "connect: {:?} {:?} after {:.0} s",
        up,
        closed,
        (m.now - t1) as f64 / 1e6
    );
    if up.is_none() {
        return;
    }
    // A 1-byte reading every minute for 10 minutes.
    let mut got = 0;
    let mut buf = [0u8; 64];
    for k in 0..10u8 {
        m.nodes[0].send_datagram(sa, &[k]).unwrap();
        m.flush();
        let end = m.now + 60_000_000;
        while m.now < end {
            m.run_for(1_000);
            for e in std::mem::take(&mut m.events[last]) {
                if let Event::Datagram(id) = e {
                    while let Some(n) = m.nodes[last].recv_datagram(id, &mut buf) {
                        let _ = n;
                        got += 1;
                    }
                }
            }
        }
    }
    eprintln!("readings delivered: {got}/10");
    // Idle: an hour with nothing to send.
    let b0: usize = m.captured.iter().map(|c| c.3.len()).sum();
    m.run_for(3_600_000);
    let b1: usize = m.captured.iter().map(|c| c.3.len()).sum();
    eprintln!(
        "idle: {} B in 1 h = {:.3} bit/s; session still up: {}",
        b1 - b0,
        (b1 - b0) as f64 * 8.0 / 3600.0,
        m.closed(0).is_none()
    );
}
