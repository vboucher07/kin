//! Hop recovery experiment (docs/milestone-5.5.md §5.2): end-to-end throughput across a line
//! of lossy radio hops, as a share of one hop's capacity (rate × (1 − loss)).
//!
//! `cargo test --release -p retirust --features relay,dht,alloc --test hop_exp -- --ignored
//! --nocapture` (hop recovery off); `ARQ=1` turns it on, `LORA=1` runs only the 20 kbit/s
//! rows, `V=1` prints each run's loss and hop counters. Takes ~1 min.
#![allow(dead_code, unused_imports)]
include!("common/mesh_sim.rs");

/// A line 0 - 1 - … - hops, every hop `rate`/`delay_ms`/`loss_ppm`; efficiency against one hop's rate × (1 - loss).
fn run(
    arq: bool,
    hops: usize,
    rate: u64,
    delay_ms: u64,
    loss_ppm: u64,
    len: u64,
    seed: u64,
) -> f64 {
    let mut m = Mesh::new(hops + 1, seed, &[]);
    let mut segs = Vec::new();
    for i in 0..hops {
        let mut p = link(1, rate);
        p.relay_share = 100;
        p.arq = arq;
        segs.push(m.join(&[i, i + 1], p, delay_ms));
    }
    m.announce_all();
    m.run_for(8_000);
    for &s in &segs {
        m.segs[s].loss_ppm = loss_ppm;
    }
    let (sa, sb) = m.connect(0, hops, 0);
    let t0 = m.now;
    m.transfer(0, sa, hops, sb, len);
    let secs = (m.now - t0) as f64 / 1e6;
    if std::env::var("V").is_ok() {
        let st = m.nodes[0].session_stats(sa).unwrap();
        eprintln!(
            "  seed {seed}: {:.2}s lost {} spurious {} ptos {} srtt {} ms sent {} | arq {:?}",
            secs,
            st.packets_lost,
            st.spurious_losses,
            st.ptos,
            st.srtt_us / 1000,
            st.packets_sent,
            (0..=hops)
                .map(|i| m.nodes[i].arq_stats())
                .map(|a| (a.frames, a.resent, a.given_up, a.duplicates, a.acks))
                .collect::<Vec<_>>()
        );
    }
    len as f64 / secs / (rate as f64 / 8.0 * (1.0 - loss_ppm as f64 / 1e6))
}

#[test]
#[ignore = "experiment"]
fn hop_exp() {
    let arq = std::env::var("ARQ").is_ok();
    for (hops, rate, delay, len, loss) in [
        (1usize, 1_000_000u64, 20u64, 1_000_000u64, 20_000u64),
        (1, 1_000_000, 20, 1_000_000, 100_000),
        (1, 1_000_000, 20, 1_000_000, 200_000),
        (3, 1_000_000, 20, 1_000_000, 0),
        (3, 1_000_000, 20, 1_000_000, 50_000),
        (3, 1_000_000, 20, 1_000_000, 100_000),
        (3, 1_000_000, 20, 1_000_000, 200_000),
        (1, 20_000, 200, 60_000, 200_000),
        (2, 20_000, 200, 60_000, 100_000),
    ] {
        if std::env::var("LORA").is_ok() && rate != 20_000 {
            continue;
        }
        let mut v: Vec<f64> = [1, 2, 4, 6, 8]
            .iter()
            .map(|&seed| run(arq, hops, rate, delay, loss, len, seed))
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        eprintln!(
            "EXP {rate} bit/s {hops} hops loss {}% each: efficiency median {:.2} min {:.2} max {:.2}",
            loss / 10_000,
            v[2],
            v[0],
            v[4]
        );
    }
}
