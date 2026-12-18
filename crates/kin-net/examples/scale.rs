//! Prints the milestone 5 step 0 baseline table: a flat network at the given sizes
//! (default 1000 2000 5000). `cargo run --release -p retirust --features relay --example scale
//! -- [nodes…]`. Env: `SEED`, `WARM` (warm-up announce periods, default 2), `TRIALS` (30).

#![allow(dead_code, unused_imports)]

include!("../tests/common/mesh_sim.rs");
include!("../tests/common/scale_sim.rs");

fn main() {
    let sizes: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let sizes = if sizes.is_empty() {
        vec![1000, 2000, 5000]
    } else {
        sizes
    };
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    println!(
        "flat network baseline (docs/milestone-5.md §1); per-node figures are per hour, from one measured 5-minute period"
    );
    print_baseline_header();
    for n in sizes {
        let b = flat_baseline(
            n,
            env("SEED", 42),
            env("WARM", 2),
            env("TRIALS", 30) as usize,
            true,
        );
        print_baseline(&b);
        println!(
            "  n={} StdNode={} B, deliveries={}, real verifications={}",
            b.n, b.node_size, b.deliveries, b.real_verifications
        );
    }
}
