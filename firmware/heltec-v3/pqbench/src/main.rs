//! Times, on the ESP32-S3, what a node would spend on post-quantum records and announce chains
//! (docs/milestone-5.5.md §2.7): checking a pq-dest (`pqrec::verify_dest`: Ed25519 + ML-DSA-65),
//! its parts, and hash-chain steps. `pq-dest.bin` is a real record, made on the desktop from a
//! fixed seed. Prints over the USB serial port, then repeats every 10 s.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use esp_hal::time::Instant;
use esp_println::println;
use kin_net::pqrec::{self, DEST_DOMAIN};
use kin_crypto::hash_chain;
use kin_crypto::ml_dsa::dsa65::VerifyingKey;

esp_bootloader_esp_idf::esp_app_desc!();

static RECORD: &[u8] = include_bytes!("../pq-dest.bin");
const NOW: u64 = 1_800_000_000; // inside the record's validity
const RUNS: u32 = 5;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("panic: {info}");
    loop {}
}

/// Average microseconds of `f` over `n` runs.
fn time<F: FnMut() -> bool>(n: u32, mut f: F) -> (u64, bool) {
    let mut ok = true;
    let t = Instant::now();
    for _ in 0..n {
        ok &= f();
    }
    (t.elapsed().as_micros() / n as u64, ok)
}

#[esp_hal::main]
fn main() -> ! {
    let _p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    esp_alloc::heap_allocator!(size: 96 * 1024);

    let d = pqrec::parse_dest(RECORD).expect("a pq-dest");
    let key = d.address().0;
    let mut m = Vec::with_capacity(DEST_DOMAIN.len() + d.signed.len());
    m.extend_from_slice(DEST_DOMAIN);
    m.extend_from_slice(d.signed);
    let ctx = [9u8; hash_chain::CTX_LEN];
    let top = [3u8; hash_chain::VALUE_LEN];
    let v0 = hash_chain::walk(&ctx, 1000, &top, 0);
    let v1 = hash_chain::walk(&ctx, 1000, &top, 1);

    loop {
        println!("pqbench: {} B pq-dest, {RUNS} runs each", RECORD.len());
        let (us, ok) = time(RUNS, || pqrec::parse_dest(RECORD).is_ok());
        println!("  parse_dest          {us:>8} us  ok={ok}");
        let (us, ok) = time(RUNS, || d.public_key.verify(&m, d.ed_sig));
        println!("  Ed25519 verify      {us:>8} us  ok={ok}");
        let (us, ok) = time(RUNS, || {
            VerifyingKey::from_bytes(*d.vk).verify(&m, DEST_DOMAIN, d.dsa_sig).is_ok()
        });
        println!("  ML-DSA-65 verify    {us:>8} us  ok={ok}");
        let (us, ok) = time(RUNS, || pqrec::verify_dest(&key, RECORD, NOW).is_some());
        println!("  verify_dest (all)   {us:>8} us  ok={ok}");
        let (us, ok) = time(RUNS * 20, || hash_chain::verify(&ctx, 0, &v0, 1, &v1));
        println!("  chain, one slot     {us:>8} us  ok={ok}");
        let (us, ok) = time(1, || hash_chain::verify(&ctx, 0, &v0, 1000, &top));
        println!("  chain, 1000 slots   {us:>8} us  ok={ok}");
        let t = Instant::now();
        while t.elapsed().as_millis() < 10_000 {}
    }
}
