//! Seal rate of one core for packet-sized buffers: `cargo run --release -p kin-crypto
//! --example aead_rate`. A ceiling for one transfer's crypto (docs/milestone-5.5.md §3.1).
use kin_crypto::{aead, aes_gcm::Aes256Gcm};
use std::time::Instant;

fn main() {
    let key = [7u8; 32];
    let aes = Aes256Gcm::new(&key);
    for len in [1200usize, 1400, 8900] {
        let mut buf = vec![0u8; len];
        let n = (2_000_000_000 / len) as u64;
        let t = Instant::now();
        for i in 0..n {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&i.to_le_bytes());
            std::hint::black_box(aes.seal_in_place(&nonce, &[0u8; 16], &mut buf));
        }
        let s = t.elapsed().as_secs_f64();
        let t2 = Instant::now();
        for i in 0..n / 4 {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&i.to_le_bytes());
            std::hint::black_box(aead::seal_in_place(&key, &nonce, &[0u8; 16], &mut buf));
        }
        let s2 = t2.elapsed().as_secs_f64() * 4.0;
        // Open: seal once, then open copies of it.
        let mut ct = vec![0u8; len];
        let nonce = [9u8; 12];
        let tag = aes.seal_in_place(&nonce, &[0u8; 16], &mut ct);
        let t3 = Instant::now();
        for _ in 0..n {
            buf.copy_from_slice(&ct);
            aes.open_in_place(&nonce, &[0u8; 16], &mut buf, &tag)
                .unwrap();
        }
        let s3 = t3.elapsed().as_secs_f64();
        println!(
            "{len:>5} B  AES-256-GCM ({}) seal {:>6.0} MB/s {:>5.0} ns/pkt, open {:>5.0} ns/pkt (incl. copy)   ChaCha20-Poly1305 {:>5.0} MB/s {:>5.0} ns/pkt",
            aes.backend_name(),
            (n as f64 * len as f64) / s / 1e6,
            s / n as f64 * 1e9,
            s3 / n as f64 * 1e9,
            (n as f64 * len as f64) / s2 / 1e6,
            s2 / n as f64 * 1e9
        );
    }
}
