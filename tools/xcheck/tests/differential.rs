//! Randomized differential tests across every primitive in `kin-crypto` against
//! formally verified (`libcrux`) and independent reference (`aes-gcm`, `hbs-lms`) crates.

use kin_xcheck::{check_aes_gcm, check_hashes, check_lms, check_ml_dsa, check_ml_kem};

/// Simple deterministic PRNG so `cargo test` is 100% reproducible.
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn differential_aes_gcm() {
    let mut rng = Rng(0xAE52_5600_1234_5678);
    let mut buf = vec![0u8; 4200];
    for i in 0..500usize {
        let len = 47 + ((i * 37) % 4100);
        rng.fill(&mut buf[..len]);
        check_aes_gcm(&buf[..len]);
    }
}

#[test]
fn differential_sha3_and_sha2() {
    let mut rng = Rng(0x5A30_2560_8765_4321);
    let mut buf = vec![0u8; 2048];
    for i in 0..500usize {
        let len = 3 + ((i * 29) % 1024);
        rng.fill(&mut buf[..len]);
        check_hashes(&buf[..len]);
    }
}

#[test]
fn differential_ml_kem_768() {
    let mut rng = Rng(0x7680_FE03_CAFE_BABE);
    let mut buf = [0u8; 128];
    for _ in 0..100 {
        rng.fill(&mut buf);
        check_ml_kem(&buf);
    }
}

#[test]
fn differential_ml_dsa_44_and_65() {
    let mut rng = Rng(0x4465_FE04_DEAD_BEEF);
    let mut buf = [0u8; 320];
    for i in 0..40usize {
        rng.fill(&mut buf);
        // Explicitly exercise all 4 combinations: (44/65) × (det/hedged).
        buf[0] = (i as u8) & 3;
        check_ml_dsa(&buf[..96 + (i % 180)]);
    }
}

#[test]
fn differential_lms_hss() {
    let mut rng = Rng(0x8554_0208_1357_2468);
    let mut buf = [0u8; 200];
    for i in 0..16usize {
        rng.fill(&mut buf);
        buf[0] = (i as u8) & 3; // W4/W8 × both directions
        check_lms(&buf[..81 + (i * 7 % 100)]);
    }
}
