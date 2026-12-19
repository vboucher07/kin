//! Seal rate of one core for packet-sized buffers: `cargo run --release -p kin-crypto
//! --example aead_rate`. A ceiling for one transfer's crypto.
use kin_crypto::{
    aead,
    aes_gcm::{Aes256Gcm, OpenIntoPacket, OpenPacket, SealPacket},
};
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
        // Open into (no pre-copy):
        let t3b = Instant::now();
        for _ in 0..n {
            aes.open_into(&nonce, &[0u8; 16], &ct, &mut buf, &tag)
                .unwrap();
        }
        let s3b = t3b.elapsed().as_secs_f64();

        // Batch of 32 packets:
        const B: usize = 32;
        let batches = (n / B as u64).max(1);
        let mut bbufs: Vec<Vec<u8>> = (0..B).map(|_| vec![0u8; len]).collect();
        let aad = [0u8; 16];
        let tb_seal = Instant::now();
        for b in 0..batches {
            let mut pkts: Vec<SealPacket<'_>> = bbufs
                .iter_mut()
                .enumerate()
                .map(|(j, m)| {
                    let mut nn = [0u8; 12];
                    nn[4..].copy_from_slice(&(b * B as u64 + j as u64).to_le_bytes());
                    SealPacket {
                        nonce: nn,
                        aad: &aad,
                        buf: m.as_mut_slice(),
                        tag: [0u8; 16],
                    }
                })
                .collect();
            aes.seal_batch(&mut pkts);
            std::hint::black_box(&pkts);
        }
        let sb_seal = tb_seal.elapsed().as_secs_f64();

        // Open batch (in-place, incl. copy) and open_into_batch (no pre-copy):
        let bcts: Vec<Vec<u8>> = (0..B).map(|_| ct.clone()).collect();
        let tb_open = Instant::now();
        for _ in 0..batches {
            for (dst, src) in bbufs.iter_mut().zip(&bcts) {
                dst.copy_from_slice(src);
            }
            let mut pkts: Vec<OpenPacket<'_>> = bbufs
                .iter_mut()
                .map(|m| OpenPacket {
                    nonce,
                    aad: &aad,
                    buf: m.as_mut_slice(),
                    tag,
                    ok: false,
                })
                .collect();
            aes.open_batch(&mut pkts);
            debug_assert!(pkts.iter().all(|p| p.ok));
        }
        let sb_open = tb_open.elapsed().as_secs_f64();

        let tb_open_into = Instant::now();
        for _ in 0..batches {
            let mut pkts: Vec<OpenIntoPacket<'_>> = bcts
                .iter()
                .zip(bbufs.iter_mut())
                .map(|(c, m)| OpenIntoPacket {
                    nonce,
                    aad: &aad,
                    ct: c.as_slice(),
                    pt_out: m.as_mut_slice(),
                    tag,
                    ok: false,
                })
                .collect();
            aes.open_into_batch(&mut pkts);
            debug_assert!(pkts.iter().all(|p| p.ok));
        }
        let sb_open_into = tb_open_into.elapsed().as_secs_f64();
        let bn = (batches * B as u64) as f64;

        println!(
            "{len:>5} B  AES-256-GCM ({}) single: seal {:>5.0} MB/s ({:>4.0} ns), open {:>4.0} ns (copy), open_into {:>4.0} ns | batch32: seal {:>5.0} MB/s ({:>4.0} ns), open {:>4.0} ns (copy), open_into {:>4.0} ns | ChaCha20 {:>5.0} MB/s",
            aes.backend_name(),
            (n as f64 * len as f64) / s / 1e6,
            s / n as f64 * 1e9,
            s3 / n as f64 * 1e9,
            s3b / n as f64 * 1e9,
            (bn * len as f64) / sb_seal / 1e6,
            sb_seal / bn * 1e9,
            sb_open / bn * 1e9,
            sb_open_into / bn * 1e9,
            (n as f64 * len as f64) / s2 / 1e6,
        );
    }
}
