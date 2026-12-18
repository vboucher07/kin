//! Dev-only memoized Ed25519 verification (feature `verify-memo`, docs/milestone-5.md §6).
//!
//! A process-wide cache `(public key, BLAKE2s(message ‖ signature)) → result`. The signature is
//! part of the hash so a forged signature on a message that was verified before is still
//! checked for real. The simulator uses it so that an announce relayed through thousands of
//! nodes costs one verification, not thousands. [`calls`] counts every call on the current
//! thread (cache hits included), so a single-threaded simulator can attribute checks to nodes.

use crate::blake2s::Blake2s;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

type Key = ([u8; 32], [u8; 32]);

/// Entries kept before the cache is emptied (~100 B each).
const MAX_ENTRIES: usize = 8_000_000;

static CACHE: Mutex<Option<HashMap<Key, bool>>> = Mutex::new(None);
static MISSES: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static CALLS: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn verify(
    public_key: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
    real: fn(&[u8; 32], &[u8], &[u8; 64]) -> bool,
) -> bool {
    CALLS.with(|c| c.set(c.get() + 1));
    let mut h = Blake2s::new(32);
    h.update(msg);
    h.update(sig);
    let mut digest = [0u8; 32];
    h.finalize(&mut digest);
    let key = (*public_key, digest);
    if let Some(&r) = CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .get(&key)
    {
        return r;
    }
    let r = real(public_key, msg, sig);
    MISSES.fetch_add(1, Ordering::Relaxed);
    let mut g = CACHE.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= MAX_ENTRIES {
        m.clear();
    }
    m.insert(key, r);
    r
}

/// Verifications requested on this thread so far (hits and misses).
pub fn calls() -> u64 {
    CALLS.with(Cell::get)
}

/// Real (uncached) verifications done, process-wide.
pub fn misses() -> u64 {
    MISSES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use crate::ed25519::{SigningKey, verify};

    #[test]
    fn memo_agrees_and_counts() {
        let k = SigningKey::from_seed(&[9; 32]);
        let sig = k.sign(b"memo");
        let pk = k.public_key();
        let c0 = super::calls();
        assert!(verify(&pk, b"memo", &sig));
        assert!(verify(&pk, b"memo", &sig));
        assert!(!verify(&pk, b"memp", &sig));
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!verify(&pk, b"memo", &bad));
        assert!(!verify(&pk, b"memo", &bad));
        assert_eq!(super::calls() - c0, 5);
    }
}
