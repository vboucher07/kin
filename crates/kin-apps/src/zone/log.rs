//! The transparency log of a zone: an append-only Merkle tree of the
//! grants a registry signed, in the shape of RFC 9162 (Certificate Transparency 2.0) with
//! BLAKE2s-256: leaf = H(0x00 ‖ grant bytes), node = H(0x01 ‖ left ‖ right). The registry signs
//! the tree head (size, root, time); a grant comes with its inclusion proof against a signed
//! head, and a newer head with a consistency proof against an older one, so a log that rewrote
//! or forked its history is caught.

use kin_crypto::blake2s::Blake2s;
use kin_crypto::ed25519::{self, SigningKey};

use crate::web::proto::{Out, ProtoError, fields, hash_value, int_value};

/// Digest of a log leaf or internal tree node.
pub type Hash = [u8; 32];

const HEAD_TAG: &[u8] = b"kin.zone.head\0";

fn h(parts: &[&[u8]]) -> Hash {
    let mut s = Blake2s::new(32);
    for p in parts {
        s.update(p);
    }
    let mut o = [0; 32];
    s.finalize(&mut o);
    o
}

/// The leaf hash of an entry (a grant's signed bytes).
pub fn leaf_hash(entry: &[u8]) -> Hash {
    h(&[&[0], entry])
}

fn node(l: &Hash, r: &Hash) -> Hash {
    h(&[&[1], l, r])
}

/// The largest power of two strictly below `n` (`n` ≥ 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// The root of a tree of leaf hashes (the empty tree's root is H()).
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => h(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// The inclusion proof of leaf `index` in the tree of `leaves` (RFC 9162 §2.1.3.1).
pub fn inclusion_proof(leaves: &[Hash], index: usize) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if index < k {
        let mut p = inclusion_proof(&leaves[..k], index);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaves[k..], index - k);
        p.push(root(&leaves[..k]));
        p
    }
}

/// Checks an inclusion proof (RFC 9162 §2.1.3.2).
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == root
}

/// The consistency proof between the first `m` leaves and all of `leaves` (RFC 9162 §2.1.4.1).
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    fn sub(leaves: &[Hash], m: usize, complete: bool) -> Vec<Hash> {
        let n = leaves.len();
        if m == n {
            return if complete {
                Vec::new()
            } else {
                vec![root(leaves)]
            };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(&leaves[..k], m, complete);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = sub(&leaves[k..], m - k, false);
            p.push(root(&leaves[..k]));
            p
        }
    }
    if m == 0 || m >= leaves.len() {
        return Vec::new();
    }
    sub(leaves, m, true)
}

/// Checks that the tree of size `m` with root `old` is a prefix of the tree of size `n` with root
/// `new` (RFC 9162 §2.1.4.2).
pub fn verify_consistency(m: u64, n: u64, old: &Hash, new: &Hash, proof: &[Hash]) -> bool {
    if m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old == new;
    }
    if m == 0 {
        return proof.is_empty();
    }
    let mut proof: Vec<Hash> = proof.to_vec();
    if m.is_power_of_two() {
        proof.insert(0, *old);
    }
    let (mut fn_, mut sn) = (m - 1, n - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let Some((first, rest)) = proof.split_first() else {
        return false;
    };
    let (mut fr, mut sr) = (*first, *first);
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &fr == old && &sr == new
}

/// A signed tree head: the log's size and root at a time, signed by the zone's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeHead {
    /// Number of entries covered by this tree head.
    pub size: u64,
    /// Root hash of the log at this size.
    pub root: Hash,
    /// Unix seconds.
    pub time: u64,
    /// Zone signature over the tree head.
    pub sig: [u8; 64],
}

mod id {
    pub const SIZE: u64 = 1;
    pub const ROOT: u64 = 2;
    pub const TIME: u64 = 3;
    pub const SIG: u64 = 4;
}

impl TreeHead {
    fn message(size: u64, root: &Hash, time: u64) -> Vec<u8> {
        let mut m = HEAD_TAG.to_vec();
        m.extend_from_slice(&size.to_be_bytes());
        m.extend_from_slice(root);
        m.extend_from_slice(&time.to_be_bytes());
        m
    }

    /// Signs a head with the zone key's seed.
    pub fn sign(size: u64, root: Hash, time: u64, zone_seed: &[u8; 32]) -> TreeHead {
        let sig = SigningKey::from_seed(zone_seed).sign(&Self::message(size, &root, time));
        TreeHead {
            size,
            root,
            time,
            sig,
        }
    }

    /// Checks the head signature with the zone key.
    pub fn verify(&self, zone_key: &[u8; 32]) -> bool {
        ed25519::verify(
            zone_key,
            &Self::message(self.size, &self.root, self.time),
            &self.sig,
        )
    }

    /// Encodes the signed tree head.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.int(id::SIZE, self.size);
        o.bytes(id::ROOT, &self.root);
        o.int(id::TIME, self.time);
        o.bytes(id::SIG, &self.sig);
        o.0
    }

    /// Parses a tree head without checking its signature.
    pub fn decode(b: &[u8]) -> Result<TreeHead, ProtoError> {
        let (mut size, mut root, mut time, mut sig) = (None, None, None, None);
        for (fid, v) in fields(b)? {
            match fid {
                id::SIZE => size = Some(int_value(v, fid)?),
                id::ROOT => root = Some(hash_value(v, fid)?),
                id::TIME => time = Some(int_value(v, fid)?),
                id::SIG => {
                    sig = Some(<[u8; 64]>::try_from(v).map_err(|_| ProtoError::BadField(fid))?)
                }
                _ => {}
            }
        }
        Ok(TreeHead {
            size: size.ok_or(ProtoError::Missing(id::SIZE))?,
            root: root.ok_or(ProtoError::Missing(id::ROOT))?,
            time: time.ok_or(ProtoError::Missing(id::TIME))?,
            sig: sig.ok_or(ProtoError::Missing(id::SIG))?,
        })
    }
}

/// What a head seen now says against the head kept for the same zone (gossip).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compare {
    /// The same head, or the same tree (size and root) signed at another time.
    Same,
    /// A different tree: a consistency proof between the two sizes (`from` ≤ `to`) settles it.
    NeedProof {
        /// Size of the earlier tree.
        from: u64,
        /// Size of the later tree.
        to: u64,
    },
    /// The same size with a different root: two histories, both signed by the zone. The two
    /// heads are the evidence.
    Fork,
}

/// Compares two heads of one zone (both already checked against its key).
pub fn compare(kept: &TreeHead, seen: &TreeHead) -> Compare {
    if kept.size == seen.size {
        if kept.root == seen.root {
            Compare::Same
        } else {
            Compare::Fork
        }
    } else {
        Compare::NeedProof {
            from: kept.size.min(seen.size),
            to: kept.size.max(seen.size),
        }
    }
}

/// Settles [`Compare::NeedProof`] with a consistency proof from the smaller head to the larger:
/// the head to keep (the larger), or `None` if the proof fails (a fork, or a zone that can't
/// prove its own history: both heads are kept as evidence).
pub fn settle(kept: &TreeHead, seen: &TreeHead, proof: &[Hash]) -> Option<TreeHead> {
    let (old, new) = if kept.size <= seen.size {
        (kept, seen)
    } else {
        (seen, kept)
    };
    if old.size == 0 || verify_consistency(old.size, new.size, &old.root, &new.root, proof) {
        Some(new.clone())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(&(i as u32).to_be_bytes()))
            .collect()
    }

    #[test]
    fn inclusion_every_leaf_every_size() {
        for n in 1..40 {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = inclusion_proof(&l, i);
                assert!(
                    verify_inclusion(&l[i], i as u64, n as u64, &p, &r),
                    "n={n} i={i}"
                );
                // Wrong index, wrong size, wrong leaf, or a changed proof fail.
                assert!(
                    !verify_inclusion(&l[i], (i as u64 + 1) % n as u64, n as u64, &p, &r) || n == 1
                );
                assert!(!verify_inclusion(
                    &leaf_hash(b"x"),
                    i as u64,
                    n as u64,
                    &p,
                    &r
                ));
                if let Some(first) = p.first() {
                    let mut q = p.clone();
                    q[0] = node(first, first);
                    assert!(!verify_inclusion(&l[i], i as u64, n as u64, &q, &r));
                }
            }
        }
    }

    #[test]
    fn consistency_every_pair() {
        for n in 1..34 {
            let l = leaves(n);
            let new = root(&l);
            for m in 1..=n {
                let old = root(&l[..m]);
                let p = consistency_proof(&l, m);
                assert!(
                    verify_consistency(m as u64, n as u64, &old, &new, &p),
                    "m={m} n={n}"
                );
                if m < n {
                    // A forked history (one old leaf changed) fails.
                    let mut f = l.clone();
                    f[0] = leaf_hash(b"forged");
                    let forged_old = root(&f[..m]);
                    assert!(!verify_consistency(
                        m as u64,
                        n as u64,
                        &forged_old,
                        &new,
                        &p
                    ));
                }
            }
        }
    }

    #[test]
    fn gossip_compare_and_settle() {
        let seed = [7; 32];
        let l = leaves(9);
        let small = TreeHead::sign(4, root(&l[..4]), 1, &seed);
        let big = TreeHead::sign(9, root(&l), 2, &seed);
        assert_eq!(compare(&small, &small), Compare::Same);
        assert_eq!(compare(&big, &small), Compare::NeedProof { from: 4, to: 9 });
        let p = consistency_proof(&l, 4);
        assert_eq!(settle(&small, &big, &p), Some(big.clone()));
        assert_eq!(settle(&big, &small, &p), Some(big.clone()));
        // A head for a history that dropped an entry.
        let mut f = l.clone();
        f[1] = leaf_hash(b"rewritten");
        let forked = TreeHead::sign(4, root(&f[..4]), 3, &seed);
        assert_eq!(compare(&small, &forked), Compare::Fork);
        assert_eq!(settle(&forked, &big, &p), None);
    }

    #[test]
    fn heads_sign_and_decode() {
        let seed = [7; 32];
        let key = SigningKey::from_seed(&seed).public_key();
        let t = TreeHead::sign(5, root(&leaves(5)), 1000, &seed);
        let d = TreeHead::decode(&t.encode()).unwrap();
        assert_eq!(d, t);
        assert!(d.verify(&key));
        let mut bad = d.clone();
        bad.size = 6;
        assert!(!bad.verify(&key));
    }
}
