//! Hop-local encryption of handshake initiations (docs/milestone-5.5.md §2.6): hides the
//! clear-text destination address, area ID, reverse label and suite from passive eavesdroppers on
//! the access link (and any transit hop whose X25519 public key is known).
//!
//! Wire format (`CONTROL_HOP` kind 4):
//! `[0x37][4][eph_pk 32 B][ChaCha20-Poly1305(key, nonce=0, aad=hdr[..34], plaintext) + tag 16 B]`
//! where `key = BLAKE2s("kin/hop-seal/0" || eph_pk || hop_x_pub || X25519(eph_sk, hop_x_pub))`.

use crate::rng::Rng;
use crate::wire::packet::{
    ADDRESS_LEN, PATH_FLAG_FRAG, PATH_FLAG_KEM, PacketType, TAG_LEN, peek_type,
};
use kin_crypto::aead::{open_in_place, seal_in_place};
use kin_crypto::blake2s::Blake2s;
use kin_crypto::util::{ct_eq, zeroize};
use kin_crypto::x25519::{x25519, x25519_base};

/// [`CONTROL_HOP`](crate::wire::packet::CONTROL_HOP) kind for a hop-sealed initiation.
pub const KIND_SEALED_HOP: u8 = 4;
/// Header before ciphertext: `[type_byte][kind][ephemeral X25519 public key]`.
pub const HOP_SEAL_HEADER: usize = 2 + 32;
/// Total wire overhead added by hop sealing (`2 + 32 + 16 = 50` bytes).
pub const HOP_SEAL_OVERHEAD: usize = HOP_SEAL_HEADER + TAG_LEN;
/// Smallest valid inner `HandshakeInit` header (`7 + 16 + 1 = 24` bytes).
const MIN_INNER_LEN: usize = 7 + ADDRESS_LEN + 1;

const DOMAIN: &[u8] = b"kin/hop-seal/0";
const ZERO_NONCE: [u8; 12] = [0u8; 12];

fn derive_key(eph_pk: &[u8; 32], hop_x_pub: &[u8; 32], shared: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(DOMAIN);
    h.update(eph_pk);
    h.update(hop_x_pub);
    h.update(shared);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Seals `buf[..inner_len]` in place to `hop_x_pub` using a fresh ephemeral X25519 key from `rng`.
/// Returns the new wire length (`inner_len + HOP_SEAL_OVERHEAD`), or `None` (leaving `buf`
/// untouched) if `buf` lacks room or `hop_x_pub` is a low-order point.
pub(super) fn seal_hop_in_place(
    rng: &mut impl Rng,
    hop_x_pub: &[u8; 32],
    buf: &mut [u8],
    inner_len: usize,
) -> Option<usize> {
    let total = inner_len.checked_add(HOP_SEAL_OVERHEAD)?;
    if inner_len < MIN_INNER_LEN || buf.len() < total {
        return None;
    }
    let mut eph_sk = [0u8; 32];
    rng.fill_bytes(&mut eph_sk);
    let eph_pk = x25519_base(&eph_sk);
    let mut shared = x25519(&eph_sk, hop_x_pub);
    zeroize(&mut eph_sk);
    if ct_eq(&shared, &[0u8; 32]) {
        return None;
    }
    let mut key = derive_key(&eph_pk, hop_x_pub, &shared);
    zeroize(&mut shared);

    buf.copy_within(..inner_len, HOP_SEAL_HEADER);
    buf[0] = super::arq::type_byte();
    buf[1] = KIND_SEALED_HOP;
    buf[2..HOP_SEAL_HEADER].copy_from_slice(&eph_pk);

    let (hdr, rest) = buf[..total].split_at_mut(HOP_SEAL_HEADER);
    let (body, tag_out) = rest.split_at_mut(inner_len);
    let tag = seal_in_place(&key, &ZERO_NONCE, hdr, body);
    zeroize(&mut key);
    tag_out.copy_from_slice(&tag);
    Some(total)
}

/// Whether an inner packet may be carried inside `KIND_SEALED_HOP`: handshake initiations
/// (fresh and re-routes), PQ `KemRequest`, and PQ `HandshakeFrag`.
pub(super) fn is_sealable_inner(pkt: &[u8]) -> bool {
    matches!(
        peek_type(pkt),
        Ok(tb)
            if tb.packet_type == PacketType::HandshakeInit
                || (tb.packet_type == PacketType::Path
                    && matches!(tb.flags, PATH_FLAG_KEM | PATH_FLAG_FRAG))
    )
}

/// Unseals a `KIND_SEALED_HOP` packet in `data` into `out`, returning the inner packet length.
/// Only permits inner `HandshakeInit`, `KemRequest`, and `HandshakeFrag` packets (no recursive
/// wrapping).
pub fn unseal_hop(
    my_x_secret: &[u8; 32],
    my_x_pub: &[u8; 32],
    data: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if super::arq::hop_kind(data) != Some(KIND_SEALED_HOP) {
        return None;
    }
    let inner_len = data.len().checked_sub(HOP_SEAL_OVERHEAD)?;
    if inner_len < MIN_INNER_LEN || out.len() < inner_len {
        return None;
    }
    let eph_pk: [u8; 32] = data[2..HOP_SEAL_HEADER].try_into().ok()?;
    let mut shared = x25519(my_x_secret, &eph_pk);
    if ct_eq(&shared, &[0u8; 32]) {
        return None;
    }
    let mut key = derive_key(&eph_pk, my_x_pub, &shared);
    zeroize(&mut shared);

    let hdr = &data[..HOP_SEAL_HEADER];
    let ct = &data[HOP_SEAL_HEADER..HOP_SEAL_HEADER + inner_len];
    let tag: &[u8; TAG_LEN] = data[HOP_SEAL_HEADER + inner_len..].try_into().ok()?;
    out[..inner_len].copy_from_slice(ct);
    let ok = open_in_place(&key, &ZERO_NONCE, hdr, &mut out[..inner_len], tag).is_ok();
    zeroize(&mut key);
    if !ok {
        zeroize(&mut out[..inner_len]);
        return None;
    }
    // Only initiation packets (fresh handshakes, re-routes, PQ KemRequest, PQ HandshakeFrag)
    // may ride inside a hop seal.
    if !is_sealable_inner(&out[..inner_len]) {
        zeroize(&mut out[..inner_len]);
        return None;
    }
    Some(inner_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::packet::write_handshake_init_header;

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for b in dst {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = self.0 as u8;
            }
        }
    }

    #[test]
    fn seal_and_unseal_hides_destination_and_rejects_tamper() {
        let mut rng = TestRng(0x1234_5678_9abc_def0);
        let bob_sk = [0x42u8; 32];
        let bob_pk = x25519_base(&bob_sk);
        let dest = [
            0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];

        let mut buf = [0u8; 256];
        let hl =
            write_handshake_init_header(&mut buf, 0, 0, [200, 200], 1400, &dest, &[1, 2, 3, 4])
                .unwrap();
        buf[hl..hl + 97].fill(0x5a);
        let inner_len = hl + 97;
        let orig = buf[..inner_len].to_vec();

        let sealed_len = seal_hop_in_place(&mut rng, &bob_pk, &mut buf, inner_len).unwrap();
        assert_eq!(sealed_len, inner_len + HOP_SEAL_OVERHEAD);
        assert_eq!(
            super::super::arq::hop_kind(&buf[..sealed_len]),
            Some(KIND_SEALED_HOP)
        );
        // Destination address must not appear anywhere in clear on the wire.
        assert!(
            !buf[..sealed_len].windows(dest.len()).any(|w| w == dest),
            "destination leaked in clear"
        );

        let mut plain = [0u8; 256];
        let n = unseal_hop(&bob_sk, &bob_pk, &buf[..sealed_len], &mut plain).unwrap();
        assert_eq!(&plain[..n], &orig[..]);

        // Wrong receiver key fails cleanly.
        let wrong_sk = [0x99u8; 32];
        let wrong_pk = x25519_base(&wrong_sk);
        assert!(unseal_hop(&wrong_sk, &wrong_pk, &buf[..sealed_len], &mut plain).is_none());

        // Flipping any byte (header, eph_pk, ciphertext, or tag) fails authentication.
        for pos in [0, 1, 2, 33, 34, sealed_len - 1] {
            let mut bad = buf;
            bad[pos] ^= 1;
            assert!(
                unseal_hop(&bob_sk, &bob_pk, &bad[..sealed_len], &mut plain).is_none(),
                "tamper at {pos} accepted"
            );
        }
    }
}
