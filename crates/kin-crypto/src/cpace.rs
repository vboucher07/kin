//! CPace, the CFRG's balanced PAKE (draft-irtf-cfrg-cpace-21), suite CPACE-X25519-SHA512.
//!
//! Two parties who share a low-entropy password (`PRS`, e.g. an 8-digit pairing code) derive
//! a strong shared key (the ISK) over an open channel; an attacker gets one guess per run.
//! Written here from the draft and checked against its Appendix B.1 vectors.
//!
//! - [`generator`]: `g = map_to_curve_elligator2(decodeUCoordinate(SHA-512(generator_string)[..32]))`,
//!   with `generator_string = lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)` and
//!   `DSI = "CPace255"`.
//! - Each side picks a random scalar `y` and sends `Y = X25519(y, g)` ([`share`]).
//! - Each side computes `K = X25519(y, Y_peer)` and aborts if it is all zeros ([`secret`]).
//! - `ISK = SHA-512(lv_cat("CPace255_ISK", sid, K) || transcript)`, with the initiator–responder
//!   transcript `lv_cat(Ya, ADa) || lv_cat(Yb, ADb)` ([`isk_ir`]).
//!
//! `K` is never returned on its own (draft §10.3): [`Party::finish`] goes straight to the ISK.

use crate::field25519::Fe;
use crate::sha512::Sha512;
use crate::util::zeroize;
use crate::x25519::{dh, x25519};

/// Domain separation string of the X25519 group.
pub const DSI: &[u8] = b"CPace255";
/// Domain separation string of the ISK.
pub const DSI_ISK: &[u8] = b"CPace255_ISK";
/// SHA-512's input block size (`s_in_bytes`), which the generator string is padded against.
const S_IN_BYTES: usize = 128;
/// Length of the ISK.
pub const ISK_LEN: usize = 64;

/// Feeds `prepend_len(data)` (LEB128 length, then the data) to `h`.
fn prepend_len(h: &mut Sha512, data: &[u8]) {
    let mut n = data.len();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            h.update(&[b]);
            break;
        }
        h.update(&[b | 0x80]);
    }
    h.update(data);
}

/// Length of `prepend_len(data)`.
fn prepended_len(len: usize) -> usize {
    let mut n = len;
    let mut k = 1;
    while n >= 128 {
        n >>= 7;
        k += 1;
    }
    k + len
}

/// RFC 9380 `map_to_curve_elligator2` for curve25519 (J = 486662, Z = 2), returning the
/// u-coordinate. Constant time.
fn elligator2(u: &Fe) -> Fe {
    let j = Fe::ONE.mul_small(486_662);
    let mut tv1 = u.square().mul_small(2); // Z·u²
    let e1 = tv1.ct_eq(&Fe::ONE.neg());
    tv1.cmov(&Fe::ZERO, u32::from(e1));
    let x1 = j.neg().mul(&tv1.add(&Fe::ONE).invert()); // -J / (1 + Z·u²)
    let gx1 = x1.square().add(&j.mul(&x1)).add(&Fe::ONE).mul(&x1); // x1³ + J·x1² + x1
    let mut x = x1.neg().sub(&j); // x2 = -x1 - J
    let (square, _) = Fe::sqrt_ratio(&gx1, &Fe::ONE);
    x.cmov(&x1, u32::from(square));
    x
}

/// The generator for this password, channel identifier and session ID (draft §8.2).
pub fn generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> [u8; 32] {
    let len_zpad =
        S_IN_BYTES.saturating_sub(1 + prepended_len(prs.len()) + prepended_len(DSI.len()));
    // lv_cat length-prefixes the padding too.
    let mut prefix = [0u8; 2];
    let mut n = len_zpad;
    let mut k = 0;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        prefix[k] = if n == 0 { b } else { b | 0x80 };
        k += 1;
        if n == 0 {
            break;
        }
    }
    let mut h = Sha512::new();
    prepend_len(&mut h, DSI);
    prepend_len(&mut h, prs);
    h.update(&prefix[..k]);
    let zeros = [0u8; S_IN_BYTES];
    h.update(&zeros[..len_zpad]);
    prepend_len(&mut h, ci);
    prepend_len(&mut h, sid);
    let digest = h.finalize();
    let mut u = [0u8; 32];
    u.copy_from_slice(&digest[..32]);
    u[31] &= 0x7f; // decodeUCoordinate for 255 bits
    let g = elligator2(&Fe::from_bytes(&u)).to_bytes();
    zeroize(&mut u);
    g
}

/// The public share `Y = X25519(y, g)`.
pub fn share(y: &[u8; 32], g: &[u8; 32]) -> [u8; 32] {
    x25519(y, g)
}

/// `K = X25519(y, peer)`, or `None` (abort) if it is the neutral element.
pub fn secret(y: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
    dh(y, peer)
}

/// The ISK in the initiator–responder setting: `ya`/`ada` are the initiator's share and
/// associated data, `yb`/`adb` the responder's.
pub fn isk_ir(
    sid: &[u8],
    k: &[u8; 32],
    ya: &[u8; 32],
    ada: &[u8],
    yb: &[u8; 32],
    adb: &[u8],
) -> [u8; ISK_LEN] {
    let mut h = Sha512::new();
    prepend_len(&mut h, DSI_ISK);
    prepend_len(&mut h, sid);
    prepend_len(&mut h, k);
    prepend_len(&mut h, ya);
    prepend_len(&mut h, ada);
    prepend_len(&mut h, yb);
    prepend_len(&mut h, adb);
    h.finalize()
}

/// One side of a CPace run (initiator–responder).
pub struct Party {
    y: [u8; 32],
    share: [u8; 32],
}

impl core::fmt::Debug for Party {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Party(..)")
    }
}

impl Drop for Party {
    fn drop(&mut self) {
        zeroize(&mut self.y);
    }
}

impl Party {
    /// Starts a run with the random scalar `y` (32 bytes from a CSPRNG).
    pub fn new(y: [u8; 32], prs: &[u8], ci: &[u8], sid: &[u8]) -> Self {
        let mut g = generator(prs, ci, sid);
        let share = share(&y, &g);
        zeroize(&mut g);
        Party { y, share }
    }

    /// This side's share, to send.
    pub fn share(&self) -> &[u8; 32] {
        &self.share
    }

    /// The ISK, from the peer's share; `None` if the peer's share is a low-order point.
    /// `initiator` says which side of the transcript this party is.
    pub fn finish(
        self,
        sid: &[u8],
        initiator: bool,
        own_ad: &[u8],
        peer: &[u8; 32],
        peer_ad: &[u8],
    ) -> Option<[u8; ISK_LEN]> {
        let mut k = secret(&self.y, peer)?;
        let isk = if initiator {
            isk_ir(sid, &k, &self.share, own_ad, peer, peer_ad)
        } else {
            isk_ir(sid, &k, peer, peer_ad, &self.share, own_ad)
        };
        zeroize(&mut k);
        Some(isk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        assert_eq!(s.len(), 2 * N);
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    const PRS: &[u8] = b"Password";
    const CI: &[u8] = b"\x0bA_initiator\x0bB_responder";

    fn sid() -> [u8; 16] {
        hex("7e4b4791d6a8ef019b936c79fb7f2c57")
    }

    /// draft-irtf-cfrg-cpace-21 Appendix B.1.
    #[test]
    fn draft_vectors() {
        let sid = sid();
        let g = generator(PRS, CI, &sid);
        assert_eq!(
            g,
            hex("d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f")
        );
        let ya = hex("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080");
        let yb = hex("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a");
        let big_ya = share(&ya, &g);
        let big_yb = share(&yb, &g);
        assert_eq!(
            big_ya,
            hex("1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32")
        );
        assert_eq!(
            big_yb,
            hex("248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623")
        );
        let k = hex::<32>("5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b");
        assert_eq!(secret(&ya, &big_yb), Some(k));
        assert_eq!(secret(&yb, &big_ya), Some(k));
        let want = hex::<64>(
            "6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2\
             aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263",
        );
        assert_eq!(isk_ir(&sid, &k, &big_ya, b"ADa", &big_yb, b"ADb"), want);

        // The same through `Party`.
        let a = Party::new(ya, PRS, CI, &sid);
        let b = Party::new(yb, PRS, CI, &sid);
        let (sa, sb) = (*a.share(), *b.share());
        assert_eq!(a.finish(&sid, true, b"ADa", &sb, b"ADb"), Some(want));
        assert_eq!(b.finish(&sid, false, b"ADb", &sa, b"ADa"), Some(want));
        // Another password: another ISK.
        let c = Party::new(yb, b"Passw0rd", CI, &sid);
        let sc = *c.share();
        assert_ne!(c.finish(&sid, false, b"ADb", &big_ya, b"ADa"), Some(want));
        let a = Party::new(ya, PRS, CI, &sid);
        assert_ne!(a.finish(&sid, true, b"ADa", &sc, b"ADb"), Some(want));
    }

    /// Appendix B.1.10: low-order points (on the curve or the twist) abort; the others give
    /// the listed results.
    #[test]
    fn scalar_mult_vfy_vectors() {
        let s = hex::<32>("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");
        let abort = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for u in abort {
            assert_eq!(secret(&s, &hex(u)), None, "{u}");
        }
        let ok = [
            (
                "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806",
            ),
            (
                "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "c85c655ebe8be44ba9c0ffde69f2fe10194458d137f09bbff725ce58803cdb38",
            ),
            (
                "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "db64dafa9b8fdd136914e61461935fe92aa372cb056314e1231bc4ec12417456",
            ),
            (
                "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
                "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a",
            ),
            (
                "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
                "993c6ad11c4c29da9a56f7691fd0ff8d732e49de6250b6c2e80003ff4629a175",
            ),
        ];
        for (u, q) in ok {
            assert_eq!(secret(&s, &hex(u)), Some(hex(q)), "{u}");
        }
    }

    /// Appendix A.1.2: LEB128 lengths.
    #[test]
    fn prepend_len_lengths() {
        assert_eq!(prepended_len(0), 1);
        assert_eq!(prepended_len(127), 128);
        assert_eq!(prepended_len(128), 130);
        let mut a = Sha512::new();
        prepend_len(&mut a, &[7u8; 128]);
        let mut b = Sha512::new();
        b.update(&[0x80, 0x01]);
        b.update(&[7u8; 128]);
        assert_eq!(a.finalize(), b.finalize());
    }
}
