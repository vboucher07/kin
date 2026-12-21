//! Sealed values (`docs/spec/graph.md` §8.2): a topic's value encrypted once under the topic
//! key, so the same bytes can go to every subscriber, through a repeater or onto a broadcast
//! link.
//!
//! ```text
//! sealed = topic_id:varint ‖ epoch:varint ‖ seq:varint
//!        ‖ ChaCha20-Poly1305(key = topic key of `epoch`, nonce = 0⁴ ‖ seq:u64 LE,
//!                            ad = node ‖ type_hash ‖ topic_id:u64 LE ‖ epoch:u64 LE,
//!                            stamp:i64 LE ‖ value) ‖ tag:16
//!        [‖ signature:64]   seal 2: Ed25519 by the node's signing key over everything before
//! ```
//!
//! `node` is the 16-byte address of the publishing node's `kin.graph` destination and
//! `type_hash` the topic's type, so a sealed value can't be passed off as another node's or
//! another type's. Every value of an epoch has its own `seq`, so a (key, nonce) pair is never
//! used twice.

use kin_crypto::aead::{self, TAG_LEN, noise_nonce};
use kin_crypto::blake2s::Blake2s;
use kin_crypto::ed25519::{self, SigningKey};

use super::codec::{Error, Reader, Writer};

/// Topic key length in bytes.
pub const KEY_LEN: usize = 32;
/// Signature length in bytes (`seal` 2).
pub const SIG_LEN: usize = 64;
/// The stamp before the value, inside the ciphertext.
const STAMP_LEN: usize = 8;
/// Largest head: three varints.
pub const MAX_HEAD: usize = 3 * 8;

/// Length of a topic's group address.
pub const GROUP_LEN: usize = 8;

/// A topic's group address on broadcast links (§8.3): the first 8 bytes of
/// `BLAKE2s("kin/graph/group/0" ‖ node ‖ topic_id:u64 LE)`, `node` being the address of the
/// node's `kin.graph` destination.
pub fn group(node: &[u8; 16], topic_id: u64) -> [u8; GROUP_LEN] {
    let mut h = Blake2s::new(32);
    h.update(b"kin/graph/group/0");
    h.update(node);
    h.update(&topic_id.to_le_bytes());
    let mut d = [0u8; 32];
    h.finalize(&mut d);
    let mut g = [0u8; GROUP_LEN];
    g.copy_from_slice(&d[..GROUP_LEN]);
    g
}

/// The clear head of a sealed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// Topic identifier in the publisher’s catalog.
    pub topic_id: u64,
    /// Which topic key it is sealed under.
    pub epoch: u64,
    /// The publisher's sequence number of the topic.
    pub seq: u64,
}

/// A sealed value, split into its parts (nothing checked but the framing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a> {
    /// Clear header identifying the topic, epoch and sequence.
    pub head: Head,
    /// The encrypted `stamp ‖ value`.
    pub ciphertext: &'a [u8],
    /// Authentication tag for the sealed value.
    pub tag: &'a [u8; TAG_LEN],
    /// `seal` 2 only.
    pub signature: Option<&'a [u8; SIG_LEN]>,
    /// The bytes the signature covers (everything before it).
    pub signed: &'a [u8],
}

/// Bytes a sealed value of a `value_len`-byte value takes at most.
pub const fn max_len(value_len: usize, signed: bool) -> usize {
    MAX_HEAD + STAMP_LEN + value_len + TAG_LEN + if signed { SIG_LEN } else { 0 }
}

fn ad(node: &[u8; 16], type_hash: &[u8; 16], topic_id: u64, epoch: u64) -> [u8; 48] {
    let mut a = [0u8; 48];
    a[..16].copy_from_slice(node);
    a[16..32].copy_from_slice(type_hash);
    a[32..40].copy_from_slice(&topic_id.to_le_bytes());
    a[40..].copy_from_slice(&epoch.to_le_bytes());
    a
}

/// Seals `value` taken at `stamp` into `buf`; returns the length. With `signer`, the value is
/// also signed (`seal` 2).
#[allow(clippy::too_many_arguments)]
pub fn seal(
    buf: &mut [u8],
    head: &Head,
    node: &[u8; 16],
    type_hash: &[u8; 16],
    key: &[u8; KEY_LEN],
    stamp: i64,
    value: &[u8],
    signer: Option<&SigningKey>,
) -> Result<usize, Error> {
    let mut w = Writer::new(buf);
    w.varint(head.topic_id)?;
    w.varint(head.epoch)?;
    w.varint(head.seq)?;
    let start = w.len();
    w.bytes(&stamp.to_le_bytes())?;
    w.bytes(value)?;
    w.bytes(&[0u8; TAG_LEN])?;
    let end = w.len();
    let buf = w.into_inner();
    let (plain, tag_out) = buf[start..end].split_at_mut(end - start - TAG_LEN);
    let tag = aead::seal_in_place(
        key,
        &noise_nonce(head.seq),
        &ad(node, type_hash, head.topic_id, head.epoch),
        plain,
    );
    tag_out.copy_from_slice(&tag);
    let Some(signer) = signer else {
        return Ok(end);
    };
    let sig = signer.sign(&buf[..end]);
    buf.get_mut(end..end + SIG_LEN)
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(&sig);
    Ok(end + SIG_LEN)
}

/// Splits a sealed value into its parts. `signed`: the topic's values carry a signature
/// (`seal` 2). Never panics; checks only the framing.
pub fn parse(bytes: &[u8], signed: bool) -> Result<Sealed<'_>, Error> {
    let mut r = Reader::new(bytes);
    let head = Head {
        topic_id: r.varint()?,
        epoch: r.varint()?,
        seq: r.varint()?,
    };
    let rest = r.remaining();
    let sig_len = if signed { SIG_LEN } else { 0 };
    let body = rest
        .len()
        .checked_sub(STAMP_LEN + TAG_LEN + sig_len)
        .ok_or(Error::UnexpectedEnd)?
        + STAMP_LEN;
    let (ciphertext, rest) = rest.split_at(body);
    let (tag, sig) = rest.split_at(TAG_LEN);
    let signature = if signed {
        Some(sig.try_into().map_err(|_| Error::Invalid)?)
    } else {
        None
    };
    Ok(Sealed {
        head,
        ciphertext,
        tag: tag.try_into().map_err(|_| Error::Invalid)?,
        signature,
        signed: &bytes[..bytes.len() - sig_len],
    })
}

/// Why a sealed value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Not a sealed value.
    Format(Error),
    /// The signature didn't verify, or a signed topic's value had none.
    Signature,
    /// The key, the node, the type or the bytes were wrong.
    Aead,
    /// `out` is too small for the value.
    BufferTooSmall,
}

impl Sealed<'_> {
    /// Checks the signature (if `signer` is given: the topic is `seal` 2) and decrypts into
    /// `out`; returns the stamp and the value's length.
    pub fn open(
        &self,
        node: &[u8; 16],
        type_hash: &[u8; 16],
        key: &[u8; KEY_LEN],
        signer: Option<&[u8; 32]>,
        out: &mut [u8],
    ) -> Result<(i64, usize), OpenError> {
        if let Some(pk) = signer {
            let sig = self.signature.ok_or(OpenError::Signature)?;
            if !ed25519::verify(pk, self.signed, sig) {
                return Err(OpenError::Signature);
            }
        }
        let n = self.ciphertext.len();
        let buf = out.get_mut(..n).ok_or(OpenError::BufferTooSmall)?;
        buf.copy_from_slice(self.ciphertext);
        aead::open_in_place(
            key,
            &noise_nonce(self.head.seq),
            &ad(node, type_hash, self.head.topic_id, self.head.epoch),
            buf,
            self.tag,
        )
        .map_err(|_| OpenError::Aead)?;
        let stamp = i64::from_le_bytes(buf[..STAMP_LEN].try_into().map_err(|_| OpenError::Aead)?);
        buf.copy_within(STAMP_LEN.., 0);
        Ok((stamp, n - STAMP_LEN))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: [u8; 16] = [1; 16];
    const TYPE: [u8; 16] = [2; 16];
    const KEY: [u8; 32] = [3; 32];

    fn sealed(signer: Option<&SigningKey>) -> ([u8; 256], usize) {
        let mut buf = [0u8; 256];
        let head = Head {
            topic_id: 300,
            epoch: 1,
            seq: 7,
        };
        let n = seal(&mut buf, &head, &NODE, &TYPE, &KEY, -9, b"value", signer).unwrap();
        (buf, n)
    }

    #[test]
    fn seals_and_opens() {
        let (buf, n) = sealed(None);
        assert_eq!(n, 2 + 1 + 1 + 8 + 5 + 16);
        let s = parse(&buf[..n], false).unwrap();
        assert_eq!(
            s.head,
            Head {
                topic_id: 300,
                epoch: 1,
                seq: 7
            }
        );
        let mut out = [0u8; 64];
        assert_eq!(s.open(&NODE, &TYPE, &KEY, None, &mut out), Ok((-9, 5)));
        assert_eq!(&out[..5], b"value");
        // Another node, type or key, or a changed byte: refused.
        assert_eq!(
            s.open(&[9; 16], &TYPE, &KEY, None, &mut out),
            Err(OpenError::Aead)
        );
        assert_eq!(
            s.open(&NODE, &[9; 16], &KEY, None, &mut out),
            Err(OpenError::Aead)
        );
        assert_eq!(
            s.open(&NODE, &TYPE, &[9; 32], None, &mut out),
            Err(OpenError::Aead)
        );
        for i in 0..n {
            let mut b = buf;
            b[i] ^= 1;
            let opened = parse(&b[..n], false).and_then(|s| {
                s.open(&NODE, &TYPE, &KEY, None, &mut out)
                    .map_err(|_| Error::Invalid)
            });
            assert!(opened.is_err(), "byte {i} changed and still opened");
        }
        assert_eq!(
            s.open(&NODE, &TYPE, &KEY, None, &mut [0u8; 4]),
            Err(OpenError::BufferTooSmall)
        );
        // Too short to hold a stamp and a tag.
        assert_eq!(
            parse(&buf[..n - 6], false).map(|_| ()),
            Err(Error::UnexpectedEnd)
        );
    }

    #[test]
    fn signed_values() {
        let key = SigningKey::from_seed(&[4; 32]);
        let pk = key.public_key();
        let (buf, n) = sealed(Some(&key));
        let s = parse(&buf[..n], true).unwrap();
        let mut out = [0u8; 64];
        assert_eq!(s.open(&NODE, &TYPE, &KEY, Some(&pk), &mut out), Ok((-9, 5)));
        // A holder of the topic key can seal, but not sign: a value re-sealed without the
        // publisher's key is refused.
        let other = SigningKey::from_seed(&[5; 32]);
        let (forged, m) = sealed(Some(&other));
        let f = parse(&forged[..m], true).unwrap();
        assert_eq!(
            f.open(&NODE, &TYPE, &KEY, Some(&pk), &mut out),
            Err(OpenError::Signature)
        );
        // An unsigned value of a signed topic is refused too.
        let (plain, k) = sealed(None);
        let p = parse(&plain[..k], false).unwrap();
        assert_eq!(
            p.open(&NODE, &TYPE, &KEY, Some(&pk), &mut out),
            Err(OpenError::Signature)
        );
    }
}
