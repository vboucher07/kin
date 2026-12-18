//! The `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake (docs/milestone-1.md §5).
//!
//! # What Noise IK does
//!
//! IK is a one-round-trip handshake where the initiator already knows the responder's static
//! X25519 key (learned from its announce). In Noise notation (spec rev 34, §7.5):
//!
//! ```text
//! IK:
//!   <- s                      pre-message: the initiator knows the responder's static key
//!   ...
//!   -> e, es, s, ss           message 1 (initiator → responder)
//!   <- e, ee, se              message 2 (responder → initiator)
//! ```
//!
//! Both sides run the same *symmetric state* ([`SymmetricState`]): a running transcript hash
//! `h` and a chaining key `ck`. Every public key and ciphertext is hashed into `h`
//! (`MixHash`); every Diffie-Hellman result is fed through HKDF into `ck`, which also yields a
//! fresh encryption key `k` (`MixKey`). Anything encrypted uses `h` as associated data, so a
//! change to any earlier byte of the handshake makes the next tag fail. After message 2,
//! `Split` derives the two transport keys from `ck`.
//!
//! - `e`: send the sender's ephemeral public key in clear, `MixHash` it.
//! - `es`, `ss`, `ee`, `se`: `MixKey(DH(...))`, with the first letter naming the initiator's key
//!   and the second the responder's (`se` = initiator static × responder ephemeral).
//! - `s`: send the initiator's static public key encrypted (`EncryptAndHash`), so only the
//!   responder learns who is calling.
//! - each message ends with `EncryptAndHash(payload)`.
//!
//! # retirust framing
//!
//! The raw Noise messages are exactly the tails of the wire packets (§5):
//!
//! ```text
//! HandshakeInit  [type=1][hops][min rate][dest address 16][reverse label] | e 32 | enc(s) 48 | enc(payload) + 16
//! HandshakeResp  [type=2][label][forward label] | e 32 | enc(payload) + 16
//! ```
//!
//! The hop count, minimum rate and labels are clear text that relays rewrite
//! (docs/milestone-3.md §4), so they are deliberately *not* bound into the handshake.
//!
//! The **prologue** (hashed into `h` before anything else, never sent) is
//! `b"kin/0" ‖ name_hash(8) ‖ dest_address(16)`: it binds the protocol version, the
//! application (so a handshake for one app can't be replayed to another) and the clear-text
//! destination address of message 1 (so that header can't be altered without the handshake
//! failing). The clear-text label of message 2 is checked against the initiator's own link ID
//! in [`Initiator::read_resp`].
//!
//! The handshake **payload** plaintext is a [`crate::wire::packet::TransportParams`] encoding;
//! this module only carries the bytes.
//!
//! # Early data (docs/milestone-5.5.md §4)
//!
//! IK's message-1 payload is already encrypted (after `es` and `ss`), so early application data
//! rides in it as a transport parameter (`EARLY_DATA`, with the initiator's Unix time), opt-in
//! per connect (`Node::connect_early`). It is replayable and only forward-secret against the
//! responder's static key; the node's replay filter and time window are what keep a replay
//! from being delivered twice. This module only carries the bytes.
//!
//! # Secrets
//!
//! Every type holding key material zeroes it on drop. DH results of all zeros (a low-order peer
//! key) abort the handshake with [`Error::InvalidPublicKey`]. Tag checks are constant time
//! (in `kin-crypto`).

use crate::wire::packet::{
    ADDRESS_LEN, HandshakeInit, HandshakeResp, KEM_CT_LEN, KEM_EK_LEN, KEY_LEN, NAME_HASH_LEN,
    NO_MTU, PQ_ID_LEN, TAG_LEN, init_header_len, resp_header_len, write_handshake_init_header,
    write_handshake_resp_header,
};
use kin_crypto::aead::{noise_nonce, open_in_place, seal_in_place};
use kin_crypto::blake2s::{Blake2s, blake2s};
use kin_crypto::kdf::hkdf2;
#[cfg(feature = "pq")]
use kin_crypto::ml_kem::{DecapsulationKey, EncapsulationKey};
use kin_crypto::util::{ct_eq, zeroize};
use kin_crypto::x25519::{dh, x25519_base};

/// The Noise protocol name for classical suites (0, 2); its hash is the initial `h` and `ck`.
pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// The Noise protocol name for hybrid PQ suites (1, 3: X25519 + ML-KEM-768, docs/milestone-5.5.md
/// §2.2).
pub const PROTOCOL_NAME_PQ: &[u8] = b"Noise_IK_25519+MLKEM768_ChaChaPoly_BLAKE2s";
/// The Noise protocol name for the suites that also authenticate the initiator with ML-KEM (5,
/// 7, docs/milestone-5.5.md §2.7).
pub const PROTOCOL_NAME_PQ_AUTH: &[u8] = b"Noise_IK_25519+MLKEM768+MLKEMAUTH_ChaChaPoly_BLAKE2s";
/// Start of the prologue: protocol label and version.
pub const PROLOGUE_LABEL: &[u8] = b"kin/0";
/// Full prologue length: label ‖ suite byte ‖ name hash ‖ destination address.
const PROLOGUE_LEN: usize = PROLOGUE_LABEL.len() + 1 + NAME_HASH_LEN + ADDRESS_LEN;

/// Cipher suite carried in [`HandshakeInit::suite`] and bound into the handshake prologue
/// (docs/milestone-5.5.md §2.2, §2.4, §3).
///
/// Every suite is fixed: unknown or disabled suite numbers are refused, never downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Suite {
    /// Classical Noise IK (X25519) + ChaCha20-Poly1305 data packets (default on MCUs).
    #[default]
    ChaCha20Poly1305 = 0,
    /// Hybrid PQ Noise IK (X25519 + ML-KEM-768) + ChaCha20-Poly1305 data packets.
    HybridChaCha20Poly1305 = 1,
    /// Classical Noise IK (X25519) + AES-256-GCM data packets.
    Aes256Gcm = 2,
    /// Hybrid PQ Noise IK (X25519 + ML-KEM-768) + AES-256-GCM data packets (default on PCs with
    /// hardware AES).
    HybridAes256Gcm = 3,
    /// Suite 1, and the initiator authenticated by ML-KEM too: it sends its ML-KEM key in
    /// message 1 (encrypted) and the responder encapsulates to it in message 2
    /// (docs/milestone-5.5.md §2.7).
    HybridAuthChaCha20Poly1305 = 5,
    /// Suite 3 with the initiator authenticated by ML-KEM too.
    HybridAuthAes256Gcm = 7,
}

impl Suite {
    /// Wire byte for this suite.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire suite byte. Returns `None` for any unknown suite.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Suite::ChaCha20Poly1305),
            1 => Some(Suite::HybridChaCha20Poly1305),
            2 => Some(Suite::Aes256Gcm),
            3 => Some(Suite::HybridAes256Gcm),
            5 => Some(Suite::HybridAuthChaCha20Poly1305),
            7 => Some(Suite::HybridAuthAes256Gcm),
            _ => None,
        }
    }

    /// True for hybrid post-quantum suites (`1`, `3`, `5` and `7`).
    pub const fn is_pq(self) -> bool {
        self.as_u8() & 1 != 0
    }

    /// True for the suites that authenticate the initiator with ML-KEM too (`5` and `7`).
    pub const fn is_pq_auth(self) -> bool {
        self.as_u8() & 4 != 0
    }

    /// True for suites that encrypt data packets with AES-256-GCM (`2`, `3` and `7`).
    pub const fn uses_aes_gcm(self) -> bool {
        self.as_u8() & 2 != 0
    }

    /// The suite with the same key exchange and `aes` choosing the data cipher.
    pub const fn with_aes_gcm(self, aes: bool) -> Self {
        match (self.as_u8() & !2) | if aes { 2 } else { 0 } {
            0 => Suite::ChaCha20Poly1305,
            1 => Suite::HybridChaCha20Poly1305,
            2 => Suite::Aes256Gcm,
            3 => Suite::HybridAes256Gcm,
            5 => Suite::HybridAuthChaCha20Poly1305,
            _ => Suite::HybridAuthAes256Gcm,
        }
    }
}

/// Raw Noise message 1 without payload: `e` ‖ `enc(s)`.
const MSG1_FIXED: usize = KEY_LEN + KEY_LEN + TAG_LEN;
/// Raw PQ Noise message 1 without payload: `e` ‖ `ct_kem` ‖ `enc(s)`.
#[cfg(feature = "pq")]
const MSG1_PQ_FIXED: usize = KEY_LEN + KEM_CT_LEN + KEY_LEN + TAG_LEN;
/// What message 1 of suites 5 and 7 adds after `ss`: the initiator's ML-KEM key and ML-DSA key
/// hash, encrypted (`enc(ek ‖ dsa_hash)`).
pub const AUTH_KEYS_LEN: usize = KEM_EK_LEN + PQ_ID_LEN;
/// Raw Noise message 2 without payload: `e`.
const MSG2_FIXED: usize = KEY_LEN;
/// Wire length of a classical handshake initiation with a `label_len`-byte reverse label carrying
/// `payload_len` plaintext bytes (includes the 1-byte cipher suite).
pub const fn init_len(label_len: usize, payload_len: usize) -> usize {
    init_header_len(label_len) + 1 + MSG1_FIXED + payload_len + TAG_LEN
}

/// Wire length of a handshake initiation for `suite` (adds [`KEM_CT_LEN`] = 1 088 bytes for
/// hybrid PQ suites `1` and `3`).
pub const fn init_len_for_suite(suite: Suite, label_len: usize, payload_len: usize) -> usize {
    init_len(label_len, payload_len)
        + if suite.is_pq() { KEM_CT_LEN } else { 0 }
        + if suite.is_pq_auth() {
            AUTH_KEYS_LEN + TAG_LEN
        } else {
            0
        }
}

/// Wire length of a handshake response with `label_len`- and `forward_label_len`-byte labels
/// carrying `payload_len` plaintext bytes.
pub const fn resp_len(label_len: usize, forward_label_len: usize, payload_len: usize) -> usize {
    resp_header_len(label_len, forward_label_len) + MSG2_FIXED + payload_len + TAG_LEN
}

/// [`resp_len`] for `suite`: suites 5 and 7 add the [`KEM_CT_LEN`]-byte ciphertext
/// encapsulated to the initiator's key.
pub const fn resp_len_for_suite(
    suite: Suite,
    label_len: usize,
    forward_label_len: usize,
    payload_len: usize,
) -> usize {
    resp_len(label_len, forward_label_len, payload_len)
        + if suite.is_pq_auth() { KEM_CT_LEN } else { 0 }
}

/// Why a handshake step failed. The node drops the packet in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The packet doesn't parse.
    Wire(crate::wire::Error),
    /// An AEAD tag didn't verify: tampered bytes, wrong keys, or wrong prologue.
    Decrypt,
    /// A DH result was all zeros: the peer sent a low-order public key.
    InvalidPublicKey,
    /// The output buffer is too small.
    BufferTooSmall,
    /// The response's echoed link ID isn't ours.
    LinkIdMismatch,
    /// [`Initiator::write_init`] was called twice.
    AlreadySent,
    /// [`Initiator::read_resp`] was called before [`Initiator::write_init`].
    NotSent,
    /// The initiation's cipher suite byte is unknown or disabled locally (refused, never
    /// downgraded).
    UnsupportedSuite,
}

impl From<crate::wire::Error> for Error {
    fn from(e: crate::wire::Error) -> Self {
        Error::Wire(e)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Wire(e) => write!(f, "handshake packet: {e}"),
            Error::Decrypt => f.write_str("handshake decryption failed"),
            Error::InvalidPublicKey => f.write_str("low-order public key"),
            Error::BufferTooSmall => f.write_str("output buffer too small"),
            Error::LinkIdMismatch => f.write_str("response for another link ID"),
            Error::AlreadySent => f.write_str("handshake initiation already written"),
            Error::NotSent => f.write_str("handshake initiation not written yet"),
            Error::UnsupportedSuite => f.write_str("unsupported cipher suite"),
        }
    }
}

/// The outcome of a completed handshake: the two transport keys, negotiated suite and the
/// transcript hash.
///
/// `send_key` encrypts what this side sends, `recv_key` decrypts what it receives (the
/// initiator's `send_key` is the responder's `recv_key`). `handshake_hash` is the final `h`, a
/// unique identifier of this handshake (useful for channel binding) but not a secret: anyone who
/// saw both handshake messages can compute it. `path_key` is the secret to authenticate path
/// control with (re-routes, hole punching). Keys are zeroed on drop.
pub struct HandshakeResult {
    /// Key for packets this side sends.
    pub send_key: [u8; 32],
    /// Key for packets this side receives.
    pub recv_key: [u8; 32],
    /// The final handshake hash `h` (public).
    pub handshake_hash: [u8; 32],
    /// A secret both ends share besides the transport keys, for authenticating path control
    /// (re-routes, hole-punching tokens): `HKDF(ck, "kin path")`, from the chaining key like
    /// the transport keys (docs/model: the Tamarin model found re-routes forgeable when this
    /// came from the public `handshake_hash`).
    pub path_key: [u8; 32],
    /// Data-packet cipher suite bound into this handshake.
    pub suite: Suite,
}

impl core::fmt::Debug for HandshakeResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeResult")
            .field("suite", &self.suite)
            .field("handshake_hash", &self.handshake_hash)
            .finish_non_exhaustive()
    }
}

impl Drop for HandshakeResult {
    fn drop(&mut self) {
        zeroize(&mut self.send_key);
        zeroize(&mut self.recv_key);
        zeroize(&mut self.path_key);
    }
}

// ---------------------------------------------------------------------------------------------
// Noise SymmetricState (spec §5.2) with the CipherState (§5.1) folded in
// ---------------------------------------------------------------------------------------------

/// The Noise `SymmetricState`: chaining key `ck`, transcript hash `h`, and the current
/// `CipherState` (key `k`, nonce `n`).
#[derive(Clone)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    k: [u8; 32],
    has_key: bool,
    n: u64,
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        zeroize(&mut self.ck);
        zeroize(&mut self.k);
        zeroize(&mut self.h);
    }
}

impl SymmetricState {
    /// `InitializeSymmetric(protocol_name)`: the name is longer than 32 bytes, so
    /// `h = HASH(name)`; `ck = h`; no key yet.
    fn new_with_name(protocol_name: &[u8]) -> Self {
        let h = blake2s(protocol_name);
        SymmetricState {
            ck: h,
            h,
            k: [0; 32],
            has_key: false,
            n: 0,
        }
    }

    fn new() -> Self {
        Self::new_with_name(PROTOCOL_NAME)
    }

    /// `MixHash(data)`: `h = HASH(h ‖ data)`.
    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Blake2s::new(32);
        hasher.update(&self.h);
        hasher.update(data);
        hasher.finalize(&mut self.h);
    }

    /// `MixKey(ikm)`: `ck, k = HKDF(ck, ikm, 2)`, `n = 0`. The DH result `ikm` is wiped.
    fn mix_key(&mut self, ikm: &mut [u8; 32]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        zeroize(ikm);
        self.ck = ck;
        self.k = k;
        self.has_key = true;
        self.n = 0;
    }

    /// `MixKey(DH(secret, public))`, aborting on an all-zero DH result.
    fn mix_dh(&mut self, secret: &[u8; 32], public: &[u8; 32]) -> Result<(), Error> {
        let mut shared = dh(secret, public).ok_or(Error::InvalidPublicKey)?;
        self.mix_key(&mut shared);
        Ok(())
    }

    /// `EncryptAndHash`: `buf[..pt_len]` holds the plaintext; on return `buf[..pt_len + 16]`
    /// holds `ENCRYPT(k, n++, ad = h, plaintext)` and `h` has absorbed it. Returns the
    /// ciphertext length. (IK always has a key by the time it encrypts, but without one Noise
    /// sends the plaintext as is, and so do we.)
    fn encrypt_and_hash(&mut self, buf: &mut [u8], pt_len: usize) -> Result<usize, Error> {
        if !self.has_key {
            self.mix_hash(&buf[..pt_len]);
            return Ok(pt_len);
        }
        let ct_len = pt_len + TAG_LEN;
        if buf.len() < ct_len {
            return Err(Error::BufferTooSmall);
        }
        let (pt, rest) = buf.split_at_mut(pt_len);
        let tag = seal_in_place(&self.k, &noise_nonce(self.n), &self.h, pt);
        rest[..TAG_LEN].copy_from_slice(&tag);
        self.n += 1;
        self.mix_hash(&buf[..ct_len]);
        Ok(ct_len)
    }

    /// `DecryptAndHash`: decrypts `ct` (tag included) into `out`, returning the plaintext
    /// length. `h` absorbs the ciphertext only if the tag verifies.
    fn decrypt_and_hash(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if !self.has_key {
            let out = out.get_mut(..ct.len()).ok_or(Error::BufferTooSmall)?;
            out.copy_from_slice(ct);
            self.mix_hash(ct);
            return Ok(ct.len());
        }
        let pt_len = ct.len().checked_sub(TAG_LEN).ok_or(Error::Decrypt)?;
        let out = out.get_mut(..pt_len).ok_or(Error::BufferTooSmall)?;
        out.copy_from_slice(&ct[..pt_len]);
        let tag: &[u8; TAG_LEN] = ct[pt_len..].try_into().map_err(|_| Error::Decrypt)?;
        open_in_place(&self.k, &noise_nonce(self.n), &self.h, out, tag)
            .map_err(|_| Error::Decrypt)?;
        self.n += 1;
        self.mix_hash(ct);
        Ok(pt_len)
    }

    /// `Split()`: `k1, k2 = HKDF(ck, "", 2)`. The initiator sends with `k1`, the responder with
    /// `k2`.
    fn split(&self, initiator: bool, suite: Suite) -> HandshakeResult {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        let (send_key, recv_key) = if initiator { (k1, k2) } else { (k2, k1) };
        let (path_key, _) = hkdf2(&self.ck, b"kin path");
        HandshakeResult {
            send_key,
            recv_key,
            path_key,
            handshake_hash: self.h,
            suite,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Noise IK core on raw messages (no retirust framing; checked against the Noise test vectors)
// ---------------------------------------------------------------------------------------------

/// Start of either side: `InitializeSymmetric`, `MixHash(prologue)`, then the pre-message
/// `<- s`: `MixHash(responder static public)`.
fn initialize(prologue: &[u8], responder_static_public: &[u8; 32]) -> SymmetricState {
    let mut st = SymmetricState::new();
    st.mix_hash(prologue);
    st.mix_hash(responder_static_public);
    st
}

/// PQ pre-message: `InitializeSymmetric(PROTOCOL_NAME_PQ)`, `MixHash(prologue)`,
/// `MixHash(responder_x25519_pk)`, `MixHash(responder_mlkem_ek)`.
#[cfg(feature = "pq")]
fn initialize_pq(
    suite: Suite,
    prologue: &[u8],
    responder_static_public: &[u8; 32],
    responder_kem_ek: &EncapsulationKey,
) -> SymmetricState {
    let mut st = SymmetricState::new_with_name(if suite.is_pq_auth() {
        PROTOCOL_NAME_PQ_AUTH
    } else {
        PROTOCOL_NAME_PQ
    });
    st.mix_hash(prologue);
    st.mix_hash(responder_static_public);
    st.mix_hash(responder_kem_ek.as_bytes());
    st
}

/// Initiator writes PQ message 1 (`-> e, es, ekem, s, ss` + payload) into `out`.
#[cfg(feature = "pq")]
#[allow(clippy::too_many_arguments)]
fn write_msg1_pq(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    s_secret: &[u8; 32],
    rs: &[u8; 32],
    remote_ek: &EncapsulationKey,
    kem_rand: &[u8; 32],
    local_auth: Option<(&EncapsulationKey, &[u8; PQ_ID_LEN])>,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let auth_len = if local_auth.is_some() {
        AUTH_KEYS_LEN + TAG_LEN
    } else {
        0
    };
    let total = MSG1_PQ_FIXED + auth_len + payload.len() + TAG_LEN;
    if out.len() < total {
        return Err(Error::BufferTooSmall);
    }
    // e
    let e_public = x25519_base(e_secret);
    out[..KEY_LEN].copy_from_slice(&e_public);
    st.mix_hash(&e_public);
    // es
    st.mix_dh(e_secret, rs)?;
    // ekem: encapsulate to responder's ML-KEM-768 key, mix ct into h and ss into ck BEFORE enc(s)
    let (ct, mut ss) = remote_ek.encapsulate(kem_rand);
    out[KEY_LEN..KEY_LEN + KEM_CT_LEN].copy_from_slice(&ct);
    st.mix_hash(&ct);
    st.mix_key(&mut ss);
    // s (now PQ-encrypted)
    let s_off = KEY_LEN + KEM_CT_LEN;
    let mut s_public = x25519_base(s_secret);
    out[s_off..s_off + KEY_LEN].copy_from_slice(&s_public);
    zeroize(&mut s_public);
    st.encrypt_and_hash(&mut out[s_off..MSG1_PQ_FIXED], KEY_LEN)?;
    // ss
    st.mix_dh(s_secret, rs)?;
    // skem (suites 5, 7): our ML-KEM key and ML-DSA key hash, for the responder to
    // encapsulate to in message 2
    if let Some((ek, dsa_hash)) = local_auth {
        let a = &mut out[MSG1_PQ_FIXED..MSG1_PQ_FIXED + auth_len];
        a[..KEM_EK_LEN].copy_from_slice(ek.as_bytes());
        a[KEM_EK_LEN..AUTH_KEYS_LEN].copy_from_slice(dsa_hash);
        st.encrypt_and_hash(a, AUTH_KEYS_LEN)?;
    }
    // payload (PQ-encrypted)
    let p = &mut out[MSG1_PQ_FIXED + auth_len..total];
    p[..payload.len()].copy_from_slice(payload);
    st.encrypt_and_hash(p, payload.len())?;
    Ok(total)
}

/// The initiator's keys a responder learns from message 1 of suites 5 and 7.
#[cfg(feature = "pq")]
pub(crate) struct PeerAuth {
    ek: EncapsulationKey,
    dsa_hash: [u8; PQ_ID_LEN],
}

/// Responder reads PQ message 1 (`-> e, es, ekem, s, ss` + payload, and `skem` before the
/// payload when `auth`).
#[cfg(feature = "pq")]
#[allow(clippy::type_complexity)]
fn read_msg1_pq(
    st: &mut SymmetricState,
    s_secret: &[u8; 32],
    local_dk: &DecapsulationKey,
    auth: bool,
    msg: &[u8],
    payload_out: &mut [u8],
) -> Result<([u8; 32], [u8; 32], Option<PeerAuth>, usize), Error> {
    let auth_len = if auth { AUTH_KEYS_LEN + TAG_LEN } else { 0 };
    if msg.len() < MSG1_PQ_FIXED + auth_len + TAG_LEN {
        return Err(Error::Wire(crate::wire::Error::UnexpectedEnd));
    }
    // e
    let re: [u8; 32] = msg[..KEY_LEN].try_into().map_err(|_| Error::Decrypt)?;
    st.mix_hash(&re);
    // es
    st.mix_dh(s_secret, &re)?;
    // ekem: decapsulate in constant time (implicit rejection on tampered ct fails enc(s) below)
    let ct: &[u8; KEM_CT_LEN] = msg[KEY_LEN..KEY_LEN + KEM_CT_LEN]
        .try_into()
        .map_err(|_| Error::Decrypt)?;
    st.mix_hash(ct);
    let mut ss = local_dk.decapsulate(ct);
    st.mix_key(&mut ss);
    // s
    let s_off = KEY_LEN + KEM_CT_LEN;
    let mut rs = [0u8; 32];
    st.decrypt_and_hash(&msg[s_off..MSG1_PQ_FIXED], &mut rs)?;
    // ss
    st.mix_dh(s_secret, &rs)?;
    // skem
    let peer = if auth {
        let mut keys = [0u8; AUTH_KEYS_LEN];
        st.decrypt_and_hash(&msg[MSG1_PQ_FIXED..MSG1_PQ_FIXED + auth_len], &mut keys)?;
        let ek_bytes: &[u8; KEM_EK_LEN] =
            keys[..KEM_EK_LEN].try_into().map_err(|_| Error::Decrypt)?;
        // FIPS 203 §7.2 input check: a malformed key is refused, never encapsulated to.
        let ek = EncapsulationKey::from_bytes(ek_bytes).map_err(|_| Error::InvalidPublicKey)?;
        let mut dsa_hash = [0u8; PQ_ID_LEN];
        dsa_hash.copy_from_slice(&keys[KEM_EK_LEN..]);
        Some(PeerAuth { ek, dsa_hash })
    } else {
        None
    };
    // payload
    let n = st.decrypt_and_hash(&msg[MSG1_PQ_FIXED + auth_len..], payload_out)?;
    Ok((re, rs, peer, n))
}

/// Initiator writes message 1 (`-> e, es, s, ss` + payload) into `out` and returns its length.
fn write_msg1(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    s_secret: &[u8; 32],
    rs: &[u8; 32],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let total = MSG1_FIXED + payload.len() + TAG_LEN;
    if out.len() < total {
        return Err(Error::BufferTooSmall);
    }
    // e
    let e_public = x25519_base(e_secret);
    out[..KEY_LEN].copy_from_slice(&e_public);
    st.mix_hash(&e_public);
    // es
    st.mix_dh(e_secret, rs)?;
    // s
    let mut s_public = x25519_base(s_secret);
    out[KEY_LEN..2 * KEY_LEN].copy_from_slice(&s_public);
    zeroize(&mut s_public);
    st.encrypt_and_hash(&mut out[KEY_LEN..MSG1_FIXED], KEY_LEN)?;
    // ss
    st.mix_dh(s_secret, rs)?;
    // payload
    let p = &mut out[MSG1_FIXED..total];
    p[..payload.len()].copy_from_slice(payload);
    st.encrypt_and_hash(p, payload.len())?;
    Ok(total)
}

/// Responder reads message 1. Returns the initiator's ephemeral and static public keys and the
/// payload length written to `payload_out`.
fn read_msg1(
    st: &mut SymmetricState,
    s_secret: &[u8; 32],
    msg: &[u8],
    payload_out: &mut [u8],
) -> Result<([u8; 32], [u8; 32], usize), Error> {
    if msg.len() < MSG1_FIXED + TAG_LEN {
        return Err(Error::Wire(crate::wire::Error::UnexpectedEnd));
    }
    // e
    let re: [u8; 32] = msg[..KEY_LEN].try_into().map_err(|_| Error::Decrypt)?;
    st.mix_hash(&re);
    // es (responder side: DH(s, re))
    st.mix_dh(s_secret, &re)?;
    // s
    let mut rs = [0u8; 32];
    st.decrypt_and_hash(&msg[KEY_LEN..MSG1_FIXED], &mut rs)?;
    // ss
    st.mix_dh(s_secret, &rs)?;
    // payload
    let n = st.decrypt_and_hash(&msg[MSG1_FIXED..], payload_out)?;
    Ok((re, rs, n))
}

/// Responder writes message 2 (`<- e, ee, se` + payload) into `out` and returns its length.
fn write_msg2(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    re: &[u8; 32],
    rs: &[u8; 32],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let total = MSG2_FIXED + payload.len() + TAG_LEN;
    if out.len() < total {
        return Err(Error::BufferTooSmall);
    }
    // e
    let e_public = x25519_base(e_secret);
    out[..KEY_LEN].copy_from_slice(&e_public);
    st.mix_hash(&e_public);
    // ee
    st.mix_dh(e_secret, re)?;
    // se (responder side: DH(e, rs))
    st.mix_dh(e_secret, rs)?;
    // payload
    let p = &mut out[MSG2_FIXED..total];
    p[..payload.len()].copy_from_slice(payload);
    st.encrypt_and_hash(p, payload.len())?;
    Ok(total)
}

/// Initiator reads message 2 and returns the payload length written to `payload_out`.
fn read_msg2(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    s_secret: &[u8; 32],
    msg: &[u8],
    payload_out: &mut [u8],
) -> Result<usize, Error> {
    if msg.len() < MSG2_FIXED + TAG_LEN {
        return Err(Error::Wire(crate::wire::Error::UnexpectedEnd));
    }
    // e
    let re: [u8; 32] = msg[..KEY_LEN].try_into().map_err(|_| Error::Decrypt)?;
    st.mix_hash(&re);
    // ee
    st.mix_dh(e_secret, &re)?;
    // se (initiator side: DH(s, re))
    st.mix_dh(s_secret, &re)?;
    // payload
    st.decrypt_and_hash(&msg[MSG2_FIXED..], payload_out)
}

/// Responder writes message 2 of suites 5 and 7 (`<- e, ee, se, ekem_i` + payload): after `se`,
/// a ciphertext encapsulated to the initiator's ML-KEM key, `MixHash(ct)`, `MixKey(ss)`.
#[cfg(feature = "pq")]
#[allow(clippy::too_many_arguments)]
fn write_msg2_auth(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    re: &[u8; 32],
    rs: &[u8; 32],
    peer_ek: &EncapsulationKey,
    kem_rand: &[u8; 32],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let total = MSG2_FIXED + KEM_CT_LEN + payload.len() + TAG_LEN;
    if out.len() < total {
        return Err(Error::BufferTooSmall);
    }
    let e_public = x25519_base(e_secret);
    out[..KEY_LEN].copy_from_slice(&e_public);
    st.mix_hash(&e_public);
    st.mix_dh(e_secret, re)?;
    st.mix_dh(e_secret, rs)?;
    let (ct, mut ss) = peer_ek.encapsulate(kem_rand);
    out[MSG2_FIXED..MSG2_FIXED + KEM_CT_LEN].copy_from_slice(&ct);
    st.mix_hash(&ct);
    st.mix_key(&mut ss);
    let p = &mut out[MSG2_FIXED + KEM_CT_LEN..total];
    p[..payload.len()].copy_from_slice(payload);
    st.encrypt_and_hash(p, payload.len())?;
    Ok(total)
}

/// Initiator reads message 2 of suites 5 and 7, decapsulating with its own ML-KEM key.
#[cfg(feature = "pq")]
fn read_msg2_auth(
    st: &mut SymmetricState,
    e_secret: &[u8; 32],
    s_secret: &[u8; 32],
    local_dk: &DecapsulationKey,
    msg: &[u8],
    payload_out: &mut [u8],
) -> Result<usize, Error> {
    if msg.len() < MSG2_FIXED + KEM_CT_LEN + TAG_LEN {
        return Err(Error::Wire(crate::wire::Error::UnexpectedEnd));
    }
    let re: [u8; 32] = msg[..KEY_LEN].try_into().map_err(|_| Error::Decrypt)?;
    st.mix_hash(&re);
    st.mix_dh(e_secret, &re)?;
    st.mix_dh(s_secret, &re)?;
    let ct: &[u8; KEM_CT_LEN] = msg[MSG2_FIXED..MSG2_FIXED + KEM_CT_LEN]
        .try_into()
        .map_err(|_| Error::Decrypt)?;
    st.mix_hash(ct);
    let mut ss = local_dk.decapsulate(ct);
    st.mix_key(&mut ss);
    st.decrypt_and_hash(&msg[MSG2_FIXED + KEM_CT_LEN..], payload_out)
}

/// `b"kin/0" ‖ suite ‖ name_hash ‖ dest_address`.
fn prologue(
    suite: Suite,
    name_hash: &[u8; NAME_HASH_LEN],
    dest: &[u8; ADDRESS_LEN],
) -> [u8; PROLOGUE_LEN] {
    let mut p = [0u8; PROLOGUE_LEN];
    let (label, rest) = p.split_at_mut(PROLOGUE_LABEL.len());
    label.copy_from_slice(PROLOGUE_LABEL);
    rest[0] = suite.as_u8();
    rest[1..1 + NAME_HASH_LEN].copy_from_slice(name_hash);
    rest[1 + NAME_HASH_LEN..].copy_from_slice(dest);
    p
}

/// Whether this build/CPU enables hardware AES-256-GCM by default.
fn default_allow_aes_gcm() -> bool {
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    {
        kin_crypto::aes_gcm::has_hardware_aes()
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        false
    }
}

/// The initiator's 1.2 KB key on the heap where there is one, so `PendingResponder` stays small
/// on the stack.
#[cfg(feature = "pq")]
mod alloc_or_inline {
    #[cfg(feature = "alloc")]
    pub(crate) type Boxed<T> = alloc::boxed::Box<T>;
    #[cfg(not(feature = "alloc"))]
    pub(crate) struct Boxed<T>(T);
    #[cfg(not(feature = "alloc"))]
    impl<T> Boxed<T> {
        pub(crate) fn new(t: T) -> Self {
            Boxed(t)
        }
    }
    #[cfg(not(feature = "alloc"))]
    impl<T> core::ops::Deref for Boxed<T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.0
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Public API with retirust framing
// ---------------------------------------------------------------------------------------------

/// The initiating side of a handshake.
///
/// Create it with [`Initiator::new`] (suite 0) or [`Initiator::new_with_suite`], send
/// [`Initiator::write_init`]'s packet, then feed the response to [`Initiator::read_resp`]. A
/// response that fails to verify leaves the initiator untouched, so a forged packet can't abort a
/// handshake in progress; the caller keeps waiting (or times out).
pub struct Initiator {
    s_secret: [u8; 32],
    e_secret: [u8; 32],
    rs: [u8; 32],
    name_hash: [u8; NAME_HASH_LEN],
    suite: Suite,
    /// The symmetric state after message 1, or `None` before it is written.
    state: Option<SymmetricState>,
}

impl core::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Initiator")
            .field("remote_static", &self.rs)
            .field("suite", &self.suite)
            .field("sent", &self.state.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for Initiator {
    fn drop(&mut self) {
        zeroize(&mut self.s_secret);
        zeroize(&mut self.e_secret);
    }
}

impl Initiator {
    /// Prepares a suite-0 (ChaCha20-Poly1305) handshake with the destination whose static X25519
    /// key is `remote_static_public` and whose name hash is `name_hash`.
    ///
    /// `local_static_secret` is our X25519 static secret; `ephemeral_secret` must be 32 fresh
    /// random bytes, never reused.
    pub fn new(
        local_static_secret: &[u8; 32],
        remote_static_public: &[u8; 32],
        name_hash: &[u8; NAME_HASH_LEN],
        ephemeral_secret: [u8; 32],
    ) -> Self {
        Self::new_with_suite(
            local_static_secret,
            remote_static_public,
            name_hash,
            ephemeral_secret,
            Suite::ChaCha20Poly1305,
        )
    }

    /// Prepares a handshake using `suite` (bound into the handshake initiation and prologue).
    pub fn new_with_suite(
        local_static_secret: &[u8; 32],
        remote_static_public: &[u8; 32],
        name_hash: &[u8; NAME_HASH_LEN],
        ephemeral_secret: [u8; 32],
        suite: Suite,
    ) -> Self {
        Initiator {
            s_secret: *local_static_secret,
            e_secret: ephemeral_secret,
            rs: *remote_static_public,
            name_hash: *name_hash,
            suite,
            state: None,
        }
    }

    /// The cipher suite chosen for this handshake.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Writes the [`HandshakeInit`] packet (`-> e, es, s, ss`) addressed to `dest_address`
    /// into `out` and returns its length ([`init_len`]). `reverse_label` is our link ID (the
    /// one in `payload`); `min_rate` the least path rate we accept ([`crate::wire::rate`]).
    ///
    /// `payload` is the encoded transport parameters. It is encrypted, but under keys that
    /// don't yet include a fresh responder contribution, so it lacks forward secrecy against
    /// the responder's static key being stolen later and can be replayed: put nothing there
    /// that must not be (this is also where opt-in 0-RTT data would go, see module docs).
    ///
    /// Errors: [`Error::AlreadySent`], [`Error::BufferTooSmall`], [`Error::InvalidPublicKey`]
    /// if the remote static key is low-order, [`Error::Wire`] for a bad label length.
    pub fn write_init(
        &mut self,
        payload: &[u8],
        out: &mut [u8],
        dest_address: &[u8; ADDRESS_LEN],
        reverse_label: &[u8],
        min_rate: u8,
    ) -> Result<usize, Error> {
        if self.suite.is_pq() {
            return Err(Error::UnsupportedSuite);
        }
        if self.state.is_some() {
            return Err(Error::AlreadySent);
        }
        let total = init_len(reverse_label.len(), payload.len());
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }
        let mut st = initialize(
            &prologue(self.suite, &self.name_hash, dest_address),
            &self.rs,
        );
        let hl = write_handshake_init_header(
            out,
            0,
            min_rate,
            [crate::wire::rate::UNLIMITED; 2],
            NO_MTU,
            dest_address,
            reverse_label,
        )?;
        out[hl] = self.suite.as_u8();
        write_msg1(
            &mut st,
            &self.e_secret,
            &self.s_secret,
            &self.rs,
            payload,
            &mut out[hl + 1..total],
        )?;
        self.state = Some(st);
        Ok(total)
    }

    /// Writes a hybrid PQ [`HandshakeInit`] (`suite` `1` or `3`: `-> e, es, ekem, s, ss`),
    /// encapsulating to `remote_ek` with 32 random bytes `kem_rand`. Suites `5` and `7` also need
    /// `local_auth`, our own ML-KEM key and ML-DSA key hash (`-> e, es, ekem, s, ss, skem`).
    #[cfg(feature = "pq")]
    #[allow(clippy::too_many_arguments)]
    pub fn write_init_pq(
        &mut self,
        remote_ek: &EncapsulationKey,
        kem_rand: &[u8; 32],
        local_auth: Option<(&EncapsulationKey, &[u8; PQ_ID_LEN])>,
        payload: &[u8],
        out: &mut [u8],
        dest_address: &[u8; ADDRESS_LEN],
        reverse_label: &[u8],
        min_rate: u8,
    ) -> Result<usize, Error> {
        if !self.suite.is_pq() || self.suite.is_pq_auth() != local_auth.is_some() {
            return Err(Error::UnsupportedSuite);
        }
        if self.state.is_some() {
            return Err(Error::AlreadySent);
        }
        let total = init_len_for_suite(self.suite, reverse_label.len(), payload.len());
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }
        let mut st = initialize_pq(
            self.suite,
            &prologue(self.suite, &self.name_hash, dest_address),
            &self.rs,
            remote_ek,
        );
        let hl = write_handshake_init_header(
            out,
            0,
            min_rate,
            [crate::wire::rate::UNLIMITED; 2],
            NO_MTU,
            dest_address,
            reverse_label,
        )?;
        out[hl] = self.suite.as_u8();
        write_msg1_pq(
            &mut st,
            &self.e_secret,
            &self.s_secret,
            &self.rs,
            remote_ek,
            kem_rand,
            local_auth,
            payload,
            &mut out[hl + 1..total],
        )?;
        self.state = Some(st);
        Ok(total)
    }

    /// Reads the [`HandshakeResp`] packet (`<- e, ee, se`), decrypting its payload into
    /// `payload_out`. `local_link_id` is the link ID we sent in our payload; the response must
    /// echo it. Returns the transport keys and the payload length.
    ///
    /// On error the initiator is unchanged and may be given another response.
    pub fn read_resp(
        &self,
        bytes: &[u8],
        local_link_id: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(HandshakeResult, usize), Error> {
        if self.suite.is_pq_auth() {
            return Err(Error::UnsupportedSuite);
        }
        let mut st = self.state.clone().ok_or(Error::NotSent)?;
        let resp = HandshakeResp::parse(bytes, local_link_id.len())?;
        if !ct_eq(resp.label, local_link_id) {
            return Err(Error::LinkIdMismatch);
        }
        let msg = &bytes[resp.header_len()..];
        let n = read_msg2(&mut st, &self.e_secret, &self.s_secret, msg, payload_out)?;
        Ok((st.split(true, self.suite), n))
    }

    /// [`Self::read_resp`] for every suite: suites `5` and `7` need our ML-KEM decapsulation
    /// key `local_dk` (`<- e, ee, se, ekem_i`).
    #[cfg(feature = "pq")]
    pub fn read_resp_pq(
        &self,
        bytes: &[u8],
        local_link_id: &[u8],
        payload_out: &mut [u8],
        local_dk: Option<&DecapsulationKey>,
    ) -> Result<(HandshakeResult, usize), Error> {
        if !self.suite.is_pq_auth() {
            return self.read_resp(bytes, local_link_id, payload_out);
        }
        let dk = local_dk.ok_or(Error::UnsupportedSuite)?;
        let mut st = self.state.clone().ok_or(Error::NotSent)?;
        let resp = HandshakeResp::parse(bytes, local_link_id.len())?;
        if !ct_eq(resp.label, local_link_id) {
            return Err(Error::LinkIdMismatch);
        }
        let msg = &bytes[resp.header_len()..];
        let n = read_msg2_auth(
            &mut st,
            &self.e_secret,
            &self.s_secret,
            dk,
            msg,
            payload_out,
        )?;
        Ok((st.split(true, self.suite), n))
    }
}

/// A responder that has accepted a handshake initiation and still has to answer it.
pub struct PendingResponder {
    state: SymmetricState,
    re: [u8; 32],
    rs: [u8; 32],
    suite: Suite,
    /// Suites 5 and 7: the initiator's ML-KEM key and ML-DSA key hash.
    #[cfg(feature = "pq")]
    peer_auth: Option<alloc_or_inline::Boxed<PeerAuth>>,
}

impl core::fmt::Debug for PendingResponder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingResponder")
            .field("remote_static", &self.rs)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// The responding side of a handshake: [`Responder::read_init`] (or
/// [`Responder::read_init_with_aes`]), then [`PendingResponder::write_resp`].
#[derive(Debug)]
pub struct Responder;

impl Responder {
    /// Reads a [`HandshakeInit`] packet (`-> e, es, s, ss`) addressed to the destination whose
    /// static X25519 secret is `local_static_secret` and name hash is `name_hash`, decrypting
    /// its payload into `payload_out`.
    ///
    /// Accepts suite 0 always, and suite 2 when this build and CPU support hardware AES-256-GCM.
    /// Unknown or disabled suites return [`Error::UnsupportedSuite`] without downgrading.
    ///
    /// The DoS note of §5 applies: this costs the responder three DH operations, so rate-limit
    /// before calling.
    pub fn read_init(
        local_static_secret: &[u8; 32],
        name_hash: &[u8; NAME_HASH_LEN],
        bytes: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(PendingResponder, [u8; 32], usize), Error> {
        Self::read_init_with_aes(
            local_static_secret,
            name_hash,
            bytes,
            payload_out,
            default_allow_aes_gcm(),
        )
    }

    /// Like [`Self::read_init`], with explicit control over whether AES-256-GCM (suite 2) is
    /// accepted. Unknown or PQ suites return [`Error::UnsupportedSuite`].
    pub fn read_init_with_aes(
        local_static_secret: &[u8; 32],
        name_hash: &[u8; NAME_HASH_LEN],
        bytes: &[u8],
        payload_out: &mut [u8],
        allow_aes_gcm: bool,
    ) -> Result<(PendingResponder, [u8; 32], usize), Error> {
        let init = HandshakeInit::parse(bytes)?;
        let suite = Suite::from_u8(init.suite).ok_or(Error::UnsupportedSuite)?;
        if suite.is_pq() || (suite.uses_aes_gcm() && !allow_aes_gcm) {
            return Err(Error::UnsupportedSuite);
        }
        let mut s_public = x25519_base(local_static_secret);
        let mut st = initialize(&prologue(suite, name_hash, init.destination), &s_public);
        zeroize(&mut s_public);
        let (re, rs, n) = read_msg1(
            &mut st,
            local_static_secret,
            &bytes[init.header_len() + 1..],
            payload_out,
        )?;
        Ok((
            PendingResponder {
                state: st,
                re,
                rs,
                suite,
                #[cfg(feature = "pq")]
                peer_auth: None,
            },
            rs,
            n,
        ))
    }

    /// Reads either a classical (`0`/`2`) or hybrid PQ (`1`/`3`) [`HandshakeInit`].
    ///
    /// - If `pq_required` is true, classical suites (`0`, `2`) are refused (`UnsupportedSuite`).
    /// - If `local_kem` is `None`, hybrid PQ suites (`1`, `3`) are refused (`UnsupportedSuite`).
    /// - If `allow_aes_gcm` is false, AES-256-GCM suites (`2`, `3`) are refused.
    #[cfg(feature = "pq")]
    #[allow(clippy::too_many_arguments)]
    pub fn read_init_pq(
        local_static_secret: &[u8; 32],
        local_kem: Option<(&EncapsulationKey, &DecapsulationKey)>,
        name_hash: &[u8; NAME_HASH_LEN],
        bytes: &[u8],
        payload_out: &mut [u8],
        allow_aes_gcm: bool,
        pq_required: bool,
    ) -> Result<(PendingResponder, [u8; 32], usize), Error> {
        let init = HandshakeInit::parse(bytes)?;
        let suite = Suite::from_u8(init.suite).ok_or(Error::UnsupportedSuite)?;
        if suite.uses_aes_gcm() && !allow_aes_gcm {
            return Err(Error::UnsupportedSuite);
        }
        if !suite.is_pq() {
            if pq_required {
                return Err(Error::UnsupportedSuite);
            }
            return Self::read_init_with_aes(
                local_static_secret,
                name_hash,
                bytes,
                payload_out,
                allow_aes_gcm,
            );
        }
        let Some((ek, dk)) = local_kem else {
            return Err(Error::UnsupportedSuite);
        };
        let mut s_public = x25519_base(local_static_secret);
        let mut st = initialize_pq(
            suite,
            &prologue(suite, name_hash, init.destination),
            &s_public,
            ek,
        );
        zeroize(&mut s_public);
        let (re, rs, peer_auth, n) = read_msg1_pq(
            &mut st,
            local_static_secret,
            dk,
            suite.is_pq_auth(),
            &bytes[init.header_len() + 1..],
            payload_out,
        )?;
        Ok((
            PendingResponder {
                state: st,
                re,
                rs,
                suite,
                peer_auth: peer_auth.map(alloc_or_inline::Boxed::new),
            },
            rs,
            n,
        ))
    }
}

impl PendingResponder {
    /// The cipher suite bound into the initiation we accepted.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Suites 5 and 7: the initiator's post-quantum ID (the hash of the ML-KEM key it sent and
    /// its ML-DSA key hash). The handshake proves it only once the initiator's first transport
    /// packet decrypts: only the holder of that ML-KEM key can derive the session keys.
    #[cfg(feature = "pq")]
    pub fn peer_pq_id(&self) -> Option<crate::identity::PqId> {
        self.peer_auth
            .as_ref()
            .map(|a| crate::identity::PqId::of(a.ek.as_bytes(), &a.dsa_hash))
    }

    /// [`Self::write_resp`] for every suite: suites `5` and `7` encapsulate to the initiator's
    /// ML-KEM key with 32 random bytes `kem_rand`.
    #[cfg(feature = "pq")]
    pub fn write_resp_pq(
        mut self,
        mut ephemeral_secret: [u8; 32],
        kem_rand: &[u8; 32],
        payload: &[u8],
        label: &[u8],
        forward_label: &[u8],
        out: &mut [u8],
    ) -> Result<(HandshakeResult, usize), Error> {
        let Some(auth) = self.peer_auth.take() else {
            return self.write_resp(ephemeral_secret, payload, label, forward_label, out);
        };
        let total = resp_len_for_suite(self.suite, label.len(), forward_label.len(), payload.len());
        let hl = match out
            .get_mut(..total)
            .ok_or(Error::BufferTooSmall)
            .and_then(|o| {
                Ok(write_handshake_resp_header(
                    o,
                    label,
                    forward_label,
                    crate::wire::rate::UNLIMITED,
                    NO_MTU,
                )?)
            }) {
            Ok(hl) => hl,
            Err(e) => {
                zeroize(&mut ephemeral_secret);
                return Err(e);
            }
        };
        let r = write_msg2_auth(
            &mut self.state,
            &ephemeral_secret,
            &self.re,
            &self.rs,
            &auth.ek,
            kem_rand,
            payload,
            &mut out[hl..total],
        );
        zeroize(&mut ephemeral_secret);
        r?;
        Ok((self.state.split(false, self.suite), total))
    }

    /// Writes the [`HandshakeResp`] packet (`<- e, ee, se`) into `out` and returns the
    /// transport keys and the packet length ([`resp_len`]). `label` is the initiation's reverse
    /// label (the initiator's link ID on a direct path); `forward_label` is our own link ID.
    ///
    /// `ephemeral_secret` must be 32 fresh random bytes. The payload is fully forward-secret.
    pub fn write_resp(
        mut self,
        mut ephemeral_secret: [u8; 32],
        payload: &[u8],
        label: &[u8],
        forward_label: &[u8],
        out: &mut [u8],
    ) -> Result<(HandshakeResult, usize), Error> {
        if self.suite.is_pq_auth() {
            zeroize(&mut ephemeral_secret);
            return Err(Error::UnsupportedSuite);
        }
        let total = resp_len(label.len(), forward_label.len(), payload.len());
        let hl = match out
            .get_mut(..total)
            .ok_or(Error::BufferTooSmall)
            .and_then(|o| {
                Ok(write_handshake_resp_header(
                    o,
                    label,
                    forward_label,
                    crate::wire::rate::UNLIMITED,
                    NO_MTU,
                )?)
            }) {
            Ok(hl) => hl,
            Err(e) => {
                zeroize(&mut ephemeral_secret);
                return Err(e);
            }
        };
        let r = write_msg2(
            &mut self.state,
            &ephemeral_secret,
            &self.re,
            &self.rs,
            payload,
            &mut out[hl..total],
        );
        zeroize(&mut ephemeral_secret);
        r?;
        Ok((self.state.split(false, self.suite), total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../tests/vectors/noise/ik_25519_chachapoly_blake2s.txt");

    fn hex(s: &str, out: &mut [u8]) -> usize {
        if s == "-" {
            return 0;
        }
        let b = s.as_bytes();
        assert!(b.len().is_multiple_of(2) && b.len() / 2 <= out.len());
        let nib = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        for i in 0..b.len() / 2 {
            out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        }
        b.len() / 2
    }

    fn key(s: &str) -> [u8; 32] {
        let mut k = [0u8; 32];
        assert_eq!(hex(s, &mut k), 32);
        k
    }

    /// Transport message `i` (0-based after the handshake) in the vectors: even ones go
    /// initiator → responder with nonce i/2.
    fn check_transport(k: &[u8; 32], nonce: u64, pt: &[u8], ct: &[u8]) {
        let mut buf = [0u8; 256];
        buf[..pt.len()].copy_from_slice(pt);
        let tag = seal_in_place(k, &noise_nonce(nonce), &[], &mut buf[..pt.len()]);
        assert_eq!(&buf[..pt.len()], &ct[..pt.len()]);
        assert_eq!(&tag, &ct[pt.len()..]);
    }

    #[test]
    fn noise_test_vectors() {
        let mut checked = 0;
        let mut lines = VECTORS.lines().filter(|l| !l.starts_with('#'));
        while let Some(line) = lines.next() {
            assert!(line.starts_with("vector "));
            let mut prologue_buf = [0u8; 128];
            let mut prologue_len = 0;
            let (mut is, mut ie, mut irs, mut rs_, mut re_) =
                ([0; 32], [0; 32], [0; 32], [0; 32], [0; 32]);
            let mut hh = None;
            let mut msgs: [([u8; 128], usize, [u8; 192], usize); 8] =
                [([0; 128], 0, [0; 192], 0); 8];
            let mut nmsgs = 0;
            for l in lines.by_ref() {
                if l == "end" {
                    break;
                }
                let mut it = l.split(' ');
                match it.next().unwrap() {
                    "init_prologue" => prologue_len = hex(it.next().unwrap(), &mut prologue_buf),
                    "init_static" => is = key(it.next().unwrap()),
                    "init_ephemeral" => ie = key(it.next().unwrap()),
                    "init_remote_static" => irs = key(it.next().unwrap()),
                    "resp_static" => rs_ = key(it.next().unwrap()),
                    "resp_ephemeral" => re_ = key(it.next().unwrap()),
                    "handshake_hash" => hh = Some(key(it.next().unwrap())),
                    "msg" => {
                        let m = &mut msgs[nmsgs];
                        m.1 = hex(it.next().unwrap(), &mut m.0);
                        m.3 = hex(it.next().unwrap(), &mut m.2);
                        nmsgs += 1;
                    }
                    k => panic!("unknown key {k}"),
                }
            }
            assert_eq!(x25519_base(&rs_), irs);
            let prologue = &prologue_buf[..prologue_len];

            // Message 1, both directions.
            let mut ist = initialize(prologue, &irs);
            let mut out = [0u8; 256];
            let n =
                write_msg1(&mut ist, &ie, &is, &irs, &msgs[0].0[..msgs[0].1], &mut out).unwrap();
            assert_eq!(&out[..n], &msgs[0].2[..msgs[0].3], "msg1 ciphertext");
            let mut rst = initialize(prologue, &x25519_base(&rs_));
            let mut pl = [0u8; 128];
            let (_, got_is, pn) = read_msg1(&mut rst, &rs_, &out[..n], &mut pl).unwrap();
            assert_eq!(got_is, x25519_base(&is));
            assert_eq!(&pl[..pn], &msgs[0].0[..msgs[0].1]);

            // Message 2.
            let (re_pub, ri_pub) = (x25519_base(&ie), x25519_base(&is));
            let n = write_msg2(
                &mut rst,
                &re_,
                &re_pub,
                &ri_pub,
                &msgs[1].0[..msgs[1].1],
                &mut out,
            )
            .unwrap();
            assert_eq!(&out[..n], &msgs[1].2[..msgs[1].3], "msg2 ciphertext");
            let pn = read_msg2(&mut ist, &ie, &is, &out[..n], &mut pl).unwrap();
            assert_eq!(&pl[..pn], &msgs[1].0[..msgs[1].1]);

            // Split and the transport messages.
            let ir = ist.split(true, Suite::ChaCha20Poly1305);
            let rr = rst.split(false, Suite::ChaCha20Poly1305);
            // The path-control secret: shared, and not the public handshake hash.
            assert_eq!(ir.path_key, rr.path_key);
            assert_ne!(ir.path_key, ir.handshake_hash);
            assert_ne!(ir.path_key, ir.send_key);
            assert_ne!(ir.path_key, ir.recv_key);
            assert_eq!(ir.send_key, rr.recv_key);
            assert_eq!(ir.recv_key, rr.send_key);
            assert_eq!(ir.handshake_hash, rr.handshake_hash);
            if let Some(hh) = hh {
                assert_eq!(ir.handshake_hash, hh, "handshake hash");
            }
            for (i, m) in msgs[2..nmsgs].iter().enumerate() {
                let k = if i % 2 == 0 {
                    &ir.send_key
                } else {
                    &rr.send_key
                };
                check_transport(k, (i / 2) as u64, &m.0[..m.1], &m.2[..m.3]);
            }
            checked += 1;
        }
        assert_eq!(
            checked, 2,
            "expected the cacophony and snow IK BLAKE2s vectors"
        );
    }
}
