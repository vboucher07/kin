//! Offline sealed messages and bounded message framing (docs/spec/mailbox.md).
use crate::identity::{Address, Identity, NameHash, PublicKey};
use crate::rng::Rng;
use kin_crypto::{aead, blake2s::Blake2s, kdf, util::zeroize, x25519};

/// Mailbox service destination name.
pub const SERVICE: &str = "kin.mailbox";
/// Maximum plaintext size for a sleeping device.
pub const MAX_BODY: usize = 768;
const HEADER: usize = 92;
const OVERHEAD: usize = HEADER + 64 + 16;
/// Maximum sealed message size.
pub const MAX_BOX: usize = MAX_BODY + OVERHEAD;
/// Maximum lifetime in seconds.
pub const WEEK: u64 = 604800;

/// A framing or authentication failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

/// The inbox for an identity, regardless of its current reachability.
pub fn inbox(key: &PublicKey) -> Address {
    Address::derive(key, &NameHash::of("kin.node"))
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    for part in parts {
        h.update(part);
    }
    let mut out = [0; 32];
    h.finalize(&mut out);
    out
}

/// Content identifier for acknowledgments and deduplication.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    hash(&[bytes])
}

/// Construct a pickup or acknowledgment frame.
pub fn request(op: u8, value: &[u8; 32]) -> [u8; 33] {
    let mut bytes = [op; 33];
    bytes[1..].copy_from_slice(value);
    bytes
}

/// Unverified routing metadata. Only the recipient can authenticate the contents.
#[derive(Debug)]
pub struct Envelope<'a> {
    /// Entire sealed value.
    pub bytes: &'a [u8],
    /// Recipient's inbox.
    pub destination: Address,
    /// Claimed sender.
    pub sender: PublicKey,
    /// Exclusive Unix expiry.
    pub expires: u64,
}

/// Check box boundaries without decrypting.
pub fn parse(bytes: &[u8]) -> Result<Envelope<'_>, Invalid> {
    if !(OVERHEAD + 1..=MAX_BOX).contains(&bytes.len()) || !bytes.starts_with(b"KMB1") {
        return Err(Invalid);
    }
    Ok(Envelope {
        bytes,
        destination: Address(bytes[4..20].try_into().map_err(|_| Invalid)?),
        sender: PublicKey(bytes[20..52].try_into().map_err(|_| Invalid)?),
        expires: u64::from_le_bytes(bytes[52..60].try_into().map_err(|_| Invalid)?),
    })
}

/// Client requests. A capability is checked separately by the service.
#[derive(Debug)]
pub enum Request<'a> {
    /// Deposit a sealed message with a capability.
    Deposit(&'a [u8], Envelope<'a>),
    /// Fetch one message.
    Pickup(PublicKey),
    /// Accept a previously offered value.
    Ack([u8; 32]),
}

/// Decode one complete reliable message.
pub fn decode(bytes: &[u8]) -> Result<Request<'_>, Invalid> {
    match bytes {
        [1, lo, hi, rest @ ..] => {
            let n = usize::from(u16::from_le_bytes([*lo, *hi]));
            if !(1..=crate::wire::capability::MAX_LEN).contains(&n) {
                return Err(Invalid);
            }
            let (token, body) = rest.split_at_checked(n).ok_or(Invalid)?;
            Ok(Request::Deposit(token, parse(body)?))
        }
        [2, key @ ..] => Ok(Request::Pickup(PublicKey(
            key.try_into().map_err(|_| Invalid)?,
        ))),
        [3, id @ ..] => Ok(Request::Ack(id.try_into().map_err(|_| Invalid)?)),
        _ => Err(Invalid),
    }
}

fn derive(mut secret: [u8; 32], public: &[u8; 32], header: &[u8]) -> Result<[u8; 32], Invalid> {
    let shared = x25519::dh(&secret, public);
    zeroize(&mut secret);
    let mut shared = shared.ok_or(Invalid)?;
    let (key, mut spare) = kdf::hkdf2(&hash(&[b"kin/mail/1", header]), &shared);
    zeroize(&mut shared);
    zeroize(&mut spare);
    Ok(key)
}

/// Sign and seal one message using fresh randomness. Returns the encoded length.
pub fn seal(
    sender: &Identity,
    recipient: &PublicKey,
    expires: u64,
    body: &[u8],
    rng: &mut impl Rng,
    out: &mut [u8],
) -> Result<usize, Invalid> {
    if !(1..=MAX_BODY).contains(&body.len()) {
        return Err(Invalid);
    }
    let n = body.len() + OVERHEAD;
    let out = out.get_mut(..n).ok_or(Invalid)?;
    let pk = recipient.x25519().ok_or(Invalid)?;
    let mut secret = [0; 32];
    rng.fill_bytes(&mut secret);
    out[..4].copy_from_slice(b"KMB1");
    out[4..20].copy_from_slice(&inbox(recipient).0);
    out[20..52].copy_from_slice(&sender.public_key().0);
    out[52..60].copy_from_slice(&expires.to_le_bytes());
    out[60..HEADER].copy_from_slice(&x25519::x25519_base(&secret));
    let key = derive(secret, &pk, &out[..HEADER]);
    zeroize(&mut secret);
    let mut key = key?;
    let end = HEADER + body.len();
    out[HEADER..end].copy_from_slice(body);
    let sig = sender.sign(&out[..end]);
    out[end..end + 64].copy_from_slice(&sig);
    let (head, rest) = out.split_at_mut(HEADER);
    let tag = aead::seal_in_place(&key, &[0; 12], head, &mut rest[..body.len() + 64]);
    zeroize(&mut key);
    rest[body.len() + 64..].copy_from_slice(&tag);
    Ok(n)
}

/// Authenticate and decrypt in place. Without local time the home enforces expiry.
pub fn open<'a>(
    id: &Identity,
    now: Option<u64>,
    bytes: &'a mut [u8],
) -> Result<(PublicKey, &'a [u8]), Invalid> {
    let env = parse(bytes)?;
    if env.destination != inbox(&id.public_key()) || now.is_some_and(|t| t >= env.expires) {
        return Err(Invalid);
    }
    let sender = env.sender;
    let (head, rest) = bytes.split_at_mut(HEADER);
    let mut key = derive(
        id.x25519_secret(),
        head[60..].try_into().map_err(|_| Invalid)?,
        head,
    )?;
    let (data, tag) = rest.split_at_mut(rest.len() - 16);
    let opened = aead::open_in_place(
        &key,
        &[0; 12],
        head,
        data,
        (&*tag).try_into().map_err(|_| Invalid)?,
    );
    zeroize(&mut key);
    opened.map_err(|_| Invalid)?;
    let end = bytes.len() - 80;
    if !sender.verify(
        &bytes[..end],
        bytes[end..end + 64].try_into().map_err(|_| Invalid)?,
    ) {
        zeroize(&mut bytes[HEADER..]);
        return Err(Invalid);
    }
    Ok((sender, &bytes[HEADER..end]))
}

/// Stop-and-wait pickup for a clockless device on an authenticated home session.
/// Reset this state on disconnect. Only acknowledge after local acceptance.
#[derive(Debug, Default)]
pub struct Pickup {
    awaiting_ack: bool,
}
impl Pickup {
    /// Start a new exchange on wake.
    pub fn start(&mut self, id: &Identity) -> [u8; 33] {
        self.awaiting_ack = false;
        request(2, &id.public_key().0)
    }
    /// Return the next request, or None when drained. Close and retry later
    /// on failure (including local backpressure). Invalid boxes are reported
    /// separately so the application can discard them without executing them.
    pub fn reply(
        &mut self,
        id: &Identity,
        frame: &mut [u8],
        accept: impl FnOnce([u8; 32], Result<(PublicKey, &[u8]), Invalid>) -> bool,
    ) -> Result<Option<[u8; 33]>, Invalid> {
        if self.awaiting_ack {
            return if frame == [0] {
                Ok(Some(self.start(id)))
            } else {
                Err(Invalid)
            };
        }
        match frame {
            [5] => Ok(None),
            [4, bytes @ ..] if bytes.len() <= MAX_BOX => {
                let hash = digest(bytes);
                if !accept(hash, open(id, None, bytes)) {
                    return Err(Invalid);
                }
                self.awaiting_ack = true;
                Ok(Some(request(3, &hash)))
            }
            _ => Err(Invalid),
        }
    }
}
