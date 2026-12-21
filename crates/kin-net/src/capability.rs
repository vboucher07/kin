//! Offline capability grants. A valid signature alone grants no access.
//! Use [`Policy::authorize`] with a completed session's authenticated initiator key,
//! the actual destination and operation, and locally installed revocation state.

use crate::identity::{Identity, PublicKey};
use crate::wire::capability::{Link, MAX_LINKS, decode, encode};
use kin_crypto::blake2s::Blake2s;

/// Why a grant could not be created or accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid fields, chain framing or output capacity.
    Encoding,
    /// Invalid identity key or signature.
    Signature,
    /// The issuer, destination, scope or delegation limit does not permit the request.
    Scope,
    /// The authenticated initiator does not hold this grant.
    Holder,
    /// Expired grant or no trustworthy time for a finite grant.
    Expired,
    /// A serial was revoked or the issuer's revocation state is unknown.
    Revoked,
}

/// Resource and rights a holder may exercise or delegate.
#[derive(Clone, Copy, Debug)]
pub struct Grant<'a> {
    /// Ed25519 public key of the new holder.
    pub holder: &'a [u8; 32],
    /// Canonical resource name or graph pattern.
    pub resource: &'a [u8],
    /// Allowed operations as specified in capabilities.md §1.
    pub actions: u8,
    /// Exclusive expiry in Unix seconds, or zero for no expiry.
    pub expires: u64,
    /// Number of further delegations permitted.
    pub depth: u8,
    /// Fresh identifier unique to the issuer, used for revocation.
    pub serial: &'a [u8; 16],
}

const DOMAIN: &[u8] = b"kin/cap/1";
// Domain, parent hash, fixed body and longest resource.
const SIGNED: usize = DOMAIN.len() + 32 + 107 + 160;

fn message<'a>(
    link: &Link<'_>,
    parent: &[u8; 32],
    buf: &'a mut [u8; SIGNED],
) -> Result<&'a [u8], Error> {
    let start = DOMAIN.len() + 32;
    buf[..DOMAIN.len()].copy_from_slice(DOMAIN);
    buf[DOMAIN.len()..start].copy_from_slice(parent);
    let n = link
        .encode_body(&mut buf[start..])
        .map_err(|_| Error::Encoding)?;
    Ok(&buf[..start + n])
}

fn hash(msg: &[u8], signature: &[u8; 64]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(b"kin/cap/link/1");
    h.update(&msg[DOMAIN.len() + 32..]);
    h.update(signature);
    let mut out = [0; 32];
    h.finalize(&mut out);
    out
}

// Both arguments have already passed the wire grammar. A trailing wildcard
// in a child denotes a set, so a single-segment parent cannot cover "**".
fn covers(parent: &[u8], child: &[u8]) -> bool {
    if parent == child {
        return true;
    }
    if let Some(base) = parent.strip_suffix(b"/**") {
        return child == base
            || child
                .strip_prefix(base)
                .is_some_and(|tail| tail.starts_with(b"/"));
    }
    parent
        .strip_suffix(b"*")
        .and_then(|prefix| child.strip_prefix(prefix))
        .is_some_and(|tail| !tail.is_empty() && !tail.contains(&b'/') && tail != b"**")
}

fn narrower(prev: &Link<'_>, next: &Link<'_>) -> bool {
    prev.holder == next.issuer
        && prev.audience == next.audience
        && next.depth < prev.depth
        && next.actions & !prev.actions == 0
        && (prev.expires == 0 || (next.expires != 0 && next.expires <= prev.expires))
        && covers(prev.resource, next.resource)
}

/// Check signatures, linkage and narrowing for inspection. This does not
/// establish local trust, freshness, revocation status or session ownership.
pub fn inspect<'a, 'b>(
    token: &'a [u8],
    slots: &'b mut [Link<'a>],
) -> Result<&'b [Link<'a>], Error> {
    let links = decode(token, slots).map_err(|_| Error::Encoding)?;
    verify_chain(links)?;
    Ok(links)
}

fn verify_chain(links: &[Link<'_>]) -> Result<[u8; 32], Error> {
    let mut parent = [0; 32];
    let mut buf = [0; SIGNED];
    for (i, link) in links.iter().enumerate() {
        if i > 0 && !narrower(&links[i - 1], link) {
            return Err(Error::Scope);
        }
        let msg = message(link, &parent, &mut buf)?;
        if !PublicKey(*link.issuer).verify(msg, link.signature)
            || PublicKey(*link.holder).x25519().is_none()
        {
            return Err(Error::Signature);
        }
        parent = hash(msg, link.signature);
    }
    Ok(parent)
}

/// Issue a root grant, or append a narrower grant to a chain held by `signer`.
/// Pass `None` only for a root. Returns the encoded token length.
pub fn issue(
    signer: &Identity,
    audience: &[u8; 16],
    grant: Grant<'_>,
    parent: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, Error> {
    let mut slots = [Link::EMPTY; MAX_LINKS];
    let key = signer.public_key();
    let mut link = Link {
        issuer: &key.0,
        audience,
        holder: grant.holder,
        serial: grant.serial,
        resource: grant.resource,
        actions: grant.actions,
        expires: grant.expires,
        depth: grant.depth,
        ..Link::EMPTY
    };
    if PublicKey(*grant.holder).x25519().is_none() {
        return Err(Error::Holder);
    }
    let (count, prev) = if let Some(bytes) = parent {
        let chain = decode(bytes, &mut slots[..MAX_LINKS - 1]).map_err(|_| Error::Encoding)?;
        if !narrower(&chain[chain.len() - 1], &link) {
            return Err(Error::Scope);
        }
        (chain.len(), verify_chain(chain)?)
    } else {
        (0, [0; 32])
    };
    let signature = signer.sign(message(&link, &prev, &mut [0; SIGNED])?);
    link.signature = &signature;
    slots[count] = link;
    encode(&slots[..=count], out).map_err(|_| Error::Encoding)
}

/// Local trust anchor for a service. Never populate this from the presented token.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Trusted root Ed25519 public key.
    pub issuer: &'a [u8; 32],
    /// Local service destination.
    pub audience: &'a [u8; 16],
    /// Largest resource scope this issuer may grant.
    pub resource: &'a [u8],
    /// Operations this issuer may grant.
    pub actions: u8,
}

impl Policy<'_> {
    /// Checks a concrete request against the full chain, including every ancestor.
    /// `peer` is the authenticated initiator's X25519 key. `now` is a trusted upper
    /// time bound in Unix seconds. `current` must return false for unknown lists.
    /// Returns the exclusive expiry (zero for unlimited) for ongoing access checks.
    pub fn authorize(
        &self,
        token: &[u8],
        peer: &[u8; 32],
        resource: &[u8],
        action: u8,
        now: Option<u64>,
        mut current: impl FnMut(&[u8; 32], &[u8; 16]) -> bool,
    ) -> Result<u64, Error> {
        let mut slots = [Link::EMPTY; MAX_LINKS];
        let chain = decode(token, &mut slots).map_err(|_| Error::Encoding)?;
        let first = chain[0];
        let last = chain[chain.len() - 1];
        for (name, bits) in [(self.resource, self.actions), (resource, action)] {
            Link {
                resource: name,
                actions: bits,
                ..Link::EMPTY
            }
            .check()
            .map_err(|_| Error::Scope)?;
        }
        if first.issuer != self.issuer
            || first.audience != self.audience
            || first.actions & !self.actions != 0
            || !covers(self.resource, first.resource)
            || !action.is_power_of_two()
            || resource.contains(&b'*')
            || last.actions & action == 0
            || !covers(last.resource, resource)
        {
            return Err(Error::Scope);
        }
        for link in chain {
            if link.expires != 0 && now.is_none_or(|t| t >= link.expires) {
                return Err(Error::Expired);
            }
        }
        verify_chain(chain)?;
        if PublicKey(*last.holder).x25519().as_ref() != Some(peer) {
            return Err(Error::Holder);
        }
        for link in chain {
            if !current(link.issuer, link.serial) {
                return Err(Error::Revoked);
            }
        }
        Ok(last.expires)
    }
}

/// Upper time bound from a signed `kin.clock` announce. Store the returned sequence
/// durably before use. The caller must bound sample age independently (including
/// transit delay and clock error). If no bound exists, pass `None` to authorize.
pub fn home_time(
    announce: &[u8],
    home: &PublicKey,
    previous: u64,
    max_age_ms: u64,
) -> Option<(u64, u64)> {
    let a = crate::announce::verify_announce(announce).ok()?;
    if a.public_key != *home
        || a.name_hash != crate::identity::NameHash::of("kin.clock")
        || a.sequence <= previous
    {
        return None;
    }
    let ms = u64::from_le_bytes(a.app_data.try_into().ok()?);
    Some((a.sequence, ms.checked_add(max_age_ms)? / 1000))
}

/// Domain separated, signed revocation snapshots for out-of-band installation.
pub mod revocations {
    use super::{Error, Identity, PublicKey};

    const PREFIX: &[u8] = b"KCRL\x01";
    const DOMAIN: &[u8] = b"kin/cap/revoke/1";
    const HEADER: usize = 5 + 32 + 8 + 2;
    /// Largest encoded list, excluding the signing domain.
    pub const MAX_LEN: usize = HEADER + 16 * u16::MAX as usize + 64;

    /// A verified snapshot. Persist this and its generation together.
    #[derive(Debug)]
    pub struct List<'a> {
        issuer: [u8; 32],
        generation: u64,
        serials: &'a [[u8; 16]],
    }

    impl List<'_> {
        /// Signing identity for this snapshot.
        pub fn issuer(&self) -> &[u8; 32] {
            &self.issuer
        }
        /// Monotonic sequence number for this issuer.
        pub fn generation(&self) -> u64 {
            self.generation
        }
        /// Sorted serials withdrawn by the issuer.
        pub fn serials(&self) -> &[[u8; 16]] {
            self.serials
        }
        /// Whether this serial is listed.
        pub fn contains(&self, serial: &[u8; 16]) -> bool {
            self.serials.binary_search(serial).is_ok()
        }
        /// Only a newer complete list from the same issuer can replace this one.
        pub fn accepts(&self, next: &List<'_>) -> bool {
            self.issuer == next.issuer
                && self.generation < next.generation
                && self.serials.iter().all(|s| next.contains(s))
        }
    }

    /// Write a signed snapshot of strictly sorted, distinct serials. The output
    /// buffer must also hold 16 bytes of temporary signing space.
    pub fn sign<'a>(
        id: &Identity,
        generation: u64,
        serials: &[[u8; 16]],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let count = u16::try_from(serials.len()).map_err(|_| Error::Encoding)?;
        if serials.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Encoding);
        }
        let end = DOMAIN.len() + HEADER + serials.len() * 16;
        let buf = out.get_mut(..end + 64).ok_or(Error::Encoding)?;
        buf[..DOMAIN.len()].copy_from_slice(DOMAIN);
        let b = &mut buf[DOMAIN.len()..end];
        b[..5].copy_from_slice(PREFIX);
        b[5..37].copy_from_slice(&id.public_key().0);
        b[37..45].copy_from_slice(&generation.to_le_bytes());
        b[45..HEADER].copy_from_slice(&count.to_le_bytes());
        b[HEADER..].copy_from_slice(serials.as_flattened());
        let sig = id.sign(&buf[..end]);
        buf[end..].copy_from_slice(&sig);
        Ok(&buf[DOMAIN.len()..])
    }

    /// Check a local snapshot before installation. Supply scratch space at least
    /// as large as the file. Trust only the issuer configured for the resource.
    pub fn verify<'a>(bytes: &'a [u8], scratch: &mut [u8]) -> Result<List<'a>, Error> {
        if bytes.len() < HEADER + 64 || bytes.len() > MAX_LEN || !bytes.starts_with(PREFIX) {
            return Err(Error::Encoding);
        }
        let issuer = bytes[5..37].try_into().map_err(|_| Error::Encoding)?;
        let generation = u64::from_le_bytes(bytes[37..45].try_into().map_err(|_| Error::Encoding)?);
        let count = usize::from(u16::from_le_bytes([bytes[45], bytes[46]]));
        let end = HEADER + count * 16;
        if bytes.len() != end + 64 {
            return Err(Error::Encoding);
        }
        let (serials, _) = bytes[HEADER..end].as_chunks::<16>();
        if serials.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Encoding);
        }
        let msg = scratch
            .get_mut(..DOMAIN.len() + end)
            .ok_or(Error::Encoding)?;
        msg[..DOMAIN.len()].copy_from_slice(DOMAIN);
        msg[DOMAIN.len()..].copy_from_slice(&bytes[..end]);
        if !PublicKey(issuer).verify(msg, bytes[end..].try_into().map_err(|_| Error::Encoding)?) {
            return Err(Error::Signature);
        }
        Ok(List {
            issuer,
            generation,
            serials,
        })
    }
}
