//! Borrowed capability token framing (docs/spec/capabilities.md §2).
//!
//! The codec checks syntax only. An unverified link grants no access. Callers must
//! authenticate the chain, session holder and scope before using a permission.

use super::{Error, Reader, Writer};
use crate::graph::catalog::valid_name_bytes;

/// Largest complete token accepted by graph services.
pub const MAX_LEN: usize = crate::graph::service::MAX_TOKEN;
/// Maximum number of signed links including the root.
pub const MAX_LINKS: usize = 4;
const PREFIX: &[u8; 5] = b"KCAP\x01";

/// One unverified grant and its signature, borrowed from a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link<'a> {
    /// Issuer's Ed25519 public key.
    pub issuer: &'a [u8; 32],
    /// Grantee's Ed25519 public key.
    pub holder: &'a [u8; 32],
    /// Service destination expected to check this grant.
    pub audience: &'a [u8; 16],
    /// Revocation identifier scoped to the issuer.
    pub serial: &'a [u8; 16],
    /// Resource-specific permission bits.
    pub actions: u8,
    /// Exclusive expiration in Unix seconds, or zero for no expiry.
    pub expires: u64,
    /// Maximum number of further delegations.
    pub depth: u8,
    /// ASCII resource including its namespace.
    pub resource: &'a [u8],
    /// Unchecked Ed25519 signature over the domain, parent hash and body.
    pub signature: &'a [u8; 64],
}

impl<'a> Link<'a> {
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.depth >= MAX_LINKS as u8 || self.actions == 0 || self.resource.len() > 160 {
            return Err(Error::Malformed);
        }
        let valid = if let Some(path) = self.resource.strip_prefix(b"graph:") {
            let prefix = path
                .strip_suffix(b"/**")
                .or_else(|| path.strip_suffix(b"/*"));
            self.actions & !0x0f == 0
                && path.len() <= 128
                && valid_name_bytes(prefix.unwrap_or(path))
                && (prefix.is_none() || path.iter().filter(|&&c| c == b'/').count() < 16)
        } else if let Some(name) = self.resource.strip_prefix(b"forward:") {
            self.actions & !0x30 == 0 && valid_name_bytes(name) && !name.contains(&b'/')
        } else if let Some(addr) = self.resource.strip_prefix(b"mailbox:") {
            self.actions == 0x40
                && addr.len() == 32
                && addr.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        } else {
            false
        };
        if valid { Ok(()) } else { Err(Error::Malformed) }
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let link = Self {
            issuer: r.array()?,
            holder: r.array()?,
            audience: r.array()?,
            serial: r.array()?,
            actions: r.u8()?,
            expires: r.u64_le()?,
            depth: r.u8()?,
            resource: {
                let n = r.u8()?;
                r.take(n.into())?
            },
            signature: r.array()?,
        };
        link.check()?;
        Ok(link)
    }

    fn write_body(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.check()?;
        w.bytes(self.issuer)?;
        w.bytes(self.holder)?;
        w.bytes(self.audience)?;
        w.bytes(self.serial)?;
        w.u8(self.actions)?;
        w.u64_le(self.expires)?;
        w.u8(self.depth)?;
        w.u8(self.resource.len() as u8)?;
        w.bytes(self.resource)
    }

    /// Writes the body alone for signing, without domain, parent hash or signature.
    pub fn encode_body(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(out);
        self.write_body(&mut w)?;
        Ok(w.len())
    }
}

/// Decodes exactly one complete token into caller storage. Only the returned
/// prefix is populated on success. Discard the storage contents on error.
pub fn decode<'a, 'b>(bytes: &'a [u8], slots: &'b mut [Link<'a>]) -> Result<&'b [Link<'a>], Error> {
    if bytes.len() > MAX_LEN {
        return Err(Error::ValueTooLarge);
    }
    let mut r = Reader::new(bytes);
    if r.take(PREFIX.len())? != PREFIX {
        return Err(Error::Malformed);
    }
    let count = usize::from(r.u8()?);
    if !(1..=MAX_LINKS).contains(&count) {
        return Err(Error::Malformed);
    }
    // Fixed fields, shortest possible resource ("graph:a"), and signature.
    const MIN_LINK: usize = 107 + 7 + 64;
    if r.remaining().len() < count * MIN_LINK {
        return Err(Error::UnexpectedEnd);
    }
    if slots.len() < count {
        return Err(Error::BufferTooSmall);
    }
    for link in slots.iter_mut().take(count) {
        *link = Link::read(&mut r)?;
    }
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(&slots[..count])
}

impl Link<'_> {
    /// Empty slot for a decode buffer. It cannot be encoded as a valid grant.
    pub const EMPTY: Self = Self {
        issuer: &[0; 32],
        holder: &[0; 32],
        audience: &[0; 16],
        serial: &[0; 16],
        actions: 0,
        expires: 0,
        depth: 0,
        resource: &[],
        signature: &[0; 64],
    };
}

/// Encodes a complete chain in issuer order, returning its length in bytes.
pub fn encode(links: &[Link<'_>], out: &mut [u8]) -> Result<usize, Error> {
    if !(1..=MAX_LINKS).contains(&links.len()) {
        return Err(Error::Malformed);
    }
    let mut w = Writer::new(out);
    w.bytes(PREFIX)?;
    w.u8(links.len() as u8)?;
    for link in links {
        link.write_body(&mut w)?;
        w.bytes(link.signature)?;
    }
    if w.len() > MAX_LEN {
        return Err(Error::ValueTooLarge);
    }
    Ok(w.len())
}
