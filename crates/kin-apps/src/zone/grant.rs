//! Grants: "label → this key, valid until this date", signed by the
//! zone's key, logged in the zone's log, and handed out with the proof that it is logged.
//!
//! ```text
//! grant     "KING" version:varint len:varint body[len] sig[64]   sig over "kin.zone.grant\0" ‖ body
//! proven    fields: 1 grant bytes, 2 log index, 3 signed tree head, 4 proof hash (repeated)
//! recovery  fields, signed by the grant's recovery key over "kin.zone.recover\0" ‖ body
//! cancel    fields, signed by the current holder over "kin.zone.cancel\0" ‖ body
//! ```

use kin_crypto::ed25519::{self, SigningKey};

use super::label::normalize_label;
use super::log::{Hash, TreeHead, leaf_hash, verify_inclusion};
use crate::web::names::Hint;
use crate::web::proto::{Out, ProtoError, fields, hash_value, int_value, str_value};
use crate::web::wire::put_varint;

/// Prefix identifying an encoded grant.
pub const GRANT_MAGIC: [u8; 4] = *b"KING";
/// Supported grant format version.
pub const GRANT_VERSION: u64 = 0;
/// Largest grant.
pub const MAX_GRANT: usize = 4096;
/// A recovery takes effect this long after the registry logs it, unless cancelled.
pub const RECOVERY_DELAY: u64 = 7 * 86400;
/// A lapsed name can't be granted to another key for this long after it expires.
pub const GRACE: u64 = 90 * 86400;

const GRANT_TAG: &[u8] = b"kin.zone.grant\0";
const RECOVER_TAG: &[u8] = b"kin.zone.recover\0";
const CANCEL_TAG: &[u8] = b"kin.zone.cancel\0";

/// Why the registry signed this grant, which decides what clients that pinned the previous holder
/// do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A new name, or a renewal to the same key.
    New = 0,
    /// The previous holder handed the name to this key (a rotation or a sale): follow silently.
    Handover = 1,
    /// The recovery key moved the name after the delay: follow, with a notice.
    Recovered = 2,
    /// The registry gave the name to someone else (lapsed, dispute, court): warn.
    Reassigned = 3,
}

impl Kind {
    fn from_u64(v: u64) -> Option<Kind> {
        Some(match v {
            0 => Kind::New,
            1 => Kind::Handover,
            2 => Kind::Recovered,
            3 => Kind::Reassigned,
            _ => return None,
        })
    }
}

/// A grant of one label under a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The zone's name (`qc.ca`); the zone's key signs.
    pub zone: String,
    /// The zone's Ed25519 key.
    pub granter: [u8; 32],
    /// The label granted (normalised).
    pub label: String,
    /// The holder's site key: its site record (signed by it) claims the name back.
    pub holder: [u8; 32],
    /// Unix seconds.
    pub issued: u64,
    /// Expiration time in Unix seconds.
    pub expires: u64,
    /// A key that may move the name after [`RECOVERY_DELAY`] if the holder's key is lost.
    pub recovery: Option<[u8; 32]>,
    /// Rights or delegation represented by the grant.
    pub kind: Kind,
    /// The holder's previous key, for [`Kind::Handover`] and [`Kind::Recovered`].
    pub previous: Option<[u8; 32]>,
    /// Where the holder's serving nodes are, so its record can be fetched without the DHT.
    pub hints: Vec<Hint>,
}

/// Why a grant or its proof was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    /// The grant encoding is malformed.
    Malformed(&'static str),
    /// A protocol field could not be read.
    Field(ProtoError),
    /// The signature did not verify.
    BadSignature,
    /// Not under the zone or for the label that was asked for, or not by the zone's key.
    Mismatch(&'static str),
    /// The log proof or the signed tree head doesn't check.
    NotLogged,
    /// A root list without enough valid keyholder signatures.
    Threshold,
}

impl core::fmt::Display for GrantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GrantError::Malformed(w) => write!(f, "malformed grant: {w}"),
            GrantError::Field(e) => write!(f, "malformed grant: {e}"),
            GrantError::BadSignature => f.write_str("grant signature is invalid"),
            GrantError::Mismatch(w) => write!(f, "grant is not the one asked for: {w}"),
            GrantError::NotLogged => f.write_str("grant is not proven to be in the zone's log"),
            GrantError::Threshold => {
                f.write_str("not signed by enough of the root list's keyholders")
            }
        }
    }
}

impl From<ProtoError> for GrantError {
    fn from(e: ProtoError) -> Self {
        GrantError::Field(e)
    }
}

mod id {
    pub const ZONE: u64 = 1;
    pub const GRANTER: u64 = 2;
    pub const LABEL: u64 = 3;
    pub const HOLDER: u64 = 4;
    pub const ISSUED: u64 = 5;
    pub const EXPIRES: u64 = 6;
    pub const RECOVERY: u64 = 7;
    pub const KIND: u64 = 8;
    pub const PREVIOUS: u64 = 9;
    pub const HINT: u64 = 10;
    // Proven.
    pub const P_GRANT: u64 = 1;
    pub const P_INDEX: u64 = 2;
    pub const P_HEAD: u64 = 3;
    pub const P_PATH: u64 = 4;
    // Recovery and cancel.
    pub const R_ZONE: u64 = 1;
    pub const R_LABEL: u64 = 2;
    pub const R_NEW: u64 = 3;
    pub const R_TIME: u64 = 4;
}

pub(super) fn signed(magic: &[u8; 4], body: &[u8], sig: &[u8; 64]) -> Vec<u8> {
    let mut out = magic.to_vec();
    put_varint(&mut out, GRANT_VERSION);
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(body);
    out.extend_from_slice(sig);
    out
}

pub(super) fn unsigned<'a>(
    b: &'a [u8],
    magic: &[u8; 4],
    max: usize,
) -> Result<(&'a [u8], [u8; 64]), GrantError> {
    if b.len() > max {
        return Err(GrantError::Malformed("too large"));
    }
    if b.get(..4) != Some(&magic[..]) {
        return Err(GrantError::Malformed("wrong magic"));
    }
    let mut i = 4;
    if crate::web::proto::varint_in(b, &mut i, 0)? != GRANT_VERSION {
        return Err(GrantError::Malformed("unsupported version"));
    }
    let len = crate::web::proto::varint_in(b, &mut i, 0)? as usize;
    if b.len() < i || b.len() - i != len + 64 {
        return Err(GrantError::Malformed("wrong length"));
    }
    Ok((&b[i..i + len], b[i + len..].try_into().expect("64 bytes")))
}

pub(super) fn msg(tag: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = tag.to_vec();
    m.extend_from_slice(body);
    m
}

impl Grant {
    /// The full name granted (`label.zone`).
    pub fn name(&self) -> String {
        if self.zone.is_empty() {
            self.label.clone()
        } else {
            format!("{}.{}", self.label, self.zone)
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.bytes(id::ZONE, self.zone.as_bytes());
        o.bytes(id::GRANTER, &self.granter);
        o.bytes(id::LABEL, self.label.as_bytes());
        o.bytes(id::HOLDER, &self.holder);
        o.int(id::ISSUED, self.issued);
        o.int(id::EXPIRES, self.expires);
        if let Some(r) = &self.recovery {
            o.bytes(id::RECOVERY, r);
        }
        o.int(id::KIND, self.kind as u64);
        if let Some(p) = &self.previous {
            o.bytes(id::PREVIOUS, p);
        }
        for h in &self.hints {
            o.bytes(id::HINT, h.to_string().as_bytes());
        }
        o.0
    }

    /// Encodes and signs with the zone key's seed (whose public key must be `granter`).
    pub fn sign(&self, zone_seed: &[u8; 32]) -> Vec<u8> {
        let k = SigningKey::from_seed(zone_seed);
        assert_eq!(
            k.public_key(),
            self.granter,
            "the seed is not the zone's key"
        );
        let body = self.body();
        signed(&GRANT_MAGIC, &body, &k.sign(&msg(GRANT_TAG, &body)))
    }

    /// Decodes and checks the signature by `granter` and the label's form (not the validity
    /// period, nor which zone key it should be: see [`Grant::check`]).
    pub fn decode(b: &[u8]) -> Result<Grant, GrantError> {
        let (body, sig) = unsigned(b, &GRANT_MAGIC, MAX_GRANT)?;
        let mut zone = None;
        let mut granter = None;
        let mut label = None;
        let mut holder = None;
        let (mut issued, mut expires, mut kind) = (None, None, Kind::New);
        let (mut recovery, mut previous, mut hints) = (None, None, Vec::new());
        for (fid, v) in fields(body)? {
            match fid {
                id::ZONE => zone = Some(str_value(v, fid)?),
                id::GRANTER => granter = Some(hash_value(v, fid)?),
                id::LABEL => label = Some(str_value(v, fid)?),
                id::HOLDER => holder = Some(hash_value(v, fid)?),
                id::ISSUED => issued = Some(int_value(v, fid)?),
                id::EXPIRES => expires = Some(int_value(v, fid)?),
                id::RECOVERY => recovery = Some(hash_value(v, fid)?),
                id::KIND => {
                    kind = Kind::from_u64(int_value(v, fid)?)
                        .ok_or(GrantError::Malformed("unknown kind"))?
                }
                id::PREVIOUS => previous = Some(hash_value(v, fid)?),
                id::HINT => hints.push(
                    Hint::parse(&str_value(v, fid)?).ok_or(GrantError::Malformed("bad hint"))?,
                ),
                _ => {}
            }
        }
        let g = Grant {
            zone: zone.ok_or(ProtoError::Missing(id::ZONE))?,
            granter: granter.ok_or(ProtoError::Missing(id::GRANTER))?,
            label: label.ok_or(ProtoError::Missing(id::LABEL))?,
            holder: holder.ok_or(ProtoError::Missing(id::HOLDER))?,
            issued: issued.ok_or(ProtoError::Missing(id::ISSUED))?,
            expires: expires.ok_or(ProtoError::Missing(id::EXPIRES))?,
            recovery,
            kind,
            previous,
            hints,
        };
        if normalize_label(&g.label).ok().as_deref() != Some(g.label.as_str()) {
            return Err(GrantError::Malformed("label is not normalised"));
        }
        if g.expires < g.issued {
            return Err(GrantError::Malformed("expires before it is issued"));
        }
        if !ed25519::verify(&g.granter, &msg(GRANT_TAG, body), &sig) {
            return Err(GrantError::BadSignature);
        }
        Ok(g)
    }

    /// Checks the grant is `label` under `zone`, signed by `zone_key`.
    pub fn check(&self, zone: &str, zone_key: &[u8; 32], label: &str) -> Result<(), GrantError> {
        if self.zone != zone {
            return Err(GrantError::Mismatch("zone"));
        }
        if &self.granter != zone_key {
            return Err(GrantError::Mismatch("zone key"));
        }
        if self.label != label {
            return Err(GrantError::Mismatch("label"));
        }
        Ok(())
    }

    /// Whether the grant is current at `now`.
    pub fn current(&self, now: u64) -> bool {
        self.issued <= now.saturating_add(3600) && now <= self.expires
    }
}

/// A grant with the proof that its zone logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// The grant's signed bytes (the log's leaf).
    pub grant: Vec<u8>,
    /// Position of the grant in the zone log.
    pub index: u64,
    /// Signed log head covering this grant.
    pub head: TreeHead,
    /// Sibling hashes proving inclusion in the log.
    pub path: Vec<Hash>,
}

impl Proven {
    /// Encodes the grant together with its inclusion proof.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.bytes(id::P_GRANT, &self.grant);
        o.int(id::P_INDEX, self.index);
        o.bytes(id::P_HEAD, &self.head.encode());
        for p in &self.path {
            o.bytes(id::P_PATH, p);
        }
        o.0
    }

    /// Reads a grant and its proof from the supplied bytes.
    pub fn decode(b: &[u8]) -> Result<Proven, GrantError> {
        if b.len() > MAX_GRANT * 2 {
            return Err(GrantError::Malformed("too large"));
        }
        let (mut grant, mut index, mut head, mut path) = (None, None, None, Vec::new());
        for (fid, v) in fields(b)? {
            match fid {
                id::P_GRANT => grant = Some(v.to_vec()),
                id::P_INDEX => index = Some(int_value(v, fid)?),
                id::P_HEAD => head = Some(TreeHead::decode(v)?),
                id::P_PATH => {
                    if path.len() >= 64 {
                        return Err(GrantError::Malformed("proof too long"));
                    }
                    path.push(hash_value(v, fid)?)
                }
                _ => {}
            }
        }
        Ok(Proven {
            grant: grant.ok_or(ProtoError::Missing(id::P_GRANT))?,
            index: index.ok_or(ProtoError::Missing(id::P_INDEX))?,
            head: head.ok_or(ProtoError::Missing(id::P_HEAD))?,
            path,
        })
    }

    /// Decodes the grant and checks it all: `label` under `zone`, signed by `zone_key`, and in
    /// the log whose head `zone_key` signed.
    pub fn verify(
        &self,
        zone: &str,
        zone_key: &[u8; 32],
        label: &str,
    ) -> Result<Grant, GrantError> {
        let g = Grant::decode(&self.grant)?;
        g.check(zone, zone_key, label)?;
        if !self.head.verify(zone_key)
            || !verify_inclusion(
                &leaf_hash(&self.grant),
                self.index,
                self.head.size,
                &self.path,
                &self.head.root,
            )
        {
            return Err(GrantError::NotLogged);
        }
        Ok(g)
    }
}

/// A request, signed by a grant's recovery key, to move the name to `new_key`; or, signed by
/// the current holder, to cancel a pending one (`new_key` is then the holder's own key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Zone responsible for the recovery.
    pub zone: String,
    /// Label whose holder is changing.
    pub label: String,
    /// Proposed holder key, or the current key when canceling.
    pub new_key: [u8; 32],
    /// Unix seconds when signed.
    pub time: u64,
    /// The key that signed.
    pub signer: [u8; 32],
    /// Whether this request cancels a pending recovery.
    pub cancel: bool,
}

const RECOVER_MAGIC: [u8; 4] = *b"KINR";
const CANCEL_MAGIC: [u8; 4] = *b"KINC";

impl Recovery {
    fn body(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.bytes(id::R_ZONE, self.zone.as_bytes());
        o.bytes(id::R_LABEL, self.label.as_bytes());
        o.bytes(id::R_NEW, &self.new_key);
        o.int(id::R_TIME, self.time);
        o.bytes(5, &self.signer);
        o.0
    }

    /// Signs with `seed` (the recovery key's, or for a cancel the holder's).
    pub fn sign(
        zone: &str,
        label: &str,
        new_key: [u8; 32],
        time: u64,
        cancel: bool,
        seed: &[u8; 32],
    ) -> Vec<u8> {
        let k = SigningKey::from_seed(seed);
        let r = Recovery {
            zone: zone.into(),
            label: label.into(),
            new_key,
            time,
            signer: k.public_key(),
            cancel,
        };
        let body = r.body();
        let (magic, tag) = if cancel {
            (CANCEL_MAGIC, CANCEL_TAG)
        } else {
            (RECOVER_MAGIC, RECOVER_TAG)
        };
        signed(&magic, &body, &k.sign(&msg(tag, &body)))
    }

    /// Parses a signed recovery request.
    pub fn decode(b: &[u8]) -> Result<Recovery, GrantError> {
        let cancel = b.get(..4) == Some(&CANCEL_MAGIC[..]);
        let (magic, tag) = if cancel {
            (CANCEL_MAGIC, CANCEL_TAG)
        } else {
            (RECOVER_MAGIC, RECOVER_TAG)
        };
        let (body, sig) = unsigned(b, &magic, 1024)?;
        let (mut zone, mut label, mut new_key, mut time, mut signer) =
            (None, None, None, None, None);
        for (fid, v) in fields(body)? {
            match fid {
                id::R_ZONE => zone = Some(str_value(v, fid)?),
                id::R_LABEL => label = Some(str_value(v, fid)?),
                id::R_NEW => new_key = Some(hash_value(v, fid)?),
                id::R_TIME => time = Some(int_value(v, fid)?),
                5 => signer = Some(hash_value(v, fid)?),
                _ => {}
            }
        }
        let r = Recovery {
            zone: zone.ok_or(ProtoError::Missing(id::R_ZONE))?,
            label: label.ok_or(ProtoError::Missing(id::R_LABEL))?,
            new_key: new_key.ok_or(ProtoError::Missing(id::R_NEW))?,
            time: time.ok_or(ProtoError::Missing(id::R_TIME))?,
            signer: signer.ok_or(ProtoError::Missing(5))?,
            cancel,
        };
        if !ed25519::verify(&r.signer, &msg(tag, body), &sig) {
            return Err(GrantError::BadSignature);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::super::log::{inclusion_proof, root};
    use super::*;

    fn pk(s: u8) -> [u8; 32] {
        SigningKey::from_seed(&[s; 32]).public_key()
    }

    pub(crate) fn grant(zone: &str, zseed: u8, label: &str, holder: u8) -> Grant {
        Grant {
            zone: zone.into(),
            granter: pk(zseed),
            label: label.into(),
            holder: pk(holder),
            issued: 1000,
            expires: 1000 + 365 * 86400,
            recovery: Some(pk(99)),
            kind: Kind::New,
            previous: None,
            hints: vec![
                Hint::parse(&format!(
                    "{}@10.0.0.1:4242",
                    crate::web::base32_encode(&pk(holder))
                ))
                .unwrap(),
            ],
        }
    }

    #[test]
    fn sign_decode_and_prove() {
        let g = grant("qc.ca", 1, "montréal", 2);
        let b = g.sign(&[1; 32]);
        assert_eq!(Grant::decode(&b).unwrap(), g);
        assert_eq!(g.name(), "montréal.qc.ca");
        for i in 0..b.len() {
            let mut m = b.clone();
            m[i] ^= 1;
            assert!(Grant::decode(&m).is_err(), "byte {i}");
        }
        // Logged as leaf 2 of 5.
        let mut leaves: Vec<Hash> = (0..5u8).map(|i| leaf_hash(&[i])).collect();
        leaves[2] = leaf_hash(&b);
        let head = TreeHead::sign(5, root(&leaves), 2000, &[1; 32]);
        let p = Proven {
            grant: b.clone(),
            index: 2,
            head,
            path: inclusion_proof(&leaves, 2),
        };
        let p = Proven::decode(&p.encode()).unwrap();
        assert_eq!(p.verify("qc.ca", &pk(1), "montréal").unwrap(), g);
        assert_eq!(
            p.verify("qc.ca", &pk(1), "laval"),
            Err(GrantError::Mismatch("label"))
        );
        assert_eq!(
            p.verify("on.ca", &pk(1), "montréal"),
            Err(GrantError::Mismatch("zone"))
        );
        assert_eq!(
            p.verify("qc.ca", &pk(3), "montréal"),
            Err(GrantError::Mismatch("zone key"))
        );
        let mut q = p.clone();
        q.index = 3;
        assert_eq!(
            q.verify("qc.ca", &pk(1), "montréal"),
            Err(GrantError::NotLogged)
        );
        // A head signed by another key.
        let mut q = p.clone();
        q.head = TreeHead::sign(5, q.head.root, 2000, &[3; 32]);
        assert_eq!(
            q.verify("qc.ca", &pk(1), "montréal"),
            Err(GrantError::NotLogged)
        );
    }

    #[test]
    fn unnormalised_labels_are_refused() {
        let mut g = grant("qc.ca", 1, "Laval", 2);
        assert!(matches!(
            Grant::decode(&g.sign(&[1; 32])),
            Err(GrantError::Malformed(_))
        ));
        g.label = "laval".into();
        assert!(Grant::decode(&g.sign(&[1; 32])).is_ok());
    }

    #[test]
    fn recoveries_and_cancels() {
        let b = Recovery::sign("qc.ca", "alice", pk(5), 3000, false, &[99; 32]);
        let r = Recovery::decode(&b).unwrap();
        assert!(!r.cancel && r.signer == pk(99) && r.new_key == pk(5));
        let c = Recovery::decode(&Recovery::sign(
            "qc.ca",
            "alice",
            pk(2),
            3100,
            true,
            &[2; 32],
        ))
        .unwrap();
        assert!(c.cancel && c.signer == pk(2));
        let mut m = b.clone();
        let n = m.len();
        m[n - 1] ^= 1;
        assert_eq!(Recovery::decode(&m), Err(GrantError::BadSignature));
    }
}
