//! Claiming a name by proof of control: while DNS and the phone
//! network exist, whoever controls `example.ca` in DNS, or the phone number 514 555 1234, can
//! claim the same name here, so the namespaces agree.
//!
//! A [`Claim`] is signed by the key that wants the name (so nobody claims a name *for* a key
//! that didn't ask). Claims aren't logged: the grant they lead to is.
//! - **DNS** ([`Proof::Dns`]): the domain's `_kin` TXT record names the claimant's site
//!   (`kin1 site=<id>`, as for DNS resolution today). The registry looks it up and grants.
//! - **A number** ([`Proof::Number`]): the registry sends a code to the number (a text message,
//!   through the operator's own gateway) and the claimant signs a second claim carrying the
//!   code. Codes come from the zone key and a 15-minute window ([`number_code`]), so the
//!   registry keeps no secret state; a few wrong codes lock the number for the window.
//!
//! A claim proven this way wins over a label held natively by another key: the grant is a
//! reassignment, so clients that pinned the old holder get the full warning.

use kin_crypto::blake2s::blake2s;
use kin_crypto::ed25519::{self, SigningKey};

use super::grant::{GrantError, msg, signed, unsigned};
use super::label::normalize_label;
use crate::web::proto::{Out, ProtoError, fields, hash_value, int_value, str_value};

const CLAIM_MAGIC: [u8; 4] = *b"KINK";
const CLAIM_TAG: &[u8] = b"kin.zone.claim\0";
const CODE_TAG: &[u8] = b"kin.zone.code\0";
/// How long a number code stays valid: its window and the next.
pub const CODE_WINDOW: u64 = 900;
/// Wrong codes allowed per number per window.
pub const CODE_TRIES: u32 = 5;
/// How old a claim may be when the registry acts on it.
pub const CLAIM_MAX_AGE: u64 = 86400;

/// How the claimant proves control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The DNS name `label.zone` has an `_kin` TXT record naming the claimant's site.
    Dns,
    /// The phone number the label spells; `code` is the one the registry sent (absent in the
    /// first claim, which asks for it).
    Number {
        /// Verification code, if already received.
        code: Option<String>,
    },
}

/// A signed claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Zone in which to claim the name.
    pub zone: String,
    /// Requested label within the zone.
    pub label: String,
    /// The key that wants the name, and signed the claim.
    pub holder: [u8; 32],
    /// Key authorized to initiate recovery.
    pub recovery: Option<[u8; 32]>,
    /// Unix seconds when signed.
    pub time: u64,
    /// Evidence supplied in support of this claim.
    pub proof: Proof,
}

mod id {
    pub const ZONE: u64 = 1;
    pub const LABEL: u64 = 2;
    pub const HOLDER: u64 = 3;
    pub const RECOVERY: u64 = 4;
    pub const TIME: u64 = 5;
    /// 0 DNS, 1 number.
    pub const PROOF: u64 = 6;
    pub const CODE: u64 = 7;
}

impl Claim {
    fn body(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.bytes(id::ZONE, self.zone.as_bytes());
        o.bytes(id::LABEL, self.label.as_bytes());
        o.bytes(id::HOLDER, &self.holder);
        if let Some(r) = &self.recovery {
            o.bytes(id::RECOVERY, r);
        }
        o.int(id::TIME, self.time);
        match &self.proof {
            Proof::Dns => o.int(id::PROOF, 0),
            Proof::Number { code } => {
                o.int(id::PROOF, 1);
                if let Some(c) = code {
                    o.bytes(id::CODE, c.as_bytes());
                }
            }
        }
        o.0
    }

    /// Signs with the claimant's seed; `holder` is its public key.
    pub fn sign(
        zone: &str,
        label: &str,
        recovery: Option<[u8; 32]>,
        time: u64,
        proof: Proof,
        seed: &[u8; 32],
    ) -> Vec<u8> {
        let k = SigningKey::from_seed(seed);
        let c = Claim {
            zone: zone.into(),
            label: label.into(),
            holder: k.public_key(),
            recovery,
            time,
            proof,
        };
        let body = c.body();
        signed(&CLAIM_MAGIC, &body, &k.sign(&msg(CLAIM_TAG, &body)))
    }

    /// Parses a signed claim from its wire representation.
    pub fn decode(b: &[u8]) -> Result<Claim, GrantError> {
        let (body, sig) = unsigned(b, &CLAIM_MAGIC, 1024)?;
        let (mut zone, mut label, mut holder, mut recovery, mut time, mut proof, mut code) =
            (None, None, None, None, None, None, None);
        for (fid, v) in fields(body)? {
            match fid {
                id::ZONE => zone = Some(str_value(v, fid)?),
                id::LABEL => label = Some(str_value(v, fid)?),
                id::HOLDER => holder = Some(hash_value(v, fid)?),
                id::RECOVERY => recovery = Some(hash_value(v, fid)?),
                id::TIME => time = Some(int_value(v, fid)?),
                id::PROOF => proof = Some(int_value(v, fid)?),
                id::CODE => code = Some(str_value(v, fid)?),
                _ => {}
            }
        }
        let proof = match proof.ok_or(ProtoError::Missing(id::PROOF))? {
            0 => Proof::Dns,
            1 => Proof::Number { code },
            _ => return Err(GrantError::Malformed("unknown proof")),
        };
        let c = Claim {
            zone: zone.ok_or(ProtoError::Missing(id::ZONE))?,
            label: label.ok_or(ProtoError::Missing(id::LABEL))?,
            holder: holder.ok_or(ProtoError::Missing(id::HOLDER))?,
            recovery,
            time: time.ok_or(ProtoError::Missing(id::TIME))?,
            proof,
        };
        if normalize_label(&c.label).ok().as_deref() != Some(c.label.as_str()) {
            return Err(GrantError::Malformed("label not normalised"));
        }
        if !ed25519::verify(&c.holder, &msg(CLAIM_TAG, body), &sig) {
            return Err(GrantError::BadSignature);
        }
        Ok(c)
    }

    /// The DNS name a [`Proof::Dns`] claim is about (its ASCII spelling).
    pub fn dns_name(&self) -> String {
        super::label::to_ascii_name(&format!("{}.{}", self.label, self.zone))
    }
}

/// The code a registry sends to number `label` of `zone` for `holder` in time window `window`
/// (`now / CODE_WINDOW`): 6 digits from the zone key's seed, so only the registry can make one
/// and it needs no stored state.
pub fn number_code(
    seed: &[u8; 32],
    zone: &str,
    label: &str,
    holder: &[u8; 32],
    window: u64,
) -> String {
    let mut m = CODE_TAG.to_vec();
    m.extend_from_slice(seed);
    for part in [zone.as_bytes(), label.as_bytes(), holder.as_slice()] {
        m.extend_from_slice(&(part.len() as u32).to_le_bytes());
        m.extend_from_slice(part);
    }
    m.extend_from_slice(&window.to_le_bytes());
    let h = blake2s(&m);
    let n = u32::from_le_bytes(h[..4].try_into().expect("4")) % 1_000_000;
    format!("{n:06}")
}

/// Whether `code` is the one sent for this claim now (this window or the previous one).
pub fn code_matches(seed: &[u8; 32], c: &Claim, code: &str, now: u64) -> bool {
    let w = now / CODE_WINDOW;
    [w, w.saturating_sub(1)]
        .iter()
        .any(|&w| number_code(seed, &c.zone, &c.label, &c.holder, w) == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_round_trip_and_codes() {
        let b = Claim::sign("ca", "example", Some([9; 32]), 100, Proof::Dns, &[5; 32]);
        let c = Claim::decode(&b).unwrap();
        assert_eq!(c.holder, SigningKey::from_seed(&[5; 32]).public_key());
        assert_eq!(
            (c.proof.clone(), c.dns_name()),
            (Proof::Dns, "example.ca".into())
        );
        let mut bad = b.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(Claim::decode(&bad).is_err());

        let code = number_code(&[1; 32], "tel.ca", "5145551234", &c.holder, 7);
        assert_eq!(code.len(), 6);
        let n = Claim::sign(
            "tel.ca",
            "5145551234",
            None,
            100,
            Proof::Number {
                code: Some(code.clone()),
            },
            &[5; 32],
        );
        let n = Claim::decode(&n).unwrap();
        assert!(code_matches(&[1; 32], &n, &code, 7 * CODE_WINDOW + 5));
        assert!(code_matches(&[1; 32], &n, &code, 8 * CODE_WINDOW + 5));
        assert!(!code_matches(&[1; 32], &n, &code, 9 * CODE_WINDOW));
        assert!(!code_matches(&[2; 32], &n, &code, 7 * CODE_WINDOW));
    }
}
