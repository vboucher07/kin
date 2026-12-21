//! A zone's registry: what it may grant, and its log. Sans-I/O: the state is
//! rebuilt by replaying the log's entries ([`Registry::replay`]); every change appends one
//! signed entry, which the caller stores (`kin zone`).
//!
//! Log entries are grants ([`Grant`]), recovery requests and cancels ([`Recovery`]), told apart
//! by their magic. Logging the requests makes a pending recovery public for its whole delay, so
//! a holder (or a monitor) sees it and can cancel it.

use kin_crypto::ed25519;

use super::claim::{CLAIM_MAX_AGE, Claim, Proof, code_matches};
use super::grant::{GRACE, Grant, GrantError, Kind, Proven, RECOVERY_DELAY, Recovery};
use super::label::{scripts_of, skeleton, variant};
use super::log::{Hash, TreeHead, consistency_proof, inclusion_proof, leaf_hash, root};
use super::resolve::grantable;
use crate::web::names::Hint;

/// Why the registry refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The label violates zone policy.
    Label(String),
    /// Held by another key (until it lapses, plus [`GRACE`]).
    Taken {
        /// Key that currently holds the label.
        holder: [u8; 32],
        /// Time until which the label is reserved.
        until: u64,
    },
    /// Its accent variant or look-alike skeleton matches a label held by another key.
    LookAlike(String),
    /// No grant exists for this label.
    NoSuchName,
    /// A handover or recovery whose signature or key doesn't check.
    NotAuthorised(&'static str),
    /// No pending recovery matches the request.
    NoPendingRecovery,
    /// The submitted grant failed validation.
    Bad(GrantError),
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refused::Label(w) => f.write_str(w),
            Refused::Taken { until, .. } => {
                write!(f, "the name is held by another key (free after {until})")
            }
            Refused::LookAlike(l) => write!(f, "too close to {l:?}, held by another key"),
            Refused::NoSuchName => f.write_str("no such name in this zone"),
            Refused::NotAuthorised(w) => write!(f, "not authorised: {w}"),
            Refused::NoPendingRecovery => f.write_str("no pending recovery for this name"),
            Refused::Bad(e) => write!(f, "{e}"),
        }
    }
}

/// A recovery waiting for its delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// Name awaiting recovery.
    pub label: String,
    /// Proposed replacement holder.
    pub new_key: [u8; 32],
    /// When it takes effect (the log time of the request plus [`RECOVERY_DELAY`]).
    pub due: u64,
}

/// A zone's registry.
#[derive(Debug, Clone)]
pub struct Registry {
    /// Name of the zone served by this registry.
    pub zone: String,
    /// Public key used to verify zone signatures.
    pub key: [u8; 32],
    /// Signed entries, in log order.
    pub entries: Vec<Vec<u8>>,
    leaves: Vec<Hash>,
    /// Current grant per label: (entry index, grant).
    current: Vec<(u64, Grant)>,
    /// Recovery requests still awaiting completion.
    pub pending: Vec<Pending>,
    /// The scripts this zone grants labels in (its policy, not in the log): `latin` unless set.
    pub scripts: Vec<String>,
}

impl Registry {
    /// Starts an empty registry for a zone and its verification key.
    pub fn new(zone: &str, key: [u8; 32]) -> Registry {
        Registry {
            zone: zone.into(),
            key,
            entries: Vec::new(),
            leaves: Vec::new(),
            current: Vec::new(),
            pending: Vec::new(),
            scripts: vec!["latin".into()],
        }
    }

    /// Rebuilds the state from the log; each entry's time is the grant's `issued` or the
    /// request's `time`.
    pub fn replay(zone: &str, key: [u8; 32], entries: Vec<Vec<u8>>) -> Result<Registry, String> {
        let mut r = Registry::new(zone, key);
        for (i, e) in entries.into_iter().enumerate() {
            r.apply(e).map_err(|w| format!("log entry {i}: {w}"))?;
        }
        Ok(r)
    }

    fn apply(&mut self, e: Vec<u8>) -> Result<(), String> {
        let idx = self.entries.len() as u64;
        if e.starts_with(b"KING") {
            let g = Grant::decode(&e).map_err(|w| w.to_string())?;
            if g.granter != self.key || g.zone != self.zone {
                return Err("a grant by another zone".into());
            }
            self.pending.retain(|p| p.label != g.label);
            self.current.retain(|c| c.1.label != g.label);
            self.current.push((idx, g));
        } else {
            let r = Recovery::decode(&e).map_err(|w| w.to_string())?;
            if r.cancel {
                self.pending.retain(|p| p.label != r.label);
            } else {
                self.pending.retain(|p| p.label != r.label);
                self.pending.push(Pending {
                    label: r.label,
                    new_key: r.new_key,
                    due: r.time + RECOVERY_DELAY,
                });
            }
        }
        self.leaves.push(leaf_hash(&e));
        self.entries.push(e);
        Ok(())
    }

    /// Finds the current grant for a label.
    pub fn get(&self, label: &str) -> Option<&Grant> {
        self.current
            .iter()
            .find(|c| c.1.label == label)
            .map(|c| &c.1)
    }

    /// Iterates over current grants, omitting superseded entries.
    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.current.iter().map(|c| &c.1)
    }

    /// Who may take `label` at `now`: anyone if free, else only its holder.
    fn check_free(&self, label: &str, holder: &[u8; 32], now: u64) -> Result<(), Refused> {
        self.check_label(label)?;
        if let Some(g) = self.get(label)
            && &g.holder != holder
            && now <= g.expires + GRACE
        {
            return Err(Refused::Taken {
                holder: g.holder,
                until: g.expires + GRACE,
            });
        }
        self.check_look_alikes(label, holder, now)
    }

    /// A label this zone may grant at all: not a reserved service, digits only in `tel` zones, and in the zone's scripts.
    fn check_label(&self, label: &str) -> Result<(), Refused> {
        grantable(&self.zone, label).map_err(Refused::Label)?;
        if let Some(s) = scripts_of(label).iter().find(|s| !self.scripts.contains(s)) {
            return Err(Refused::Label(format!(
                "this zone doesn't grant {s} labels (it grants {})",
                self.scripts.join(", ")
            )));
        }
        Ok(())
    }

    /// No other holder's current label shares `label`'s variant or skeleton.
    fn check_look_alikes(&self, label: &str, holder: &[u8; 32], now: u64) -> Result<(), Refused> {
        let (v, s) = (variant(label), skeleton(label));
        for c in self.grants() {
            if c.label != label
                && &c.holder != holder
                && now <= c.expires + GRACE
                && (variant(&c.label) == v || skeleton(&c.label) == s)
            {
                return Err(Refused::LookAlike(c.label.clone()));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        &mut self,
        seed: &[u8; 32],
        label: &str,
        holder: [u8; 32],
        recovery: Option<[u8; 32]>,
        kind: Kind,
        previous: Option<[u8; 32]>,
        hints: Vec<Hint>,
        now: u64,
        valid: u64,
    ) -> Proven {
        let g = Grant {
            zone: self.zone.clone(),
            granter: self.key,
            label: label.into(),
            holder,
            issued: now,
            expires: now + valid,
            recovery,
            kind,
            previous,
            hints,
        };
        self.apply(g.sign(seed)).expect("our own grant");
        self.prove(label, seed, now).expect("just granted")
    }

    /// Grants or renews `label` to `holder` for `valid` seconds. A renewal keeps the recovery key
    /// unless a new one is given.
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        seed: &[u8; 32],
        label: &str,
        holder: [u8; 32],
        recovery: Option<[u8; 32]>,
        hints: Vec<Hint>,
        now: u64,
        valid: u64,
    ) -> Result<Proven, Refused> {
        self.check_free(label, &holder, now)?;
        let (kind, previous, recovery) = match self.get(label) {
            Some(g) if g.holder == holder => (Kind::New, None, recovery.or(g.recovery)),
            // Lapsed past its grace: someone else gets it.
            Some(g) => (Kind::Reassigned, Some(g.holder), recovery),
            None => (Kind::New, None, recovery),
        };
        Ok(self.issue(
            seed, label, holder, recovery, kind, previous, hints, now, valid,
        ))
    }

    /// Grants a claim proven by control of the same DNS name or phone number:
    /// `txts` are the TXT strings at `_kin.<claim.dns_name()>` (for a DNS claim), looked
    /// up by the caller. A proven claim wins over another holder: the grant is a reassignment.
    pub fn claim(
        &mut self,
        seed: &[u8; 32],
        c: &Claim,
        txts: &[String],
        now: u64,
        valid: u64,
    ) -> Result<Proven, Refused> {
        if c.zone != self.zone {
            return Err(Refused::Bad(GrantError::Mismatch("zone")));
        }
        if c.time > now + 3600 || c.time + CLAIM_MAX_AGE < now {
            return Err(Refused::NotAuthorised(
                "the claim's time is too far from now",
            ));
        }
        match &c.proof {
            Proof::Dns => {
                let site = crate::web::names::site_id(&c.holder);
                let named: Vec<_> = txts
                    .iter()
                    .filter_map(|t| crate::web::names::parse_txt(t))
                    .collect();
                if named.is_empty() {
                    return Err(Refused::NotAuthorised("no _kin TXT record at the DNS name"));
                }
                if !named.iter().any(|t| t.site == site) {
                    return Err(Refused::NotAuthorised(
                        "the DNS name's _kin record names another site",
                    ));
                }
            }
            Proof::Number { code } => {
                if !super::resolve::is_number(&c.label) {
                    return Err(Refused::Label("a number claim is for a number".into()));
                }
                let ok = code
                    .as_deref()
                    .is_some_and(|k| code_matches(seed, c, k, now));
                if !ok {
                    return Err(Refused::NotAuthorised("wrong or expired code"));
                }
            }
        }
        self.check_label(&c.label)?;
        self.check_look_alikes(&c.label, &c.holder, now)?;
        let (kind, previous, recovery) = match self.get(&c.label) {
            Some(g) if g.holder == c.holder => (Kind::New, None, c.recovery.or(g.recovery)),
            Some(g) => (Kind::Reassigned, Some(g.holder), c.recovery),
            None => (Kind::New, None, c.recovery),
        };
        Ok(self.issue(
            seed,
            &c.label.clone(),
            c.holder,
            recovery,
            kind,
            previous,
            Vec::new(),
            now,
            valid,
        ))
    }

    /// Hands `label` to `new_key`, authorised by the current holder's signature over the new key
    /// (`SiteRecord::rotation_signature`, the same one that rotates the holder's site).
    #[allow(clippy::too_many_arguments)]
    pub fn handover(
        &mut self,
        seed: &[u8; 32],
        label: &str,
        new_key: [u8; 32],
        old: [u8; 32],
        sig: &[u8; 64],
        now: u64,
        valid: u64,
    ) -> Result<Proven, Refused> {
        let g = self.get(label).ok_or(Refused::NoSuchName)?.clone();
        if g.holder != old {
            return Err(Refused::NotAuthorised("not signed by the current holder"));
        }
        let mut m = b"kin.site.rotate\0".to_vec();
        m.extend_from_slice(&new_key);
        if !ed25519::verify(&old, &m, sig) {
            return Err(Refused::NotAuthorised("bad handover signature"));
        }
        Ok(self.issue(
            seed,
            label,
            new_key,
            g.recovery,
            Kind::Handover,
            Some(old),
            Vec::new(),
            now,
            valid,
        ))
    }

    /// Logs a recovery request (signed by the grant's recovery key) or a cancel (signed by the
    /// holder). Returns the entry's index.
    pub fn request(&mut self, req: &[u8], now: u64) -> Result<u64, Refused> {
        let r = Recovery::decode(req).map_err(Refused::Bad)?;
        if r.zone != self.zone {
            return Err(Refused::Bad(GrantError::Mismatch("zone")));
        }
        let g = self.get(&r.label).ok_or(Refused::NoSuchName)?;
        if r.time > now + 3600 || r.time + 86400 < now {
            return Err(Refused::NotAuthorised(
                "the request's time is too far from now",
            ));
        }
        if r.cancel {
            if r.signer != g.holder {
                return Err(Refused::NotAuthorised(
                    "a cancel must be signed by the holder",
                ));
            }
            if !self.pending.iter().any(|p| p.label == r.label) {
                return Err(Refused::NoPendingRecovery);
            }
        } else if g.recovery != Some(r.signer) {
            return Err(Refused::NotAuthorised(
                "not signed by the grant's recovery key",
            ));
        }
        let idx = self.entries.len() as u64;
        self.apply(req.to_vec())
            .map_err(|_| Refused::NotAuthorised("bad request"))?;
        Ok(idx)
    }

    /// Grants the recoveries whose delay is over; returns their labels.
    pub fn tick(&mut self, seed: &[u8; 32], now: u64, valid: u64) -> Vec<String> {
        let due: Vec<Pending> = self
            .pending
            .iter()
            .filter(|p| p.due <= now)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for p in due {
            let Some(g) = self.get(&p.label).cloned() else {
                continue;
            };
            self.issue(
                seed,
                &p.label,
                p.new_key,
                g.recovery,
                Kind::Recovered,
                Some(g.holder),
                Vec::new(),
                now,
                valid,
            );
            out.push(p.label);
        }
        out
    }

    /// The signed head of the log now.
    pub fn head(&self, seed: &[u8; 32], now: u64) -> TreeHead {
        TreeHead::sign(self.leaves.len() as u64, root(&self.leaves), now, seed)
    }

    /// `label`'s current grant with its proof against a fresh head.
    pub fn prove(&self, label: &str, seed: &[u8; 32], now: u64) -> Option<Proven> {
        let (idx, _) = self.current.iter().find(|c| c.1.label == label)?;
        Some(Proven {
            grant: self.entries[*idx as usize].clone(),
            index: *idx,
            head: self.head(seed, now),
            path: inclusion_proof(&self.leaves, *idx as usize),
        })
    }

    /// `label`'s current grant with its proof against a stored head, which must cover the whole
    /// log (the registry signs a head after every change, so serving nodes need no key).
    pub fn prove_at(&self, label: &str, head: &TreeHead) -> Option<Proven> {
        if head.size != self.entries.len() as u64 {
            return None;
        }
        let (idx, _) = self.current.iter().find(|c| c.1.label == label)?;
        Some(Proven {
            grant: self.entries[*idx as usize].clone(),
            index: *idx,
            head: head.clone(),
            path: inclusion_proof(&self.leaves, *idx as usize),
        })
    }

    /// The consistency proof from the log's first `old` entries to now.
    pub fn consistency(&self, old: u64) -> Vec<Hash> {
        consistency_proof(&self.leaves, old as usize)
    }

    /// The consistency proof from the first `old` entries to the first `new` (`old` ≤ `new` ≤
    /// the log's size), for a client comparing two heads it saw.
    pub fn consistency_between(&self, old: u64, new: u64) -> Option<Vec<Hash>> {
        if old > new || new > self.leaves.len() as u64 {
            return None;
        }
        Some(consistency_proof(
            &self.leaves[..new as usize],
            old as usize,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::log::{verify_consistency, verify_inclusion};
    use super::*;
    use crate::web::names::SiteRecord;
    use kin_crypto::ed25519::SigningKey;

    const Z: [u8; 32] = [1; 32];
    const YEAR: u64 = 365 * 86400;

    fn pk(s: u8) -> [u8; 32] {
        SigningKey::from_seed(&[s; 32]).public_key()
    }

    fn reg() -> Registry {
        Registry::new("qc.ca", pk(1))
    }

    #[test]
    fn grants_renewals_and_lapses() {
        let mut r = reg();
        let p = r
            .grant(&Z, "alice", pk(10), Some(pk(90)), Vec::new(), 1000, YEAR)
            .unwrap();
        assert_eq!(p.verify("qc.ca", &pk(1), "alice").unwrap().holder, pk(10));
        // Someone else can't take it, nor its accent variant or a look-alike.
        assert!(matches!(
            r.grant(&Z, "alice", pk(11), None, Vec::new(), 2000, YEAR),
            Err(Refused::Taken { .. })
        ));
        r.grant(&Z, "andré", pk(10), None, Vec::new(), 2000, YEAR)
            .unwrap();
        assert!(matches!(
            r.grant(&Z, "andre", pk(11), None, Vec::new(), 2000, YEAR),
            Err(Refused::LookAlike(_))
        ));
        assert!(matches!(
            r.grant(&Z, "a1ice", pk(11), None, Vec::new(), 2000, YEAR),
            Err(Refused::LookAlike(_))
        ));
        // ...but its holder can hold both.
        r.grant(&Z, "andre", pk(10), None, Vec::new(), 2000, YEAR)
            .unwrap();
        assert!(matches!(
            r.grant(&Z, "web", pk(11), None, Vec::new(), 2000, YEAR),
            Err(Refused::Label(_))
        ));
        // Scripts are the zone's policy; look-alikes are refused across scripts.
        assert!(matches!(
            r.grant(&Z, "москва", pk(12), None, Vec::new(), 2000, YEAR),
            Err(Refused::Label(_))
        ));
        r.scripts.push("cyrillic".into());
        r.grant(&Z, "москва", pk(12), None, Vec::new(), 2000, YEAR)
            .unwrap();
        assert!(matches!(
            r.grant(&Z, "аlice", pk(12), None, Vec::new(), 2000, YEAR),
            Err(Refused::Label(_))
        ));
        r.grant(&Z, "coco", pk(10), None, Vec::new(), 2000, YEAR)
            .unwrap();
        assert!(matches!(
            r.grant(&Z, "сосо", pk(12), None, Vec::new(), 2000, YEAR),
            Err(Refused::LookAlike(_))
        ));
        // A renewal keeps the recovery key.
        r.grant(&Z, "alice", pk(10), None, Vec::new(), 5000, YEAR)
            .unwrap();
        assert_eq!(r.get("alice").unwrap().recovery, Some(pk(90)));
        // Lapsed: still held through the grace period, then reassigned.
        let lapse = 5000 + YEAR;
        assert!(
            r.grant(&Z, "alice", pk(11), None, Vec::new(), lapse + GRACE, YEAR)
                .is_err()
        );
        let p = r
            .grant(
                &Z,
                "alice",
                pk(11),
                None,
                Vec::new(),
                lapse + GRACE + 1,
                YEAR,
            )
            .unwrap();
        let g = p.verify("qc.ca", &pk(1), "alice").unwrap();
        assert_eq!((g.kind, g.previous), (Kind::Reassigned, Some(pk(10))));
    }

    #[test]
    fn handover_and_recovery() {
        let mut r = reg();
        r.grant(&Z, "bakery", pk(10), Some(pk(90)), Vec::new(), 1000, YEAR)
            .unwrap();
        // Sale: the old key signs the new one.
        let (old, sig) = SiteRecord::rotation_signature(&[10; 32], &pk(11));
        let (_, forged) = SiteRecord::rotation_signature(&[12; 32], &pk(11));
        assert!(
            r.handover(&Z, "bakery", pk(11), old, &forged, 2000, YEAR)
                .is_err()
        );
        let g = r
            .handover(&Z, "bakery", pk(11), old, &sig, 2000, YEAR)
            .unwrap()
            .verify("qc.ca", &pk(1), "bakery")
            .unwrap();
        assert_eq!(
            (g.kind, g.previous, g.recovery),
            (Kind::Handover, Some(pk(10)), Some(pk(90)))
        );

        // Key lost: the recovery key asks; nothing happens for 7 days.
        let t = 10_000;
        let wrong = Recovery::sign("qc.ca", "bakery", pk(12), t, false, &[13; 32]);
        assert!(r.request(&wrong, t).is_err());
        r.request(
            &Recovery::sign("qc.ca", "bakery", pk(12), t, false, &[90; 32]),
            t,
        )
        .unwrap();
        assert!(r.tick(&Z, t + RECOVERY_DELAY - 1, YEAR).is_empty());
        // The holder cancels it (they still have their key: the request was a theft).
        r.request(
            &Recovery::sign("qc.ca", "bakery", pk(11), t + 100, true, &[11; 32]),
            t + 100,
        )
        .unwrap();
        assert!(r.tick(&Z, t + RECOVERY_DELAY, YEAR).is_empty());
        assert_eq!(r.get("bakery").unwrap().holder, pk(11));
        // Asked again and not cancelled: after the delay the name moves.
        let t = 20_000;
        r.request(
            &Recovery::sign("qc.ca", "bakery", pk(12), t, false, &[90; 32]),
            t,
        )
        .unwrap();
        assert_eq!(r.tick(&Z, t + RECOVERY_DELAY, YEAR), ["bakery"]);
        let g = r.get("bakery").unwrap();
        assert_eq!(
            (g.holder, g.kind, g.previous),
            (pk(12), Kind::Recovered, Some(pk(11)))
        );
        // A cancel needs a pending recovery, and only the holder signs one.
        assert_eq!(
            r.request(
                &Recovery::sign(
                    "qc.ca",
                    "bakery",
                    pk(12),
                    t + RECOVERY_DELAY,
                    true,
                    &[12; 32]
                ),
                t + RECOVERY_DELAY
            ),
            Err(Refused::NoPendingRecovery)
        );
    }

    #[test]
    fn claims_by_dns_and_number() {
        use super::super::claim::number_code;
        let mut r = Registry::new("ca", pk(1));
        r.grant(&Z, "example", pk(10), None, Vec::new(), 1000, YEAR)
            .unwrap();
        let c = Claim::decode(&Claim::sign(
            "ca",
            "example",
            None,
            2000,
            Proof::Dns,
            &[11; 32],
        ))
        .unwrap();
        let mine = format!(
            "kin1 site={}",
            crate::web::base32_encode(&crate::web::names::site_id(&pk(11)))
        );
        let theirs = format!(
            "kin1 site={}",
            crate::web::base32_encode(&crate::web::names::site_id(&pk(12)))
        );
        assert!(r.claim(&Z, &c, &[], 2000, YEAR).is_err());
        assert!(r.claim(&Z, &c, &[theirs], 2000, YEAR).is_err());
        assert!(
            r.claim(&Z, &c, std::slice::from_ref(&mine), 2000 + 2 * 86400, YEAR)
                .is_err()
        );
        let g = r
            .claim(&Z, &c, &["v=spf1".into(), mine], 2000, YEAR)
            .unwrap()
            .verify("ca", &pk(1), "example")
            .unwrap();
        // The DNS owner wins over the native holder: a reassignment, so pins warn.
        assert_eq!(
            (g.holder, g.kind, g.previous),
            (pk(11), Kind::Reassigned, Some(pk(10)))
        );

        let mut t = Registry::new("tel.ca", pk(1));
        let ask = |code: Option<String>, seed: u8| {
            Claim::decode(&Claim::sign(
                "tel.ca",
                "5145551234",
                None,
                3000,
                Proof::Number { code },
                &[seed; 32],
            ))
            .unwrap()
        };
        assert!(t.claim(&Z, &ask(None, 11), &[], 3000, YEAR).is_err());
        let code = number_code(&Z, "tel.ca", "5145551234", &pk(11), 3000 / 900);
        // The code is bound to the key it was sent for.
        assert!(
            t.claim(&Z, &ask(Some(code.clone()), 12), &[], 3000, YEAR)
                .is_err()
        );
        t.claim(&Z, &ask(Some(code), 11), &[], 3100, YEAR).unwrap();
        assert_eq!(t.get("5145551234").unwrap().holder, pk(11));
    }

    #[test]
    fn replay_proofs_and_consistency() {
        let mut r = reg();
        r.grant(&Z, "alice", pk(10), Some(pk(90)), Vec::new(), 1000, YEAR)
            .unwrap();
        r.grant(&Z, "bob", pk(11), None, Vec::new(), 1000, YEAR)
            .unwrap();
        let old = r.head(&Z, 1000);
        r.request(
            &Recovery::sign("qc.ca", "alice", pk(12), 1500, false, &[90; 32]),
            1500,
        )
        .unwrap();
        r.grant(&Z, "carol", pk(13), None, Vec::new(), 1600, YEAR)
            .unwrap();
        let again = Registry::replay("qc.ca", pk(1), r.entries.clone()).unwrap();
        assert_eq!(again.pending, r.pending);
        let p = again.prove("bob", &Z, 2000).unwrap();
        assert!(verify_inclusion(
            &leaf_hash(&p.grant),
            p.index,
            p.head.size,
            &p.path,
            &p.head.root
        ));
        let new = again.head(&Z, 2000);
        assert!(verify_consistency(
            old.size,
            new.size,
            &old.root,
            &new.root,
            &again.consistency(old.size)
        ));
        // Another zone's grant in the log is refused on replay.
        let mut other = Registry::new("on.ca", pk(2));
        other
            .grant(&[2; 32], "x", pk(10), None, Vec::new(), 1000, YEAR)
            .unwrap();
        assert!(Registry::replay("qc.ca", pk(1), other.entries).is_err());
    }
}
