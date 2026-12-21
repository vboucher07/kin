//! Resolution rules for global names: what an input means,
//! the walk down the grants from the root list, what a key change means for a pin, numbers,
//! and the display line. Sans-I/O: [`Walk`] says which zone to ask for which label; the caller
//! asks (`kin_web::zone`) and feeds the answer back.

use super::grant::{Grant, GrantError, Kind, Proven};
use super::label::{LabelError, normalize_label, normalize_name};
use super::root::RootList;
use crate::web::base32_decode;
use crate::web::names::{Hint, site_id};

/// Well-known services. A label equal to one of these is reserved in every zone: registries don't
/// grant it, and `web.amazon.us` names `amazon.us`'s web service.
pub const SERVICES: &[&str] = &[
    "web",
    "mail",
    "chat",
    "call",
    "files",
    "api",
    "status",
    "support",
    "emergency",
];

/// Top-level names that never resolve globally.
pub const RESERVED: &[&str] = &["home", "test", "example", "invalid", "localhost"];

/// Short numbers that ask the area for its `emergency` service instead of resolving.
pub const EMERGENCY_NUMBERS: &[&str] = &["911", "112", "999", "000", "110", "119"];

/// The `kin.web` path at which a zone's serving nodes answer for one label's grant.
pub const GRANT_PATH: &str = "/.grant/";
/// The path of a zone's current signed tree head.
pub const HEAD_PATH: &str = "/.log/head";
/// The path at which a holder serves its own grant chain, root side first (one [`Proven`] per
/// level, each preceded by its length as a varint), for clients that reached it by key.
pub const CHAIN_PATH: &str = "/.grants";

/// Checks whether the label identifies a reserved service.
pub fn is_service(label: &str) -> bool {
    SERVICES.contains(&label)
}

/// What a typed name means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Under a zone of the root list: resolved through grants. Normalised.
    Global(String),
    /// Ends in `home`: the user's own devices; the labels left of it.
    Home(String),
    /// Ends in `test`, `example`, `invalid` or `localhost`: never resolves.
    Reserved(String),
    /// A site ID, with the labels left of it.
    Site([u8; 32], String),
    /// A petname or contact, with the labels left of it.
    Petname(String, String),
    /// `user@host`: an account on the host's service for the app.
    Account {
        /// Account name before the separator.
        user: String,
        /// Name of the host providing the account.
        host: Box<Input>,
    },
    /// One word that is no petname: never resolved globally; the app offers [`word_choices`].
    Word(String),
    /// Has a dot, and its top-level name isn't in the root list: a DNS domain with an `_kin`
    /// record, while DNS exists.
    Dns(String),
    /// Not a name (the reason).
    Invalid(LabelError),
}

/// Classifies typed input. `is_petname` says whether one label is a petname or contact.
pub fn classify_input(s: &str, root: &RootList, is_petname: impl Fn(&str) -> bool) -> Input {
    let s = s.trim();
    if let Some((user, host)) = s.rsplit_once('@')
        && !user.is_empty()
    {
        return Input::Account {
            user: user.trim().to_lowercase(),
            host: Box::new(classify_input(host, root, is_petname)),
        };
    }
    let lower = s.to_ascii_lowercase();
    let (left, last) = match lower.trim_end_matches('.').rsplit_once('.') {
        Some((l, r)) => (l.trim().to_string(), r.trim().to_string()),
        None => (String::new(), lower.trim().to_string()),
    };
    if let Some(id) = base32_decode::<32>(&last) {
        return Input::Site(id, left);
    }
    let name = match normalize_name(s) {
        Ok(n) => n,
        Err(e) => return Input::Invalid(e),
    };
    let (left, last) = match name.rsplit_once('.') {
        Some((l, r)) => (l.to_string(), r.to_string()),
        None => (String::new(), name.clone()),
    };
    if last == "home" {
        return Input::Home(left);
    }
    if RESERVED.contains(&last.as_str()) {
        return Input::Reserved(name);
    }
    if is_petname(&last) {
        return Input::Petname(last, left);
    }
    if left.is_empty() {
        return Input::Word(name);
    }
    if root.zone(&last).is_some() {
        Input::Global(name)
    } else {
        Input::Dns(name)
    }
}

/// The choices for a single word, in order: visited names whose holder's label is the word, then
/// the word under the home country, then under each generic zone.
pub fn word_choices(
    word: &str,
    country: Option<&str>,
    root: &RootList,
    visited: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = visited
        .iter()
        .filter(|v| v.split('.').next() == Some(word) && v.contains('.'))
        .cloned()
        .collect();
    let mut push = |n: String| {
        if !out.contains(&n) {
            out.push(n);
        }
    };
    if let Some(c) = country
        && root.zone(c).is_some()
    {
        push(format!("{word}.{c}"));
    }
    for z in &root.zones {
        if z.name.len() > 2 && z.name != "tel" {
            push(format!("{word}.{}", z.name));
        }
    }
    out
}

/// What to do next while walking a name down its grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Ask the zone (its key, its name, where its nodes are) for this label's grant.
    Ask {
        /// Zone to query next.
        zone: String,
        /// Key used to verify the zone’s response.
        zone_key: [u8; 32],
        /// Where to contact the zone.
        hints: Vec<Hint>,
        /// Label to request from the zone.
        label: String,
    },
    /// Done: the key that holds the name, and the holder's own labels left of it.
    Found(Found),
}

/// Who holds a name, and how that was established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The holder's site key; its site record must claim [`Found::held`].
    pub holder: [u8; 32],
    /// The name the key holds (`amazon.us`).
    pub held: String,
    /// Labels left of it, which the holder's site record resolves (`eu` in `eu.amazon.us`).
    pub own: String,
    /// The zone that granted it (`us`); empty for a top-level zone (the root list).
    pub granted_by: String,
    /// The grants from the top down.
    pub chain: Vec<Grant>,
    /// Hints for the holder's serving nodes.
    pub hints: Vec<Hint>,
    /// Things to tell the user (an expired grant accepted because it was pinned).
    pub notes: Vec<String>,
}

/// The walk down one name's grants.
#[derive(Debug, Clone)]
pub struct Walk {
    /// The labels still to walk, right to left (the next one last).
    rest: Vec<String>,
    zone: String,
    key: [u8; 32],
    hints: Vec<Hint>,
    chain: Vec<Grant>,
    notes: Vec<String>,
}

/// Why a walk failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkError {
    /// The top-level name isn't in the root list.
    NoZone(String),
    /// The grant could not be checked.
    Grant(String, GrantError),
    /// The grant expired, and the holder isn't one the user pinned.
    Expired(String),
    /// Not yet valid by the given clock.
    NotYet(String),
    /// The grant chain exceeds the depth limit.
    TooDeep,
}

impl core::fmt::Display for WalkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WalkError::NoZone(z) => write!(f, "{z:?} is not a zone of the root list"),
            WalkError::Grant(n, e) => write!(f, "{n}: {e}"),
            WalkError::Expired(n) => write!(f, "{n}: the grant has expired"),
            WalkError::NotYet(n) => {
                write!(f, "{n}: the grant isn't valid yet (is the clock right?)")
            }
            WalkError::TooDeep => write!(
                f,
                "more than {} delegations",
                crate::web::names::MAX_DELEGATIONS
            ),
        }
    }
}

impl Walk {
    /// Starts at the name's top-level zone (`name` normalised, as [`Input::Global`] gives it).
    pub fn new(root: &RootList, name: &str) -> Result<Walk, WalkError> {
        let mut rest: Vec<String> = name.split('.').map(str::to_string).collect();
        let tld = rest.pop().unwrap_or_default();
        let z = root.zone(&tld).ok_or(WalkError::NoZone(tld.clone()))?;
        Ok(Walk {
            rest,
            zone: tld,
            key: z.key,
            hints: z.hints.clone(),
            chain: Vec::new(),
            notes: Vec::new(),
        })
    }

    fn found(&self) -> Found {
        Found {
            holder: self.key,
            held: self.zone.clone(),
            own: self
                .rest
                .iter()
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                .join("."),
            granted_by: self
                .chain
                .last()
                .map(|g| g.zone.clone())
                .unwrap_or_default(),
            chain: self.chain.clone(),
            hints: self.hints.clone(),
            notes: self.notes.clone(),
        }
    }

    /// What to ask next. A service label is never asked for: it and the labels left of it are the
    /// holder's.
    pub fn next(&self) -> Next {
        match self.rest.last() {
            Some(l) if !is_service(l) => Next::Ask {
                zone: self.zone.clone(),
                zone_key: self.key,
                hints: self.hints.clone(),
                label: l.clone(),
            },
            _ => Next::Found(self.found()),
        }
    }

    /// Feeds the zone's answer to the last [`Next::Ask`]: its proven grant, or `None` when the zone
    /// has no grant for the label (the label is then the holder's own). `pinned` is the site ID the
    /// user pinned for the name being granted, if any (a pinned grant past its expiry is accepted
    /// with a note).
    pub fn feed(
        &mut self,
        answer: Option<&Proven>,
        now: u64,
        pinned: Option<[u8; 32]>,
    ) -> Result<Next, WalkError> {
        let Some(p) = answer else {
            return Ok(Next::Found(self.found()));
        };
        let label = self.rest.last().cloned().expect("asked for a label");
        let name = format!("{label}.{}", self.zone);
        let g = p
            .verify(&self.zone, &self.key, &label)
            .map_err(|e| WalkError::Grant(name.clone(), e))?;
        if g.issued > now.saturating_add(3600) {
            return Err(WalkError::NotYet(name));
        }
        if now > g.expires {
            if pinned != Some(site_id(&g.holder)) {
                return Err(WalkError::Expired(name));
            }
            self.notes.push(format!(
                "{name}: the grant expired at {}; kept because you pinned it",
                g.expires
            ));
        }
        if self.chain.len() >= crate::web::names::MAX_DELEGATIONS {
            return Err(WalkError::TooDeep);
        }
        self.rest.pop();
        self.zone = name;
        self.key = g.holder;
        self.hints = g.hints.clone();
        self.chain.push(g);
        Ok(self.next())
    }
}

/// What a pinned name now resolving to another key means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Never seen: pin it.
    New,
    /// The pinned key.
    Same,
    /// The old key handed the name over: follow, and update the pin.
    Follow,
    /// The recovery key moved it after the delay: follow, update the pin, tell the user.
    Recovered,
    /// Someone else holds it now: warn, don't load.
    Different,
}

/// Compares the key a name now has (with its last grant, if any) to the site ID pinned for it.
pub fn trust(pinned: Option<[u8; 32]>, holder: &[u8; 32], grant: Option<&Grant>) -> Trust {
    let Some(p) = pinned else { return Trust::New };
    if p == site_id(holder) {
        return Trust::Same;
    }
    match grant {
        Some(g) if g.previous.is_some_and(|k| site_id(&k) == p) => match g.kind {
            Kind::Handover => Trust::Follow,
            Kind::Recovered => Trust::Recovered,
            _ => Trust::Different,
        },
        _ => Trust::Different,
    }
}

/// The display line: `amazon.us · granted by .us`.
pub fn display(f: &Found) -> String {
    let held = &f.held;
    let by = if f.granted_by.is_empty() {
        "the root list".to_string()
    } else {
        format!(".{}", f.granted_by)
    };
    if f.own.is_empty() {
        format!("{held} · granted by {by}")
    } else {
        format!("{}.{held} · {held} granted by {by}", f.own)
    }
}

/// What a dialled number means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dial {
    /// Ask the area for its `emergency` service.
    Emergency,
    /// The names to resolve, in order (several when a dialling code has several zones).
    Names(Vec<String>),
    /// The supplied data cannot resolve this name.
    Invalid(&'static str),
}

/// Turns dialled digits into names: `+` and a dialling code pick the zones from the root list,
/// else the digits are in `home` (the phone's home `tel` zone). Spaces, dashes, dots and
/// parentheses are ignored.
pub fn resolve_dial(input: &str, home: &str, root: &RootList) -> Dial {
    let intl = input.trim_start().starts_with('+');
    let digits: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '(' | ')' | '+'))
        .collect();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Dial::Invalid("only digits, and + in front");
    }
    if !intl && EMERGENCY_NUMBERS.contains(&digits.as_str()) {
        return Dial::Emergency;
    }
    let ok = |n: &str| (3..=15).contains(&n.len());
    if !intl {
        return if ok(&digits) {
            Dial::Names(vec![format!("{digits}.{home}")])
        } else {
            Dial::Invalid("a number has 3 to 15 digits")
        };
    }
    for len in 1..=3.min(digits.len()) {
        let (code, rest) = digits.split_at(len);
        let zones = root.dialling_zones(code);
        if !zones.is_empty() {
            if !ok(rest) {
                return Dial::Invalid("a number has 3 to 15 digits");
            }
            return Dial::Names(zones.iter().map(|z| format!("{rest}.{z}")).collect());
        }
    }
    Dial::Invalid("no zone for this dialling code")
}

/// Whether a label is a number.
pub fn is_number(label: &str) -> bool {
    (3..=15).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_digit())
}

/// Whether a registry may grant `label`: a normalised label, not a reserved service name, and in a
/// `tel` zone a number. Look-alike refusal needs the zone's other labels, so the registry checks it
/// ([`super::label::skeleton`]).
pub fn grantable(zone: &str, label: &str) -> Result<(), String> {
    if normalize_label(label).ok().as_deref() != Some(label) {
        return Err(format!("{label:?} is not a normalised label"));
    }
    if is_service(label) {
        return Err(format!("{label:?} is a reserved service name"));
    }
    let tel = zone == "tel" || zone.starts_with("tel.");
    if tel && !is_number(label) {
        return Err("a tel zone grants numbers of 3 to 15 digits only".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::grant::Recovery;
    use super::super::log::{TreeHead, inclusion_proof, leaf_hash, root as mroot};
    use super::super::root::Zone;
    use super::*;
    use kin_crypto::ed25519::SigningKey;

    fn pk(s: u8) -> [u8; 32] {
        SigningKey::from_seed(&[s; 32]).public_key()
    }

    fn rootlist() -> RootList {
        RootList {
            serial: 1,
            issued: 0,
            threshold: 1,
            keyholders: vec![pk(200)],
            zones: vec![
                Zone {
                    name: "ca".into(),
                    key: pk(1),
                    hints: Vec::new(),
                },
                Zone {
                    name: "com".into(),
                    key: pk(2),
                    hints: Vec::new(),
                },
                Zone {
                    name: "me".into(),
                    key: pk(3),
                    hints: Vec::new(),
                },
                Zone {
                    name: "tel".into(),
                    key: pk(4),
                    hints: Vec::new(),
                },
            ],
            dialling: vec![
                ("1".into(), vec!["tel.ca".into(), "tel.us".into()]),
                ("33".into(), vec!["tel.fr".into()]),
            ],
        }
    }

    fn proven(
        zone: &str,
        zseed: u8,
        label: &str,
        holder: u8,
        kind: Kind,
        previous: Option<u8>,
    ) -> Proven {
        let g = Grant {
            zone: zone.into(),
            granter: pk(zseed),
            label: label.into(),
            holder: pk(holder),
            issued: 1000,
            expires: 5000,
            recovery: None,
            kind,
            previous: previous.map(pk),
            hints: Vec::new(),
        };
        let b = g.sign(&[zseed; 32]);
        let leaves = vec![leaf_hash(b"a"), leaf_hash(&b), leaf_hash(b"c")];
        Proven {
            grant: b,
            index: 1,
            head: TreeHead::sign(3, mroot(&leaves), 1000, &[zseed; 32]),
            path: inclusion_proof(&leaves, 1),
        }
    }

    #[test]
    fn classifies_input() {
        let r = rootlist();
        let pet = |n: &str| n == "mom";
        assert_eq!(
            classify_input("Alice.Montreal.QC.CA", &r, pet),
            Input::Global("alice.montreal.qc.ca".into())
        );
        assert_eq!(
            classify_input("printer.home", &r, pet),
            Input::Home("printer".into())
        );
        assert_eq!(
            classify_input("x.test", &r, pet),
            Input::Reserved("x.test".into())
        );
        assert_eq!(
            classify_input("mom", &r, pet),
            Input::Petname("mom".into(), String::new())
        );
        assert_eq!(
            classify_input("amazon", &r, pet),
            Input::Word("amazon".into())
        );
        assert_eq!(
            classify_input("foo.bar", &r, pet),
            Input::Dns("foo.bar".into())
        );
        assert_eq!(
            classify_input("andré.me", &r, pet),
            Input::Global("andré.me".into())
        );
        assert_eq!(
            classify_input("xn--andr-epa.me", &r, pet),
            Input::Global("andré.me".into())
        );
        let id = crate::web::base32_encode(&[5; 32]);
        assert_eq!(
            classify_input(&format!("mail.{id}"), &r, pet),
            Input::Site([5; 32], "mail".into())
        );
        assert_eq!(
            classify_input("bob@amazon.com", &r, pet),
            Input::Account {
                user: "bob".into(),
                host: Box::new(Input::Global("amazon.com".into()))
            }
        );
        assert!(matches!(
            classify_input("a_b.ca", &r, pet),
            Input::Invalid(_)
        ));
        assert_eq!(
            word_choices(
                "amazon",
                Some("ca"),
                &r,
                &["amazon.us".into(), "amazonia.com".into()]
            ),
            ["amazon.us", "amazon.ca", "amazon.com"]
        );
    }

    #[test]
    fn walks_grants() {
        let r = rootlist();
        let mut w = Walk::new(&r, "phone.alice.montreal.qc.ca").unwrap();
        // ca → qc → montreal → alice; `phone` is alice's own.
        let steps = [
            ("ca", 1, "qc", 10),
            ("qc.ca", 10, "montreal", 11),
            ("montreal.qc.ca", 11, "alice", 12),
        ];
        for (zone, zs, label, holder) in steps {
            match w.next() {
                Next::Ask {
                    zone: z,
                    zone_key,
                    label: l,
                    ..
                } => {
                    assert_eq!((z.as_str(), zone_key, l.as_str()), (zone, pk(zs), label))
                }
                n => panic!("{n:?}"),
            }
            let p = proven(zone, zs, label, holder, Kind::New, None);
            w.feed(Some(&p), 2000, None).unwrap();
        }
        let Next::Ask { zone, label, .. } = w.next() else {
            panic!()
        };
        assert_eq!(
            (zone.as_str(), label.as_str()),
            ("alice.montreal.qc.ca", "phone")
        );
        let Next::Found(f) = w.feed(None, 2000, None).unwrap() else {
            panic!()
        };
        assert_eq!(
            (
                f.holder,
                f.held.as_str(),
                f.own.as_str(),
                f.granted_by.as_str()
            ),
            (pk(12), "alice.montreal.qc.ca", "phone", "montreal.qc.ca")
        );
        assert_eq!(f.chain.len(), 3);
        assert_eq!(
            display(&f),
            "phone.alice.montreal.qc.ca · alice.montreal.qc.ca granted by .montreal.qc.ca"
        );

        // A grant from the wrong zone key, or for another label, stops the walk.
        let mut w = Walk::new(&r, "bank.ca").unwrap();
        assert!(matches!(
            w.feed(
                Some(&proven("ca", 9, "bank", 10, Kind::New, None)),
                2000,
                None
            ),
            Err(WalkError::Grant(..))
        ));
        assert!(matches!(
            w.feed(
                Some(&proven("ca", 1, "bonk", 10, Kind::New, None)),
                2000,
                None
            ),
            Err(WalkError::Grant(..))
        ));
        // Expired: refused unless pinned.
        let p = proven("ca", 1, "bank", 10, Kind::New, None);
        assert_eq!(
            w.clone().feed(Some(&p), 6000, None),
            Err(WalkError::Expired("bank.ca".into()))
        );
        let Next::Found(f) = w.feed(Some(&p), 6000, Some(site_id(&pk(10)))).unwrap() else {
            panic!()
        };
        assert_eq!(f.notes.len(), 1);
        // Service labels belong to the holder; the top-level zone itself is held by its registry.
        let w = Walk::new(&r, "web.ca").unwrap();
        assert!(
            matches!(w.next(), Next::Found(f) if f.holder == pk(1) && f.own == "web" && f.granted_by.is_empty())
        );
        assert_eq!(
            Walk::new(&r, "x.zz").unwrap_err(),
            WalkError::NoZone("zz".into())
        );
    }

    #[test]
    fn trust_on_key_changes() {
        let p = Some(site_id(&pk(10)));
        let g = |kind, prev| Grant::decode(&proven("ca", 1, "bank", 11, kind, prev).grant).unwrap();
        assert_eq!(trust(None, &pk(10), None), Trust::New);
        assert_eq!(trust(p, &pk(10), None), Trust::Same);
        assert_eq!(
            trust(p, &pk(11), Some(&g(Kind::Handover, Some(10)))),
            Trust::Follow
        );
        assert_eq!(
            trust(p, &pk(11), Some(&g(Kind::Recovered, Some(10)))),
            Trust::Recovered
        );
        assert_eq!(
            trust(p, &pk(11), Some(&g(Kind::Reassigned, Some(10)))),
            Trust::Different
        );
        // A handover from someone else's key isn't one from the pinned key.
        assert_eq!(
            trust(p, &pk(11), Some(&g(Kind::Handover, Some(9)))),
            Trust::Different
        );
        assert_eq!(
            trust(p, &pk(11), Some(&g(Kind::New, None))),
            Trust::Different
        );
        let _ = Recovery::sign;
    }

    #[test]
    fn numbers() {
        let r = rootlist();
        assert_eq!(
            resolve_dial("(514) 555-1234", "tel.ca", &r),
            Dial::Names(vec!["5145551234.tel.ca".into()])
        );
        assert_eq!(
            resolve_dial("+1 514 555 1234", "tel.fr", &r),
            Dial::Names(vec!["5145551234.tel.ca".into(), "5145551234.tel.us".into()])
        );
        assert_eq!(
            resolve_dial("+33 1 23 45 67 89", "tel.ca", &r),
            Dial::Names(vec!["123456789.tel.fr".into()])
        );
        assert_eq!(resolve_dial("911", "tel.ca", &r), Dial::Emergency);
        assert_eq!(resolve_dial("112", "tel.fr", &r), Dial::Emergency);
        assert!(matches!(
            resolve_dial("+999 123", "tel.ca", &r),
            Dial::Invalid(_)
        ));
        assert!(matches!(resolve_dial("12", "tel.ca", &r), Dial::Invalid(_)));
        assert!(matches!(
            resolve_dial("12a4", "tel.ca", &r),
            Dial::Invalid(_)
        ));
        assert!(grantable("tel.ca", "5145551234").is_ok());
        assert!(grantable("tel.ca", "alice").is_err());
        assert!(grantable("qc.ca", "web").is_err());
        assert!(grantable("hydro.qc.ca", "204").is_ok());
    }
}
