//! The root list: the top-level zones and their keys, the dialling-code table of the `tel` zones,
//! and the keyholders who sign it, k of n.
//!
//! ```text
//! root list  "KINL" version:varint len:varint body[len] count:varint (index:varint sig[64])*
//!            each sig over "kin.root\0" ‖ body, by keyholder `index`
//! ```
//!
//! A client ships one root list and trusts it. A newer list (higher `serial`) replaces it only
//! when signed by at least `threshold` of the **current** list's keyholders, so the list
//! changes its own keyholders, and no single key changes anything.

use kin_crypto::ed25519::{self, SigningKey};

use super::grant::GrantError;
use super::label::normalize_label;
use crate::web::names::Hint;
use crate::web::proto::{Out, ProtoError, fields, hash_value, int_value, str_value, varint_in};
use crate::web::wire::put_varint;

/// Prefix identifying a root list.
pub const ROOT_MAGIC: [u8; 4] = *b"KINL";
/// Supported root list format version.
pub const ROOT_VERSION: u64 = 0;
const ROOT_TAG: &[u8] = b"kin.root\0";
const MAX_ROOT: usize = 256 * 1024;

/// Keyholder signatures: (index in `keyholders`, signature).
pub type Signatures = Vec<(u64, [u8; 64])>;

/// One top-level zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// The top-level label (`ca`, `me`, `tel`…).
    pub name: String,
    /// The registry's key: it signs the zone's grants and log heads.
    pub key: [u8; 32],
    /// Where the registry's serving nodes are.
    pub hints: Vec<Hint>,
}

/// The root list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootList {
    /// Higher replaces lower.
    pub serial: u64,
    /// Unix seconds.
    pub issued: u64,
    /// Minimum number of signatures required.
    pub threshold: u64,
    /// Keys authorized to sign root lists.
    pub keyholders: Vec<[u8; 32]>,
    /// Zones trusted by this list.
    pub zones: Vec<Zone>,
    /// Dialling code (`1`, `33`) → the zones that hold its numbers (`tel.ca`, `tel.us`).
    pub dialling: Vec<(String, Vec<String>)>,
}

mod id {
    pub const SERIAL: u64 = 1;
    pub const ISSUED: u64 = 2;
    pub const THRESHOLD: u64 = 3;
    pub const KEYHOLDER: u64 = 4;
    pub const ZONE: u64 = 5;
    pub const DIAL: u64 = 6;
    pub const Z_NAME: u64 = 1;
    pub const Z_KEY: u64 = 2;
    pub const Z_HINT: u64 = 3;
    pub const D_CODE: u64 = 1;
    pub const D_ZONE: u64 = 2;
}

impl RootList {
    /// Encodes the part of the list covered by signatures.
    pub fn body(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.int(id::SERIAL, self.serial);
        o.int(id::ISSUED, self.issued);
        o.int(id::THRESHOLD, self.threshold);
        for k in &self.keyholders {
            o.bytes(id::KEYHOLDER, k);
        }
        for z in &self.zones {
            let mut zo = Out::default();
            zo.bytes(id::Z_NAME, z.name.as_bytes());
            zo.bytes(id::Z_KEY, &z.key);
            for h in &z.hints {
                zo.bytes(id::Z_HINT, h.to_string().as_bytes());
            }
            o.bytes(id::ZONE, &zo.0);
        }
        for (code, zones) in &self.dialling {
            let mut d = Out::default();
            d.bytes(id::D_CODE, code.as_bytes());
            for z in zones {
                d.bytes(id::D_ZONE, z.as_bytes());
            }
            o.bytes(id::DIAL, &d.0);
        }
        o.0
    }

    /// One keyholder's signature over the list.
    pub fn signature(body: &[u8], seed: &[u8; 32]) -> [u8; 64] {
        let mut m = ROOT_TAG.to_vec();
        m.extend_from_slice(body);
        SigningKey::from_seed(seed).sign(&m)
    }

    /// The signed list: the body and the keyholders' signatures (index in `keyholders`).
    pub fn encode(&self, sigs: &[(u64, [u8; 64])]) -> Vec<u8> {
        let body = self.body();
        let mut out = ROOT_MAGIC.to_vec();
        put_varint(&mut out, ROOT_VERSION);
        put_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        put_varint(&mut out, sigs.len() as u64);
        for (i, s) in sigs {
            put_varint(&mut out, *i);
            out.extend_from_slice(s);
        }
        out
    }

    /// Decodes a list and its signatures (not checked: see [`RootList::verify_self`] and [`RootList::verify_update`]).
    pub fn decode(b: &[u8]) -> Result<(RootList, Vec<u8>, Signatures), GrantError> {
        if b.len() > MAX_ROOT || b.get(..4) != Some(&ROOT_MAGIC[..]) {
            return Err(GrantError::Malformed("not a root list"));
        }
        let mut i = 4;
        if varint_in(b, &mut i, 0)? != ROOT_VERSION {
            return Err(GrantError::Malformed("unsupported version"));
        }
        let len = varint_in(b, &mut i, 0)? as usize;
        if b.len() - i < len {
            return Err(GrantError::Malformed("wrong length"));
        }
        let body = b[i..i + len].to_vec();
        i += len;
        let n = varint_in(b, &mut i, 0)?;
        let mut sigs = Vec::new();
        for _ in 0..n.min(64) {
            let k = varint_in(b, &mut i, 0)?;
            let s: [u8; 64] = b
                .get(i..i + 64)
                .ok_or(GrantError::Malformed("short signature"))?
                .try_into()
                .expect("64");
            i += 64;
            sigs.push((k, s));
        }
        if i != b.len() {
            return Err(GrantError::Malformed("trailing bytes"));
        }
        let mut r = RootList {
            serial: 0,
            issued: 0,
            threshold: 0,
            keyholders: Vec::new(),
            zones: Vec::new(),
            dialling: Vec::new(),
        };
        for (fid, v) in fields(&body)? {
            match fid {
                id::SERIAL => r.serial = int_value(v, fid)?,
                id::ISSUED => r.issued = int_value(v, fid)?,
                id::THRESHOLD => r.threshold = int_value(v, fid)?,
                id::KEYHOLDER => r.keyholders.push(hash_value(v, fid)?),
                id::ZONE => {
                    let (mut name, mut key, mut hints) = (None, None, Vec::new());
                    for (zid, zv) in fields(v)? {
                        match zid {
                            id::Z_NAME => name = Some(str_value(zv, zid)?),
                            id::Z_KEY => key = Some(hash_value(zv, zid)?),
                            id::Z_HINT => hints.extend(Hint::parse(&str_value(zv, zid)?)),
                            _ => {}
                        }
                    }
                    let name = name.ok_or(ProtoError::Missing(id::Z_NAME))?;
                    if normalize_label(&name).ok().as_deref() != Some(name.as_str()) {
                        return Err(GrantError::Malformed("zone name is not a normalised label"));
                    }
                    r.zones.push(Zone {
                        name,
                        key: key.ok_or(ProtoError::Missing(id::Z_KEY))?,
                        hints,
                    });
                }
                id::DIAL => {
                    let (mut code, mut zones) = (None, Vec::new());
                    for (did, dv) in fields(v)? {
                        match did {
                            id::D_CODE => code = Some(str_value(dv, did)?),
                            id::D_ZONE => zones.push(str_value(dv, did)?),
                            _ => {}
                        }
                    }
                    r.dialling
                        .push((code.ok_or(ProtoError::Missing(id::D_CODE))?, zones));
                }
                _ => {}
            }
        }
        if r.threshold == 0 || r.threshold > r.keyholders.len() as u64 {
            return Err(GrantError::Malformed("threshold must be 1..=keyholders"));
        }
        Ok((r, body, sigs))
    }

    /// How many distinct keyholders of `by` signed `body`.
    fn count(by: &RootList, body: &[u8], sigs: &[(u64, [u8; 64])]) -> u64 {
        let mut m = ROOT_TAG.to_vec();
        m.extend_from_slice(body);
        let mut seen: Vec<u64> = Vec::new();
        for (i, s) in sigs {
            if let Some(k) = by.keyholders.get(*i as usize)
                && !seen.contains(i)
                && ed25519::verify(k, &m, s)
            {
                seen.push(*i);
            }
        }
        seen.len() as u64
    }

    /// Checks a list signed by its own keyholders (the one a client ships with).
    pub fn verify_self(b: &[u8]) -> Result<RootList, GrantError> {
        let (r, body, sigs) = Self::decode(b)?;
        if Self::count(&r, &body, &sigs) < r.threshold {
            return Err(GrantError::Threshold);
        }
        Ok(r)
    }

    /// Accepts `b` as the successor of `self`: a higher serial, signed by `self.threshold` of
    /// `self`'s keyholders (and by its own threshold of its own, so it can be updated in turn).
    pub fn verify_update(&self, b: &[u8]) -> Result<RootList, GrantError> {
        let (r, body, sigs) = Self::decode(b)?;
        if r.serial <= self.serial {
            return Err(GrantError::Malformed(
                "not newer than the current root list",
            ));
        }
        if Self::count(self, &body, &sigs) < self.threshold
            || Self::count(&r, &body, &sigs) < r.threshold
        {
            return Err(GrantError::Threshold);
        }
        Ok(r)
    }

    /// Finds a root zone by name.
    pub fn zone(&self, name: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.name == name)
    }

    /// The zones that hold numbers of dialling code `code`.
    pub fn dialling_zones(&self, code: &str) -> &[String] {
        self.dialling
            .iter()
            .find(|d| d.0 == code)
            .map_or(&[], |d| &d.1[..])
    }
}

/// Text form of a root list (`kin zone root`), one item per line, `#` comments:
///
/// ```text
/// serial 1
/// threshold 2
/// keyholder <64 hex or 52 base32>
/// zone ca <key> [<hint>]...
/// dial 1 tel.ca tel.us
/// ```
pub fn parse_text(text: &str, issued: u64) -> Result<RootList, String> {
    let key = |s: &str| {
        crate::parse_hex::<32>(s)
            .or_else(|| crate::web::base32_decode::<32>(s))
            .ok_or_else(|| format!("bad key {s:?}"))
    };
    let mut r = RootList {
        serial: 1,
        issued,
        threshold: 1,
        keyholders: Vec::new(),
        zones: Vec::new(),
        dialling: Vec::new(),
    };
    for (n, line) in text.lines().enumerate() {
        let w: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let err = |e: String| format!("line {}: {e}", n + 1);
        match w.as_slice() {
            [] => {}
            ["serial", v] => r.serial = v.parse().map_err(|_| err("bad serial".into()))?,
            ["threshold", v] => r.threshold = v.parse().map_err(|_| err("bad threshold".into()))?,
            ["keyholder", k] => r.keyholders.push(key(k).map_err(err)?),
            ["zone", name, k, hints @ ..] => {
                let name = normalize_label(name).map_err(|e| err(e.to_string()))?;
                let hints = hints
                    .iter()
                    .map(|h| Hint::parse(h).ok_or_else(|| err(format!("bad hint {h:?}"))))
                    .collect::<Result<_, _>>()?;
                r.zones.push(Zone {
                    name,
                    key: key(k).map_err(err)?,
                    hints,
                });
            }
            ["dial", code, zones @ ..]
                if code.bytes().all(|b| b.is_ascii_digit()) && !zones.is_empty() =>
            {
                r.dialling.push((
                    code.to_string(),
                    zones.iter().map(|z| z.to_string()).collect(),
                ))
            }
            _ => return Err(err(format!("can't read {line:?}"))),
        }
    }
    if r.threshold == 0 || r.threshold as usize > r.keyholders.len() {
        return Err("threshold must be between 1 and the number of keyholders".into());
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(s: u8) -> [u8; 32] {
        SigningKey::from_seed(&[s; 32]).public_key()
    }

    fn list(serial: u64, holders: &[u8], k: u64) -> RootList {
        RootList {
            serial,
            issued: 100,
            threshold: k,
            keyholders: holders.iter().map(|&s| pk(s)).collect(),
            zones: vec![Zone {
                name: "ca".into(),
                key: pk(50),
                hints: Vec::new(),
            }],
            dialling: vec![("1".into(), vec!["tel.ca".into(), "tel.us".into()])],
        }
    }

    fn signed(r: &RootList, seeds: &[(u64, u8)]) -> Vec<u8> {
        let body = r.body();
        let sigs: Vec<_> = seeds
            .iter()
            .map(|&(i, s)| (i, RootList::signature(&body, &[s; 32])))
            .collect();
        r.encode(&sigs)
    }

    #[test]
    fn two_of_three() {
        let r = list(1, &[1, 2, 3], 2);
        assert_eq!(
            RootList::verify_self(&signed(&r, &[(0, 1), (2, 3)])).unwrap(),
            r
        );
        // One key alone, or the same key twice, isn't enough.
        assert!(RootList::verify_self(&signed(&r, &[(0, 1)])).is_err());
        assert!(RootList::verify_self(&signed(&r, &[(0, 1), (0, 1)])).is_err());
        // A signature filed under the wrong keyholder doesn't count.
        assert!(RootList::verify_self(&signed(&r, &[(0, 1), (1, 3)])).is_err());
        assert_eq!(r.dialling_zones("1"), ["tel.ca", "tel.us"]);
        assert!(r.zone("ca").is_some() && r.zone("us").is_none());
    }

    #[test]
    fn updates_need_the_old_keyholders() {
        let old = list(1, &[1, 2, 3], 2);
        // Grows to 3 of 5, signed by two old keyholders and three new ones.
        let new = list(2, &[1, 2, 3, 4, 5], 3);
        let ok = signed(&new, &[(0, 1), (1, 2), (3, 4)]);
        assert_eq!(old.verify_update(&ok).unwrap(), new);
        // New keyholders alone can't take over.
        let takeover = list(2, &[7, 8, 9], 2);
        assert!(
            old.verify_update(&signed(&takeover, &[(0, 7), (1, 8)]))
                .is_err()
        );
        // Not newer.
        let same = list(1, &[1, 2, 3], 2);
        assert!(
            old.verify_update(&signed(&same, &[(0, 1), (1, 2)]))
                .is_err()
        );
    }

    #[test]
    fn text_form() {
        let t = format!(
            "serial 3\nthreshold 2\nkeyholder {}\nkeyholder {}\nkeyholder {}\nzone CA {}\ndial 1 tel.ca tel.us # NANP\n",
            crate::to_hex(&pk(1)),
            crate::to_hex(&pk(2)),
            crate::web::base32_encode(&pk(3)),
            crate::to_hex(&pk(50))
        );
        let r = parse_text(&t, 100).unwrap();
        assert_eq!(
            r,
            RootList {
                serial: 3,
                ..list(3, &[1, 2, 3], 2)
            }
        );
        assert!(parse_text("threshold 2\nkeyholder 00\n", 0).is_err());
    }
}
