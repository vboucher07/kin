//! What a boundary node answers when a client resolves a name through it:
//! every grant it fetched on the way down, in order, and the holder's site record. The client
//! checks all of it itself (the grants against the root list and each zone's key, the record
//! against the key the last grant names), so the boundary is trusted only with seeing the
//! lookup, as an ISP's resolver is today.
//!
//! ```text
//! "KINB" varint(version 0) varint(steps)
//!   per step: varint(len) zone, varint(len) label, varint(len) proven grant (0: the zone has none)
//! varint(len) site record (0: none, the walk ended without a holder)
//! ```

use crate::web::wire::put_varint;

const MAGIC: [u8; 4] = *b"KINB";
/// At most 8 delegations below the root list, plus the holder's own.
pub const MAX_STEPS: usize = 10;
/// Maximum encoded bundle size in bytes.
pub const MAX_BUNDLE: usize = 64 * 1024;

/// One zone asked on the way down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Zone contacted at this step.
    pub zone: String,
    /// Name requested from the zone.
    pub label: String,
    /// The zone's [`super::grant::Proven`] grant, encoded; `None`: the zone has none.
    pub proven: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// Grant lookup results and the optional site record they lead to.
pub struct Bundle {
    /// Lookups in resolution order.
    pub steps: Vec<Step>,
    /// Encoded site record, when available.
    pub record: Option<Vec<u8>>,
}

fn put_bytes(o: &mut Vec<u8>, b: &[u8]) {
    put_varint(o, b.len() as u64);
    o.extend_from_slice(b);
}

fn get_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..10 {
        let x = *b.get(*i)?;
        *i += 1;
        v |= u64::from(x & 0x7f) << (7 * k);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn get_bytes<'a>(b: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    let n = usize::try_from(get_varint(b, i)?).ok()?;
    let end = i.checked_add(n)?;
    let out = b.get(*i..end)?;
    *i = end;
    Some(out)
}

impl Bundle {
    /// Serializes the steps and site record into one bundle.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = MAGIC.to_vec();
        put_varint(&mut o, 0);
        put_varint(&mut o, self.steps.len() as u64);
        for s in &self.steps {
            put_bytes(&mut o, s.zone.as_bytes());
            put_bytes(&mut o, s.label.as_bytes());
            put_bytes(&mut o, s.proven.as_deref().unwrap_or(&[]));
        }
        put_bytes(&mut o, self.record.as_deref().unwrap_or(&[]));
        o
    }

    /// Reads a size-limited bundle, returning `None` on malformed input.
    pub fn decode(b: &[u8]) -> Option<Bundle> {
        if b.len() > MAX_BUNDLE || b.get(..4)? != MAGIC {
            return None;
        }
        let mut i = 4;
        if get_varint(b, &mut i)? != 0 {
            return None;
        }
        let n = usize::try_from(get_varint(b, &mut i)?).ok()?;
        if n > MAX_STEPS {
            return None;
        }
        let text = |x: &[u8]| String::from_utf8(x.to_vec()).ok();
        let mut steps = Vec::with_capacity(n);
        for _ in 0..n {
            let zone = text(get_bytes(b, &mut i)?)?;
            let label = text(get_bytes(b, &mut i)?)?;
            let p = get_bytes(b, &mut i)?;
            steps.push(Step {
                zone,
                label,
                proven: (!p.is_empty()).then(|| p.to_vec()),
            });
        }
        let r = get_bytes(b, &mut i)?;
        if i != b.len() {
            return None;
        }
        Some(Bundle {
            steps,
            record: (!r.is_empty()).then(|| r.to_vec()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_junk() {
        let b = Bundle {
            steps: vec![
                Step {
                    zone: "ca".into(),
                    label: "qc".into(),
                    proven: Some(vec![1, 2, 3]),
                },
                Step {
                    zone: "qc.ca".into(),
                    label: "café".into(),
                    proven: None,
                },
            ],
            record: Some(vec![9; 300]),
        };
        let e = b.encode();
        assert_eq!(Bundle::decode(&e), Some(b));
        for n in 0..e.len() {
            assert!(Bundle::decode(&e[..n]).is_none(), "{n}");
        }
        let mut long = e.clone();
        long.push(0);
        assert!(Bundle::decode(&long).is_none());
        assert_eq!(
            Bundle::decode(&Bundle::default().encode()),
            Some(Bundle::default())
        );
    }
}
