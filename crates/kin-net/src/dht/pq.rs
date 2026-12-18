//! Checks of DHT locators against post-quantum records (docs/milestone-5.5.md §2.7); the
//! record formats are [`crate::pqrec`].

pub use crate::pqrec::*;

/// Why a locator doesn't match a destination's post-quantum records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mismatch {
    /// The locator names another area than the pq-dest.
    Area,
    /// A certificate is signed by another key than the pq-area's.
    AreaKey,
    /// A boundary the pq-area doesn't list.
    Boundary,
    /// The locator's announce doesn't continue the pq-dest's chain checkpoint (no token, or
    /// not the chain's value for its slot).
    Chain,
}

/// Checks a locator (already verified with Ed25519, [`super::record::verify_locator`]) against
/// the destination's pq-dest and, when it names one, its area's pq-area: the same area, and
/// every entry's certificate signed by the pq-area's area key for a boundary it lists.
pub fn check_locator(
    rec: &[u8],
    dest: &DestFacts,
    area: Option<&AreaFacts>,
) -> Result<(), Mismatch> {
    let loc = super::record::parse_locator(rec).map_err(|_| Mismatch::Area)?;
    let ann = crate::announce::verify_announce(loc.announce).map_err(|_| Mismatch::Area)?;
    if ann.area != Some(dest.area.0) {
        return Err(Mismatch::Area);
    }
    if let Some((cs, ct)) = dest.checkpoint
        && !chain_matches(&ann.address, cs, &ct, ann.sequence, ann.chain.as_ref())
    {
        return Err(Mismatch::Chain);
    }
    let Some(area) = area else {
        return Ok(());
    };
    for e in &loc.entries {
        let c = crate::area::AreaCert::parse(e.cert).ok_or(Mismatch::AreaKey)?;
        if c.area_key != area.area_key {
            return Err(Mismatch::AreaKey);
        }
        if !area.boundaries.contains(&c.boundary) {
            return Err(Mismatch::Boundary);
        }
    }
    Ok(())
}

/// Whether an announce with `seq` and token `tok` belongs to the chain whose slot `cs` has the
/// token `ct`: an older slot's token is computed from the checkpoint, a newer one walked back to
/// it, each at most [`crate::chain::MAX_STEPS`] apart. Another epoch than the checkpoint's is
/// taken (a record from before the yearly switch, republished within 20 min).
fn chain_matches(
    addr: &crate::identity::Address,
    cs: u32,
    ct: &[u8; 32],
    seq: u64,
    tok: Option<&[u8; 32]>,
) -> bool {
    use crate::chain::{MAX_STEPS, epoch, slot};
    use kin_crypto::hash_chain::walk;
    use kin_crypto::util::ct_eq;
    let (Some(tok), Some(s)) = (tok, slot(seq)) else {
        return false;
    };
    if epoch(s) != epoch(cs) {
        return true;
    }
    if u64::from(s.abs_diff(cs)) > MAX_STEPS {
        return false;
    }
    if s <= cs {
        ct_eq(&walk(&addr.0, cs, ct, s), tok)
    } else {
        ct_eq(&walk(&addr.0, s, tok, cs), ct)
    }
}

#[cfg(all(test, feature = "pq"))]
mod tests {
    use super::*;
    use crate::dht::record::tests::{NOW, fixture};
    use crate::dht::{AreaId, DhtId};
    use crate::identity::{Address, Identity, NameHash, PqId, PublicKey};
    use crate::wire::Error;
    use alloc::vec::Vec;

    fn domain_msg(domain: &[u8], signed: &[u8]) -> alloc::vec::Vec<u8> {
        [domain, signed].concat()
    }
    const DEST_SIGNED: usize = DEST_LEN - 64 - DSA_SIG_LEN;

    #[test]
    fn dest_record_verifies_and_binds_its_address() {
        let id = Identity::from_seed(&[7; 32]);
        let nh = NameHash::of("t");
        let area = AreaId([1; 8]);
        let ah = [9u8; 32];
        let rec = build_dest(&id, &nh, &area, Some(&ah), None, NOW - 10, NOW + 3600);
        assert_eq!(rec.len(), DEST_LEN);
        assert_eq!(DEST_LEN, 6642);
        let addr = Address::derive_v2(&id.public_key(), &id.pq_id(), &nh);
        let key = DhtId(addr.0);
        let d = verify_dest(&key.0, &rec, NOW).unwrap();
        let f = DestFacts::from(&d);
        assert_eq!((f.area, f.area_hash, f.pq_id), (area, Some(ah), id.pq_id()));
        // Not under its version-1 address, nor any other key.
        let v1 = Address::derive(&id.public_key(), &nh);
        assert!(verify_dest(&v1.0, &rec, NOW).is_none());
        // Expired, issued too far ahead.
        assert!(verify_dest(&key.0, &rec, NOW + 3600).is_none());
        let ahead = build_dest(
            &id,
            &nh,
            &area,
            None,
            None,
            NOW + MAX_CLOCK_SKEW_S + 1,
            NOW + 9000,
        );
        assert!(verify_dest(&key.0, &ahead, NOW).is_none());
        // Every byte is covered: a flip breaks a signature, the address or the layout.
        for i in (0..rec.len())
            .step_by(7)
            .chain([0, DEST_SIGNED - 1, DEST_SIGNED])
        {
            let mut bad = rec.clone();
            bad[i] ^= 1;
            assert!(verify_dest(&key.0, &bad, NOW).is_none(), "byte {i}");
        }
        // Both signatures are needed: another key's Ed25519 signature over the same bytes.
        let mut forged = rec.clone();
        let other = Identity::from_seed(&[8; 32]);
        let m = domain_msg(DEST_DOMAIN, &rec[..DEST_SIGNED]);
        forged[DEST_SIGNED..DEST_SIGNED + 64].copy_from_slice(&other.sign(&m));
        assert!(verify_dest(&key.0, &forged, NOW).is_none());
        assert_eq!(
            parse_dest(&rec[..DEST_LEN - 1]).unwrap_err(),
            Error::UnexpectedEnd
        );
        let mut long = rec.clone();
        long.push(0);
        assert_eq!(parse_dest(&long).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn area_record_verifies_and_checks_locators() {
        let f = fixture(40);
        let bs: Vec<PublicKey> = f.boundaries[..2].iter().map(|b| b.public_key()).collect();
        let rec = build_area(&f.area_key, &bs, NOW - 10, NOW + 3600).unwrap();
        assert_eq!(rec.len(), area_len(2));
        let ah = area_hash_of(&f.area_key);
        let key = pq_area_key(&ah);
        let _ = DhtId(key);
        let a = verify_area(&key, &rec, NOW).unwrap();
        assert_eq!(a.boundaries, bs);
        assert!(verify_area(&pq_area_key(&[0; 32]), &rec, NOW).is_none());
        for i in (0..rec.len()).step_by(11) {
            let mut bad = rec.clone();
            bad[i] ^= 1;
            assert!(verify_area(&key, &bad, NOW).is_none(), "byte {i}");
        }
        let dup = build_area(&f.area_key, &[bs[0], bs[0]], NOW, NOW + 1).unwrap();
        assert!(verify_area(&key, &dup, NOW).is_none());
        assert!(build_area(&f.area_key, &[], NOW, NOW + 1).is_none());

        let facts = AreaFacts::from(&a);
        let dest = DestFacts {
            area: f.area,
            area_hash: Some(ah),
            pq_id: PqId([0; 32]),
            checkpoint: None,
            expires: NOW + 1,
        };
        // Boundaries 0 and 1 are listed, 2 isn't.
        let ok = f.locator(1, &[(0, NOW), (1, NOW)]);
        assert_eq!(check_locator(&ok, &dest, Some(&facts)), Ok(()));
        let unlisted = f.locator(1, &[(0, NOW), (2, NOW)]);
        assert_eq!(
            check_locator(&unlisted, &dest, Some(&facts)),
            Err(Mismatch::Boundary)
        );
        // Another area's key (same boundary keys), another area ID.
        let g = fixture(41);
        let other = AreaFacts {
            area_key: g.area_key.public_key(),
            ..facts.clone()
        };
        assert_eq!(
            check_locator(&ok, &dest, Some(&other)),
            Err(Mismatch::AreaKey)
        );
        let elsewhere = DestFacts {
            area: g.area,
            ..dest
        };
        assert_eq!(check_locator(&ok, &elsewhere, None), Err(Mismatch::Area));
        assert_eq!(check_locator(&unlisted, &dest, None), Ok(()));
    }

    /// A locator's announce against the pq-dest's checkpoint: older and newer slots of the same
    /// chain match, a wrong or missing token doesn't, another epoch is taken.
    #[test]
    fn chain_checkpoint_matches_the_chain_only() {
        use crate::chain::{CHAIN_SLOT_MS, EPOCH_SLOTS};
        use kin_crypto::hash_chain::walk;
        let addr = Address([4; 16]);
        let top = [6u8; 32];
        let v = |s: u32| walk(&addr.0, 500, &top, s);
        let seq = |s: u32| u64::from(s) * CHAIN_SLOT_MS;
        let cp = (100, v(100));
        for s in [90, 100, 101, 300] {
            assert!(
                chain_matches(&addr, cp.0, &cp.1, seq(s), Some(&v(s))),
                "slot {s}"
            );
        }
        assert!(!chain_matches(&addr, cp.0, &cp.1, seq(101), Some(&v(102))));
        assert!(!chain_matches(&addr, cp.0, &cp.1, seq(90), Some(&v(91))));
        assert!(!chain_matches(&addr, cp.0, &cp.1, seq(101), None));
        assert!(!chain_matches(
            &Address([5; 16]),
            cp.0,
            &cp.1,
            seq(101),
            Some(&v(101))
        ));
        assert!(chain_matches(
            &addr,
            cp.0,
            &cp.1,
            seq(EPOCH_SLOTS + 1),
            Some(&[0; 32])
        ));
    }
}
