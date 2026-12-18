//! Area certificates, location grants and `kin.area` app data (`area.rs`).

use crate::area::{
    AREA_FLAG_LOCATION, AREA_FLAG_PQ, AreaCert, AreaId, AreaInfo, CERT_LEN, GRANT_LEN, Location,
    LocationGrant, MAX_AREA_APP,
};

/// Any `kin.area` app data up to its largest size (+1): no panic, and a parsed one writes
/// back to the same bytes (the flags' location bit follows the grant, as it did on parse).
#[kani::proof]
#[kani::unwind(480)]
fn area_info_any() {
    let buf: [u8; MAX_AREA_APP + 1] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let input = &buf[..n];
    if let Some(info) = AreaInfo::parse(input) {
        assert_eq!(info.grant.is_some(), info.flags & AREA_FLAG_LOCATION != 0);
        assert_eq!(info.pq_hash.is_some(), info.flags & AREA_FLAG_PQ != 0);
        let mut out = [0u8; MAX_AREA_APP + 1];
        let len = info.write(&mut out).expect("a parsed area info writes");
        assert_eq!(&out[..len], input);
    }
}

/// Any certificate and grant bytes: parsing reads only their fixed length and writes back to
/// the same bytes.
#[kani::proof]
fn cert_and_grant_any() {
    let c: [u8; CERT_LEN] = kani::any();
    let cert = AreaCert::parse(&c).expect("any bytes of the right length are a certificate");
    assert_eq!(cert.to_bytes(), c);
    let g: [u8; GRANT_LEN] = kani::any();
    if let Some(grant) = LocationGrant::parse(&g) {
        assert_eq!(grant.to_bytes(), g);
    }
}

/// Every 8-byte area ID: a hierarchical location decodes from it only if encoding the
/// location gives the same ID back (so one location has one ID).
#[kani::proof]
fn location_any() {
    let id = AreaId(kani::any());
    if let Some(loc) = Location::from_area_id(&id) {
        assert_eq!(loc.to_area_id(), id);
    }
}
