use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use kin_net::rng::Rng;
use kin_std::udp::{PeerTable, UdpInterface};
use kin_std::{clock::MonotonicClock, identity_file, rng::OsRng};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kin-std-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

#[test]
fn identity_create_then_load() {
    let d = temp_dir("id");
    let p = d.join("sub/identity");
    let a = identity_file::load_or_create(&p).unwrap();
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    #[cfg(windows)]
    identity_file::check_private(&p).unwrap();
    assert_eq!(identity_file::load_or_create(&p).unwrap(), a);
    assert_eq!(fs::read(&p).unwrap(), a);
    assert_eq!(
        fs::read_dir(p.parent().unwrap()).unwrap().count(),
        1,
        "no temp left behind"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn identity_rejects_bad_permissions_and_size() {
    let d = temp_dir("bad");
    fs::create_dir_all(&d).unwrap();
    let p = d.join("identity");
    fs::write(&p, [7u8; 32]).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(identity_file::load_or_create(&p).is_err());
    }
    identity_file::restrict_private(&p).unwrap();
    assert_eq!(identity_file::load_or_create(&p).unwrap(), [7u8; 32]);
    for len in [0usize, 31, 33] {
        fs::write(&p, vec![1u8; len]).unwrap();
        identity_file::restrict_private(&p).unwrap();
        assert!(identity_file::load_or_create(&p).is_err(), "len {len}");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn default_path_shape() {
    if let Some(p) = identity_file::default_path() {
        assert!(p.ends_with("kin/identity"));
    }
}

#[test]
fn os_rng_not_constant() {
    let mut r = OsRng::new();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    r.fill_bytes(&mut a);
    r.fill_bytes(&mut b);
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
}

#[test]
fn clock_is_monotonic() {
    let c = MonotonicClock::new();
    let t1 = c.now();
    std::thread::sleep(Duration::from_millis(5));
    assert!(c.now().since_us(t1) >= 4_000);
}

#[test]
fn udp_loopback_and_timeout() {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let a = UdpInterface::bind(lo).unwrap();
    let b = UdpInterface::bind(lo).unwrap();
    let mut buf = [0u8; 64];
    assert_eq!(
        b.recv(&mut buf, Some(Duration::from_millis(20))).unwrap(),
        None
    );
    a.send_to(b"hello", b.local_addr().unwrap()).unwrap();
    let (n, from) = b
        .recv(&mut buf, Some(Duration::from_secs(2)))
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello");
    assert_eq!(from, a.local_addr().unwrap());
}

#[test]
fn peer_table_lru() {
    let ad = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    let mut t = PeerTable::new(2);
    let (i1, i2) = (t.id_for(ad(1)), t.id_for(ad(2)));
    assert_ne!(i1, i2);
    assert_eq!(t.id_for(ad(1)), i1);
    // 2 is now LRU: inserting 3 evicts it and reuses its id.
    let i3 = t.id_for(ad(3));
    assert_eq!(i3, i2);
    assert_eq!(t.addr_of(i3), Some(ad(3)));
    assert_eq!(t.addr_of(i1), Some(ad(1)));
    assert_eq!(t.len(), 2);
    assert_eq!(t.addr_of(99), None);
}
