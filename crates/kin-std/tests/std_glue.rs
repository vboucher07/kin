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

#[test]
fn announce_chain_cache_round_trip_and_permissions() {
    use kin_net::chain::EPOCH_SLOTS;
    use kin_net::identity::Identity;
    use kin_std::driver::DriverOptions;
    use kin_std::endpoint::{Endpoint, EndpointConfig};
    use std::time::Instant;

    let d = temp_dir("chain-cache");
    let id_path = d.join("identity");
    let seed = identity_file::load_or_create(&id_path).unwrap();
    let id = Identity::from_seed(&seed);
    let key = id.chain_key();

    let make_ep = || {
        let mut cfg = EndpointConfig::new(seed);
        cfg.port = 0;
        cfg.address_v2 = true;
        cfg.announce_chain = true;
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 2;
            c.broadcast = false;
            c
        };
        let ep = Endpoint::bind(cfg).unwrap();
        ep.set_chain_cache_path(&id_path);
        ep
    };

    // First endpoint builds the chain once, caches it next to the identity with owner-only
    // permissions, and installs it on every shard.
    let ep1 = make_ep();
    let dest1 = ep1.add_destination("test.chain").unwrap();
    let cache_path = identity_file::chain_cache_path(&id_path, &dest1.address);
    assert!(cache_path.exists());
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    #[cfg(windows)]
    identity_file::check_private(&cache_path).unwrap();
    drop(ep1);

    // Direct load_chain round-trip, token check, and tamper/permission rejection.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let epoch = kin_net::chain::epoch(kin_net::chain::slot(now_ms).unwrap());
    let loaded = identity_file::load_chain(&id_path, &key, &dest1.address, epoch)
        .unwrap()
        .unwrap();
    let s0 = epoch * EPOCH_SLOTS;
    assert!(loaded.token(s0).is_some());
    assert!(loaded.token(s0 + EPOCH_SLOTS - 1).is_some());
    assert!(
        identity_file::load_chain(&id_path, &[0xff; 32], &dest1.address, epoch)
            .unwrap()
            .is_none()
    );
    assert!(
        identity_file::load_chain(&id_path, &key, &dest1.address, epoch + 1)
            .unwrap()
            .is_none()
    );
    #[cfg(unix)]
    {
        fs::set_permissions(&cache_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            identity_file::load_chain(&id_path, &key, &dest1.address, epoch)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&cache_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Second endpoint loads from disk without spending ~1.2 s rebuilding the chain.
    let ep2 = make_ep();
    let t1 = Instant::now();
    let dest2 = ep2.add_destination("test.chain").unwrap();
    let warm = t1.elapsed();
    assert_eq!(dest2.address, dest1.address);
    assert!(
        warm < Duration::from_millis(500),
        "second endpoint add_destination took {warm:?}"
    );
    drop(ep2);
    let _ = fs::remove_dir_all(&d);
}
