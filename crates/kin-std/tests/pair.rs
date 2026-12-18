//! Pairing over real sockets (docs/milestone-4.5.md §5): a pairable device found by its
//! beacon, a wrong code refused and counted, then the right code pairs within 2 s.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use kin_std::iface::discover::GROUP_V4;
use kin_std::iface::netkey::NetKey;
use kin_std::pair::{self, Code, Offer};

/// Whether multicast to the discovery group loops back on this host (not behind ufw).
fn multicast_loops(port: u16) -> bool {
    let r = UdpSocket::bind(("0.0.0.0", port)).unwrap();
    if r.join_multicast_v4(&GROUP_V4, &Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        return false;
    }
    r.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    if s.send_to(b"probe", (GROUP_V4, port)).is_err() {
        return false;
    }
    let mut b = [0u8; 8];
    r.recv_from(&mut b).is_ok()
}

#[test]
fn pair_a_device_over_the_lan() {
    let port = 20_000 + (std::process::id() % 20_000) as u16;
    if !multicast_loops(port) {
        eprintln!("skipped: multicast doesn't loop back here (firewall?)");
        return;
    }
    let dev_sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    let dev = std::thread::spawn(move || {
        pair::run_device(
            &dev_sock,
            Code::parse("2468 1357").unwrap(),
            [0xd0; 32],
            port,
        )
    });
    let found = pair::find_pairable(port, Duration::from_secs(5)).unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    let offer = || Offer {
        network_key: NetKey::new([0x6b; 32]),
        identity: [0x40; 32],
        port: 4243,
    };
    let home = UdpSocket::bind("0.0.0.0:0").unwrap();
    // A wrong code: refused (silence), counted on the device.
    let e = pair::run_home(
        &home,
        &Code::parse("24681358").unwrap(),
        offer(),
        found[0],
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(e.to_string().contains("refused"), "{e}");
    // The right one.
    let t0 = Instant::now();
    let d = pair::run_home(
        &home,
        &Code::parse("24681357").unwrap(),
        offer(),
        found[0],
        Duration::from_secs(5),
    )
    .unwrap();
    let took = t0.elapsed();
    eprintln!("paired in {took:?}, check {:06}", d.check);
    assert!(took < Duration::from_secs(2));
    assert_eq!(d.identity, [0xd0; 32]);
    let p = dev.join().unwrap().unwrap();
    assert_eq!(p.network_key, NetKey::new([0x6b; 32]));
    assert_eq!(p.home_identity, [0x40; 32]);
    assert_eq!(p.home_addr.port(), 4243);
    assert_eq!(p.check, d.check);
}
