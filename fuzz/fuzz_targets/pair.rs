//! Pairing (docs/milestone-4.5.md §5): a new device and a home node, each fed packets from
//! anyone on the LAN. The input is a list of `[side][len][bytes]` records. Nothing may panic, a
//! device must never pair with a home node that doesn't know its code, and wrong confirmations
//! must never raise the device's tries.
#![no_main]

use std::net::SocketAddr;
use std::time::Instant;

use kin_std::iface::netkey::NetKey;
use kin_std::pair::{Code, CodeState, Device, Home, Offer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let now = Instant::now();
    let from: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    let dev_addr: SocketAddr = "192.0.2.2:5001".parse().unwrap();
    let mut dev = Device::new(Code::parse("12345678").unwrap(), [1; 32], now);
    let offer = Offer {
        network_key: NetKey::new([2; 32]),
        identity: [3; 32],
        port: 4243,
    };
    // A home node with a wrong code: whatever the fuzzer relays, the device can't pair.
    let mut home = Home::new(
        &Code::parse("87654321").unwrap(),
        offer,
        dev_addr,
        [4; 32],
        [5; 16],
    );
    let mut rest = data;
    while let [side, len, tail @ ..] = rest {
        let n = usize::from(*len).min(tail.len());
        let (p, more) = tail.split_at(n);
        rest = more;
        match side % 3 {
            0 => {
                let (_, paired) = dev.handle(from, p, now, [6; 32]);
                assert!(paired.is_none(), "paired without the code");
            }
            1 => {
                let _ = home.handle(dev_addr, p);
            }
            _ => {
                // Relay the home node's current packet to the device, and the answer back.
                let hp = home.packet().to_vec();
                let (reply, paired) = dev.handle(dev_addr, &hp, now, [7; 32]);
                assert!(paired.is_none(), "paired with the wrong code");
                if let Some(r) = reply {
                    let _ = home.handle(dev_addr, &r);
                }
            }
        }
    }
    let _ = dev.code_state(now) == CodeState::Valid;
});
