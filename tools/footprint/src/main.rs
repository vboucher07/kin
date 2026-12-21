//! Footprint probe: `_start` calls every public `Node` entry point with the MCU configuration
//! (2 sessions, 2 streams x 512 B buffers, 8 packets in flight, 64-packet replay window,
//! 1 destination, 4 heard announces). Inputs come from volatile reads so nothing folds away.
#![no_std]
#![no_main]
#![allow(static_mut_refs)]

use core::mem::MaybeUninit;
use core::ptr::{addr_of_mut, read_volatile};
use kin_net::identity::Identity;
use kin_net::node::{InlineFactory, Node, NodeConfig};
use kin_net::rng::Rng;
use kin_net::time::Instant;

#[cfg(not(feature = "m1"))]
use kin_net::node::MessageOpts;

type Mcu = Node<InlineFactory<512, 2, 8, 8>, Lcg, 1, 2, 1, 4>;

/// Size of the MCU `Node` in bytes (its static RAM), read back by `measure.sh`.
#[unsafe(no_mangle)]
pub static NODE_SIZE: usize = core::mem::size_of::<Mcu>();

#[unsafe(no_mangle)]
static mut NODE: MaybeUninit<Mcu> = MaybeUninit::uninit();
#[unsafe(no_mangle)]
static mut INPUT: [u8; 1400] = [0; 1400];

struct Lcg(u32);
impl Rng for Lcg {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (self.0 >> 24) as u8;
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

fn input(i: usize) -> u8 {
    unsafe { read_volatile(addr_of_mut!(INPUT).cast::<u8>().add(i)) }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = input(i);
    }
    let mut cfg = NodeConfig::new();
    cfg.link_id_len = 1;
    cfg.max_packet_size = 512;
    #[cfg(feature = "relay")]
    {
        // Labels are 4 bytes on relays.
        cfg.link_id_len = 4;
        cfg.relay = true;
        cfg.relay_sessions = true;
    }
    let node = unsafe {
        (*addr_of_mut!(NODE)).write(Mcu::new(
            Identity::from_seed(&seed),
            Lcg(u32::from(input(40))),
            InlineFactory,
            cfg,
        ))
    };
    let mut now = Instant(u64::from(input(41)));
    let mut buf = [0u8; 512];

    let _ = (node.identity(), node.config().link_id_len, node.stats());
    let dest = node.add_destination("sensor").unwrap();
    let _ = node.destination_address(dest);
    let _ = node.announce(now, dest, &buf[..usize::from(input(42)) & 31]);
    #[cfg(not(any(feature = "m1", feature = "m2")))]
    {
        // M3: a radio interface with a relay policy, path requests.
        let mut p = kin_net::node::IfaceParams::DEFAULT;
        p.rate = input(46);
        p.relay_share = input(47);
        p.mtu = u16::from(input(48)) * 2;
        p.relay_policy = if input(49) & 1 == 0 {
            kin_net::relay::RelayPolicy::Cap
        } else {
            kin_net::relay::RelayPolicy::Share
        };
        let _ = node.set_interface(input(39) & 1, p);
        let _ = node.interface(1);
    }

    // Packets from the wire.
    let n = usize::from(input(43)) + 64;
    for (i, b) in buf.iter_mut().enumerate() {
        *b = input(i);
    }
    node.handle_packet(now, input(44), u16::from(input(45)), &mut buf[..n]);

    let target = node.announces().next().map(|a| a.address);
    if let Some(addr) = target {
        #[cfg(not(any(feature = "m1", feature = "m2")))]
        let _ = node.request_path(now, &addr);
        #[cfg(not(any(feature = "m1", feature = "m2")))]
        let connected = node.connect_min_rate(now, &addr, u64::from(input(58)) << 16);
        #[cfg(any(feature = "m1", feature = "m2"))]
        let connected = node.connect(now, &addr);
        if let Ok(id) = connected {
            let _ = node.session_info(id);
            let _ = node.session_stats(id);
            #[cfg(not(any(feature = "m1", feature = "m2", feature = "m3")))]
            {
                // M4: public address, hole punching, own address changes.
                node.set_public_address(now, &[input(63); 6]);
                let _ = node.path_hint(id).map(<[u8]>::len);
                let _ = node.punch_packet(id, &mut [0u8; 32]);
                if input(62) != 0 {
                    node.local_address_changed(now);
                }
            }
            let data = [input(50); 64];
            let mut rd = [0u8; 64];
            if let Ok(s) = node.open_stream(id) {
                let _ = node.stream_writable(id, s);
                let _ = node.stream_write(id, s, &data);
                let _ = node.stream_read(id, s, &mut rd);
                let _ = node.stream_finish(id, s);
                #[cfg(not(feature = "m1"))]
                {
                    let _ = node.set_stream_urgency(id, s, input(51), input(52) != 0);
                    let _ = node.reset_stream(id, s, u64::from(input(53)));
                    let _ = node.stop_sending(id, s, u64::from(input(54)));
                }
            }
            #[cfg(not(feature = "m1"))]
            {
                let opts = MessageOpts {
                    urgency: input(55),
                    deadline: if input(56) != 0 {
                        Some(Instant(u64::from(input(57))))
                    } else {
                        None
                    },
                };
                if let Ok(m) = node.send_message(id, &data, opts) {
                    let _ = node.read_message(id, m, &mut rd);
                    let _ = node.refuse_message(id, m);
                }
                let _ = node.send_datagram_with(id, &data, opts);
            }
            let _ = node.send_datagram(id, &data);
            let _ = node.recv_datagram(id, &mut rd);
            let _ = node.close(id);
        }
    }
    #[cfg(not(any(feature = "m1", feature = "m2")))]
    if input(59) != 0 {
        let _ = node.remove_destination(dest);
    }

    loop {
        now = Instant(now.0 + 1000);
        node.handle_timeout(now);
        let _ = node.poll_timeout();
        while node.poll_transmit(now, &mut buf).is_some() {}
        while node.poll_event().is_some() {}
        if input(60) != 0 {
            let n = usize::from(input(61));
            #[cfg(feature = "relay")]
            {
                let mut out = [0u8; 520];
                match node.relay_packet(now, 0, 0, &buf[..n], &mut out) {
                    kin_net::node::Relayed::No => {}
                    _ => continue,
                }
                let _ = (node.relay_labels(), node.relayed(now).count());
            }
            #[cfg(feature = "capability")]
            {
                use core::hint::black_box;
                let policy = kin_net::capability::Policy {
                    issuer: black_box(&[1; 32]),
                    audience: black_box(&[2; 16]),
                    resource: b"forward:camera",
                    actions: 16,
                };
                let _ = black_box(policy.authorize(
                    black_box(&buf[..n]),
                    black_box(&[3; 32]),
                    policy.resource,
                    16,
                    Some(now.0),
                    |_, serial| serial != black_box(&[4; 16]),
                ));
            }
            node.handle_packet(now, 0, 0, &mut buf[..n]);
        }
    }
}
