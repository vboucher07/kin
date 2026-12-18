//! Bluetooth LE as a retirust interface: the board advertises as `rtr <name>` and accepts one
//! L2CAP connection-oriented channel (LE credit-based flow control) on PSM [`PSM`]. Each L2CAP
//! SDU is one retirust packet, so no framing; credits give flow control. The PC side is
//! retirust-std's `ble` interface (a Linux `SOCK_SEQPACKET` L2CAP socket), one peer, ID 0.
//!
//! The BLE host (trouble-host) runs in its own embassy task; packets cross to the main loop
//! through two small queues ([`RX`], [`TX`]). A full TX queue drops the packet, like a
//! congested link. No pairing: retirust encrypts and authenticates sessions itself.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use bt_hci::cmd::info::ReadBdAddr;
use bt_hci::controller::ExternalController;
use embassy_futures::join::join;
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Timer, with_timeout};
use esp_radio::ble::controller::BleConnector;
use trouble_host::prelude::*;

/// Our L2CAP PSM: the first in the LE dynamic range (0x0080–0x00FF).
pub const PSM: u16 = 0x0081;
/// Largest retirust packet: an SDU must fit one buffer of the host's packet pool (512 bytes,
/// `default-packet-pool-mtu-512`) less 6.
pub const MTU: usize = 500;
const QUEUE: usize = 4;

pub struct Pkt {
    pub len: u16,
    pub data: [u8; MTU],
}

/// Packets from the PC, for the main loop.
pub static RX: Channel<CriticalSectionRawMutex, Pkt, QUEUE> = Channel::new();
/// Packets for the PC, from the main loop.
pub static TX: Channel<CriticalSectionRawMutex, Pkt, QUEUE> = Channel::new();
/// A channel is open.
pub static CONNECTED: AtomicBool = AtomicBool::new(false);
pub static RX_COUNT: AtomicU32 = AtomicU32::new(0);
pub static RX_BYTES: AtomicU32 = AtomicU32::new(0);
pub static TX_BYTES: AtomicU32 = AtomicU32::new(0);
/// The PC's signal at the board (dBm as i32 bits; 0: unknown), read every 2 s while connected.
pub static RSSI: AtomicU32 = AtomicU32::new(0);
/// 2 when on the 2M PHY, else 1.
pub static PHY_M: AtomicU32 = AtomicU32::new(1);
pub static TX_COUNT: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU32 = AtomicU32::new(0);

/// The connection interval in use (µs), read when the channel opens and on each update.
pub static INTERVAL_US: AtomicU32 = AtomicU32::new(0);
/// Why the last channel ended: 1 receive failed, 2 send failed, 3 disconnected (0: none yet).
pub static LAST_END: AtomicU32 = AtomicU32::new(0);
/// The last channel error, as text (for `rtr fw info`).
static LAST_ERROR: critical_section::Mutex<core::cell::RefCell<([u8; 48], usize)>> =
    critical_section::Mutex::new(core::cell::RefCell::new(([0; 48], 0)));

fn note_error(e: &dyn core::fmt::Debug) {
    struct W<'a>(&'a mut [u8; 48], &'a mut usize);
    impl core::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for &b in s.as_bytes() {
                if *self.1 < self.0.len() {
                    self.0[*self.1] = b;
                    *self.1 += 1;
                }
            }
            Ok(())
        }
    }
    critical_section::with(|cs| {
        let mut g = LAST_ERROR.borrow_ref_mut(cs);
        let (buf, len) = &mut *g;
        *len = 0;
        let _ = core::fmt::write(&mut W(buf, len), format_args!("{e:?}"));
    });
}

/// Calls `f` with the last channel error's text ("" if none).
pub fn last_error<R>(f: impl FnOnce(&str) -> R) -> R {
    critical_section::with(|cs| {
        let g = LAST_ERROR.borrow_ref(cs);
        f(core::str::from_utf8(&g.0[..g.1]).unwrap_or(""))
    })
}

/// Link tuning results, a nibble each from bit 4: connection interval, data length, PHY
/// (1 done, 2 refused, 3 no answer); bit 0: tried.
pub static TUNE: AtomicU32 = AtomicU32::new(0);

fn step<T, E>(r: Result<Result<T, E>, embassy_time::TimeoutError>) -> u32 {
    match r {
        Ok(Ok(_)) => 1,
        Ok(Err(_)) => 2,
        Err(_) => 3,
    }
}

/// Queues a packet for the PC; dropped if no channel is open, too long or the queue is full.
pub fn send(data: &[u8]) {
    if !CONNECTED.load(Ordering::Relaxed) || data.len() > MTU {
        return;
    }
    let mut p = Pkt { len: data.len() as u16, data: [0; MTU] };
    p.data[..data.len()].copy_from_slice(data);
    if TX.try_send(p).is_err() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// The board's Bluetooth address as the controller reports it (HCI byte order: least
/// significant first), its low 4 bytes and high 2; written once the controller runs (no 64-bit
/// atomics on the ESP32-S3).
static ADDR_LO: AtomicU32 = AtomicU32::new(0);
static ADDR_HI: AtomicU32 = AtomicU32::new(0);

/// The address as printed (most significant byte first), or None before the controller answered.
pub fn address() -> Option<[u8; 6]> {
    let hi = ADDR_HI.load(Ordering::Acquire);
    let lo = ADDR_LO.load(Ordering::Relaxed);
    let (h, l) = (hi.to_le_bytes(), lo.to_le_bytes());
    (hi != 0).then_some([h[1], h[0], l[3], l[2], l[1], l[0]])
}

type Ctl = ExternalController<BleConnector<'static>, 20>;

#[embassy_executor::task]
pub async fn task(bt: esp_hal::peripherals::BT<'static>, name: &'static str) {
    let Ok(connector) = BleConnector::new(bt, Default::default()) else {
        return;
    };
    let controller: Ctl = ExternalController::new(connector);
    let mut resources: HostResources<Ctl, DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).register_l2cap_spsm(PSM).build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    let mut adv = [0u8; 31];
    let adv_len = AdStructure::encode_slice(
        &[AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED)],
        &mut adv,
    )
    .unwrap_or(0);
    let mut full = [0u8; 29];
    full[..4].copy_from_slice(b"kin ");
    let n = name.len().min(full.len() - 4);
    full[4..4 + n].copy_from_slice(&name.as_bytes()[..n]);
    let mut scan = [0u8; 31];
    let scan_len = AdStructure::encode_slice(&[AdStructure::CompleteLocalName(&full[..4 + n])], &mut scan).unwrap_or(0);

    let serve = async {
        if let Ok(a) = stack.command(ReadBdAddr::new()).await {
            let r = a.raw();
            ADDR_LO.store(u32::from_le_bytes([r[0], r[1], r[2], r[3]]), Ordering::Relaxed);
            // Never 0 once set (a public address's top bytes are the vendor's OUI).
            ADDR_HI.store(u32::from_le_bytes([r[4], r[5], 0, 1]), Ordering::Release);
        }
        loop {
            let params = AdvertisementParameters {
                interval_min: embassy_time::Duration::from_millis(100),
                interval_max: embassy_time::Duration::from_millis(200),
                ..Default::default()
            };
            let data = Advertisement::ConnectableScannableUndirected { adv_data: &adv[..adv_len], scan_data: &scan[..scan_len] };
            let Ok(advertiser) = peripheral.advertise(&params, data).await else {
                Timer::after_secs(1).await;
                continue;
            };
            let Ok(conn) = advertiser.accept().await else { continue };
            let cfg = L2capChannelConfig { mtu: Some(MTU as u16), ..Default::default() };
            let listener = L2capChannel::listen(&stack, &conn);
            // Faster link while the PC opens the channel: 2M PHY, 251-byte link-layer packets
            // (one 500-byte SDU in 3 instead of 19), a 7.5-15 ms connection interval. The PC may
            // refuse any of them; the link works either way.
            // Interval first: the PHY and data length procedures can wait on a peer that never
            // answers, and the interval matters most. Each step is bounded.
            let tune = async {
                let params = RequestedConnParams {
                    min_connection_interval: embassy_time::Duration::from_micros(7_500),
                    max_connection_interval: embassy_time::Duration::from_millis(15),
                    max_latency: 0,
                    supervision_timeout: embassy_time::Duration::from_secs(4),
                    ..Default::default()
                };
                let t = embassy_time::Duration::from_secs(2);
                TUNE.store(1 | step(with_timeout(t, conn.update_connection_params(&stack, &params)).await) << 4, Ordering::Relaxed);
                let dl = step(with_timeout(t, conn.update_data_length(&stack, 251, 2120)).await);
                let phy = step(with_timeout(t, conn.set_phy(&stack, PhyKind::Le2M)).await);
                TUNE.fetch_or(dl << 8 | phy << 12, Ordering::Relaxed);
            };
            let (ch, ()) = join(listener.accept(&cfg), tune).await;
            let Ok(ch) = ch else { continue };
            drop(listener);
            // Drop whatever was queued for an earlier connection.
            while TX.try_receive().is_ok() {}
            CONNECTED.store(true, Ordering::Relaxed);
            INTERVAL_US.store(conn.params().conn_interval.as_micros() as u32, Ordering::Relaxed);
            if let Ok((tx, _)) = conn.read_phy(&stack).await {
                PHY_M.store(if tx == PhyKind::Le2M { 2 } else { 1 }, Ordering::Relaxed);
            }
            let (mut w, mut r) = ch.split();
            let reader = async {
                let mut buf = [0u8; MTU];
                loop {
                    let n = match r.receive(&stack, &mut buf).await {
                        Ok(n) => n,
                        Err(e) => {
                            note_error(&e);
                            return 1;
                        }
                    };
                    let mut p = Pkt { len: n as u16, data: [0; MTU] };
                    p.data[..n].copy_from_slice(&buf[..n]);
                    RX_COUNT.fetch_add(1, Ordering::Relaxed);
                    RX_BYTES.fetch_add(n as u32, Ordering::Relaxed);
                    RX.send(p).await;
                }
            };
            let writer = async {
                loop {
                    let p = TX.receive().await;
                    // Out of pool buffers is congestion, not a dead link: wait and retry, then
                    // drop the packet (the transport resends).
                    let mut tries = 0;
                    loop {
                        match w.send(&stack, &p.data[..usize::from(p.len)]).await {
                            Ok(()) => {
                                TX_COUNT.fetch_add(1, Ordering::Relaxed);
                                TX_BYTES.fetch_add(u32::from(p.len), Ordering::Relaxed);
                                break;
                            }
                            Err(BleHostError::BleHost(Error::OutOfMemory)) if tries < 20 => {
                                tries += 1;
                                Timer::after_millis(5).await;
                            }
                            Err(BleHostError::BleHost(Error::OutOfMemory)) => {
                                DROPPED.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(e) => {
                                note_error(&e);
                                return 2;
                            }
                        }
                    }
                }
            };
            let events = async {
                loop {
                    match select(conn.next(), Timer::after_secs(2)).await {
                        Either::First(ConnectionEvent::Disconnected { .. }) => return 3,
                        Either::First(ConnectionEvent::ConnectionParamsUpdated { conn_interval, .. }) => {
                            INTERVAL_US.store(conn_interval.as_micros() as u32, Ordering::Relaxed);
                        }
                        Either::First(ConnectionEvent::PhyUpdated { tx_phy, .. }) => {
                            PHY_M.store(if tx_phy == PhyKind::Le2M { 2 } else { 1 }, Ordering::Relaxed);
                        }
                        Either::First(_) => {}
                        Either::Second(()) => {
                            if let Ok(r) = conn.rssi(&stack).await {
                                RSSI.store(i32::from(r) as u32, Ordering::Relaxed);
                            }
                        }
                    }
                }
            };
            let why = match select3(reader, writer, events).await {
                Either3::First(c) | Either3::Second(c) | Either3::Third(c) => c,
            };
            LAST_END.store(why, Ordering::Relaxed);
            CONNECTED.store(false, Ordering::Relaxed);
            RSSI.store(0, Ordering::Relaxed);
            // Whatever ended the channel, end the link too, so the PC notices and reconnects.
            conn.disconnect();
            drop((w, r));
            drop(conn);
        }
    };
    match select(runner.run(), serve).await {
        Either::First(_) | Either::Second(()) => {}
    }
}
