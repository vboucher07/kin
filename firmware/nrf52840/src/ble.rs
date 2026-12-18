//! Bluetooth LE as a Kin interface on nRF52840 via `nrf-sdc` + `trouble-host`.
//!
//! Advertises as `kin rak4631` and accepts one L2CAP connection-oriented channel (LE credit-based
//! flow control) on PSM [`PSM`], matching `firmware/heltec-v3` and `kin-std`'s `ble` interface.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_futures::join::join;
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Timer, with_timeout};
use nrf_sdc::SoftdeviceController;
use trouble_host::prelude::*;

/// Kin L2CAP dynamic PSM (matches `firmware/heltec-v3` and `kin-std`).
pub const PSM: u16 = 0x0081;
/// Largest Kin packet over BLE L2CAP (fits one 512-byte packet-pool buffer minus L2CAP header).
pub const MTU: usize = 500;
const QUEUE: usize = 4;

pub struct Pkt {
    pub len: u16,
    pub data: [u8; MTU],
}

pub static RX: Channel<CriticalSectionRawMutex, Pkt, QUEUE> = Channel::new();
pub static TX: Channel<CriticalSectionRawMutex, Pkt, QUEUE> = Channel::new();
pub static CONNECTED: AtomicBool = AtomicBool::new(false);
pub static RX_COUNT: AtomicU32 = AtomicU32::new(0);
pub static TX_COUNT: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU32 = AtomicU32::new(0);
pub static RSSI: AtomicU32 = AtomicU32::new(0);
pub static PHY_M: AtomicU32 = AtomicU32::new(1);

/// Queues a packet for the connected BLE peer; drops if disconnected, oversized, or full.
pub fn send(data: &[u8]) {
    if !CONNECTED.load(Ordering::Relaxed) || data.len() > MTU {
        return;
    }
    let mut p = Pkt {
        len: data.len() as u16,
        data: [0; MTU],
    };
    p.data[..data.len()].copy_from_slice(data);
    if TX.try_send(p).is_err() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

#[embassy_executor::task]
pub async fn task(sdc: SoftdeviceController<'static>, addr: [u8; 6], name: &'static str) {
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(sdc, &mut resources)
        .set_random_address(Address::random(addr))
        .register_l2cap_spsm(PSM)
        .build();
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
    let scan_len = AdStructure::encode_slice(
        &[AdStructure::CompleteLocalName(&full[..4 + n])],
        &mut scan,
    )
    .unwrap_or(0);

    let serve = async {
        loop {
            let params = AdvertisementParameters {
                interval_min: Duration::from_millis(100),
                interval_max: Duration::from_millis(200),
                ..Default::default()
            };
            let data = Advertisement::ConnectableScannableUndirected {
                adv_data: &adv[..adv_len],
                scan_data: &scan[..scan_len],
            };
            let Ok(advertiser) = peripheral.advertise(&params, data).await else {
                Timer::after_secs(1).await;
                continue;
            };
            let Ok(conn) = advertiser.accept().await else {
                continue;
            };
            let cfg = L2capChannelConfig {
                mtu: Some(MTU as u16),
                ..Default::default()
            };
            let listener = L2capChannel::listen(&stack, &conn);
            let tune = async {
                let req = RequestedConnParams {
                    min_connection_interval: Duration::from_micros(7_500),
                    max_connection_interval: Duration::from_millis(15),
                    max_latency: 0,
                    supervision_timeout: Duration::from_secs(4),
                    ..Default::default()
                };
                let t = Duration::from_secs(2);
                let _ = with_timeout(t, conn.update_connection_params(&stack, &req)).await;
                let _ = with_timeout(t, conn.update_data_length(&stack, 251, 2120)).await;
                let _ = with_timeout(t, conn.set_phy(&stack, PhyKind::Le2M)).await;
            };
            let (ch, ()) = join(listener.accept(&cfg), tune).await;
            let Ok(ch) = ch else {
                continue;
            };
            drop(listener);
            while TX.try_receive().is_ok() {}
            CONNECTED.store(true, Ordering::Relaxed);
            if let Ok((tx, _)) = conn.read_phy(&stack).await {
                PHY_M.store(if tx == PhyKind::Le2M { 2 } else { 1 }, Ordering::Relaxed);
            }

            let (mut w, mut r) = ch.split();
            let reader = async {
                let mut buf = [0u8; MTU];
                loop {
                    let Ok(n) = r.receive(&stack, &mut buf).await else {
                        return;
                    };
                    let mut p = Pkt {
                        len: n as u16,
                        data: [0; MTU],
                    };
                    p.data[..n].copy_from_slice(&buf[..n]);
                    RX_COUNT.fetch_add(1, Ordering::Relaxed);
                    RX.send(p).await;
                }
            };
            let writer = async {
                loop {
                    let p = TX.receive().await;
                    let mut tries = 0;
                    loop {
                        match w.send(&stack, &p.data[..usize::from(p.len)]).await {
                            Ok(()) => {
                                TX_COUNT.fetch_add(1, Ordering::Relaxed);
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
                            Err(_) => return,
                        }
                    }
                }
            };
            let events = async {
                loop {
                    match select(conn.next(), Timer::after_secs(2)).await {
                        Either::First(ConnectionEvent::Disconnected { .. }) => return,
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
            match select3(reader, writer, events).await {
                Either3::First(()) | Either3::Second(()) | Either3::Third(()) => {}
            }
            CONNECTED.store(false, Ordering::Relaxed);
            RSSI.store(0, Ordering::Relaxed);
            conn.disconnect();
            drop((w, r));
            drop(conn);
        }
    };
    match select(runner.run(), serve).await {
        Either::First(_) | Either::Second(()) => {}
    }
}
