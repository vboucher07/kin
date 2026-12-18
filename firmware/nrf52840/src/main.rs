//! A Kin node on an nRF52840 board (RAKwireless RAK4631 WisBlock), relaying between USB CDC,
//! onboard SX1262 LoRa, and Bluetooth LE (L2CAP CoC).
//!
//! - **USB** enumerates as two CDC serial ports: port 0 is Kin link interface 0 (`kin_net::wire::serial`,
//!   MTU 512); port 1 is a text log (address, sessions, LoRa/BLE status every [`STATUS_EVERY`]).
//!   Opening the log port at 1200 baud reboots into the Adafruit nRF52 UF2 bootloader (`flash.sh`).
//! - **LoRa (SX1262)** is link interface 1 on the RAK4631's internal SPI bus (`SPI3`: NSS P1.10,
//!   SCK P1.11, MOSI P1.12, MISO P1.13, NRESET P1.06, BUSY P1.14, DIO1 P1.15, RF_SW P1.05),
//!   915 MHz SF7 / 500 kHz, 4-byte link header compatible with `firmware/heltec-v3`.
//! - **BLE** is link interface 2 via `nrf-sdc` + `trouble-host`, advertising as `kin rak4631` and
//!   accepting one L2CAP CoC channel on PSM `0x0081` (MTU 500).
//!
//! Identity: **development only.** The seed is derived from the nRF52840 FICR `DEVICEID` so the
//! address stays stable across reflashes.
#![no_std]
#![no_main]

mod ble;
mod lora;

use core::fmt::Write as _;
use core::sync::atomic::Ordering;

use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either4, select, select4};
use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::interrupt::{InterruptExt as _, Priority};
use embassy_nrf::mode::Async;
use embassy_nrf::peripherals::{RNG, SPI3, USBD};
use embassy_nrf::rng::{InterruptHandler as RngInterruptHandler, Rng as NrfRng};
use embassy_nrf::spim::{self, Config as SpimConfig, Frequency as SpimFreq, Spim};
use embassy_nrf::usb::vbus_detect::SoftwareVbusDetect;
use embassy_nrf::usb::{Driver, InterruptHandler as UsbInterruptHandler};
use embassy_nrf::wdt::{Config as WdtConfig, Watchdog, WatchdogHandle};
use embassy_nrf::{bind_interrupts, config, interrupt, pac};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::pipe::Pipe;
use embassy_time::{Duration, Instant as Now, Timer, with_timeout};
use embassy_usb::class::cdc_acm::{CdcAcmClass, Sender as CdcSender, State};
use embassy_usb::driver::EndpointError;
use embassy_usb::{Builder, Config, UsbDevice};
use kin_crypto::blake2s::Blake2s;
use kin_net::identity::Identity;
use kin_net::node::{
    Dest, Event, IfaceParams, InlineFactory, Node, NodeConfig, NodeSlot, Relayed, Transmit,
};
use kin_net::rng::Rng;
use kin_net::time::Instant;
use kin_net::wire::rate;
use kin_net::wire::serial::{self, Deframer};
use nrf_mpsl::{MultiprotocolServiceLayer, Peripherals as MpslPeripherals, raw as mpsl_raw};
use nrf_sdc::{self as sdc, Peripherals as SdcPeripherals};
use static_cell::{ConstStaticCell, StaticCell};

/// Application flash origin (after MBR + legacy S140 region used by Adafruit nRF52 UF2 bootloader).
const APP_FLASH_ORIGIN: u32 = 0x0002_6000;
/// Adafruit nRF52 UF2 bootloader magic value written to `POWER.GPREGRET` before reset.
const DFU_MAGIC_UF2_RESET: u8 = 0x57;

bind_interrupts!(struct Irqs {
    USBD => UsbInterruptHandler<USBD>;
    SPIM3 => spim::InterruptHandler<SPI3>;
    RNG => RngInterruptHandler<RNG>;
    EGU0_SWI0 => nrf_mpsl::LowPrioInterruptHandler;
    CLOCK_POWER => nrf_mpsl::ClockInterruptHandler;
    RADIO => nrf_mpsl::HighPrioInterruptHandler;
    TIMER0 => nrf_mpsl::HighPrioInterruptHandler;
    RTC0 => nrf_mpsl::HighPrioInterruptHandler;
});

const USB_IFACE: u8 = 0;
const LORA_IFACE: u8 = 1;
const BLE_IFACE: u8 = 2;
const IFACE_NAMES: [&str; 3] = ["usb", "lora", "ble"];
const USB_BPS: u64 = 4_000_000;
const BLE_BPS: u64 = 500_000;

/// 4 sessions, 2 streams × 1 KiB buffers, 16 packets in flight, 8 receive ranges, 1-word replay
/// window, 1 destination, 8 heard announces: ~68 KiB in `.bss` out of 256 KiB SRAM.
type McuNode = Node<InlineFactory<1024, 2, 16, 8>, HwRng, 1, 4, 1, 8>;
type McuNodeSlot = NodeSlot<InlineFactory<1024, 2, 16, 8>, HwRng, 1, 4, 1, 8>;

const MAX_PACKET: usize = 512;
const MAX_FRAME: usize = serial::max_frame_len(MAX_PACKET);
const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
const STATUS_EVERY: Duration = Duration::from_secs(5);
const WATCHDOG_TICKS: u32 = 8 * 32_768; // 8 seconds at 32.768 kHz
const WRITE_TIMEOUT: Duration = Duration::from_millis(100);
/// SoftDevice Controller RAM pool (1 peripheral connection, DLE 251, 2M PHY).
const SDC_MEM_SIZE: usize = 8192;

static LOG: Pipe<CriticalSectionRawMutex, 2048> = Pipe::new();

struct LogLine<const N: usize = 160> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> core::fmt::Write for LogLine<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn log_line(args: core::fmt::Arguments<'_>) {
    let mut line = LogLine::<160> {
        buf: [0; 160],
        len: 0,
    };
    let _ = line.write_fmt(args);
    let _ = line.write_str("\r\n");
    let _ = LOG.try_write(&line.buf[..line.len]);
}

macro_rules! log {
    ($($t:tt)*) => { log_line(format_args!($($t)*)) };
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

fn hex_into(bytes: &[u8], out: &mut [u8]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        out[2 * i] = H[usize::from(b >> 4)];
        out[2 * i + 1] = H[usize::from(b & 15)];
    }
}

fn now() -> Instant {
    Instant(Now::now().as_micros())
}

/// CSPRNG seeded from the nRF52840 hardware RNG before `nrf-sdc` takes ownership of `RNG`.
struct HwRng {
    key: [u8; 32],
    counter: u64,
}

impl HwRng {
    const ZERO: Self = Self {
        key: [0; 32],
        counter: 0,
    };

    fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: seed,
            counter: 0,
        }
    }
}

impl Rng for HwRng {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let mut h = Blake2s::new_keyed(&self.key, 32);
            h.update(&self.counter.to_le_bytes());
            self.counter += 1;
            let mut out = [0u8; 32];
            h.finalize(&mut out);
            chunk.copy_from_slice(&out[..chunk.len()]);
        }
    }
}

/// Reads the 64-bit factory-unique device ID from nRF52840 FICR.
fn read_device_id() -> [u8; 8] {
    let ficr = pac::FICR;
    let id0 = ficr.deviceid(0).read().to_le_bytes();
    let id1 = ficr.deviceid(1).read().to_le_bytes();
    [id0[0], id0[1], id0[2], id0[3], id1[0], id1[1], id1[2], id1[3]]
}

/// Reads the factory BLE device address from FICR and sets the static random address bits.
fn read_ble_addr() -> [u8; 6] {
    let ficr = pac::FICR;
    let lo = ficr.deviceaddr(0).read().to_le_bytes();
    let hi = ficr.deviceaddr(1).read().to_le_bytes();
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1] | 0xc0]
}

fn reboot_to_uf2() -> ! {
    pac::POWER.gpregret().write(|w| w.set_gpregret(DFU_MAGIC_UF2_RESET));
    cortex_m::peripheral::SCB::sys_reset()
}

/// Zero-initialized in `.bss`: never touches the stack at startup.
static NODE: ConstStaticCell<McuNodeSlot> =
    ConstStaticCell::new(NodeSlot::new(HwRng::ZERO, InlineFactory));

#[inline(never)]
fn make_node(seed: &[u8; 32], rng_seed: [u8; 32], cfg: NodeConfig) -> &'static mut McuNode {
    NODE.take()
        .init(Identity::from_seed(seed), HwRng::from_seed(rng_seed), cfg)
}

#[embassy_executor::task]
async fn mpsl_task(mpsl: &'static MultiprotocolServiceLayer<'static>) -> ! {
    mpsl.run().await
}

#[embassy_executor::task]
async fn vbus_task(vbus: &'static SoftwareVbusDetect) -> ! {
    let mut was_detected = false;
    let mut was_ready = false;
    loop {
        let status = pac::POWER.usbregstatus().read();
        let detected = status.vbusdetect();
        let ready = status.outputrdy();
        if detected != was_detected {
            vbus.detected(detected);
            was_detected = detected;
            was_ready = false;
        }
        if detected && ready && !was_ready {
            vbus.ready();
            was_ready = true;
        }
        Timer::after_millis(50).await;
    }
}

#[embassy_executor::task]
async fn usb_task(mut dev: UsbDevice<'static, Driver<'static, &'static SoftwareVbusDetect>>) -> ! {
    dev.run().await
}

#[embassy_executor::task]
async fn watchdog_task(mut wdt: WatchdogHandle) -> ! {
    loop {
        wdt.pet();
        Timer::after_secs(2).await;
    }
}

#[embassy_executor::task]
async fn log_task(
    mut class: CdcAcmClass<'static, Driver<'static, &'static SoftwareVbusDetect>>,
) -> ! {
    let mut buf = [0u8; 64];
    loop {
        class.wait_connection().await;
        loop {
            if class.line_coding().data_rate() == 1200 {
                reboot_to_uf2();
            }
            let n = match select(LOG.read(&mut buf), Timer::after_millis(200)).await {
                Either::First(n) => n,
                Either::Second(()) => continue,
            };
            match with_timeout(WRITE_TIMEOUT, class.write_packet(&buf[..n])).await {
                Ok(Ok(())) | Err(_) => {}
                Ok(Err(EndpointError::Disabled)) => break,
                Ok(Err(_)) => {}
            }
        }
    }
}

struct Links<'a> {
    usb: &'a mut CdcSender<'static, Driver<'static, &'static SoftwareVbusDetect>>,
    lora: &'a mut lora::Lora,
    frame: [u8; MAX_FRAME],
    usb_tx: u32,
}

impl Links<'_> {
    async fn send(&mut self, t: Transmit, p: &[u8]) {
        let to_p2p = |i: u8| match t.dest {
            Dest::Broadcast => true,
            Dest::Unicast(_) | Dest::Iface { except: None } => t.iface == i,
            Dest::Iface { except: Some(_) } => false,
        };
        let to_lora = match t.dest {
            Dest::Broadcast => true,
            Dest::Unicast(_) | Dest::Iface { .. } => t.iface == LORA_IFACE,
        };
        if to_p2p(USB_IFACE)
            && let Some(n) = serial::encode(p, &mut self.frame)
        {
            self.usb_tx = self.usb_tx.wrapping_add(1);
            for chunk in self.frame[..n].chunks(64) {
                if !matches!(
                    with_timeout(WRITE_TIMEOUT, self.usb.write_packet(chunk)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        }
        if to_lora {
            let dst = match t.dest {
                Dest::Unicast(peer) => peer,
                Dest::Broadcast | Dest::Iface { .. } => lora::BROADCAST,
            };
            let _ = self.lora.send(dst, p);
        }
        if to_p2p(BLE_IFACE) {
            ble::send(p);
        }
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    // Point VTOR at our vector table (0x26000) before any interrupt is enabled, so interrupts
    // route directly here when booted by the stock Adafruit nRF52 UF2 bootloader.
    cortex_m::interrupt::free(|_| unsafe {
        (*cortex_m::peripheral::SCB::PTR).vtor.write(APP_FLASH_ORIGIN);
    });

    // Keep Embassy's RTC1 and GPIOTE interrupts well below MPSL's P0 radio interrupts.
    let mut nrf_cfg = config::Config::default();
    nrf_cfg.time_interrupt_priority = Priority::P2;
    nrf_cfg.gpiote_interrupt_priority = Priority::P2;
    let p = embassy_nrf::init(nrf_cfg);

    // Ensure non-MPSL peripherals never run at priority 0.
    interrupt::USBD.set_priority(Priority::P5);
    interrupt::SPIM3.set_priority(Priority::P5);
    interrupt::RNG.set_priority(Priority::P5);

    // Start the hardware watchdog (8 s).
    let mut wdt_cfg = WdtConfig::default();
    wdt_cfg.timeout_ticks = WATCHDOG_TICKS;
    if let Ok((_wdt, [handle])) = Watchdog::try_new(p.WDT, wdt_cfg) {
        spawner.spawn(watchdog_task(handle).unwrap());
    }

    // RAK4631 green LED1 is on P1.03 (active high).
    let mut led = Output::new(p.P1_03, Level::Low, OutputDrive::Standard);

    // Seed our CSPRNG from the hardware RNG before handing RNG to the SoftDevice Controller.
    static HW_RNG: StaticCell<NrfRng<'static, Async>> = StaticCell::new();
    let nrf_rng = HW_RNG.init(NrfRng::new(p.RNG, Irqs));
    let mut rng_seed = [0u8; 32];
    nrf_rng.fill_bytes(&mut rng_seed).await;
    let mut lora_seed_bytes = [0u8; 8];
    nrf_rng.fill_bytes(&mut lora_seed_bytes).await;
    let lora_seed = u64::from_le_bytes(lora_seed_bytes);

    // Identity from FICR DEVICEID (dev only, module docs).
    let uid = read_device_id();
    let lora_id = u16::from_le_bytes([uid[0], uid[1]]);
    static SERIAL: StaticCell<[u8; 16]> = StaticCell::new();
    let serial_hex = SERIAL.init([0; 16]);
    hex_into(&uid, serial_hex);

    // MPSL + SoftDevice Controller for BLE (uses internal RC LFCLK so it boots on any nRF52840).
    let lfclk_cfg = mpsl_raw::mpsl_clock_lfclk_cfg_t {
        source: mpsl_raw::MPSL_CLOCK_LF_SRC_RC as u8,
        rc_ctiv: 16,
        rc_temp_ctiv: 2,
        accuracy_ppm: 500,
        skip_wait_lfclk_started: false,
    };
    let mpsl_p = MpslPeripherals::new(
        p.RTC0,
        p.TIMER0,
        p.TEMP,
        p.PPI_CH19,
        p.PPI_CH30,
        p.PPI_CH31,
    );
    static MPSL: StaticCell<MultiprotocolServiceLayer<'static>> = StaticCell::new();
    let mpsl = MPSL.init(MultiprotocolServiceLayer::new(mpsl_p, Irqs, lfclk_cfg).unwrap());
    spawner.spawn(mpsl_task(mpsl).unwrap());

    let sdc_p = SdcPeripherals::new(
        p.PPI_CH17,
        p.PPI_CH18,
        p.PPI_CH20,
        p.PPI_CH21,
        p.PPI_CH22,
        p.PPI_CH23,
        p.PPI_CH24,
        p.PPI_CH25,
        p.PPI_CH26,
        p.PPI_CH27,
        p.PPI_CH28,
        p.PPI_CH29,
    );
    static SDC_MEM: StaticCell<sdc::Mem<SDC_MEM_SIZE>> = StaticCell::new();
    let sdc_res = sdc::Builder::new()
        .and_then(|b| b.peripheral_count(1))
        .and_then(|b| b.buffer_cfg(251, 251, 3, 3))
        .and_then(|b| {
            b.support_adv()
                .support_peripheral()
                .support_dle_peripheral()
                .support_le_2m_phy()
                .support_phy_update_peripheral()
                .build(sdc_p, nrf_rng, mpsl, SDC_MEM.init(sdc::Mem::new()))
        });
    let ble_ok = if let Ok(sdc) = sdc_res {
        spawner.spawn(ble::task(sdc, read_ble_addr(), "rak4631").unwrap());
        true
    } else {
        false
    };

    // USB CDC ACM: two ports (Kin link + text log), VBUS polled via SoftwareVbusDetect.
    static VBUS: StaticCell<SoftwareVbusDetect> = StaticCell::new();
    let vbus = VBUS.init(SoftwareVbusDetect::new(false, false));
    spawner.spawn(vbus_task(vbus).unwrap());

    let driver = Driver::new(p.USBD, Irqs, &*vbus);
    let mut usb_cfg = Config::new(0x1209, 0x0001);
    usb_cfg.manufacturer = Some("kin");
    usb_cfg.product = Some("kin rak4631 node");
    usb_cfg.serial_number = Some(core::str::from_utf8(serial_hex).unwrap_or("kin-rak4631"));
    usb_cfg.max_power = 100;
    usb_cfg.max_packet_size_0 = 64;

    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS_DESC: StaticCell<[u8; 128]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static LINK_STATE: StaticCell<State> = StaticCell::new();
    static LOG_STATE: StaticCell<State> = StaticCell::new();
    let mut builder = Builder::new(
        driver,
        usb_cfg,
        CONFIG_DESC.init([0; 256]),
        BOS_DESC.init([0; 256]),
        MSOS_DESC.init([0; 128]),
        CONTROL_BUF.init([0; 64]),
    );
    let link = CdcAcmClass::new(&mut builder, LINK_STATE.init(State::new()), 64);
    let log_port = CdcAcmClass::new(&mut builder, LOG_STATE.init(State::new()), 64);
    spawner.spawn(usb_task(builder.build()).unwrap());
    spawner.spawn(log_task(log_port).unwrap());

    // Onboard SX1262 LoRa on RAK4631 internal SPI3 pins.
    let mut spim_cfg = SpimConfig::default();
    spim_cfg.frequency = SpimFreq::M4;
    let spi = Spim::new(p.SPI3, Irqs, p.P1_11, p.P1_13, p.P1_12, spim_cfg);
    let rf_sw = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
    let reset = Output::new(p.P1_06, Level::High, OutputDrive::Standard);
    let nss = Output::new(p.P1_10, Level::High, OutputDrive::Standard);
    let busy = Input::new(p.P1_14, Pull::None);
    let dio1 = Input::new(p.P1_15, Pull::None);
    let (lora_cfg, lora_bps) = lora::default_config();
    let mut lora = lora::Lora::new(
        lora::Board {
            spi,
            nss,
            busy,
            reset,
            _rf_sw: rf_sw,
        },
        dio1,
        &lora_cfg,
        lora_id,
        lora_seed,
    );

    // Kin node in `.bss` (never placed on the stack).
    let mut h = Blake2s::new(32);
    h.update(b"kin/dev-seed/nrf52840");
    h.update(&uid);
    let mut seed = [0u8; 32];
    h.finalize(&mut seed);

    let mut cfg = NodeConfig::new();
    cfg.max_packet_size = MAX_PACKET;
    cfg.link_id_len = 4;
    cfg.relay = true;
    cfg.relay_sessions = true;
    let node = make_node(&seed, rng_seed, cfg);

    for (iface, bps, shared, mtu) in [
        (USB_IFACE, USB_BPS, false, MAX_PACKET),
        (LORA_IFACE, u64::from(lora_bps), true, lora::MTU),
        (BLE_IFACE, BLE_BPS, false, ble::MTU),
    ] {
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / bps;
        ip.rate = rate::encode_floor(bps);
        ip.shared = shared;
        ip.relay_share = 100;
        ip.mtu = mtu as u16;
        let _ = node.set_interface(iface, ip);
    }

    let dest = node.add_destination("kin.node").unwrap();
    let addr = node.destination_address(dest).unwrap();

    log!(
        "kin rak4631 node {} lora={} ble={}",
        Hex(&addr.0),
        if lora.ok { "ok" } else { "missing" },
        if ble_ok { "ok" } else { "err" }
    );

    let (mut usb_tx, mut usb_rx) = link.split();
    let mut links = Links {
        usb: &mut usb_tx,
        lora: &mut lora,
        frame: [0u8; MAX_FRAME],
        usb_tx: 0,
    };
    let mut usb_deframer = Deframer::<MAX_FRAME>::new();
    let mut usb_buf = [0u8; 64];
    let mut pkt = [0u8; MAX_PACKET];
    let mut out = [0u8; MAX_PACKET + 8];
    let mut lora_buf = [0u8; lora::MTU];
    let mut next_announce = Now::now() + Duration::from_millis(500);
    let mut next_status = Now::now() + STATUS_EVERY;
    let mut usb_rx_pkts: u32 = 0;
    let mut usb_bad_frames: u32 = 0;
    let mut relayed: u32 = 0;

    loop {
        embassy_futures::yield_now().await;
        let now_emb = Now::now();
        if now_emb >= next_announce {
            let _ = node.announce(now(), dest, b"rak4631");
            next_announce = now_emb + ANNOUNCE_EVERY;
        }
        if now_emb >= next_status {
            log!(
                "kin.node {} up {} s usb={}/{} (bad={}) lora={}/{}(err={},rssi={}) ble={}/{}(conn={},phy={}M) relayed={}",
                Hex(&addr.0),
                now_emb.as_secs(),
                usb_rx_pkts,
                links.usb_tx,
                usb_bad_frames,
                links.lora.stats.rx,
                links.lora.stats.tx,
                links.lora.stats.crc_errors,
                links.lora.stats.rssi,
                ble::RX_COUNT.load(Ordering::Relaxed),
                ble::TX_COUNT.load(Ordering::Relaxed),
                u8::from(ble::CONNECTED.load(Ordering::Relaxed)),
                ble::PHY_M.load(Ordering::Relaxed),
                relayed,
            );
            next_status = now_emb + STATUS_EVERY;
        }

        // Poll LoRa radio state machine.
        if let Some((from, n)) = links.lora.poll(Now::now(), &mut lora_buf) {
            led.toggle();
            pkt[..n].copy_from_slice(&lora_buf[..n]);
            match node.relay_packet(now(), LORA_IFACE, from, &pkt[..n], &mut out) {
                Relayed::No => node.handle_packet(now(), LORA_IFACE, from, &mut pkt[..n]),
                Relayed::Send(t) => {
                    relayed = relayed.wrapping_add(1);
                    links.send(t, &out[..t.len]).await;
                }
                Relayed::Dropped | Relayed::Queued => {}
            }
        }

        // Drain outbound packets and events.
        while let Some(t) = node.poll_transmit(now(), &mut pkt) {
            links.send(t, &pkt[..t.len]).await;
        }
        while let Some(ev) = node.poll_event() {
            match ev {
                Event::SessionUp(id) => log!("session {id:?} up"),
                Event::SessionClosed(id, why) => log!("session {id:?} closed: {why:?}"),
                Event::Datagram(id) => {
                    let mut d = [0u8; 256];
                    while let Some(n) = node.recv_datagram(id, &mut d) {
                        match d[..n] {
                            [b'P', ..] if n == 9 => {
                                d[0] = b'Q';
                                let _ = node.send_datagram(id, &d[..9]);
                            }
                            [b'M', ref text @ ..] => {
                                let text = core::str::from_utf8(text).unwrap_or("<binary>");
                                log!("msg: {text}");
                                let _ = node.send_datagram(id, b"A");
                            }
                            _ => {}
                        }
                    }
                }
                Event::Message {
                    session, stream, ..
                } => {
                    let mut m = [0u8; 120];
                    if let Ok(n) = node.read_message(session, stream, &mut m) {
                        let text = core::str::from_utf8(&m[..n]).unwrap_or("<binary>");
                        log!("message from {session:?}: {text}");
                    }
                }
                Event::AnnounceHeard { address, iface, .. } => {
                    log!(
                        "heard {} on {}",
                        Hex(&address.0),
                        IFACE_NAMES[usize::from(iface)]
                    );
                }
                _ => {}
            }
        }

        // Sleep until USB RX, BLE RX, LoRa DIO1, or next timer.
        let mut wake = node
            .poll_timeout()
            .map_or(next_announce, |t| Now::from_micros(t.0))
            .min(next_announce)
            .min(next_status);
        if links.lora.pending() {
            wake = wake.min(Now::now() + Duration::from_millis(5));
        }

        let lora_wait = async {
            if links.lora.ok {
                links.lora.dio1.wait_for_high().await;
            } else {
                core::future::pending::<()>().await;
            }
        };

        match select4(
            usb_rx.read_packet(&mut usb_buf),
            ble::RX.receive(),
            lora_wait,
            Timer::at(wake),
        )
        .await
        {
            Either4::First(Ok(n)) => {
                for &b in &usb_buf[..n] {
                    match usb_deframer.push(b) {
                        Some(serial::Event::Packet(p)) => {
                            led.toggle();
                            usb_rx_pkts = usb_rx_pkts.wrapping_add(1);
                            let len = p.len();
                            pkt[..len].copy_from_slice(p);
                            match node.relay_packet(now(), USB_IFACE, 0, &pkt[..len], &mut out) {
                                Relayed::No => {
                                    node.handle_packet(now(), USB_IFACE, 0, &mut pkt[..len])
                                }
                                Relayed::Send(t) => {
                                    relayed = relayed.wrapping_add(1);
                                    links.send(t, &out[..t.len]).await;
                                }
                                Relayed::Dropped | Relayed::Queued => {}
                            }
                        }
                        Some(serial::Event::Dropped(e)) => {
                            usb_bad_frames = usb_bad_frames.wrapping_add(1);
                            log!("bad frame on usb ({e:?}), {usb_bad_frames} so far");
                        }
                        None => {}
                    }
                }
            }
            Either4::First(Err(_)) => {
                Timer::after_millis(10).await;
            }
            Either4::Second(p) => {
                led.toggle();
                let len = usize::from(p.len).min(ble::MTU);
                pkt[..len].copy_from_slice(&p.data[..len]);
                match node.relay_packet(now(), BLE_IFACE, 0, &pkt[..len], &mut out) {
                    Relayed::No => node.handle_packet(now(), BLE_IFACE, 0, &mut pkt[..len]),
                    Relayed::Send(t) => {
                        relayed = relayed.wrapping_add(1);
                        links.send(t, &out[..t.len]).await;
                    }
                    Relayed::Dropped | Relayed::Queued => {}
                }
            }
            Either4::Third(()) => {}
            Either4::Fourth(()) => {
                node.handle_timeout(now());
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}
