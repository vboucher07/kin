//! Kin node on the Heltec WiFi LoRa 32 V3 (ESP32-S3), and its update service.
//!
//! - Link: UART0 through the board's CP2102 (the USB port), 921 600 baud, Kin serial framing
//!   (`iface heltec serial device=/dev/ttyUSBn baud=921600 mtu=512` on the PC). Board log lines go
//!   out on the same wire as lone frames `\0text\0`, which the PC's deframer drops as bad frames.
//! - Destinations: `kin.node` (answers `rtr ping`, prints `rtr msg`) and `kin.fw` (signed updates,
//!   kin_net::fw).
//! - Boot: confirms a trial image after [`CONFIRM_AFTER`] of healthy running, re-arms the RTC
//!   watchdog that `esp_hal::init` turns off, marks panics for kinboot's crash count.
//! - Screen: ui.rs.
//!
//! The same image serves as the recovery image (installed at 0x10000).
#![no_std]
#![no_main]

mod boot;
mod lora;
mod ui;
mod update;
mod wifi;
mod ble;
mod stack;
mod battery;

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};
use core::fmt::Write as _;

use critical_section::Mutex;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either4, select, select4};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::pipe::Pipe;
use embassy_time::{Duration, Instant as Now, Timer};
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_hal::Blocking;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig};
use esp_hal::spi::Mode as SpiMode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::handler;
use esp_hal::i2c::master::{Config as I2cConfig, I2c};
use esp_hal::rng::{Rng as HwRng, Trng, TrngSource};
use esp_hal::rtc_cntl::{Rtc, RwdtStage, RwdtStageAction};
use esp_hal::time::Rate;
use esp_hal::timer::timg::TimerGroup;
use esp_hal::uart::{Config as UartConfig, RxConfig, Uart, UartInterrupt};
use esp_storage::FlashStorage;
use hv3_common::display::{Line, Num};
use hv3_common::layout::{self, Slot};
use hv3_common::state::{SlotState, Why};
use kin_net::fw::{self, Manifest, proto, proto::Refusal};
use kin_net::identity::{Identity, PublicKey};
use kin_net::node::{
    Dest, Event, IfaceParams, InlineFactory, Node, NodeConfig, NodeSlot, Relayed, SessionId,
    Transmit,
};
use kin_net::rng::Rng;
use kin_net::stream::DatagramError;
use kin_net::time::Instant;
use kin_net::wire::rate;
use kin_net::wire::serial::{self, Deframer};
use kin_crypto::blake2s::Blake2s;
use static_cell::{ConstStaticCell, StaticCell};

use crate::boot::{BootInfo, BootState, Flash};
use crate::lora::Lora;
use crate::wifi::Wifi;
use crate::ui::{Link, Oled, Screen};
use crate::update::Update;

esp_bootloader_esp_idf::esp_app_desc!();

/// Version shown on screen and reported by `rtr fw info` when the image wasn't installed by an
/// update (flashed over USB): the build's Unix time, set by build.rs.
const BUILD_VERSION: u32 = const_u32(env!("KIN_BUILD_VERSION"));
const UART_BAUD: u32 = 921_600;
const SERIAL_IFACE: u8 = 0;
const LORA_IFACE: u8 = 1;
const WIFI_IFACE: u8 = 2;
const BLE_IFACE: u8 = 3;
// 4 sessions, 2 destinations (kin.node, kin.fw), 8 remembered announces.
type McuNode = Node<InlineFactory<1024, 2, 16, 8>, DevRng, 1, 4, 2, 8>;
type McuNodeSlot = NodeSlot<InlineFactory<1024, 2, 16, 8>, DevRng, 1, 4, 2, 8>;
const MAX_PACKET: usize = 512;
const MAX_FRAME: usize = serial::max_frame_len(MAX_PACKET);
const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
const SCREEN_EVERY: Duration = Duration::from_secs(1);
/// A trial image confirms itself after running this long.
const CONFIRM_AFTER: Duration = Duration::from_secs(20);
/// Crashes after this much uptime start counting from zero again (kinboot sends a confirmed image
/// that crashes [`hv3_common::state::CRASH_LIMIT`] times within it to recovery).
const HEALTHY_AFTER: Duration = Duration::from_secs(600);
const WATCHDOG: Duration = Duration::from_secs(8);

const fn const_u32(s: &str) -> u32 {
    let b = s.as_bytes();
    let mut v = 0u32;
    let mut i = 0;
    while i < b.len() {
        v = v * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    v
}

// ---------------------------------------------------------------------------------------------
// Logging: lines go to a pipe, the main loop writes them out between frames.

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

macro_rules! log {
    ($($t:tt)*) => {{
        let mut l = LogLine { buf: [0; 160], len: 0 };
        let _ = write!(l, $($t)*);
        // A line is framed by NUL bytes so the PC's deframer drops it whole (never mixed into a packet).
        let _ = LOG.try_write(&[0]);
        let _ = LOG.try_write(&l.buf[..l.len]);
        let _ = LOG.try_write(b"\n\0");
    }};
}

struct Hex<'a>(&'a [u8]);
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Writes through to a [`LogLine`], turning each run of line breaks into one space.
struct Squeeze<'a>(&'a mut LogLine<400>, bool);
impl core::fmt::Write for Squeeze<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for c in s.chars() {
            if c == '\n' || c == '\r' {
                self.1 = true;
                continue;
            }
            if core::mem::take(&mut self.1) && self.0.len > 0 {
                self.0.write_char(' ')?;
            }
            self.0.write_char(c)?;
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Straight to the UART (if the panic didn't happen while it was borrowed), as a lone frame.
    let mut l = LogLine { buf: [0; 400], len: 0 };
    let _ = write!(l, "\0PANIC {info}\n\0");
    // The saved copy has little room (RTC memory): the file without its crate path, the message
    // with runs of blank lines squeezed (an exception's registers come after them).
    let mut short = LogLine { buf: [0; 400], len: 0 };
    if let Some(loc) = info.location() {
        let f = loc.file();
        let f = f.rfind("/src/").map_or(f, |i| &f[i + 5..]);
        let _ = write!(short, "{f}:{}: ", loc.line());
    }
    let _ = write!(Squeeze(&mut short, true), "{}", info.message());
    boot::save_panic(&short.buf[..short.len]);
    critical_section::with(|cs| {
        if let Ok(mut u) = UART.borrow(cs).try_borrow_mut()
            && let Some(u) = u.as_mut()
        {
            let mut rest = &l.buf[..l.len];
            while !rest.is_empty() {
                match u.write(rest) {
                    Ok(n) if n > 0 => rest = &rest[n..],
                    _ => break,
                }
            }
            let _ = u.flush();
        }
    });
    boot::panic_reset()
}

// ---------------------------------------------------------------------------------------------
// UART0: RX drained by an interrupt into a pipe (the FIFO is 128 bytes, ~1.4 ms at 921 600 baud,
// so it must keep draining while the main loop is busy with the screen or flash).

static UART: Mutex<RefCell<Option<Uart<'static, Blocking>>>> = Mutex::new(RefCell::new(None));
static RX: Pipe<CriticalSectionRawMutex, 8192> = Pipe::new();
static RX_OVERFLOW: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[handler]
fn uart_isr() {
    critical_section::with(|cs| {
        let mut u = UART.borrow_ref_mut(cs);
        let Some(u) = u.as_mut() else { return };
        let mut buf = [0u8; 128];
        loop {
            match u.read_buffered(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if RX.try_write(&buf[..n]).map_or(true, |w| w < n) {
                        RX_OVERFLOW.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    }
                }
                Err(_) => break, // framing/overrun: the deframer resyncs at the next 0x00
            }
        }
        u.clear_interrupts(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
    });
}

fn uart_write(mut data: &[u8]) {
    while !data.is_empty() {
        let n = data.len().min(32);
        // Short critical sections: the RX interrupt must not wait long.
        let sent = critical_section::with(|cs| {
            UART.borrow_ref_mut(cs).as_mut().map_or(n, |u| u.write(&data[..n]).unwrap_or(n))
        });
        data = &data[sent.max(1).min(data.len())..];
    }
}

// ---------------------------------------------------------------------------------------------
// Randomness and identity

struct DevRng {
    key: [u8; 32],
    ctr: u64,
}

impl DevRng {
    const EMPTY: Self = DevRng { key: [0; 32], ctr: 0 };

    fn new(seed: [u8; 32]) -> Self {
        DevRng { key: seed, ctr: 0 }
    }
}

impl Rng for DevRng {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let hw = HwRng::new();
        for chunk in buf.chunks_mut(32) {
            let mut h = Blake2s::new_keyed(&self.key, 32);
            h.update(&self.ctr.to_le_bytes());
            h.update(&hw.random().to_le_bytes());
            self.ctr += 1;
            let mut out = [0u8; 32];
            h.finalize(&mut out);
            chunk.copy_from_slice(&out[..chunk.len()]);
        }
    }
}

const ID_MAGIC: [u8; 4] = *b"KNID";

/// The node's identity seed, in its own flash sector (never touched by updates). Made on first
/// boot from the true RNG (ADC noise).
fn identity_seed(flash: &mut Flash, trng: &Trng) -> [u8; 32] {
    let mut b = [0u8; 52];
    let check = |b: &[u8]| {
        let mut h = Blake2s::new(16);
        h.update(&b[..36]);
        let mut c = [0u8; 16];
        h.finalize(&mut c);
        c
    };
    let r = ReadNorFlash::read(flash, layout::IDENTITY, &mut b);
    if r.is_ok() && b[..4] == ID_MAGIC && check(&b) == b[36..52] {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&b[4..36]);
        return seed;
    }
    let mut seed = [0u8; 32];
    for c in seed.chunks_mut(4) {
        c.copy_from_slice(&trng.random().to_le_bytes());
    }
    b[..4].copy_from_slice(&ID_MAGIC);
    b[4..36].copy_from_slice(&seed);
    let c = check(&b);
    b[36..52].copy_from_slice(&c);
    let e = NorFlash::erase(flash, layout::IDENTITY, layout::IDENTITY + layout::SECTOR);
    let w = NorFlash::write(flash, layout::IDENTITY, &b);
    log!("new identity (erase {e:?}, write {w:?})");
    seed
}

fn now() -> Instant {
    Instant(Now::now().as_micros())
}

static NODE: ConstStaticCell<McuNodeSlot> =
    ConstStaticCell::new(NodeSlot::new(DevRng::EMPTY, InlineFactory));

/// Initializes the node in place inside its `.bss` static (never builds the ~75 KiB node on the
/// stack).
#[inline(never)]
fn make_node(seed: &[u8; 32], cfg: NodeConfig) -> &'static mut McuNode {
    NODE.take().init(Identity::from_seed(seed), DevRng::new(*seed), cfg)
}

// ---------------------------------------------------------------------------------------------
// The update stream

enum Phase {
    /// Collecting the manifest (160 bytes, or 2 884 for a hybrid one).
    Manifest([u8; fw::MAX_MANIFEST_LEN], usize),
    /// Erasing the target region, a block per main-loop pass; then 'O' goes out.
    Erasing(Update, u32, u32),
    /// Receiving the image.
    Data(Update),
    /// Answered (accepted, refused or done); waiting for the stream to end.
    Closed,
}

struct Transfer {
    sid: SessionId,
    stream: u64,
    phase: Phase,
}

/// The last manifest's length and how long checking its signatures took (`rtr fw info`).
static MANIFEST_LEN_SEEN: AtomicU32 = AtomicU32::new(0);
static MANIFEST_US: AtomicU32 = AtomicU32::new(0);

static CONFIG_BUF: StaticCell<[u8; fw::config::MAX_LEN]> = StaticCell::new();

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    stack::paint();
    let mut p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    let mut rtc = Rtc::new(p.RTC_TIMER);
    // esp_hal::init turned the RTC watchdog off; it guards the app from here.
    rtc.rwdt.set_stage_action(RwdtStage::Stage0, RwdtStageAction::ResetCore);
    rtc.rwdt.set_timeout(RwdtStage::Stage0, esp_hal::time::Duration::from_millis(WATCHDOG.as_millis()));
    rtc.rwdt.enable();
    let timg0 = TimerGroup::new(p.TIMG0);
    esp_rtos::start(timg0.timer0, p.FROM_CPU_INTR0);

    let info = boot::info();
    static PANIC_TEXT: StaticCell<[u8; hv3_common::rtc::PANIC_TEXT_MAX]> = StaticCell::new();
    let last_panic: Option<&'static str> = boot::take_panic(PANIC_TEXT.init([0; hv3_common::rtc::PANIC_TEXT_MAX]));
    // Test hooks for docs/bootloader.md's checklist: `KIN_TEST_PANIC=boot cargo build` makes an image
    // that crashes at boot (rollback), `=late` one that crashes after confirming (crash loop).
    const TEST_PANIC: Option<&str> = option_env!("KIN_TEST_PANIC");
    if matches!(TEST_PANIC, Some(v) if v.as_bytes() == b"boot") {
        panic!("KIN_TEST_PANIC build");
    }
    let mut led = Output::new(p.GPIO35, Level::Low, OutputConfig::default());

    // OLED: Vext low powers it, then a reset pulse.
    let _vext = Output::new(p.GPIO36, Level::Low, OutputConfig::default());
    let mut oled_rst = Output::new(p.GPIO21, Level::Low, OutputConfig::default());
    Timer::after_millis(5).await;
    oled_rst.set_high();
    Timer::after_millis(5).await;
    let i2c = I2c::new(p.I2C0, I2cConfig::default().with_frequency(Rate::from_khz(400)))
        .unwrap()
        .with_sda(p.GPIO17)
        .with_scl(p.GPIO18);
    let mut oled = Oled::new(i2c);

    // UART0 (CP2102): the Kin link.
    let mut uart = Uart::new(
        p.UART0,
        UartConfig::default()
            .with_baudrate(UART_BAUD)
            .with_rx(RxConfig::default().with_fifo_full_threshold(64).with_timeout(4)),
    )
    .unwrap()
    .with_rx(p.GPIO44)
    .with_tx(p.GPIO43);
    uart.set_interrupt_handler(uart_isr);
    uart.listen(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
    critical_section::with(|cs| UART.borrow_ref_mut(cs).replace(uart));

    let mut flash: Flash = FlashStorage::new(p.FLASH);
    let mut st = boot::read(&mut flash);
    let seed = {
        let _source = TrngSource::new(p.RNG, p.ADC1.reborrow());
        let trng = Trng::try_new().unwrap();
        identity_seed(&mut flash, &trng)
    };
    // After the TRNG is done with ADC1.
    let mut battery = battery::Battery::new(p.ADC1, p.GPIO1, p.GPIO37);

    let cfg_buf = CONFIG_BUF.init([0xFF; fw::config::MAX_LEN]);
    let cfg_read = ReadNorFlash::read(&mut flash, layout::CONFIG, cfg_buf);
    if cfg_read.is_err() || flash.capacity() == 0 {
        log!("flash unusable: capacity {} config read {:?}", flash.capacity(), cfg_read);
    }
    let cfg_buf: &'static [u8] = cfg_buf;
    let config = fw::config::Config::parse(cfg_buf);
    let owner = config.as_ref().and_then(|c| c.owner());
    let owner_x = owner.and_then(|o| PublicKey(o).x25519());
    let name = config.as_ref().and_then(|c| c.get_str(fw::config::NAME)).unwrap_or("heltec");

    // SX1262 on SPI2.
    let preset = config.as_ref().and_then(|c| c.get(fw::config::LORA_PRESET)).and_then(|v| v.first().copied()).unwrap_or(0);
    let (lora_cfg, lora_bps) = lora::preset(preset);
    let spi = Spi::new(p.SPI2, SpiConfig::default().with_frequency(Rate::from_mhz(8)).with_mode(SpiMode::_0))
        .unwrap()
        .with_sck(p.GPIO9)
        .with_mosi(p.GPIO10)
        .with_miso(p.GPIO11);
    let board = lora::Board {
        spi,
        nss: Output::new(p.GPIO8, Level::High, OutputConfig::default()),
        busy: Input::new(p.GPIO13, InputConfig::default()),
        reset: Output::new(p.GPIO12, Level::High, OutputConfig::default()),
    };
    let mac = esp_hal::efuse::base_mac_address();
    let mac = mac.as_bytes();
    let link_id = u16::from_le_bytes([mac[5], mac[4]]).min(lora::BROADCAST - 1);
    let mut radio = Lora::new(board, Input::new(p.GPIO14, InputConfig::default()), &lora_cfg, link_id);

    // Heap for the radio drivers (Wi-Fi, BLE).
    // In the RAM the bootloader used (free once we run), not taken from the stack.
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 64 * 1024);
    // And the half of the data cache we don't use (.cargo/config.toml): BLE's controller.
    esp_alloc::heap_allocator!(#[esp_hal::ram(unstable(dcache_reclaimed))] size: 32 * 1024);
    let ssid = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_SSID));
    let wifi_pass = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_PASSWORD)).unwrap_or("");
    let wifi_peer = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_PEER)).and_then(parse_endpoint);
    let mut wifi: Option<Wifi> = if cfg!(feature = "link-wifi") {
        ssid.and_then(|ssid| {
            let seed = u64::from_le_bytes(seed[..8].try_into().unwrap()) ^ u64::from(HwRng::new().random());
            Wifi::start(&spawner, p.WIFI, ssid, wifi_pass, seed, wifi_peer)
        })
    } else {
        None
    };
    // Bluetooth LE (shares the radio with Wi-Fi: esp-radio's coexistence).
    let ble_on = cfg!(feature = "link-ble") && ble::task(p.BT, name).map(|t| spawner.spawn(t)).is_ok();

    let mut ncfg = NodeConfig::new();
    // The identity survives a reboot, so its announces must outnumber the previous boot.
    if let Some(epoch) = hv3_common::counter::reserve(&mut boot::FlashPort(&mut flash)) {
        ncfg.announce_epoch = epoch;
    } else {
        log!("boot counter unavailable, routes may stay stale until expiry");
    }
    ncfg.max_packet_size = MAX_PACKET;
    ncfg.link_id_len = 4;
    // An updater has one job: accept signed firmware/config updates. It does not relay traffic or
    // advertise the application's `kin.node` service.
    ncfg.relay = !cfg!(feature = "updater");
    ncfg.relay_sessions = true;
    let node = make_node(&seed, ncfg);
    let stack_after_node = stack::untouched();
    let bps = u64::from(UART_BAUD) * 8 / 10;
    let mut ip = IfaceParams::DEFAULT;
    ip.cost = 1 + 100_000_000 / bps;
    ip.rate = rate::encode_floor(bps);
    ip.shared = false;
    ip.relay_share = 100;
    let _ = node.set_interface(SERIAL_IFACE, ip);
    if cfg!(feature = "link-lora") && radio.ok {
        // Half duplex, shared by every board in range, at most 255 bytes a packet.
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / u64::from(lora_bps);
        ip.rate = rate::encode_floor(u64::from(lora_bps));
        ip.shared = true;
        ip.mtu = lora::MTU as u16;
        let _ = node.set_interface(LORA_IFACE, ip);
    }
    if ble_on {
        // One peer, point to point; LE 1M PHY with credits: count on 200 kbit/s.
        let bps = 200_000u64;
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / bps;
        ip.rate = rate::encode_floor(bps);
        ip.shared = false;
        ip.mtu = ble::MTU as u16;
        let _ = node.set_interface(BLE_IFACE, ip);
    }
    if wifi.is_some() {
        // A LAN: shared, fast, but not unlimited (2.4 GHz, one antenna): count on 5 Mbit/s.
        let bps = 5_000_000u64;
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / bps;
        ip.rate = rate::encode_floor(bps);
        ip.shared = true;
        let _ = node.set_interface(WIFI_IFACE, ip);
    }
    let node_dest = if cfg!(feature = "updater") {
        None
    } else {
        Some(node.add_destination("kin.node").unwrap())
    };
    let fw_dest = node.add_destination(fw::SERVICE).unwrap();
    let node_addr = node_dest.and_then(|dest| node.destination_address(dest));
    let fw_addr = node.destination_address(fw_dest).unwrap();

    // Screen.
    let mut screen = Screen::new();
    screen.name.push(name);
    let running = info.slot;
    screen.slot = match running {
        Some(Slot::A) => "A",
        Some(Slot::B) => "B",
        Some(Slot::Recovery) => "REC",
        None => "-",
    };
    set_status(&mut screen.boot, &info, &st);
    {
        // Fixed texts: link settings.
        let mut l = Line::new();
        l.push(Num::dec(UART_BAUD / 1000).as_str()).push(".").push(Num::dec(UART_BAUD / 100 % 10).as_str()).push(" kbaud");
        screen.ifaces[ui::USB].speed = l;
        screen.ifaces[ui::LORA].speed.push(match preset {
            1 => "SF10 500kHz",
            2 => "SF5 500kHz",
            _ => "SF7 500kHz",
        });
    }
    {
        let slot_version = running.map(|s| st.slot_info(s).version).filter(|v| *v != 0);
        let mut l = Line::new();
        l.push("boot ").push(screen.slot).push(" v").push(Num::dec(slot_version.unwrap_or(BUILD_VERSION)).as_str());
        screen.print(l.as_str());
        if info.crashes > 0 {
            let mut l = Line::new();
            l.push("crashes before: ").push(Num::dec(info.crashes).as_str());
            screen.print(l.as_str());
        }
        if owner.is_none() {
            screen.print("no owner key!");
        }
    }
    screen.draw(&mut oled);

    if let Some(addr) = node_addr {
        log!(
            "kin.node {} kin.fw {} slot {:?} why {:?} crashes {} reset {} owner {}",
            Hex(&addr.0), Hex(&fw_addr.0), info.slot, info.why, info.crashes, info.reset_reason,
            if owner.is_some() { "set" } else { "none" }
        );
    } else {
        log!(
            "updater kin.fw {} slot {:?} why {:?} crashes {} reset {} owner {}",
            Hex(&fw_addr.0), info.slot, info.why, info.crashes, info.reset_reason,
            if owner.is_some() { "set" } else { "none" }
        );
    }
    if let Some(p) = last_panic {
        log!("last run panicked: {p}");
        screen.print("last run crashed");
    }
    if cfg!(feature = "link-lora") {
        log!("lora {} link {:04x} preset {preset}", if radio.ok { "up" } else { "DOWN" }, radio.id());
    } else {
        log!("lora disabled by build features");
    }
    if !cfg!(feature = "link-wifi") {
        log!("wifi disabled by build features");
    } else {
        match (ssid, wifi.is_some()) {
            (None, _) => log!("wifi off (no wifi-ssid in the config)"),
            (Some(n), true) => log!("wifi joining {n}"),
            (Some(n), false) => log!("wifi FAILED to start (network {n})"),
        }
    }
    {
        log!("stack: {} KiB, {} B never used after making the node", stack::size() / 1024, stack_after_node);
        // Making the node (built on the stack, then moved into its static) is the boot's peak;
        // paint again so `rtr fw info` also shows the peak since then.
        stack::paint();
        if cfg!(feature = "link-ble") {
            log!("ble {} as \"kin {name}\", psm {:#x}", if ble_on { "advertising" } else { "FAILED" }, ble::PSM);
        } else {
            log!("ble disabled by build features");
        }
    }

    let mut deframer = Deframer::<MAX_FRAME>::new();
    let mut frame = [0u8; MAX_FRAME];
    let mut pkt = [0u8; MAX_PACKET];
    let mut out = [0u8; MAX_PACKET + 8];
    let mut rx = [0u8; 256];
    let mut wbuf = [0u8; wifi::MTU];
    let mut dbuf = [0u8; 64];
    let start = Now::now();
    let mut next_announce = start;
    let mut next_screen = start;
    let mut usb_seen: Option<Now> = None;
    let mut wifi_ip: Option<[u8; 4]> = None;
    let mut confirmed = false;
    let mut healthy = false;
    let mut reboot_at: Option<Now> = None;
    let mut reboot_recovery = false;
    let mut transfer: Option<Transfer> = None;
    let mut resume: Option<update::Resume> = None;
    let mut bad_frames = 0u32;
    let mut sessions = 0u32;

    loop {
        embassy_futures::yield_now().await;
        rtc.rwdt.feed();
        let t = Now::now();

        if matches!(TEST_PANIC, Some(v) if v.as_bytes() == b"late") && t - start >= CONFIRM_AFTER + Duration::from_secs(5) {
            panic!("KIN_TEST_PANIC=late build");
        }
        if !healthy && t - start >= HEALTHY_AFTER {
            healthy = true;
            boot::mark_healthy();
        }
        if !confirmed && t - start >= CONFIRM_AFTER {
            confirmed = true;
            if boot::confirm(&mut flash, &mut st, &info) {
                log!("trial image confirmed");
            }
            set_status(&mut screen.boot, &info, &st);
            screen.print("image confirmed");
        }
        if let Some(at) = reboot_at
            && t >= at
        {
            if reboot_recovery {
                boot::reboot_to_recovery(&mut flash, &mut st, &info);
            }
            boot::reboot();
        }
        if t >= next_announce {
            if let Some(dest) = node_dest {
                let _ = node.announce(now(), dest, name.as_bytes());
            }
            let _ = node.announce(now(), fw_dest, name.as_bytes());
            // Jitter, so boards started together do not announce on top of each other on LoRa.
            next_announce = t + ANNOUNCE_EVERY + Duration::from_millis(u64::from(HwRng::new().random() % 5000));
        }
        if t >= next_screen {
            screen.uptime_s = (t - start).as_secs() as u32;
            if screen.battery.is_none() || screen.uptime_s.is_multiple_of(10) {
                let mv = battery.read();
                screen.battery = Some(battery::percent(mv));
            }
            fill_screen(&mut screen, &radio, wifi.as_ref(), ssid, ble_on, usb_seen.map(|u| t - u));
            screen.draw(&mut oled);
            next_screen = t + SCREEN_EVERY;
        }

        // Update work that must not block the link for long: one erase block or one flash page.
        if let Some(tr) = transfer.as_mut() {
            step_transfer(node, &mut flash, tr, &mut screen);
            // Then take whatever stream data fits.
            match read_transfer(node, &mut flash, tr, &mut st, &info, config.as_ref(), resume, &mut screen) {
                Some(Ok(())) => {
                    log!("update installed, rebooting");
                    screen.print("update installed");
                    screen.print("rebooting...");
                    screen.progress = None;
                    reboot_at = Some(Now::now() + Duration::from_millis(1500));
                    resume = None;
                }
                Some(Err(why)) => {
                    log!("update failed: {}", why.text());
                    screen.print("update failed:");
                    screen.print(why.text());
                    screen.progress = None;
                }
                None => {}
            }
        }

        while let Some(tx) = node.poll_transmit(now(), &mut pkt) {
            emit(tx, &pkt[..tx.len], &mut frame, &mut radio, wifi.as_ref(), &mut screen);
        }
        // The radio: received packets in, queued ones out.
        let mut rbuf = [0u8; lora::MTU];
        while cfg!(feature = "link-lora") && let Some((from, len)) = radio.poll(Now::now(), &mut rbuf) {
            pkt[..len].copy_from_slice(&rbuf[..len]);
            match node.relay_packet(now(), LORA_IFACE, from, &pkt[..len], &mut out) {
                Relayed::No => node.handle_packet(now(), LORA_IFACE, from, &mut pkt[..len]),
                Relayed::Send(t) => emit(t, &out[..t.len], &mut frame, &mut radio, wifi.as_ref(), &mut screen),
                Relayed::Dropped | Relayed::Queued => {}
            }
        }
        if let Some(w) = wifi.as_mut() {
            w.poll(Now::now(), HwRng::new().random());
            let ip = w.address().map(|a| a.octets());
            if ip != wifi_ip {
                match ip {
                    Some([a, b, c, d]) => {
                        log!("wifi up {a}.{b}.{c}.{d}");
                        screen.print("WiFi joined");
                    }
                    None => {
                        log!("wifi down");
                        screen.print("WiFi lost");
                    }
                }
            }
            wifi_ip = ip;
        }
        // Log lines between frames.
        let mut lb = [0u8; 64];
        while let Ok(n) = LOG.try_read(&mut lb) {
            uart_write(&lb[..n]);
        }

        while let Some(e) = node.poll_event() {
            match e {
                Event::SessionUp(id) => {
                    sessions += 1;
                    if let Some(i) = node.session_info(id)
                        && !i.initiator
                    {
                        let mut l = Line::new();
                        l.push("session via ").push(iface_name(i.iface));
                        screen.print(l.as_str());
                    }
                }
                Event::SessionClosed(id, why) => {
                    sessions = sessions.saturating_sub(1);
                    log!("session {id:?} closed: {why:?}");
                    if transfer.as_ref().is_some_and(|t| t.sid == id) {
                        if let Some(Transfer { phase: Phase::Data(u), .. }) = transfer.take() {
                            resume = Some(u.resume_point());
                            screen.print("update paused");
                            screen.progress = None;
                        }
                        transfer = None;
                    }
                }
                Event::StreamOpened(sid, stream) => {
                    let Some(i) = node.session_info(sid).filter(|i| !i.initiator) else { continue };
                    if i.address != fw_addr {
                        // Nothing takes streams on kin.node: say so rather than leave the sender waiting.
                        refuse(node, sid, stream, Refusal::NotUpdateService);
                        continue;
                    }
                    if transfer.is_some() {
                        refuse(node, sid, stream, Refusal::Busy);
                    } else {
                        transfer = Some(Transfer { sid, stream, phase: Phase::Manifest([0; fw::MAX_MANIFEST_LEN], 0) });
                    }
                }
                // Read in the main loop (below): the update buffer may be full when this comes,
                // and no new event would follow once the sender's window is used up.
                Event::StreamReadable(_) => {}
                Event::Datagram(id) => {
                    let mut d = [0u8; 256];
                    while let Some(n) = node.recv_datagram(id, &mut d) {
                        let from_owner = owner_x.is_some()
                            && node.session_info(id).and_then(|i| i.peer_static) == owner_x;
                        match d[..n] {
                            [b'P', ..] if n == 9 => {
                                d[0] = b'Q';
                                let _ = node.send_datagram(id, &d[..9]);
                                let seq = u64::from_le_bytes(d[1..9].try_into().unwrap_or([0; 8]));
                                let via = node.session_info(id).map_or("?", |i| iface_name(i.iface));
                                screen.ping(seq, via, Now::now().as_millis());
                            }
                            [b'M', ref text @ ..] => {
                                let text = core::str::from_utf8(text).unwrap_or("<binary>");
                                log!("msg: {text}");
                                let mut l = Line::new();
                                l.push("msg: ").push(text);
                                screen.print(l.as_str());
                                let _ = node.send_datagram(id, b"A");
                            }
                            [proto::INFO] => {
                                let mut l = LogLine { buf: [0; 400], len: 0 };
                                l.buf[0] = proto::INFO_REPLY;
                                l.len = 1;
                                let _ = write_info(&mut l, name, &info, &st, BUILD_VERSION, start);
                                // Right after the first line: a reply too large for the path (LoRa) loses
                                // its last lines, and this one matters most there.
                                if radio.ok {
                                    let r = radio.stats;
                                    let _ = write!(
                                        l,
                                        "\nlora preset {preset}: rx {} tx {} crc errors {} busy {} dropped {} last rssi {} snr {}",
                                        r.rx, r.tx, r.crc_errors, r.busy, r.dropped, r.rssi, f32::from(r.snr_q) / 4.0
                                    );
                                }
                                if let Some(p) = last_panic {
                                    let _ = write!(l, "\nlast panic: {p}");
                                }
                                let _ = write!(
                                    l,
                                    "\nstack {} KiB, never used {} B since boot ({} B while making the node)",
                                    stack::size() / 1024,
                                    stack::untouched(),
                                    stack_after_node
                                );
                                let (len, us) = (MANIFEST_LEN_SEEN.load(Ordering::Relaxed), MANIFEST_US.load(Ordering::Relaxed));
                                if len > 0 {
                                    let _ = write!(l, "\nlast manifest: {len} bytes, checked in {us} us");
                                }
                                {
                                    let mv = battery.mv();
                                    let _ = write!(l, "\nbattery {}.{:02} V {}%", mv / 1000, mv / 10 % 100, battery::percent(mv));
                                }
                                {
                                    use core::sync::atomic::Ordering::Relaxed;
                                    let _ = write!(l, "\nble ");
                                    if let Some([a, b, c, d, e, f]) = ble::address() {
                                        let _ = write!(l, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x} psm {:#x} ", ble::PSM);
                                    }
                                    let _ = write!(
                                        l,
                                        "{}: rx {} tx {} dropped {}",
                                        if ble::CONNECTED.load(Relaxed) { "connected" } else { "advertising" },
                                        ble::RX_COUNT.load(Relaxed),
                                        ble::TX_COUNT.load(Relaxed),
                                        ble::DROPPED.load(Relaxed)
                                    );
                                    let _ = write!(
                                        l,
                                        " interval {} us tune {:#x} last end {}",
                                        ble::INTERVAL_US.load(Relaxed),
                                        ble::TUNE.load(Relaxed),
                                        ble::LAST_END.load(Relaxed)
                                    );
                                    ble::last_error(|e| {
                                        if !e.is_empty() {
                                            let _ = write!(l, " ({e})");
                                        }
                                    });
                                }
                                match wifi.as_ref() {
                                    Some(w) => match w.address() {
                                        Some(a) => {
                                            let peers = w.peers.iter().flatten().count();
                                            let _ = write!(l, "\nwifi {a} port {} peers {peers}", wifi::PORT);
                                        }
                                        None => {
                                            let _ = write!(l, "\nwifi joining {}", ssid.unwrap_or(""));
                                        }
                                    },
                                    None if ssid.is_some() => {
                                        let _ = write!(l, "\nwifi failed to start");
                                    }
                                    None => {}
                                }
                                // One datagram must fit the session's path (251 bytes over LoRa): drop
                                // whole lines from the end until it does.
                                let mut n = l.len;
                                while let Err(kin_net::node::Error::Datagram(DatagramError::TooLarge)) =
                                    node.send_datagram(id, &l.buf[..n])
                                {
                                    match l.buf[..n].iter().rposition(|&b| b == b'\n') {
                                        Some(cut) => n = cut,
                                        None => break,
                                    }
                                }
                            }
                            [proto::SCREEN, page] if page < proto::SCREEN_PAGES => {
                                let mut r = [0u8; 130];
                                r[0] = proto::SCREEN_REPLY;
                                r[1] = page;
                                let p = usize::from(page) * 128;
                                r[2..].copy_from_slice(&screen.framebuffer()[p..p + 128]);
                                let _ = node.send_datagram(id, &r);
                            }
                            [c @ (proto::REBOOT | proto::RECOVERY)] => {
                                if from_owner {
                                    let _ = node.send_datagram(id, &[proto::REBOOT_ACK]);
                                    reboot_recovery = c == proto::RECOVERY;
                                    reboot_at = Some(Now::now() + Duration::from_millis(500));
                                    screen.print(if reboot_recovery { "rebooting to recovery" } else { "rebooting..." });
                                } else {
                                    let _ = node.send_datagram(id, &[proto::NOT_OWNER]);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Event::AnnounceHeard { address, .. } => log!("heard {}", Hex(&address.0)),
                _ => {}
            }
        }

        // Wait for bytes, the node's timer, the next announce or screen refresh.
        let mut wake = node
            .poll_timeout()
            .map_or(next_announce, |t| Now::from_micros(t.0))
            .min(next_announce)
            .min(next_screen);
        if transfer.as_ref().is_some_and(|t| matches!(t.phase, Phase::Erasing(..) | Phase::Data(_))) {
            wake = Now::now(); // flash work pending: come straight back
        }
        if radio.pending() {
            wake = wake.min(Now::now() + Duration::from_millis(2));
        }
        let wifi_rx = async {
            match wifi.as_ref() {
                Some(w) => match select(w.sock.recv_from(&mut wbuf), w.disc.recv_from(&mut dbuf)).await {
                    Either::First(Ok((n, m))) => Some((false, n, m.endpoint)),
                    Either::Second(Ok((n, m))) => Some((true, n, m.endpoint)),
                    _ => None,
                },
                None => core::future::pending().await,
            }
        };
        let n = match select4(RX.read(&mut rx), Timer::at(wake), radio.dio1.wait_for_high(), select(wifi_rx, ble::RX.receive())).await {
            Either4::First(n) => n,
            Either4::Second(()) => {
                node.handle_timeout(now());
                continue;
            }
            Either4::Third(()) => continue,
            Either4::Fourth(Either::Second(p)) => {
                let len = usize::from(p.len);
                pkt[..len].copy_from_slice(&p.data[..len]);
                match node.relay_packet(now(), BLE_IFACE, 0, &pkt[..len], &mut out) {
                    Relayed::No => node.handle_packet(now(), BLE_IFACE, 0, &mut pkt[..len]),
                    Relayed::Send(t) => emit(t, &out[..t.len], &mut frame, &mut radio, wifi.as_ref(), &mut screen),
                    Relayed::Dropped | Relayed::Queued => {}
                }
                continue;
            }
            Either4::Fourth(Either::First(got)) => {
                let (Some(w), Some((beacon, n, from))) = (wifi.as_mut(), got) else { continue };
                if beacon {
                    w.heard_beacon(&dbuf[..n], from, Now::now());
                } else if n <= pkt.len() {
                    let peer = w.peer(from, Now::now());
                    pkt[..n].copy_from_slice(&wbuf[..n]);
                    screen.ifaces[ui::WIFI].rx_bytes = screen.ifaces[ui::WIFI].rx_bytes.wrapping_add(n as u32);
                    match node.relay_packet(now(), WIFI_IFACE, peer, &pkt[..n], &mut out) {
                        Relayed::No => node.handle_packet(now(), WIFI_IFACE, peer, &mut pkt[..n]),
                        Relayed::Send(t) => emit(t, &out[..t.len], &mut frame, &mut radio, wifi.as_ref(), &mut screen),
                        Relayed::Dropped | Relayed::Queued => {}
                    }
                }
                continue;
            }
        };
        for &b in &rx[..n] {
            match deframer.push(b) {
                Some(serial::Event::Packet(p)) => {
                    led.toggle();
                    screen.ifaces[ui::USB].rx_bytes = screen.ifaces[ui::USB].rx_bytes.wrapping_add(p.len() as u32);
                    usb_seen = Some(Now::now());
                    let len = p.len();
                    pkt[..len].copy_from_slice(p);
                    match node.relay_packet(now(), SERIAL_IFACE, 0, &pkt[..len], &mut out) {
                        Relayed::No => node.handle_packet(now(), SERIAL_IFACE, 0, &mut pkt[..len]),
                        Relayed::Send(t) => emit(t, &out[..t.len], &mut frame, &mut radio, wifi.as_ref(), &mut screen),
                        Relayed::Dropped | Relayed::Queued => {}
                    }
                }
                Some(serial::Event::Dropped(_)) => bad_frames = bad_frames.wrapping_add(1),
                None => {}
            }
        }
    }
}

/// Sends a packet where the node says: the serial link, the radio, or both. Serial has one peer
/// (0, the PC), so `Iface { except: Some(0) }` there (pass it on, but not back) sends nothing. On
/// LoRa each board in range is a peer (its link ID): unicasts go to that board, the rest to all
/// (the radio can't leave one out; the excluded board drops what it already has).
fn emit(t: Transmit, data: &[u8], frame: &mut [u8; MAX_FRAME], radio: &mut Lora, wifi: Option<&Wifi>, screen: &mut Screen) {
    if let Some(w) = wifi {
        match t.dest {
            Dest::Broadcast => w.send_all(None, data),
            Dest::Unicast(peer) if t.iface == WIFI_IFACE => w.send(peer, data),
            Dest::Iface { except } if t.iface == WIFI_IFACE => w.send_all(except, data),
            _ => {}
        }
    }
    let serial = match t.dest {
        Dest::Broadcast => true,
        Dest::Unicast(_) | Dest::Iface { except: None } => t.iface == SERIAL_IFACE,
        Dest::Iface { except: Some(_) } => false,
    };
    if serial && let Some(n) = serial::encode(data, frame) {
        uart_write(&frame[..n]);
        screen.ifaces[ui::USB].tx_bytes = screen.ifaces[ui::USB].tx_bytes.wrapping_add(data.len() as u32);
    }
    let ble = match t.dest {
        Dest::Broadcast => true,
        Dest::Unicast(_) | Dest::Iface { except: None } => t.iface == BLE_IFACE,
        Dest::Iface { except: Some(_) } => false,
    };
    if ble {
        ble::send(data);
    }
    if radio.ok {
        match t.dest {
            Dest::Broadcast => radio.send(lora::BROADCAST, data),
            Dest::Unicast(peer) if t.iface == LORA_IFACE => radio.send(peer, data),
            Dest::Iface { .. } if t.iface == LORA_IFACE => radio.send(lora::BROADCAST, data),
            _ => true,
        };
    }
}

/// "a.b.c.d:port" (the config's wifi-peer; no DNS on the board).
fn parse_endpoint(s: &str) -> Option<embassy_net::IpEndpoint> {
    let (ip, port) = s.rsplit_once(':')?;
    let ip: core::net::Ipv4Addr = ip.parse().ok()?;
    Some(embassy_net::IpEndpoint::new(embassy_net::IpAddress::Ipv4(ip), port.parse().ok()?))
}


/// Interface name for the console.
fn iface_name(i: u8) -> &'static str {
    match i {
        SERIAL_IFACE => "USB",
        LORA_IFACE => "LoRa",
        WIFI_IFACE => "WiFi",
        BLE_IFACE => "BLE",
        _ => "?",
    }
}

/// Refreshes the interface lines (once a second, before drawing). `usb_age`: time since the
/// last frame from the PC.
fn fill_screen(s: &mut Screen, radio: &Lora, wifi: Option<&Wifi>, ssid: Option<&str>, ble_on: bool, usb_age: Option<Duration>) {
    use core::sync::atomic::Ordering::Relaxed;

    let u = &mut s.ifaces[ui::USB];
    u.status = Line::new();
    match usb_age {
        Some(a) if a < Duration::from_secs(30) => {
            u.link = Link::Up;
            u.status.push("PC linked");
        }
        _ => {
            u.link = Link::Waiting;
            u.status.push("no PC");
        }
    }

    let w = &mut s.ifaces[ui::WIFI];
    w.status = Line::new();
    w.speed = Line::new();
    w.tx_bytes = wifi::TX_BYTES.load(Relaxed);
    match (wifi, ssid) {
        (None, None) => {
            w.link = Link::Off;
            w.status.push("no network");
        }
        (None, Some(_)) => {
            w.link = Link::Off;
            w.status.push("failed to start");
        }
        (Some(wf), _) if wf.address().is_some() => {
            w.link = Link::Up;
            let peers = wf.peers.iter().flatten().count() as u32;
            w.status.push(ssid.unwrap_or("")).push(" ").push(Num::dec(peers).as_str()).push(if peers == 1 { " peer" } else { " peers" });
            let ch = wifi::CHANNEL.load(Relaxed);
            if ch != 0 {
                w.speed.push("2.4GHz ch ").push(Num::dec(ch).as_str());
            }
        }
        (Some(_), _) => {
            w.link = Link::Waiting;
            w.status.push("joining ").push(ssid.unwrap_or(""));
        }
    }
    let r = wifi::RSSI.load(Relaxed) as i32;
    w.rssi = (w.link == Link::Up && r != 0).then_some(r as i16);

    let b = &mut s.ifaces[ui::BLE];
    b.status = Line::new();
    b.speed = Line::new();
    b.rx_bytes = ble::RX_BYTES.load(Relaxed);
    b.tx_bytes = ble::TX_BYTES.load(Relaxed);
    if !ble_on {
        b.link = Link::Off;
        b.status.push("failed to start");
    } else if ble::CONNECTED.load(Relaxed) {
        b.link = Link::Up;
        b.status.push("PC connected");
        let us = ble::INTERVAL_US.load(Relaxed);
        b.speed
            .push(Num::dec(ble::PHY_M.load(Relaxed)).as_str())
            .push("M ")
            .push(Num::dec(us / 1000).as_str())
            .push(".")
            .push(Num::dec(us / 100 % 10).as_str())
            .push("ms");
    } else {
        b.link = Link::Waiting;
        b.status.push("advertising");
    }
    let r = ble::RSSI.load(Relaxed) as i32;
    b.rssi = (b.link == Link::Up && r != 0).then_some(r as i16);

    let l = &mut s.ifaces[ui::LORA];
    l.status = Line::new();
    l.signal_note = Line::new();
    if radio.ok {
        let st = radio.stats;
        l.link = Link::Up;
        l.status.push(if radio.sending() { "sending" } else { "listening" });
        if st.crc_errors > 0 {
            l.status.push(" err ").push(Num::dec(st.crc_errors).as_str());
        }
        l.rx_bytes = st.rx_bytes;
        l.tx_bytes = st.tx_bytes;
        if st.rx > 0 {
            l.rssi = Some(st.rssi);
            let q = u32::from(st.snr_q.unsigned_abs());
            l.signal_note.push(if st.snr_q < 0 { "snr -" } else { "snr " });
            l.signal_note.push(Num::dec(q / 4).as_str());
        }
    } else {
        l.link = Link::Off;
        l.status.push("no radio");
    }
}

fn set_status(l: &mut Line, info: &BootInfo, st: &BootState) {
    let mut s = Line::new();
    match (info.slot, info.why) {
        (None, _) => s.push("no kinboot"),
        (Some(slot), Some(Why::Trial(n))) if st.slot_state(slot) == SlotState::Pending => {
            s.push("TRIAL ").push(hv3_common::display::Num::dec(n).as_str()).push("/3")
        }
        (Some(Slot::Recovery), Some(w)) => s.push(w.label()),
        (Some(_), Some(Why::Rollback)) => s.push("ROLLBACK"),
        // All is well: the title shows the uptime.
        (Some(_), _) => &mut s,
    };
    *l = s;
}

fn write_info<const N: usize>(
    l: &mut LogLine<N>,
    name: &str,
    info: &BootInfo,
    st: &BootState,
    build: u32,
    start: Now,
) -> core::fmt::Result {
    let slot = info.slot.map_or("?", |s| s.name());
    let ver = info.slot.map_or(0, |s| st.slot_info(s).version);
    write!(
        l,
        "{} {name} slot {slot} v{} build {build} {:?} rec v{} min v{} up {}s crashes {} reset {}",
        update::BOARD,
        ver,
        info.why.unwrap_or(Why::NoState),
        st.slot_info(Slot::Recovery).version,
        st.rec.map_or(0, |r| r.min_version),
        start.elapsed().as_secs(),
        info.crashes,
        info.reset_reason
    )
}

fn refuse(node: &mut McuNode, sid: SessionId, stream: u64, why: Refusal) {
    let mut msg = [0u8; 64];
    msg[0] = proto::ERROR;
    msg[1] = why as u8;
    let t = why.text().as_bytes();
    let n = t.len().min(62);
    msg[2..2 + n].copy_from_slice(&t[..n]);
    let _ = node.stream_write(sid, stream, &msg[..2 + n]);
    let _ = node.stream_finish(sid, stream);
}

/// Reads what the stream has. Returns Some(result) when the update ends.
#[allow(clippy::too_many_arguments)]
fn read_transfer(
    node: &mut McuNode,
    flash: &mut Flash,
    tr: &mut Transfer,
    st: &mut BootState,
    info: &BootInfo,
    config: Option<&fw::config::Config<'_>>,
    resume: Option<update::Resume>,
    screen: &mut Screen,
) -> Option<Result<(), Refusal>> {
    let mut buf = [0u8; 512];
    loop {
        // Only take data we can buffer: the stream's flow control holds the sender back.
        let want = match &tr.phase {
            Phase::Manifest(m, n) => match manifest_need(m, *n) {
                // A hybrid manifest is longer than `buf`: it comes in several reads.
                Some(need) => (need - n).min(buf.len()),
                None => {
                    refuse(node, tr.sid, tr.stream, Refusal::BadManifest);
                    tr.phase = Phase::Closed;
                    return Some(Err(Refusal::BadManifest));
                }
            },
            Phase::Data(u) => u.room().min(buf.len()),
            Phase::Erasing(..) => return None,
            Phase::Closed => buf.len(),
        };
        if want == 0 {
            return None;
        }
        let r = match node.stream_read(tr.sid, tr.stream, &mut buf[..want]) {
            Ok(r) => r,
            Err(_) => return None,
        };
        let data = &buf[..r.len];
        match &mut tr.phase {
            Phase::Manifest(m, n) => {
                m[*n..*n + data.len()].copy_from_slice(data);
                *n += data.len();
                if manifest_need(m, *n) == Some(*n) {
                    let t0 = Now::now();
                    let res = Manifest::decode(&m[..*n]);
                    let us = t0.elapsed().as_micros();
                    MANIFEST_LEN_SEEN.store(*n as u32, Ordering::Relaxed);
                    MANIFEST_US.store(us as u32, Ordering::Relaxed);
                    log!("manifest ({} bytes) checked in {} us", *n, us);
                    let res = res
                        .map_err(|_| Refusal::BadManifest)
                        .and_then(|m| update::begin(m, config, st, info, resume));
                    match res {
                        Ok((u, offset)) => {
                            log!("update v{} {} bytes to {:?}, from {}", u.manifest.version, u.total(), u.dest, offset);
                            screen.print("update: erasing");
                            screen.progress = Some((offset, u.total()));
                            let end = u.region_end();
                            let first = offset - offset % layout::SECTOR;
                            let first = if offset % layout::SECTOR != 0 { first + layout::SECTOR } else { first };
                            tr.phase = Phase::Erasing(u, first, end);
                        }
                        Err(why) => {
                            refuse(node, tr.sid, tr.stream, why);
                            tr.phase = Phase::Closed;
                            return Some(Err(why));
                        }
                    }
                }
            }
            Phase::Data(u) => {
                u.accept(data);
                screen.progress = Some((u.received, u.total()));
                if r.fin {
                    // Everything sent: flush and verify in one go (a few hundred ms).
                    let Phase::Data(u) = core::mem::replace(&mut tr.phase, Phase::Closed) else { unreachable!() };
                    let res = u.flush(flash).and_then(|u| u.finish(flash, st, info));
                    match res {
                        Ok(()) => {
                            let _ = node.stream_write(tr.sid, tr.stream, &[proto::DONE]);
                        }
                        Err(why) => refuse(node, tr.sid, tr.stream, why),
                    }
                    let _ = node.stream_finish(tr.sid, tr.stream);
                    return Some(res);
                }
            }
            Phase::Erasing(..) | Phase::Closed => {}
        }
        if r.len == 0 || r.fin {
            return None;
        }
    }
}

/// How many bytes the manifest being received has in all, as far as its first `n` bytes tell
/// (format 1: 160; hybrid: its LMS key says), or None if it isn't one.
fn manifest_need(m: &[u8], n: usize) -> Option<usize> {
    let probe = if n < 5 {
        5
    } else if m[4] == fw::FORMAT_HYBRID {
        fw::HEAD_LEN
    } else {
        fw::MANIFEST_LEN
    };
    if n < probe {
        return Some(probe);
    }
    fw::manifest_len(&m[..n])
}

/// One slice of flash work per main-loop pass.
fn step_transfer(node: &mut McuNode, flash: &mut Flash, tr: &mut Transfer, screen: &mut Screen) {
    match &mut tr.phase {
        Phase::Erasing(u, next, end) => {
            if *next < *end {
                let at = u.region_offset() + *next;
                let step = if at % 0x1_0000 == 0 && *end - *next >= 0x1_0000 { 0x1_0000 } else { layout::SECTOR };
                if NorFlash::erase(flash, at, at + step).is_err() {
                    refuse(node, tr.sid, tr.stream, Refusal::Flash);
                    tr.phase = Phase::Closed;
                    return;
                }
                *next += step;
                screen.progress = Some((*next, *end));
                return;
            }
            let Phase::Erasing(u, _, _) = core::mem::replace(&mut tr.phase, Phase::Closed) else { unreachable!() };
            let mut ok = [0u8; 5];
            ok[0] = proto::ACCEPT;
            ok[1..5].copy_from_slice(&u.received.to_le_bytes());
            let _ = node.stream_write(tr.sid, tr.stream, &ok);
            screen.print("update: receiving");
            screen.progress = Some((u.received, u.total()));
            tr.phase = Phase::Data(u);
        }
        Phase::Data(u) => {
            if u.program_page(flash).is_err() {
                refuse(node, tr.sid, tr.stream, Refusal::Flash);
                tr.phase = Phase::Closed;
            }
        }
        _ => {}
    }
}
