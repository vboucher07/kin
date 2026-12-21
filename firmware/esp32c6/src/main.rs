//! Kin node on an ESP32-C6 board, the Seeed XIAO ESP32C6 (H4).
//!
//! - **Link: the chip's own USB** (USB-Serial-JTAG, `/dev/ttyACM*`), Kin serial framing:
//!   `iface c6 serial device=/dev/serial/by-id/usb-Espressif_…-if00 baud=4000000 mtu=512` on the PC
//!   (the baud rate only sets the PC's pacing: it is USB). Board log lines share the wire as lone
//!   frames `\0text\0`, which the PC shows and doesn't count as bad frames.
//! - **Wi-Fi** (when the config names a network): a Kin UDP interface on the LAN, found by the
//!   PC's LAN discovery (wifi.rs, the same as the Heltec node's).
//! - Destination `kin.node`: answers `rtr ping`, prints `rtr msg`, and answers `rtr fw info`
//!   with a status text. It relays between its interfaces (4-byte link IDs, as on every relay).
//! - Destination `kin.graph` (`kin_net::graph::mcu`, graph.md §15): topic `board/temperature`
//!   (the chip's sensor, `board.Temperature`, latest only, 20 a second) and the `kin/time`
//!   service, the board's clock, so a PC can measure how old each value is when it arrives
//!   (`graph_latency` example in kin-std). `kin topic echo <kin.graph address>/board/temperature`.
//! - Identity: a random seed made on first boot from the true RNG, kept at [`IDENTITY`] (outside
//!   the app partition, so reflashing keeps the address). Config (name, Wi-Fi): the same blob as
//!   the Heltec's (`rtr fw config`), written at [`CONFIG`] by `flash.sh … config FILE`.
//! - The RTC watchdog resets a stalled board; a panic is kept in RTC memory across the reset and
//!   reported by the next boot (log and `rtr fw info`).
//!
//! Not yet: bootloader and updates over the network (kinboot is Xtensa/ESP32-S3 only for now),
//! Bluetooth LE, 802.15.4.
#![no_std]
#![no_main]

mod stack;
mod wifi;

use core::fmt::Write as _;

use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::pipe::Pipe;
use embassy_time::{Duration, Instant as Now, Timer, with_timeout};
use embedded_io_async::{Read as _, Write as _};
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Rng as HwRng, Trng, TrngSource};
use esp_hal::rtc_cntl::{Rtc, RwdtStage, RwdtStageAction};
use esp_hal::timer::timg::TimerGroup;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagTx};
use esp_hal::Async;
use esp_storage::FlashStorage;
use kin_net::fw::{self, proto};
use kin_net::graph::catalog::{self, CatalogWriter, Delivery, Reliability, Service, Topic};
use kin_net::graph::mcu::McuGraph;
use kin_net::graph::time as site_time;
use kin_net::identity::Identity;
use kin_net::node::{
    Dest, Event, IfaceParams, InlineFactory, Node, NodeConfig, NodeSlot, Relayed, Transmit,
};
use kin_net::rng::Rng;
use kin_net::stream::DatagramError;
use kin_net::time::Instant;
use kin_net::wire::rate;
use kin_net::wire::serial::{self, Deframer};
use kin_crypto::blake2s::Blake2s;
use static_cell::{ConstStaticCell, StaticCell};

use crate::wifi::Wifi;

esp_bootloader_esp_idf::esp_app_desc!();

const USB_IFACE: u8 = 0;
const WIFI_IFACE: u8 = 1;
/// What USB full-speed CDC delivers through the USB-Serial-JTAG block, roughly.
const USB_BPS: u64 = 4_000_000;
/// 4 sessions, 4 streams x 1 KiB, 16 packets in flight, 2 destinations, 8 heard announces.
/// A graph session uses 2 streams for the peer (control, one call) and 2 for values.
type McuNode = Node<InlineFactory<1024, 4, 16, 8>, DevRng, 1, 4, 2, 8>;
type McuNodeSlot = NodeSlot<InlineFactory<1024, 4, 16, 8>, DevRng, 1, 4, 2, 8>;
/// 1 topic, 4 subscriptions, 4 control streams, 1 call at a time, 512-byte buffers.
type Graph = McuGraph<'static, 1, 4, 4, 1, 512>;
/// `board.Temperature` (`celsius: f32`): its canonical schema and type hash (`kin types check`).
const TEMPERATURE_SCHEMA: &str = "type board.Temperature\n  celsius: f32\n";
const TEMPERATURE_TYPE: [u8; 16] = [
    0x3e, 0xdf, 0xba, 0x79, 0x95, 0x87, 0xa5, 0xdc, 0x19, 0x6c, 0x99, 0x7f, 0xe3, 0xa3, 0x06, 0x4a,
];
const TEMPERATURE_TOPIC: u64 = 0;
const TIME_SERVICE: u64 = 1;
const SAMPLE_EVERY: Duration = Duration::from_millis(50);
const MAX_PACKET: usize = 512;
const MAX_FRAME: usize = serial::max_frame_len(MAX_PACKET);
const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
const WATCHDOG: Duration = Duration::from_secs(8);
/// The main loop wakes at least this often (it feeds the watchdog).
const WAKE_EVERY: Duration = Duration::from_secs(2);
/// A USB write the host doesn't take within this long is dropped (port not open).
const WRITE_TIMEOUT: Duration = Duration::from_millis(50);

/// Flash: identity seed and config blob, in the `rtr` partition (partitions.csv).
const IDENTITY: u32 = 0x3F_0000;
const CONFIG: u32 = 0x3F_1000;
const SECTOR: u32 = 4096;

// ---------------------------------------------------------------------------------------------
// Logging: lines go to a pipe; the main loop writes them out between frames.

static LOG: Pipe<CriticalSectionRawMutex, 2048> = Pipe::new();

struct LogLine<const N: usize = 160> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LogLine<N> {
    fn new() -> Self {
        LogLine { buf: [0; N], len: 0 }
    }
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
        let mut l = LogLine::<160>::new();
        let _ = write!(l, $($t)*);
        // Framed by NUL bytes so the PC's deframer takes the line whole (never mixed into a packet).
        let _ = LOG.try_write(&[0]);
        let _ = LOG.try_write(&l.buf[..l.len]);
        let _ = LOG.try_write(b"\n\0");
    }};
}

struct Hex<'a>(&'a [u8]);
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

// ---------------------------------------------------------------------------------------------
// Panics: kept in RTC fast memory (survives the software reset), reported by the next boot.

const PANIC_MAX: usize = 120;
const PANIC_MAGIC: u32 = 0x5041_4E43; // "PANC"

/// Magic and length.
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut PANIC_HEAD: [u32; 2] = [0; 2];
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut PANIC_TEXT_SAVED: [u8; PANIC_MAX] = [0; PANIC_MAX];

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let mut l = LogLine::<PANIC_MAX>::new();
    if let Some(loc) = info.location() {
        let f = loc.file();
        let f = f.rfind("/src/").map_or(f, |i| &f[i + 5..]);
        let _ = write!(l, "{f}:{}: ", loc.line());
    }
    let _ = write!(l, "{}", info.message());
    // SAFETY: single core, interrupts don't touch it; written once on the way down.
    unsafe {
        core::ptr::copy_nonoverlapping(l.buf.as_ptr(), (&raw mut PANIC_TEXT_SAVED).cast::<u8>(), l.len);
        (&raw mut PANIC_HEAD).write_volatile([PANIC_MAGIC, l.len as u32]);
    }
    esp_hal::system::software_reset()
}

/// The previous run's panic message, if it ended in one; clears the record.
fn take_panic(out: &mut [u8; PANIC_MAX]) -> Option<&str> {
    // SAFETY: read and cleared once at boot, before anything can panic again concurrently.
    let (magic, len) = unsafe {
        let [magic, len] = (&raw const PANIC_HEAD).read_volatile();
        let len = (len as usize).min(PANIC_MAX);
        core::ptr::copy_nonoverlapping((&raw const PANIC_TEXT_SAVED).cast::<u8>(), out.as_mut_ptr(), len);
        (&raw mut PANIC_HEAD).write_volatile([0; 2]);
        (magic, len)
    };
    (magic == PANIC_MAGIC).then(|| core::str::from_utf8(&out[..len]).unwrap_or("<garbled>"))
}

// ---------------------------------------------------------------------------------------------
// Randomness and identity

struct DevRng {
    key: [u8; 32],
    ctr: u64,
}

impl DevRng {
    const EMPTY: Self = DevRng { key: [0; 32], ctr: 0 };
}

impl Rng for DevRng {
    /// BLAKE2s keyed with the identity seed over a counter and the hardware RNG (which is only
    /// truly random while the radio or the TRNG source runs, so it is mixed in, not trusted alone).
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

/// The identity seed at [`IDENTITY`] (magic, seed, BLAKE2s-128 check), made from the TRNG on
/// first boot.
fn identity_seed(flash: &mut FlashStorage, trng: &Trng) -> [u8; 32] {
    let mut b = [0u8; 52];
    let check = |b: &[u8]| {
        let mut h = Blake2s::new(16);
        h.update(&b[..36]);
        let mut c = [0u8; 16];
        h.finalize(&mut c);
        c
    };
    let r = ReadNorFlash::read(flash, IDENTITY, &mut b);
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
    let e = NorFlash::erase(flash, IDENTITY, IDENTITY + SECTOR);
    let w = NorFlash::write(flash, IDENTITY, &b);
    log!("new identity (erase {e:?}, write {w:?})");
    seed
}

fn now() -> Instant {
    Instant(Now::now().as_micros())
}

static NODE: ConstStaticCell<McuNodeSlot> =
    ConstStaticCell::new(NodeSlot::new(DevRng::EMPTY, InlineFactory));

/// Initializes the node in place inside its `.bss` static (never builds the ~70 KiB node on
/// the stack).
#[inline(never)]
fn make_node(seed: &[u8; 32], cfg: NodeConfig) -> &'static mut McuNode {
    NODE.take().init(Identity::from_seed(seed), DevRng { key: *seed, ctr: 0 }, cfg)
}

static CONFIG_BUF: StaticCell<[u8; fw::config::MAX_LEN]> = StaticCell::new();
static GRAPH: StaticCell<Graph> = StaticCell::new();
static CATALOG: StaticCell<[u8; 256]> = StaticCell::new();

/// The board's clock, in nanoseconds since it started: the stamps of its values and what
/// `kin/time` answers.
fn board_ns() -> i64 {
    Now::now().as_micros() as i64 * 1000
}

/// The `kin.graph` catalog: fixed, written once at start.
fn build_catalog() -> &'static [u8] {
    let buf = CATALOG.init([0; 256]);
    let n = {
        let mut w = CatalogWriter::new(&mut buf[..]);
        w.topic(&Topic {
            name: "board/temperature",
            topic_id: TEMPERATURE_TOPIC,
            type_hash: TEMPERATURE_TYPE,
            offer: Delivery {
                reliability: Some(Reliability::Latest),
                rate: Some(20),
                ..Delivery::default()
            },
            seal: 0,
        })
        .and_then(|w| {
            w.service(&Service {
                name: site_time::SERVICE_NAME,
                service_id: TIME_SERVICE,
                request_type: site_time::REQUEST_TYPE,
                reply_type: site_time::REPLY_TYPE,
            })
        })
        .and_then(|w| w.schema(TEMPERATURE_SCHEMA))
        .and_then(|w| w.schema(site_time::SCHEMA))
        .expect("catalog fits");
        w.finish().expect("catalog fits").len()
    };
    let buf: &'static [u8] = buf;
    &buf[..n]
}

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    stack::paint();
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    let mut rtc = Rtc::new(p.RTC_TIMER);
    // esp_hal::init turned the RTC watchdog off; it guards the app from here.
    rtc.rwdt.set_stage_action(RwdtStage::Stage0, RwdtStageAction::ResetCore);
    rtc.rwdt.set_timeout(RwdtStage::Stage0, esp_hal::time::Duration::from_millis(WATCHDOG.as_millis()));
    rtc.rwdt.enable();
    let timg0 = TimerGroup::new(p.TIMG0);
    esp_rtos::start(timg0.timer0, p.FROM_CPU_INTR0);

    static PANIC_TEXT: StaticCell<[u8; PANIC_MAX]> = StaticCell::new();
    let last_panic = take_panic(PANIC_TEXT.init([0; PANIC_MAX]));
    let reset_reason = esp_hal::system::reset_reason();

    let usb = UsbSerialJtag::new(p.USB_DEVICE).into_async();
    let (mut usb_rx, mut usb_tx) = usb.split();

    let mut flash = FlashStorage::new(p.FLASH);
    let seed = {
        let _source = TrngSource::new(p.RNG, p.ADC1);
        let trng = Trng::try_new().unwrap();
        identity_seed(&mut flash, &trng)
    };
    let cfg_buf = CONFIG_BUF.init([0xFF; fw::config::MAX_LEN]);
    let _ = ReadNorFlash::read(&mut flash, CONFIG, cfg_buf);
    let cfg_buf: &'static [u8] = cfg_buf;
    let config = fw::config::Config::parse(cfg_buf);
    let mac = esp_hal::efuse::base_mac_address();
    let mac = mac.as_bytes();
    static NAME: StaticCell<LogLine<24>> = StaticCell::new();
    let default_name = NAME.init(LogLine::new());
    let _ = write!(default_name, "c6-{:02x}{:02x}", mac[4], mac[5]);
    let name: &str = config
        .as_ref()
        .and_then(|c| c.get_str(fw::config::NAME))
        .unwrap_or(core::str::from_utf8(&default_name.buf[..default_name.len]).unwrap_or("c6"));

    // Heap for the Wi-Fi driver, in the RAM the second-stage bootloader used (free once we run).
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 48 * 1024);
    let ssid = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_SSID));
    let wifi_pass = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_PASSWORD)).unwrap_or("");
    let wifi_peer = config.as_ref().and_then(|c| c.get_str(fw::config::WIFI_PEER)).and_then(parse_endpoint);
    // Seeed XIAO ESP32C6: an RF switch picks the antenna. GPIO3 low powers the switch, GPIO14 low
    // selects the built-in ceramic antenna (high: the u.FL connector). Left floating, the switch is
    // off: the board still hears access points but they don't hear it (joins fail with
    // AuthenticationExpired). Held in `main`, which never returns.
    let rf_level = esp_hal::gpio::Level::Low;
    let rf_out = esp_hal::gpio::OutputConfig::default();
    let _rf_switch_power = esp_hal::gpio::Output::new(p.GPIO3, rf_level, rf_out);
    let _rf_select = esp_hal::gpio::Output::new(p.GPIO14, rf_level, rf_out);
    let mut wifi: Option<Wifi> = ssid.and_then(|ssid| {
        let s = u64::from_le_bytes(seed[..8].try_into().unwrap()) ^ u64::from(HwRng::new().random());
        Wifi::start(&spawner, p.WIFI, ssid, wifi_pass, s, wifi_peer)
    });

    let mut ncfg = NodeConfig::new();
    ncfg.max_packet_size = MAX_PACKET;
    ncfg.link_id_len = 4;
    ncfg.relay = true;
    ncfg.relay_sessions = true;
    // Graph sessions: the peer opens the control stream and one call; the rest carry values.
    ncfg.transport.max_streams_bidi = Some(2);
    ncfg.transport.max_streams_uni = Some(0);
    let node = make_node(&seed, ncfg);
    let stack_after_node = stack::untouched();
    {
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / USB_BPS;
        ip.rate = rate::encode_floor(USB_BPS);
        ip.shared = false; // Point to point: the PC.
        ip.relay_share = 100;
        let _ = node.set_interface(USB_IFACE, ip);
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
    let dest = node.add_destination("kin.node").unwrap();
    let addr = node.destination_address(dest).unwrap();
    let gdest = node.add_destination(catalog::SERVICE_NAME).unwrap();
    let graph = GRAPH.init(Graph::new(build_catalog(), node.destination_address(gdest).unwrap()).unwrap());
    let gapp = graph.app_data();
    let tsens = esp_hal::tsens::TemperatureSensor::new(p.TSENS, esp_hal::tsens::Config::default()).ok();

    log!("{name}: kin.node {} mac {} reset {reset_reason:?}", Hex(&addr.0), Hex(mac));
    log!("kin.graph {}", Hex(&node.destination_address(gdest).unwrap().0));
    if let Some(p) = last_panic {
        log!("last run panicked: {p}");
    }
    match (ssid, wifi.is_some()) {
        (None, _) => log!("wifi off (no wifi-ssid in the config)"),
        (Some(n), true) => log!("wifi joining {n}"),
        (Some(n), false) => log!("wifi FAILED to start (network {n})"),
    }
    log!("stack: {} KiB, {} B never used after making the node", stack::size() / 1024, stack_after_node);

    let mut deframer = Deframer::<MAX_FRAME>::new();
    let mut frame = [0u8; MAX_FRAME];
    let mut pkt = [0u8; MAX_PACKET];
    let mut out = [0u8; MAX_PACKET + 8];
    let mut rx = [0u8; 64];
    let mut wbuf = [0u8; wifi::MTU];
    let mut dbuf = [0u8; 64];
    let start = Now::now();
    let mut next_announce = start;
    let mut next_sample = start;
    let mut wifi_ip: Option<[u8; 4]> = None;
    let mut stats = Stats::default();

    loop {
        // Let the network tasks run on every pass (a due timer completes without yielding).
        embassy_futures::yield_now().await;
        rtc.rwdt.feed();
        let t = Now::now();
        if t >= next_announce {
            let _ = node.announce(now(), dest, name.as_bytes());
            let _ = node.announce(now(), gdest, &gapp);
            next_announce = t + ANNOUNCE_EVERY + Duration::from_millis(u64::from(HwRng::new().random() % 5000));
        }

        // The temperature, when someone listens.
        if t >= next_sample {
            if let Some(ts) = tsens.as_ref().filter(|_| graph.subscribers(TEMPERATURE_TOPIC) > 0) {
                let stamp = board_ns();
                let c = ts.get_temperature().to_celsius();
                graph.publish(node, now(), TEMPERATURE_TOPIC, stamp, &c.to_le_bytes());
            }
            next_sample = t + SAMPLE_EVERY;
        }

        while let Some(tx) = node.poll_transmit(now(), &mut pkt) {
            emit(tx, &pkt[..tx.len], &mut frame, &mut usb_tx, wifi.as_ref(), &mut stats).await;
        }
        if let Some(w) = wifi.as_mut() {
            w.poll(Now::now(), HwRng::new().random());
            let ip = w.address().map(|a| a.octets());
            if ip != wifi_ip {
                match ip {
                    Some([a, b, c, d]) => log!("wifi up {a}.{b}.{c}.{d}"),
                    None => log!("wifi down"),
                }
            }
            wifi_ip = ip;
        }
        // Log lines between frames.
        let mut lb = [0u8; 64];
        while let Ok(n) = LOG.try_read(&mut lb) {
            usb_write(&mut usb_tx, &lb[..n]).await;
        }

        while let Some(e) = node.poll_event() {
            // kin/time: the board's clock; it has no other, so its error is 0.
            graph.handle(node, &e, &mut |id, _req, reply| match id {
                TIME_SERVICE => {
                    let r = site_time::reply(board_ns(), 0);
                    reply[..r.len()].copy_from_slice(&r);
                    Ok(r.len())
                }
                _ => Err(kin_net::graph::service::status::UNKNOWN),
            });
            match e {
                Event::SessionUp(id) => {
                    if let Some(i) = node.session_info(id).filter(|i| !i.initiator) {
                        log!("session via {}", iface_name(i.iface));
                    }
                }
                Event::SessionClosed(id, why) => log!("session {id:?} closed: {why:?}"),
                Event::Datagram(id) => {
                    let mut d = [0u8; 256];
                    while let Some(n) = node.recv_datagram(id, &mut d) {
                        match d[..n] {
                            // `rtr ping`: P + seq -> Q + seq.
                            [b'P', ..] if n == 9 => {
                                d[0] = b'Q';
                                let _ = node.send_datagram(id, &d[..9]);
                            }
                            // `rtr msg`: M + text -> logged, acknowledged with A.
                            [b'M', ref text @ ..] => {
                                log!("msg: {}", core::str::from_utf8(text).unwrap_or("<binary>"));
                                let _ = node.send_datagram(id, b"A");
                            }
                            // `rtr fw info`.
                            [proto::INFO] => {
                                let mut l = LogLine::<400>::new();
                                l.buf[0] = proto::INFO_REPLY;
                                l.len = 1;
                                let _ = write!(
                                    l,
                                    "esp32c6 {name} up {}s reset {reset_reason:?}\nusb rx {} tx {} B, bad frames {}, relayed {}",
                                    (Now::now() - start).as_secs(),
                                    stats.usb_rx,
                                    stats.usb_tx,
                                    stats.bad_frames,
                                    stats.relayed
                                );
                                match wifi.as_ref().map(|w| (w, w.address())) {
                                    Some((w, Some(a))) => {
                                        let peers = w.peers.iter().flatten().count();
                                        let rssi = wifi::RSSI.load(core::sync::atomic::Ordering::Relaxed) as i32;
                                        let _ = write!(
                                            l,
                                            "\nwifi {a} port {} peers {peers} rssi {rssi} tx {} B, {} sends failed",
                                            wifi::PORT,
                                            wifi::TX_BYTES.load(core::sync::atomic::Ordering::Relaxed),
                                            wifi::TX_FAILED.load(core::sync::atomic::Ordering::Relaxed)
                                        );
                                    }
                                    Some((_, None)) => {
                                        let _ = write!(
                                            l,
                                            "\nwifi joining {}, attempt {}",
                                            ssid.unwrap_or(""),
                                            wifi::ATTEMPTS.load(core::sync::atomic::Ordering::Relaxed)
                                        );
                                        wifi::last_error(|e| {
                                            if !e.is_empty() {
                                                let _ = write!(l, ", last error {e}");
                                            }
                                        });
                                    }
                                    None if ssid.is_some() => {
                                        let _ = write!(l, "\nwifi failed to start");
                                    }
                                    None => {}
                                }
                                if let Some(p) = last_panic {
                                    let _ = write!(l, "\nlast panic: {p}");
                                }
                                let _ = write!(l, "\nstack {} KiB, never used {} B", stack::size() / 1024, stack::untouched());
                                send_trimmed(node, id, &l.buf[..l.len]);
                            }
                            _ => {}
                        }
                    }
                }
                Event::AnnounceHeard { address, iface, .. } => log!("heard {} on {}", Hex(&address.0), iface_name(iface)),
                _ => {}
            }
        }

        // Wait for USB bytes, Wi-Fi packets or beacons, or the node's timer.
        // At least every [`WAKE_EVERY`]: the loop feeds the watchdog.
        let wake = node
            .poll_timeout()
            .map_or(next_announce, |t| Now::from_micros(t.0))
            .min(next_announce)
            .min(next_sample)
            .min(Now::now() + WAKE_EVERY);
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
        let n = match select3(usb_rx.read(&mut rx), Timer::at(wake), wifi_rx).await {
            Either3::First(Ok(n)) => n,
            Either3::First(Err(_)) => continue,
            Either3::Second(()) => {
                node.handle_timeout(now());
                continue;
            }
            Either3::Third(got) => {
                let (Some(w), Some((beacon, n, from))) = (wifi.as_mut(), got) else { continue };
                if beacon {
                    w.heard_beacon(&dbuf[..n], from, Now::now());
                } else if n <= pkt.len() {
                    let peer = w.peer(from, Now::now());
                    pkt[..n].copy_from_slice(&wbuf[..n]);
                    match node.relay_packet(now(), WIFI_IFACE, peer, &pkt[..n], &mut out) {
                        Relayed::No => node.handle_packet(now(), WIFI_IFACE, peer, &mut pkt[..n]),
                        Relayed::Send(t) => {
                            stats.relayed = stats.relayed.wrapping_add(1);
                            emit(t, &out[..t.len], &mut frame, &mut usb_tx, wifi.as_ref(), &mut stats).await;
                        }
                        Relayed::Dropped | Relayed::Queued => {}
                    }
                }
                continue;
            }
        };
        for &b in &rx[..n] {
            match deframer.push(b) {
                Some(serial::Event::Packet(p)) => {
                    let len = p.len();
                    stats.usb_rx = stats.usb_rx.wrapping_add(len as u32);
                    pkt[..len].copy_from_slice(p);
                    match node.relay_packet(now(), USB_IFACE, 0, &pkt[..len], &mut out) {
                        Relayed::No => node.handle_packet(now(), USB_IFACE, 0, &mut pkt[..len]),
                        Relayed::Send(t) => {
                            stats.relayed = stats.relayed.wrapping_add(1);
                            emit(t, &out[..t.len], &mut frame, &mut usb_tx, wifi.as_ref(), &mut stats).await;
                        }
                        Relayed::Dropped | Relayed::Queued => {}
                    }
                }
                Some(serial::Event::Dropped(_)) => stats.bad_frames = stats.bad_frames.wrapping_add(1),
                None => {}
            }
        }
    }
}

#[derive(Default)]
struct Stats {
    usb_rx: u32,
    usb_tx: u32,
    bad_frames: u32,
    relayed: u32,
}

/// Sends `text` as one datagram, dropping whole lines from the end until it fits the session's
/// path (e.g. a relay's LoRa hop).
fn send_trimmed(node: &mut McuNode, id: kin_net::node::SessionId, text: &[u8]) {
    let mut n = text.len();
    while let Err(kin_net::node::Error::Datagram(DatagramError::TooLarge)) = node.send_datagram(id, &text[..n]) {
        match text[..n].iter().rposition(|&b| b == b'\n') {
            Some(cut) => n = cut,
            None => break,
        }
    }
}

/// Writes to USB, giving up after [`WRITE_TIMEOUT`] (nobody has the port open: the host doesn't
/// take the data and the FIFO stays full). A frame cut short is dropped by the PC's deframer.
async fn usb_write(tx: &mut UsbSerialJtagTx<'static, Async>, data: &[u8]) -> bool {
    matches!(
        with_timeout(WRITE_TIMEOUT, async {
            tx.write_all(data).await?;
            tx.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

/// Sends a packet where the node says: USB (one peer, the PC) and/or Wi-Fi.
async fn emit(
    t: Transmit,
    data: &[u8],
    frame: &mut [u8; MAX_FRAME],
    usb: &mut UsbSerialJtagTx<'static, Async>,
    wifi: Option<&Wifi>,
    stats: &mut Stats,
) {
    if let Some(w) = wifi {
        match t.dest {
            Dest::Broadcast => w.send_all(None, data),
            Dest::Unicast(peer) if t.iface == WIFI_IFACE => w.send(peer, data),
            Dest::Iface { except } if t.iface == WIFI_IFACE => w.send_all(except, data),
            _ => {}
        }
    }
    let to_usb = match t.dest {
        Dest::Broadcast => true,
        Dest::Unicast(_) | Dest::Iface { except: None } => t.iface == USB_IFACE,
        Dest::Iface { except: Some(_) } => false,
    };
    if to_usb
        && let Some(n) = serial::encode(data, frame)
        && usb_write(usb, &frame[..n]).await
    {
        stats.usb_tx = stats.usb_tx.wrapping_add(data.len() as u32);
    }
}

/// "a.b.c.d:port" (the config's wifi-peer; no DNS on the board).
fn parse_endpoint(s: &str) -> Option<embassy_net::IpEndpoint> {
    let (ip, port) = s.rsplit_once(':')?;
    let ip: core::net::Ipv4Addr = ip.parse().ok()?;
    Some(embassy_net::IpEndpoint::new(embassy_net::IpAddress::Ipv4(ip), port.parse().ok()?))
}

fn iface_name(i: u8) -> &'static str {
    match i {
        USB_IFACE => "USB",
        WIFI_IFACE => "WiFi",
        _ => "?",
    }
}
