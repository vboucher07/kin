//! A Kin node on an RP2350 board (Raspberry Pi Pico 2), relaying between USB and two UARTs.
//!
//! - **USB** enumerates as two CDC serial ports: port 0 is Kin link interface 0 (frames from
//!   `kin_net::wire::serial`, read by a PC with `iface pico2 serial device=…-if00`); port 1 is a
//!   text log (`cat …-if02`): address, sessions, messages, a status line every [`STATUS_EVERY`].
//! - **UART0** (GP0 TX, GP1 RX; Pico 2 pins 1, 2) is link interface 1 and **UART1** (GP4 TX,
//!   GP5 RX; pins 6, 7) interface 2, both at [`UART_BAUD`].
//!
//! With 520 KiB of SRAM, the node holds 8 concurrent sessions (4 streams × 2 KiB buffers) and 16
//! heard announces in `.bss`. Hardware randomness comes from the RP2350 TRNG.
//!
//! Robustness: a watchdog resets the board if the executor stalls for [`WATCHDOG_TIMEOUT`]; a
//! panic or hard fault records where it happened in the watchdog's scratch registers and resets;
//! opening the log port at 1200 baud reboots into the USB bootloader (`flash.sh`).
//!
//! Identity: **development only.** The seed is derived from the RP2350 OTP chip ID so the
//! address stays stable across reflashes.
#![no_std]
#![no_main]

use core::fmt::Write as _;

use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either4, select, select4};
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Level, Output};
use embassy_rp::otp;
use embassy_rp::peripherals::{TRNG, UART0, UART1, USB};
use embassy_rp::trng::{InterruptHandler as TrngInterruptHandler, Trng};
use embassy_rp::uart::{
    BufferedInterruptHandler, BufferedUart, BufferedUartRx, BufferedUartTx, Config as UartConfig,
};
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_rp::watchdog::Watchdog;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::pipe::Pipe;
use embassy_time::{Duration, Instant as Now, Timer, with_timeout};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb::driver::EndpointError;
use embassy_usb::{Builder, Config, UsbDevice};
use embedded_io_async::{Read as _, Write as _};
use kin_crypto::blake2s::Blake2s;
use kin_net::identity::Identity;
use kin_net::node::{
    Dest, Event, IfaceParams, InlineFactory, Node, NodeConfig, NodeSlot, Relayed, Transmit,
};
use kin_net::rng::Rng;
use kin_net::time::Instant;
use kin_net::wire::rate;
use kin_net::wire::serial::{self, Deframer};
use static_cell::{ConstStaticCell, StaticCell};

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
    UART0_IRQ => BufferedInterruptHandler<UART0>;
    UART1_IRQ => BufferedInterruptHandler<UART1>;
    TRNG_IRQ => TrngInterruptHandler<TRNG>;
});

/// Interface 0: the USB CDC link port. Interfaces 1 and 2: UART0 and UART1.
const USB_IFACE: u8 = 0;
const UARTS: usize = 2;
const IFACES: usize = 1 + UARTS;
const IFACE_NAMES: [&str; IFACES] = ["usb", "uart0", "uart1"];
/// Each UART's RX pin, as the status line reports it (idles high when the other end is wired).
const UART_RX_PINS: [usize; UARTS] = [1, 5];
/// Approximate USB full-speed CDC throughput, for routing cost and pacing.
const USB_BPS: u64 = 4_000_000;
const UART_BAUD: u32 = 921_600;

/// 8 sessions, 4 streams × 2 KiB buffers, 16 packets in flight, 8 receive ranges, 1-word replay
/// window, 1 destination, 16 heard announces: fits comfortably in the RP2350's 520 KiB SRAM.
type McuNode = Node<InlineFactory<2048, 4, 16, 8>, HwRng, 1, 8, 1, 16>;
type McuNodeSlot = NodeSlot<InlineFactory<2048, 4, 16, 8>, HwRng, 1, 8, 1, 16>;

const MAX_PACKET: usize = 512;
const MAX_FRAME: usize = serial::max_frame_len(MAX_PACKET);
const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
const STATUS_EVERY: Duration = Duration::from_secs(5);
const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(8);
const WRITE_TIMEOUT: Duration = Duration::from_millis(100);

static LOG: Pipe<CriticalSectionRawMutex, 2048> = Pipe::new();
static NODE: ConstStaticCell<McuNodeSlot> =
    ConstStaticCell::new(NodeSlot::new(HwRng::EMPTY, InlineFactory));

macro_rules! log {
    ($($t:tt)*) => {{
        let mut l = Line::new();
        let _ = write!(l, $($t)*);
        let _ = l.write_str("\r\n");
        let _ = LOG.try_write(l.as_bytes());
    }};
}

struct Line {
    buf: [u8; 256],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0; 256], len: 0 }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

include!("../../mailbox.rs");

struct Hex<'a>(&'a [u8]);
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// BLAKE2s in counter mode seeded from the RP2350 hardware TRNG.
struct HwRng {
    key: [u8; 32],
    ctr: u64,
}

impl HwRng {
    const EMPTY: Self = HwRng { key: [0; 32], ctr: 0 };

    fn from_seed(seed: [u8; 32]) -> Self {
        HwRng { key: seed, ctr: 0 }
    }
}

impl Rng for HwRng {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let mut h = Blake2s::new_keyed(&self.key, 32);
            h.update(&self.ctr.to_le_bytes());
            self.ctr += 1;
            let mut out = [0u8; 32];
            h.finalize(&mut out);
            chunk.copy_from_slice(&out[..chunk.len()]);
        }
    }
}

fn now() -> Instant {
    Instant(Now::now().as_micros())
}

const TAG_PANIC: u32 = 0x9A4;
const TAG_FAULT: u32 = 0xFA;
const RUNNING: u32 = 0x1D00_0001;
const TO_BOOTLOADER: u32 = 0x1D00_0002;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    cortex_m::interrupt::disable();
    let w = embassy_rp::pac::WATCHDOG;
    if let Some(l) = info.location() {
        let name = l.file().rsplit('/').next().unwrap_or("");
        let mut f = [b' '; 12];
        for (d, c) in f.iter_mut().zip(name.bytes()) {
            *d = c;
        }
        for (r, c) in [w.scratch1(), w.scratch2(), w.scratch3()].into_iter().zip(f.chunks(4)) {
            r.write_value(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        }
        w.scratch0().write_value(TAG_PANIC << 20 | (l.line() & 0xF_FFFF));
    } else {
        w.scratch0().write_value(TAG_PANIC << 20);
    }
    cortex_m::peripheral::SCB::sys_reset()
}

#[cortex_m_rt::exception]
unsafe fn HardFault(ef: &cortex_m_rt::ExceptionFrame) -> ! {
    let w = embassy_rp::pac::WATCHDOG;
    w.scratch1().write_value(ef.pc());
    w.scratch2().write_value(ef.lr());
    w.scratch0().write_value(TAG_FAULT << 24);
    cortex_m::peripheral::SCB::sys_reset()
}

#[derive(Clone, Copy)]
enum LastReset {
    Normal,
    Watchdog,
    Panic([u8; 12], u32),
    Fault { pc: u32, lr: u32 },
}

impl LastReset {
    fn take(watchdog_reset: bool) -> Self {
        let w = embassy_rp::pac::WATCHDOG;
        let tag = w.scratch0().read();
        let s = [w.scratch1().read(), w.scratch2().read(), w.scratch3().read()];
        w.scratch0().write_value(0);
        let was_running = s[2] == RUNNING;
        w.scratch3().write_value(RUNNING);
        if tag >> 20 == TAG_PANIC {
            let mut f = [0u8; 12];
            for (c, v) in f.chunks_mut(4).zip(s) {
                c.copy_from_slice(&v.to_le_bytes());
            }
            LastReset::Panic(f, tag & 0xF_FFFF)
        } else if tag >> 24 == TAG_FAULT {
            LastReset::Fault { pc: s[0], lr: s[1] }
        } else if watchdog_reset && was_running {
            LastReset::Watchdog
        } else {
            LastReset::Normal
        }
    }
}

impl core::fmt::Display for LastReset {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LastReset::Normal => Ok(()),
            LastReset::Watchdog => write!(f, ", LAST BOOT ENDED BY WATCHDOG (stall)"),
            LastReset::Panic(file, line) => {
                let file = core::str::from_utf8(file).unwrap_or("?").trim_end();
                write!(f, ", LAST BOOT PANICKED at {file}:{line}")
            }
            LastReset::Fault { pc, lr } => {
                write!(f, ", LAST BOOT HARD FAULT at pc {pc:#010x} lr {lr:#010x}")
            }
        }
    }
}

const PAINT: u32 = 0xA5A5_5A5A;
const RAM_END: usize = 0x2008_0000;
const STACK_MARGIN: usize = 16 * 1024;

unsafe extern "C" {
    static mut __ebss: u32;
}

fn stack_floor() -> usize {
    core::ptr::addr_of_mut!(__ebss) as usize
}

#[inline(never)]
fn paint_stack() {
    let top = cortex_m::register::msp::read() as usize - 256;
    for a in (stack_floor()..top).step_by(4) {
        // SAFETY: free RAM below the live stack.
        unsafe { (a as *mut u32).write_volatile(PAINT) };
    }
}

fn stack_used() -> (usize, usize) {
    let mut a = stack_floor();
    // SAFETY: as in `paint_stack`; reads only.
    while a < RAM_END && unsafe { (a as *const u32).read_volatile() } == PAINT {
        a += 4;
    }
    (RAM_END - a, RAM_END - stack_floor())
}

#[inline(never)]
fn make_node(seed: &[u8; 32], rng_seed: [u8; 32], cfg: NodeConfig) -> &'static mut McuNode {
    NODE.take()
        .init(Identity::from_seed(seed), HwRng::from_seed(rng_seed), cfg)
}

#[embassy_executor::task]
async fn watchdog_task(mut wd: Watchdog) -> ! {
    loop {
        Timer::after_millis(200).await;
        wd.feed(WATCHDOG_TIMEOUT);
    }
}

#[embassy_executor::task]
async fn usb_task(mut usb: UsbDevice<'static, Driver<'static, USB>>) -> ! {
    usb.run().await
}

#[embassy_executor::task]
async fn log_task(mut class: CdcAcmClass<'static, Driver<'static, USB>>) -> ! {
    let mut buf = [0u8; 64];
    loop {
        class.wait_connection().await;
        loop {
            if class.line_coding().data_rate() == 1200 {
                Timer::after_millis(50).await;
                embassy_rp::pac::WATCHDOG.scratch3().write_value(TO_BOOTLOADER);
                embassy_rp::rom_data::reset_to_usb_boot(0, 0);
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

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = embassy_rp::init(Default::default());
    paint_stack();
    let mut watchdog = Watchdog::new(p.WATCHDOG);
    let last_reset = LastReset::take(watchdog.reset_reason().is_some());
    watchdog.start(WATCHDOG_TIMEOUT);
    spawner.spawn(watchdog_task(watchdog).unwrap());
    let mut led = Output::new(p.PIN_25, Level::Low);

    // Seed the CSPRNG from the RP2350 hardware TRNG.
    let mut trng = Trng::new(p.TRNG, Irqs, Default::default());
    let mut rng_seed = [0u8; 32];
    trng.fill_bytes(&mut rng_seed).await;

    // Identity from the RP2350 OTP chip ID (dev only, module docs).
    let uid = otp::get_chipid().unwrap_or(0).to_le_bytes();
    static SERIAL: StaticCell<[u8; 16]> = StaticCell::new();
    let serial_hex = SERIAL.init([0; 16]);
    for (i, b) in uid.iter().enumerate() {
        serial_hex[2 * i] = b"0123456789abcdef"[usize::from(b >> 4)];
        serial_hex[2 * i + 1] = b"0123456789abcdef"[usize::from(b & 15)];
    }

    // USB: two CDC ACM ports (Kin link, log).
    let driver = Driver::new(p.USB, Irqs);
    let mut config = Config::new(0x1209, 0x0001);
    config.manufacturer = Some("kin");
    config.product = Some("kin rp2350 node");
    config.serial_number = Some(core::str::from_utf8(serial_hex).unwrap_or("kin-rp2350"));
    config.max_power = 100;
    config.max_packet_size_0 = 64;
    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static LINK_STATE: StaticCell<State> = StaticCell::new();
    static LOG_STATE: StaticCell<State> = StaticCell::new();
    let mut builder = Builder::new(
        driver,
        config,
        CONFIG_DESC.init([0; 256]),
        BOS_DESC.init([0; 256]),
        &mut [],
        CONTROL_BUF.init([0; 64]),
    );
    let link = CdcAcmClass::new(&mut builder, LINK_STATE.init(State::new()), 64);
    let log_port = CdcAcmClass::new(&mut builder, LOG_STATE.init(State::new()), 64);
    spawner.spawn(usb_task(builder.build()).unwrap());
    spawner.spawn(log_task(log_port).unwrap());

    // UART0 on GP0 (TX) / GP1 (RX) and UART1 on GP4 (TX) / GP5 (RX): interfaces 1 and 2.
    let mut ucfg = UartConfig::default();
    ucfg.baudrate = UART_BAUD;
    static UART_BUFS: StaticCell<[[u8; 2048]; 2 * UARTS]> = StaticCell::new();
    let [tx0, rx0, tx1, rx1] = UART_BUFS.init([[0; 2048]; 2 * UARTS]);
    let uart0 = BufferedUart::new(p.UART0, p.PIN_0, p.PIN_1, Irqs, tx0, rx0, ucfg);
    let uart1 = BufferedUart::new(p.UART1, p.PIN_4, p.PIN_5, Irqs, tx1, rx1, ucfg);
    for pin in UART_RX_PINS {
        embassy_rp::pac::PADS_BANK0.gpio(pin).modify(|w| {
            w.set_pde(false);
            w.set_pue(true);
        });
    }
    let (uart0_tx, uart0_rx) = uart0.split();
    let (uart1_tx, uart1_rx) = uart1.split();
    let mut uart_tx = [uart0_tx, uart1_tx];
    let [mut uart0_rx, mut uart1_rx]: [BufferedUartRx; UARTS] = [uart0_rx, uart1_rx];

    let mut h = Blake2s::new(32);
    h.update(b"kin/dev-seed/rp2350");
    h.update(&uid);
    let mut seed = [0u8; 32];
    h.finalize(&mut seed);

    let mut cfg = NodeConfig::new();
    cfg.max_packet_size = MAX_PACKET;
    cfg.link_id_len = 4;
    cfg.relay = true;
    cfg.relay_sessions = true;
    let node = make_node(&seed, rng_seed, cfg);
    let uart_bps = u64::from(UART_BAUD) * 8 / 10;
    for (iface, bps) in [(USB_IFACE, USB_BPS), (1, uart_bps), (2, uart_bps)] {
        let mut ip = IfaceParams::DEFAULT;
        ip.cost = 1 + 100_000_000 / bps;
        ip.rate = rate::encode_floor(bps);
        ip.shared = false;
        ip.relay_share = 100;
        let _ = node.set_interface(iface, ip);
    }
    let dest = node.add_destination("kin.node").unwrap();
    let addr = node.destination_address(dest).unwrap();
    let mut mail = MailClient::configured(node);
    paint_stack();

    let (mut usb_tx, mut usb_rx) = link.split();
    let mut links = Links {
        usb: &mut usb_tx,
        uart: &mut uart_tx,
        frame: [0u8; MAX_FRAME],
    };
    let mut deframers = [const { Deframer::<MAX_FRAME>::new() }; IFACES];
    let mut pkt = [0u8; MAX_PACKET];
    let mut out = [0u8; MAX_PACKET + 8];
    let mut usb_buf = [0u8; 64];
    let mut uart0_buf = [0u8; 64];
    let mut uart1_buf = [0u8; 64];
    let mut next_announce = Now::now();
    let mut next_status = Now::now();
    let mut bad_frames = [0u32; IFACES];
    let mut relayed = 0u32;
    let mut uart_errors = [0u32; UARTS];
    let mut uart_bytes = [0u32; UARTS];

    loop {
        embassy_futures::yield_now().await;
        if Now::now() >= next_status {
            let (used, size) = stack_used();
            log!(
                "kin.node {} (flash id {}) up {} s, relayed {relayed}, uart rx {uart_bytes:?} B, \
                 bad frames usb/uart0/uart1 {bad_frames:?}, uart errors {uart_errors:?}, \
                 rx pins GP1/GP5 {}{}, stack {}/{} KiB{}{}",
                Hex(&addr.0),
                Hex(&uid),
                Now::now().as_secs(),
                embassy_rp::pac::SIO.gpio_in(0).read() >> 1 & 1,
                embassy_rp::pac::SIO.gpio_in(0).read() >> 5 & 1,
                used / 1024,
                size / 1024,
                if size - used < STACK_MARGIN { " LOW" } else { "" },
                last_reset
            );
            next_status = Now::now() + STATUS_EVERY;
        }
        if let Some(m) = mail.as_mut() {
            m.tick(node);
        }
        if Now::now() >= next_announce {
            let _ = node.announce(now(), dest, b"rp2350");
            next_announce = Now::now() + ANNOUNCE_EVERY;
        }

        while let Some(t) = node.poll_transmit(now(), &mut pkt) {
            links.send(t, &pkt[..t.len]).await;
        }

        while let Some(e) = node.poll_event() {
            if mail.as_mut().is_some_and(|m| m.event(node, e)) {
                continue;
            }
            match e {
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
                    )
                }
                _ => {}
            }
        }

        let wake = node
            .poll_timeout()
            .map_or(next_announce, |t| Now::from_micros(t.0))
            .min(next_announce)
            .min(next_status)
            .min(mail.as_ref().map_or(next_status, |m| m.next));
        let (iface, bytes) = match select4(
            usb_rx.read_packet(&mut usb_buf),
            uart0_rx.read(&mut uart0_buf),
            uart1_rx.read(&mut uart1_buf),
            Timer::at(wake),
        )
        .await
        {
            Either4::First(Ok(n)) => (USB_IFACE, &usb_buf[..n]),
            Either4::First(Err(_)) => {
                Timer::after_millis(10).await;
                continue;
            }
            Either4::Second(Ok(n)) => {
                uart_bytes[0] = uart_bytes[0].wrapping_add(n as u32);
                (1, &uart0_buf[..n])
            }
            Either4::Third(Ok(n)) => {
                uart_bytes[1] = uart_bytes[1].wrapping_add(n as u32);
                (2, &uart1_buf[..n])
            }
            Either4::Second(Err(e)) => {
                uart_error(0, e, &mut uart_errors).await;
                continue;
            }
            Either4::Third(Err(e)) => {
                uart_error(1, e, &mut uart_errors).await;
                continue;
            }
            Either4::Fourth(()) => {
                node.handle_timeout(now());
                continue;
            }
        };
        let deframer = &mut deframers[usize::from(iface)];
        for &b in bytes {
            match deframer.push(b) {
                Some(serial::Event::Packet(p)) => {
                    led.toggle();
                    let len = p.len();
                    pkt[..len].copy_from_slice(p);
                    match node.relay_packet(now(), iface, 0, &pkt[..len], &mut out) {
                        Relayed::No => node.handle_packet(now(), iface, 0, &mut pkt[..len]),
                        Relayed::Send(t) => {
                            relayed = relayed.wrapping_add(1);
                            links.send(t, &out[..t.len]).await;
                        }
                        Relayed::Dropped | Relayed::Queued => {}
                    }
                }
                Some(serial::Event::Dropped(e)) => {
                    let k = usize::from(iface);
                    bad_frames[k] += 1;
                    log!("bad frame on {} ({e:?}), {} so far", IFACE_NAMES[k], bad_frames[k]);
                }
                None => {}
            }
        }
    }
}

async fn uart_error(k: usize, e: embassy_rp::uart::Error, errors: &mut [u32; UARTS]) {
    errors[k] += 1;
    if errors[k].is_power_of_two() {
        log!(
            "uart{k} error {e:?} ({} so far): check GP{} is wired to the other end's TX",
            errors[k],
            UART_RX_PINS[k]
        );
    }
    Timer::after_millis(1).await;
}

struct Links<'a> {
    usb: &'a mut embassy_usb::class::cdc_acm::Sender<'static, Driver<'static, USB>>,
    uart: &'a mut [BufferedUartTx; UARTS],
    frame: [u8; MAX_FRAME],
}

impl Links<'_> {
    async fn send(&mut self, t: Transmit, p: &[u8]) {
        let to = |i: u8| match t.dest {
            Dest::Broadcast => true,
            Dest::Unicast(_) | Dest::Iface { except: None } => t.iface == i,
            Dest::Iface { except: Some(_) } => false,
        };
        let Some(n) = serial::encode(p, &mut self.frame) else {
            return;
        };
        if to(USB_IFACE) {
            for c in self.frame[..n].chunks(64) {
                if !matches!(with_timeout(WRITE_TIMEOUT, self.usb.write_packet(c)).await, Ok(Ok(()))) {
                    break;
                }
            }
        }
        for (k, uart) in self.uart.iter_mut().enumerate() {
            if to(1 + k as u8) {
                let _ = with_timeout(WRITE_TIMEOUT, uart.write_all(&self.frame[..n])).await;
            }
        }
    }
}
