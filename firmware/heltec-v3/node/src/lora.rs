//! The SX1262 as a Kin interface: one LoRa packet per Kin packet; the radio gives
//! boundaries and a CRC, so no framing. LoRa is a shared medium, so each packet starts with a
//! 4-byte link header, destination and source link IDs (u16 LE, [`BROADCAST`] for everyone): the
//! node sees each board in range as its own peer (the source ID is the [`PeerId`]), unicasts reach
//! only their board, and a relay doesn't take packets addressed to someone else for itself. Link
//! IDs are the low 16 bits of the board's MAC. The Kin MTU is 255 − 4 = [`MTU`] bytes.
//!
//! [`PeerId`]: kin_net::node::PeerId The radio sits in
//! continuous RX; queued packets go out with listen-before-talk: not while a packet is arriving
//! (preamble or header seen), then one CAD, and a random backoff if the channel is busy.
//! Everything is polled from the main loop, which also awaits DIO1 (TxDone, RxDone, CadDone).

use embassy_time::{Duration, Instant};
use esp_hal::Blocking;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, Level, Output};
use esp_hal::rng::Rng;
use esp_hal::spi::master::Spi;
use sx1262::{Bandwidth, CodingRate, Config, Sx1262, TcxoVoltage, irq};

/// Largest LoRa payload.
const FRAME: usize = 255;
const HEADER: usize = 4;
/// Largest Kin packet.
pub const MTU: usize = FRAME - HEADER;
pub const BROADCAST: u16 = 0xFFFF;
const QUEUE: usize = 8;
/// A reception in progress (preamble/header seen) blocks TX at most this long.
const RX_GUARD: Duration = Duration::from_millis(400);
/// TX longer than this (time on air of 255 bytes at SF10/500 kHz is ~0.57 s) is a stuck radio.
const TX_TIMEOUT: Duration = Duration::from_secs(3);

/// Modem presets (config tag LORA_PRESET: 0 default SF7, 1 long range SF10, 2 fast SF5), all on
/// one fixed 500 kHz channel at 915 MHz: the width FCC 15.247 / RSS-247 needs for a single channel
/// without hopping. Both ends must use the same one.
pub fn preset(n: u8) -> (Config, u32) {
    let mut c = Config {
        frequency_hz: 915_000_000,
        sf: 7,
        bw: Bandwidth::Khz500,
        cr: CodingRate::Cr4_5,
        preamble: 8,
        crc: true,
        sync_word: 0x1424,
        // Bench power; more needs the full HP PA table (sx1262 `set_output_power` stops at +14).
        power_dbm: 10,
        tcxo: Some(TcxoVoltage::V1_8),
        dio2_rf_switch: true,
        dcdc: true,
    };
    // Usable bit rate (payload, after coding), for the interface's rate.
    let bps = match n {
        // Long range: SF10 (3.9 kbit/s on air).
        1 => {
            c.sf = 10;
            3_400
        }
        // Fast, short range: SF5 (62.5 kbit/s on air; 255 bytes in ~34 ms).
        2 => {
            c.sf = 5;
            // SX1262 datasheet §6.1 recommends 12 symbols for reliable SF5/SF6 detection.
            c.preamble = 12;
            25_000
        }
        // SF7: 21.9 kbit/s on air.
        _ => 18_000,
    };
    (c, bps)
}

pub struct Board {
    pub spi: Spi<'static, Blocking>,
    pub nss: Output<'static>,
    pub busy: Input<'static>,
    pub reset: Output<'static>,
}

impl sx1262::Hal for Board {
    type Error = esp_hal::spi::Error;
    fn transfer(&mut self, buf: &mut [u8]) -> Result<(), Self::Error> {
        self.nss.set_low();
        let r = self.spi.transfer(buf);
        self.nss.set_high();
        r
    }
    fn busy(&mut self) -> bool {
        self.busy.is_high()
    }
    fn set_reset(&mut self, high: bool) {
        self.reset.set_level(if high { Level::High } else { Level::Low });
    }
    fn delay_us(&mut self, us: u32) {
        Delay::new().delay_micros(us);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Rx,
    Cad,
    Tx(Instant),
    Backoff(Instant),
}

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub rx: u32,
    pub tx: u32,
    pub crc_errors: u32,
    pub busy: u32,
    pub dropped: u32,
    pub rssi: i16,
    pub snr_q: i8,
    /// Payload bytes (link header excluded) received for us and sent.
    pub rx_bytes: u32,
    pub tx_bytes: u32,
}

pub struct Lora {
    radio: Sx1262<Board>,
    pub dio1: Input<'static>,
    state: State,
    /// When a preamble/header was first seen without RxDone yet.
    receiving_since: Option<Instant>,
    id: u16,
    queue: [[u8; FRAME]; QUEUE],
    lens: [usize; QUEUE],
    head: usize,
    count: usize,
    pub stats: Stats,
    pub ok: bool,
    /// Contention slot: the airtime of a short packet (an ack).
    slot: Duration,
}

impl Lora {
    /// Resets and configures the radio, then starts receiving. `ok` is false if the chip didn't
    /// answer (the node runs without LoRa then).
    pub fn new(board: Board, dio1: Input<'static>, cfg: &Config, id: u16) -> Lora {
        let mut radio = Sx1262::new(board);
        let ok = matches!(radio.init(cfg), Ok(0)) && radio.receive().is_ok();
        Lora {
            radio,
            dio1,
            state: State::Rx,
            receiving_since: None,
            id,
            queue: [[0; FRAME]; QUEUE],
            lens: [0; QUEUE],
            head: 0,
            count: 0,
            stats: Stats::default(),
            ok,
            slot: Duration::from_micros(u64::from(sx1262::time_on_air_us(cfg, 48, false))),
        }
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    /// On the air or about to be (CAD, backoff), or packets waiting.
    pub fn sending(&self) -> bool {
        self.ok && (self.count > 0 || matches!(self.state, State::Cad | State::Tx(_)))
    }

    /// Queues a packet for link ID `to` ([`BROADCAST`]: everyone in range); false (dropped) if it
    /// is too long or the queue is full.
    pub fn send(&mut self, to: u16, pkt: &[u8]) -> bool {
        if !self.ok || pkt.len() > MTU || self.count == QUEUE {
            self.stats.dropped += 1;
            return false;
        }
        let i = (self.head + self.count) % QUEUE;
        let q = &mut self.queue[i];
        q[..2].copy_from_slice(&to.to_le_bytes());
        q[2..4].copy_from_slice(&self.id.to_le_bytes());
        q[HEADER..HEADER + pkt.len()].copy_from_slice(pkt);
        self.lens[i] = HEADER + pkt.len();
        self.count += 1;
        true
    }

    /// Something to do soon (TX queued or in progress): the main loop polls again shortly.
    pub fn pending(&self) -> bool {
        self.ok && (self.count > 0 || self.state != State::Rx)
    }

    /// A random wait of `min..min+spread` contention slots.
    fn slots(&self, min: u32, spread: u32) -> Duration {
        self.slot * (min + Rng::new().random() % spread)
    }

    /// Advances the radio; returns a packet for us (in `out`): its sender's link ID and length.
    pub fn poll(&mut self, now: Instant, out: &mut [u8; MTU]) -> Option<(u16, usize)> {
        if !self.ok {
            return None;
        }
        let dio1 = self.dio1.is_high();
        match self.state {
            State::Rx => {
                let flags = if dio1 || self.count > 0 { self.radio.irq_status().unwrap_or(0) } else { 0 };
                if flags & (irq::RX_DONE | irq::HEADER_ERR) != 0 {
                    let _ = self.radio.clear_irq(irq::ALL);
                    self.receiving_since = None;
                    if flags & irq::HEADER_ERR != 0 && flags & irq::RX_DONE == 0 {
                        return None;
                    }
                    if flags & irq::CRC_ERR != 0 {
                        self.stats.crc_errors += 1;
                        return None;
                    }
                    let mut f = [0u8; FRAME];
                    let n = self.radio.read_packet(&mut f).ok()?;
                    if n <= HEADER {
                        return None;
                    }
                    let to = u16::from_le_bytes([f[0], f[1]]);
                    let from = u16::from_le_bytes([f[2], f[3]]);
                    if (to != self.id && to != BROADCAST) || from == self.id || from == BROADCAST {
                        return None; // someone else's, or our own echo
                    }
                    if let Ok(ps) = self.radio.packet_status() {
                        self.stats.rssi = ps.rssi_dbm;
                        self.stats.snr_q = ps.snr_qdb;
                    }
                    self.stats.rx += 1;
                    self.stats.rx_bytes = self.stats.rx_bytes.wrapping_add((n - HEADER) as u32);
                    out[..n - HEADER].copy_from_slice(&f[HEADER..n]);
                    return Some((from, n - HEADER));
                }
                if self.count > 0 {
                    // Listen before talk: let a packet that's arriving finish.
                    if flags & (irq::PREAMBLE_DETECTED | irq::HEADER_VALID) != 0 {
                        let since = *self.receiving_since.get_or_insert(now);
                        if now - since < RX_GUARD {
                            return None;
                        }
                        // A preamble that never became a packet: forget it.
                        let _ = self.radio.clear_irq(irq::PREAMBLE_DETECTED | irq::HEADER_VALID);
                    }
                    self.receiving_since = None;
                    if self.radio.start_cad().is_ok() {
                        self.state = State::Cad;
                    }
                }
            }
            State::Cad => {
                if !dio1 {
                    return None;
                }
                let flags = self.radio.irq_status().unwrap_or(0);
                if flags & irq::CAD_DONE == 0 {
                    return None;
                }
                if flags & irq::CAD_DETECTED != 0 {
                    self.stats.busy += 1;
                    self.state = State::Backoff(now + self.slots(2, 8));
                    let _ = self.radio.receive();
                    return None;
                }
                let n = self.lens[self.head];
                let pkt = self.queue[self.head];
                if self.radio.transmit(&pkt[..n]).is_ok() {
                    self.state = State::Tx(now);
                } else {
                    let _ = self.radio.receive();
                    self.state = State::Rx;
                }
            }
            State::Tx(since) => {
                let done = dio1 && self.radio.irq_status().unwrap_or(0) & irq::TX_DONE != 0;
                if done || now - since > TX_TIMEOUT {
                    if done {
                        self.stats.tx += 1;
                        self.stats.tx_bytes = self.stats.tx_bytes.wrapping_add((self.lens[self.head] - HEADER) as u32);
                    } else {
                        self.stats.dropped += 1;
                    }
                    self.head = (self.head + 1) % QUEUE;
                    self.count -= 1;
                    let _ = self.radio.receive();
                    // Leave the channel to whoever answers (the receiver's ack) before our next
                    // packet: back-to-back sends were what made both sides miss each other.
                    self.state = State::Backoff(now + self.slots(1, 4));
                }
            }
            State::Backoff(until) => {
                if now >= until {
                    self.state = State::Rx;
                } else {
                    // Still receiving meanwhile (the CAD may have heard a packet starting).
                    let flags = if dio1 { self.radio.irq_status().unwrap_or(0) } else { 0 };
                    if flags & irq::RX_DONE != 0 {
                        self.state = State::Rx;
                        return self.poll(now, out);
                    }
                }
            }
        }
        None
    }
}
