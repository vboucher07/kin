//! The onboard SX1262 on the RAK4631 (RAK4630 module) as a Kin interface.
//!
//! Shares the exact 4-byte link header (`to: u16 LE`, `from: u16 LE`, `0xFFFF` = broadcast) and
//! default 915 MHz SF7 / 500 kHz modem parameters with `firmware/heltec-v3`, so a RAK4631 and a
//! Heltec V3 talk over LoRa out of the box.

use embassy_nrf::gpio::{Input, Level, Output};
use embassy_nrf::spim::Spim;
use embassy_time::{Duration, Instant, block_for};
use sx1262::{Bandwidth, CodingRate, Config, Sx1262, TcxoVoltage, irq};

/// Largest LoRa payload.
const FRAME: usize = 255;
const HEADER: usize = 4;
/// Largest Kin packet on LoRa (255 - 4-byte link header).
pub const MTU: usize = FRAME - HEADER;
pub const BROADCAST: u16 = 0xFFFF;
const QUEUE: usize = 8;
/// A reception in progress (preamble/header seen) blocks TX at most this long.
const RX_GUARD: Duration = Duration::from_millis(400);
/// TX longer than this is treated as a stuck radio.
const TX_TIMEOUT: Duration = Duration::from_secs(3);

/// Default 915 MHz SF7 / 500 kHz preset matching `firmware/heltec-v3` preset 0.
pub fn default_config() -> (Config, u32) {
    let cfg = Config {
        frequency_hz: 915_000_000,
        sf: 7,
        bw: Bandwidth::Khz500,
        cr: CodingRate::Cr4_5,
        preamble: 8,
        crc: true,
        sync_word: 0x1424,
        power_dbm: 10,
        tcxo: Some(TcxoVoltage::V1_8),
        dio2_rf_switch: true,
        dcdc: true,
    };
    (cfg, 18_000)
}

pub struct Board {
    pub spi: Spim<'static>,
    pub nss: Output<'static>,
    pub busy: Input<'static>,
    pub reset: Output<'static>,
    /// Antenna switch power enable (`P1.05` on RAK4631, kept high).
    pub _rf_sw: Output<'static>,
}

impl sx1262::Hal for Board {
    type Error = embassy_nrf::spim::Error;

    fn transfer(&mut self, buf: &mut [u8]) -> Result<(), Self::Error> {
        self.nss.set_low();
        let r = self.spi.blocking_transfer_in_place(buf);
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
        block_for(Duration::from_micros(u64::from(us)));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
}

pub struct Lora {
    radio: Sx1262<Board>,
    pub dio1: Input<'static>,
    state: State,
    receiving_since: Option<Instant>,
    id: u16,
    rng_state: u64,
    queue: [[u8; FRAME]; QUEUE],
    lens: [usize; QUEUE],
    head: usize,
    count: usize,
    pub stats: Stats,
    pub ok: bool,
    slot: Duration,
}

impl Lora {
    pub fn new(board: Board, dio1: Input<'static>, cfg: &Config, id: u16, seed: u64) -> Lora {
        let mut radio = Sx1262::new(board);
        let ok = matches!(radio.init(cfg), Ok(0)) && radio.receive().is_ok();
        Lora {
            radio,
            dio1,
            state: State::Rx,
            receiving_since: None,
            id,
            rng_state: seed | 1,
            queue: [[0; FRAME]; QUEUE],
            lens: [0; QUEUE],
            head: 0,
            count: 0,
            stats: Stats::default(),
            ok,
            slot: Duration::from_micros(u64::from(sx1262::time_on_air_us(cfg, 48, false))),
        }
    }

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

    pub fn pending(&self) -> bool {
        self.ok && (self.count > 0 || self.state != State::Rx)
    }

    fn next_rand(&mut self) -> u32 {
        // xorshift64* for non-cryptographic listen-before-talk backoff jitter.
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    fn slots(&mut self, min: u32, spread: u32) -> Duration {
        self.slot * (min + self.next_rand() % spread)
    }

    pub fn poll(&mut self, now: Instant, out: &mut [u8; MTU]) -> Option<(u16, usize)> {
        if !self.ok {
            return None;
        }
        let dio1 = self.dio1.is_high();
        match self.state {
            State::Rx => {
                let flags = if dio1 || self.count > 0 {
                    self.radio.irq_status().unwrap_or(0)
                } else {
                    0
                };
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
                        return None;
                    }
                    if let Ok(ps) = self.radio.packet_status() {
                        self.stats.rssi = ps.rssi_dbm;
                        self.stats.snr_q = ps.snr_qdb;
                    }
                    self.stats.rx += 1;
                    out[..n - HEADER].copy_from_slice(&f[HEADER..n]);
                    return Some((from, n - HEADER));
                }
                if self.count > 0 {
                    if flags & (irq::PREAMBLE_DETECTED | irq::HEADER_VALID) != 0 {
                        let since = *self.receiving_since.get_or_insert(now);
                        if now - since < RX_GUARD {
                            return None;
                        }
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
                    let wait = self.slots(2, 8);
                    self.state = State::Backoff(now + wait);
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
                    } else {
                        self.stats.dropped += 1;
                    }
                    self.head = (self.head + 1) % QUEUE;
                    self.count -= 1;
                    let _ = self.radio.receive();
                    let wait = self.slots(1, 4);
                    self.state = State::Backoff(now + wait);
                }
            }
            State::Backoff(until) => {
                if now >= until {
                    self.state = State::Rx;
                } else {
                    let flags = if dio1 {
                        self.radio.irq_status().unwrap_or(0)
                    } else {
                        0
                    };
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
