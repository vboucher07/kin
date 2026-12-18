//! SX1262 bring-up on two Heltec V3 boards. Role at build time: `LORA_ROLE=tx` sends a numbered packet
//! every ~2 s (every 5th one 255 bytes, timed SetTx→TxDone), `rx` (default) receives, `cad` loops channel
//! activity detection and logs each detection. Settings: 915 MHz, SF7, 250 kHz, 4/5, sync word 0x1424,
//! 10 dBm nominal.
#![no_std]
#![no_main]

use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig};
use esp_hal::i2c::master::{Config as I2cConfig, I2c};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::{Instant, Rate};
use esp_hal::Blocking;
use esp_println::println;
use hv3_common::display::{self, Frame, Line, Num};
use sx1262::{irq, Bandwidth, CadSymbols, CodingRate, Config, Sx1262, TcxoVoltage};

esp_bootloader_esp_idf::esp_app_desc!();

const ROLE: &str = match option_env!("LORA_ROLE") {
    Some(r) => r,
    None => "rx",
};

const LORA: Config = Config {
    frequency_hz: 915_000_000,
    sf: 7,
    bw: Bandwidth::Khz250,
    cr: CodingRate::Cr4_5,
    preamble: 8,
    crc: true,
    sync_word: 0x1424,
    power_dbm: 10,
    tcxo: Some(TcxoVoltage::V1_8),
    dio2_rf_switch: true,
    dcdc: true,
};

struct Oled<'d>(I2c<'d, Blocking>, u32);

impl display::Bus for Oled<'_> {
    fn write(&mut self, bytes: &[u8]) {
        if self.0.write(display::ADDR, bytes).is_err() {
            self.1 += 1;
        }
    }
}

struct Board<'d> {
    spi: Spi<'d, Blocking>,
    nss: Output<'d>,
    busy: Input<'d>,
    reset: Output<'d>,
    delay: Delay,
}

impl sx1262::Hal for Board<'_> {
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
        self.delay.delay_micros(us);
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("PANIC {info}");
    loop {}
}

fn push_i(l: &mut Line, v: i32) {
    if v < 0 {
        l.push("-");
    }
    l.push(Num::dec(v.unsigned_abs()).as_str());
}

/// Quarter dB as "x.yy".
fn push_q(l: &mut Line, q: i32) {
    if q < 0 {
        l.push("-");
    }
    let a = q.unsigned_abs();
    l.push(Num::dec(a / 4).as_str()).push(".").push(Num::dec(a % 4 * 25).as_str());
}

/// Waits for DIO1 high; returns µs since `start`, or None after `timeout_ms`.
fn wait_dio1(dio1: &Input, start: Instant, timeout_ms: u64) -> Option<u64> {
    loop {
        let us = start.elapsed().as_micros();
        if dio1.is_high() {
            return Some(us);
        }
        if us > timeout_ms * 1000 {
            return None;
        }
    }
}

#[esp_hal::main]
fn main() -> ! {
    let p = esp_hal::init(esp_hal::Config::default());
    let delay = Delay::new();
    let _vext = Output::new(p.GPIO36, Level::Low, OutputConfig::default());
    let mut rst = Output::new(p.GPIO21, Level::Low, OutputConfig::default());
    delay.delay_millis(20);
    rst.set_high();
    delay.delay_millis(20);
    let i2c = I2c::new(p.I2C0, I2cConfig::default().with_frequency(Rate::from_khz(400)))
        .unwrap()
        .with_sda(p.GPIO17)
        .with_scl(p.GPIO18);
    let mut oled = Oled(i2c, 0);
    display::init(&mut oled);
    let mut f = Frame::new();

    let spi = Spi::new(p.SPI2, SpiConfig::default().with_frequency(Rate::from_mhz(8)).with_mode(Mode::_0))
        .unwrap()
        .with_sck(p.GPIO9)
        .with_mosi(p.GPIO10)
        .with_miso(p.GPIO11);
    let board = Board {
        spi,
        nss: Output::new(p.GPIO8, Level::High, OutputConfig::default()),
        busy: Input::new(p.GPIO13, InputConfig::default()),
        reset: Output::new(p.GPIO12, Level::High, OutputConfig::default()),
        delay,
    };
    let dio1 = Input::new(p.GPIO14, InputConfig::default());
    let mut radio = Sx1262::new(board);

    let mac = esp_hal::efuse::base_mac_address();
    println!("loratest role={ROLE} mac={mac}");
    let errs = radio.init(&LORA).unwrap();
    let sync = radio.sync_word().unwrap();
    let st = radio.status().unwrap();
    println!("init: device_errors={errs:#06x} sync={sync:#06x} mode={} airtime255={}us", st.chip_mode(), sx1262::time_on_air_us(&LORA, 255, false));

    let mut title = Line::new();
    title.push(" LoRa ").push(ROLE);
    f.line(0, title.as_str(), true);
    let mut l = Line::new();
    l.push("err ").push(Num::hex(errs as u32).as_str()).push(" sw ").push(Num::hex(sync as u32).as_str());
    f.line(1, l.as_str(), false);
    f.flush(&mut oled);

    match ROLE {
        "tx" => tx_loop(&mut radio, &dio1, &mut f, &mut oled, mac.as_bytes()[5]),
        "cad" => cad_loop(&mut radio, &dio1, &mut f, &mut oled),
        _ => rx_loop(&mut radio, &dio1, &mut f, &mut oled),
    }
}

type Radio<'d> = Sx1262<Board<'d>>;

/// Packet: "RT", sender MAC low byte, counter (BE u32), then bytes `i + counter`.
fn tx_loop(radio: &mut Radio, dio1: &Input, f: &mut Frame, oled: &mut Oled, id: u8) -> ! {
    let mut n = 0u32;
    let mut busy_ch = 0u32;
    let mut pkt = [0u8; 255];
    loop {
        n += 1;
        // Listen before talk: one CAD.
        radio.start_cad().unwrap();
        let _ = wait_dio1(dio1, Instant::now(), 50);
        if radio.irq_status().unwrap() & irq::CAD_DETECTED != 0 {
            busy_ch += 1;
            println!("tx: channel busy, backing off");
            radio.hal().delay.delay_millis(300);
        }
        let len = if n.is_multiple_of(5) { 255 } else { 16 };
        pkt[..2].copy_from_slice(b"RT");
        pkt[2] = id;
        pkt[3..7].copy_from_slice(&n.to_be_bytes());
        for (i, b) in pkt[7..len].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(n as u8);
        }
        radio.transmit(&pkt[..len]).unwrap();
        let t0 = Instant::now();
        let us = wait_dio1(dio1, t0, 2000);
        let flags = radio.irq_status().unwrap();
        radio.clear_irq(irq::ALL).unwrap();
        let toa = us.unwrap_or(0) as u32;
        println!("tx #{n} len={len} toa={toa}us (calc {}us) irq={flags:#06x} lbt_busy={busy_ch}", sx1262::time_on_air_us(&LORA, len as u8, false));
        let mut l = Line::new();
        l.push("sent ").push(Num::dec(n).as_str());
        f.line(2, l.as_str(), false);
        let mut l = Line::new();
        l.push("len ").push(Num::dec(len as u32).as_str()).push(if flags & irq::TX_DONE != 0 { " done" } else { " FAIL" });
        f.line(3, l.as_str(), false);
        let mut l = Line::new();
        l.push("toa ").push(Num::dec(toa).as_str()).push("us");
        f.line(4, l.as_str(), false);
        let mut l = Line::new();
        l.push("lbt busy ").push(Num::dec(busy_ch).as_str());
        f.line(5, l.as_str(), false);
        f.flush(oled);
        radio.hal().delay.delay_millis(2000 - toa / 1000);
    }
}

fn rx_loop(radio: &mut Radio, dio1: &Input, f: &mut Frame, oled: &mut Oled) -> ! {
    let (mut got, mut crc_err, mut hdr_err, mut lost, mut bad) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut last: Option<u32> = None;
    let mut buf = [0u8; 255];
    radio.receive().unwrap();
    loop {
        if wait_dio1(dio1, Instant::now(), 10_000).is_none() {
            println!("rx: nothing for 10 s (got {got})");
            continue;
        }
        let flags = radio.irq_status().unwrap();
        radio.clear_irq(flags).unwrap();
        if flags & irq::HEADER_ERR != 0 {
            hdr_err += 1;
            println!("rx: header error ({hdr_err})");
        }
        if flags & irq::RX_DONE == 0 {
            continue;
        }
        let ps = radio.packet_status().unwrap();
        if flags & irq::CRC_ERR != 0 {
            crc_err += 1;
            println!("rx: CRC error ({crc_err}) rssi={} snr={}", ps.rssi_dbm, ps.snr_qdb as f32 / 4.0);
        } else {
            let len = radio.read_packet(&mut buf).unwrap();
            let ok = len >= 7 && &buf[..2] == b"RT";
            let num = if ok { u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]]) } else { 0 };
            let pattern = ok && buf[7..len].iter().enumerate().all(|(i, &b)| b == (i as u8).wrapping_add(num as u8));
            if !pattern {
                bad += 1;
            }
            // A lower number means the sender restarted, not a loss.
            if let Some(prev) = last.filter(|&p| num > p) {
                lost += num - prev - 1;
            }
            last = Some(num);
            got += 1;
            println!(
                "rx from={:02x} #{num} len={len} rssi={}dBm snr={}dB sig={}dBm ok={pattern} got={got} lost={lost} crc_err={crc_err} hdr_err={hdr_err} bad={bad}",
                buf[2],
                ps.rssi_dbm,
                ps.snr_qdb as f32 / 4.0,
                ps.signal_rssi_dbm
            );
            let mut l = Line::new();
            l.push("#").push(Num::dec(num).as_str()).push(" got ").push(Num::dec(got).as_str());
            f.line(2, l.as_str(), false);
            let mut l = Line::new();
            l.push("len ").push(Num::dec(len as u32).as_str()).push(if pattern { " ok" } else { " BAD" });
            f.line(3, l.as_str(), false);
        }
        let mut l = Line::new();
        l.push("rssi ");
        push_i(&mut l, ps.rssi_dbm as i32);
        l.push(" dBm");
        f.line(4, l.as_str(), false);
        let mut l = Line::new();
        l.push("snr ");
        push_q(&mut l, ps.snr_qdb as i32);
        l.push(" dB");
        f.line(5, l.as_str(), false);
        let mut l = Line::new();
        l.push("crc ").push(Num::dec(crc_err).as_str()).push(" lost ").push(Num::dec(lost).as_str());
        f.line(6, l.as_str(), false);
        f.flush(oled);
    }
}

/// Cycles CAD settings in 10 s windows: (symbols, detPeak, label). AN1200.48 gives 2 symbols / 22 / 10
/// for SF7; the others trade speed for fewer false detections.
const CAD_SETS: [(CadSymbols, u8, &str); 3] = [(CadSymbols::S2, 22, "2sym/22"), (CadSymbols::S4, 22, "4sym/22"), (CadSymbols::S2, 24, "2sym/24")];

fn cad_loop(radio: &mut Radio, dio1: &Input, f: &mut Frame, oled: &mut Oled) -> ! {
    let boot = Instant::now();
    let mut window = 0usize;
    loop {
        let (sym, peak, name) = CAD_SETS[window % CAD_SETS.len()];
        radio.set_cad_params(sym, peak, 10, false, 0).unwrap();
        let (mut runs, mut hits, mut bursts, mut done_fail) = (0u32, 0u32, 0u32, 0u32);
        let mut last_hit = 0u64;
        let mut cad_us = 0u64;
        let start = boot.elapsed().as_millis();
        while boot.elapsed().as_millis() - start < 10_000 {
            radio.start_cad().unwrap();
            cad_us = wait_dio1(dio1, Instant::now(), 50).unwrap_or(0);
            let flags = radio.irq_status().unwrap();
            runs += 1;
            if flags & irq::CAD_DONE == 0 {
                done_fail += 1;
            }
            let now = boot.elapsed().as_millis();
            if flags & irq::CAD_DETECTED != 0 {
                hits += 1;
                // A burst = detections less than 100 ms apart (one packet gives several).
                if now - last_hit > 100 {
                    bursts += 1;
                    println!("cad {name}: detected at {now} ms");
                }
                last_hit = now;
            }
        }
        let mode = radio.status().unwrap().chip_mode();
        println!("cad {name}: runs={runs} hits={hits} bursts={bursts} no_done={done_fail} cad_time={cad_us}us mode_after={mode}");
        let mut l = Line::new();
        l.push(name);
        f.line(2, l.as_str(), false);
        let mut l = Line::new();
        l.push("runs ").push(Num::dec(runs).as_str());
        f.line(3, l.as_str(), false);
        let mut l = Line::new();
        l.push("hits ").push(Num::dec(hits).as_str()).push(" b ").push(Num::dec(bursts).as_str());
        f.line(4, l.as_str(), false);
        f.flush(oled);
        window += 1;
    }
}
