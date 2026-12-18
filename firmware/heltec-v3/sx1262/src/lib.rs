//! Semtech SX1262 LoRa transceiver, written from the SX1261/2 datasheet (rev 2.1).
//!
//! Blocking and small: every datasheet command we use is a method that encodes its bytes and sends
//! them over [`Hal`]; [`Sx1262::init`] runs the power-up sequence from a [`Config`]. Only the LoRa
//! packet type is supported. The hardware is reached through [`Hal`] so the same code drives the
//! Heltec V3 (ESP32-S3 + SX1262) and later an STM32WLE5's sub-GHz radio.
#![no_std]

/// The board side of the radio: SPI, BUSY, NRESET, and a delay.
pub trait Hal {
    type Error;
    /// One SPI transaction (mode 0, MSB first): asserts NSS, clocks `buf` out and replaces it with the
    /// bytes clocked in, then releases NSS.
    fn transfer(&mut self, buf: &mut [u8]) -> Result<(), Self::Error>;
    /// The BUSY line: high while the radio cannot take a command.
    fn busy(&mut self) -> bool;
    /// Drives NRESET (`false` holds the chip in reset).
    fn set_reset(&mut self, high: bool);
    fn delay_us(&mut self, us: u32);
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Spi(E),
    /// BUSY stayed high longer than [`BUSY_TIMEOUT_US`].
    Busy,
}

/// Longest wait for BUSY to drop (calibration with a TCXO start-up takes a few ms).
pub const BUSY_TIMEOUT_US: u32 = 100_000;

/// Crystal frequency; RF frequency word = f · 2^25 / F_XTAL.
pub const F_XTAL: u64 = 32_000_000;

/// Command opcodes (datasheet §11, table 11-1..11-5).
pub mod op {
    pub const SET_SLEEP: u8 = 0x84;
    pub const SET_STANDBY: u8 = 0x80;
    pub const SET_FS: u8 = 0xC1;
    pub const SET_TX: u8 = 0x83;
    pub const SET_RX: u8 = 0x82;
    pub const SET_CAD: u8 = 0xC5;
    pub const SET_RX_TX_FALLBACK_MODE: u8 = 0x93;
    pub const SET_REGULATOR_MODE: u8 = 0x96;
    pub const CALIBRATE: u8 = 0x89;
    pub const CALIBRATE_IMAGE: u8 = 0x98;
    pub const SET_PA_CONFIG: u8 = 0x95;
    pub const WRITE_REGISTER: u8 = 0x0D;
    pub const READ_REGISTER: u8 = 0x1D;
    pub const WRITE_BUFFER: u8 = 0x0E;
    pub const READ_BUFFER: u8 = 0x1E;
    pub const SET_DIO_IRQ_PARAMS: u8 = 0x08;
    pub const GET_IRQ_STATUS: u8 = 0x12;
    pub const CLEAR_IRQ_STATUS: u8 = 0x02;
    pub const SET_DIO2_AS_RF_SWITCH: u8 = 0x9D;
    pub const SET_DIO3_AS_TCXO: u8 = 0x97;
    pub const SET_RF_FREQUENCY: u8 = 0x86;
    pub const SET_PACKET_TYPE: u8 = 0x8A;
    pub const SET_TX_PARAMS: u8 = 0x8E;
    pub const SET_MODULATION_PARAMS: u8 = 0x8B;
    pub const SET_PACKET_PARAMS: u8 = 0x8C;
    pub const SET_CAD_PARAMS: u8 = 0x88;
    pub const SET_BUFFER_BASE_ADDRESS: u8 = 0x8F;
    pub const GET_STATUS: u8 = 0xC0;
    pub const GET_RSSI_INST: u8 = 0x15;
    pub const GET_RX_BUFFER_STATUS: u8 = 0x13;
    pub const GET_PACKET_STATUS: u8 = 0x14;
    pub const GET_DEVICE_ERRORS: u8 = 0x17;
    pub const CLEAR_DEVICE_ERRORS: u8 = 0x07;
}

/// Registers we touch (datasheet §12 and §15 errata).
pub mod reg {
    /// LoRa sync word, MSB at 0x0740, LSB at 0x0741.
    pub const LORA_SYNC_WORD: u16 = 0x0740;
    /// Errata §15.4: bit 2 set for normal IQ.
    pub const IQ_POLARITY: u16 = 0x0736;
    /// Errata §15.1: bit 2 cleared only for 500 kHz LoRa.
    pub const TX_MODULATION: u16 = 0x0889;
    /// Errata §15.2: bits 4:1 = 0xF for better antenna-mismatch tolerance.
    pub const TX_CLAMP_CONFIG: u16 = 0x08D8;
}

/// IRQ bits (datasheet table 13-29).
pub mod irq {
    pub const TX_DONE: u16 = 1 << 0;
    pub const RX_DONE: u16 = 1 << 1;
    pub const PREAMBLE_DETECTED: u16 = 1 << 2;
    pub const SYNC_WORD_VALID: u16 = 1 << 3;
    pub const HEADER_VALID: u16 = 1 << 4;
    pub const HEADER_ERR: u16 = 1 << 5;
    pub const CRC_ERR: u16 = 1 << 6;
    pub const CAD_DONE: u16 = 1 << 7;
    pub const CAD_DETECTED: u16 = 1 << 8;
    pub const TIMEOUT: u16 = 1 << 9;
    pub const ALL: u16 = 0x03FF;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standby {
    Rc = 0,
    Xosc = 1,
}

/// DIO3 output voltage for a TCXO (table 13-35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcxoVoltage {
    V1_6 = 0,
    V1_7 = 1,
    V1_8 = 2,
    V2_2 = 3,
    V2_4 = 4,
    V2_7 = 5,
    V3_0 = 6,
    V3_3 = 7,
}

/// LoRa bandwidth (table 13-48).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bandwidth {
    Khz7_8 = 0x00,
    Khz10_4 = 0x08,
    Khz15_6 = 0x01,
    Khz20_8 = 0x09,
    Khz31_25 = 0x02,
    Khz41_7 = 0x0A,
    Khz62_5 = 0x03,
    Khz125 = 0x04,
    Khz250 = 0x05,
    Khz500 = 0x06,
}

impl Bandwidth {
    pub fn hz(self) -> u32 {
        match self {
            Bandwidth::Khz7_8 => 7_812,
            Bandwidth::Khz10_4 => 10_417,
            Bandwidth::Khz15_6 => 15_625,
            Bandwidth::Khz20_8 => 20_833,
            Bandwidth::Khz31_25 => 31_250,
            Bandwidth::Khz41_7 => 41_667,
            Bandwidth::Khz62_5 => 62_500,
            Bandwidth::Khz125 => 125_000,
            Bandwidth::Khz250 => 250_000,
            Bandwidth::Khz500 => 500_000,
        }
    }
}

/// LoRa coding rate 4/(4+n) (table 13-49).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodingRate {
    Cr4_5 = 1,
    Cr4_6 = 2,
    Cr4_7 = 3,
    Cr4_8 = 4,
}

/// Number of symbols a CAD listens for (table 13-75).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CadSymbols {
    S1 = 0,
    S2 = 1,
    S4 = 2,
    S8 = 3,
    S16 = 4,
}

/// Everything [`Sx1262::init`] sets up.
#[derive(Clone, Debug)]
pub struct Config {
    pub frequency_hz: u32,
    /// Spreading factor 5..=12.
    pub sf: u8,
    pub bw: Bandwidth,
    pub cr: CodingRate,
    pub preamble: u16,
    pub crc: bool,
    /// Register value: 0x1424 private, 0x3444 public (LoRaWAN).
    pub sync_word: u16,
    /// Nominal output with the low-power PA table entry, see [`Sx1262::set_output_power`].
    pub power_dbm: i8,
    /// DIO3 powers a TCXO at this voltage.
    pub tcxo: Option<TcxoVoltage>,
    /// DIO2 drives the RF switch (high in TX).
    pub dio2_rf_switch: bool,
    /// DC-DC instead of LDO.
    pub dcdc: bool,
}

/// Status byte (table 13-76): chip mode and last command status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u8);

impl Status {
    /// 2 STBY_RC, 3 STBY_XOSC, 4 FS, 5 RX, 6 TX.
    pub fn chip_mode(self) -> u8 {
        (self.0 >> 4) & 7
    }
    /// 2 data available, 3 timeout, 4 processing error, 5 exec failure, 6 TX done.
    pub fn command_status(self) -> u8 {
        (self.0 >> 1) & 7
    }
}

/// From GetPacketStatus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketStatus {
    /// Average RSSI over the packet, dBm.
    pub rssi_dbm: i16,
    /// SNR in quarter dB.
    pub snr_qdb: i8,
    /// RSSI of the despread signal, dBm.
    pub signal_rssi_dbm: i16,
}

/// RF frequency word: `hz · 2^25 / 32 MHz`.
pub fn frequency_word(hz: u32) -> u32 {
    ((hz as u64) << 25).div_ceil(F_XTAL) as u32
}

/// CalibrateImage band (table 9-2) for the ISM band containing `hz`.
pub fn image_band(hz: u32) -> [u8; 2] {
    match hz {
        ..=440_000_000 => [0x6B, 0x6F],
        440_000_001..=510_000_000 => [0x75, 0x81],
        510_000_001..=787_000_000 => [0xC1, 0xC5],
        787_000_001..=870_000_000 => [0xD7, 0xDB],
        _ => [0xE1, 0xE9],
    }
}

/// Low data rate optimisation is required when a symbol lasts ≥ 16.38 ms.
pub fn needs_ldro(sf: u8, bw: Bandwidth) -> bool {
    ((1u64 << sf) * 1000) / bw.hz() as u64 >= 16
}

/// LoRa time on air in µs (datasheet §6.1.4), explicit header unless `implicit`.
pub fn time_on_air_us(cfg: &Config, len: u8, implicit: bool) -> u32 {
    let sf = cfg.sf as i64;
    let ldro = needs_ldro(cfg.sf, cfg.bw) as i64;
    let crc = if cfg.crc { 16 } else { 0 };
    let header = if implicit { 0 } else { 20 };
    let cr = cfg.cr as i64;
    let num = 8 * len as i64 + crc - 4 * sf + header + if sf < 7 { 0 } else { 8 };
    let den = 4 * (sf - 2 * ldro);
    let payload = 8 + (num.max(0) + den - 1) / den * (cr + 4);
    // Preamble + 4.25 sync symbols (+2 more for SF5/6), in quarter symbols.
    let pre4 = (cfg.preamble as i64 + if sf < 7 { 6 } else { 4 }) * 4 + 1;
    let quarters = pre4 + payload * 4;
    ((quarters as u64 * (1u64 << sf) * 1_000_000) / (4 * cfg.bw.hz() as u64)) as u32
}

pub struct Sx1262<H> {
    hal: H,
    /// Packet params kept so TX can change the payload length: preamble, header, length, CRC, IQ.
    preamble: u16,
    crc: bool,
}

impl<H: Hal> Sx1262<H> {
    pub fn new(hal: H) -> Self {
        Sx1262 { hal, preamble: 8, crc: true }
    }

    pub fn release(self) -> H {
        self.hal
    }

    pub fn hal(&mut self) -> &mut H {
        &mut self.hal
    }

    /// Pulses NRESET and waits for the chip to come up in STDBY_RC.
    pub fn reset(&mut self) -> Result<(), Error<H::Error>> {
        self.hal.set_reset(false);
        self.hal.delay_us(200);
        self.hal.set_reset(true);
        self.hal.delay_us(1000);
        self.wait_busy()
    }

    pub fn wait_busy(&mut self) -> Result<(), Error<H::Error>> {
        for _ in 0..BUSY_TIMEOUT_US / 10 {
            if !self.hal.busy() {
                return Ok(());
            }
            self.hal.delay_us(10);
        }
        Err(Error::Busy)
    }

    /// Sends one command (opcode first); the bytes clocked back replace `buf`.
    pub fn command(&mut self, buf: &mut [u8]) -> Result<(), Error<H::Error>> {
        self.wait_busy()?;
        self.hal.transfer(buf).map_err(Error::Spi)
    }

    fn cmd<const N: usize>(&mut self, mut buf: [u8; N]) -> Result<[u8; N], Error<H::Error>> {
        self.command(&mut buf)?;
        Ok(buf)
    }

    // --- operating modes (§13.1) ---

    pub fn set_sleep(&mut self, warm: bool) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_SLEEP, if warm { 0x04 } else { 0x00 }]).map(drop)
    }

    pub fn set_standby(&mut self, mode: Standby) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_STANDBY, mode as u8]).map(drop)
    }

    /// Timeout in 15.625 µs steps; 0 = none (TX until done).
    pub fn set_tx(&mut self, timeout: u32) -> Result<(), Error<H::Error>> {
        let t = timeout.to_be_bytes();
        self.cmd([op::SET_TX, t[1], t[2], t[3]]).map(drop)
    }

    /// Timeout in 15.625 µs steps; 0 = single packet, 0xFFFFFF = continuous.
    pub fn set_rx(&mut self, timeout: u32) -> Result<(), Error<H::Error>> {
        let t = timeout.to_be_bytes();
        self.cmd([op::SET_RX, t[1], t[2], t[3]]).map(drop)
    }

    /// Mode after TX/RX ends: 0x20 STDBY_RC, 0x30 STDBY_XOSC, 0x40 FS.
    pub fn set_fallback_mode(&mut self, mode: u8) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_RX_TX_FALLBACK_MODE, mode]).map(drop)
    }

    pub fn set_cad(&mut self) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_CAD]).map(drop)
    }

    pub fn set_regulator_dcdc(&mut self, dcdc: bool) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_REGULATOR_MODE, dcdc as u8]).map(drop)
    }

    /// `mask` bits: RC64k, RC13M, PLL, ADC pulse, ADC bulk N, ADC bulk P, image (0x7F = all).
    pub fn calibrate(&mut self, mask: u8) -> Result<(), Error<H::Error>> {
        self.cmd([op::CALIBRATE, mask]).map(drop)?;
        self.wait_busy()
    }

    pub fn calibrate_image(&mut self, hz: u32) -> Result<(), Error<H::Error>> {
        let [a, b] = image_band(hz);
        self.cmd([op::CALIBRATE_IMAGE, a, b]).map(drop)?;
        self.wait_busy()
    }

    /// `device_sel` is 0 for the SX1262; `pa_lut` is always 1.
    pub fn set_pa_config(&mut self, duty_cycle: u8, hp_max: u8) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_PA_CONFIG, duty_cycle, hp_max, 0x00, 0x01]).map(drop)
    }

    /// `power` is the SX1262 HP PA register value (-9..=22); `ramp` 0..=7 (10 µs .. 3.4 ms).
    pub fn set_tx_params(&mut self, power: i8, ramp: u8) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_TX_PARAMS, power.clamp(-9, 22) as u8, ramp]).map(drop)
    }

    /// Low-power HP PA setup: the datasheet's +14 dBm entry (table 13-21: duty 2, hpMax 2, power 22).
    /// Lower outputs use the same PA with the power register reduced 1:1, so the result is nominal.
    /// Clamped to ≤ 14 dBm; ramp 200 µs.
    pub fn set_output_power(&mut self, dbm: i8) -> Result<(), Error<H::Error>> {
        self.set_pa_config(0x02, 0x02)?;
        self.set_tx_params(dbm.clamp(-17, 14) + 8, 0x04)
    }

    // --- DIO and IRQ (§13.3) ---

    pub fn set_dio_irq_params(&mut self, mask: u16, dio1: u16, dio2: u16, dio3: u16) -> Result<(), Error<H::Error>> {
        let [m0, m1] = mask.to_be_bytes();
        let [a0, a1] = dio1.to_be_bytes();
        let [b0, b1] = dio2.to_be_bytes();
        let [c0, c1] = dio3.to_be_bytes();
        self.cmd([op::SET_DIO_IRQ_PARAMS, m0, m1, a0, a1, b0, b1, c0, c1]).map(drop)
    }

    pub fn irq_status(&mut self) -> Result<u16, Error<H::Error>> {
        let r = self.cmd([op::GET_IRQ_STATUS, 0, 0, 0])?;
        Ok(u16::from_be_bytes([r[2], r[3]]))
    }

    pub fn clear_irq(&mut self, mask: u16) -> Result<(), Error<H::Error>> {
        let [a, b] = mask.to_be_bytes();
        self.cmd([op::CLEAR_IRQ_STATUS, a, b]).map(drop)
    }

    pub fn set_dio2_rf_switch(&mut self, on: bool) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_DIO2_AS_RF_SWITCH, on as u8]).map(drop)
    }

    /// `delay` in 15.625 µs steps: how long the TCXO needs before it is stable.
    pub fn set_dio3_tcxo(&mut self, v: TcxoVoltage, delay: u32) -> Result<(), Error<H::Error>> {
        let d = delay.to_be_bytes();
        self.cmd([op::SET_DIO3_AS_TCXO, v as u8, d[1], d[2], d[3]]).map(drop)
    }

    // --- RF, modulation, packet (§13.4) ---

    pub fn set_rf_frequency(&mut self, hz: u32) -> Result<(), Error<H::Error>> {
        let [a, b, c, d] = frequency_word(hz).to_be_bytes();
        self.cmd([op::SET_RF_FREQUENCY, a, b, c, d]).map(drop)
    }

    pub fn set_packet_type_lora(&mut self) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_PACKET_TYPE, 0x01]).map(drop)
    }

    pub fn set_lora_modulation(&mut self, sf: u8, bw: Bandwidth, cr: CodingRate) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_MODULATION_PARAMS, sf, bw as u8, cr as u8, needs_ldro(sf, bw) as u8, 0, 0, 0, 0])?;
        // Errata §15.1.
        let v = self.read_register(reg::TX_MODULATION)?;
        let v = if bw == Bandwidth::Khz500 { v & !0x04 } else { v | 0x04 };
        self.write_register(reg::TX_MODULATION, &[v])
    }

    /// Explicit header, standard IQ.
    pub fn set_lora_packet(&mut self, preamble: u16, len: u8, crc: bool) -> Result<(), Error<H::Error>> {
        self.preamble = preamble;
        self.crc = crc;
        let [p0, p1] = preamble.to_be_bytes();
        self.cmd([op::SET_PACKET_PARAMS, p0, p1, 0x00, len, crc as u8, 0x00, 0, 0, 0]).map(drop)
    }

    /// `symbols`, detection peak/min (AN1200.48), exit 0 = CAD only / 1 = RX on detect, RX timeout.
    pub fn set_cad_params(&mut self, symbols: CadSymbols, det_peak: u8, det_min: u8, exit_rx: bool, timeout: u32) -> Result<(), Error<H::Error>> {
        let t = timeout.to_be_bytes();
        self.cmd([op::SET_CAD_PARAMS, symbols as u8, det_peak, det_min, exit_rx as u8, t[1], t[2], t[3]]).map(drop)
    }

    pub fn set_buffer_base(&mut self, tx: u8, rx: u8) -> Result<(), Error<H::Error>> {
        self.cmd([op::SET_BUFFER_BASE_ADDRESS, tx, rx]).map(drop)
    }

    // --- registers and buffer (§13.2) ---

    pub fn write_register(&mut self, addr: u16, data: &[u8]) -> Result<(), Error<H::Error>> {
        let mut buf = [0u8; 3 + 16];
        let n = data.len().min(16);
        let [a, b] = addr.to_be_bytes();
        buf[..3].copy_from_slice(&[op::WRITE_REGISTER, a, b]);
        buf[3..3 + n].copy_from_slice(&data[..n]);
        self.command(&mut buf[..3 + n])
    }

    pub fn read_register(&mut self, addr: u16) -> Result<u8, Error<H::Error>> {
        let [a, b] = addr.to_be_bytes();
        Ok(self.cmd([op::READ_REGISTER, a, b, 0, 0])?[4])
    }

    pub fn set_sync_word(&mut self, word: u16) -> Result<(), Error<H::Error>> {
        self.write_register(reg::LORA_SYNC_WORD, &word.to_be_bytes())
    }

    pub fn sync_word(&mut self) -> Result<u16, Error<H::Error>> {
        Ok(u16::from_be_bytes([self.read_register(reg::LORA_SYNC_WORD)?, self.read_register(reg::LORA_SYNC_WORD + 1)?]))
    }

    pub fn write_buffer(&mut self, offset: u8, data: &[u8]) -> Result<(), Error<H::Error>> {
        let mut buf = [0u8; 2 + 256];
        let n = data.len().min(256);
        buf[0] = op::WRITE_BUFFER;
        buf[1] = offset;
        buf[2..2 + n].copy_from_slice(&data[..n]);
        self.command(&mut buf[..2 + n])
    }

    pub fn read_buffer(&mut self, offset: u8, out: &mut [u8]) -> Result<(), Error<H::Error>> {
        let mut buf = [0u8; 3 + 256];
        let n = out.len().min(256);
        buf[0] = op::READ_BUFFER;
        buf[1] = offset;
        self.command(&mut buf[..3 + n])?;
        out[..n].copy_from_slice(&buf[3..3 + n]);
        Ok(())
    }

    // --- status (§13.5) ---

    pub fn status(&mut self) -> Result<Status, Error<H::Error>> {
        Ok(Status(self.cmd([op::GET_STATUS, 0])?[1]))
    }

    /// (payload length, start offset) of the last received packet.
    pub fn rx_buffer_status(&mut self) -> Result<(u8, u8), Error<H::Error>> {
        let r = self.cmd([op::GET_RX_BUFFER_STATUS, 0, 0, 0])?;
        Ok((r[2], r[3]))
    }

    pub fn packet_status(&mut self) -> Result<PacketStatus, Error<H::Error>> {
        let r = self.cmd([op::GET_PACKET_STATUS, 0, 0, 0, 0])?;
        Ok(decode_packet_status([r[2], r[3], r[4]]))
    }

    pub fn rssi_inst(&mut self) -> Result<i16, Error<H::Error>> {
        Ok(-(self.cmd([op::GET_RSSI_INST, 0, 0])?[2] as i16) / 2)
    }

    /// Bits: 0 RC64k, 1 RC13M, 2 PLL, 3 ADC, 4 image calibration failed, 5 XOSC start, 6 PLL lock, 8 PA ramp.
    pub fn device_errors(&mut self) -> Result<u16, Error<H::Error>> {
        let r = self.cmd([op::GET_DEVICE_ERRORS, 0, 0, 0])?;
        Ok(u16::from_be_bytes([r[2], r[3]]))
    }

    pub fn clear_device_errors(&mut self) -> Result<(), Error<H::Error>> {
        self.cmd([op::CLEAR_DEVICE_ERRORS, 0, 0]).map(drop)
    }

    // --- high level ---

    /// Reset and full LoRa setup (datasheet §14.2/14.3 order). Leaves the radio in STDBY_XOSC (the
    /// oscillator stays on between operations, so TX starts without the TCXO start-up delay) with
    /// every IRQ routed to DIO1. Returns the device errors left after calibration (0 when healthy).
    pub fn init(&mut self, c: &Config) -> Result<u16, Error<H::Error>> {
        self.reset()?;
        self.set_standby(Standby::Rc)?;
        if c.dcdc {
            self.set_regulator_dcdc(true)?;
        }
        if let Some(v) = c.tcxo {
            // 5 ms start-up; the power-on calibration ran without a clock, so redo it.
            self.set_dio3_tcxo(v, 320)?;
            self.clear_device_errors()?;
            self.calibrate(0x7F)?;
        }
        if c.dio2_rf_switch {
            self.set_dio2_rf_switch(true)?;
        }
        self.set_packet_type_lora()?;
        self.set_rf_frequency(c.frequency_hz)?;
        self.calibrate_image(c.frequency_hz)?;
        self.set_output_power(c.power_dbm)?;
        // Errata §15.2.
        let v = self.read_register(reg::TX_CLAMP_CONFIG)?;
        self.write_register(reg::TX_CLAMP_CONFIG, &[v | 0x1E])?;
        self.set_buffer_base(0, 0)?;
        self.set_lora_modulation(c.sf, c.bw, c.cr)?;
        self.set_lora_packet(c.preamble, 0xFF, c.crc)?;
        // Errata §15.4 (standard IQ).
        let v = self.read_register(reg::IQ_POLARITY)?;
        self.write_register(reg::IQ_POLARITY, &[v | 0x04])?;
        self.set_sync_word(c.sync_word)?;
        // AN1200.48 values for SF7..8; good enough as a default for all SFs here.
        self.set_cad_params(CadSymbols::S2, c.sf + 15, 10, false, 0)?;
        self.set_dio_irq_params(irq::ALL, irq::ALL, 0, 0)?;
        self.clear_irq(irq::ALL)?;
        self.set_fallback_mode(0x30)?;
        self.set_standby(Standby::Xosc)?;
        self.device_errors()
    }

    /// Loads `data` and starts TX; done when [`irq::TX_DONE`] rises (DIO1).
    pub fn transmit(&mut self, data: &[u8]) -> Result<(), Error<H::Error>> {
        let len = data.len().min(255) as u8;
        self.set_standby(Standby::Xosc)?;
        self.write_buffer(0, &data[..len as usize])?;
        self.set_lora_packet(self.preamble, len, self.crc)?;
        self.clear_irq(irq::ALL)?;
        self.set_tx(0)
    }

    /// Continuous RX; each packet raises [`irq::RX_DONE`] (with [`irq::CRC_ERR`] if bad).
    pub fn receive(&mut self) -> Result<(), Error<H::Error>> {
        self.set_standby(Standby::Xosc)?;
        self.set_lora_packet(self.preamble, 0xFF, self.crc)?;
        self.clear_irq(irq::ALL)?;
        self.set_rx(0xFF_FFFF)
    }

    /// Copies the last received packet into `out`; returns its length.
    pub fn read_packet(&mut self, out: &mut [u8]) -> Result<usize, Error<H::Error>> {
        let (len, start) = self.rx_buffer_status()?;
        let n = (len as usize).min(out.len());
        self.read_buffer(start, &mut out[..n])?;
        Ok(n)
    }

    /// Starts one CAD; ends with [`irq::CAD_DONE`], plus [`irq::CAD_DETECTED`] if LoRa was heard.
    pub fn start_cad(&mut self) -> Result<(), Error<H::Error>> {
        self.set_standby(Standby::Xosc)?;
        self.clear_irq(irq::ALL)?;
        self.set_cad()
    }
}

/// Raw GetPacketStatus bytes (RssiPkt, SnrPkt, SignalRssiPkt) to values.
pub fn decode_packet_status(r: [u8; 3]) -> PacketStatus {
    PacketStatus { rssi_dbm: -(r[0] as i16) / 2, snr_qdb: r[1] as i8, signal_rssi_dbm: -(r[2] as i16) / 2 }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// Records every transaction; answers with `reply` bytes (status 0xA2 elsewhere).
    #[derive(Default)]
    struct Mock {
        log: Vec<Vec<u8>>,
        reply: Vec<u8>,
    }

    impl Hal for Mock {
        type Error = ();
        fn transfer(&mut self, buf: &mut [u8]) -> Result<(), ()> {
            self.log.push(buf.to_vec());
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.reply.get(i).copied().unwrap_or(0xA2);
            }
            Ok(())
        }
        fn busy(&mut self) -> bool {
            false
        }
        fn set_reset(&mut self, _: bool) {}
        fn delay_us(&mut self, _: u32) {}
    }

    fn radio() -> Sx1262<Mock> {
        Sx1262::new(Mock::default())
    }

    fn cfg() -> Config {
        Config {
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
        }
    }

    #[test]
    fn frequency() {
        // 915 MHz · 2^25 / 32 MHz = 959_447_040 = 0x3930_0000.
        assert_eq!(frequency_word(915_000_000), 0x3930_0000);
        assert_eq!(frequency_word(868_000_000), 0x3640_0000);
        assert_eq!(frequency_word(434_000_000), 0x1B20_0000);
        let mut r = radio();
        r.set_rf_frequency(915_000_000).unwrap();
        assert_eq!(r.hal.log[0], [0x86, 0x39, 0x30, 0x00, 0x00]);
    }

    #[test]
    fn modulation_and_packet() {
        let mut r = radio();
        r.set_lora_modulation(7, Bandwidth::Khz250, CodingRate::Cr4_5).unwrap();
        assert_eq!(r.hal.log[0], [0x8B, 7, 0x05, 0x01, 0, 0, 0, 0, 0]);
        // Errata 15.1: read 0x0889, write it back with bit 2 set.
        assert_eq!(r.hal.log[1], [0x1D, 0x08, 0x89, 0, 0]);
        assert_eq!(r.hal.log[2], [0x0D, 0x08, 0x89, 0xA6]);
        r.set_lora_packet(8, 42, true).unwrap();
        assert_eq!(r.hal.log[3], [0x8C, 0, 8, 0, 42, 1, 0, 0, 0, 0]);
        assert!(!needs_ldro(7, Bandwidth::Khz250));
        assert!(needs_ldro(11, Bandwidth::Khz125));
        assert!(needs_ldro(12, Bandwidth::Khz125));
        assert!(!needs_ldro(10, Bandwidth::Khz125));
    }

    #[test]
    fn misc_encoding() {
        let mut r = radio();
        r.set_sync_word(0x1424).unwrap();
        r.set_dio3_tcxo(TcxoVoltage::V1_8, 320).unwrap();
        r.set_tx(0).unwrap();
        r.set_rx(0xFF_FFFF).unwrap();
        r.set_dio_irq_params(irq::ALL, irq::TX_DONE | irq::RX_DONE, 0, 0).unwrap();
        r.calibrate_image(915_000_000).unwrap();
        r.set_output_power(10).unwrap();
        r.set_output_power(22).unwrap();
        r.write_buffer(0, &[1, 2, 3]).unwrap();
        r.set_cad_params(CadSymbols::S2, 22, 10, false, 0).unwrap();
        let l = &r.hal.log;
        assert_eq!(l[0], [0x0D, 0x07, 0x40, 0x14, 0x24]);
        assert_eq!(l[1], [0x97, 0x02, 0x00, 0x01, 0x40]);
        assert_eq!(l[2], [0x83, 0, 0, 0]);
        assert_eq!(l[3], [0x82, 0xFF, 0xFF, 0xFF]);
        assert_eq!(l[4], [0x08, 0x03, 0xFF, 0x00, 0x03, 0, 0, 0, 0]);
        assert_eq!(l[5], [0x98, 0xE1, 0xE9]);
        assert_eq!(l[6], [0x95, 0x02, 0x02, 0x00, 0x01]);
        assert_eq!(l[7], [0x8E, 18, 0x04]);
        // Clamped: never above the +14 dBm table entry.
        assert_eq!(l[9], [0x8E, 22, 0x04]);
        assert_eq!(l[10], [0x0E, 0, 1, 2, 3]);
        assert_eq!(l[11], [0x88, 1, 22, 10, 0, 0, 0, 0]);
    }

    #[test]
    fn responses() {
        let mut r = radio();
        r.hal.reply = std::vec![0xA2, 0xA2, 0x12, 0x02];
        assert_eq!(r.irq_status().unwrap(), 0x1202);
        r.hal.reply = std::vec![0xA2, 0xA2, 0x5A, 0xF4, 0x60];
        let s = r.packet_status().unwrap();
        assert_eq!(s, PacketStatus { rssi_dbm: -45, snr_qdb: -12, signal_rssi_dbm: -48 });
        r.hal.reply = std::vec![0xA2, 0xA2, 0x20, 0x10];
        assert_eq!(r.rx_buffer_status().unwrap(), (0x20, 0x10));
        r.hal.reply = std::vec![0xA2, 0xA2, 0xA2, 0xA2, 0x55];
        assert_eq!(r.read_register(0x0740).unwrap(), 0x55);
        r.hal.reply = std::vec![0, 0, 0, 7, 8, 9];
        let mut out = [0u8; 3];
        r.read_buffer(0x10, &mut out).unwrap();
        assert_eq!(out, [7, 8, 9]);
        assert_eq!(r.hal.log.last().unwrap(), &[0x1E, 0x10, 0, 0, 0, 0]);
        assert_eq!(Status(0xA2).chip_mode(), 2);
        assert_eq!(Status(0xA2).command_status(), 1);
    }

    #[test]
    fn init_sequence_order() {
        let mut r = radio();
        r.hal.reply = std::vec![0xA2; 8];
        r.init(&cfg()).unwrap();
        let ops: Vec<u8> = r.hal.log.iter().map(|t| t[0]).collect();
        let pos = |o: u8| ops.iter().position(|&x| x == o).unwrap();
        assert!(pos(op::SET_REGULATOR_MODE) < pos(op::SET_DIO3_AS_TCXO));
        assert!(pos(op::SET_DIO3_AS_TCXO) < pos(op::CALIBRATE));
        assert!(pos(op::SET_PACKET_TYPE) < pos(op::SET_MODULATION_PARAMS));
        assert!(r.hal.log.iter().any(|t| t[..] == [0x0D, 0x07, 0x40, 0x14, 0x24]));
        assert!(r.hal.log.iter().any(|t| t[..] == [0x9D, 1]));
    }

    #[test]
    fn airtime() {
        // SF7/250 kHz/4:5, 8 symbols preamble, explicit header, CRC:
        // 255 bytes → 8 + ceil(2056/28)·5 = 378 payload symbols + 12.25 = 390.25 · 512 µs.
        assert_eq!(time_on_air_us(&cfg(), 255, false), 199_808);
        // 10 bytes → 8 + ceil((80+16-28+20+8)/28)·5 = 28 symbols → 40.25 · 512 µs.
        assert_eq!(time_on_air_us(&cfg(), 10, false), 20_608);
    }
}
