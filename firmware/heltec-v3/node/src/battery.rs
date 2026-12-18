//! Battery voltage: the Heltec V3 measures VBAT through a 390k/100k divider on GPIO1 (ADC1
//! channel 0). GPIO37 high switches the divider on (V3.1 and later boards; low reads 0), so it
//! draws nothing between readings.
//!
//! The board can't tell whether a battery is plugged in: on USB with none, the charger holds
//! its output near 4.2 V, which reads as a full battery.

use esp_hal::Blocking;
use esp_hal::analog::adc::{Adc, AdcCalCurve, AdcConfig, AdcPin, Attenuation};
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};
use esp_hal::time::{Duration, Instant};

type Cal = AdcCalCurve<ADC1<'static>>;

/// VBAT per mV at the pin, ×1000: the divider's 4.9 times the 1.045 the board needs in
/// practice (Meshtastic's figure for this board; it puts a charger at 4.2 V).
const SCALE_X1000: u32 = 5121;

pub struct Battery {
    adc: Adc<'static, ADC1<'static>, Blocking>,
    pin: AdcPin<GPIO1<'static>, ADC1<'static>, Cal>,
    ctrl: Output<'static>,
    /// Smoothed battery voltage (mV), 0 before the first reading.
    mv: u32,
}

impl Battery {
    pub fn new(adc: ADC1<'static>, pin: GPIO1<'static>, ctrl: GPIO37<'static>) -> Battery {
        let mut cfg = AdcConfig::new();
        let pin = cfg.enable_pin_with_cal::<_, Cal>(pin, Attenuation::_11dB);
        Battery { adc: Adc::new(adc, cfg), pin, ctrl: Output::new(ctrl, Level::Low, OutputConfig::default()), mv: 0 }
    }

    /// Takes a reading (about 1 ms) and returns the smoothed voltage (mV).
    pub fn read(&mut self) -> u32 {
        self.ctrl.set_high();
        // The divider settles in well under a millisecond.
        let t = Instant::now();
        while t.elapsed() < Duration::from_micros(500) {}
        let mut sum = 0u32;
        for _ in 0..16 {
            sum += u32::from(self.adc.read_blocking(&mut self.pin));
        }
        self.ctrl.set_low();
        let now = sum / 16 * SCALE_X1000 / 1000;
        // A quarter of each new reading: radio bursts sag the voltage for a moment.
        self.mv = if self.mv == 0 { now } else { (self.mv * 3 + now) / 4 };
        self.mv
    }

    pub fn mv(&self) -> u32 {
        self.mv
    }
}

/// Charge left (0–100 %) from a resting Li-ion cell's voltage (mV), interpolating a typical
/// discharge curve.
pub fn percent(mv: u32) -> u8 {
    const CURVE: [(u32, u32); 11] = [
        (3300, 0),
        (3500, 5),
        (3600, 12),
        (3650, 20),
        (3700, 30),
        (3750, 40),
        (3800, 50),
        (3900, 64),
        (4000, 78),
        (4100, 90),
        (4180, 100),
    ];
    if mv <= CURVE[0].0 {
        return 0;
    }
    for w in CURVE.windows(2) {
        let ((v0, p0), (v1, p1)) = (w[0], w[1]);
        if mv < v1 {
            return (p0 + (mv - v0) * (p1 - p0) / (v1 - v0)) as u8;
        }
    }
    100
}
