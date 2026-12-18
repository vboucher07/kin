//! The OLED status screen, 21 × 8 characters in the 5×7 font:
//!
//! ```text
//! 0  ▓lora-1        B 2h05m▓   title: node name, running slot, uptime (or TRIAL n/3, ROLLBACK, REC)
//! 1  USB  ▂▄▆█ PC linked       one line per interface: name, signal bars, and a field that
//! 2  WiFi ▂▄▆_ -54 dBm         cycles every 5 s through status → signal → speed → traffic
//! 3  BLE  ▂▄__ 2M 11.2ms       (views with nothing to say are skipped; an interface that is
//! 4  LoRa ▂▄▆█ ↓1.2k ↑340/s    off just says so)
//!    ─────────────────────
//! 5  ping #12 BLE +201ms       console: the last three events (pings, messages, sessions,
//! 6  session up via BLE        updates, boot); a progress bar on line 7 during an update
//! 7  [##########          ]
//! ```

use esp_hal::Blocking;
use esp_hal::i2c::master::I2c;
use hv3_common::display::{self, COLS5, Frame, Line, Num};

/// Seconds each view of an interface line stays up.
const VIEW_SECS: u32 = 5;
const CONSOLE: usize = 3;

pub struct Oled {
    i2c: I2c<'static, Blocking>,
    pub errors: u32,
}

impl display::Bus for Oled {
    fn write(&mut self, bytes: &[u8]) {
        if self.i2c.write(display::ADDR, bytes).is_err() {
            self.errors = self.errors.wrapping_add(1);
        }
    }
}

impl Oled {
    pub fn new(i2c: I2c<'static, Blocking>) -> Oled {
        let mut o = Oled { i2c, errors: 0 };
        display::init(&mut o);
        o
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// Not configured or not working: the line just says the status.
    Off,
    /// Trying (joining, advertising, no PC yet).
    Waiting,
    Up,
}

/// One interface line. main.rs fills it in; the screen cycles through its views.
pub struct Iface {
    pub label: &'static str,
    pub link: Link,
    /// What it's doing ("PC linked", "advertising", "listening").
    pub status: Line,
    /// Received signal strength (dBm), if the medium has one; drawn as bars and in a view.
    pub rssi: Option<i16>,
    /// Shown after the dBm (LoRa's SNR).
    pub signal_note: Line,
    /// Link settings and speed ("921.6 kbaud", "2M 11.2ms", "SF5 500k").
    pub speed: Line,
    /// Bytes received and sent since boot (main.rs counts; the screen derives the rates).
    pub rx_bytes: u32,
    pub tx_bytes: u32,
    /// dBm for full bars and for none.
    strong: i16,
    weak: i16,
    last: (u32, u32),
    rate: (u32, u32),
}

impl Iface {
    pub const fn new(label: &'static str, strong: i16, weak: i16) -> Iface {
        Iface {
            label,
            link: Link::Off,
            status: Line::new(),
            rssi: None,
            signal_note: Line::new(),
            speed: Line::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            strong,
            weak,
            last: (0, 0),
            rate: (0, 0),
        }
    }

    /// Bars 0–4 from the RSSI; a link without one shows full bars when up.
    fn bars(&self) -> u8 {
        match (self.link, self.rssi) {
            (Link::Off, _) => 0,
            (Link::Up, None) => 4,
            (Link::Waiting, None) => 0,
            (_, Some(r)) => {
                let span = i32::from(self.strong - self.weak).max(1);
                let v = (i32::from(r - self.weak) * 4 + span / 2) / span;
                v.clamp(if self.link == Link::Up { 1 } else { 0 }, 4) as u8
            }
        }
    }

    /// Once a second: bytes/s over the last second, smoothed (half old, half new).
    fn tick(&mut self) {
        let d = (self.rx_bytes.wrapping_sub(self.last.0), self.tx_bytes.wrapping_sub(self.last.1));
        self.last = (self.rx_bytes, self.tx_bytes);
        self.rate = ((self.rate.0 + d.0).div_ceil(2), (self.rate.1 + d.1).div_ceil(2));
        if d == (0, 0) && self.rate.0 + self.rate.1 < 4 {
            self.rate = (0, 0);
        }
    }

    /// The text for view `v` of this line, or None if that view has nothing to show.
    fn view(&self, v: usize, out: &mut Line) -> bool {
        match v {
            0 => {
                out.push(self.status.as_str());
            }
            1 => {
                let Some(r) = self.rssi else { return false };
                if r < 0 {
                    out.push("-");
                }
                out.push(Num::dec(u32::from(r.unsigned_abs())).as_str()).push(" dBm");
                if self.signal_note.chars() > 0 {
                    out.push(" ").push(self.signal_note.as_str());
                }
            }
            2 => {
                if self.speed.chars() == 0 {
                    return false;
                }
                out.push(self.speed.as_str());
            }
            _ => {
                if self.link != Link::Up && self.rate == (0, 0) {
                    return false;
                }
                out.push("↓");
                bytes(out, self.rate.0);
                out.push(" ↑");
                bytes(out, self.rate.1);
                out.push("/s");
            }
        }
        true
    }
}

/// "340", "1.2k", "14k", "1.1M" (bytes).
fn bytes(out: &mut Line, v: u32) {
    match v {
        0..1000 => out.push(Num::dec(v).as_str()),
        1000..10_000 => out.push(Num::dec(v / 1000).as_str()).push(".").push(Num::dec(v / 100 % 10).as_str()).push("k"),
        10_000..1_000_000 => out.push(Num::dec(v / 1000).as_str()).push("k"),
        _ => out.push(Num::dec(v / 1_000_000).as_str()).push(".").push(Num::dec(v / 100_000 % 10).as_str()).push("M"),
    };
}

/// Signal bars, 11 pixels: four bars 2 pixels wide with 1-pixel gaps, rising left to right
/// (heights 2, 4, 5, 7); an unlit bar is a single dot on the baseline.
fn bars_glyph(n: u8) -> [u8; 11] {
    let mut g = [0u8; 11];
    for i in 0..4u8 {
        let x = usize::from(i) * 3;
        if i < n {
            let h = [2, 4, 5, 7][usize::from(i)];
            let col = (0x7Fu8 >> (7 - h)) << (7 - h);
            g[x] = col;
            g[x + 1] = col;
        } else {
            g[x] = 0x40;
        }
    }
    g
}

/// A battery, 12 pixels (11 and a gap): a 7-pixel outline with a nub on the right and, one
/// pixel inside it, a bar of six columns filled with the charge (one lit from 1 %).
fn battery_glyph(pct: u8) -> [u8; 12] {
    let fill = (u32::from(pct) * 6).div_ceil(100) as usize;
    let mut g = [0u8; 12];
    g[0] = 0x7F;
    g[1] = 0x41;
    for (i, c) in g[2..8].iter_mut().enumerate() {
        *c = if i < fill { 0x5D } else { 0x41 };
    }
    g[8] = 0x41;
    g[9] = 0x7F;
    g[10] = 0x1C;
    g
}

/// Everything the screen shows; main.rs updates it, [`Screen::draw`] renders it once a second.
pub struct Screen {
    pub name: Line,
    pub slot: &'static str,
    /// Boot status when it matters (TRIAL 1/3, ROLLBACK, REC CRASH); empty when all is well.
    pub boot: Line,
    pub uptime_s: u32,
    /// Battery charge (%), drawn as an icon and a number in the title.
    pub battery: Option<u8>,
    pub ifaces: [Iface; 4],
    console: [Line; CONSOLE],
    /// The console's ping line (repeated pings rewrite it in place while it is on screen):
    /// its index in `console` and the last ping's time (ms).
    ping: Option<(usize, u64)>,
    pub progress: Option<(u32, u32)>,
    frame: Frame,
    ticks: u32,
}

pub const USB: usize = 0;
pub const WIFI: usize = 1;
pub const BLE: usize = 2;
pub const LORA: usize = 3;

impl Screen {
    pub const fn new() -> Screen {
        Screen {
            name: Line::new(),
            slot: "?",
            boot: Line::new(),
            uptime_s: 0,
            battery: None,
            ifaces: [
                Iface::new("USB", 0, 0),
                Iface::new("WiFi", -55, -90),
                Iface::new("BLE", -55, -95),
                Iface::new("LoRa", -60, -120),
            ],
            console: [const { Line::new() }; CONSOLE],
            ping: None,
            progress: None,
            frame: Frame::new(),
            ticks: 0,
        }
    }

    /// Adds a console line (the oldest scrolls off).
    pub fn print(&mut self, s: &str) {
        self.console.rotate_left(1);
        self.console[CONSOLE - 1] = Line::new();
        self.console[CONSOLE - 1].push(s);
        // The ping line moved up one, or scrolled off.
        self.ping = self.ping.and_then(|(i, at)| i.checked_sub(1).map(|i| (i, at)));
    }

    /// A ping answered (sequence number, interface name, now in ms): repeated pings update one
    /// line, where it is, with the time since the previous one instead of filling the console.
    pub fn ping(&mut self, seq: u64, via: &str, now_ms: u64) {
        let mut l = Line::new();
        l.push("ping #").push(Num::dec(seq as u32).as_str()).push(" ").push(via);
        match self.ping {
            Some((i, at)) => {
                let gap = (now_ms - at).min(99_999) as u32;
                l.push(" +").push(Num::dec(gap).as_str()).push("ms");
                self.console[i] = l;
                self.ping = Some((i, now_ms));
            }
            None => {
                self.print(l.as_str());
                self.ping = Some((CONSOLE - 1, now_ms));
            }
        }
    }

    /// The last drawn framebuffer (8 pages of 128 columns), for `rtr fw screen`.
    pub fn framebuffer(&self) -> &[u8] {
        &self.frame.buf
    }

    pub fn draw(&mut self, oled: &mut Oled) {
        self.ticks = self.ticks.wrapping_add(1);
        for i in &mut self.ifaces {
            i.tick();
        }
        let f = &mut self.frame;

        // Title: name left; battery, slot and uptime (or the boot status) right.
        let mut status = Line::new();
        status.push(self.slot).push(" ");
        if self.boot.chars() > 0 {
            status.push(self.boot.as_str());
        } else {
            uptime(&mut status, self.uptime_s);
        }
        // The battery number goes when it would run into the name (the icon stays).
        let mut right = Line::new();
        if let Some(b) = self.battery {
            let mut pct = Line::new();
            pct.push(Num::dec(u32::from(b)).as_str()).push("% ");
            if self.name.chars() + 1 + 2 + pct.chars() + status.chars() <= COLS5 {
                right.push(pct.as_str());
            }
        }
        right.push(status.as_str());
        f.line5(0, self.name.as_str(), true);
        let at = COLS5.saturating_sub(right.chars());
        f.text5(at, 0, right.as_str(), true);
        if let Some(b) = self.battery
            && at >= 2
        {
            // Two cells before the number, lit on a dark patch of the (inverted) title so a full
            // battery reads as full.
            let mut g = [0u8; 13];
            g[1..].copy_from_slice(&battery_glyph(b));
            f.columns((at - 2) * 6 - 1, 0, &g);
        }

        // Interfaces: the view index advances every VIEW_SECS, skipping empty views.
        let step = (self.uptime_s / VIEW_SECS) as usize;
        for (k, i) in self.ifaces.iter().enumerate() {
            let row = 1 + k;
            f.clear_row(row);
            f.text5(0, row, i.label, false);
            // Bars after the 4-character label, the field from column 7 (14 characters).
            f.columns(4 * 6 + 3, row, &bars_glyph(i.bars()));
            let mut l = Line::new();
            if i.link == Link::Off {
                l.push(i.status.as_str());
            } else {
                for n in 0..4 {
                    if i.view((step + n) % 4, &mut l) {
                        break;
                    }
                }
            }
            f.text5(7, row, l.as_str(), false);
        }
        f.rule(4, 7);

        // Console, and the progress bar during an update.
        let lines = if self.progress.is_some() { CONSOLE - 1 } else { CONSOLE };
        for (k, l) in self.console[CONSOLE - lines..].iter().enumerate() {
            f.line5(5 + k, l.as_str(), false);
        }
        if let Some((done, total)) = self.progress {
            f.bar(7, done, total);
        }
        f.flush(oled);
    }
}

/// "45s", "12m", "2h05m", "3d04h".
fn uptime(out: &mut Line, s: u32) {
    let two = |out: &mut Line, v: u32| {
        if v < 10 {
            out.push("0");
        }
        out.push(Num::dec(v).as_str());
    };
    match s {
        0..60 => {
            out.push(Num::dec(s).as_str()).push("s");
        }
        60..3600 => {
            out.push(Num::dec(s / 60).as_str()).push("m");
        }
        3600..86_400 => {
            out.push(Num::dec(s / 3600).as_str()).push("h");
            two(out, s / 60 % 60);
            out.push("m");
        }
        _ => {
            out.push(Num::dec(s / 86_400).as_str()).push("d");
            two(out, s / 3600 % 24);
            out.push("h");
        }
    }
}
