//! The board's 128×64 SSD1306 OLED (I²C address 0x3C): a framebuffer with 8×8 text, and the
//! controller's command sequences. The bus is a trait so kinboot (bit-banged I²C) and the node firmware
//! (esp-hal I²C) share the drawing code. Layout: 8 text rows ("pages") of 16 characters.

use crate::font::{FONT5X7, FONT8X8};

pub const WIDTH: usize = 128;
pub const HEIGHT: usize = 64;
pub const PAGES: usize = HEIGHT / 8;
pub const COLS: usize = WIDTH / 8;
/// Columns of the small font ([`Frame::text5`]).
pub const COLS5: usize = WIDTH / 6;
pub const ADDR: u8 = 0x3C;

/// One I²C write transaction to the display: `bytes[0]` is the control byte (0x00 commands, 0x40 data).
pub trait Bus {
    fn write(&mut self, bytes: &[u8]);
}

/// SSD1306 power-up sequence for the Heltec's 128×64 panel with its internal charge pump.
const INIT: &[u8] = &[
    0x00, // control: command stream
    0xAE, // display off
    0xD5, 0x80, // clock divide / oscillator
    0xA8, 0x3F, // multiplex 64
    0xD3, 0x00, // display offset 0
    0x40, // start line 0
    0x8D, 0x14, // charge pump on
    0x20, 0x00, // horizontal addressing
    0xA1, // segment remap: column 127 = SEG0 (panel mounted rotated)
    0xC8, // COM scan descending
    0xDA, 0x12, // COM pins: alternative, no remap
    0x81, 0xCF, // contrast
    0xD9, 0xF1, // pre-charge
    0xDB, 0x40, // VCOMH deselect level
    0xA4, // display follows RAM
    0xA6, // normal (not inverted)
    0xAF, // display on
];

pub fn init(bus: &mut dyn Bus) {
    bus.write(INIT);
}

pub fn set_power(bus: &mut dyn Bus, on: bool) {
    bus.write(&[0x00, if on { 0xAF } else { 0xAE }]);
}

pub struct Frame {
    pub buf: [u8; WIDTH * PAGES],
}

impl Default for Frame {
    fn default() -> Self {
        Self::new()
    }
}

impl Frame {
    pub const fn new() -> Self {
        Frame { buf: [0; WIDTH * PAGES] }
    }

    pub fn clear(&mut self) {
        self.buf.fill(0);
    }

    pub fn clear_row(&mut self, row: usize) {
        if row < PAGES {
            self.buf[row * WIDTH..(row + 1) * WIDTH].fill(0);
        }
    }

    /// Draws `s` on text row `row` (0..8) from character column `col` (0..16); clipped at the edge.
    /// `invert` draws light-on-dark text as dark-on-light (for titles).
    pub fn text(&mut self, col: usize, row: usize, s: &str, invert: bool) {
        if row >= PAGES {
            return;
        }
        for (i, ch) in s.bytes().enumerate() {
            let c = col + i;
            if c >= COLS {
                break;
            }
            let glyph = FONT8X8.get(ch.wrapping_sub(0x20) as usize).unwrap_or(&FONT8X8[b'?' as usize - 0x20]);
            let o = row * WIDTH + c * 8;
            for (x, g) in glyph.iter().enumerate() {
                self.buf[o + x] = if invert { !g } else { *g };
            }
        }
    }

    /// Draws `s` in the small font on text row `row` from column `col` (0..[`COLS5`], 6 pixels
    /// each); clipped at the edge. A few non-ASCII symbols have glyphs ([`symbol`]); other
    /// characters show as `?`. Returns the column after the text.
    pub fn text5(&mut self, col: usize, row: usize, s: &str, invert: bool) -> usize {
        let mut c = col;
        if row >= PAGES {
            return c;
        }
        for ch in s.chars() {
            if c >= COLS5 {
                break;
            }
            let glyph = match ch {
                ' '..='~' => FONT5X7[ch as usize - 0x20],
                _ => symbol(ch).unwrap_or(FONT5X7[b'?' as usize - 0x20]),
            };
            let o = row * WIDTH + c * 6;
            // Five glyph columns and a blank one (inverted: lit).
            for (x, g) in glyph.iter().chain(&[0]).enumerate() {
                if o + x < (row + 1) * WIDTH {
                    self.buf[o + x] = if invert { !g } else { *g };
                }
            }
            c += 1;
        }
        c
    }

    /// A whole row in the small font, cleared first (inverted: a solid bar).
    pub fn line5(&mut self, row: usize, s: &str, invert: bool) {
        self.clear_row(row);
        if invert && row < PAGES {
            self.buf[row * WIDTH..(row + 1) * WIDTH].fill(0xFF);
        }
        self.text5(0, row, s, invert);
    }

    /// Raw columns (bit 0 at the top) at pixel `x` of text row `row`.
    pub fn columns(&mut self, x: usize, row: usize, cols: &[u8]) {
        for (i, c) in cols.iter().enumerate() {
            if row < PAGES && x + i < WIDTH {
                self.buf[row * WIDTH + x + i] = *c;
            }
        }
    }

    /// Sets pixel row `bit` (0 top .. 7 bottom) of text row `row` across the screen: a rule.
    pub fn rule(&mut self, row: usize, bit: u8) {
        if row < PAGES {
            for b in &mut self.buf[row * WIDTH..(row + 1) * WIDTH] {
                *b |= 1 << bit;
            }
        }
    }

    /// A whole row: text, padded to the full width (so an inverted title is a solid bar).
    pub fn line(&mut self, row: usize, s: &str, invert: bool) {
        self.clear_row(row);
        if invert {
            self.text(0, row, "                ", true);
        }
        self.text(0, row, s, invert);
    }

    /// A progress bar across text row `row`, `done` of `total`.
    pub fn bar(&mut self, row: usize, done: u32, total: u32) {
        if row >= PAGES {
            return;
        }
        let filled = if total == 0 { 0 } else { ((done as u64 * (WIDTH as u64 - 4)) / total as u64) as usize };
        let o = row * WIDTH;
        for x in 0..WIDTH {
            self.buf[o + x] = match x {
                0 | 127 => 0x7E,
                1 | 126 => 0x42,
                _ if x - 2 < filled => 0x5A,
                _ => 0x42,
            };
        }
    }

    /// Sends the framebuffer, one page per transaction (keeps each I²C transfer short).
    pub fn flush(&self, bus: &mut dyn Bus) {
        bus.write(&[0x00, 0x21, 0, (WIDTH - 1) as u8, 0x22, 0, (PAGES - 1) as u8]);
        let mut chunk = [0u8; 1 + WIDTH];
        chunk[0] = 0x40;
        for page in self.buf.chunks(WIDTH) {
            chunk[1..].copy_from_slice(page);
            bus.write(&chunk);
        }
    }
}

/// Glyphs for the few symbols the status screen uses (5 columns, bit 0 at the top).
pub fn symbol(ch: char) -> Option<[u8; 5]> {
    Some(match ch {
        '↓' => [0x10, 0x20, 0x7F, 0x20, 0x10],
        '↑' => [0x04, 0x02, 0x7F, 0x02, 0x04],
        '·' => [0x00, 0x00, 0x08, 0x00, 0x00],
        '…' => [0x40, 0x00, 0x40, 0x00, 0x40],
        _ => return None,
    })
}

/// Formats small numbers without `core::fmt` (keeps kinboot small).
pub struct Num {
    buf: [u8; 12],
    start: usize,
}

impl Num {
    pub fn dec(mut v: u32) -> Num {
        let mut buf = [b'0'; 12];
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        Num { buf, start: i }
    }
    pub fn hex(v: u32) -> Num {
        let mut buf = [b'0'; 12];
        for i in 0..8 {
            let d = ((v >> (28 - 4 * i)) & 0xF) as u8;
            buf[4 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        }
        Num { buf, start: 4 }
    }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[self.start..]).unwrap_or("?")
    }
}

/// Concatenates short strings into a fixed buffer, for a 16-character row.
/// A short text line (32 bytes: a full small-font row, a few multi-byte symbols included).
pub struct Line {
    buf: [u8; LINE],
    len: usize,
}

const LINE: usize = 32;

impl Default for Line {
    fn default() -> Self {
        Self::new()
    }
}

impl Line {
    pub const fn new() -> Line {
        Line { buf: [b' '; LINE], len: 0 }
    }
    /// Appends `s`, whole characters only (what doesn't fit is dropped).
    pub fn push(&mut self, s: &str) -> &mut Self {
        for ch in s.chars() {
            let n = ch.len_utf8();
            if self.len + n > LINE {
                break;
            }
            ch.encode_utf8(&mut self.buf[self.len..self.len + n]);
            self.len += n;
        }
        self
    }
    /// Characters in the line.
    pub fn chars(&self) -> usize {
        self.as_str().chars().count()
    }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_lines() {
        assert_eq!(Num::dec(0).as_str(), "0");
        assert_eq!(Num::dec(4_294_967_295).as_str(), "4294967295");
        assert_eq!(Num::hex(0xdead_beef).as_str(), "deadbeef");
        let mut l = Line::new();
        l.push("slot ").push("A").push(" v").push(Num::dec(12).as_str());
        assert_eq!(l.as_str(), "slot A v12");
        l.push("0123456789012345678901234");
        assert_eq!(l.as_str().len(), LINE);
        // Whole characters only: a 3-byte arrow that doesn't fit is left out.
        let mut l = Line::new();
        l.push("0123456789012345678901234567890").push("↓");
        assert_eq!(l.as_str().len(), 31);
        assert_eq!(Line::new().push("a↓b").chars(), 3);
    }

    #[test]
    fn small_font_and_symbols() {
        let mut f = Frame::new();
        assert_eq!(f.text5(0, 1, "A↓", false), 2);
        let o = WIDTH;
        assert_eq!(&f.buf[o..o + 5], &FONT5X7[(b'A' - 0x20) as usize]);
        assert_eq!(f.buf[o + 5], 0);
        assert_eq!(&f.buf[o + 6..o + 11], &symbol('↓').unwrap());
        // Clipped at 21 columns: the last column's 6th pixel would be pixel 126, the 22nd
        // character is not drawn.
        let mut f = Frame::new();
        assert_eq!(f.text5(20, 0, "xy", false), COLS5);
    }

    #[test]
    fn text_draws_glyph_columns() {
        let mut f = Frame::new();
        f.text(1, 2, "!", false);
        let o = 2 * WIDTH + 8;
        assert_eq!(&f.buf[o..o + 8], &FONT8X8[1]);
        f.text(15, 0, "ab", false); // clipped
        assert_eq!(f.buf[WIDTH - 8..WIDTH], FONT8X8[(b'a' - 0x20) as usize]);
    }
}
