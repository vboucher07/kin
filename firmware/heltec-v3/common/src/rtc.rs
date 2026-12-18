//! The boot word: 32 bytes at the top of RTC slow memory, shared by kinboot and the running app.
//! RTC memory survives software, panic and watchdog resets (not power-on or EN resets), so the
//! bootloader can count crashes without writing flash, and the app learns which slot it runs from
//! and why.

use crate::layout::Slot;
use crate::state::Why;

/// Last 32 bytes of the 8 KiB RTC slow memory. Apps must not place `.rtc_slow` data there.
pub const ADDR: usize = 0x5000_1FE0;
/// The app's last panic message survives the reset here (just below the boot word): "RTPN",
/// length u32, text. kinboot leaves it alone; the app reports it once and clears it.
pub const PANIC_ADDR: usize = 0x5000_1F00;
pub const PANIC_MAGIC: u32 = u32::from_le_bytes(*b"KNPN");
pub const PANIC_TEXT_MAX: usize = ADDR - PANIC_ADDR - 8;
pub const MAGIC: u32 = u32::from_le_bytes(*b"KNBW");

/// Set by the app just before an intentional reset (after an update, on a reboot command).
pub const FLAG_CLEAN: u32 = 1 << 0;
/// Set by the app's panic handler before it resets.
pub const FLAG_PANIC: u32 = 1 << 1;
/// Set by the app once it has run long enough to count as healthy: crashes start from zero again.
pub const FLAG_HEALTHY: u32 = 1 << 2;

/// ESP32-S3 reset reasons (`rtc_get_reset_reason`) that mean a watchdog fired.
pub fn is_watchdog_reset(reason: u32) -> bool {
    matches!(reason, 0x07 | 0x08 | 0x09 | 0x0C | 0x0E | 0x10 | 0x11 | 0x12)
}
pub const RESET_POWERON: u32 = 0x01;
pub const RESET_DEEPSLEEP: u32 = 0x05;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct BootWord {
    pub magic: u32,
    /// Abnormal resets since the app last said it was healthy.
    pub crashes: u32,
    pub flags: u32,
    /// The slot kinboot started (`Slot as u32`), 0xFF for none.
    pub slot: u32,
    /// Why kinboot chose it ([`why_code`]).
    pub why: u32,
    /// The reset reason kinboot saw.
    pub reset_reason: u32,
    /// Trial boot number (1..=TRIALS) or 0 for a confirmed image.
    pub trial: u32,
    pub check: u32,
}

impl BootWord {
    pub fn checksum(&self) -> u32 {
        // Not security: guards against random RTC contents after a cold boot.
        let words = [self.magic, self.crashes, self.flags, self.slot, self.why, self.reset_reason, self.trial];
        words.iter().fold(0x9E37_79B9u32, |h, w| (h ^ w).wrapping_mul(0x0100_0193).rotate_left(5))
    }
    pub fn valid(&self) -> bool {
        self.magic == MAGIC && self.check == self.checksum()
    }
    pub fn seal(mut self) -> Self {
        self.magic = MAGIC;
        self.check = self.checksum();
        self
    }
    pub fn slot(&self) -> Option<Slot> {
        Slot::from_index(self.slot as u8)
    }
}

/// The crash count after a reset, from the previous boot word (if valid) and the reset reason.
pub fn crashes_after_reset(prev: Option<BootWord>, reason: u32) -> u32 {
    let Some(p) = prev.filter(|p| p.valid()) else { return 0 };
    if reason == RESET_POWERON {
        return 0;
    }
    // A deliberate reboot (after an update, on request) starts the count over: the app was well
    // enough to decide to reboot, and a new image must not inherit its predecessor's crashes.
    if p.flags & FLAG_CLEAN != 0 {
        return 0;
    }
    let base = if p.flags & FLAG_HEALTHY != 0 { 0 } else { p.crashes };
    let abnormal = is_watchdog_reset(reason) || p.flags & FLAG_PANIC != 0;
    if abnormal { base.saturating_add(1) } else { base }
}

pub fn why_code(w: Why) -> u32 {
    match w {
        Why::Normal => 0,
        Why::Trial(_) => 1,
        Why::Rollback => 2,
        Why::Button => 3,
        Why::Requested => 4,
        Why::CrashLoop => 5,
        Why::NoState => 6,
        Why::Fallback => 7,
    }
}

pub fn why_from_code(c: u32, trial: u32) -> Option<Why> {
    Some(match c {
        0 => Why::Normal,
        1 => Why::Trial(trial),
        2 => Why::Rollback,
        3 => Why::Button,
        4 => Why::Requested,
        5 => Why::CrashLoop,
        6 => Why::NoState,
        7 => Why::Fallback,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(crashes: u32, flags: u32) -> Option<BootWord> {
        Some(BootWord { crashes, flags, ..Default::default() }.seal())
    }

    #[test]
    fn counts_watchdog_and_panic_resets() {
        assert_eq!(crashes_after_reset(word(1, 0), 0x07), 2); // TG0 watchdog
        assert_eq!(crashes_after_reset(word(1, FLAG_PANIC), 0x03), 2); // panic → software reset
        assert_eq!(crashes_after_reset(word(1, 0), 0x03), 1); // plain software reset
        assert_eq!(crashes_after_reset(word(2, FLAG_CLEAN | FLAG_PANIC), 0x03), 0);
        assert_eq!(crashes_after_reset(word(3, FLAG_CLEAN), 0x03), 0); // reboot after an update
        assert_eq!(crashes_after_reset(word(2, FLAG_HEALTHY), 0x07), 1);
        assert_eq!(crashes_after_reset(word(2, 0), RESET_POWERON), 0);
        assert_eq!(crashes_after_reset(None, 0x07), 0);
        let mut bad = word(5, 0).unwrap();
        bad.crashes = 9; // checksum no longer matches
        assert_eq!(crashes_after_reset(Some(bad), 0x07), 0);
    }
}
