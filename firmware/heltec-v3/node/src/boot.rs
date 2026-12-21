//! The app's side of kinboot: what it booted and why (the RTC boot word),
//! confirming a trial image, asking for recovery, rebooting cleanly, and the boot-state records.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_storage::FlashStorage;
use hv3_common::layout::{self, Slot};
use hv3_common::rtc::{self, BootWord};
use hv3_common::state::{Mark, SlotState, Why};
pub use kinboot_core::BootState;
use kinboot_core::Flash as CoreFlash;

pub type Flash = FlashStorage<'static>;

/// What kinboot told us (from the RTC boot word).
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    /// None when started by another bootloader (e.g. espflash's IDF one).
    pub slot: Option<Slot>,
    pub why: Option<Why>,
    pub crashes: u32,
    pub reset_reason: u32,
}

fn word() -> BootWord {
    // SAFETY: fixed RTC slow memory address reserved for the boot word (hv3_common::rtc).
    unsafe { core::ptr::read_volatile(rtc::ADDR as *const BootWord) }
}

fn set_word(w: BootWord) {
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile(rtc::ADDR as *mut BootWord, w.seal()) }
}

pub fn info() -> BootInfo {
    let w = word();
    if !w.valid() {
        return BootInfo {
            slot: None,
            why: None,
            crashes: 0,
            reset_reason: 0,
        };
    }
    BootInfo {
        slot: w.slot(),
        why: rtc::why_from_code(w.why, w.trial),
        crashes: w.crashes,
        reset_reason: w.reset_reason,
    }
}

fn set_flag(flag: u32) {
    let mut w = word();
    if w.valid() {
        w.flags |= flag;
        set_word(w);
    }
}

/// The app has run long enough: crashes count from zero again.
pub fn mark_healthy() {
    set_flag(rtc::FLAG_HEALTHY);
}

/// An intentional reset (after an update, on request): not counted as a crash.
pub fn reboot() -> ! {
    set_flag(rtc::FLAG_CLEAN);
    esp_hal::system::software_reset()
}

/// Keeps a panic message for the next boot ([`take_panic`]).
pub fn save_panic(text: &[u8]) {
    let n = text.len().min(rtc::PANIC_TEXT_MAX);
    let base = rtc::PANIC_ADDR as *mut u8;
    // SAFETY: RTC slow memory reserved for this (hv3_common::rtc), byte writes.
    unsafe {
        for (i, b) in text[..n].iter().enumerate() {
            core::ptr::write_volatile(base.add(8 + i), *b);
        }
        core::ptr::write_volatile(base.add(4) as *mut u32, n as u32);
        core::ptr::write_volatile(base as *mut u32, rtc::PANIC_MAGIC);
    }
}

/// The previous run's panic message, if it panicked; cleared once taken.
pub fn take_panic(out: &mut [u8; rtc::PANIC_TEXT_MAX]) -> Option<&str> {
    let base = rtc::PANIC_ADDR as *mut u8;
    // SAFETY: as above.
    unsafe {
        if core::ptr::read_volatile(base as *const u32) != rtc::PANIC_MAGIC {
            return None;
        }
        core::ptr::write_volatile(base as *mut u32, 0);
        let n = (core::ptr::read_volatile(base.add(4) as *const u32) as usize).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = core::ptr::read_volatile(base.add(8 + i));
        }
        Some(core::str::from_utf8(&out[..n]).unwrap_or("<garbled>"))
    }
}

/// Called by the panic handler: counted as a crash by kinboot.
pub fn panic_reset() -> ! {
    set_flag(rtc::FLAG_PANIC);
    esp_hal::system::software_reset()
}

/// Adapts the ESP HAL flash to the portable boot-state store.
pub struct FlashPort<'a>(pub &'a mut Flash);

impl CoreFlash for FlashPort<'_> {
    type Error = ();

    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), Self::Error> {
        ReadNorFlash::read(self.0, offset, out).map_err(|_| ())
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error> {
        NorFlash::erase(self.0, offset, offset + len).map_err(|_| ())
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Self::Error> {
        NorFlash::write(self.0, offset, data).map_err(|_| ())
    }

    fn erase_size(&self) -> u32 {
        <Flash as NorFlash>::ERASE_SIZE as u32
    }

    fn write_size(&self) -> u32 {
        <Flash as NorFlash>::WRITE_SIZE as u32
    }
}

pub fn read(flash: &mut Flash) -> BootState {
    BootState::read(&mut FlashPort(flash), &layout::Heltec)
}

pub fn write_mark(flash: &mut Flash, st: &mut BootState, mark: Mark) -> bool {
    st.write_mark(&mut FlashPort(flash), &layout::Heltec, mark)
}

pub fn write_record(
    flash: &mut Flash,
    st: &mut BootState,
    rec: kinboot_core::state::Record,
) -> bool {
    st.write_record(&mut FlashPort(flash), &layout::Heltec, rec)
}

/// Confirms the running image if it is on trial, and writes a first record on a board flashed
/// over USB (so later updates know which slot is live). Returns true if a trial was confirmed.
pub fn confirm(flash: &mut Flash, st: &mut BootState, info: &BootInfo) -> bool {
    let Some(slot @ (Slot::A | Slot::B)) = info.slot else {
        return false;
    };
    if st.rec.is_none() {
        let rec = st.folded(Some(slot));
        write_record(flash, st, rec);
        return false;
    }
    if st.slot_state(slot) == SlotState::Pending {
        return write_mark(flash, st, Mark::Confirmed(slot));
    }
    false
}

/// Reboots into the recovery image once.
pub fn reboot_to_recovery(flash: &mut Flash, st: &mut BootState, info: &BootInfo) -> ! {
    if st.rec.is_none() {
        let rec = st.folded(info.slot);
        write_record(flash, st, rec);
    }
    if st.marks.get(Mark::RecoveryRequest) == 0 {
        // 32 requests used up in this record: start a fresh one.
        let rec = st.folded(info.slot);
        write_record(flash, st, rec);
    }
    write_mark(flash, st, Mark::RecoveryRequest);
    reboot()
}
