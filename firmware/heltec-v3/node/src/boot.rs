//! The app's side of kinboot (docs/bootloader.md): what it booted and why (the RTC boot word),
//! confirming a trial image, asking for recovery, rebooting cleanly, and the boot-state records.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_storage::FlashStorage;
use hv3_common::layout::{self, Slot};
use hv3_common::rtc::{self, BootWord};
use hv3_common::state::{self, Mark, Marks, Record, SlotInfo, SlotState, Why};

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
        return BootInfo { slot: None, why: None, crashes: 0, reset_reason: 0 };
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

/// The boot state as found in flash.
#[derive(Clone, Copy, Debug)]
pub struct BootState {
    pub rec: Option<Record>,
    /// Sector holding `rec` (0 or 1).
    pub idx: usize,
    pub marks: Marks,
}

impl BootState {
    pub fn read(flash: &mut Flash) -> BootState {
        let mut s = [[0xFFu8; 288]; 2];
        for (i, buf) in s.iter_mut().enumerate() {
            if ReadNorFlash::read(flash, layout::STATE[i], buf).is_err() {
                buf.fill(0xFF);
            }
        }
        match state::current([&s[0], &s[1]]) {
            Some((rec, idx, marks)) => BootState { rec: Some(rec), idx, marks },
            None => BootState { rec: None, idx: 1, marks: Marks::ERASED },
        }
    }

    /// A slot's state with the marks applied.
    pub fn slot_state(&self, slot: Slot) -> SlotState {
        match &self.rec {
            Some(r) => self.marks.effective(r, slot),
            None => SlotState::Empty,
        }
    }

    pub fn slot_info(&self, slot: Slot) -> SlotInfo {
        self.rec.map_or(SlotInfo::EMPTY, |r| r.slots[slot as usize])
    }

    /// Programs one mark in the current sector (bits only go from 1 to 0: no erase).
    pub fn write_mark(&mut self, flash: &mut Flash, mark: Mark) -> bool {
        if self.rec.is_none() {
            return false;
        }
        let v = self.marks.next(mark);
        let ok = NorFlash::write(flash, layout::STATE[self.idx] + mark.offset(), &v.to_le_bytes()).is_ok();
        if ok {
            self.marks.0[mark.index()] = v;
        }
        ok
    }

    /// The current record with the marks folded into slot states, ready to be changed and written
    /// as the next record.
    pub fn folded(&self, running: Option<Slot>) -> Record {
        let mut r = self.rec.unwrap_or(Record {
            seq: 0,
            active: match running {
                Some(Slot::B) => Slot::B,
                _ => Slot::A,
            },
            min_version: 0,
            slots: [SlotInfo::EMPTY; 3],
        });
        for s in [Slot::A, Slot::B] {
            r.slots[s as usize].state = match self.rec {
                Some(_) => self.marks.effective(&r, s),
                // No record: the slot we run from evidently works.
                None if running == Some(s) => SlotState::Confirmed,
                None => SlotState::Empty,
            };
        }
        r
    }

    /// Writes `rec` (with `seq` bumped) to the other sector: erase, then program. A power cut in
    /// between leaves the current record in force.
    pub fn write_record(&mut self, flash: &mut Flash, mut rec: Record) -> bool {
        rec.seq = self.rec.map_or(1, |r| r.seq.wrapping_add(1));
        let other = 1 - self.idx;
        let base = layout::STATE[other];
        if NorFlash::erase(flash, base, base + layout::SECTOR).is_err() {
            return false;
        }
        if NorFlash::write(flash, base, &rec.encode()).is_err() {
            return false;
        }
        *self = BootState { rec: Some(rec), idx: other, marks: Marks::ERASED };
        true
    }
}

/// Confirms the running image if it is on trial, and writes a first record on a board flashed
/// over USB (so later updates know which slot is live). Returns true if a trial was confirmed.
pub fn confirm(flash: &mut Flash, st: &mut BootState, info: &BootInfo) -> bool {
    let Some(slot @ (Slot::A | Slot::B)) = info.slot else { return false };
    if st.rec.is_none() {
        let rec = st.folded(Some(slot));
        st.write_record(flash, rec);
        return false;
    }
    if st.slot_state(slot) == SlotState::Pending {
        return st.write_mark(flash, Mark::Confirmed(slot));
    }
    false
}

/// Reboots into the recovery image once.
pub fn reboot_to_recovery(flash: &mut Flash, st: &mut BootState, info: &BootInfo) -> ! {
    if st.rec.is_none() {
        let rec = st.folded(info.slot);
        st.write_record(flash, rec);
    }
    if st.marks.get(Mark::RecoveryRequest) == 0 {
        // 32 requests used up in this record: start a fresh one.
        let rec = st.folded(info.slot);
        st.write_record(flash, rec);
    }
    st.write_mark(flash, Mark::RecoveryRequest);
    reboot()
}
