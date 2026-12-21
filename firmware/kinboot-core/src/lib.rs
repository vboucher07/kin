//! Portable no_std parts shared by Kin's board bootloaders.
//!
//! Boards provide their own flash layout and architecture jump. This crate owns the boot-state
//! format and decisions, which are independent of the MCU and flash driver.
#![no_std]

pub mod state;

/// Region of flash, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub offset: u32,
    pub size: u32,
}

/// App and recovery slots. Board layouts give each slot its flash region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Slot {
    A = 0,
    B = 1,
    Recovery = 2,
}

impl Slot {
    pub const fn from_index(i: u8) -> Option<Self> {
        match i {
            0 => Some(Self::A),
            1 => Some(Self::B),
            2 => Some(Self::Recovery),
            _ => None,
        }
    }

    /// The other app slot (A ↔ B); recovery has none.
    pub const fn other(self) -> Option<Self> {
        match self {
            Self::A => Some(Self::B),
            Self::B => Some(Self::A),
            Self::Recovery => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::Recovery => "REC",
        }
    }
}

/// Board flash geometry. A boot-state record is always read from both state sectors.
pub trait Layout {
    const STATE: [u32; 2];
    const STATE_SECTOR_SIZE: u32;
    const SLOTS: [Region; 3];
    const FLASH_SIZE: u32;

    fn region(&self, slot: Slot) -> Region {
        Self::SLOTS[slot as usize]
    }
}

/// The operations the bootloader needs from a board's flash controller.
pub trait Flash {
    type Error;

    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), Self::Error>;
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error>;
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Self::Error>;
    fn erase_size(&self) -> u32;
    fn write_size(&self) -> u32;
}

/// Architecture-specific final transfer of control after the board loader has validated and
/// prepared an image.
pub trait Jump {
    /// # Safety
    /// The caller must have loaded or mapped a valid image and disabled all state that must not
    /// survive the jump. `entry` must be a valid entry point for this architecture.
    unsafe fn jump(entry: u32) -> !;
}

/// Boot state loaded from the board's two alternating state sectors.
#[derive(Clone, Copy, Debug)]
pub struct BootState {
    pub rec: Option<state::Record>,
    /// Sector holding `rec` (0 or 1).
    pub idx: usize,
    pub marks: state::Marks,
}

impl BootState {
    pub fn read<F: Flash, L: Layout>(flash: &mut F, _layout: &L) -> Self {
        let mut sectors = [[0xFFu8; state::RECORD_LEN + state::MARKS_LEN]; 2];
        for (i, sector) in sectors.iter_mut().enumerate() {
            if flash.read(L::STATE[i], sector).is_err() {
                sector.fill(0xFF);
            }
        }
        match state::current([&sectors[0], &sectors[1]]) {
            Some((rec, idx, marks)) => Self {
                rec: Some(rec),
                idx,
                marks,
            },
            None => Self {
                rec: None,
                idx: 1,
                marks: state::Marks::ERASED,
            },
        }
    }

    pub fn slot_state(&self, slot: Slot) -> state::SlotState {
        self.rec
            .map_or(state::SlotState::Empty, |r| self.marks.effective(&r, slot))
    }

    pub fn slot_info(&self, slot: Slot) -> state::SlotInfo {
        self.rec
            .map_or(state::SlotInfo::EMPTY, |r| r.slots[slot as usize])
    }

    pub fn write_mark<F: Flash, L: Layout>(
        &mut self,
        flash: &mut F,
        _layout: &L,
        mark: state::Mark,
    ) -> bool {
        if self.rec.is_none() {
            return false;
        }
        let value = self.marks.next(mark);
        if flash
            .write(L::STATE[self.idx] + mark.offset(), &value.to_le_bytes())
            .is_err()
        {
            return false;
        }
        self.marks.0[mark.index()] = value;
        true
    }

    pub fn folded(&self, running: Option<Slot>) -> state::Record {
        let mut rec = self.rec.unwrap_or(state::Record {
            seq: 0,
            active: match running {
                Some(Slot::B) => Slot::B,
                _ => Slot::A,
            },
            min_version: 0,
            slots: [state::SlotInfo::EMPTY; 3],
        });
        for slot in [Slot::A, Slot::B] {
            rec.slots[slot as usize].state = match self.rec {
                Some(_) => self.marks.effective(&rec, slot),
                None if running == Some(slot) => state::SlotState::Confirmed,
                None => state::SlotState::Empty,
            };
        }
        rec
    }

    /// Writes a new record in the other sector. A reset at any point leaves the current record intact.
    pub fn write_record<F: Flash, L: Layout>(
        &mut self,
        flash: &mut F,
        _layout: &L,
        mut rec: state::Record,
    ) -> bool {
        rec.seq = self.rec.map_or(1, |old| old.seq.wrapping_add(1));
        let other = 1 - self.idx;
        let base = L::STATE[other];
        if flash.erase(base, L::STATE_SECTOR_SIZE).is_err()
            || flash.write(base, &rec.encode()).is_err()
        {
            return false;
        }
        *self = Self {
            rec: Some(rec),
            idx: other,
            marks: state::Marks::ERASED,
        };
        true
    }
}

#[cfg(test)]
mod power_cut_tests {
    use super::*;
    use state::{SlotInfo, SlotState};

    const SECTOR: u32 = 4096;
    const STATE: [u32; 2] = [0, SECTOR];
    const SLOTS: [Region; 3] = [
        Region {
            offset: 8192,
            size: 4096,
        },
        Region {
            offset: 12288,
            size: 4096,
        },
        Region {
            offset: 16384,
            size: 4096,
        },
    ];
    struct TestLayout;
    impl Layout for TestLayout {
        const STATE: [u32; 2] = STATE;
        const STATE_SECTOR_SIZE: u32 = SECTOR;
        const SLOTS: [Region; 3] = SLOTS;
        const FLASH_SIZE: u32 = 20480;
    }

    #[derive(Clone)]
    struct SimFlash {
        bytes: [u8; TestLayout::FLASH_SIZE as usize],
        cut_after: Option<usize>,
        changed: usize,
    }
    impl SimFlash {
        fn new() -> Self {
            Self {
                bytes: [0xFF; TestLayout::FLASH_SIZE as usize],
                cut_after: None,
                changed: 0,
            }
        }
        fn byte(&mut self, offset: usize, value: u8) -> Result<(), ()> {
            if self.cut_after == Some(self.changed) {
                return Err(());
            }
            self.bytes[offset] = value;
            self.changed += 1;
            Ok(())
        }
    }
    impl Flash for SimFlash {
        type Error = ();
        fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), ()> {
            let start = offset as usize;
            out.copy_from_slice(self.bytes.get(start..start + out.len()).ok_or(())?);
            Ok(())
        }
        fn erase(&mut self, offset: u32, len: u32) -> Result<(), ()> {
            for i in offset as usize..(offset + len) as usize {
                self.byte(i, 0xFF)?;
            }
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), ()> {
            for (i, value) in data.iter().copied().enumerate() {
                self.byte(offset as usize + i, value)?;
            }
            Ok(())
        }
        fn erase_size(&self) -> u32 {
            SECTOR
        }
        fn write_size(&self) -> u32 {
            1
        }
    }

    fn record(version: u32) -> state::Record {
        state::Record {
            seq: 0,
            active: Slot::A,
            min_version: version,
            slots: [
                SlotInfo {
                    state: SlotState::Confirmed,
                    version,
                    len: 32,
                    hash: [version as u8; 32],
                },
                SlotInfo::EMPTY,
                SlotInfo::EMPTY,
            ],
        }
    }

    #[test]
    fn every_power_cut_while_replacing_a_record_keeps_a_bootable_old_or_new_state() {
        let mut initial = SimFlash::new();
        initial.write(STATE[0], &record(1).encode()).unwrap();
        initial.changed = 0;
        let erase_and_write = SECTOR as usize + state::RECORD_LEN;
        for cut in 0..=erase_and_write {
            let mut flash = SimFlash {
                cut_after: Some(cut),
                ..initial.clone()
            };
            let mut state = BootState::read(&mut flash, &TestLayout);
            state.write_record(&mut flash, &TestLayout, record(2));
            let after_reset = BootState::read(&mut flash, &TestLayout);
            let rec = after_reset
                .rec
                .expect("old or complete new record remains valid");
            assert!(rec.min_version == 1 || rec.min_version == 2, "cut at {cut}");
            assert_eq!(after_reset.slot_state(Slot::A), SlotState::Confirmed);
            let mut usable = |slot| slot == Slot::A;
            let choice = state::choose(
                after_reset.rec.as_ref().map(|r| (r, &after_reset.marks)),
                &state::Inputs::default(),
                0,
                &mut usable,
            );
            assert_eq!(choice.slot, Some(Slot::A), "cut at {cut}");
        }
    }

    #[test]
    fn every_power_cut_while_marking_a_trial_still_selects_a_bootable_slot() {
        let mut initial = SimFlash::new();
        initial.write(STATE[0], &record(1).encode()).unwrap();
        initial.changed = 0;
        for cut in 0..=4 {
            let mut flash = SimFlash {
                cut_after: Some(cut),
                ..initial.clone()
            };
            let mut state = BootState::read(&mut flash, &TestLayout);
            state.write_mark(&mut flash, &TestLayout, state::Mark::Attempt(Slot::A));
            let after_reset = BootState::read(&mut flash, &TestLayout);
            let mut usable = |slot| slot == Slot::A;
            let choice = state::choose(
                after_reset.rec.as_ref().map(|r| (r, &after_reset.marks)),
                &state::Inputs::default(),
                0,
                &mut usable,
            );
            assert_eq!(choice.slot, Some(Slot::A), "cut at {cut}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::state::{MARKS_LEN, Marks, RECORD_LEN, Record};

    #[kani::proof]
    fn record_decode_is_total() {
        let bytes: [u8; RECORD_LEN] = kani::any();
        let _ = Record::decode(&bytes);
    }

    #[kani::proof]
    fn marks_decode_is_total() {
        let bytes: [u8; MARKS_LEN] = kani::any();
        let _ = Marks::decode(&bytes);
    }
}

/// Small architecture-specific handoffs. Each board still validates and prepares its image before
/// calling one of these; the helpers only transfer control.
pub mod jump {
    /// Start a Cortex-M image from its vector table: set VTOR and MSP, then branch to reset.
    ///
    /// # Safety
    /// `vectors` must point to a readable vector table for the target, with a valid initial stack
    /// pointer and reset handler. The caller must quiesce peripherals and interrupts first.
    #[cfg(target_arch = "arm")]
    pub unsafe fn cortex_m(vectors: *const u32) -> ! {
        let stack = unsafe { core::ptr::read_volatile(vectors) };
        let reset = unsafe { core::ptr::read_volatile(vectors.add(1)) };
        unsafe { core::ptr::write_volatile(0xE000_ED08 as *mut u32, vectors as u32) };
        unsafe {
            core::arch::asm!(
                "cpsid i",
                "msr msp, {stack}",
                "bx {reset}",
                stack = in(reg) stack,
                reset = in(reg) reset,
                options(noreturn),
            );
        }
    }

    /// Start a RISC-V image after the board has prepared its stack and machine state.
    ///
    /// # Safety
    /// `stack` and `entry` must be valid for the selected board and privilege mode; interrupts and
    /// any board state that must not survive the handoff must already be disabled.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    pub unsafe fn riscv(stack: usize, entry: usize) -> ! {
        unsafe {
            core::arch::asm!(
                "mv sp, {stack}",
                "jr {entry}",
                stack = in(reg) stack,
                entry = in(reg) entry,
                options(noreturn),
            );
        }
    }

    /// Branch to an Xtensa image entry after the board has prepared its memory map and caches.
    ///
    /// # Safety
    /// `entry` must be the entry point of a valid Xtensa image, and the caller must have set up
    /// the image's RAM, flash mapping, stack and machine state.
    #[cfg(target_arch = "xtensa")]
    pub unsafe fn xtensa(entry: u32) -> ! {
        let entry: extern "C" fn() -> ! = unsafe { core::mem::transmute(entry as usize) };
        entry()
    }
}
