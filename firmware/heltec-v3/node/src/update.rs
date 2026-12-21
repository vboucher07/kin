//! Installing a signed image (kin_net::fw): checks, writing the target slot sector by sector,
//! reading it back to check the hash, then a new boot record. Transport-agnostic: the `kin.fw`
//! stream in main.rs feeds it bytes, whichever interface they came in on.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use hv3_common::layout::{self, Region, Slot};
use hv3_common::state::{SlotInfo, SlotState};
use kin_crypto::blake2s::Blake2s;
use kin_net::fw::proto::Refusal;
use kin_net::fw::{Manifest, Target, config::Config};

use crate::boot::{BootInfo, BootState, Flash};

pub const BOARD: &str = "heltec-v3";
const SECTOR: usize = layout::SECTOR as usize;

/// Where an update goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    Slot(Slot),
    Config,
}

impl Dest {
    fn region(self) -> Region {
        match self {
            Dest::Slot(s) => layout::region(s),
            Dest::Config => Region {
                offset: layout::CONFIG,
                size: layout::CONFIG_SIZE,
            },
        }
    }
}

/// An update in progress. Bytes are buffered and programmed one 256-byte flash page per call of
/// [`Update::program_page`], so no single flash operation holds interrupts off for long (the UART
/// must keep draining). The target region is erased before data is accepted (main.rs).
pub struct Update {
    pub manifest: Manifest,
    pub dest: Dest,
    /// Bytes received (buffered or programmed).
    pub received: u32,
    /// Bytes programmed.
    written: u32,
    buf: [u8; SECTOR],
    /// Buffered bytes are `buf[start..fill]`, at image offset `written`.
    start: usize,
    fill: usize,
}

const PAGE: usize = 256;

/// What's left of an interrupted transfer, so the next attempt of the same image resumes.
#[derive(Clone, Copy)]
pub struct Resume {
    hash: [u8; 32],
    dest: Dest,
    written: u32,
}

/// Where an app image goes: the app slot that isn't running (A ↔ B). From recovery, the slot that
/// isn't the active confirmed one, so a good image is never overwritten.
pub fn app_slot(st: &BootState, info: &BootInfo) -> Slot {
    match info.slot {
        Some(s @ (Slot::A | Slot::B)) => s.other().unwrap_or(Slot::B),
        _ => match st.rec {
            Some(r) if st.slot_state(r.active) == SlotState::Confirmed => {
                r.active.other().unwrap_or(Slot::B)
            }
            Some(r) => r.active,
            None => Slot::A,
        },
    }
}

/// Checks a manifest and starts (or resumes) the update. Returns the offset to send from.
pub fn begin(
    m: Manifest,
    cfg: Option<&Config<'_>>,
    st: &BootState,
    info: &BootInfo,
    resume: Option<Resume>,
) -> Result<(Update, u32), Refusal> {
    let cfg = cfg.ok_or(Refusal::NoOwner)?;
    let owner = cfg.owner().ok_or(Refusal::NoOwner)?;
    // Hybrid (Ed25519 + LMS) only once the config holds an LMS owner key.
    m.check_owner(&owner, cfg.owner_lms())?;
    if !m.board_is(BOARD) {
        return Err(Refusal::WrongBoard);
    }
    let dest = match m.target {
        Target::App => {
            let rec = st.rec;
            let running = info.slot.map_or(0, |s| st.slot_info(s).version);
            let floor = rec.map_or(0, |r| r.min_version).max(running);
            if m.version < floor {
                return Err(Refusal::TooOld);
            }
            Dest::Slot(app_slot(st, info))
        }
        Target::Recovery => {
            if info.slot == Some(Slot::Recovery) {
                return Err(Refusal::TargetRunning);
            }
            if m.version < st.slot_info(Slot::Recovery).version {
                return Err(Refusal::TooOld);
            }
            Dest::Slot(Slot::Recovery)
        }
        Target::Config => Dest::Config,
    };
    if m.len == 0
        || m.len > dest.region().size
        || (dest == Dest::Config && m.len as usize > kin_net::fw::config::MAX_LEN)
    {
        return Err(Refusal::TooLarge);
    }
    let start = match resume {
        Some(r) if r.hash == m.hash && r.dest == dest => r.written,
        _ => 0,
    };
    Ok((
        Update {
            manifest: m,
            dest,
            received: start,
            written: start,
            buf: [0xFF; SECTOR],
            start: 0,
            fill: 0,
        },
        start,
    ))
}

impl Update {
    pub fn total(&self) -> u32 {
        self.manifest.len
    }

    pub fn resume_point(&self) -> Resume {
        // Page-aligned, so programming resumes on a fresh page.
        Resume {
            hash: self.manifest.hash,
            dest: self.dest,
            written: self.written - self.written % PAGE as u32,
        }
    }

    pub fn region_offset(&self) -> u32 {
        self.dest.region().offset
    }

    /// End of the region to erase (relative to the region): the image rounded up to a sector.
    pub fn region_end(&self) -> u32 {
        self.manifest.len.next_multiple_of(layout::SECTOR)
    }

    /// Bytes [`Update::accept`] can take now.
    pub fn room(&self) -> usize {
        if self.start == self.fill {
            SECTOR
        } else {
            SECTOR - self.fill
        }
        .min((self.manifest.len - self.received) as usize)
    }

    /// Buffers the next bytes (at most [`Update::room`]).
    pub fn accept(&mut self, data: &[u8]) {
        if self.start == self.fill {
            self.start = 0;
            self.fill = 0;
        }
        let n = data.len().min(self.room());
        self.buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
        self.fill += n;
        self.received += n as u32;
    }

    /// Programs one page if a full one is buffered (or the image's last bytes).
    pub fn program_page(&mut self, flash: &mut Flash) -> Result<(), Refusal> {
        let avail = self.fill - self.start;
        let last = self.received == self.manifest.len;
        if avail == 0 || (avail < PAGE && !last) {
            return Ok(());
        }
        // Pages stay aligned: `written` starts on a page (resume points are page-aligned) and
        // advances by whole pages until the image's tail.
        let n = avail.min(PAGE - (self.written as usize % PAGE));
        let padded = n.next_multiple_of(4);
        let mut page = [0xFFu8; PAGE];
        page[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        NorFlash::write(
            flash,
            self.dest.region().offset + self.written,
            &page[..padded],
        )
        .map_err(|_| Refusal::Flash)?;
        self.start += n;
        self.written += n as u32;
        Ok(())
    }

    /// Programs everything still buffered.
    pub fn flush(mut self, flash: &mut Flash) -> Result<Update, Refusal> {
        while self.start < self.fill {
            let before = self.start;
            self.program_page(flash)?;
            if self.start == before {
                break;
            }
        }
        Ok(self)
    }

    /// All bytes received: reads the slot back, checks the hash, and installs it (a new boot record,
    /// or the config). After `Ok`, reboot.
    pub fn finish(
        self,
        flash: &mut Flash,
        st: &mut BootState,
        info: &BootInfo,
    ) -> Result<(), Refusal> {
        if self.received != self.manifest.len {
            return Err(Refusal::HashMismatch);
        }
        let base = self.dest.region().offset;
        let mut h = Blake2s::new(32);
        let mut buf = [0u8; 1024];
        let mut off = 0u32;
        while off < self.manifest.len {
            let n = (self.manifest.len - off).min(buf.len() as u32) as usize;
            let n4 = n.next_multiple_of(4);
            ReadNorFlash::read(flash, base + off, &mut buf[..n4]).map_err(|_| Refusal::Flash)?;
            h.update(&buf[..n]);
            off += n as u32;
        }
        let mut hash = [0u8; 32];
        h.finalize(&mut hash);
        if hash != self.manifest.hash {
            return Err(Refusal::HashMismatch);
        }
        let Dest::Slot(slot) = self.dest else {
            // Config: valid blob? (The flash beyond it is erased, which parse accepts.)
            let mut cfg = [0u8; kin_net::fw::config::MAX_LEN];
            ReadNorFlash::read(flash, base, &mut cfg).map_err(|_| Refusal::Flash)?;
            return Config::parse(&cfg).map(|_| ()).ok_or(Refusal::BadManifest);
        };
        let mut rec = st.folded(info.slot);
        let info_new = SlotInfo {
            state: if slot == Slot::Recovery {
                SlotState::Confirmed
            } else {
                SlotState::Pending
            },
            version: self.manifest.version,
            len: self.manifest.len,
            hash,
        };
        rec.slots[slot as usize] = info_new;
        if slot != Slot::Recovery {
            // Rollback floor: what we confirmed so far.
            if let Some(run @ (Slot::A | Slot::B)) = info.slot
                && rec.slots[run as usize].state == SlotState::Confirmed
            {
                rec.min_version = rec.min_version.max(rec.slots[run as usize].version);
            }
            rec.active = slot;
        }
        if crate::boot::write_record(flash, st, rec) {
            Ok(())
        } else {
            Err(Refusal::Flash)
        }
    }
}
