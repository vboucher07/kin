//! Boot state: which slot to boot, which images are on trial, and the bootloader's decision.
//!
//! Two 4 KiB sectors ([`crate::layout::STATE`]) each hold one [`Record`]; the valid one with the higher
//! `seq` wins. Only the updater writes records (erase the older sector, write `seq + 1`), so a power cut
//! mid-write leaves the previous record in place.
//!
//! After the record, each sector has a **marks** area: 32-bit words that start erased (all ones) and are
//! only ever changed by clearing bits, which NOR flash allows without an erase. That is how the
//! bootloader counts trial boots and marks a slot bad, and how an app confirms itself or asks for
//! recovery, all without erasing (no wear, nothing half-written on a power cut). The next record the
//! updater writes folds the marks into slot states and starts with fresh marks.

use crate::Slot;
use kin_crypto::blake2s::Blake2s;

pub const MAGIC: u32 = u32::from_le_bytes(*b"KNBS");
pub const FORMAT: u16 = 1;
pub const RECORD_LEN: usize = 256;
const CHECKED_LEN: usize = 240;
/// Offset of the marks area inside a state sector.
pub const MARKS_OFFSET: u32 = 256;
pub const MARKS_LEN: usize = 32;

/// Boots of a new image before it must have confirmed itself.
pub const TRIALS: u32 = 3;
/// Abnormal resets in a row (watchdog, panic) before the bootloader gives up on an image.
pub const CRASH_LIMIT: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    Empty = 0xFF,
    /// Written and verified by the updater, not yet confirmed by a successful boot.
    Pending = 1,
    Confirmed = 2,
    Bad = 3,
}

impl SlotState {
    fn from_u8(v: u8) -> SlotState {
        match v {
            1 => SlotState::Pending,
            2 => SlotState::Confirmed,
            3 => SlotState::Bad,
            _ => SlotState::Empty,
        }
    }
}

/// What the record says about one image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub state: SlotState,
    /// The image's version counter (from its signed manifest).
    pub version: u32,
    /// Bytes of the ESP image covered by `hash`.
    pub len: u32,
    /// BLAKE2s-256 of the first `len` bytes of the slot.
    pub hash: [u8; 32],
}

impl SlotInfo {
    pub const EMPTY: SlotInfo = SlotInfo {
        state: SlotState::Empty,
        version: 0,
        len: 0,
        hash: [0; 32],
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u32,
    /// The app slot to boot (A or B).
    pub active: Slot,
    /// Lowest image version the updater accepts (rollback protection).
    pub min_version: u32,
    /// A, B, recovery.
    pub slots: [SlotInfo; 3],
}

impl Record {
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0xFFu8; RECORD_LEN];
        b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&FORMAT.to_le_bytes());
        b[6..8].copy_from_slice(&[0, 0]);
        b[8..12].copy_from_slice(&self.seq.to_le_bytes());
        b[12..16].copy_from_slice(&[self.active as u8, 0, 0, 0]);
        b[16..20].copy_from_slice(&self.min_version.to_le_bytes());
        for (i, s) in self.slots.iter().enumerate() {
            let o = 20 + i * 48;
            b[o..o + 4].copy_from_slice(&[s.state as u8, 0, 0, 0]);
            b[o + 4..o + 8].copy_from_slice(&s.version.to_le_bytes());
            b[o + 8..o + 12].copy_from_slice(&s.len.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&[0; 4]);
            b[o + 16..o + 48].copy_from_slice(&s.hash);
        }
        let check = checksum(&b[..CHECKED_LEN]);
        b[CHECKED_LEN..].copy_from_slice(&check);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Record> {
        let b: &[u8; RECORD_LEN] = b.get(..RECORD_LEN)?.try_into().ok()?;
        if u32::from_le_bytes(b[0..4].try_into().ok()?) != MAGIC
            || u16::from_le_bytes([b[4], b[5]]) != FORMAT
            || checksum(&b[..CHECKED_LEN]) != b[CHECKED_LEN..]
        {
            return None;
        }
        let active = match b[12] {
            0 => Slot::A,
            1 => Slot::B,
            _ => return None,
        };
        let mut slots = [SlotInfo::EMPTY; 3];
        for (i, s) in slots.iter_mut().enumerate() {
            let o = 20 + i * 48;
            *s = SlotInfo {
                state: SlotState::from_u8(b[o]),
                version: u32::from_le_bytes(b[o + 4..o + 8].try_into().ok()?),
                len: u32::from_le_bytes(b[o + 8..o + 12].try_into().ok()?),
                hash: b[o + 16..o + 48].try_into().ok()?,
            };
        }
        Some(Record {
            seq: u32::from_le_bytes(b[8..12].try_into().ok()?),
            active,
            min_version: u32::from_le_bytes(b[16..20].try_into().ok()?),
            slots,
        })
    }
}

fn checksum(data: &[u8]) -> [u8; 16] {
    let mut h = Blake2s::new(16);
    h.update(b"kinboot state v1");
    h.update(data);
    let mut out = [0u8; 16];
    h.finalize(&mut out);
    out
}

/// Word index of each mark inside the marks area (byte offset = `MARKS_OFFSET + 4 * index`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// A trial boot of slot A/B started (clears the lowest set bit).
    Attempt(Slot),
    /// The bootloader gave up on slot A/B (written as 0).
    Bad(Slot),
    /// The app in slot A/B confirmed itself (written as 0).
    Confirmed(Slot),
    /// An app asks to boot recovery once (clears the lowest set bit).
    RecoveryRequest,
    /// The bootloader honoured one request (clears the lowest set bit).
    RecoveryDone,
}

impl Mark {
    pub const fn index(self) -> usize {
        match self {
            Mark::Attempt(s) => s as usize & 1,
            Mark::Bad(s) => 2 + (s as usize & 1),
            Mark::Confirmed(s) => 4 + (s as usize & 1),
            Mark::RecoveryRequest => 6,
            Mark::RecoveryDone => 7,
        }
    }
    /// Byte offset inside a state sector.
    pub const fn offset(self) -> u32 {
        MARKS_OFFSET + 4 * self.index() as u32
    }
}

/// The marks area of the sector holding the current record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marks(pub [u32; 8]);

impl Marks {
    pub const ERASED: Marks = Marks([u32::MAX; 8]);

    pub fn decode(b: &[u8]) -> Marks {
        let mut m = [u32::MAX; 8];
        for (i, w) in m.iter_mut().enumerate() {
            if let Some(c) = b.get(i * 4..i * 4 + 4) {
                *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            }
        }
        Marks(m)
    }

    pub fn get(&self, mark: Mark) -> u32 {
        self.0[mark.index()]
    }

    /// The word to program for `mark` (only clears bits relative to the current value).
    pub fn next(&self, mark: Mark) -> u32 {
        let v = self.get(mark);
        match mark {
            Mark::Bad(_) | Mark::Confirmed(_) => 0,
            _ => v & v.wrapping_sub(1),
        }
    }

    pub fn apply(&mut self, mark: Mark) -> u32 {
        let v = self.next(mark);
        self.0[mark.index()] = v;
        v
    }

    pub fn attempts(&self, slot: Slot) -> u32 {
        self.get(Mark::Attempt(slot)).count_zeros()
    }

    pub fn recovery_requested(&self) -> bool {
        self.get(Mark::RecoveryRequest).count_zeros() > self.get(Mark::RecoveryDone).count_zeros()
    }

    /// A record's slot state with this sector's marks applied.
    pub fn effective(&self, rec: &Record, slot: Slot) -> SlotState {
        let s = rec.slots[slot as usize].state;
        if slot == Slot::Recovery {
            return s;
        }
        if self.get(Mark::Bad(slot)) == 0 {
            return SlotState::Bad;
        }
        if s == SlotState::Pending && self.get(Mark::Confirmed(slot)) == 0 {
            return SlotState::Confirmed;
        }
        s
    }
}

/// Picks the current record from the two sectors (each `RECORD_LEN + MARKS_LEN` bytes from its start,
/// marks at `MARKS_OFFSET`). Returns the record, its sector index and its marks.
pub fn current(sectors: [&[u8]; 2]) -> Option<(Record, usize, Marks)> {
    let mut best: Option<(Record, usize, Marks)> = None;
    for (i, s) in sectors.iter().enumerate() {
        let Some(rec) = Record::decode(s) else {
            continue;
        };
        let m = MARKS_OFFSET as usize;
        let marks = Marks::decode(s.get(m..m + MARKS_LEN).unwrap_or(&[]));
        // Sequence numbers compare with wrap-around (a board will not see 2^31 updates).
        if best
            .as_ref()
            .is_none_or(|(b, _, _)| (rec.seq.wrapping_sub(b.seq) as i32) > 0)
        {
            best = Some((rec, i, marks));
        }
    }
    best
}

/// Why a slot was chosen, for the screen and the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Normal,
    /// Trial boot number n (1-based) of a pending image.
    Trial(u32),
    /// The other slot because the active one is bad or empty.
    Rollback,
    /// PRG held at boot.
    Button,
    /// An app asked for recovery.
    Requested,
    /// The active image kept crashing.
    CrashLoop,
    /// No valid boot state: first image found.
    NoState,
    /// Nothing else is bootable.
    Fallback,
}

impl Why {
    pub fn label(self) -> &'static str {
        match self {
            Why::Normal => "boot",
            Why::Trial(_) => "trial",
            Why::Rollback => "rollback",
            Why::Button => "button",
            Why::Requested => "requested",
            Why::CrashLoop => "crash loop",
            Why::NoState => "no state",
            Why::Fallback => "fallback",
        }
    }
}

/// What happened at reset, as far as the boot decision cares.
#[derive(Clone, Copy, Debug, Default)]
pub struct Inputs {
    /// Abnormal resets in a row (from [`crate::rtc::BootWord`]).
    pub crashes: u32,
    /// The PRG button was held.
    pub button: bool,
}

/// The decision: boot `slot` (or nothing bootable), after programming `writes` into the current state
/// sector's marks. `verify` asks for the image hash to be checked first; if that fails, call
/// [`choose`] again with the slot in `failed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub slot: Option<Slot>,
    pub why: Why,
    pub verify: bool,
    pub writes: [Option<(Mark, u32)>; 3],
}

/// The boot decision. `usable(slot)` says whether the slot holds a well-formed image (header and
/// segments parse); `failed` is a bitmask (1 << slot) of slots whose hash check failed this boot.
pub fn choose(
    cur: Option<(&Record, &Marks)>,
    inp: &Inputs,
    failed: u8,
    usable: &mut dyn FnMut(Slot) -> bool,
) -> Choice {
    let mut writes: [Option<(Mark, u32)>; 3] = [None; 3];
    let mut nw = 0;
    let mut push = |marks: &mut Marks, m: Mark| {
        let v = marks.apply(m);
        if nw < writes.len() {
            writes[nw] = Some((m, v));
            nw += 1;
        }
    };
    let failed_slot = |s: Slot| failed & (1 << s as u8) != 0;

    let Some((rec, marks)) = cur else {
        // No boot state (a fresh board, or slots written over USB): first image that parses.
        let slot = [Slot::A, Slot::B, Slot::Recovery]
            .into_iter()
            .find(|&s| !failed_slot(s) && usable(s));
        let why = if slot == Some(Slot::Recovery) {
            Why::Fallback
        } else {
            Why::NoState
        };
        return Choice {
            slot,
            why,
            verify: false,
            writes,
        };
    };
    let mut marks = *marks;
    let recovery_ok = !failed_slot(Slot::Recovery) && usable(Slot::Recovery);
    let recovery = |why: Why, writes| Choice {
        slot: Some(Slot::Recovery),
        why,
        verify: false,
        writes,
    };

    if inp.button && recovery_ok {
        return recovery(Why::Button, writes);
    }
    if marks.recovery_requested() && recovery_ok {
        push(&mut marks, Mark::RecoveryDone);
        return recovery(Why::Requested, writes);
    }

    let active = rec.active;
    let mut state = marks.effective(rec, active);
    if state == SlotState::Pending && inp.crashes >= CRASH_LIMIT {
        push(&mut marks, Mark::Bad(active));
        state = SlotState::Bad;
    } else if state == SlotState::Confirmed && inp.crashes >= CRASH_LIMIT && recovery_ok {
        // A confirmed image that crash-loops is not rolled back (it worked once; the cause may be
        // elsewhere), but recovery takes over so the board can still be reached and updated.
        return recovery(Why::CrashLoop, writes);
    }
    if (state == SlotState::Pending || state == SlotState::Confirmed)
        && (failed_slot(active) || !usable(active))
    {
        push(&mut marks, Mark::Bad(active));
        state = SlotState::Bad;
    }
    match state {
        SlotState::Pending => {
            let used = marks.attempts(active);
            if used < TRIALS {
                push(&mut marks, Mark::Attempt(active));
                return Choice {
                    slot: Some(active),
                    why: Why::Trial(used + 1),
                    verify: true,
                    writes,
                };
            }
            push(&mut marks, Mark::Bad(active));
        }
        SlotState::Confirmed => {
            return Choice {
                slot: Some(active),
                why: Why::Normal,
                verify: false,
                writes,
            };
        }
        SlotState::Empty | SlotState::Bad => {}
    }

    if let Some(other) = active.other()
        && marks.effective(rec, other) == SlotState::Confirmed
        && !failed_slot(other)
        && usable(other)
    {
        return Choice {
            slot: Some(other),
            why: Why::Rollback,
            verify: false,
            writes,
        };
    }
    if recovery_ok {
        return recovery(Why::Fallback, writes);
    }
    Choice {
        slot: None,
        why: Why::Fallback,
        verify: false,
        writes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(active: Slot, a: SlotState, b: SlotState) -> Record {
        let mut slots = [SlotInfo::EMPTY; 3];
        slots[0].state = a;
        slots[1].state = b;
        slots[2].state = SlotState::Confirmed;
        Record {
            seq: 7,
            active,
            min_version: 1,
            slots,
        }
    }

    fn all_usable(_: Slot) -> bool {
        true
    }

    #[test]
    fn record_round_trips_and_rejects_corruption() {
        let mut r = rec(Slot::B, SlotState::Confirmed, SlotState::Pending);
        r.slots[1].hash = [0xAB; 32];
        r.slots[1].len = 123_456;
        let mut b = r.encode();
        assert_eq!(Record::decode(&b), Some(r));
        b[30] ^= 1;
        assert_eq!(Record::decode(&b), None);
    }

    #[test]
    fn newest_record_wins_with_wraparound() {
        let mut s0 = [0xFFu8; 512];
        let mut s1 = [0xFFu8; 512];
        let mut r = rec(Slot::A, SlotState::Confirmed, SlotState::Empty);
        r.seq = u32::MAX;
        s0[..256].copy_from_slice(&r.encode());
        r.seq = 0;
        r.active = Slot::B;
        s1[..256].copy_from_slice(&r.encode());
        let (cur, idx, _) = current([&s0, &s1]).unwrap();
        assert_eq!((cur.seq, idx), (0, 1));
        s1[20] ^= 0x40; // corrupt the newer one: the older one stands
        assert_eq!(current([&s0, &s1]).unwrap().1, 0);
    }

    #[test]
    fn pending_gets_three_trials_then_rolls_back() {
        let r = rec(Slot::B, SlotState::Confirmed, SlotState::Pending);
        let mut m = Marks::ERASED;
        for n in 1..=TRIALS {
            let c = choose(Some((&r, &m)), &Inputs::default(), 0, &mut all_usable);
            assert_eq!(
                (c.slot, c.why, c.verify),
                (Some(Slot::B), Why::Trial(n), true)
            );
            for (mark, v) in c.writes.into_iter().flatten() {
                m.0[mark.index()] = v;
            }
        }
        let c = choose(Some((&r, &m)), &Inputs::default(), 0, &mut all_usable);
        assert_eq!((c.slot, c.why), (Some(Slot::A), Why::Rollback));
        assert_eq!(c.writes[0], Some((Mark::Bad(Slot::B), 0)));
    }

    #[test]
    fn confirm_mark_makes_pending_normal() {
        let r = rec(Slot::B, SlotState::Confirmed, SlotState::Pending);
        let mut m = Marks::ERASED;
        m.0[Mark::Confirmed(Slot::B).index()] = 0;
        let c = choose(Some((&r, &m)), &Inputs::default(), 0, &mut all_usable);
        assert_eq!(
            (c.slot, c.why, c.verify),
            (Some(Slot::B), Why::Normal, false)
        );
    }

    #[test]
    fn crashing_pending_image_is_dropped_at_once() {
        let r = rec(Slot::B, SlotState::Confirmed, SlotState::Pending);
        let c = choose(
            Some((&r, &Marks::ERASED)),
            &Inputs {
                crashes: 3,
                button: false,
            },
            0,
            &mut all_usable,
        );
        assert_eq!((c.slot, c.why), (Some(Slot::A), Why::Rollback));
    }

    #[test]
    fn crashing_confirmed_image_goes_to_recovery() {
        let r = rec(Slot::A, SlotState::Confirmed, SlotState::Empty);
        let c = choose(
            Some((&r, &Marks::ERASED)),
            &Inputs {
                crashes: 3,
                button: false,
            },
            0,
            &mut all_usable,
        );
        assert_eq!((c.slot, c.why), (Some(Slot::Recovery), Why::CrashLoop));
    }

    #[test]
    fn hash_failure_and_bad_header_fall_back() {
        let r = rec(Slot::B, SlotState::Confirmed, SlotState::Pending);
        let c = choose(
            Some((&r, &Marks::ERASED)),
            &Inputs::default(),
            1 << 1,
            &mut all_usable,
        );
        assert_eq!((c.slot, c.why), (Some(Slot::A), Why::Rollback));
        let mut only_recovery = |s: Slot| s == Slot::Recovery;
        let c = choose(
            Some((&r, &Marks::ERASED)),
            &Inputs::default(),
            0,
            &mut only_recovery,
        );
        assert_eq!((c.slot, c.why), (Some(Slot::Recovery), Why::Fallback));
    }

    #[test]
    fn recovery_request_is_honoured_once() {
        let r = rec(Slot::A, SlotState::Confirmed, SlotState::Empty);
        let mut m = Marks::ERASED;
        m.apply(Mark::RecoveryRequest);
        let c = choose(Some((&r, &m)), &Inputs::default(), 0, &mut all_usable);
        assert_eq!((c.slot, c.why), (Some(Slot::Recovery), Why::Requested));
        for (mark, v) in c.writes.into_iter().flatten() {
            m.0[mark.index()] = v;
        }
        let c = choose(Some((&r, &m)), &Inputs::default(), 0, &mut all_usable);
        assert_eq!((c.slot, c.why), (Some(Slot::A), Why::Normal));
    }

    #[test]
    fn no_state_boots_first_usable_image() {
        let mut only_b = |s: Slot| s == Slot::B;
        let c = choose(None, &Inputs::default(), 0, &mut only_b);
        assert_eq!((c.slot, c.why), (Some(Slot::B), Why::NoState));
        let mut none = |_: Slot| false;
        assert_eq!(choose(None, &Inputs::default(), 0, &mut none).slot, None);
    }
}
