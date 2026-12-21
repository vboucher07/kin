//! Flash layout of a Heltec V3 (8 MiB, ESP32-S3FN8). Mirrored in `partitions.csv`, which
//! `flash.sh` turns into the IDF-format table at 0x8000 (kept so espflash and IDF tools can read it).
//!
//! | Offset     | Size     | What |
//! |------------|----------|------|
//! | 0x000000   | 32 KiB   | kinboot (the ROM loads it from 0x0 on the ESP32-S3) |
//! | 0x008000   | 4 KiB    | partition table (IDF format) |
//! | 0x009000   | 2×4 KiB  | boot state, two copies (`state.rs`) |
//! | 0x00B000   | 4 KiB    | node identity (seed), never touched by updates |
//! | 0x00C000   | 16 KiB   | node config |
//! | 0x010000   | 1984 KiB | recovery image: the updater, always bootable |
//! | 0x200000   | 2.5 MiB  | slot A |
//! | 0x480000   | 2.5 MiB  | slot B |
//! | 0x700000   | 1016 KiB | storage (logs, mailbox, files) |
//! | 0x7FE000   | 8 KiB    | boot counter (end of storage partition) |

pub const FLASH_SIZE: u32 = 8 * 1024 * 1024;
pub const SECTOR: u32 = 4096;
/// The flash cache maps 64 KiB pages: every image starts on one.
pub const MMU_PAGE: u32 = 0x1_0000;

pub const BOOTLOADER: u32 = 0x0;
pub const BOOTLOADER_SIZE: u32 = 0x8000;
pub const PARTITION_TABLE: u32 = 0x8000;
pub const STATE: [u32; 2] = [0x9000, 0xA000];
pub const IDENTITY: u32 = 0xB000;
pub const CONFIG: u32 = 0xC000;
pub const CONFIG_SIZE: u32 = 0x4000;
pub const STORAGE: u32 = 0x70_0000;
pub const STORAGE_SIZE: u32 = 0x10_0000 - 2 * SECTOR;
/// Last two storage sectors reserved for the announce boot counter.
pub const COUNTER: u32 = STORAGE + STORAGE_SIZE;

pub use kinboot_core::{Region, Slot};

pub const SLOTS: [Region; 3] = [
    Region {
        offset: 0x20_0000,
        size: 0x28_0000,
    },
    Region {
        offset: 0x48_0000,
        size: 0x28_0000,
    },
    Region {
        offset: 0x01_0000,
        size: 0x1F_0000,
    },
];

/// This board's flash geometry for the portable bootloader core.
pub struct Heltec;

impl kinboot_core::Layout for Heltec {
    const STATE: [u32; 2] = STATE;
    const STATE_SECTOR_SIZE: u32 = SECTOR;
    const SLOTS: [Region; 3] = SLOTS;
    const FLASH_SIZE: u32 = FLASH_SIZE;
}

/// Region for a Heltec V3 slot.
pub const fn region(slot: Slot) -> Region {
    SLOTS[slot as usize]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_are_page_aligned_and_disjoint() {
        let mut all = [
            Region {
                offset: 0,
                size: 0x1_0000,
            }, // bootloader..config
            SLOTS[0],
            SLOTS[1],
            SLOTS[2],
            Region {
                offset: STORAGE,
                size: STORAGE_SIZE,
            },
        ];
        all.sort_by_key(|r| r.offset);
        for w in all.windows(2) {
            assert!(w[0].offset + w[0].size <= w[1].offset, "{w:?}");
        }
        for s in SLOTS {
            assert_eq!(s.offset % MMU_PAGE, 0);
        }
        const { assert!(COUNTER + 2 * SECTOR == FLASH_SIZE) };
        assert!(CONFIG + CONFIG_SIZE <= SLOTS[2].offset);
    }
}
