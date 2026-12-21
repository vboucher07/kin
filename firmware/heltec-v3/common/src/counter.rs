//! Append one count per boot. Keep the previous sector until its successor is durable.
use crate::layout::{COUNTER, SECTOR};
use kinboot_core::Flash;

pub fn reserve(flash: &mut impl Flash) -> Option<u64> {
    let mut highest = 0;
    let mut active = 0;
    let mut ends = [0; 2];
    let mut buf = [0; 256];
    for (i, end) in ends.iter_mut().enumerate() {
        let start = COUNTER + i as u32 * SECTOR;
        *end = start;
        for offset in (start..start + SECTOR).step_by(buf.len()) {
            flash.read(offset, &mut buf).ok()?;
            for (j, record) in buf.as_chunks::<8>().0.iter().enumerate() {
                if *record == [0xff; 8] {
                    continue;
                }
                // Skip partially programmed slots even if the count is invalid.
                *end = offset + (j as u32 + 1) * 8;
                let n = u32::from_le_bytes(record[..4].try_into().unwrap());
                if n > highest && record[4..] == (!n).to_le_bytes() {
                    highest = n;
                    active = i;
                }
            }
        }
    }
    // 40 bits of uptime in milliseconds per boot, 63 bits on the wire.
    if highest >= (1 << 23) - 1 {
        return None;
    }
    let mut pos = ends[active];
    if pos == COUNTER + (active as u32 + 1) * SECTOR {
        pos = COUNTER + (1 - active as u32) * SECTOR;
        flash.erase(pos, SECTOR).ok()?;
    }
    let next = highest + 1;
    let mut record = [0; 8];
    record[..4].copy_from_slice(&next.to_le_bytes());
    record[4..].copy_from_slice(&(!next).to_le_bytes());
    flash.write(pos, &record).ok()?;
    flash.read(pos, &mut buf[..8]).ok()?;
    (buf[..8] == record).then_some(u64::from(next) << 40)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Memory([u8; 8192]);
    impl Flash for Memory {
        type Error = ();
        fn read(&mut self, pos: u32, out: &mut [u8]) -> Result<(), ()> {
            let i = (pos - COUNTER) as usize;
            out.copy_from_slice(&self.0[i..i + out.len()]);
            Ok(())
        }
        fn write(&mut self, pos: u32, data: &[u8]) -> Result<(), ()> {
            let i = (pos - COUNTER) as usize;
            for (slot, &byte) in self.0[i..].iter_mut().zip(data) {
                assert_eq!(*slot, 0xff);
                *slot = byte;
            }
            Ok(())
        }
        fn erase(&mut self, pos: u32, len: u32) -> Result<(), ()> {
            let i = (pos - COUNTER) as usize;
            self.0[i..i + len as usize].fill(0xff);
            Ok(())
        }
        fn erase_size(&self) -> u32 {
            SECTOR
        }
        fn write_size(&self) -> u32 {
            4
        }
    }

    #[test]
    fn skips_torn_write_and_rotates_back_to_first_sector() {
        let mut flash = Memory([0xff; 8192]);
        assert_eq!(reserve(&mut flash), Some(1 << 40));
        flash.write(COUNTER + 8, &2u32.to_le_bytes()).unwrap();
        for boot in 2..=1025 {
            assert_eq!(reserve(&mut flash), Some(boot << 40));
        }
    }
}
