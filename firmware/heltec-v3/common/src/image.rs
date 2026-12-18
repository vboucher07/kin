//! The ESP application image format (what `espflash save-image` writes), as far as kinboot needs it.
//!
//! ```text
//! header   (24 B)  magic 0xE9, segment count, SPI mode, SPI speed/size, entry point (u32)
//! extended (16 B)  WP pin, drive strengths, chip ID (u16), min revision, …, hash_appended (u8)
//! segments         load address (u32), length (u32), data — repeated `count` times
//! padding          to 16 B, the last byte is the XOR checksum of all segment data ^ 0xEF
//! SHA-256  (32 B)  only when hash_appended = 1
//! ```
//! Segments with an address in the flash-cache windows (IROM 0x42.., DROM 0x3C..) are mapped by the MMU
//! in place; all others are copied into SRAM / RTC memory by the bootloader.

pub const MAGIC: u8 = 0xE9;
pub const CHIP_ID_ESP32S3: u16 = 9;
pub const HEADER_LEN: u32 = 24;
pub const MAX_SEGMENTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Executed from flash through the instruction cache (0x4200_0000..0x4400_0000).
    Irom,
    /// Read from flash through the data cache (0x3C00_0000..0x3E00_0000).
    Drom,
    /// Copied into internal SRAM (instruction or data view).
    Ram,
    /// Copied into RTC fast/slow memory (skipped on wake from deep sleep, which keeps it).
    Rtc,
    /// Address 0: filler espflash inserts so the next segment lands on its 64 KiB page offset.
    Padding,
}

pub fn kind(addr: u32) -> Option<Kind> {
    match addr {
        0x4200_0000..0x4400_0000 => Some(Kind::Irom),
        0x3C00_0000..0x3E00_0000 => Some(Kind::Drom),
        0x4037_0000..0x403E_0000 | 0x3FC8_8000..0x3FD0_0000 => Some(Kind::Ram),
        0x600F_E000..0x6010_0000 | 0x5000_0000..0x5000_2000 => Some(Kind::Rtc),
        0 => Some(Kind::Padding),
        _ => None,
    }
}

/// Internal SRAM is visible twice: at 0x4037_xxxx (instruction bus) and 0x3FC8_xxxx (data bus),
/// 0x6F_0000 apart. Returns the data-bus address, to compare ranges.
pub fn dram_view(addr: u32) -> u32 {
    if (0x4037_0000..0x403E_0000).contains(&addr) { addr - 0x6F_0000 } else { addr }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub addr: u32,
    pub len: u32,
    /// Offset of the segment's data from the start of the image.
    pub data: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Image {
    pub entry: u32,
    pub count: usize,
    pub segments: [Segment; MAX_SEGMENTS],
    /// Total length of the image (segments, checksum and appended hash).
    pub len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Read,
    Magic,
    Chip,
    TooManySegments,
    TooLong,
    BadAddress(u32),
    /// A RAM segment would overwrite the bootloader while it runs.
    Overlap(u32),
    /// A flash-mapped segment breaks the MMU rule (flash offset % 64 KiB == address % 64 KiB).
    Misaligned(u32),
    Entry(u32),
}

/// Parses the image at the start of a slot. `read(offset, buf)` reads slot bytes; `max_len` is the
/// slot size; `reserved` is the bootloader's own SRAM (data-bus addresses, start..end) that RAM segments
/// must not touch.
pub fn parse(
    read: &mut dyn FnMut(u32, &mut [u8]) -> bool,
    max_len: u32,
    reserved: (u32, u32),
) -> Result<Image, Error> {
    let mut h = [0u8; 24];
    if !read(0, &mut h) {
        return Err(Error::Read);
    }
    if h[0] != MAGIC {
        return Err(Error::Magic);
    }
    let count = h[1] as usize;
    let entry = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let chip = u16::from_le_bytes([h[12], h[13]]);
    let hash_appended = h[23] == 1;
    if chip != CHIP_ID_ESP32S3 {
        return Err(Error::Chip);
    }
    if count == 0 || count > MAX_SEGMENTS {
        return Err(Error::TooManySegments);
    }
    let mut segments = [Segment::default(); MAX_SEGMENTS];
    let mut off = HEADER_LEN;
    let mut entry_ok = false;
    for seg in segments.iter_mut().take(count) {
        let mut sh = [0u8; 8];
        if !read(off, &mut sh) {
            return Err(Error::Read);
        }
        let addr = u32::from_le_bytes([sh[0], sh[1], sh[2], sh[3]]);
        let len = u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]);
        let data = off + 8;
        let end = data.checked_add(len).ok_or(Error::TooLong)?;
        if end > max_len {
            return Err(Error::TooLong);
        }
        let k = kind(addr).ok_or(Error::BadAddress(addr))?;
        match k {
            Kind::Irom | Kind::Drom => {
                if data % 0x1_0000 != addr % 0x1_0000 {
                    return Err(Error::Misaligned(addr));
                }
            }
            Kind::Ram => {
                let (s, e) = (dram_view(addr), dram_view(addr) + len);
                if s < reserved.1 && reserved.0 < e {
                    return Err(Error::Overlap(addr));
                }
            }
            Kind::Rtc | Kind::Padding => {}
        }
        if matches!(k, Kind::Irom | Kind::Ram) && (addr..addr + len).contains(&entry) {
            entry_ok = true;
        }
        *seg = Segment { addr, len, data };
        off = end;
    }
    if !entry_ok {
        return Err(Error::Entry(entry));
    }
    // Checksum byte at the end of a 16-byte block, then the optional SHA-256.
    let mut len = (off + 16) & !15;
    if hash_appended {
        len += 32;
    }
    if len > max_len {
        return Err(Error::TooLong);
    }
    Ok(Image { entry, count, segments, len })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn build(segs: &[(u32, Vec<u8>)], entry: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&[MAGIC, segs.len() as u8, 2, 0x3F]);
        v.extend_from_slice(&entry.to_le_bytes());
        v.extend_from_slice(&[0xEE, 0, 0, 0]);
        v.extend_from_slice(&CHIP_ID_ESP32S3.to_le_bytes());
        v.extend_from_slice(&[0; 9]);
        v.push(0); // hash_appended
        for (addr, data) in segs {
            v.extend_from_slice(&addr.to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(data);
        }
        while v.len() % 16 != 15 {
            v.push(0);
        }
        v.push(0xEF);
        v
    }

    fn parse_vec(img: &[u8]) -> Result<Image, Error> {
        let mut read = |off: u32, buf: &mut [u8]| {
            let o = off as usize;
            match img.get(o..o + buf.len()) {
                Some(s) => {
                    buf.copy_from_slice(s);
                    true
                }
                None => false,
            }
        };
        parse(&mut read, 0x28_0000, (0x3FCD_8700, 0x3FCE_9710))
    }

    #[test]
    fn parses_ram_and_flash_segments() {
        // A DROM segment whose data lands at offset 0x20 maps 0x3C00_0020 (same offset mod 64 KiB).
        let img = build(&[(0x3C00_0020, vec![1; 16]), (0x4037_8000, vec![2; 64])], 0x4037_8004);
        let i = parse_vec(&img).unwrap();
        assert_eq!(i.count, 2);
        assert_eq!(i.segments[0], Segment { addr: 0x3C00_0020, len: 16, data: 0x20 });
        assert_eq!(i.len as usize, img.len());
    }

    #[test]
    fn rejects_bad_images() {
        let img = build(&[(0x3C00_0040, vec![1; 16])], 0x4037_8004);
        assert_eq!(parse_vec(&img), Err(Error::Misaligned(0x3C00_0040)));
        let img = build(&[(0x403D_0000, vec![0; 16])], 0x403D_0000);
        assert_eq!(parse_vec(&img), Err(Error::Overlap(0x403D_0000)));
        let img = build(&[(0x4037_8000, vec![0; 16])], 0x4200_0000);
        assert_eq!(parse_vec(&img), Err(Error::Entry(0x4200_0000)));
        let mut img = build(&[(0x4037_8000, vec![0; 16])], 0x4037_8000);
        img[12] = 5;
        assert_eq!(parse_vec(&img), Err(Error::Chip));
        assert_eq!(parse_vec(&[0xFF; 64]), Err(Error::Magic));
    }
}
