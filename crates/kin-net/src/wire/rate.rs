//! The one-byte log-scale rate used in announces (path bottleneck) and handshake initiations
//! (minimum rate), docs/milestone-3.md §2 and §5.1.
//!
//! | byte       | rate                                   |
//! |------------|----------------------------------------|
//! | `0`        | zero: "anything" as a minimum rate     |
//! | `1..=254`  | `2^(r/7)` bit/s: 1 bit/s to ~84 Gbit/s  |
//! | `255`      | unlimited (no link on the path yet)     |
//!
//! Steps are 10.4 %, so a stored rate is never off by more than that. No floats: `2^(k/7)`
//! comes from a 7-entry fixed-point table, so this builds on `thumbv6m`.

/// Minimum rate "anything" / a zero rate.
pub const ANY: u8 = 0;
/// No limit (the originator's announce, before any link is counted).
pub const UNLIMITED: u8 = 255;

/// `2^(k/7)` in Q16 for `k = 0..7`.
const FRAC: [u64; 7] = [65536, 72358, 79889, 88205, 97386, 107523, 118715];

/// The rate in bit/s a byte stands for (`u64::MAX` for [`UNLIMITED`]).
pub const fn decode(r: u8) -> u64 {
    match r {
        ANY => 0,
        UNLIMITED => u64::MAX,
        // r / 7 <= 36 and FRAC < 2^17, so the shift stays below 2^53.
        _ => (FRAC[(r % 7) as usize] << (r / 7)) >> 16,
    }
}

/// The largest byte whose rate is at most `bps` (a link's or a path's capacity: never
/// overstated). `0` maps to [`ANY`]; anything at or above the top step maps to 254.
pub fn encode_floor(bps: u64) -> u8 {
    if bps == 0 {
        return ANY;
    }
    // decode is non-decreasing on 1..=254 and decode(1) = 1 <= bps.
    let (mut lo, mut hi) = (1u8, 254u8);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if decode(mid) <= bps {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// The smallest byte whose rate is at least `bps` (a minimum rate: never understated).
/// `0` maps to [`ANY`]; anything above the top step maps to [`UNLIMITED`].
pub fn encode_ceil(bps: u64) -> u8 {
    if bps == 0 {
        return ANY;
    }
    if bps > decode(254) {
        return UNLIMITED;
    }
    let (mut lo, mut hi) = (1u8, 254u8);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if decode(mid) >= bps {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_and_bounds() {
        assert_eq!(decode(ANY), 0);
        assert_eq!(decode(UNLIMITED), u64::MAX);
        assert_eq!(decode(7), 2);
        assert_eq!(decode(70), 1024);
        assert_eq!(decode(7 * 30), 1 << 30);
        assert!(decode(254) > 80_000_000_000);
        for r in 1..254u8 {
            assert!(decode(r) <= decode(r + 1));
        }
        // From 1 kbit/s up every step is a real step, within 10.5 % (integer rounding blurs
        // the bottom of the scale, which no real link uses).
        for r in 70..254u8 {
            let (a, b) = (decode(r), decode(r + 1));
            assert!(b > a && (b - a) * 1000 <= a * 105, "{r}: {a} {b}");
        }
    }

    #[test]
    fn floor_and_ceil() {
        for bps in [
            1u64,
            2,
            3,
            100,
            5_000,
            1_000_000,
            100_000_000,
            1_000_000_000,
            1 << 40,
        ] {
            let f = encode_floor(bps);
            let c = encode_ceil(bps);
            assert!(decode(f) <= bps, "{bps}");
            assert!(decode(c) >= bps, "{bps}");
            assert!(decode(f) <= decode(c));
            if f < 254 {
                assert!(decode(f + 1) > bps || decode(f + 1) == decode(f));
            }
        }
        assert_eq!(encode_floor(0), ANY);
        assert_eq!(encode_ceil(0), ANY);
        assert_eq!(encode_floor(u64::MAX), 254);
        assert_eq!(encode_ceil(u64::MAX), UNLIMITED);
        assert_eq!(encode_floor(1024), 70);
        assert_eq!(encode_ceil(1024), 70);
        // Round trip on every byte's own value.
        for r in 1..=254u8 {
            assert_eq!(decode(encode_floor(decode(r))), decode(r));
            assert_eq!(decode(encode_ceil(decode(r))), decode(r));
        }
    }
}
