//! Site time (`docs/spec/graph.md` §11): the `kin/time` service and the offset estimate.
//!
//! A site's time source is a graph node with a service named [`SERVICE_NAME`]. A call sends a
//! `kin.TimeRequest` (the caller's clock when sending, which the source may ignore) and gets a
//! `kin.Time`: the source's time and its own error, in nanoseconds. A node makes a few calls and
//! keeps the one with the lowest round trip ([`estimate`]): its offset to the source is the
//! source's time minus the midpoint of the call, within half the round trip plus the source's
//! error. The error then grows with the two clocks' drift ([`Estimate::error_after`]).

/// The time service's name in a catalog.
pub const SERVICE_NAME: &str = "kin/time";

/// The schemas of the request and reply types (canonical form, §3.2).
pub const SCHEMA: &str =
    "type kin.TimeRequest\n  sent_ns: i64\ntype kin.Time\n  ns: i64\n  error_ns: u64\n";

/// `kin.TimeRequest`'s type hash.
pub const REQUEST_TYPE: [u8; 16] = [
    0x5c, 0x67, 0x8e, 0xcf, 0x04, 0xb9, 0xb8, 0x57, 0x91, 0x8b, 0x29, 0x40, 0x35, 0xf4, 0x72, 0xdd,
];

/// `kin.Time`'s type hash.
pub const REPLY_TYPE: [u8; 16] = [
    0x9e, 0xd4, 0x00, 0x12, 0x59, 0x26, 0x5e, 0x25, 0xa8, 0x15, 0xae, 0x13, 0x7d, 0x03, 0x79, 0xbc,
];

/// The drift assumed between two clocks, in parts per million: an estimate's error grows by
/// this much of the time since it was made. Ordinary crystals are within ±50 ppm each.
pub const DRIFT_PPM: u64 = 100;

/// A request: `kin.TimeRequest`.
pub fn request(sent_ns: i64) -> [u8; 8] {
    sent_ns.to_le_bytes()
}

/// A reply: `kin.Time`.
pub fn reply(ns: i64, error_ns: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&ns.to_le_bytes());
    b[8..].copy_from_slice(&error_ns.to_le_bytes());
    b
}

/// Reads a reply: the source's time and its error. `None` unless exactly 16 bytes.
pub fn parse_reply(b: &[u8]) -> Option<(i64, u64)> {
    let b: &[u8; 16] = b.try_into().ok()?;
    let (ns, err) = b.split_at(8);
    Some((
        i64::from_le_bytes(ns.try_into().ok()?),
        u64::from_le_bytes(err.try_into().ok()?),
    ))
}

/// One call: the local clock when it was sent and when the reply came, and the reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// Local time when the request left, in nanoseconds.
    pub sent_ns: i64,
    /// Time reported by the source, in nanoseconds.
    pub source_ns: i64,
    /// Uncertainty reported by the source, in nanoseconds.
    pub source_error_ns: u64,
    /// Local time when the reply arrived, in nanoseconds.
    pub received_ns: i64,
}

impl Sample {
    /// The call's round trip (0 if the local clock went backwards).
    pub fn rtt_ns(&self) -> u64 {
        let d = i128::from(self.received_ns) - i128::from(self.sent_ns);
        u64::try_from(d.max(0)).unwrap_or(u64::MAX)
    }
}

/// An offset to the source: site time is local time plus `offset_ns`, within `error_ns`, as of
/// local time `at_ns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    /// Nanoseconds to add to local time to obtain site time.
    pub offset_ns: i64,
    /// Estimated uncertainty of the offset in nanoseconds.
    pub error_ns: u64,
    /// Local timestamp of the estimate in nanoseconds.
    pub at_ns: i64,
}

impl Estimate {
    /// The error at local time `now_ns`: the estimate's, plus the drift since.
    pub fn error_after(&self, now_ns: i64) -> u64 {
        let elapsed = (i128::from(now_ns) - i128::from(self.at_ns)).unsigned_abs();
        let drift = elapsed.saturating_mul(u128::from(DRIFT_PPM)) / 1_000_000;
        self.error_ns
            .saturating_add(u64::try_from(drift).unwrap_or(u64::MAX))
    }

    /// Site time at local time `local_ns`.
    pub fn site_time(&self, local_ns: i64) -> i64 {
        local_ns.saturating_add(self.offset_ns)
    }
}

/// The estimate from the sample with the lowest round trip; `None` if there are none.
pub fn estimate(samples: &[Sample]) -> Option<Estimate> {
    let s = samples.iter().min_by_key(|s| s.rtt_ns())?;
    let rtt = s.rtt_ns();
    // Offset = source time − the call's midpoint on the local clock.
    let mid = (i128::from(s.sent_ns) + i128::from(s.received_ns)) / 2;
    let offset = i128::from(s.source_ns) - mid;
    Some(Estimate {
        offset_ns: i64::try_from(offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX)))
            .unwrap_or(0),
        error_ns: (rtt / 2)
            .saturating_add(rtt % 2)
            .saturating_add(s.source_error_ns),
        at_ns: s.received_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowest_round_trip_wins() {
        // The source is 1 s ahead. A slow call with an asymmetric delay is off by its asymmetry;
        // the fast one is close.
        let s = [
            Sample {
                sent_ns: 0,
                source_ns: 1_000_000_000 + 9_000_000,
                source_error_ns: 0,
                received_ns: 10_000_000,
            },
            Sample {
                sent_ns: 100,
                source_ns: 1_000_000_000 + 150,
                source_error_ns: 7,
                received_ns: 200,
            },
        ];
        let e = estimate(&s).unwrap();
        assert_eq!(e.offset_ns, 1_000_000_000);
        assert_eq!(e.error_ns, 50 + 7);
        assert_eq!(e.site_time(1_000), 1_000_001_000);
        // 1 s later: plus 100 µs of drift.
        assert_eq!(e.error_after(200 + 1_000_000_000), 57 + 100_000);
        assert_eq!(estimate(&[]), None);
    }

    #[test]
    fn requests_and_replies() {
        assert_eq!(parse_reply(&reply(-5, 9)), Some((-5, 9)));
        assert_eq!(parse_reply(&[0; 15]), None);
        assert_eq!(request(7), 7i64.to_le_bytes());
        let s = Sample {
            sent_ns: 10,
            source_ns: 0,
            source_error_ns: 0,
            received_ns: 5,
        };
        assert_eq!(s.rtt_ns(), 0);
        let s = Sample {
            sent_ns: i64::MIN,
            source_ns: i64::MAX,
            source_error_ns: u64::MAX,
            received_ns: i64::MAX,
        };
        let e = estimate(&[s]).unwrap();
        assert_eq!(e.error_ns, u64::MAX);
        let _ = e.error_after(i64::MIN);
    }
}
