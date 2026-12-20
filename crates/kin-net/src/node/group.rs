//! Group values: link-local packets for every endpoint on an interface that joined a group
//! (`docs/spec/graph.md` §8.3, `wire.md` §9, hop sub-kind 6).
//!
//! Wire format: `[0x37][6][group 8][payload]`. Sent to every neighbour on one interface, never
//! forwarded. The node hands those of groups its owner joined to [`Node::recv_group`](super::Node::recv_group)
//! and drops the others.

use super::arq::type_byte;

/// [`CONTROL_HOP`](crate::wire::packet::CONTROL_HOP) kind for a group value.
pub const KIND_GROUP: u8 = 6;
/// A group address.
pub type Group = [u8; GROUP_LEN];
/// Group address length.
pub const GROUP_LEN: usize = 8;
/// Bytes before the payload.
pub const GROUP_HEADER: usize = 2 + GROUP_LEN;

/// Writes a group value into `buf`; returns its length, or `None` if `buf` is too small.
pub fn write_group(buf: &mut [u8], group: &Group, payload: &[u8]) -> Option<usize> {
    let len = GROUP_HEADER.checked_add(payload.len())?;
    let out = buf.get_mut(..len)?;
    out[0] = type_byte();
    out[1] = KIND_GROUP;
    out[2..GROUP_HEADER].copy_from_slice(group);
    out[GROUP_HEADER..].copy_from_slice(payload);
    Some(len)
}

/// The group and payload of a group value; `None` for any other packet or a short one.
pub fn parse_group(packet: &[u8]) -> Option<(&Group, &[u8])> {
    if packet.first() != Some(&type_byte()) || packet.get(1) != Some(&KIND_GROUP) {
        return None;
    }
    let group = packet.get(2..GROUP_HEADER)?.try_into().ok()?;
    Some((group, &packet[GROUP_HEADER..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut buf = [0u8; 32];
        let n = write_group(&mut buf, &[7; 8], b"abc").unwrap();
        assert_eq!(n, 13);
        assert_eq!(&buf[..2], &[0x37, 6]);
        assert_eq!(parse_group(&buf[..n]), Some((&[7; 8], &b"abc"[..])));
        assert_eq!(parse_group(&buf[..9]), None);
        assert_eq!(parse_group(&buf[..10]), Some((&[7; 8], &[][..])));
        buf[1] = 5;
        assert_eq!(parse_group(&buf[..n]), None);
        assert_eq!(write_group(&mut [0u8; 12], &[7; 8], b"abc"), None);
    }
}

#[cfg(test)]
mod fixed_tests {
    use crate::node::{FixedGroups, GROUP_HEADER, GROUP_SLOT, parse_group};

    /// The tables used without `alloc`: joining, dropping the oldest value when full, and
    /// values too large for a slot.
    #[test]
    fn fixed_groups() {
        let mut g = FixedGroups::new();
        for i in 0..8u8 {
            assert!(g.join(&[i; 8]));
        }
        assert!(g.join(&[3; 8]), "joining twice is fine");
        assert!(!g.join(&[9; 8]), "full");
        g.leave(&[3; 8]);
        assert!(!g.joined(&[3; 8]) && g.joined(&[7; 8]));
        assert!(g.join(&[9; 8]));

        // Three values in two slots: the first is dropped.
        assert!(!g.push_in(1, &[1; 8], b"one"));
        assert!(!g.push_in(2, &[2; 8], b"two"));
        assert!(g.push_in(3, &[4; 8], b"three"));
        let mut buf = [0u8; 8];
        assert_eq!(g.pop_in(&mut [0u8; 2]), None, "too small: stays queued");
        assert_eq!(g.pop_in(&mut buf), Some((2, [2; 8], 3)));
        assert_eq!(&buf[..3], b"two");
        assert_eq!(g.pop_in(&mut buf), Some((3, [4; 8], 5)));
        assert_eq!(g.pop_in(&mut buf), None);
        assert!(!g.push_in(1, &[1; 8], &[0; GROUP_SLOT + 1]), "not kept");
        assert_eq!(g.in_len(), 0);

        // Outgoing packets.
        assert!(
            g.push_out(0, &[5; 8], &[7; GROUP_SLOT - GROUP_HEADER])
                .is_some()
        );
        assert!(
            g.push_out(0, &[5; 8], &[7; GROUP_SLOT - GROUP_HEADER + 1])
                .is_none()
        );
        assert!(g.push_out(1, &[6; 8], b"x").is_some());
        assert!(g.out_full());
        let mut pkt = [0u8; GROUP_SLOT];
        assert_eq!(g.pop_out(&mut pkt), Some((0, GROUP_SLOT)));
        let (grp, payload) = parse_group(&pkt).unwrap();
        assert_eq!((grp, payload.len()), (&[5; 8], GROUP_SLOT - GROUP_HEADER));
        assert_eq!(g.pop_out(&mut pkt), Some((1, GROUP_HEADER + 1)));
        assert_eq!(
            parse_group(&pkt[..GROUP_HEADER + 1]),
            Some((&[6; 8], &b"x"[..]))
        );
        assert_eq!(g.pop_out(&mut pkt), None);
    }
}
