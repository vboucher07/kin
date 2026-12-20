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
