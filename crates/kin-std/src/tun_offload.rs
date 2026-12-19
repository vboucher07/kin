//! TCP segmentation and coalescing for a Linux TUN device opened with `IFF_VNET_HDR`.
//!
//! With offloads on, every read and write on the device carries a 10-byte `virtio_net_hdr`
//! before the IP packet, and TCP packets can be up to 64 KB:
//!
//! - **Reads** ([`split`]): the kernel hands over a large TCP packet with the segment size in
//!   the header (`GSO_TCPV6`), or a single packet whose checksum is left for us to finish
//!   (`NEEDS_CSUM`). [`split`] cuts the first into MTU-sized packets, as the kernel's own
//!   segmentation would, and finishes every checksum, so each piece is an ordinary IPv6 packet.
//! - **Writes** ([`Coalescer`]): consecutive in-order segments of one TCP flow are joined back
//!   into one large packet (like the kernel's GRO) and written once.
//!
//! Only IPv6 is handled (the TUN bridge carries IPv6 only). Anything else passes through
//! unchanged, one packet per write.

use crate::tun::PacketBuf;

/// Length of `struct virtio_net_hdr` (without `num_buffers`).
pub(crate) const VNET_HDR_LEN: usize = 10;

const F_NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV6: u8 = 4;
const GSO_ECN: u8 = 0x80;

const IPV6_HDR: usize = 40;
const PROTO_TCP: u8 = 6;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_URG: u8 = 0x20;
const TCP_CWR: u8 = 0x80;

/// Largest IPv6 payload a coalesced packet may have (the payload length field is 16 bits).
const MAX_COALESCED: usize = 65_535;

/// The `virtio_net_hdr` fields used here (host byte order, the TUN default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct VnetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl VnetHdr {
    fn parse(b: &[u8]) -> Option<Self> {
        let b: &[u8; VNET_HDR_LEN] = b.get(..VNET_HDR_LEN)?.try_into().ok()?;
        let u = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        Some(Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u(2),
            gso_size: u(4),
            csum_start: u(6),
            csum_offset: u(8),
        })
    }

    fn write(&self, out: &mut [u8; VNET_HDR_LEN]) {
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
    }
}

/// Ones' complement sum of `data` (big-endian 16-bit words, odd byte padded), unfolded.
fn sum(data: &[u8], mut acc: u64) -> u64 {
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let v = u64::from_be_bytes(*w);
        acc += (v >> 48) + ((v >> 32) & 0xffff) + ((v >> 16) & 0xffff) + (v & 0xffff);
    }
    let (pairs, odd) = rest.as_chunks::<2>();
    for p in pairs {
        acc += u64::from(u16::from_be_bytes(*p));
    }
    if let [b] = odd {
        acc += u64::from(*b) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Unfolded sum of the IPv6 pseudo-header for an upper-layer packet of `len` bytes.
fn pseudo_v6(ip: &[u8], proto: u8, len: usize) -> u64 {
    sum(&ip[8..40], 0) + (len as u64 >> 16) + (len as u64 & 0xffff) + u64::from(proto)
}

/// Writes the full TCP checksum of the IPv6 packet `pkt` whose TCP header starts at `t`.
fn tcp_checksum_v6(pkt: &mut [u8], t: usize) {
    pkt[t + 16] = 0;
    pkt[t + 17] = 0;
    let acc = pseudo_v6(pkt, PROTO_TCP, pkt.len() - t) + sum(&pkt[t..], 0);
    let c = !fold(acc);
    pkt[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
}

/// Splits one frame read from an offload TUN (`virtio_net_hdr` + IP packet) into ordinary IP
/// packets with complete checksums, appending each to `out`. Returns how many were produced; 0
/// for a frame that can't be handled (dropped, as a NIC would).
pub(crate) fn split(frame: &[u8], out: &mut PacketBuf) -> usize {
    let Some(h) = VnetHdr::parse(frame) else {
        return 0;
    };
    let pkt = &frame[VNET_HDR_LEN..];
    match h.gso_type & !GSO_ECN {
        GSO_NONE => {
            let start = usize::from(h.csum_start);
            let at = start + usize::from(h.csum_offset);
            if h.flags & F_NEEDS_CSUM != 0 && at + 2 > pkt.len() {
                return 0;
            }
            let p = out.push_parts(&[pkt]);
            if h.flags & F_NEEDS_CSUM != 0 {
                // The field holds the pseudo-header sum; the rest of the sum is ours to add.
                let c = !fold(sum(&p[start..], 0));
                p[at..at + 2].copy_from_slice(&c.to_be_bytes());
            }
            1
        }
        GSO_TCPV6 => split_tcp6(pkt, h, out),
        _ => 0,
    }
}

fn split_tcp6(pkt: &[u8], h: VnetHdr, out: &mut PacketBuf) -> usize {
    let t = usize::from(h.csum_start);
    let mss = usize::from(h.gso_size);
    if pkt.len() < IPV6_HDR || pkt[0] >> 4 != 6 || t < IPV6_HDR || t + 20 > pkt.len() || mss == 0 {
        return 0;
    }
    let thl = usize::from(pkt[t + 12] >> 4) * 4;
    let hl = t + thl;
    if thl < 20 || hl > pkt.len() {
        return 0;
    }
    let payload = &pkt[hl..];
    let seq0 = u32::from_be_bytes([pkt[t + 4], pkt[t + 5], pkt[t + 6], pkt[t + 7]]);
    let flags0 = pkt[t + 13];
    let n = payload.len().div_ceil(mss).max(1);
    for i in 0..n {
        let chunk = &payload[(i * mss).min(payload.len())..((i + 1) * mss).min(payload.len())];
        let p = out.push_parts(&[&pkt[..hl], chunk]);
        let plen = (p.len() - IPV6_HDR) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        let seq = seq0.wrapping_add((i * mss) as u32);
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        let mut fl = flags0;
        if i + 1 < n {
            fl &= !(TCP_FIN | TCP_PSH);
        }
        if i > 0 {
            fl &= !TCP_CWR;
        }
        p[t + 13] = fl;
        tcp_checksum_v6(p, t);
    }
    n
}

/// A run of segments of one TCP flow being joined.
struct Group {
    /// The joined packet so far (headers of the first segment).
    pkt: Vec<u8>,
    /// Payload length of each segment but possibly the last.
    mss: usize,
    segs: usize,
    next_seq: u32,
    /// Closed: the last segment was short or carried PSH; nothing more may join.
    closed: bool,
}

/// Joins consecutive in-order TCP/IPv6 segments of the same flow into large packets for an
/// offload TUN, and frames everything with a `virtio_net_hdr`. Packets it can't join are
/// written as they are. Order within a flow is kept.
#[derive(Default)]
pub(crate) struct Coalescer {
    groups: Vec<Group>,
    /// Packet buffers of finished groups, for reuse.
    spare: Vec<Vec<u8>>,
    /// Frames ready to write, in order: `virtio_net_hdr` + packet.
    frames: PacketBuf,
}

impl core::fmt::Debug for Coalescer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Coalescer").finish_non_exhaustive()
    }
}

/// Bytes that must be equal for two segments to join (as Linux GRO checks): the IPv6 first
/// word and hop limit, addresses, ports, ACK number, data offset, flags other than CWR, FIN and
/// PSH, window, and the TCP options.
fn same_flow(a: &[u8], b: &[u8]) -> bool {
    const T: usize = IPV6_HDR;
    let thl = usize::from(a[T + 12] >> 4) * 4;
    a[..4] == b[..4]
        && a[6..8] == b[6..8]
        && a[8..40] == b[8..40]
        && a[T..T + 4] == b[T..T + 4]
        && a[T + 8..T + 13] == b[T + 8..T + 13]
        && (a[T + 13] ^ b[T + 13]) & !(TCP_CWR | TCP_FIN | TCP_PSH) == 0
        && a[T + 14..T + 16] == b[T + 14..T + 16]
        && a[T + 20..T + thl] == b[T + 20..T + thl]
}

/// The TCP payload offset of `p` if it may be joined at all: IPv6 with no extension headers,
/// TCP, no SYN/FIN/RST/URG, a payload.
fn joinable(p: &[u8]) -> Option<usize> {
    if p.len() < IPV6_HDR + 20 || p[0] >> 4 != 6 || p[6] != PROTO_TCP {
        return None;
    }
    let plen = usize::from(u16::from_be_bytes([p[4], p[5]]));
    if IPV6_HDR + plen != p.len() {
        return None;
    }
    let thl = usize::from(p[IPV6_HDR + 12] >> 4) * 4;
    let hl = IPV6_HDR + thl;
    if thl < 20 || hl >= p.len() || p[IPV6_HDR + 13] & (TCP_SYN | TCP_FIN | TCP_RST | TCP_URG) != 0
    {
        return None;
    }
    Some(hl)
}

impl Coalescer {
    /// Adds one IPv6 packet (in arrival order).
    pub(crate) fn push(&mut self, p: &[u8]) {
        let Some(hl) = joinable(p) else {
            // Keep order: whatever was joined so far goes out first.
            self.emit_groups();
            self.flush_frame_plain(p);
            return;
        };
        let seq = u32::from_be_bytes([p[44], p[45], p[46], p[47]]);
        let len = p.len() - hl;
        let psh = p[IPV6_HDR + 13] & TCP_PSH != 0;
        if let Some(g) = self
            .groups
            .iter_mut()
            .find(|g| !g.closed && same_flow(&g.pkt, p))
        {
            let fits = g.pkt.len() - IPV6_HDR + len <= MAX_COALESCED;
            if seq == g.next_seq && len <= g.mss && fits {
                g.pkt.extend_from_slice(&p[hl..]);
                g.segs += 1;
                g.next_seq = seq.wrapping_add(len as u32);
                if len < g.mss || psh {
                    if psh {
                        g.pkt[IPV6_HDR + 13] |= TCP_PSH;
                    }
                    g.closed = true;
                }
                return;
            }
            // Out of order or too big: the flow's current group ends here.
            g.closed = true;
        }
        let mut buf = self.spare.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(p);
        self.groups.push(Group {
            pkt: buf,
            mss: len,
            segs: 1,
            next_seq: seq.wrapping_add(len as u32),
            closed: psh,
        });
    }

    fn flush_frame_plain(&mut self, p: &[u8]) {
        self.frames.push_parts(&[&[0u8; VNET_HDR_LEN], p]);
    }

    /// Finishes every group and returns the frames to write, each `virtio_net_hdr` + packet.
    pub(crate) fn finish(&mut self) -> &PacketBuf {
        self.emit_groups();
        &self.frames
    }

    /// Forgets the frames returned by [`Self::finish`], keeping the buffers.
    pub(crate) fn clear(&mut self) {
        self.frames.clear();
    }

    fn emit_groups(&mut self) {
        let mut groups = core::mem::take(&mut self.groups);
        for mut g in groups.drain(..) {
            if g.segs > 1 {
                let p = &mut g.pkt[..];
                let plen = (p.len() - IPV6_HDR) as u16;
                p[4..6].copy_from_slice(&plen.to_be_bytes());
                // CHECKSUM_PARTIAL: the field holds the pseudo-header sum and the kernel
                // finishes it if it forwards the packet. Delivered locally it isn't checked
                // again; the segments came over an authenticated session, which already
                // protects them better than a checksum.
                let thl = usize::from(p[IPV6_HDR + 12] >> 4) * 4;
                let ps = fold(pseudo_v6(p, PROTO_TCP, p.len() - IPV6_HDR));
                p[IPV6_HDR + 16..IPV6_HDR + 18].copy_from_slice(&ps.to_be_bytes());
                let h = VnetHdr {
                    flags: F_NEEDS_CSUM,
                    gso_type: GSO_TCPV6,
                    hdr_len: (IPV6_HDR + thl) as u16,
                    gso_size: g.mss as u16,
                    csum_start: IPV6_HDR as u16,
                    csum_offset: 16,
                };
                let mut hdr = [0u8; VNET_HDR_LEN];
                h.write(&mut hdr);
                self.frames.push_parts(&[&hdr, &g.pkt]);
            } else {
                self.frames.push_parts(&[&[0u8; VNET_HDR_LEN], &g.pkt]);
            }
            self.spare.push(g.pkt);
        }
        self.groups = groups;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP/IPv6 packet with a valid checksum.
    fn tcp6(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HDR + 20];
        p[0] = 0x60;
        p[6] = PROTO_TCP;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
        let t = IPV6_HDR;
        p[t..t + 2].copy_from_slice(&5000u16.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&5201u16.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&77u32.to_be_bytes());
        p[t + 12] = 5 << 4;
        p[t + 13] = flags;
        p[t + 14..t + 16].copy_from_slice(&512u16.to_be_bytes());
        p.extend_from_slice(payload);
        let plen = (p.len() - IPV6_HDR) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        tcp_checksum_v6(&mut p, t);
        p
    }

    fn checksum_ok(p: &[u8]) -> bool {
        fold(pseudo_v6(p, PROTO_TCP, p.len() - IPV6_HDR) + sum(&p[IPV6_HDR..], 0)) == 0xffff
    }

    #[test]
    fn checksum_matches_reference() {
        // RFC 1071 example words.
        assert_eq!(
            fold(sum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7], 0)),
            0xddf2
        );
        assert!(checksum_ok(&tcp6(1, 0x10, b"hello world")));
        assert!(checksum_ok(&tcp6(1, 0x10, b"odd")));
    }

    #[test]
    fn split_tso_frame() {
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let big = tcp6(1000, 0x10 | TCP_PSH | TCP_CWR, &data);
        let mut frame = vec![0u8; VNET_HDR_LEN];
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1200,
            csum_start: 40,
            csum_offset: 16,
        };
        h.write((&mut frame[..]).try_into().unwrap());
        frame.extend_from_slice(&big);
        let mut out = PacketBuf::default();
        assert_eq!(split(&frame, &mut out), 3);
        let mut joined = Vec::new();
        for (i, p) in out.iter().enumerate() {
            assert!(checksum_ok(p), "segment {i}");
            let seq = u32::from_be_bytes([p[44], p[45], p[46], p[47]]);
            assert_eq!(seq, 1000 + 1200 * i as u32);
            let fl = p[IPV6_HDR + 13];
            assert_eq!(fl & TCP_PSH != 0, i == 2);
            assert_eq!(fl & TCP_CWR != 0, i == 0);
            assert_eq!(usize::from(u16::from_be_bytes([p[4], p[5]])) + 40, p.len());
            joined.extend_from_slice(&p[60..]);
        }
        assert_eq!(joined, data);
    }

    #[test]
    fn split_finishes_partial_checksum() {
        let mut p = tcp6(5, 0x10, b"abcdef");
        // As the kernel leaves it: the pseudo-header sum in the field.
        let ps = fold(pseudo_v6(&p, PROTO_TCP, p.len() - 40));
        p[56..58].copy_from_slice(&ps.to_be_bytes());
        let mut frame = vec![0u8; VNET_HDR_LEN];
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            csum_start: 40,
            csum_offset: 16,
            ..VnetHdr::default()
        };
        h.write((&mut frame[..]).try_into().unwrap());
        frame.extend_from_slice(&p);
        let mut out = PacketBuf::default();
        assert_eq!(split(&frame, &mut out), 1);
        assert!(checksum_ok(out.get(0)));
        assert_eq!(out.get(0), &tcp6(5, 0x10, b"abcdef")[..]);
    }

    #[test]
    fn coalesce_round_trips_through_split() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        let mut c = Coalescer::default();
        let mut seq = 9;
        for (k, chunk) in data.chunks(1200).enumerate() {
            let last = k == data.len().div_ceil(1200) - 1;
            c.push(&tcp6(seq, 0x10 | if last { TCP_PSH } else { 0 }, chunk));
            seq += chunk.len() as u32;
        }
        let frame = {
            let frames = c.finish();
            assert_eq!(frames.len(), 1);
            frames.get(0).to_vec()
        };
        let h = VnetHdr::parse(&frame).unwrap();
        assert_eq!(
            (h.gso_type, h.gso_size, h.flags),
            (GSO_TCPV6, 1200, F_NEEDS_CSUM)
        );
        // What the kernel would cut it into again matches the original segments.
        let mut out = PacketBuf::default();
        assert_eq!(split(&frame, &mut out), 5);
        let joined: Vec<u8> = out.iter().flat_map(|p| p[60..].to_vec()).collect();
        assert_eq!(joined, data);
        assert!(out.iter().all(checksum_ok));
        assert!(out.get(4)[IPV6_HDR + 13] & TCP_PSH != 0);
        // Reused after clear: the next batch starts empty.
        c.clear();
        assert_eq!(c.finish().len(), 0);
    }

    #[test]
    fn coalesce_keeps_gaps_flows_and_others_apart() {
        let mut c = Coalescer::default();
        c.push(&tcp6(0, 0x10, &[1; 100]));
        c.push(&tcp6(100, 0x10, &[2; 100]));
        // A gap: starts a new group.
        c.push(&tcp6(300, 0x10, &[3; 100]));
        // A SYN never joins.
        c.push(&tcp6(400, TCP_SYN, &[]));
        // Another flow (different ACK number).
        let mut other = tcp6(400, 0x10, &[4; 100]);
        other[IPV6_HDR + 11] = 9;
        tcp_checksum_v6(&mut other, IPV6_HDR);
        c.push(&other);
        // Not IPv6 TCP.
        c.push(&[0x60, 0, 0, 0, 0, 0, 17, 64]);
        let frames = c.finish();
        // In order: [0,100] joined, [300], the SYN, the other flow, the UDP stub.
        assert_eq!(frames.len(), 5);
        let gso: Vec<u8> = frames.iter().map(|f| f[1]).collect();
        assert_eq!(gso, vec![GSO_TCPV6, 0, 0, 0, 0]);
        assert_eq!(frames.get(2)[VNET_HDR_LEN + IPV6_HDR + 13], TCP_SYN);
    }
}
