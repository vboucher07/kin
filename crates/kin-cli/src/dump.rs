//! `kin dump <FILE.pcap>`: decodes the Kin packets in a capture (docs/spec/wire.md), one line
//! each: the clear-text headers, announces (signature checked, address derived) and labels.
//! Encrypted parts are shown only by their length.
//!
//! Reads classic pcap files (`tcpdump -w`), microsecond or nanosecond, either byte order, with
//! Ethernet, Linux cooked (v1, v2), raw IP or loopback link types; takes UDP over IPv4 and IPv6
//! (not IP fragments). Data packets and responses don't say how long their label is: `--label-len`
//! (default 4, what PC nodes and every relay use). The labels seen in handshakes are remembered,
//! so a data packet is shown with the destination its session was opened to.
//!
//! A capture taken where a node sends with UDP GSO (`--no-gso` turns it off) can hold the kernel's
//! batches: several packets in one datagram, which decode as one malformed packet.

use std::collections::HashMap;
use std::fmt::Write as _;

use kin_net::announce::verify_announce;
use kin_net::dht::wire::parse_envelope;
use kin_net::wire::packet::{
    self, Announce, Beacon, CONTROL_BEACON, CONTROL_ECHO_REPLY, CONTROL_ECHO_REQUEST, CONTROL_HOP,
    CONTROL_PUNCH, DataPacket, HandshakeFrag, HandshakeInit, InitHeader, KemReply, KemRequest,
    PATH_FLAG_FRAG, PATH_FLAG_KEM, PATH_FLAG_KEM_REPLY, PATH_FLAG_REFUSED, PATH_FLAG_REPLY,
    PATH_FLAG_TRACE, PacketType, PathRefused, PathRequest, REROUTE_INIT_BODY, REROUTE_RESP_BODY,
    RespHeader, TraceReply, TraceRequest,
};
use kin_net::wire::rate;

use crate::Result;

const USAGE: &str = "usage: kin dump <FILE.pcap> [--udp-port P] [--label-len N] [--hex] [--max N]";

struct Args {
    file: String,
    port: Option<u16>,
    label_len: usize,
    hex: bool,
    max: Option<usize>,
}

fn parse_args(rest: &[&str]) -> Result<Args> {
    let mut a = Args {
        file: String::new(),
        port: None,
        label_len: 4,
        hex: false,
        max: None,
    };
    let mut it = rest.iter();
    while let Some(&s) = it.next() {
        let mut val = || {
            it.next()
                .copied()
                .ok_or_else(|| format!("{s} needs a value"))
        };
        match s {
            "--udp-port" => a.port = Some(val()?.parse().map_err(|_| "bad --udp-port")?),
            "--label-len" => {
                a.label_len = val()?.parse().map_err(|_| "bad --label-len")?;
                if !(1..=8).contains(&a.label_len) {
                    return Err("--label-len is 1 to 8".into());
                }
            }
            "--max" => a.max = Some(val()?.parse().map_err(|_| "bad --max")?),
            "--hex" => a.hex = true,
            f if f.starts_with("--") => return Err(format!("unknown option {f}\n{USAGE}")),
            f if a.file.is_empty() => a.file = f.to_string(),
            _ => return Err(USAGE.into()),
        }
    }
    if a.file.is_empty() {
        return Err(USAGE.into());
    }
    Ok(a)
}

pub(crate) fn run(rest: &[&str]) -> Result<()> {
    let a = parse_args(rest)?;
    let bytes = std::fs::read(&a.file).map_err(|e| format!("{}: {e}", a.file))?;
    let mut d = Decoder {
        label_len: a.label_len,
        flows: HashMap::new(),
    };
    let (mut shown, mut other, mut cut) = (0usize, 0usize, 0usize);
    let mut t0 = None;
    for rec in Pcap::new(&bytes)? {
        let rec = rec?;
        let Some(u) = udp(rec.link, rec.data) else {
            other += 1;
            continue;
        };
        if a.port.is_some_and(|p| u.src.1 != p && u.dst.1 != p) {
            other += 1;
            continue;
        }
        let t = *t0.get_or_insert(rec.time_ns);
        let rel = rec.time_ns.saturating_sub(t) as f64 / 1e9;
        let what = if u.payload.len() < u.len || rec.data.len() < rec.orig_len {
            // Cut by the capture's snap length: the first bytes are still worth a look.
            cut += 1;
            format!(
                "[capture kept {} B] {}",
                u.payload.len(),
                d.describe_cut(u.payload)
            )
        } else {
            d.describe(u.payload)
        };
        println!(
            "{rel:12.6} {}:{} > {}:{} {:5} {what}",
            u.src.0, u.src.1, u.dst.0, u.dst.1, u.len
        );
        if a.hex {
            for chunk in u.payload.chunks(32) {
                println!("             {}", hex(chunk));
            }
        }
        shown += 1;
        if a.max.is_some_and(|m| shown >= m) {
            break;
        }
    }
    eprintln!(
        "{shown} UDP packets shown ({cut} cut short by the capture), {other} other frames skipped"
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Decoding Kin packets
// ---------------------------------------------------------------------------------------------

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn rate_str(r: u8) -> String {
    match r {
        rate::ANY => "any".into(),
        rate::UNLIMITED => "unlim".into(),
        _ => {
            let bps = rate::decode(r);
            match bps {
                0..1_000 => format!("{bps}b"),
                1_000..1_000_000 => format!("{}k", bps / 1_000),
                1_000_000..1_000_000_000 => format!("{}M", bps / 1_000_000),
                _ => format!("{}G", bps / 1_000_000_000),
            }
        }
    }
}

fn mtu_str(m: u16) -> String {
    if m == packet::NO_MTU {
        "-".into()
    } else {
        m.to_string()
    }
}

struct Decoder {
    label_len: usize,
    /// Label → (destination address, direction) learnt from handshakes.
    flows: HashMap<Vec<u8>, ([u8; 16], &'static str)>,
}

impl Decoder {
    fn describe(&mut self, p: &[u8]) -> String {
        let Some(&b) = p.first() else {
            return "empty".into();
        };
        let ty = match packet::TypeByte::parse(b) {
            Ok(t) => t,
            Err(e) => return format!("not kin ({e:?})"),
        };
        let r = match ty.packet_type {
            PacketType::Data => self.data(p),
            PacketType::HandshakeInit => self.init(p),
            PacketType::HandshakeResp => self.resp(p),
            PacketType::Announce => announce(p),
            PacketType::Path => self.path(p, ty.flags),
            PacketType::Routed => envelope(p),
            PacketType::Control => self.control(p, ty.flags),
            t => Ok(format!("{t:?}")),
        };
        r.unwrap_or_else(|e| format!("{:?} malformed ({e})", ty.packet_type))
    }

    /// A packet the capture cut short: what can be read from its first bytes without misreading
    /// the missing rest as malformed.
    fn describe_cut(&mut self, p: &[u8]) -> String {
        let Some(Ok(t)) = p.first().map(|&b| packet::TypeByte::parse(b)) else {
            return "not kin".into();
        };
        match t.packet_type {
            // Their headers are at the front: decode those.
            PacketType::Data => self.data(p).unwrap_or_else(|e| e),
            PacketType::HandshakeInit => InitHeader::parse(p)
                .map(|(h, _)| format!("INIT → {} (cut)", hex(h.destination)))
                .unwrap_or_else(|_| "INIT (cut)".into()),
            PacketType::Announce if p.len() >= 41 => {
                format!("ANNOUNCE key {}… (cut)", hex(&p[1..9]))
            }
            ty => format!("{ty:?} (cut)"),
        }
    }

    fn flow(&self, label: &[u8]) -> String {
        self.flows
            .get(label)
            .map(|(d, dir)| format!(" {dir} {}", hex(d)))
            .unwrap_or_default()
    }

    fn data(&self, p: &[u8]) -> Result<String> {
        let d = DataPacket::parse(p, self.label_len).map_err(|e| format!("{e:?}"))?;
        Ok(format!(
            "DATA label {} pn …{:0w$x} ({} B){}{} ciphertext {} B",
            hex(d.link_id),
            d.truncated_pn,
            d.pn_len,
            if d.key_phase { " phase 1" } else { "" },
            self.flow(d.link_id),
            d.payload.len(),
            w = d.pn_len * 2
        ))
    }

    fn init(&mut self, p: &[u8]) -> Result<String> {
        let (h, hl) = InitHeader::parse(p).map_err(|e| format!("{e:?}"))?;
        let mut s = format!(
            "{} → {}{} hops {} min {} rate {}/{} mtu {} rev-label {}",
            if h.reroute { "REROUTE-INIT" } else { "INIT" },
            hex(h.destination),
            h.area
                .map(|a| format!(" area {}", hex(a)))
                .unwrap_or_default(),
            h.hops,
            rate_str(h.min_rate),
            rate_str(h.path_rate),
            rate_str(h.reverse_rate),
            mtu_str(h.path_mtu),
            hex(h.reverse_label),
        );
        self.flows
            .insert(h.reverse_label.to_vec(), (*h.destination, "from"));
        if h.reroute {
            if p.len() >= hl + REROUTE_INIT_BODY {
                let b = &p[hl..];
                let ctr = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let _ = write!(s, " token {} counter {ctr}", hex(&b[..8]));
            }
        } else {
            let i = HandshakeInit::parse(p).map_err(|e| format!("{e:?}"))?;
            let _ = write!(
                s,
                " suite {}{} e {}… payload {} B",
                i.suite,
                if i.kem_ct.is_some() { " +kem" } else { "" },
                hex(&i.ephemeral[..4]),
                i.encrypted_payload.len()
            );
        }
        Ok(s)
    }

    fn resp(&mut self, p: &[u8]) -> Result<String> {
        let (h, hl) = RespHeader::parse(p, self.label_len).map_err(|e| format!("{e:?}"))?;
        let dest = self.flows.get(h.label).map(|f| f.0);
        if let Some(d) = dest {
            self.flows.insert(h.forward_label.to_vec(), (d, "to"));
        }
        let body = p.len() - hl;
        Ok(format!(
            "{} label {} fwd-label {} rate {} mtu {}{} body {} B",
            if body == REROUTE_RESP_BODY {
                "REROUTE-RESP?"
            } else {
                "RESP"
            },
            hex(h.label),
            hex(h.forward_label),
            rate_str(h.path_rate),
            mtu_str(h.path_mtu),
            dest.map(|d| format!(" for {}", hex(&d)))
                .unwrap_or_default(),
            body
        ))
    }

    fn path(&self, p: &[u8], flags: u8) -> Result<String> {
        let e = |e: kin_net::wire::Error| format!("{e:?}");
        let l = self.label_len;
        Ok(match flags {
            0 => {
                let r = PathRequest::parse(p).map_err(e)?;
                format!(
                    "PATH-REQ {} hops {} id {}",
                    hex(r.destination),
                    r.hops,
                    hex(r.request_id)
                )
            }
            PATH_FLAG_REFUSED => {
                let r = PathRefused::parse(p, l).map_err(e)?;
                format!(
                    "REFUSED label {} reason {:?}{}",
                    hex(r.label),
                    r.reason,
                    self.flow(r.label)
                )
            }
            PATH_FLAG_TRACE => {
                let r = TraceRequest::parse(p, l).map_err(e)?;
                format!(
                    "TRACE label {} ttl {} probe {}",
                    hex(r.label),
                    r.ttl,
                    hex(&r.probe)
                )
            }
            f if f == PATH_FLAG_TRACE | PATH_FLAG_REPLY => {
                let r = TraceReply::parse(p, l).map_err(e)?;
                format!(
                    "TRACE-REPLY label {} probe {} {} rate {} cost {} queue {} ms",
                    hex(r.label),
                    hex(&r.probe),
                    if r.kind == packet::trace_kind::DESTINATION {
                        "dest"
                    } else {
                        "relay"
                    },
                    rate_str(r.rate),
                    r.cost,
                    r.queue_ms
                )
            }
            PATH_FLAG_KEM => {
                let r = KemRequest::parse(p).map_err(e)?;
                format!(
                    "KEM-REQ {} hops {} chunk {}",
                    hex(r.destination),
                    r.hops,
                    r.chunk_idx
                )
            }
            PATH_FLAG_KEM_REPLY => {
                let r = KemReply::parse(p).map_err(e)?;
                format!(
                    "KEM-REPLY id {} chunk {}/{} offset {} {} B",
                    hex(r.request_id),
                    r.chunk_idx,
                    r.total_chunks,
                    r.offset,
                    r.data.len()
                )
            }
            PATH_FLAG_FRAG => {
                let r = HandshakeFrag::parse(p).map_err(e)?;
                format!(
                    "INIT-FRAG → {} hops {} rev-label {} frag {}/{} offset {} {} B",
                    hex(r.destination),
                    r.hops,
                    hex(r.reverse_label),
                    r.frag_idx,
                    r.frag_total,
                    r.offset,
                    r.chunk.len()
                )
            }
            _ => "type 4, unassigned flags".into(),
        })
    }

    fn control(&self, p: &[u8], kind: u8) -> Result<String> {
        Ok(match kind {
            CONTROL_ECHO_REQUEST => "ECHO-REQ".into(),
            CONTROL_ECHO_REPLY => format!(
                "ECHO-REPLY {}",
                packet::parse_echo_reply(p)
                    .map(hex)
                    .unwrap_or_else(|| "?".into())
            ),
            CONTROL_PUNCH => match packet::parse_punch(p, self.label_len) {
                Some((l, _)) => format!("PUNCH link {}", hex(l)),
                None => return Err("punch".into()),
            },
            CONTROL_BEACON => match Beacon::parse(p) {
                Some(b) => format!(
                    "BEACON port {} flags {} tag {}",
                    b.port,
                    b.flags,
                    hex(&b.tag)
                ),
                None => return Err("beacon".into()),
            },
            CONTROL_HOP => match p.get(1..) {
                Some([0, s0, s1, inner @ ..]) => {
                    let mut d = Decoder {
                        label_len: self.label_len,
                        flows: self.flows.clone(),
                    };
                    format!(
                        "HOP seq {} [{}]",
                        u16::from_le_bytes([*s0, *s1]),
                        d.describe(inner)
                    )
                }
                Some([1, l0, l1, m @ ..]) if m.len() == 4 => format!(
                    "HOP-ACK largest {} mask {:08x}",
                    u16::from_le_bytes([*l0, *l1]),
                    u32::from_le_bytes([m[0], m[1], m[2], m[3]])
                ),
                Some([k @ (2 | 3), n @ ..]) if n.len() == 4 => format!(
                    "{} nonce {}",
                    if *k == 2 { "LIVE-PROBE" } else { "LIVE-ANSWER" },
                    hex(n)
                ),
                Some([4, e @ ..]) if e.len() >= 32 + 16 => {
                    format!("HOP-SEALED eph {}… sealed {} B", hex(&e[..4]), e.len() - 32)
                }
                Some([5, r @ ..]) => format!("SOURCE-PATH INIT {} B", r.len()),
                _ => return Err("hop".into()),
            },
            k => format!("CONTROL kind {k} ({} B)", p.len()),
        })
    }
}

fn announce(p: &[u8]) -> Result<String> {
    let a = Announce::parse(p).map_err(|e| format!("{e:?}"))?;
    let (addr, sig) = match verify_announce(p) {
        Ok(v) => (hex(&v.address.0), "sig ok"),
        Err(_) => ("?".repeat(32), "SIG BAD"),
    };
    let mut s = format!(
        "ANNOUNCE {addr} seq {} name {} {sig}",
        a.sequence,
        hex(a.name_hash)
    );
    if let Some(area) = a.area {
        let _ = write!(s, " global area {}", hex(area));
    }
    if a.caps != 0 {
        let _ = write!(s, " caps {:02x}", a.caps);
    }
    if a.pq_id.is_some() {
        s.push_str(" v2");
    }
    if a.chain.is_some() {
        let _ = write!(s, " chain slot {}", a.sequence / packet::CHAIN_SLOT_MS);
    }
    let _ = write!(
        s,
        " app {} B | hops {} cost {} rate {}{}",
        a.app_data.len(),
        a.path.hops,
        a.path.cost,
        rate_str(a.path.rate),
        if a.path.arq { " arq" } else { "" }
    );
    Ok(s)
}

fn envelope(p: &[u8]) -> Result<String> {
    let e = parse_envelope(p).map_err(|e| format!("{e:?}"))?;
    const OPS: [&str; 11] = [
        "PING",
        "PONG",
        "FIND_NODE",
        "NODES",
        "FIND_VALUE",
        "VALUE",
        "STORE",
        "STORED",
        "FIND_PART",
        "PART",
        "STORE_PART",
    ];
    let op = e
        .body
        .first()
        .map_or("?", |&o| OPS.get(usize::from(o)).copied().unwrap_or("?"));
    Ok(format!(
        "DHT {op} {}@{} → {}@{} hops {} body {} B",
        hex(&e.from.id.0),
        hex(&e.from.area.0),
        hex(&e.to.id.0),
        hex(&e.to.area.0),
        e.hops,
        e.body.len()
    ))
}

// ---------------------------------------------------------------------------------------------
// pcap and IP/UDP
// ---------------------------------------------------------------------------------------------

struct Record<'a> {
    time_ns: u64,
    link: u32,
    data: &'a [u8],
    /// The frame's length on the wire (more than `data` when the capture's snap length cut it).
    orig_len: usize,
}

struct Pcap<'a> {
    rest: &'a [u8],
    be: bool,
    nanos: bool,
    link: u32,
}

impl<'a> Pcap<'a> {
    fn new(b: &'a [u8]) -> Result<Self> {
        let magic = b.get(..4).ok_or("not a pcap file (too short)")?;
        let (be, nanos) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                return Err(
                    "pcapng isn't read: write classic pcap (tcpdump -w, or editcap -F pcap)".into(),
                );
            }
            _ => return Err("not a pcap file".into()),
        };
        let hdr = b.get(..24).ok_or("pcap header cut short")?;
        let mut p = Pcap {
            rest: &b[24..],
            be,
            nanos,
            link: 0,
        };
        p.link = p.u32(&hdr[20..24]) & 0x0fff_ffff;
        Ok(p)
    }

    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    }
}

impl<'a> Iterator for Pcap<'a> {
    type Item = Result<Record<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some(h) = self.rest.get(..16) else {
            self.rest = &[];
            return Some(Err("pcap record header cut short".into()));
        };
        let (sec, frac, incl) = (self.u32(&h[..4]), self.u32(&h[4..8]), self.u32(&h[8..12]));
        let orig = self.u32(&h[12..16]) as usize;
        let Some(data) = self.rest.get(16..16 + incl as usize) else {
            self.rest = &[];
            return Some(Err(
                "pcap record cut short (capture still being written?)".into()
            ));
        };
        self.rest = &self.rest[16 + incl as usize..];
        let frac_ns = if self.nanos {
            u64::from(frac)
        } else {
            u64::from(frac) * 1_000
        };
        Some(Ok(Record {
            time_ns: u64::from(sec) * 1_000_000_000 + frac_ns,
            link: self.link,
            data,
            orig_len: orig.max(data.len()),
        }))
    }
}

struct Udp<'a> {
    src: (std::net::IpAddr, u16),
    dst: (std::net::IpAddr, u16),
    payload: &'a [u8],
    /// The datagram's length per its UDP header (more than `payload` when the capture cut it).
    len: usize,
}

/// The UDP datagram in a captured frame, if it holds one.
fn udp(link: u32, f: &[u8]) -> Option<Udp<'_>> {
    let ip = match link {
        // Ethernet: skip VLAN tags.
        1 => {
            let mut off = 12;
            loop {
                let et = u16::from_be_bytes([*f.get(off)?, *f.get(off + 1)?]);
                match et {
                    0x8100 | 0x88a8 => off += 4,
                    0x0800 | 0x86dd => break f.get(off + 2..)?,
                    _ => return None,
                }
            }
        }
        // BSD loopback / null: a 4-byte family in host order.
        0 => f.get(4..)?,
        // Raw IP, raw IPv4, raw IPv6.
        12 | 101 | 228 | 229 => f,
        // Linux cooked v1 and v2.
        113 => f.get(16..)?,
        276 => f.get(20..)?,
        _ => return None,
    };
    let (src, dst, l4) = match ip.first()? >> 4 {
        4 => {
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
            let frag = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
            if *ip.get(9)? != 17 || frag & 0x3fff != 0 {
                return None; // not UDP, or a fragment
            }
            let s: [u8; 4] = ip.get(12..16)?.try_into().ok()?;
            let d: [u8; 4] = ip.get(16..20)?.try_into().ok()?;
            (s.into(), d.into(), ip.get(ihl..total.min(ip.len()))?)
        }
        6 => {
            if *ip.get(6)? != 17 {
                return None; // not UDP (extension headers aren't followed)
            }
            let s: [u8; 16] = ip.get(8..24)?.try_into().ok()?;
            let d: [u8; 16] = ip.get(24..40)?.try_into().ok()?;
            let len = usize::from(u16::from_be_bytes([*ip.get(4)?, *ip.get(5)?]));
            (s.into(), d.into(), ip.get(40..(40 + len).min(ip.len()))?)
        }
        _ => return None,
    };
    let sp = u16::from_be_bytes([*l4.first()?, *l4.get(1)?]);
    let dp = u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?]);
    let ulen = usize::from(u16::from_be_bytes([*l4.get(4)?, *l4.get(5)?]));
    let payload = l4.get(8..ulen.clamp(8, l4.len()))?;
    Some(Udp {
        src: (src, sp),
        dst: (dst, dp),
        payload,
        len: ulen.saturating_sub(8),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pcap with one Ethernet/IPv4/UDP frame carrying `payload`.
    fn pcap(payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        let total = 20 + 8 + payload.len();
        f.extend_from_slice(&[
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0x40,
            0,
            64,
            17,
            0,
            0,
        ]);
        f.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        let ulen = 8 + payload.len();
        f.extend_from_slice(&[0x10, 0x93, 0x10, 0x93, (ulen >> 8) as u8, ulen as u8, 0, 0]);
        f.extend_from_slice(payload);
        let mut b = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&65535u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]);
        b.extend_from_slice(&(f.len() as u32).to_le_bytes());
        b.extend_from_slice(&(f.len() as u32).to_le_bytes());
        b.extend_from_slice(&f);
        b
    }

    #[test]
    fn decodes_the_spec_vectors() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors.txt");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let get = |k: &str| {
            let v = text
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix(" = "))
                .unwrap();
            (0..v.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let mut d = Decoder {
            label_len: 4,
            flows: HashMap::new(),
        };
        let ann = d.describe(&get("announce.bob"));
        assert!(
            ann.starts_with("ANNOUNCE 9234f1ace0b3e2538563106dadf65b01 seq 1765400000000"),
            "{ann}"
        );
        assert!(ann.contains("sig ok"), "{ann}");
        let init = d.describe(&get("handshake.init"));
        assert!(
            init.starts_with("INIT → 9234f1ace0b3e2538563106dadf65b01"),
            "{init}"
        );
        assert!(init.contains("rev-label a1a2a3a4 suite 0"), "{init}");
        let resp = d.describe(&get("handshake.resp"));
        assert!(resp.contains("label a1a2a3a4 fwd-label b1b2b3b4"), "{resp}");
        let data = d.describe(&get("data.alice.1"));
        assert!(
            data.contains("label b1b2b3b4 pn …01") && data.contains("to 9234f1ace0b3"),
            "{data}"
        );
        assert!(d.describe(&get("path_refused")).contains("Busy"));
        assert!(
            d.describe(&get("control.punch"))
                .starts_with("PUNCH link b1b2b3b4")
        );
        let v2 = d.describe(&get("announce.bob_v2_chain"));
        assert!(
            v2.contains("v2 chain slot 220675000") && v2.contains("sig ok"),
            "{v2}"
        );
    }

    #[test]
    fn reads_a_pcap() {
        let b = pcap(&[
            0x20, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 1, 1, 1, 1, 1, 1, 1,
        ]);
        let rec = Pcap::new(&b).unwrap().next().unwrap().unwrap();
        assert_eq!(rec.time_ns, 1_000_005_000);
        let u = udp(rec.link, rec.data).unwrap();
        assert_eq!((u.src.1, u.dst.1), (4243, 4243));
        let mut d = Decoder {
            label_len: 4,
            flows: HashMap::new(),
        };
        assert!(
            d.describe(u.payload)
                .starts_with("PATH-REQ 0102030405060708090a0b0c0d0e0f10 hops 2")
        );
        assert!(Pcap::new(&[0x0a, 0x0d, 0x0d, 0x0a]).is_err());
    }
}
