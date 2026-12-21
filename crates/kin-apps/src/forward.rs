//! `kin.forward` service codec.
//!
//! # Request (first bytes on a stream)
//! ```text
//! "KINP" | version u8 (=1) | kind u8 (tcp=0, udp=1) | host_len u8 (1..=255) | host | port u16 BE
//! ```
//! The server answers with one [`Status`] byte; on `Ok` the stream then carries the TCP
//! connection's bytes both ways. Decoding is incremental: [`Request::decode`] returns `Ok(None)`
//! until enough bytes have arrived, and reports how many bytes it used (the rest is payload).
//!
//! # Status byte
//! `0` ok, `1` denied (not in allow file), `2` unreachable, `3` bad request, `4` unsupported
//! (version or kind), `5` internal error.
//!
//! # UDP flows
//! Each datagram is `flow_id varint | payload`. The varint is the QUIC variable-length integer
//! (RFC 9000 section 16): the two high bits of the first byte give the length (1, 2, 4, 8
//! bytes), the remaining bits are the big-endian value (max 2^62 - 1).

/// Magic bytes opening a request.
pub const MAGIC: &[u8; 4] = b"KINP";
/// Current protocol version.
pub const VERSION: u8 = 1;

/// Forwarding kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Forward a TCP stream.
    Tcp = 0,
    /// Forward UDP datagrams.
    Udp = 1,
}

/// A decoded forward request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Transport to use at the exit.
    pub kind: Kind,
    /// Host to contact from the exit.
    pub host: String,
    /// Destination port on the host.
    pub port: u16,
}

/// Why a request could not be decoded or encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// The forwarding protocol prefix is missing.
    BadMagic,
    /// The request uses an unsupported version.
    UnsupportedVersion(u8),
    /// The requested transport code is unknown.
    UnsupportedKind(u8),
    /// Empty, over 255 bytes (encode), or not UTF-8 (decode).
    BadHost,
}

impl RequestError {
    /// The status byte a server should answer with.
    pub fn status(self) -> Status {
        match self {
            RequestError::BadMagic | RequestError::BadHost => Status::BadRequest,
            _ => Status::Unsupported,
        }
    }
}

impl Request {
    /// Encode the request.
    pub fn encode(&self) -> Result<Vec<u8>, RequestError> {
        if self.host.is_empty() || self.host.len() > 255 {
            return Err(RequestError::BadHost);
        }
        let mut o = Vec::with_capacity(9 + self.host.len());
        o.extend_from_slice(MAGIC);
        o.push(VERSION);
        o.push(self.kind as u8);
        o.push(self.host.len() as u8);
        o.extend_from_slice(self.host.as_bytes());
        o.extend_from_slice(&self.port.to_be_bytes());
        Ok(o)
    }

    /// Try to decode from the start of `buf`. `Ok(None)` means more bytes are needed;
    /// `Ok(Some((req, used)))` leaves `buf[used..]` as stream payload. Errors are detected as
    /// early as possible (a wrong magic byte fails immediately).
    pub fn decode(buf: &[u8]) -> Result<Option<(Request, usize)>, RequestError> {
        let m = buf.len().min(4);
        if buf[..m] != MAGIC[..m] {
            return Err(RequestError::BadMagic);
        }
        if buf.len() > 4 && buf[4] != VERSION {
            return Err(RequestError::UnsupportedVersion(buf[4]));
        }
        let kind = match buf.get(5) {
            None => return Ok(None),
            Some(0) => Kind::Tcp,
            Some(1) => Kind::Udp,
            Some(&k) => return Err(RequestError::UnsupportedKind(k)),
        };
        let Some(&hl) = buf.get(6) else {
            return Ok(None);
        };
        let hl = hl as usize;
        if hl == 0 {
            return Err(RequestError::BadHost);
        }
        let total = 7 + hl + 2;
        if buf.len() < total {
            return Ok(None);
        }
        let host = std::str::from_utf8(&buf[7..7 + hl]).map_err(|_| RequestError::BadHost)?;
        let port = u16::from_be_bytes([buf[7 + hl], buf[8 + hl]]);
        Ok(Some((
            Request {
                kind,
                host: host.to_string(),
                port,
            },
            total,
        )))
    }
}

/// Response status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The exit accepted the request.
    Ok = 0,
    /// The exit policy forbids this destination.
    Denied = 1,
    /// The exit could not reach the target.
    Unreachable = 2,
    /// The request is malformed.
    BadRequest = 3,
    /// The exit lacks the requested feature.
    Unsupported = 4,
    /// The exit encountered an internal error.
    Internal = 5,
}

impl Status {
    /// Decodes a status byte from the exit.
    pub fn from_u8(b: u8) -> Option<Status> {
        Some(match b {
            0 => Status::Ok,
            1 => Status::Denied,
            2 => Status::Unreachable,
            3 => Status::BadRequest,
            4 => Status::Unsupported,
            5 => Status::Internal,
            _ => return None,
        })
    }
}

/// Largest value a QUIC varint can carry.
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Append a QUIC varint; `false` (nothing written) if `v > VARINT_MAX`.
pub fn put_varint(v: u64, out: &mut Vec<u8>) -> bool {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else if v <= VARINT_MAX {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    } else {
        return false;
    }
    true
}

/// Decode a varint from the start of `buf`: `(value, bytes used)`, `None` if incomplete.
pub fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | b as u64;
    }
    Some((v, len))
}

/// Frame a UDP datagram for `flow`; `None` if the flow id is too large.
pub fn encode_datagram(flow: u64, payload: &[u8]) -> Option<Vec<u8>> {
    let mut o = Vec::with_capacity(payload.len() + 8);
    if !put_varint(flow, &mut o) {
        return None;
    }
    o.extend_from_slice(payload);
    Some(o)
}

/// Split a framed datagram into `(flow id, payload)`; `None` if the prefix is incomplete.
pub fn decode_datagram(buf: &[u8]) -> Option<(u64, &[u8])> {
    let (flow, n) = get_varint(buf)?;
    Some((flow, &buf[n..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> Request {
        Request {
            kind: Kind::Tcp,
            host: "localhost".into(),
            port: 8096,
        }
    }

    #[test]
    fn request_roundtrip_with_trailing_payload() {
        let mut e = req().encode().unwrap();
        assert_eq!(&e[..6], b"KINP\x01\x00");
        assert_eq!(e[6], 9);
        assert_eq!(&e[e.len() - 2..], &8096u16.to_be_bytes());
        let n = e.len();
        e.extend_from_slice(b"GET / HTTP/1.1");
        let (r, used) = Request::decode(&e).unwrap().unwrap();
        assert_eq!(r, req());
        assert_eq!(used, n);
        let u = Request {
            kind: Kind::Udp,
            host: "192.0.2.5".into(),
            port: 53,
        };
        assert_eq!(Request::decode(&u.encode().unwrap()).unwrap().unwrap().0, u);
    }

    #[test]
    fn decode_split_at_every_offset() {
        let e = req().encode().unwrap();
        for i in 0..e.len() {
            assert_eq!(Request::decode(&e[..i]), Ok(None), "prefix {i}");
        }
        assert!(Request::decode(&e).unwrap().is_some());
    }

    #[test]
    fn decode_errors() {
        assert_eq!(Request::decode(b"X"), Err(RequestError::BadMagic));
        assert_eq!(Request::decode(b"RTRQ"), Err(RequestError::BadMagic));
        assert_eq!(
            Request::decode(b"KINP\x02"),
            Err(RequestError::UnsupportedVersion(2))
        );
        assert_eq!(
            Request::decode(b"KINP\x01\x07"),
            Err(RequestError::UnsupportedKind(7))
        );
        assert_eq!(
            Request::decode(b"KINP\x01\x00\x00"),
            Err(RequestError::BadHost)
        );
        assert_eq!(
            Request::decode(b"KINP\x01\x00\x02\xff\xfe\x00\x50"),
            Err(RequestError::BadHost)
        );
        assert_eq!(RequestError::BadMagic.status(), Status::BadRequest);
        assert_eq!(
            RequestError::UnsupportedKind(7).status(),
            Status::Unsupported
        );
        assert_eq!(Request::decode(b""), Ok(None));
    }

    #[test]
    fn encode_host_limits() {
        let mut r = req();
        r.host = String::new();
        assert_eq!(r.encode(), Err(RequestError::BadHost));
        r.host = "a".repeat(256);
        assert_eq!(r.encode(), Err(RequestError::BadHost));
        r.host = "a".repeat(255);
        let e = r.encode().unwrap();
        assert_eq!(Request::decode(&e).unwrap().unwrap().0, r);
    }

    #[test]
    fn status_codes() {
        for s in [
            Status::Ok,
            Status::Denied,
            Status::Unreachable,
            Status::BadRequest,
            Status::Unsupported,
            Status::Internal,
        ] {
            assert_eq!(Status::from_u8(s as u8), Some(s));
        }
        assert_eq!(Status::from_u8(6), None);
    }

    #[test]
    fn varint_rfc9000_vectors() {
        // RFC 9000 appendix A.1 examples.
        let cases: [(&[u8], u64); 4] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];
        for (bytes, v) in cases {
            assert_eq!(get_varint(bytes), Some((v, bytes.len())));
            let mut o = Vec::new();
            assert!(put_varint(v, &mut o));
            assert_eq!(o, bytes);
        }
    }

    #[test]
    fn varint_boundaries_and_errors() {
        for v in [0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, VARINT_MAX] {
            let mut o = Vec::new();
            assert!(put_varint(v, &mut o));
            assert_eq!(get_varint(&o), Some((v, o.len())));
            for i in 0..o.len() {
                assert_eq!(get_varint(&o[..i]), None);
            }
        }
        let mut o = Vec::new();
        assert!(!put_varint(VARINT_MAX + 1, &mut o));
        assert!(o.is_empty());
        let mut o = Vec::new();
        put_varint(5, &mut o);
        assert_eq!(o.len(), 1);
        put_varint(64, &mut o);
        assert_eq!(o.len(), 3);
    }

    #[test]
    fn datagram_framing() {
        let d = encode_datagram(300, b"hello").unwrap();
        assert_eq!(decode_datagram(&d), Some((300, &b"hello"[..])));
        let d = encode_datagram(0, b"").unwrap();
        assert_eq!(decode_datagram(&d), Some((0, &b""[..])));
        assert_eq!(decode_datagram(&[]), None);
        assert_eq!(decode_datagram(&[0x40]), None);
        assert!(encode_datagram(u64::MAX, b"x").is_none());
    }
}
