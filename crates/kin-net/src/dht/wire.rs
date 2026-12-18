//! The type-5 routed envelope and the DHT RPC bodies (docs/milestone-5.md §3.3).
//!
//! ```text
//! envelope  [type=5 | kind][hops][to area 8][to node 16][from area 8][from node 16][body]
//! kind 0    body = [op][request ID 8][…]
//!
//! op 0 PING        (nothing)
//! op 1 PONG        [node public key 32][signature 64]   Ed25519 over "kin/dht-pong" ‖ request ID ‖ from area
//! op 2 FIND_NODE   [target 16][max reply u16 LE]
//! op 3 NODES       [count 1][count × (DHT ID 16, area ID 8)]          count ≤ K
//! op 4 FIND_VALUE  [record kind 1][key 16][max reply u16 LE]
//! op 5 VALUE       [status 1][record…]   status 0 = found (record = rest), 1 = too big (nothing follows)
//! op 6 STORE       [record kind 1][key 16][record…]                    record = rest, 1..=1024 bytes
//! op 7 STORED      [status 1]
//! op 8 FIND_PART   [record kind 1][key 16][part index 1][max reply u16 LE]
//! op 9 PART        [part count 1][part index 1][digest 8][part…]          part = rest, 1..=1024 bytes
//! op 10 STORE_PART [record kind 1][key 16][part count 1][part index 1][digest 8][part…]
//! ```
//!
//! Records longer than [`MAX_RECORD`] (up to [`MAX_LARGE_RECORD`], the post-quantum records of
//! docs/milestone-5.5.md §2.7) move in parts of [`PART_LEN`] bytes, the last one shorter: part
//! `i` is bytes `i·1024..`. The digest ([`record_digest`]) names the version of the record the
//! part belongs to, so parts of two versions are never joined. A FIND_PART miss is answered
//! with NODES, a record too big for the asker with VALUE "too big", a STORE_PART that leaves
//! the record incomplete with STORED [`stored::PART`].
//!
//! In the header, an address is the area ID then the DHT ID (relays route by the area, at bytes
//! 2..10); in a NODES reply, a contact is the DHT ID then the area ID.
//!
//! The hop byte is a plain count (`≤` [`MAX_HOPS`]); bits 7–6 are reserved and rejected as
//! [`Error::UnsupportedFeature`], like an unknown envelope kind. A FIND_VALUE miss is answered with
//! NODES under the same request ID. "Max reply" is the largest envelope the asker can take back
//! (its path MTU); the answerer cuts NODES to fit or answers VALUE "too big".
//!
//! Parsers never panic and reject trailing bytes; writers refuse anything over [`MAX_ENVELOPE`].

use crate::wire::packet::{KEY_LEN, MAX_HOPS, SIGNATURE_LEN, TYPE_ROUTED_ENVELOPE, VERSION};
use crate::wire::{Error, Reader, Writer};

use super::{AREA_ID_LEN, AreaId, Contact, DHT_ID_LEN, DhtId};

/// Envelope kind carrying a DHT RPC.
pub const KIND_DHT: u8 = 0;
/// Largest envelope sent or accepted (§3.3: packets stay under 1 200 B).
pub const MAX_ENVELOPE: usize = 1200;
/// Envelope header: type, hops, to (area, node), from (area, node).
pub const HEADER_LEN: usize = 2 + 2 * CONTACT_LEN;
/// A contact on the wire: DHT ID then area ID.
pub const CONTACT_LEN: usize = DHT_ID_LEN + AREA_ID_LEN;
/// Length of a request ID.
pub const REQUEST_ID_LEN: usize = 8;
/// Most contacts in one NODES reply (the bucket size *k*).
pub const MAX_NODES: usize = 8;
/// Largest record carried in STORE or VALUE (§3.2).
pub const MAX_RECORD: usize = 1024;
/// Bytes per part of a record sent in parts (FIND_PART, PART, STORE_PART).
pub const PART_LEN: usize = 1024;
/// Most parts in one record.
pub const MAX_PARTS: usize = 8;
/// Largest record sent in parts.
pub const MAX_LARGE_RECORD: usize = PART_LEN * MAX_PARTS;
/// Length of a record digest ([`record_digest`]).
pub const DIGEST_LEN: usize = 8;
/// Domain separator of record digests.
pub const DIGEST_DOMAIN: &[u8] = b"kin/dht-part";
/// Domain separator of the PONG signature.
pub const PONG_DOMAIN: &[u8] = b"kin/dht-pong";

/// RPC op codes.
pub mod op {
    /// Liveness / identity check.
    pub const PING: u8 = 0;
    /// Signed answer to a PING.
    pub const PONG: u8 = 1;
    /// Asks for the contacts closest to a target.
    pub const FIND_NODE: u8 = 2;
    /// Up to *k* contacts.
    pub const NODES: u8 = 3;
    /// Asks for a record (or the closest contacts).
    pub const FIND_VALUE: u8 = 4;
    /// A record, or "too big".
    pub const VALUE: u8 = 5;
    /// Asks the receiver to keep a record.
    pub const STORE: u8 = 6;
    /// The outcome of a STORE.
    pub const STORED: u8 = 7;
    /// Asks for one part of a record (or the closest contacts).
    pub const FIND_PART: u8 = 8;
    /// One part of a record.
    pub const PART: u8 = 9;
    /// One part of a record to keep.
    pub const STORE_PART: u8 = 10;
}

/// VALUE status: the record follows.
pub const VALUE_FOUND: u8 = 0;
/// VALUE status: the record doesn't fit the asker's max reply; try another replica.
pub const VALUE_TOO_BIG: u8 = 1;

/// STORED status codes.
pub mod stored {
    /// Kept (new, newer, merged or refreshed).
    pub const OK: u8 = 0;
    /// Failed verification (bad signature, wrong key, bad layout).
    pub const INVALID: u8 = 1;
    /// Older than what is stored (lower announce sequence or site version).
    pub const STALE: u8 = 2;
    /// The publisher's hourly allowance is used up.
    pub const RATE_LIMITED: u8 = 3;
    /// The store is full of records closer to this node than the key.
    pub const FULL: u8 = 4;
    /// Larger than the record cap.
    pub const TOO_BIG: u8 = 5;
    /// A part was kept; the record isn't complete yet.
    pub const PART: u8 = 6;
}

/// The number of parts of a record of `len` bytes.
pub const fn part_count(len: usize) -> usize {
    len.div_ceil(PART_LEN)
}

/// `BLAKE2s("kin/dht-part" ‖ record)[0..8]`: names one version of a record sent in parts.
pub fn record_digest(record: &[u8]) -> [u8; DIGEST_LEN] {
    let h = super::record::hash16(&[DIGEST_DOMAIN, record]);
    let mut d = [0u8; DIGEST_LEN];
    d.copy_from_slice(&h[..DIGEST_LEN]);
    d
}

/// One part of a record (PART and STORE_PART).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part<'a> {
    /// Parts in the record (1..=[`MAX_PARTS`]).
    pub count: u8,
    /// This part's index (below `count`).
    pub index: u8,
    /// [`record_digest`] of the whole record.
    pub digest: [u8; DIGEST_LEN],
    /// The bytes (1..=[`PART_LEN`]; exactly [`PART_LEN`] unless it is the last part).
    pub bytes: &'a [u8],
}

impl<'a> Part<'a> {
    /// Part `index` of `record` (which must be 1..=[`MAX_LARGE_RECORD`] bytes).
    pub fn of(record: &'a [u8], digest: [u8; DIGEST_LEN], index: u8) -> Option<Part<'a>> {
        let count = part_count(record.len());
        if record.is_empty() || count > MAX_PARTS || usize::from(index) >= count {
            return None;
        }
        let start = usize::from(index) * PART_LEN;
        let end = (start + PART_LEN).min(record.len());
        Some(Part {
            count: count as u8,
            index,
            digest,
            bytes: &record[start..end],
        })
    }

    /// Errors: [`Error::Malformed`] for a part that can't be one of a record.
    pub fn check(&self) -> Result<(), Error> {
        let last = self.index.wrapping_add(1) == self.count;
        if self.count == 0
            || usize::from(self.count) > MAX_PARTS
            || self.index >= self.count
            || self.bytes.is_empty()
            || self.bytes.len() > PART_LEN
            || (!last && self.bytes.len() != PART_LEN)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

/// A parsed envelope header with its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Hops travelled so far.
    pub hops: u8,
    /// Destination (area, DHT node).
    pub to: Contact,
    /// Sender (area, DHT node), as claimed: only a PONG proves it.
    pub from: Contact,
    /// The DHT RPC body.
    pub body: &'a [u8],
}

/// The contacts of a NODES reply: as received (raw 24-byte records) or to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeList<'a> {
    /// `count × 24` bytes from the wire (already length-checked).
    Wire(&'a [u8]),
    /// Contacts to encode.
    Slice(&'a [Contact]),
}

impl<'a> NodeList<'a> {
    /// Number of contacts.
    pub fn len(&self) -> usize {
        match self {
            NodeList::Wire(b) => b.len() / CONTACT_LEN,
            NodeList::Slice(s) => s.len(),
        }
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The contacts.
    pub fn iter(&self) -> impl Iterator<Item = Contact> + 'a {
        let (wire, slice): (&'a [u8], &'a [Contact]) = match *self {
            NodeList::Wire(b) => (b, &[]),
            NodeList::Slice(s) => (&[], s),
        };
        wire.as_chunks::<CONTACT_LEN>()
            .0
            .iter()
            .map(|c| contact_from_bytes(c))
            .chain(slice.iter().copied())
    }
}

/// An RPC body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rpc<'a> {
    /// PING.
    Ping,
    /// PONG: the responder's node key and its signature over the PING's request ID.
    Pong {
        /// The responder's Ed25519 node key (its DHT ID is a hash of it).
        public_key: &'a [u8; KEY_LEN],
        /// See [`pong_message`].
        signature: &'a [u8; SIGNATURE_LEN],
    },
    /// FIND_NODE.
    FindNode {
        /// The ID looked up.
        target: DhtId,
        /// The largest envelope the asker takes back.
        max_reply: u16,
    },
    /// NODES (answers FIND_NODE, and FIND_VALUE on a miss).
    Nodes(NodeList<'a>),
    /// FIND_VALUE.
    FindValue {
        /// Record kind ([`super::record::KIND_LOCATOR`], [`super::record::KIND_SITE`]).
        kind: u8,
        /// The record key.
        key: DhtId,
        /// The largest envelope the asker takes back.
        max_reply: u16,
    },
    /// VALUE with the record.
    Value(&'a [u8]),
    /// VALUE "too big".
    ValueTooBig,
    /// STORE.
    Store {
        /// Record kind.
        kind: u8,
        /// The record key.
        key: DhtId,
        /// The record (1..=[`MAX_RECORD`] bytes).
        record: &'a [u8],
    },
    /// STORED with a [`stored`] status.
    Stored(u8),
    /// FIND_PART.
    FindPart {
        /// Record kind.
        kind: u8,
        /// The record key.
        key: DhtId,
        /// The part asked for.
        index: u8,
        /// The largest envelope the asker takes back.
        max_reply: u16,
    },
    /// PART (answers FIND_PART).
    Part(Part<'a>),
    /// STORE_PART.
    StorePart {
        /// Record kind.
        kind: u8,
        /// The record key.
        key: DhtId,
        /// The part.
        part: Part<'a>,
    },
}

impl Rpc<'_> {
    /// The op code.
    pub fn op(&self) -> u8 {
        match self {
            Rpc::Ping => op::PING,
            Rpc::Pong { .. } => op::PONG,
            Rpc::FindNode { .. } => op::FIND_NODE,
            Rpc::Nodes(_) => op::NODES,
            Rpc::FindValue { .. } => op::FIND_VALUE,
            Rpc::Value(_) | Rpc::ValueTooBig => op::VALUE,
            Rpc::Store { .. } => op::STORE,
            Rpc::Stored(_) => op::STORED,
            Rpc::FindPart { .. } => op::FIND_PART,
            Rpc::Part(_) => op::PART,
            Rpc::StorePart { .. } => op::STORE_PART,
        }
    }

    /// True for requests (PING, FIND_NODE, FIND_VALUE, STORE, FIND_PART, STORE_PART).
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            Rpc::Ping
                | Rpc::FindNode { .. }
                | Rpc::FindValue { .. }
                | Rpc::Store { .. }
                | Rpc::FindPart { .. }
                | Rpc::StorePart { .. }
        )
    }
}

/// A parsed RPC body: request ID and RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// Random per request, echoed by the response.
    pub request_id: [u8; REQUEST_ID_LEN],
    /// The RPC.
    pub rpc: Rpc<'a>,
}

fn contact_from_bytes(b: &[u8]) -> Contact {
    let mut id = [0u8; DHT_ID_LEN];
    let mut area = [0u8; AREA_ID_LEN];
    id.copy_from_slice(&b[..DHT_ID_LEN]);
    area.copy_from_slice(&b[DHT_ID_LEN..CONTACT_LEN]);
    Contact {
        id: DhtId(id),
        area: AreaId(area),
    }
}

fn write_contact(w: &mut Writer<'_>, c: &Contact) -> Result<(), Error> {
    w.bytes(&c.id.0)?;
    w.bytes(&c.area.0)
}

/// An envelope header's address: area first (what relays route by), then the node.
fn read_header_contact(r: &mut Reader<'_>) -> Result<Contact, Error> {
    let area = AreaId(*r.array::<AREA_ID_LEN>()?);
    let id = DhtId(*r.array::<DHT_ID_LEN>()?);
    Ok(Contact { id, area })
}

fn write_header_contact(w: &mut Writer<'_>, c: &Contact) -> Result<(), Error> {
    w.bytes(&c.area.0)?;
    w.bytes(&c.id.0)
}

/// The routed-envelope type byte for `kind` (`0..=7`).
pub const fn type_byte(kind: u8) -> u8 {
    (VERSION << 6) | (TYPE_ROUTED_ENVELOPE << 3) | (kind & 0b111)
}

/// Parses a type-5 envelope header. Errors: [`Error::UnsupportedVersion`],
/// [`Error::WrongPacketType`] (not type 5), [`Error::UnsupportedFeature`] (an envelope kind other
/// than [`KIND_DHT`], or a reserved hop-byte bit), [`Error::ValueTooLarge`] (more than
/// [`MAX_HOPS`] hops, or longer than [`MAX_ENVELOPE`]), [`Error::UnexpectedEnd`].
pub fn parse_envelope(packet: &[u8]) -> Result<Envelope<'_>, Error> {
    if packet.len() > MAX_ENVELOPE {
        return Err(Error::ValueTooLarge);
    }
    let mut r = Reader::new(packet);
    let t = r.u8()?;
    if t >> 6 != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if (t >> 3) & 0b111 != TYPE_ROUTED_ENVELOPE {
        return Err(Error::WrongPacketType);
    }
    if t & 0b111 != KIND_DHT {
        return Err(Error::UnsupportedFeature);
    }
    let hops = r.u8()?;
    if hops & 0xc0 != 0 {
        return Err(Error::UnsupportedFeature);
    }
    if hops > MAX_HOPS {
        return Err(Error::ValueTooLarge);
    }
    let to = read_header_contact(&mut r)?;
    let from = read_header_contact(&mut r)?;
    Ok(Envelope {
        hops,
        to,
        from,
        body: r.rest(),
    })
}

/// Parses an RPC body. Errors: [`Error::Malformed`] (unknown op, unknown VALUE status, more than
/// [`MAX_NODES`] contacts, an empty STORE record, trailing bytes), [`Error::ValueTooLarge`] (a
/// record over [`MAX_RECORD`]), [`Error::UnexpectedEnd`].
pub fn parse_message(body: &[u8]) -> Result<Message<'_>, Error> {
    let mut r = Reader::new(body);
    let code = r.u8()?;
    let request_id = *r.array::<REQUEST_ID_LEN>()?;
    let rpc = match code {
        op::PING => Rpc::Ping,
        op::PONG => Rpc::Pong {
            public_key: r.array()?,
            signature: r.array()?,
        },
        op::FIND_NODE => Rpc::FindNode {
            target: DhtId(*r.array()?),
            max_reply: u16::from_le_bytes(*r.array()?),
        },
        op::NODES => {
            let n = usize::from(r.u8()?);
            if n > MAX_NODES {
                return Err(Error::Malformed);
            }
            Rpc::Nodes(NodeList::Wire(r.take(n * CONTACT_LEN)?))
        }
        op::FIND_VALUE => Rpc::FindValue {
            kind: r.u8()?,
            key: DhtId(*r.array()?),
            max_reply: u16::from_le_bytes(*r.array()?),
        },
        op::VALUE => match r.u8()? {
            VALUE_FOUND => Rpc::Value(check_record(r.rest())?),
            VALUE_TOO_BIG => Rpc::ValueTooBig,
            _ => return Err(Error::Malformed),
        },
        op::STORE => Rpc::Store {
            kind: r.u8()?,
            key: DhtId(*r.array()?),
            record: check_record(r.rest())?,
        },
        op::STORED => Rpc::Stored(r.u8()?),
        op::FIND_PART => Rpc::FindPart {
            kind: r.u8()?,
            key: DhtId(*r.array()?),
            index: r.u8()?,
            max_reply: u16::from_le_bytes(*r.array()?),
        },
        op::PART => Rpc::Part(read_part(&mut r)?),
        op::STORE_PART => Rpc::StorePart {
            kind: r.u8()?,
            key: DhtId(*r.array()?),
            part: read_part(&mut r)?,
        },
        _ => return Err(Error::Malformed),
    };
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(Message { request_id, rpc })
}

fn read_part<'a>(r: &mut Reader<'a>) -> Result<Part<'a>, Error> {
    let p = Part {
        count: r.u8()?,
        index: r.u8()?,
        digest: *r.array()?,
        bytes: r.rest(),
    };
    p.check()?;
    Ok(p)
}

fn write_part(w: &mut Writer<'_>, p: &Part<'_>) -> Result<(), Error> {
    w.u8(p.count)?;
    w.u8(p.index)?;
    w.bytes(&p.digest)?;
    w.bytes(p.bytes)
}

fn check_record(rec: &[u8]) -> Result<&[u8], Error> {
    if rec.is_empty() {
        Err(Error::Malformed)
    } else if rec.len() > MAX_RECORD {
        Err(Error::ValueTooLarge)
    } else {
        Ok(rec)
    }
}

/// Encoded length of `msg` inside an envelope.
pub fn encoded_len(msg: &Message<'_>) -> usize {
    HEADER_LEN
        + 1
        + REQUEST_ID_LEN
        + match msg.rpc {
            Rpc::Ping => 0,
            Rpc::Pong { .. } => KEY_LEN + SIGNATURE_LEN,
            Rpc::FindNode { .. } => DHT_ID_LEN + 2,
            Rpc::Nodes(n) => 1 + n.len() * CONTACT_LEN,
            Rpc::FindValue { .. } => 1 + DHT_ID_LEN + 2,
            Rpc::Value(rec) => 1 + rec.len(),
            Rpc::ValueTooBig => 1,
            Rpc::Store { record, .. } => 1 + DHT_ID_LEN + record.len(),
            Rpc::Stored(_) => 1,
            Rpc::FindPart { .. } => 1 + DHT_ID_LEN + 1 + 2,
            Rpc::Part(p) => 2 + DIGEST_LEN + p.bytes.len(),
            Rpc::StorePart { part, .. } => 1 + DHT_ID_LEN + 2 + DIGEST_LEN + part.bytes.len(),
        }
}

/// Writes an envelope (hops 0) carrying `msg` into `buf`; returns its length. Errors:
/// [`Error::ValueTooLarge`] (over [`MAX_ENVELOPE`], more than [`MAX_NODES`] contacts, a record
/// over [`MAX_RECORD`]), [`Error::Malformed`] (an empty record), [`Error::BufferTooSmall`].
pub fn write_message(
    buf: &mut [u8],
    to: &Contact,
    from: &Contact,
    msg: &Message<'_>,
) -> Result<usize, Error> {
    let len = encoded_len(msg);
    if len > MAX_ENVELOPE {
        return Err(Error::ValueTooLarge);
    }
    match msg.rpc {
        Rpc::Nodes(n) if n.len() > MAX_NODES => return Err(Error::ValueTooLarge),
        Rpc::Value(rec) | Rpc::Store { record: rec, .. } => {
            check_record(rec)?;
        }
        Rpc::Part(p) | Rpc::StorePart { part: p, .. } => p.check()?,
        _ => {}
    }
    let mut w = Writer::new(buf);
    w.reserve(len)?;
    w.u8(type_byte(KIND_DHT))?;
    w.u8(0)?;
    write_header_contact(&mut w, to)?;
    write_header_contact(&mut w, from)?;
    w.u8(msg.rpc.op())?;
    w.bytes(&msg.request_id)?;
    match msg.rpc {
        Rpc::Ping => {}
        Rpc::Pong {
            public_key,
            signature,
        } => {
            w.bytes(public_key)?;
            w.bytes(signature)?;
        }
        Rpc::FindNode { target, max_reply } => {
            w.bytes(&target.0)?;
            w.bytes(&max_reply.to_le_bytes())?;
        }
        Rpc::Nodes(n) => {
            w.u8(n.len() as u8)?;
            for c in n.iter() {
                write_contact(&mut w, &c)?;
            }
        }
        Rpc::FindValue {
            kind,
            key,
            max_reply,
        } => {
            w.u8(kind)?;
            w.bytes(&key.0)?;
            w.bytes(&max_reply.to_le_bytes())?;
        }
        Rpc::Value(rec) => {
            w.u8(VALUE_FOUND)?;
            w.bytes(rec)?;
        }
        Rpc::ValueTooBig => w.u8(VALUE_TOO_BIG)?,
        Rpc::Store { kind, key, record } => {
            w.u8(kind)?;
            w.bytes(&key.0)?;
            w.bytes(record)?;
        }
        Rpc::Stored(s) => w.u8(s)?,
        Rpc::FindPart {
            kind,
            key,
            index,
            max_reply,
        } => {
            w.u8(kind)?;
            w.bytes(&key.0)?;
            w.u8(index)?;
            w.bytes(&max_reply.to_le_bytes())?;
        }
        Rpc::Part(p) => write_part(&mut w, &p)?,
        Rpc::StorePart { kind, key, part } => {
            w.u8(kind)?;
            w.bytes(&key.0)?;
            write_part(&mut w, &part)?;
        }
    }
    Ok(w.len())
}

/// Increments the hop count of the envelope in `packet` (a backbone relay forwarding it).
/// Errors: the header parse errors, and [`Error::ValueTooLarge`] once the hop limit is reached.
pub fn bump_hops(packet: &mut [u8]) -> Result<(), Error> {
    let hops = parse_envelope(packet)?.hops;
    if hops >= MAX_HOPS {
        return Err(Error::ValueTooLarge);
    }
    packet[1] = hops + 1;
    Ok(())
}

/// The bytes a PONG signs: `"kin/dht-pong" ‖ request ID ‖ responder's area ID`. Signing the
/// area too means the responder vouches for where it is reached, not just for its key.
pub fn pong_message(
    request_id: &[u8; REQUEST_ID_LEN],
    area: &AreaId,
) -> [u8; PONG_DOMAIN.len() + REQUEST_ID_LEN + AREA_ID_LEN] {
    let mut m = [0u8; PONG_DOMAIN.len() + REQUEST_ID_LEN + AREA_ID_LEN];
    m[..PONG_DOMAIN.len()].copy_from_slice(PONG_DOMAIN);
    m[PONG_DOMAIN.len()..PONG_DOMAIN.len() + REQUEST_ID_LEN].copy_from_slice(request_id);
    m[PONG_DOMAIN.len() + REQUEST_ID_LEN..].copy_from_slice(&area.0);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: u8) -> Contact {
        Contact {
            id: DhtId([n; 16]),
            area: AreaId([n ^ 0x55; 8]),
        }
    }

    fn roundtrip(msg: Message<'_>) {
        let mut buf = [0u8; MAX_ENVELOPE];
        let n = write_message(&mut buf, &c(1), &c(2), &msg).unwrap();
        assert_eq!(n, encoded_len(&msg));
        let env = parse_envelope(&buf[..n]).unwrap();
        assert_eq!((env.hops, env.to, env.from), (0, c(1), c(2)));
        let back = parse_message(env.body).unwrap();
        assert_eq!(back.request_id, msg.request_id);
        assert_eq!(back.rpc.op(), msg.rpc.op());
        // Re-encode what was parsed: identical bytes.
        let mut again = [0u8; MAX_ENVELOPE];
        let m = write_message(&mut again, &c(1), &c(2), &back).unwrap();
        assert_eq!(&buf[..n], &again[..m]);
        // Every truncation fails cleanly (a record is "the rest", so a shorter one still parses:
        // the record checks catch that).
        let fixed = match msg.rpc {
            Rpc::Value(_) => HEADER_LEN + 11,
            Rpc::Store { .. } => HEADER_LEN + 27,
            Rpc::Part(_) => HEADER_LEN + 20,
            Rpc::StorePart { .. } => HEADER_LEN + 37,
            _ => n,
        };
        for cut in 0..fixed {
            let r = parse_envelope(&buf[..cut]).and_then(|e| parse_message(e.body));
            assert!(r.is_err(), "cut {cut} of {n}");
        }
        // Trailing bytes are rejected.
        if fixed == n {
            buf[n] = 0;
            let env = parse_envelope(&buf[..n + 1]).unwrap();
            assert_eq!(parse_message(env.body), Err(Error::Malformed));
        }
    }

    #[test]
    fn every_rpc_roundtrips() {
        let rid = [7u8; 8];
        let key = [3u8; 32];
        let sig = [4u8; 64];
        let contacts = [c(5), c(6), c(7)];
        let rec = [9u8; 300];
        let big = [8u8; 6 * PART_LEN + 77];
        for rpc in [
            Rpc::Ping,
            Rpc::Pong {
                public_key: &key,
                signature: &sig,
            },
            Rpc::FindNode {
                target: DhtId([1; 16]),
                max_reply: 1200,
            },
            Rpc::Nodes(NodeList::Slice(&contacts)),
            Rpc::Nodes(NodeList::Slice(&[])),
            Rpc::FindValue {
                kind: 1,
                key: DhtId([2; 16]),
                max_reply: 500,
            },
            Rpc::Value(&rec),
            Rpc::ValueTooBig,
            Rpc::Store {
                kind: 0,
                key: DhtId([2; 16]),
                record: &rec,
            },
            Rpc::Stored(stored::STALE),
            Rpc::FindPart {
                kind: 2,
                key: DhtId([2; 16]),
                index: 3,
                max_reply: 1200,
            },
            Rpc::Part(Part::of(&big, [5; 8], 0).unwrap()),
            Rpc::Part(Part::of(&big, [5; 8], 6).unwrap()),
            Rpc::StorePart {
                kind: 3,
                key: DhtId([2; 16]),
                part: Part::of(&big, [5; 8], 2).unwrap(),
            },
        ] {
            roundtrip(Message {
                request_id: rid,
                rpc,
            });
        }
    }

    #[test]
    fn parts_split_and_check() {
        let rec = [1u8; 2 * PART_LEN + 1];
        let d = record_digest(&rec);
        assert_eq!(part_count(rec.len()), 3);
        let p: alloc::vec::Vec<_> = (0..3).map(|i| Part::of(&rec, d, i).unwrap()).collect();
        assert_eq!(
            p.iter()
                .map(|p| p.bytes.len())
                .collect::<alloc::vec::Vec<_>>(),
            [PART_LEN, PART_LEN, 1]
        );
        assert!(Part::of(&rec, d, 3).is_none());
        assert!(Part::of(&[], d, 0).is_none());
        assert!(Part::of(&[0u8; MAX_LARGE_RECORD + 1], d, 0).is_none());
        // A short part that isn't the last, an index past the count, no parts, too many.
        let bad = [
            Part {
                bytes: &rec[..10],
                ..p[0]
            },
            Part { index: 3, ..p[2] },
            Part {
                count: 0,
                index: 0,
                ..p[2]
            },
            Part {
                count: 9,
                index: 8,
                ..p[2]
            },
        ];
        let mut buf = [0u8; MAX_ENVELOPE];
        for b in bad {
            let m = Message {
                request_id: [0; 8],
                rpc: Rpc::Part(b),
            };
            assert_eq!(
                write_message(&mut buf, &c(1), &c(2), &m),
                Err(Error::Malformed)
            );
        }
        assert_ne!(record_digest(&rec), record_digest(&rec[1..]));
        // Both part envelopes fit.
        let m = Message {
            request_id: [0; 8],
            rpc: Rpc::StorePart {
                kind: 2,
                key: DhtId([0; 16]),
                part: p[0],
            },
        };
        assert!(encoded_len(&m) <= MAX_ENVELOPE);
    }

    #[test]
    fn nodes_iterate_in_order() {
        let contacts = [c(5), c(6), c(7)];
        let mut buf = [0u8; 400];
        let msg = Message {
            request_id: [0; 8],
            rpc: Rpc::Nodes(NodeList::Slice(&contacts)),
        };
        let n = write_message(&mut buf, &c(1), &c(2), &msg).unwrap();
        let m = parse_message(parse_envelope(&buf[..n]).unwrap().body).unwrap();
        let Rpc::Nodes(list) = m.rpc else { panic!() };
        assert!(list.iter().eq(contacts.iter().copied()));
    }

    #[test]
    fn rejects_bad_headers_and_sizes() {
        let mut buf = [0u8; 2000];
        let msg = Message {
            request_id: [0; 8],
            rpc: Rpc::Ping,
        };
        let n = write_message(&mut buf, &c(1), &c(2), &msg).unwrap();
        assert_eq!(buf[0], 0x28);
        let mut p = buf;
        p[0] = type_byte(1);
        assert_eq!(parse_envelope(&p[..n]), Err(Error::UnsupportedFeature));
        p[0] = 0x18; // type 3
        assert_eq!(parse_envelope(&p[..n]), Err(Error::WrongPacketType));
        p[0] = 0x68; // version 1
        assert_eq!(parse_envelope(&p[..n]), Err(Error::UnsupportedVersion));
        let mut p = buf;
        p[1] = 0x80;
        assert_eq!(parse_envelope(&p[..n]), Err(Error::UnsupportedFeature));
        p[1] = MAX_HOPS + 1;
        assert_eq!(parse_envelope(&p[..n]), Err(Error::ValueTooLarge));
        let mut p = buf;
        p[1] = MAX_HOPS - 1;
        bump_hops(&mut p[..n]).unwrap();
        assert_eq!(p[1], MAX_HOPS);
        assert_eq!(bump_hops(&mut p[..n]), Err(Error::ValueTooLarge));
        assert_eq!(parse_envelope(&buf[..1201]), Err(Error::ValueTooLarge));
        // Records: empty, over 1 KiB, an envelope over 1 200 B.
        let big = [0u8; MAX_RECORD + 1];
        for rec in [&[][..], &big[..]] {
            let m = Message {
                request_id: [0; 8],
                rpc: Rpc::Value(rec),
            };
            assert!(write_message(&mut buf, &c(1), &c(2), &m).is_err());
        }
        let nine = [c(1); 9];
        let m = Message {
            request_id: [0; 8],
            rpc: Rpc::Nodes(NodeList::Slice(&nine)),
        };
        assert_eq!(
            write_message(&mut buf, &c(1), &c(2), &m),
            Err(Error::ValueTooLarge)
        );
        // A NODES count above k.
        let mut body = [0u8; 10 + 9 * CONTACT_LEN];
        body[0] = op::NODES;
        body[9] = 9;
        assert_eq!(parse_message(&body), Err(Error::Malformed));
        assert_eq!(parse_message(&[42; 9]), Err(Error::Malformed));
        assert_eq!(
            parse_message(&[op::VALUE, 0, 0, 0, 0, 0, 0, 0, 0, 7]),
            Err(Error::Malformed)
        );
        assert_eq!(
            write_message(&mut [0u8; 10], &c(1), &c(2), &msg),
            Err(Error::BufferTooSmall)
        );
    }
}
