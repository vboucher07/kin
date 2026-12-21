//! Control messages of a `kin.graph` session (`docs/spec/graph.md` §6): `type:u8 ‖ len:varint ‖
//! body[len]` on the control stream, the first bidirectional stream the peer opens.
//!
//! [`parse`] reads one message from the start of a buffer as it fills, so a reader can feed it
//! the bytes received so far. Only the messages implemented so far have their own variants;
//! the others arrive as [`Control::Other`].

use super::catalog::{Catalog, Delivery, Fields, MAX_CATALOG, int, put_bytes, put_int};
use super::codec::{Error, Reader, Writer};

/// Largest control message body, in bytes: a catalog.
pub const MAX_BODY: usize = MAX_CATALOG;

/// Request the current catalog.
pub const CATALOG_GET: u8 = 1;
/// Return the requested catalog.
pub const CATALOG: u8 = 2;
/// Request a topic subscription.
pub const SUBSCRIBE: u8 = 3;
/// Confirm a subscription and its delivery settings.
pub const SUBSCRIBED: u8 = 4;
/// End a subscription.
pub const UNSUBSCRIBE: u8 = 5;
/// Decline or terminate a request.
pub const REFUSED: u8 = 6;
/// Distribute a new key for a sealed topic.
pub const TOPIC_KEY: u8 = 7;
/// Notify peers of a new catalog hash.
pub const CATALOG_CHANGED: u8 = 8;
/// Report whether group delivery is working.
pub const BROADCAST: u8 = 9;
/// Request access to the local transport.
pub const LOCAL_GET: u8 = 10;
/// Return local socket and ticket information.
pub const LOCAL: u8 = 11;

/// `REFUSED` reasons (§6).
pub mod reason {
    /// No such topic or service.
    pub const UNKNOWN: u64 = 1;
    /// The token doesn't allow it.
    pub const NOT_ALLOWED: u64 = 2;
    /// The requested delivery settings can't be met.
    pub const DELIVERY: u64 = 3;
    /// The node has as many subscribers as it takes.
    pub const TOO_MANY: u64 = 4;
    /// The subscriber fell too far behind ("every value" topics) and was unsubscribed.
    pub const BEHIND: u64 = 5;
    /// A value too large for the session; it goes only on the local path (§9).
    pub const TOO_LARGE: u64 = 6;
}

/// What a subscription carries (`SUBSCRIBE` field 5, §8.4).
pub mod mode {
    /// The topic's values, and its key if sealed.
    pub const VALUES: u64 = 0;
    /// A repeater's: the sealed values unchanged, without the key.
    pub const REPEAT: u64 = 1;
    /// A subscriber of a repeater's: the key and its changes, without the values.
    pub const KEYS: u64 = 2;
}

/// `SUBSCRIBED`'s fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Subscribed<'a> {
    /// Topic identifier in the publisher’s catalog.
    pub topic_id: u64,
    /// Delivery settings accepted by the publisher.
    pub granted: Delivery,
    /// The topic's type hash.
    pub type_hash: Option<&'a [u8; 16]>,
    /// Sealed topics (§8.2): the current topic key and its epoch.
    pub topic_key: Option<(u64, &'a [u8; 32])>,
    /// `seal` 2 topics: the publisher's Ed25519 key that signs each value.
    pub signer: Option<&'a [u8; 32]>,
    /// The topic's group, when the node also sends its values by broadcast (§8.3).
    pub group: Option<&'a [u8; 8]>,
    /// A repeated topic (§8.4): the graph node that publishes it, whose keys open its values.
    pub origin: Option<&'a [u8; 16]>,
}

/// One control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control<'a> {
    /// Asks for the node's catalog.
    CatalogGet,
    /// The node's catalog (checked).
    Catalog(Catalog<'a>),
    /// The node's catalog changed to the one with this hash.
    CatalogChanged([u8; 16]),
    /// A peer subscribes to a topic.
    Subscribe {
        /// Topic to subscribe to.
        topic_id: u64,
        /// Requested delivery settings.
        request: Delivery,
        /// A capability token (§12), unchecked here.
        token: Option<&'a [u8]>,
        /// The first sequence number wanted from history.
        from_seq: Option<u64>,
        /// What the subscription carries ([`mode`]).
        mode: u64,
    },
    /// The node accepted a subscription with these settings.
    Subscribed(Subscribed<'a>),
    /// The peer hears the topic's group values (`hearing`), or stopped hearing them (§8.3).
    Broadcast {
        /// Topic sent over the group channel.
        topic_id: u64,
        /// Whether the subscriber receives the group traffic.
        hearing: bool,
    },
    /// A new topic key for a sealed topic (§8.2).
    TopicKey {
        /// Topic whose key changed.
        topic_id: u64,
        /// Generation of the new key.
        epoch: u64,
        /// Key for values published in this epoch.
        key: &'a [u8; 32],
    },
    /// A peer ends a subscription.
    Unsubscribe {
        /// Topic to stop receiving.
        topic_id: u64,
    },
    /// The node refused (or ended) a subscription or request: [`reason`].
    Refused {
        /// Identifier of the refused request.
        id: u64,
        /// Refusal code from [`reason`].
        reason: u64,
    },
    /// The peer asks for the node's local path (§9).
    LocalGet,
    /// The node's local path: its socket and a ticket for this session (both absent if it has
    /// none).
    Local {
        /// Local socket path, if available.
        path: Option<&'a [u8]>,
        /// Session ticket for the local socket.
        ticket: Option<&'a [u8; 32]>,
    },
    /// A message of another type, not checked here.
    Other {
        /// Unrecognized message type.
        kind: u8,
        /// Unparsed message payload.
        body: &'a [u8],
    },
}

/// Reads one message from the start of `buf`. `Ok(None)`: not all of it has arrived yet.
/// `Ok(Some((msg, used)))`: the message and how many bytes it took.
pub fn parse(buf: &[u8]) -> Result<Option<(Control<'_>, usize)>, Error> {
    let mut r = Reader::new(buf);
    let Ok(kind) = r.take(1).map(|b| b[0]) else {
        return Ok(None);
    };
    let len = match r.len(MAX_BODY) {
        Ok(n) => n,
        Err(Error::UnexpectedEnd) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Ok(body) = r.take(len) else {
        return Ok(None);
    };
    let used = buf.len() - r.remaining().len();
    Ok(Some((body_of(kind, body)?, used)))
}

/// The message of type `kind` with this body.
pub(crate) fn body_of(kind: u8, body: &[u8]) -> Result<Control<'_>, Error> {
    let msg = match kind {
        CATALOG_GET => Control::CatalogGet,
        LOCAL_GET => Control::LocalGet,
        LOCAL => {
            let (mut path, mut ticket) = (None, None);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => path = Some(v),
                    2 => ticket = Some(key32(v)?),
                    _ => {}
                }
            }
            if path.is_some() != ticket.is_some() {
                return Err(Error::Invalid);
            }
            Control::Local { path, ticket }
        }
        CATALOG => Control::Catalog(Catalog::parse(body)?),
        CATALOG_CHANGED => {
            let mut hash = None;
            for f in Fields::new(body) {
                let (k, v) = f?;
                if k == 1 {
                    hash = Some(v.try_into().map_err(|_| Error::Invalid)?);
                }
            }
            Control::CatalogChanged(hash.ok_or(Error::UnexpectedEnd)?)
        }
        SUBSCRIBE => {
            let (mut id, mut request, mut token, mut from_seq, mut mode) =
                (None, Delivery::default(), None, None, mode::VALUES);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => id = Some(int(v)?),
                    2 => request = Delivery::parse(v)?,
                    3 => token = Some(v),
                    4 => from_seq = Some(int(v)?),
                    5 => mode = int(v)?,
                    _ => {}
                }
            }
            Control::Subscribe {
                topic_id: id.ok_or(Error::UnexpectedEnd)?,
                request,
                token,
                from_seq,
                mode,
            }
        }
        SUBSCRIBED => {
            let (mut id, mut granted) = (None, Delivery::default());
            let (mut key, mut epoch, mut signer, mut type_hash, mut group, mut origin) =
                (None, None, None, None, None, None);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => id = Some(int(v)?),
                    2 => granted = Delivery::parse(v)?,
                    3 => key = Some(key32(v)?),
                    4 => epoch = Some(int(v)?),
                    5 => signer = Some(key32(v)?),
                    6 => type_hash = Some(hash16(v)?),
                    7 => group = Some(group8(v)?),
                    8 => origin = Some(hash16(v)?),
                    _ => {}
                }
            }
            Control::Subscribed(Subscribed {
                topic_id: id.ok_or(Error::UnexpectedEnd)?,
                granted,
                type_hash,
                topic_key: match (key, epoch) {
                    (Some(k), Some(e)) => Some((e, k)),
                    (None, None) => None,
                    _ => return Err(Error::Invalid),
                },
                signer,
                group,
                origin,
            })
        }
        BROADCAST => {
            let (mut id, mut hearing) = (None, None);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => id = Some(int(v)?),
                    2 => hearing = Some(int(v)? != 0),
                    _ => {}
                }
            }
            Control::Broadcast {
                topic_id: id.ok_or(Error::UnexpectedEnd)?,
                hearing: hearing.ok_or(Error::UnexpectedEnd)?,
            }
        }
        TOPIC_KEY => {
            let (mut id, mut epoch, mut key) = (None, None, None);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => id = Some(int(v)?),
                    2 => epoch = Some(int(v)?),
                    3 => key = Some(key32(v)?),
                    _ => {}
                }
            }
            Control::TopicKey {
                topic_id: id.ok_or(Error::UnexpectedEnd)?,
                epoch: epoch.ok_or(Error::UnexpectedEnd)?,
                key: key.ok_or(Error::UnexpectedEnd)?,
            }
        }
        UNSUBSCRIBE | REFUSED => {
            let (mut id, mut why) = (None, None);
            for f in Fields::new(body) {
                let (k, v) = f?;
                match k {
                    1 => id = Some(int(v)?),
                    2 => why = Some(int(v)?),
                    _ => {}
                }
            }
            let id = id.ok_or(Error::UnexpectedEnd)?;
            if kind == UNSUBSCRIBE {
                Control::Unsubscribe { topic_id: id }
            } else {
                Control::Refused {
                    id,
                    reason: why.ok_or(Error::UnexpectedEnd)?,
                }
            }
        }
        _ => Control::Other { kind, body },
    };
    Ok(msg)
}

/// Writes a message with `body` written by `f`; returns its length.
pub fn write(
    buf: &mut [u8],
    kind: u8,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut w = Writer::new(buf);
    w.bytes(&[kind])?;
    w.nested(f)?;
    if w.len() > 1 + 4 + MAX_BODY {
        return Err(Error::TooLong);
    }
    Ok(w.len())
}

/// `CATALOG_GET`.
pub fn catalog_get(buf: &mut [u8]) -> Result<usize, Error> {
    write(buf, CATALOG_GET, |_| Ok(()))
}

/// `LOCAL_GET`.
pub fn local_get(buf: &mut [u8]) -> Result<usize, Error> {
    write(buf, LOCAL_GET, |_| Ok(()))
}

/// `LOCAL`: the node's socket `path` and the session's `ticket`, or neither.
pub fn local(buf: &mut [u8], at: Option<(&[u8], &[u8; 32])>) -> Result<usize, Error> {
    write(buf, LOCAL, |w| {
        if let Some((path, ticket)) = at {
            put_bytes(w, 1, path)?;
            put_bytes(w, 2, ticket)?;
        }
        Ok(())
    })
}

/// `CATALOG` with `catalog`'s bytes.
pub fn catalog(buf: &mut [u8], catalog: &Catalog<'_>) -> Result<usize, Error> {
    write(buf, CATALOG, |w| w.bytes(catalog.bytes()))
}

/// `CATALOG_CHANGED` with the new hash.
pub fn catalog_changed(buf: &mut [u8], hash: &[u8; 16]) -> Result<usize, Error> {
    write(buf, CATALOG_CHANGED, |w| {
        super::catalog::put_bytes(w, 1, hash)
    })
}

/// `SUBSCRIBE`.
pub fn subscribe(
    buf: &mut [u8],
    topic_id: u64,
    request: &Delivery,
    token: Option<&[u8]>,
    from_seq: Option<u64>,
    mode: u64,
) -> Result<usize, Error> {
    write(buf, SUBSCRIBE, |w| {
        put_int(w, 1, topic_id)?;
        w.varint(2)?;
        w.nested(|w| request.put(w))?;
        if let Some(t) = token {
            put_bytes(w, 3, t)?;
        }
        if let Some(s) = from_seq {
            put_int(w, 4, s)?;
        }
        if mode != self::mode::VALUES {
            put_int(w, 5, mode)?;
        }
        Ok(())
    })
}

pub(crate) fn key32(v: &[u8]) -> Result<&[u8; 32], Error> {
    v.try_into().map_err(|_| Error::Invalid)
}

pub(crate) fn hash16(v: &[u8]) -> Result<&[u8; 16], Error> {
    v.try_into().map_err(|_| Error::Invalid)
}

pub(crate) fn group8(v: &[u8]) -> Result<&[u8; 8], Error> {
    v.try_into().map_err(|_| Error::Invalid)
}

/// `SUBSCRIBED`, with the topic's type hash, the topic key and its epoch for a sealed topic,
/// and the node's signing key for a `seal` 2 topic.
pub fn subscribed(buf: &mut [u8], m: &Subscribed<'_>) -> Result<usize, Error> {
    write(buf, SUBSCRIBED, |w| {
        put_int(w, 1, m.topic_id)?;
        w.varint(2)?;
        w.nested(|w| m.granted.put(w))?;
        if let Some(h) = m.type_hash {
            put_bytes(w, 6, h)?;
        }
        if let Some((epoch, k)) = m.topic_key {
            put_bytes(w, 3, k)?;
            put_int(w, 4, epoch)?;
        }
        if let Some(pk) = m.signer {
            put_bytes(w, 5, pk)?;
        }
        if let Some(g) = m.group {
            put_bytes(w, 7, g)?;
        }
        if let Some(o) = m.origin {
            put_bytes(w, 8, o)?;
        }
        Ok(())
    })
}

/// `BROADCAST`: the peer hears the topic's group values, or stopped hearing them.
pub fn broadcast(buf: &mut [u8], topic_id: u64, hearing: bool) -> Result<usize, Error> {
    write(buf, BROADCAST, |w| {
        put_int(w, 1, topic_id)?;
        put_int(w, 2, u64::from(hearing))
    })
}

/// `TOPIC_KEY`: a new key for a sealed topic.
pub fn topic_key(
    buf: &mut [u8],
    topic_id: u64,
    epoch: u64,
    key: &[u8; 32],
) -> Result<usize, Error> {
    write(buf, TOPIC_KEY, |w| {
        put_int(w, 1, topic_id)?;
        put_int(w, 2, epoch)?;
        put_bytes(w, 3, key)
    })
}

/// `UNSUBSCRIBE`.
pub fn unsubscribe(buf: &mut [u8], topic_id: u64) -> Result<usize, Error> {
    write(buf, UNSUBSCRIBE, |w| put_int(w, 1, topic_id))
}

/// `REFUSED` with a [`reason`].
pub fn refused(buf: &mut [u8], id: u64, reason: u64) -> Result<usize, Error> {
    write(buf, REFUSED, |w| {
        put_int(w, 1, id)?;
        put_int(w, 2, reason)
    })
}

/// The head of a value stream (§6): `topic_id:varint ‖ seq:varint ‖ stamp:i64 LE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueHead {
    /// Topic identifier in the publisher’s catalog.
    pub topic_id: u64,
    /// Counts up per topic from 0.
    pub seq: u64,
    /// When the value was taken, in nanoseconds of site time (§11).
    pub stamp: i64,
}

impl ValueHead {
    /// Largest encoded head.
    pub const MAX_LEN: usize = 8 + 8 + 8;

    /// Splits a value stream into its head and the value after it.
    pub fn parse(stream: &[u8]) -> Result<(ValueHead, &[u8]), Error> {
        let mut r = Reader::new(stream);
        let topic_id = r.varint()?;
        let seq = r.varint()?;
        let stamp = i64::from_le_bytes(r.take(8)?.try_into().map_err(|_| Error::Invalid)?);
        Ok((
            ValueHead {
                topic_id,
                seq,
                stamp,
            },
            r.remaining(),
        ))
    }

    /// Writes the head; returns its length.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(buf);
        w.varint(self.topic_id)?;
        w.varint(self.seq)?;
        w.bytes(&self.stamp.to_le_bytes())?;
        Ok(w.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_arrive_in_pieces() {
        let mut buf = [0u8; 64];
        let n = catalog_changed(&mut buf, &[5; 16]).unwrap();
        for k in 0..n {
            assert_eq!(parse(&buf[..k]), Ok(None), "{k} bytes");
        }
        assert_eq!(
            parse(&buf[..n]),
            Ok(Some((Control::CatalogChanged([5; 16]), n)))
        );
        let m = catalog_get(&mut buf[n..]).unwrap();
        assert_eq!(parse(&buf[n..n + m]), Ok(Some((Control::CatalogGet, 2))));
        let empty = Catalog::parse(&[]).unwrap();
        let k = catalog(&mut buf, &empty).unwrap();
        assert_eq!(parse(&buf[..k]), Ok(Some((Control::Catalog(empty), 2))));
        assert_eq!(
            parse(&[30, 1, 7]),
            Ok(Some((
                Control::Other {
                    kind: 30,
                    body: &[7]
                },
                3
            )))
        );
        // A body longer than MAX_BODY is refused as soon as its length is read.
        assert_eq!(parse(&[2, 0x80, 0x02, 0, 0]), Err(Error::TooLong));
    }

    #[test]
    fn subscription_messages_round_trip() {
        use crate::graph::catalog::Reliability;
        let mut buf = [0u8; 160];
        let req = Delivery {
            reliability: Some(Reliability::Latest),
            rate: Some(10),
            history: Some(3),
            ..Delivery::default()
        };
        let n = subscribe(&mut buf, 300, &req, Some(b"tok"), Some(7), mode::KEYS).unwrap();
        for k in 0..n {
            assert_eq!(parse(&buf[..k]), Ok(None), "{k} bytes");
        }
        assert_eq!(
            parse(&buf[..n]),
            Ok(Some((
                Control::Subscribe {
                    topic_id: 300,
                    request: req,
                    token: Some(b"tok"),
                    from_seq: Some(7),
                    mode: mode::KEYS,
                },
                n
            )))
        );
        let n = subscribe(&mut buf, 1, &Delivery::default(), None, None, mode::VALUES).unwrap();
        assert!(matches!(
            parse(&buf[..n]),
            Ok(Some((
                Control::Subscribe {
                    topic_id: 1,
                    token: None,
                    from_seq: None,
                    mode: mode::VALUES,
                    ..
                },
                _
            )))
        ));
        let plain = Subscribed {
            topic_id: 2,
            granted: req,
            type_hash: Some(&[6; 16]),
            ..Subscribed::default()
        };
        let all = Subscribed {
            topic_key: Some((4, &[7; 32])),
            signer: Some(&[8; 32]),
            group: Some(&[5; 8]),
            origin: Some(&[3; 16]),
            ..plain
        };
        for m in [plain, all] {
            let n = subscribed(&mut buf, &m).unwrap();
            assert_eq!(parse(&buf[..n]), Ok(Some((Control::Subscribed(m), n))));
        }
        let n = local_get(&mut buf).unwrap();
        assert_eq!(parse(&buf[..n]), Ok(Some((Control::LocalGet, n))));
        for at in [None, Some((&b"/run/kin/x.sock"[..], &[4; 32]))] {
            let n = local(&mut buf, at).unwrap();
            assert_eq!(
                parse(&buf[..n]),
                Ok(Some((
                    Control::Local {
                        path: at.map(|a| a.0),
                        ticket: at.map(|a| a.1)
                    },
                    n
                )))
            );
        }
        for hearing in [true, false] {
            let n = broadcast(&mut buf, 3, hearing).unwrap();
            assert_eq!(
                parse(&buf[..n]),
                Ok(Some((
                    Control::Broadcast {
                        topic_id: 3,
                        hearing
                    },
                    n
                )))
            );
        }
        let n = topic_key(&mut buf, 2, 5, &[9; 32]).unwrap();
        assert_eq!(
            parse(&buf[..n]),
            Ok(Some((
                Control::TopicKey {
                    topic_id: 2,
                    epoch: 5,
                    key: &[9; 32]
                },
                n
            )))
        );
        let n = unsubscribe(&mut buf, 5).unwrap();
        assert_eq!(
            parse(&buf[..n]),
            Ok(Some((Control::Unsubscribe { topic_id: 5 }, n)))
        );
        let n = refused(&mut buf, 5, reason::BEHIND).unwrap();
        assert_eq!(
            parse(&buf[..n]),
            Ok(Some((Control::Refused { id: 5, reason: 5 }, n)))
        );
        // A subscription without a topic, or a refusal without a reason, is malformed.
        assert_eq!(parse(&[SUBSCRIBE, 0]), Err(Error::UnexpectedEnd));
        assert_eq!(parse(&[REFUSED, 3, 1, 1, 5]), Err(Error::UnexpectedEnd));
    }

    #[test]
    fn value_head_round_trips() {
        let h = ValueHead {
            topic_id: 70_000,
            seq: 1,
            stamp: -5,
        };
        let mut buf = [0u8; ValueHead::MAX_LEN + 3];
        let n = h.write(&mut buf).unwrap();
        buf[n..n + 3].copy_from_slice(b"abc");
        assert_eq!(ValueHead::parse(&buf[..n + 3]), Ok((h, &b"abc"[..])));
        for k in 0..n {
            assert!(ValueHead::parse(&buf[..k]).is_err(), "{k} bytes");
        }
    }
}
