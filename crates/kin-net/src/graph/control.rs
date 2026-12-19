//! Control messages of a `kin.graph` session (`docs/spec/graph.md` §6): `type:u8 ‖ len:varint ‖
//! body[len]` on the control stream, the first bidirectional stream the peer opens.
//!
//! [`parse`] reads one message from the start of a buffer as it fills, so a reader can feed it
//! the bytes received so far. Only the messages implemented so far have their own variants;
//! the others arrive as [`Control::Other`].

use super::catalog::{Catalog, Fields, MAX_CATALOG};
use super::codec::{Error, Reader, Writer};

/// Largest control message body, in bytes: a catalog.
pub const MAX_BODY: usize = MAX_CATALOG;

pub const CATALOG_GET: u8 = 1;
pub const CATALOG: u8 = 2;
pub const SUBSCRIBE: u8 = 3;
pub const SUBSCRIBED: u8 = 4;
pub const UNSUBSCRIBE: u8 = 5;
pub const REFUSED: u8 = 6;
pub const TOPIC_KEY: u8 = 7;
pub const CATALOG_CHANGED: u8 = 8;

/// One control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control<'a> {
    /// Asks for the node's catalog.
    CatalogGet,
    /// The node's catalog (checked).
    Catalog(Catalog<'a>),
    /// The node's catalog changed to the one with this hash.
    CatalogChanged([u8; 16]),
    /// A message of another type, not checked here.
    Other { kind: u8, body: &'a [u8] },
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
    let msg = match kind {
        CATALOG_GET => Control::CatalogGet,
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
        _ => Control::Other { kind, body },
    };
    Ok(Some((msg, used)))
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
            parse(&[9, 1, 7]),
            Ok(Some((
                Control::Other {
                    kind: 9,
                    body: &[7]
                },
                3
            )))
        );
        // A body longer than MAX_BODY is refused as soon as its length is read.
        assert_eq!(parse(&[2, 0x80, 0x02, 0, 0]), Err(Error::TooLong));
    }
}
