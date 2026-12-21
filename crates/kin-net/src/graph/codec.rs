//! Encoding of graph values (`docs/spec/graph.md` §3.3), for code generated from schemas.
//!
//! - Scalars are little-endian at their natural size; `bool` is one byte, 0 or 1.
//! - `string<N>`, `bytes<N>` and `T[<N]` are `len:varint` (wire.md §2) and their elements; a
//!   length over `N` is refused when encoding and decoding.
//! - `T[N]` is `N` elements with no length.
//! - A value is its fields in order; a decoder refuses trailing bytes.
//!
//! Strings, byte strings and sequences decode to views of the input ([`Str`], [`Bytes`],
//! [`Seq`]): nothing is copied or allocated, so the same generated types work on
//! microcontrollers. Every decoder returns an error for any input, never panics.

use crate::wire::varint;

/// Why a value couldn't be encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended inside a field.
    UnexpectedEnd,
    /// The output buffer is too small.
    BufferTooSmall,
    /// A length is over the field's bound.
    TooLong,
    /// A `bool` byte other than 0 or 1.
    BadBool,
    /// A `string` that isn't UTF-8.
    BadUtf8,
    /// Bytes left after the value.
    Trailing,
    /// A field holds a value its format doesn't allow (a bad name, an id used twice, an
    /// urgency over 7…).
    Invalid,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::UnexpectedEnd => "input ends inside a field",
            Error::BufferTooSmall => "output buffer too small",
            Error::TooLong => "length over the field's bound",
            Error::BadBool => "bool other than 0 or 1",
            Error::BadUtf8 => "string isn't UTF-8",
            Error::Trailing => "bytes after the value",
            Error::Invalid => "a field holds a value its format doesn't allow",
        })
    }
}

/// Bytes a varint holding `v` takes (wire.md §2), for size bounds.
pub const fn varint_len(v: usize) -> usize {
    varint::encoded_len(v as u64)
}

/// A read cursor over a received value.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts reading at the first byte of the slice.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    /// Consumes `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or(Error::UnexpectedEnd)?;
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let b = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }

    /// A varint (wire.md §2).
    pub fn varint(&mut self) -> Result<u64, Error> {
        let (v, used) = varint::decode(self.buf).map_err(|_| Error::UnexpectedEnd)?;
        self.take(used)?;
        Ok(v)
    }

    /// Whether every byte was consumed.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// A length prefix, refused over `bound`.
    pub fn len(&mut self, bound: usize) -> Result<usize, Error> {
        let (v, used) = varint::decode(self.buf).map_err(|_| Error::UnexpectedEnd)?;
        self.take(used)?;
        match usize::try_from(v) {
            Ok(n) if n <= bound => Ok(n),
            _ => Err(Error::TooLong),
        }
    }

    /// Fails unless every byte was consumed.
    pub fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }

    /// Bytes not consumed yet.
    pub fn remaining(&self) -> &'a [u8] {
        self.buf
    }
}

/// A write cursor over a caller's buffer.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Starts writing at the beginning of the buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Writer { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.pos
    }

    /// Whether nothing was written yet.
    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Appends raw bytes without a length prefix.
    pub fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(Error::BufferTooSmall)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(Error::BufferTooSmall)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    /// A varint (wire.md §2).
    pub fn varint(&mut self, v: u64) -> Result<(), Error> {
        let dst = self.buf.get_mut(self.pos..).ok_or(Error::BufferTooSmall)?;
        self.pos += varint::encode(v, dst).map_err(|_| Error::BufferTooSmall)?;
        Ok(())
    }

    /// `len:varint ‖ body`, where `body` is whatever `f` writes: written 8 bytes ahead (room
    /// for any length), then moved back to close the gap. So the buffer needs up to 8 bytes
    /// more room than the result takes.
    pub fn nested(
        &mut self,
        f: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let start = self.pos;
        let body_at = start.checked_add(8).ok_or(Error::BufferTooSmall)?;
        let tail = self.buf.get_mut(body_at..).ok_or(Error::BufferTooSmall)?;
        let mut inner = Writer::new(tail);
        f(&mut inner)?;
        let n = inner.len();
        let mut prefix = [0u8; 8];
        let p = varint::encode(n as u64, &mut prefix).map_err(|_| Error::BufferTooSmall)?;
        self.buf.copy_within(body_at..body_at + n, start + p);
        self.buf[start..start + p].copy_from_slice(&prefix[..p]);
        self.pos = start + p + n;
        Ok(())
    }

    /// The bytes written so far.
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// The whole buffer back, for a caller that knows [`Self::len`].
    pub fn into_inner(self) -> &'a mut [u8] {
        self.buf
    }

    /// A length prefix, refused over `bound`.
    pub fn len_prefix(&mut self, n: usize, bound: usize) -> Result<(), Error> {
        if n > bound {
            return Err(Error::TooLong);
        }
        let dst = self.buf.get_mut(self.pos..).ok_or(Error::BufferTooSmall)?;
        self.pos += varint::encode(n as u64, dst).map_err(|_| Error::BufferTooSmall)?;
        Ok(())
    }
}

/// Anything that can be a field: scalars, [`Str`], [`Bytes`], [`Seq`], arrays and generated
/// types.
pub trait Field<'a>: Sized + Copy {
    /// Largest encoding, in bytes (saturating).
    const MAX_LEN: usize;
    /// Writes this value at the current position.
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error>;
    /// Reads one value and advances past it.
    fn get(r: &mut Reader<'a>) -> Result<Self, Error>;
}

/// A message type: a generated type with its type hash (graph.md §3.2).
pub trait Message<'a>: Field<'a> {
    /// `BLAKE2s("kin/type/1" ‖ canonical)[..16]`.
    const TYPE_HASH: [u8; 16];
    /// The type's name in its schema, e.g. `arm.JointState`.
    const NAME: &'static str;

    /// Encodes into `buf`; returns the length.
    fn encode(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(buf);
        self.put(&mut w)?;
        Ok(w.len())
    }

    /// Decodes a whole value; trailing bytes are an error.
    fn decode(buf: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let v = Self::get(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

macro_rules! scalar {
    ($($t:ty),*) => {$(
        impl<'a> Field<'a> for $t {
            const MAX_LEN: usize = core::mem::size_of::<$t>();
            fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
                w.bytes(&self.to_le_bytes())
            }
            fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
                Ok(<$t>::from_le_bytes(r.array()?))
            }
        }
    )*};
}
scalar!(u8, i8, u16, i16, u32, i32, u64, i64, f32, f64);

impl<'a> Field<'a> for bool {
    const MAX_LEN: usize = 1;
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.bytes(&[u8::from(*self)])
    }
    fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
        match r.array::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Error::BadBool),
        }
    }
}

/// `string<N>`: a view of UTF-8 text of at most `N` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Str<'a, const N: usize>(pub &'a str);

impl<'a, const N: usize> core::ops::Deref for Str<'a, N> {
    type Target = str;
    fn deref(&self) -> &str {
        self.0
    }
}

impl<'a, const N: usize> From<&'a str> for Str<'a, N> {
    fn from(s: &'a str) -> Self {
        Str(s)
    }
}

impl<'a, const N: usize> Field<'a> for Str<'a, N> {
    const MAX_LEN: usize = varint_len(N).saturating_add(N);
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.len_prefix(self.0.len(), N)?;
        w.bytes(self.0.as_bytes())
    }
    fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
        let n = r.len(N)?;
        core::str::from_utf8(r.take(n)?)
            .map(Str)
            .map_err(|_| Error::BadUtf8)
    }
}

/// `bytes<N>`: a view of at most `N` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Bytes<'a, const N: usize>(pub &'a [u8]);

impl<'a, const N: usize> core::ops::Deref for Bytes<'a, N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl<'a, const N: usize> From<&'a [u8]> for Bytes<'a, N> {
    fn from(b: &'a [u8]) -> Self {
        Bytes(b)
    }
}

impl<'a, const N: usize> Field<'a> for Bytes<'a, N> {
    const MAX_LEN: usize = varint_len(N).saturating_add(N);
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.len_prefix(self.0.len(), N)?;
        w.bytes(self.0)
    }
    fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
        let n = r.len(N)?;
        Ok(Bytes(r.take(n)?))
    }
}

/// `T[<N]`: at most `N` elements. Built from a slice to send; decoded as a view of the
/// received bytes, checked once and read element by element with [`Seq::iter`].
#[derive(Debug, Clone, Copy)]
pub enum Seq<'a, T, const N: usize> {
    /// Elements to encode.
    Slice(&'a [T]),
    /// `len` elements, encoded in `bytes` (already checked).
    Encoded {
        /// Number of elements in the sequence.
        len: usize,
        /// Encoded elements in wire order.
        bytes: &'a [u8],
    },
}

impl<'a, T, const N: usize> Default for Seq<'a, T, N> {
    fn default() -> Self {
        Seq::Slice(&[])
    }
}

impl<'a, T, const N: usize> From<&'a [T]> for Seq<'a, T, N> {
    fn from(s: &'a [T]) -> Self {
        Seq::Slice(s)
    }
}

impl<'a, T: Field<'a>, const N: usize> Seq<'a, T, N> {
    /// Number of elements.
    pub fn len(&self) -> usize {
        match self {
            Seq::Slice(s) => s.len(),
            Seq::Encoded { len, .. } => *len,
        }
    }

    /// Returns whether the sequence has zero elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The elements in order.
    pub fn iter(&self) -> SeqIter<'a, T> {
        match *self {
            Seq::Slice(s) => SeqIter::Slice(s.iter()),
            Seq::Encoded { len, bytes } => SeqIter::Encoded {
                left: len,
                r: Reader::new(bytes),
            },
        }
    }
}

impl<'a, T: Field<'a> + PartialEq, const N: usize> PartialEq for Seq<'a, T, N> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().zip(other.iter()).all(|(a, b)| a == b)
    }
}

/// Iterator over a [`Seq`].
#[derive(Debug, Clone)]
pub enum SeqIter<'a, T> {
    /// Iterates over values already held in memory.
    Slice(core::slice::Iter<'a, T>),
    /// Decodes elements on demand.
    Encoded {
        /// Number of unread elements.
        left: usize,
        /// Reader positioned at the next element.
        r: Reader<'a>,
    },
}

impl<'a, T: Field<'a>> Iterator for SeqIter<'a, T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        match self {
            SeqIter::Slice(i) => i.next().copied(),
            SeqIter::Encoded { left, r } => {
                if *left == 0 {
                    return None;
                }
                *left -= 1;
                // The bytes were checked when the sequence was decoded.
                T::get(r).ok()
            }
        }
    }
}

impl<'a, T: Field<'a>, const N: usize> Field<'a> for Seq<'a, T, N> {
    const MAX_LEN: usize = varint_len(N).saturating_add(N.saturating_mul(T::MAX_LEN));
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        match self {
            Seq::Slice(s) => {
                w.len_prefix(s.len(), N)?;
                for e in *s {
                    e.put(w)?;
                }
                Ok(())
            }
            Seq::Encoded { len, bytes } => {
                w.len_prefix(*len, N)?;
                w.bytes(bytes)
            }
        }
    }
    fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
        let len = r.len(N)?;
        let start = r.remaining();
        for _ in 0..len {
            T::get(r)?;
        }
        let used = start.len() - r.remaining().len();
        Ok(Seq::Encoded {
            len,
            bytes: &start[..used],
        })
    }
}

impl<'a, T: Field<'a> + Default, const N: usize> Field<'a> for [T; N] {
    const MAX_LEN: usize = N.saturating_mul(T::MAX_LEN);
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        for e in self {
            e.put(w)?;
        }
        Ok(())
    }
    fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut a = [T::default(); N];
        for e in &mut a {
            *e = T::get(r)?;
        }
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, Default, PartialEq)]
    struct Point {
        x: f32,
        y: f32,
    }

    impl<'a> Field<'a> for Point {
        const MAX_LEN: usize = 8;
        fn put(&self, w: &mut Writer<'_>) -> Result<(), Error> {
            self.x.put(w)?;
            self.y.put(w)
        }
        fn get(r: &mut Reader<'a>) -> Result<Self, Error> {
            Ok(Point {
                x: f32::get(r)?,
                y: f32::get(r)?,
            })
        }
    }

    #[test]
    fn round_trips() {
        let pts = [Point { x: 1.0, y: -2.0 }, Point { x: 0.5, y: 3.0 }];
        let seq: Seq<'_, Point, 4> = Seq::Slice(&pts);
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        seq.put(&mut w).unwrap();
        Str::<8>("hé").put(&mut w).unwrap();
        true.put(&mut w).unwrap();
        [7u16, 9].put(&mut w).unwrap();
        let n = w.len();
        assert_eq!(n, 1 + 16 + 1 + 3 + 1 + 4);
        let mut r = Reader::new(&buf[..n]);
        let s2 = Seq::<Point, 4>::get(&mut r).unwrap();
        assert_eq!(s2, seq);
        assert_eq!(s2.iter().collect::<heapless_vec::V>().0, [pts[0], pts[1]]);
        assert_eq!(&*Str::<8>::get(&mut r).unwrap(), "hé");
        assert!(bool::get(&mut r).unwrap());
        assert_eq!(<[u16; 2]>::get(&mut r).unwrap(), [7, 9]);
        r.finish().unwrap();
        assert_eq!(<Seq<'_, Point, 4>>::MAX_LEN, 1 + 32);
    }

    #[test]
    fn refuses_bad_input() {
        let mut buf = [0u8; 16];
        let mut w = Writer::new(&mut buf);
        assert_eq!(Str::<2>("abc").put(&mut w), Err(Error::TooLong));
        assert_eq!(
            Str::<4>::get(&mut Reader::new(&[5, 1, 2, 3, 4, 5])),
            Err(Error::TooLong)
        );
        assert_eq!(
            Str::<4>::get(&mut Reader::new(&[2, 0xff, 0xfe])),
            Err(Error::BadUtf8)
        );
        assert_eq!(bool::get(&mut Reader::new(&[2])), Err(Error::BadBool));
        assert_eq!(
            u32::get(&mut Reader::new(&[1, 2])),
            Err(Error::UnexpectedEnd)
        );
        assert_eq!(
            Seq::<u16, 8>::get(&mut Reader::new(&[3, 1, 0, 2, 0])),
            Err(Error::UnexpectedEnd)
        );
        assert_eq!(Reader::new(&[1]).finish(), Err(Error::Trailing));
        let mut small = [0u8; 2];
        assert_eq!(
            7u32.put(&mut Writer::new(&mut small)),
            Err(Error::BufferTooSmall)
        );
    }

    /// A fixed-capacity collector for the tests (no allocation in this crate's tests).
    mod heapless_vec {
        #[derive(Default)]
        pub struct V(pub [super::Point; 2], usize);
        impl FromIterator<super::Point> for V {
            fn from_iter<I: IntoIterator<Item = super::Point>>(it: I) -> Self {
                let mut v = V::default();
                for p in it {
                    v.0[v.1] = p;
                    v.1 += 1;
                }
                v
            }
        }
    }
}
