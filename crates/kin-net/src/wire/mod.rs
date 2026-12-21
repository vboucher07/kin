//! Wire format: varints, packet headers and frames.
//!
//! This layer only parses and serialises. It never encrypts, decrypts or checks signatures;
//! the session and identity layers do that with the views returned here.
//!
//! Conventions shared by every module:
//! - **Zero-copy parsing.** Parsers take `&[u8]` and return small structs borrowing the input.
//! - **Caller-provided output.** Serialisers write into a `&mut [u8]` and return the number of
//!   bytes written, or [`Error::BufferTooSmall`].
//! - **No panics.** Every parser returns `Result<_, Error>` for any input, however malformed.
//! - **No allocation, no `unsafe`, no dependencies.** Builds for `thumbv6m-none-eabi`.
//! - **Byte order.** Fixed-width integers in clear-text headers are little-endian.
//!   Varints are big-endian, as in QUIC, because the length prefix lives in the first byte.

pub mod can;
pub mod capability;
mod error;
pub mod frame;
pub mod kiss;
pub mod packet;
pub mod rate;
pub mod serial;
pub mod varint;

pub use error::Error;

/// A read cursor over a borrowed byte slice. Every method either consumes bytes and returns
/// them (borrowed from the original input) or fails without panicking.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    /// Bytes not consumed yet.
    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes and returns everything left.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    /// Consumes exactly `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or(Error::UnexpectedEnd)?;
        self.buf = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let (&b, tail) = self.buf.split_first().ok_or(Error::UnexpectedEnd)?;
        self.buf = tail;
        Ok(b)
    }

    /// Consumes a fixed-size array, returned as a reference into the input.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::UnexpectedEnd)
    }

    pub(crate) fn u64_le(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(*self.array::<8>()?))
    }

    pub(crate) fn varint(&mut self) -> Result<u64, Error> {
        let (value, used) = varint::decode(self.buf)?;
        self.take(used)?;
        Ok(value)
    }

    /// Reads a varint length prefix and then that many bytes.
    pub(crate) fn varint_prefixed(&mut self) -> Result<&'a [u8], Error> {
        let len = self.varint()?;
        // A length that doesn't fit in usize certainly exceeds the input.
        let len = usize::try_from(len).map_err(|_| Error::UnexpectedEnd)?;
        self.take(len)
    }
}

/// A write cursor over a caller-provided buffer.
#[derive(Debug)]
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Writer { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub(crate) fn len(&self) -> usize {
        self.pos
    }

    /// The bytes written so far.
    pub(crate) fn written(&self) -> &[u8] {
        // `pos` never exceeds the buffer length (all writes are bounds-checked).
        self.buf.get(..self.pos).unwrap_or(&[])
    }

    /// Fails unless at least `n` more bytes fit.
    pub(crate) fn reserve(&self, n: usize) -> Result<(), Error> {
        match self.pos.checked_add(n) {
            Some(end) if end <= self.buf.len() => Ok(()),
            _ => Err(Error::BufferTooSmall),
        }
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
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

    pub(crate) fn u8(&mut self, b: u8) -> Result<(), Error> {
        self.bytes(&[b])
    }

    pub(crate) fn u64_le(&mut self, v: u64) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn varint(&mut self, v: u64) -> Result<(), Error> {
        let dst = self.buf.get_mut(self.pos..).ok_or(Error::BufferTooSmall)?;
        self.pos += varint::encode(v, dst)?;
        Ok(())
    }

    /// Writes `data.len()` as a varint, then `data`.
    pub(crate) fn varint_prefixed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.varint(data.len() as u64)?;
        self.bytes(data)
    }

    pub(crate) fn zeros(&mut self, n: usize) -> Result<(), Error> {
        let end = self.pos.checked_add(n).ok_or(Error::BufferTooSmall)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(Error::BufferTooSmall)?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }
}
