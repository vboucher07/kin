//! Low-level pieces of the RWP encoding: LEB128 varints, the
//! string table, and fields.

use std::collections::HashMap;

/// Why a document was rejected. `at` is the byte offset where decoding stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    /// Byte offset where decoding failed.
    pub at: usize,
    /// Description of the malformed input.
    pub what: &'static str,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "byte {}: {}", self.at, self.what)
    }
}

impl std::error::Error for DecodeError {}

/// Wire types: the low 2 bits of a field key.
pub const WIRE_INT: u64 = 0;
/// Wire tag for a length-prefixed byte string.
pub const WIRE_BYTES: u64 = 1;
/// Wire tag for a string table reference.
pub const WIRE_STR: u64 = 2;

/// A field value. The wire type is implied by the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Unsigned integer encoded as a varint.
    Int(u64),
    /// Raw length-prefixed bytes.
    Bytes(Vec<u8>),
    /// Text encoded through the string table.
    Str(String),
}

impl Value {
    /// Returns the wire tag for this value.
    pub fn wire(&self) -> u64 {
        match self {
            Value::Int(_) => WIRE_INT,
            Value::Bytes(_) => WIRE_BYTES,
            Value::Str(_) => WIRE_STR,
        }
    }
}

/// One field: an ID (meaning fixed by the spec) and a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Field number defined by the enclosing message.
    pub id: u64,
    /// Contents of the field.
    pub value: Value,
}

impl Field {
    /// Builds an integer field.
    pub fn int(id: u64, v: u64) -> Field {
        Field {
            id,
            value: Value::Int(v),
        }
    }
    /// Builds a text field.
    pub fn str(id: u64, s: impl Into<String>) -> Field {
        Field {
            id,
            value: Value::Str(s.into()),
        }
    }
    /// Builds a binary field.
    pub fn bytes(id: u64, b: impl Into<Vec<u8>>) -> Field {
        Field {
            id,
            value: Value::Bytes(b.into()),
        }
    }
}

/// Zigzag-encodes a signed integer.
pub fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Restores a signed integer from its zigzag encoding.
pub fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// Appends an unsigned variable-length integer.
pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// A cursor over a document.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    /// Current byte position in the input.
    pub pos: usize,
}

impl<'a> Reader<'a> {
    /// Starts reading at the first byte.
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    /// Constructs an error at the current byte position.
    pub fn err(&self, what: &'static str) -> DecodeError {
        DecodeError { at: self.pos, what }
    }

    /// Checks whether all input has been consumed.
    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// A minimal LEB128 varint of at most 10 bytes that fits in a u64.
    pub fn varint(&mut self) -> Result<u64, DecodeError> {
        let start = self.pos;
        let mut v: u64 = 0;
        for i in 0..10 {
            let Some(&b) = self.buf.get(self.pos) else {
                self.pos = start;
                return Err(self.err("truncated varint"));
            };
            self.pos += 1;
            let bits = u64::from(b & 0x7f);
            if i == 9 && b > 1 {
                self.pos = start;
                return Err(self.err("varint overflows 64 bits"));
            }
            v |= bits << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    self.pos = start;
                    return Err(self.err("non-minimal varint"));
                }
                return Ok(v);
            }
        }
        self.pos = start;
        Err(self.err("varint longer than 10 bytes"))
    }

    /// A varint used as a count or length, bounded by `max`.
    pub fn count(&mut self, max: usize, what: &'static str) -> Result<usize, DecodeError> {
        let at = self.pos;
        let v = self.varint()?;
        if v > max as u64 {
            return Err(DecodeError { at, what });
        }
        Ok(v as usize)
    }

    /// Borrows the next `n` bytes and advances the cursor.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.buf.len() - self.pos < n {
            return Err(self.err("truncated"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
}

/// The string table being decoded: lookups by index.
#[derive(Debug, Default)]
pub struct Strings(pub Vec<String>);

impl Strings {
    /// Reads the string table under the supplied limits.
    pub fn read(
        r: &mut Reader<'_>,
        lim: &crate::web::page::Limits,
    ) -> Result<Strings, DecodeError> {
        let n = r.count(lim.strings, "too many strings")?;
        let mut v = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let len = r.count(lim.string_bytes, "string too long")?;
            let at = r.pos;
            let b = r.take(len)?;
            let s = std::str::from_utf8(b).map_err(|_| DecodeError {
                at,
                what: "string is not UTF-8",
            })?;
            v.push(s.to_string());
        }
        Ok(Strings(v))
    }

    /// Resolves a string index or reports an invalid reference.
    pub fn get(&self, r: &Reader<'_>, i: u64) -> Result<&str, DecodeError> {
        self.0
            .get(i as usize)
            .map(String::as_str)
            .ok_or_else(|| r.err("string index out of range"))
    }
}

/// Builds the string table while encoding: each distinct string once, in order of first use.
#[derive(Debug, Default)]
pub struct StringTable {
    index: HashMap<String, u64>,
    list: Vec<String>,
}

impl StringTable {
    /// Returns a string index, adding the string if needed.
    pub fn intern(&mut self, s: &str) -> u64 {
        if let Some(&i) = self.index.get(s) {
            return i;
        }
        let i = self.list.len() as u64;
        self.index.insert(s.to_string(), i);
        self.list.push(s.to_string());
        i
    }

    /// Appends the encoded string table.
    pub fn write(&self, out: &mut Vec<u8>) {
        put_varint(out, self.list.len() as u64);
        for s in &self.list {
            put_varint(out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
    }
}

/// Fields sorted by ID (stable, so repeated fields keep their order): the canonical order.
pub fn sorted(fields: &[Field]) -> Vec<&Field> {
    let mut v: Vec<&Field> = fields.iter().collect();
    v.sort_by_key(|f| f.id);
    v
}

/// Encodes fields using the supplied string table.
pub fn put_fields(out: &mut Vec<u8>, st: &mut StringTable, fields: &[Field]) {
    put_varint(out, fields.len() as u64);
    for f in sorted(fields) {
        put_varint(out, (f.id << 2) | f.value.wire());
        match &f.value {
            Value::Int(v) => put_varint(out, *v),
            Value::Bytes(b) => {
                put_varint(out, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Str(s) => put_varint(out, st.intern(s)),
        }
    }
}

/// Interns the strings of `fields` in canonical order (the order `put_fields` writes them).
pub fn intern_fields(st: &mut StringTable, fields: &[Field]) {
    for f in sorted(fields) {
        if let Value::Str(s) = &f.value {
            st.intern(s);
        }
    }
}

/// Reads fields and resolves string references.
pub fn read_fields(
    r: &mut Reader<'_>,
    strings: &Strings,
    lim: &crate::web::page::Limits,
) -> Result<Vec<Field>, DecodeError> {
    let n = r.count(lim.fields, "too many fields")?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let at = r.pos;
        let key = r.varint()?;
        let id = key >> 2;
        let value = match key & 3 {
            WIRE_INT => Value::Int(r.varint()?),
            WIRE_BYTES => {
                let len = r.count(lim.string_bytes, "bytes field too long")?;
                Value::Bytes(r.take(len)?.to_vec())
            }
            WIRE_STR => {
                let i = r.varint()?;
                Value::Str(strings.get(r, i)?.to_string())
            }
            _ => {
                return Err(DecodeError {
                    at,
                    what: "unknown wire type",
                });
            }
        };
        out.push(Field { id, value });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for v in [0u64, 1, 127, 128, 300, 1 << 35, u64::MAX] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut r = Reader::new(&b);
            assert_eq!(r.varint().unwrap(), v);
            assert!(r.is_empty());
        }
        assert_eq!(
            Reader::new(&[0x80, 0x00]).varint().unwrap_err().what,
            "non-minimal varint"
        );
        assert_eq!(
            Reader::new(&[0x80]).varint().unwrap_err().what,
            "truncated varint"
        );
        let over = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert!(Reader::new(&over).varint().is_err());
        for v in [0i64, -1, 1, i64::MIN, i64::MAX] {
            assert_eq!(unzigzag(zigzag(v)), v);
        }
        assert_eq!(zigzag(-1), 1);
    }
}
