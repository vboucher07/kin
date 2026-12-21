//! Values of any schema type without generated code: for tools that learn types at run time
//! (`kin topic echo`, recordings) and for the specification's test vectors. The encoding is the
//! one of `kin_net::graph::codec`, which generated code uses; the tests check that both agree.

use std::fmt;

use kin_net::graph::codec::{Error, Reader, Writer};

use super::{Base, Scalar, Schema, Ty, TypeDef};

/// A decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Boolean field value.
    Bool(bool),
    /// Any integer type (u8 … u64, i8 … i64).
    Int(i128),
    /// Single-precision field value.
    F32(f32),
    /// Double-precision field value.
    F64(f64),
    /// Nanoseconds in site time.
    Time(i64),
    /// UTF-8 string value.
    Str(String),
    /// Sequence of raw bytes.
    Bytes(Vec<u8>),
    /// A fixed array or a sequence.
    List(Vec<Value>),
    /// A named type: its fields in order.
    Struct(Vec<(String, Value)>),
}

/// Why a value doesn't fit its type when encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch(pub String);

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Mismatch {}

impl Schema {
    /// Decodes a whole value of `name`; trailing bytes are an error.
    pub fn decode(&self, name: &str, bytes: &[u8]) -> Result<Value, Error> {
        let t = self.types.get(name).ok_or(Error::UnexpectedEnd)?;
        let mut r = Reader::new(bytes);
        let v = self.get_struct(t, &mut r)?;
        r.finish()?;
        Ok(v)
    }

    /// Encodes a value of `name`.
    pub fn encode(&self, name: &str, v: &Value) -> Result<Vec<u8>, Mismatch> {
        let t = self
            .types
            .get(name)
            .ok_or_else(|| Mismatch(format!("unknown type {name}")))?;
        let mut out = Vec::new();
        self.put_struct(t, v, &mut out)?;
        Ok(out)
    }

    fn get_struct(&self, t: &TypeDef, r: &mut Reader<'_>) -> Result<Value, Error> {
        let mut fields = Vec::new();
        for (name, ty) in t.fields() {
            fields.push((name.to_string(), self.get_ty(ty, r)?));
        }
        Ok(Value::Struct(fields))
    }

    fn get_ty(&self, ty: &Ty, r: &mut Reader<'_>) -> Result<Value, Error> {
        match ty {
            Ty::One(b) => self.get_base(b, r),
            Ty::Array(b, n) => {
                let mut l = Vec::new();
                for _ in 0..*n {
                    l.push(self.get_base(b, r)?);
                }
                Ok(Value::List(l))
            }
            Ty::Seq(b, n) => {
                let len = r.len(usize::try_from(*n).unwrap_or(usize::MAX))?;
                // Each element takes at least one byte… except zero-size ones, which can't
                // exist (every type has a field or is refused below), so the length is bounded
                // by the input as it's read.
                let mut l = Vec::with_capacity(len.min(r.remaining().len()));
                for _ in 0..len {
                    l.push(self.get_base(b, r)?);
                }
                Ok(Value::List(l))
            }
        }
    }

    fn get_base(&self, b: &Base, r: &mut Reader<'_>) -> Result<Value, Error> {
        let n =
            |r: &mut Reader<'_>, k: usize| -> Result<Vec<u8>, Error> { Ok(r.take(k)?.to_vec()) };
        Ok(match b {
            Base::Scalar(s) => {
                let b = n(r, s.size() as usize)?;
                let mut a = [0u8; 8];
                a[..b.len()].copy_from_slice(&b);
                let u = u64::from_le_bytes(a);
                match s {
                    Scalar::Bool => match u {
                        0 => Value::Bool(false),
                        1 => Value::Bool(true),
                        _ => return Err(Error::BadBool),
                    },
                    Scalar::U8 | Scalar::U16 | Scalar::U32 | Scalar::U64 => Value::Int(u.into()),
                    Scalar::I8 => Value::Int((u as u8 as i8).into()),
                    Scalar::I16 => Value::Int((u as u16 as i16).into()),
                    Scalar::I32 => Value::Int((u as u32 as i32).into()),
                    Scalar::I64 => Value::Int((u as i64).into()),
                    Scalar::F32 => Value::F32(f32::from_bits(u as u32)),
                    Scalar::F64 => Value::F64(f64::from_bits(u)),
                    Scalar::Time => Value::Time(u as i64),
                }
            }
            Base::Str(bound) => {
                let len = r.len(usize::try_from(*bound).unwrap_or(usize::MAX))?;
                let b = n(r, len)?;
                Value::Str(String::from_utf8(b).map_err(|_| Error::BadUtf8)?)
            }
            Base::Bytes(bound) => {
                let len = r.len(usize::try_from(*bound).unwrap_or(usize::MAX))?;
                Value::Bytes(n(r, len)?)
            }
            Base::Named(m) => {
                let t = self.types.get(m).ok_or(Error::UnexpectedEnd)?;
                self.get_struct(t, r)?
            }
        })
    }

    fn put_struct(&self, t: &TypeDef, v: &Value, out: &mut Vec<u8>) -> Result<(), Mismatch> {
        let Value::Struct(vals) = v else {
            return Err(Mismatch(format!("{}: expected a struct", t.name)));
        };
        let fields: Vec<_> = t.fields().collect();
        if fields.len() != vals.len() {
            return Err(Mismatch(format!(
                "{}: {} fields, value has {}",
                t.name,
                fields.len(),
                vals.len()
            )));
        }
        for ((name, ty), (vn, vv)) in fields.iter().zip(vals) {
            if name != vn {
                return Err(Mismatch(format!(
                    "{}: field {name}, value has {vn}",
                    t.name
                )));
            }
            self.put_ty(ty, vv, out)
                .map_err(|e| Mismatch(format!("{}.{name}: {e}", t.name)))?;
        }
        Ok(())
    }

    fn put_ty(&self, ty: &Ty, v: &Value, out: &mut Vec<u8>) -> Result<(), Mismatch> {
        match ty {
            Ty::One(b) => self.put_base(b, v, out),
            Ty::Array(b, n) | Ty::Seq(b, n) => {
                let Value::List(l) = v else {
                    return Err(Mismatch("expected a list".into()));
                };
                let fixed = matches!(ty, Ty::Array(..));
                if fixed && l.len() as u64 != *n || !fixed && l.len() as u64 > *n {
                    return Err(Mismatch(format!("{} elements for {ty}", l.len())));
                }
                if !fixed {
                    put_len(out, l.len());
                }
                l.iter().try_for_each(|e| self.put_base(b, e, out))
            }
        }
    }

    fn put_base(&self, b: &Base, v: &Value, out: &mut Vec<u8>) -> Result<(), Mismatch> {
        let bad = || Mismatch(format!("value doesn't fit {b}"));
        match (b, v) {
            (Base::Scalar(Scalar::Bool), Value::Bool(x)) => out.push(u8::from(*x)),
            (Base::Scalar(Scalar::F32), Value::F32(x)) => out.extend(x.to_le_bytes()),
            (Base::Scalar(Scalar::F64), Value::F64(x)) => out.extend(x.to_le_bytes()),
            (Base::Scalar(Scalar::Time), Value::Time(x)) => out.extend(x.to_le_bytes()),
            (Base::Scalar(s), Value::Int(x)) => {
                let (lo, hi) = s.const_range().ok_or_else(bad)?;
                if *s == Scalar::Bool || !(lo..=hi).contains(x) {
                    return Err(bad());
                }
                let bytes = x.to_le_bytes();
                out.extend_from_slice(&bytes[..s.size() as usize]);
            }
            (Base::Str(n), Value::Str(s)) if s.len() as u64 <= *n => {
                put_len(out, s.len());
                out.extend_from_slice(s.as_bytes());
            }
            (Base::Bytes(n), Value::Bytes(d)) if d.len() as u64 <= *n => {
                put_len(out, d.len());
                out.extend_from_slice(d);
            }
            (Base::Named(m), _) => {
                let t = self.types.get(m).ok_or_else(bad)?;
                self.put_struct(t, v, out)?;
            }
            _ => return Err(bad()),
        }
        Ok(())
    }
}

impl Schema {
    /// Reads a value of `name` written as text: the form [`Value`]'s `Display` writes
    /// (`{x: 1.5, name: "j3", xs: [1, 2]}`). Fields may come in any order, and omitted ones are
    /// zero (false, empty, or zeros for fixed arrays). Integers are accepted for float and
    /// time fields, and a time may end in `ns`. Bounds are checked when encoding.
    pub fn parse_text(&self, name: &str, text: &str) -> Result<Value, Mismatch> {
        let t = self
            .types
            .get(name)
            .ok_or_else(|| Mismatch(format!("unknown type {name}")))?;
        let mut p = Text { s: text, i: 0 };
        let v = self.text_struct(t, &mut p, 0)?;
        p.ws();
        if p.i != p.s.len() {
            return Err(p.err("unexpected text after the value"));
        }
        Ok(v)
    }

    /// The zero value of `name`: what [`Self::parse_text`] uses for omitted fields.
    pub fn zero(&self, name: &str) -> Result<Value, Mismatch> {
        let t = self
            .types
            .get(name)
            .ok_or_else(|| Mismatch(format!("unknown type {name}")))?;
        self.zero_struct(t, 0)
    }

    fn zero_struct(&self, t: &TypeDef, depth: usize) -> Result<Value, Mismatch> {
        if depth > MAX_TEXT_DEPTH {
            return Err(Mismatch("types nested too deeply".into()));
        }
        let mut f = Vec::new();
        for (n, ty) in t.fields() {
            f.push((n.to_string(), self.zero_ty(ty, depth)?));
        }
        Ok(Value::Struct(f))
    }

    fn zero_ty(&self, ty: &Ty, depth: usize) -> Result<Value, Mismatch> {
        Ok(match ty {
            Ty::One(b) => self.zero_base(b, depth)?,
            Ty::Array(b, n) => {
                let z = self.zero_base(b, depth)?;
                let n = usize::try_from(*n).unwrap_or(usize::MAX);
                if n > MAX_TEXT_ARRAY {
                    return Err(Mismatch(format!("{ty}: too large to write as text")));
                }
                Value::List(vec![z; n])
            }
            Ty::Seq(..) => Value::List(Vec::new()),
        })
    }

    fn zero_base(&self, b: &Base, depth: usize) -> Result<Value, Mismatch> {
        Ok(match b {
            Base::Scalar(Scalar::Bool) => Value::Bool(false),
            Base::Scalar(Scalar::F32) => Value::F32(0.0),
            Base::Scalar(Scalar::F64) => Value::F64(0.0),
            Base::Scalar(Scalar::Time) => Value::Time(0),
            Base::Scalar(_) => Value::Int(0),
            Base::Str(_) => Value::Str(String::new()),
            Base::Bytes(_) => Value::Bytes(Vec::new()),
            Base::Named(m) => {
                let t = self
                    .types
                    .get(m)
                    .ok_or_else(|| Mismatch(format!("unknown type {m}")))?;
                self.zero_struct(t, depth + 1)?
            }
        })
    }

    fn text_struct(&self, t: &TypeDef, p: &mut Text<'_>, depth: usize) -> Result<Value, Mismatch> {
        if depth > MAX_TEXT_DEPTH {
            return Err(p.err("nested too deeply"));
        }
        let Value::Struct(mut fields) = self.zero_struct(t, depth)? else {
            unreachable!()
        };
        p.expect('{')?;
        let mut seen = Vec::new();
        if !p.eat('}') {
            loop {
                let name = p.ident()?;
                let Some(i) = fields.iter().position(|(n, _)| *n == name) else {
                    return Err(p.err(&format!("{} has no field {name}", t.name)));
                };
                if seen.contains(&i) {
                    return Err(p.err(&format!("field {name} given twice")));
                }
                seen.push(i);
                p.expect(':')?;
                let ty = t
                    .fields()
                    .nth(i)
                    .map(|(_, ty)| ty.clone())
                    .ok_or_else(|| p.err("field"))?;
                fields[i].1 = self.text_ty(&ty, p, depth)?;
                if p.eat('}') {
                    break;
                }
                p.expect(',')?;
                // A trailing comma.
                if p.eat('}') {
                    break;
                }
            }
        }
        Ok(Value::Struct(fields))
    }

    fn text_ty(&self, ty: &Ty, p: &mut Text<'_>, depth: usize) -> Result<Value, Mismatch> {
        let b = match ty {
            Ty::One(b) => return self.text_base(b, p, depth),
            Ty::Array(b, _) | Ty::Seq(b, _) => b,
        };
        p.expect('[')?;
        let mut l = Vec::new();
        if !p.eat(']') {
            loop {
                if l.len() >= MAX_TEXT_ARRAY {
                    return Err(p.err("list too long"));
                }
                l.push(self.text_base(b, p, depth)?);
                if p.eat(']') {
                    break;
                }
                p.expect(',')?;
                if p.eat(']') {
                    break;
                }
            }
        }
        Ok(Value::List(l))
    }

    fn text_base(&self, b: &Base, p: &mut Text<'_>, depth: usize) -> Result<Value, Mismatch> {
        Ok(match b {
            Base::Scalar(Scalar::Bool) => match p.word().as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                _ => return Err(p.err("expected true or false")),
            },
            Base::Scalar(Scalar::F32) => Value::F32(p.number::<f32>()?),
            Base::Scalar(Scalar::F64) => Value::F64(p.number::<f64>()?),
            Base::Scalar(Scalar::Time) => {
                let w = p.word();
                let w = w.strip_suffix("ns").unwrap_or(&w);
                Value::Time(w.parse().map_err(|_| p.err("expected a time in ns"))?)
            }
            Base::Scalar(_) => {
                let w = p.word();
                let v = if let Some(h) = w.strip_prefix("0x") {
                    i128::from_str_radix(h, 16).ok()
                } else if let Some(h) = w.strip_prefix("-0x") {
                    i128::from_str_radix(h, 16).ok().map(|x| -x)
                } else {
                    w.parse().ok()
                };
                Value::Int(v.ok_or_else(|| p.err("expected an integer"))?)
            }
            Base::Str(_) => Value::Str(p.string()?),
            Base::Bytes(_) => {
                let w = p.word();
                let h = w
                    .strip_prefix("0x")
                    .ok_or_else(|| p.err("expected 0x and hex"))?;
                Value::Bytes(super::from_hex(h).ok_or_else(|| p.err("bad hex"))?)
            }
            Base::Named(m) => {
                let t = self
                    .types
                    .get(m)
                    .ok_or_else(|| Mismatch(format!("unknown type {m}")))?;
                self.text_struct(t, p, depth + 1)?
            }
        })
    }
}

/// Text values nest at most this deep, and lists hold at most this many elements: text is
/// typed by people, and a schema's bounds can be far larger.
const MAX_TEXT_DEPTH: usize = 32;
const MAX_TEXT_ARRAY: usize = 1 << 20;

/// A cursor over a text value.
struct Text<'a> {
    s: &'a str,
    i: usize,
}

impl Text<'_> {
    fn err(&self, what: &str) -> Mismatch {
        Mismatch(format!("at character {}: {what}", self.i + 1))
    }

    fn ws(&mut self) {
        while let Some(c) = self.s[self.i..].chars().next() {
            if !c.is_whitespace() {
                break;
            }
            self.i += c.len_utf8();
        }
    }

    fn eat(&mut self, c: char) -> bool {
        self.ws();
        if self.s[self.i..].starts_with(c) {
            self.i += c.len_utf8();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), Mismatch> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(self.err(&format!("expected {c:?}")))
        }
    }

    /// A run of characters up to a delimiter.
    fn word(&mut self) -> String {
        self.ws();
        let rest = &self.s[self.i..];
        let n = rest
            .find(|c: char| c.is_whitespace() || ",:{}[]\"".contains(c))
            .unwrap_or(rest.len());
        self.i += n;
        rest[..n].to_string()
    }

    fn ident(&mut self) -> Result<String, Mismatch> {
        let w = self.word();
        if w.is_empty() {
            Err(self.err("expected a field name"))
        } else {
            Ok(w)
        }
    }

    fn number<T: std::str::FromStr>(&mut self) -> Result<T, Mismatch> {
        let w = self.word();
        w.parse().map_err(|_| self.err("expected a number"))
    }

    /// A string in double quotes, with the escapes Rust's `{:?}` writes.
    fn string(&mut self) -> Result<String, Mismatch> {
        self.expect('"')?;
        let mut out = String::new();
        let mut it = self.s[self.i..].char_indices();
        while let Some((k, c)) = it.next() {
            match c {
                '"' => {
                    self.i += k + 1;
                    return Ok(out);
                }
                '\\' => {
                    let e = it.next().map(|(_, e)| e);
                    out.push(match e {
                        Some('n') => '\n',
                        Some('t') => '\t',
                        Some('r') => '\r',
                        Some('0') => '\0',
                        Some(c @ ('"' | '\'' | '\\')) => c,
                        Some('u') => {
                            let rest: String = it
                                .by_ref()
                                .map(|(_, c)| c)
                                .take_while(|c| *c != '}')
                                .collect();
                            let h = rest
                                .strip_prefix('{')
                                .ok_or_else(|| self.err("bad \\u escape"))?;
                            u32::from_str_radix(h, 16)
                                .ok()
                                .and_then(char::from_u32)
                                .ok_or_else(|| self.err("bad \\u escape"))?
                        }
                        _ => return Err(self.err("bad escape")),
                    });
                }
                c => out.push(c),
            }
        }
        Err(self.err("unterminated string"))
    }
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    let mut b = [0u8; 8];
    let k = {
        let mut w = Writer::new(&mut b);
        // Lengths are checked against bounds of at most 2^32 first, so this always fits.
        let _ = w.len_prefix(n, usize::MAX);
        w.len()
    };
    out.extend_from_slice(&b[..k]);
}

/// Text form, one line, like `{stamp: 5, name: "j3", history: [1.5, 2]}`.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(i) => write!(f, "{i}"),
            Value::F32(x) => write!(f, "{x:?}"),
            Value::F64(x) => write!(f, "{x:?}"),
            Value::Time(t) => write!(f, "{t}ns"),
            Value::Str(s) => write!(f, "{s:?}"),
            Value::Bytes(b) => write!(f, "0x{}", super::hex(b)),
            Value::List(l) => {
                f.write_str("[")?;
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{v}")?;
                }
                f.write_str("]")
            }
            Value::Struct(fs) => {
                f.write_str("{")?;
                for (i, (n, v)) in fs.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{n}: {v}")?;
                }
                f.write_str("}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let s = Schema::parse(
            "type t.A\n  ok: bool\n  n: i16\n  name: string<4>\n  xs: u8[<3]\n  b: t.B[2]\n\
             type t.B\n  v: f32\n",
        )
        .unwrap();
        let v = Value::Struct(vec![
            ("ok".into(), Value::Bool(true)),
            ("n".into(), Value::Int(-2)),
            ("name".into(), Value::Str("ab".into())),
            ("xs".into(), Value::List(vec![Value::Int(7)])),
            (
                "b".into(),
                Value::List(vec![
                    Value::Struct(vec![("v".into(), Value::F32(1.0))]),
                    Value::Struct(vec![("v".into(), Value::F32(-0.5))]),
                ]),
            ),
        ]);
        let e = s.encode("t.A", &v).unwrap();
        assert_eq!(super::super::hex(&e), "01feff02616201070000803f000000bf");
        assert_eq!(s.decode("t.A", &e).unwrap(), v);
        assert_eq!(
            v.to_string(),
            "{ok: true, n: -2, name: \"ab\", xs: [7], b: [{v: 1.0}, {v: -0.5}]}"
        );
        let mut long = e.clone();
        long.push(0);
        assert_eq!(s.decode("t.A", &long), Err(Error::Trailing));
        assert_eq!(s.decode("t.A", &e[..5]), Err(Error::UnexpectedEnd));
        let mut over = e.clone();
        over[3] = 5; // name length over its bound of 4
        assert_eq!(s.decode("t.A", &over), Err(Error::TooLong));
        // The text form reads back to the same value, in any field order, with defaults.
        assert_eq!(s.parse_text("t.A", &v.to_string()).unwrap(), v);
        let t = s
            .parse_text(
                "t.A",
                " { b: [{v: 1}, {}], name: \"a\\\"\\u{e9}\", n: -0x2, ok: true, } ",
            )
            .unwrap();
        assert_eq!(
            t.to_string(),
            "{ok: true, n: -2, name: \"a\\\"é\", xs: [], b: [{v: 1.0}, {v: 0.0}]}"
        );
        for bad in [
            "{ok: 2}",
            "{nope: 1}",
            "{n: 1, n: 2}",
            "{name: \"x}",
            "{b: [{v: x}]}",
            "{} x",
            "{xs: [1,,]}",
        ] {
            assert!(s.parse_text("t.A", bad).is_err(), "{bad}");
        }
        let mut bad = v.clone();
        if let Value::Struct(f) = &mut bad {
            f[1].1 = Value::Int(40_000);
        }
        assert!(s.encode("t.A", &bad).is_err());
    }
}
