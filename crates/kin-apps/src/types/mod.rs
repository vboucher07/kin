//! Message type schemas for the graph (`docs/spec/graph.md` §3): parsing, the canonical form and
//! type hash, size bounds, values decoded without generated code ([`value`]), ROS `.msg`
//! import ([`ros`]) and Rust code generation ([`rust`]).
//!
//! A schema file holds types:
//!
//! ```text
//! # Comments start with #.
//! type arm.JointState
//!   const MODE_IDLE: u8 = 0
//!   stamp: time
//!   name: string<32>
//!   position: f32
//!   history: f32[<16]
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

pub mod ros;
pub mod rust;
pub mod value;

/// Largest bound of a sequence, string or byte string.
pub const MAX_BOUND: u64 = u32::MAX as u64;
/// Largest fixed array length.
pub const MAX_ARRAY: u64 = 65_535;
/// Most types in one schema.
pub const MAX_TYPES: usize = 1024;
/// Deepest nesting of types (a type whose fields are only scalars has depth 1).
pub const MAX_DEPTH: usize = 32;

/// A scalar field type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scalar {
    /// Boolean value.
    Bool,
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 8-bit integer.
    I8,
    /// Unsigned 16-bit integer.
    U16,
    /// Signed 16-bit integer.
    I16,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 64-bit integer.
    I64,
    /// Single-precision floating point.
    F32,
    /// Double-precision floating point.
    F64,
    /// `i64` nanoseconds in site time.
    Time,
}

impl Scalar {
    const ALL: [(Scalar, &'static str); 12] = [
        (Scalar::Bool, "bool"),
        (Scalar::U8, "u8"),
        (Scalar::I8, "i8"),
        (Scalar::U16, "u16"),
        (Scalar::I16, "i16"),
        (Scalar::U32, "u32"),
        (Scalar::I32, "i32"),
        (Scalar::U64, "u64"),
        (Scalar::I64, "i64"),
        (Scalar::F32, "f32"),
        (Scalar::F64, "f64"),
        (Scalar::Time, "time"),
    ];

    /// Canonical spelling used in schema text.
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(s, _)| *s == self)
            .map_or("?", |(_, n)| n)
    }

    fn parse(s: &str) -> Option<Scalar> {
        Self::ALL.iter().find(|(_, n)| *n == s).map(|(s, _)| *s)
    }

    /// Encoded size in bytes.
    pub fn size(self) -> u64 {
        match self {
            Scalar::Bool | Scalar::U8 | Scalar::I8 => 1,
            Scalar::U16 | Scalar::I16 => 2,
            Scalar::U32 | Scalar::I32 | Scalar::F32 => 4,
            Scalar::U64 | Scalar::I64 | Scalar::F64 | Scalar::Time => 8,
        }
    }

    /// The range a constant of this type may take, for integer types and `bool`.
    fn const_range(self) -> Option<(i128, i128)> {
        Some(match self {
            Scalar::Bool => (0, 1),
            Scalar::U8 => (0, u8::MAX.into()),
            Scalar::I8 => (i8::MIN.into(), i8::MAX.into()),
            Scalar::U16 => (0, u16::MAX.into()),
            Scalar::I16 => (i16::MIN.into(), i16::MAX.into()),
            Scalar::U32 => (0, u32::MAX.into()),
            Scalar::I32 => (i32::MIN.into(), i32::MAX.into()),
            Scalar::U64 => (0, u64::MAX.into()),
            Scalar::I64 | Scalar::Time => (i64::MIN.into(), i64::MAX.into()),
            Scalar::F32 | Scalar::F64 => return None,
        })
    }
}

/// The type of an element: what a field holds before any array suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Base {
    /// A primitive scalar type.
    Scalar(Scalar),
    /// `string<N>`
    Str(u64),
    /// `bytes<N>`
    Bytes(u64),
    /// Another type of the schema.
    Named(String),
}

/// A field type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ty {
    /// A single value of this base type.
    One(Base),
    /// `T[N]`
    Array(Base, u64),
    /// `T[<N]`
    Seq(Base, u64),
}

impl fmt::Display for Base {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Base::Scalar(s) => f.write_str(s.name()),
            Base::Str(n) => write!(f, "string<{n}>"),
            Base::Bytes(n) => write!(f, "bytes<{n}>"),
            Base::Named(n) => f.write_str(n),
        }
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ty::One(b) => write!(f, "{b}"),
            Ty::Array(b, n) => write!(f, "{b}[{n}]"),
            Ty::Seq(b, n) => write!(f, "{b}[<{n}]"),
        }
    }
}

impl Ty {
    /// Returns the element type without the array or sequence bound.
    pub fn base(&self) -> &Base {
        match self {
            Ty::One(b) | Ty::Array(b, _) | Ty::Seq(b, _) => b,
        }
    }
}

/// A member of a type, in the order written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// A named value carried in each message.
    Field {
        /// Field identifier within the message.
        name: String,
        /// Type used to encode the field.
        ty: Ty,
    },
    /// A named integer constant in the schema.
    Const {
        /// Constant identifier.
        name: String,
        /// Declared scalar type.
        ty: Scalar,
        /// Integer assigned to this constant.
        value: i128,
    },
}

/// One type of a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDef {
    /// `package.Name`, e.g. `arm.JointState`.
    pub name: String,
    /// Fields and constants in declaration order.
    pub members: Vec<Member>,
}

impl TypeDef {
    /// The fields, in order.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Ty)> {
        self.members.iter().filter_map(|m| match m {
            Member::Field { name, ty } => Some((name.as_str(), ty)),
            Member::Const { .. } => None,
        })
    }
}

/// An error in a schema, with the line it was found on (1-based; 0 when it concerns the
/// schema as a whole).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// Source line associated with the error.
    pub line: usize,
    /// Explanation of the schema error.
    pub msg: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.msg)
        } else {
            write!(f, "line {}: {}", self.line, self.msg)
        }
    }
}

impl std::error::Error for SchemaError {}

fn err<T>(line: usize, msg: impl Into<String>) -> Result<T, SchemaError> {
    Err(SchemaError {
        line,
        msg: msg.into(),
    })
}

/// A set of types, each type's references resolved within it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Schema {
    /// By name, in name order.
    pub types: BTreeMap<String, TypeDef>,
}

/// A type name: `a.b.Name`, lowercase segments then one capitalised.
pub fn valid_type_name(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    let Some((last, pkg)) = parts.split_last() else {
        return false;
    };
    !pkg.is_empty()
        && s.len() <= 128
        && pkg.iter().all(|p| valid_field_name(p))
        && last.len() <= 64
        && last.starts_with(|c: char| c.is_ascii_uppercase())
        && last.chars().all(|c| c.is_ascii_alphanumeric())
}

fn lower_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Field names Rust can't use even as raw identifiers.
const RESERVED_FIELDS: [&str; 4] = ["self", "super", "crate", "_"];

fn valid_field_name(s: &str) -> bool {
    lower_ident(s) && !RESERVED_FIELDS.contains(&s)
}

fn valid_const_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_uppercase())
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn parse_bound(s: &str, max: u64, line: usize) -> Result<u64, SchemaError> {
    match s.parse::<u64>() {
        Ok(n) if (1..=max).contains(&n) && !s.starts_with('0') => Ok(n),
        _ => err(line, format!("expected a bound from 1 to {max}, got {s:?}")),
    }
}

fn parse_base(s: &str, line: usize) -> Result<Base, SchemaError> {
    if let Some(sc) = Scalar::parse(s) {
        return Ok(Base::Scalar(sc));
    }
    for (prefix, make) in [
        ("string<", Base::Str as fn(u64) -> Base),
        ("bytes<", Base::Bytes as fn(u64) -> Base),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let n = rest.strip_suffix('>').ok_or(SchemaError {
                line,
                msg: format!("missing > in {s:?}"),
            })?;
            return Ok(make(parse_bound(n, MAX_BOUND, line)?));
        }
    }
    if s == "string" || s == "bytes" {
        return err(line, format!("{s} needs a bound: {s}<N>"));
    }
    if valid_type_name(s) {
        return Ok(Base::Named(s.to_string()));
    }
    err(line, format!("unknown type {s:?}"))
}

/// Parses a field type such as `f32`, `string<32>`, `arm.Pose[<8]`.
pub fn parse_ty(s: &str, line: usize) -> Result<Ty, SchemaError> {
    if let Some(open) = s.rfind('[')
        && let Some(inner) = s[open..]
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
    {
        if s[..open].contains('[') {
            return err(line, "arrays of arrays aren't allowed: name an inner type");
        }
        let base = parse_base(&s[..open], line)?;
        return Ok(match inner.strip_prefix('<') {
            Some(n) => Ty::Seq(base, parse_bound(n, MAX_BOUND, line)?),
            None => Ty::Array(base, parse_bound(inner, MAX_ARRAY, line)?),
        });
    }
    Ok(Ty::One(parse_base(s, line)?))
}

impl Schema {
    /// Parses schema text and checks it (§3.1): names, bounds, references, no recursion.
    pub fn parse(text: &str) -> Result<Schema, SchemaError> {
        let mut s = Schema::default();
        s.add(text)?;
        s.check()?;
        Ok(s)
    }

    /// Parses several files' text into one schema.
    pub fn parse_all<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<Schema, SchemaError> {
        let mut s = Schema::default();
        for t in texts {
            s.add(t)?;
        }
        s.check()?;
        Ok(s)
    }

    fn add(&mut self, text: &str) -> Result<(), SchemaError> {
        let mut cur: Option<TypeDef> = None;
        let mut flush = |cur: &mut Option<TypeDef>, line: usize| -> Result<(), SchemaError> {
            if let Some(t) = cur.take() {
                if self.types.contains_key(&t.name) {
                    return err(line, format!("type {} defined twice", t.name));
                }
                self.types.insert(t.name.clone(), t);
            }
            Ok(())
        };
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            let l = raw.split('#').next().unwrap_or("");
            if l.trim().is_empty() {
                continue;
            }
            let indented = l.starts_with([' ', '\t']);
            let l = l.trim();
            if !indented {
                let Some(name) = l.strip_prefix("type ").map(str::trim) else {
                    return err(line, "expected `type package.Name` or an indented member");
                };
                if !valid_type_name(name) {
                    return err(line, format!("bad type name {name:?} (package.Name)"));
                }
                flush(&mut cur, line)?;
                cur = Some(TypeDef {
                    name: name.to_string(),
                    members: Vec::new(),
                });
                continue;
            }
            let Some(t) = cur.as_mut() else {
                return err(line, "member outside a type");
            };
            if t.members.len() >= 4096 {
                return err(line, "too many members");
            }
            if let Some(rest) = l.strip_prefix("const ") {
                let (lhs, val) = rest.split_once('=').ok_or(SchemaError {
                    line,
                    msg: "expected `const NAME: type = value`".into(),
                })?;
                let (name, ty) = lhs.split_once(':').ok_or(SchemaError {
                    line,
                    msg: "expected `const NAME: type = value`".into(),
                })?;
                let (name, ty, val) = (name.trim(), ty.trim(), val.trim());
                if !valid_const_name(name) {
                    return err(line, format!("bad constant name {name:?} (UPPER_CASE)"));
                }
                let Some(sc) = Scalar::parse(ty).filter(|s| s.const_range().is_some()) else {
                    return err(line, "constants must be an integer type or bool");
                };
                let v: i128 = match (sc, val) {
                    (Scalar::Bool, "true") => 1,
                    (Scalar::Bool, "false") => 0,
                    (Scalar::Bool, _) => return err(line, "a bool constant is true or false"),
                    _ => val
                        .parse()
                        .ok()
                        .filter(|_| canonical_int(val))
                        .ok_or(SchemaError {
                            line,
                            msg: format!("bad integer {val:?}"),
                        })?,
                };
                let (lo, hi) = sc.const_range().unwrap_or((0, 0));
                if !(lo..=hi).contains(&v) {
                    return err(line, format!("{v} doesn't fit {}", sc.name()));
                }
                t.members.push(Member::Const {
                    name: name.into(),
                    ty: sc,
                    value: v,
                });
            } else {
                let (name, ty) = l.split_once(':').ok_or(SchemaError {
                    line,
                    msg: "expected `name: type`".into(),
                })?;
                let (name, ty) = (name.trim(), ty.trim());
                if !valid_field_name(name) {
                    return err(line, format!("bad field name {name:?} (lower_case)"));
                }
                t.members.push(Member::Field {
                    name: name.into(),
                    ty: parse_ty(ty, line)?,
                });
            }
            let names: Vec<&str> = t
                .members
                .iter()
                .map(|m| match m {
                    Member::Field { name, .. } | Member::Const { name, .. } => name.as_str(),
                })
                .collect();
            if names[..names.len() - 1].contains(names.last().unwrap_or(&"")) {
                return err(line, "member defined twice");
            }
        }
        let n = text.lines().count();
        flush(&mut cur, n)
    }

    fn check(&self) -> Result<(), SchemaError> {
        for t in self.types.values() {
            for (f, ty) in t.fields() {
                if let Base::Named(n) = ty.base()
                    && !self.types.contains_key(n)
                {
                    return err(0, format!("{}.{f}: unknown type {n}", t.name));
                }
            }
        }
        if self.types.len() > MAX_TYPES {
            return err(0, format!("more than {MAX_TYPES} types"));
        }
        // Every type has a field (so every value takes at least one byte), no type contains
        // itself (its size would be infinite), and nesting stays within MAX_DEPTH (so decoding
        // can't exhaust the stack). Each type's depth is computed once.
        let mut depth: HashMap<&str, usize> = HashMap::new();
        fn visit<'s>(
            s: &'s Schema,
            n: &'s str,
            path: &mut Vec<&'s str>,
            depth: &mut HashMap<&'s str, usize>,
        ) -> Result<usize, SchemaError> {
            if let Some(&d) = depth.get(n) {
                return Ok(d);
            }
            if let Some(i) = path.iter().position(|p| *p == n) {
                return err(0, format!("{} contains itself", path[i]));
            }
            if path.len() >= MAX_DEPTH {
                return err(
                    0,
                    format!("{} nests types more than {MAX_DEPTH} deep", path[0]),
                );
            }
            path.push(n);
            let mut d = 1;
            for (_, ty) in s.types[n].fields() {
                if let Base::Named(m) = ty.base() {
                    d = d.max(1 + visit(s, m, path, depth)?);
                }
            }
            path.pop();
            depth.insert(n, d);
            Ok(d)
        }
        for (name, t) in &self.types {
            if t.fields().next().is_none() {
                return err(0, format!("{name} has no fields"));
            }
            visit(self, name, &mut Vec::new(), &mut depth)?;
        }
        Ok(())
    }

    /// `name` and every type it uses, depth first, each once: the order of the canonical form.
    pub fn closure<'s>(&'s self, name: &'s str) -> Vec<&'s TypeDef> {
        fn go<'s>(
            s: &'s Schema,
            n: &'s str,
            seen: &mut HashSet<&'s str>,
            out: &mut Vec<&'s TypeDef>,
        ) {
            if !seen.insert(n) {
                return;
            }
            let Some(t) = s.types.get(n) else { return };
            out.push(t);
            for (_, ty) in t.fields() {
                if let Base::Named(m) = ty.base() {
                    go(s, m, seen, out);
                }
            }
        }
        let mut out = Vec::new();
        go(self, name, &mut HashSet::new(), &mut out);
        out
    }

    /// One type's own lines of the canonical form (§3.2): `type NAME`, then its members.
    fn section(t: &TypeDef, out: &mut String) {
        out.push_str("type ");
        out.push_str(&t.name);
        out.push('\n');
        for m in &t.members {
            match m {
                Member::Field { name, ty } => out.push_str(&format!("  {name}: {ty}\n")),
                Member::Const { name, ty, value } => {
                    let v = if *ty == Scalar::Bool {
                        (if *value == 1 { "true" } else { "false" }).to_string()
                    } else {
                        value.to_string()
                    };
                    out.push_str(&format!("  const {name}: {} = {v}\n", ty.name()));
                }
            }
        }
    }

    /// The canonical form of `name` (§3.2), or `None` for an unknown type.
    pub fn canonical(&self, name: &str) -> Option<String> {
        if !self.types.contains_key(name) {
            return None;
        }
        let mut s = String::new();
        for t in self.closure(name) {
            Self::section(t, &mut s);
        }
        Some(s)
    }

    /// The schema's bundle (`graph.md` §5): every type's own section, in name order.
    pub fn bundle(&self) -> String {
        let mut s = String::new();
        for t in self.types.values() {
            Self::section(t, &mut s);
        }
        s
    }

    /// `BLAKE2s("kin/types/1" ‖ bundle)[..16]`: what a site record's `types` field holds.
    pub fn bundle_hash(&self) -> [u8; 16] {
        let mut input = b"kin/types/1".to_vec();
        input.extend_from_slice(self.bundle().as_bytes());
        let h = kin_crypto::blake2s::blake2s(&input);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }

    /// `BLAKE2s("kin/type/1" ‖ canonical)[..16]`.
    pub fn type_hash(&self, name: &str) -> Option<[u8; 16]> {
        let c = self.canonical(name)?;
        let mut input = b"kin/type/1".to_vec();
        input.extend_from_slice(c.as_bytes());
        let h = kin_crypto::blake2s::blake2s(&input);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        Some(out)
    }

    /// The largest encoding of a value of `name`, in bytes (saturating at `u64::MAX`).
    pub fn max_len(&self, name: &str) -> Option<u64> {
        self.max_len_memo(name, &mut HashMap::new())
    }

    fn max_len_memo<'s>(&'s self, name: &str, memo: &mut HashMap<&'s str, u64>) -> Option<u64> {
        let (key, t) = self.types.get_key_value(name)?;
        if let Some(&n) = memo.get(key.as_str()) {
            return Some(n);
        }
        let mut n: u64 = 0;
        for (_, ty) in t.fields() {
            let base = match ty.base() {
                Base::Scalar(s) => s.size(),
                Base::Str(b) | Base::Bytes(b) => varint_len(*b).saturating_add(*b),
                Base::Named(m) => self.max_len_memo(m, memo)?,
            };
            let f = match ty {
                Ty::One(_) => base,
                Ty::Array(_, k) => k.saturating_mul(base),
                Ty::Seq(_, k) => varint_len(*k).saturating_add(k.saturating_mul(base)),
            };
            n = n.saturating_add(f);
        }
        memo.insert(key.as_str(), n);
        Some(n)
    }
}

/// Bytes of a varint holding `v` (wire.md §2).
pub fn varint_len(v: u64) -> u64 {
    kin_net::wire::varint::encoded_len(v) as u64
}

/// Decimal with no leading zeros or `+`, `-0` excluded.
fn canonical_int(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty()
        && d.chars().all(|c| c.is_ascii_digit())
        && (d == "0" && !s.starts_with('-') || !d.starts_with('0'))
}

/// Lower-case hex of `b`.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The bytes of hex text (either case); `None` if it isn't whole bytes of hex.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARM: &str = "\
# A joint.
type arm.JointState
  const MODE_IDLE: u8 = 0
  const MODE_RUN: u8 = 1
  stamp: time
  name: string<32>   # its name
  position: f32
  history: f32[<16]
  pose: geo.Pose
  flags: bool[3]

type geo.Pose
  xyz: f64[3]
  frame: string<16>
";

    #[test]
    fn parses_and_hashes() {
        let s = Schema::parse(ARM).unwrap();
        assert_eq!(s.types.len(), 2);
        let c = s.canonical("arm.JointState").unwrap();
        assert_eq!(
            c,
            "type arm.JointState\n  const MODE_IDLE: u8 = 0\n  const MODE_RUN: u8 = 1\n  \
             stamp: time\n  name: string<32>\n  position: f32\n  history: f32[<16]\n  \
             pose: geo.Pose\n  flags: bool[3]\ntype geo.Pose\n  xyz: f64[3]\n  frame: string<16>\n"
        );
        // Formatting and comments don't change the hash; a bound does.
        let squashed = ARM.replace("   # its name", "").replace("  ", "\t");
        let s2 = Schema::parse(&squashed).unwrap();
        assert_eq!(
            s.type_hash("arm.JointState"),
            s2.type_hash("arm.JointState")
        );
        let s3 = Schema::parse(&ARM.replace("string<32>", "string<33>")).unwrap();
        assert_ne!(
            s.type_hash("arm.JointState"),
            s3.type_hash("arm.JointState")
        );
        // The bundle: each type once, in name order; the order of the files doesn't matter.
        assert!(s.bundle().starts_with("type arm.JointState\n"));
        assert!(
            s.bundle()
                .ends_with("type geo.Pose\n  xyz: f64[3]\n  frame: string<16>\n")
        );
        let split = ARM.find("type geo.Pose").unwrap();
        let swapped = Schema::parse_all([&ARM[split..], &ARM[..split]]).unwrap();
        assert_eq!(swapped.bundle_hash(), s.bundle_hash());
        assert_ne!(s3.bundle_hash(), s.bundle_hash());
        // 8 + (1+32) + 4 + (1+64) + (24 + 1+16) + 3
        assert_eq!(s.max_len("arm.JointState"), Some(8 + 33 + 4 + 65 + 41 + 3));
    }

    #[test]
    fn refuses_bad_schemas() {
        for (bad, what) in [
            ("type Foo\n", "type name"),
            ("type a.Foo\n  x: string\n", "needs a bound"),
            ("type a.Foo\n  x: u8[0]\n", "bound"),
            ("type a.Foo\n  x: u8[70000]\n", "bound"),
            ("type a.Foo\n  x: u8[2][3]\n", "arrays of arrays"),
            ("type a.Foo\n  x: b.Bar\n", "unknown type"),
            ("type a.Foo\n  x: a.Foo[<2]\n", "contains itself"),
            ("type a.Foo\n  x: u8\n  x: u8\n", "twice"),
            ("type a.Foo\n  Self: u8\n", "field name"),
            ("type a.Foo\n  self: u8\n", "field name"),
            ("type a.Foo\n  const X: f32 = 1\n", "integer type"),
            ("type a.Foo\n  const X: u8 = 256\n", "doesn't fit"),
            ("type a.Foo\n  const X: u8 = 01\n", "bad integer"),
            ("  x: u8\n", "outside a type"),
            ("type a.Foo\ntype a.Foo\n", "twice"),
            ("type a.Foo\n", "no fields"),
        ] {
            let e = Schema::parse(bad).unwrap_err();
            assert!(e.msg.contains(what), "{bad:?}: {e}");
        }
    }

    #[test]
    fn limits_hold_on_hostile_schemas() {
        // A chain deeper than MAX_DEPTH is refused, one at the limit is accepted.
        let chain = |n: usize| {
            let mut t = String::new();
            for i in 0..n {
                let next = if i + 1 < n {
                    format!("a.T{}", i + 1)
                } else {
                    "u8".into()
                };
                t.push_str(&format!("type a.T{i}\n  x: {next}\n  y: {next}\n"));
            }
            t
        };
        assert!(Schema::parse(&chain(MAX_DEPTH)).is_ok());
        assert!(
            Schema::parse(&chain(MAX_DEPTH + 1))
                .unwrap_err()
                .msg
                .contains("deep")
        );
        // Wide types at every level: checks and sizes stay fast (memoized), sizes saturate.
        let mut t = String::new();
        for i in 0..MAX_DEPTH {
            let next = if i + 1 < MAX_DEPTH {
                format!("a.T{}", i + 1)
            } else {
                "u8".into()
            };
            t.push_str(&format!("type a.T{i}\n"));
            for f in 0..200 {
                t.push_str(&format!("  f{f}: {next}[65535]\n"));
            }
        }
        let s = Schema::parse(&t).unwrap();
        assert_eq!(s.max_len("a.T0"), Some(u64::MAX));
        let many: String = (0..=MAX_TYPES)
            .map(|i| format!("type a.T{i}\n  x: u8\n"))
            .collect();
        assert!(Schema::parse(&many).unwrap_err().msg.contains("types"));
    }
}
