//! ROS 2 values (CDR, through serde) as Kin [`Value`]s, for types known only at run time.
//!
//! A Kin type imported from a ROS message (`docs/spec/graph.md` §3.4) has the message's fields
//! in the same order, so a value converts field by field:
//!
//! | Kin | CDR, through serde |
//! |---|---|
//! | a named type | its fields in order, with no length (`serialize_tuple`) |
//! | `T[N]` | N elements, no length (`serialize_tuple`) |
//! | `T[<N]` | a `u32` count, then the elements (`serialize_seq`) |
//! | `string<N>` | a `u32` length including a terminating 0, the bytes, the 0 (`serialize_str`) |
//! | `bytes<N>` | a `u32` length, then the bytes (`serialize_bytes`): a ROS `uint8[]` |
//! | scalars | the same scalar |
//!
//! A type with no fields is one `u8`, as ROS sends it. Kin's `time` has no ROS equivalent:
//! ROS messages use `builtin_interfaces/Time`, which is a type of two fields on both sides.
//!
//! Bounds are checked both ways: a value longer than its Kin bound doesn't convert.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use kin_apps::types::value::Value;
use kin_apps::types::{Base, Scalar, Schema, Ty, TypeDef};
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde::ser::{self, SerializeSeq, SerializeTuple};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A value of type `ty` in `schema`, to serialize as CDR.
#[derive(Debug, Clone, Copy)]
pub struct Out<'a> {
    pub schema: &'a Schema,
    pub ty: &'a str,
    pub value: &'a Value,
}

impl Serialize for Out<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let t = def(self.schema, self.ty).map_err(ser::Error::custom)?;
        OutDef {
            schema: self.schema,
            t,
            v: self.value,
        }
        .serialize(s)
    }
}

fn def<'a>(schema: &'a Schema, name: &str) -> Result<&'a TypeDef, String> {
    schema
        .types
        .get(name)
        .ok_or_else(|| format!("no type {name} in the schema"))
}

struct OutDef<'a> {
    schema: &'a Schema,
    t: &'a TypeDef,
    v: &'a Value,
}

impl Serialize for OutDef<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Value::Struct(fields) = self.v else {
            return Err(ser::Error::custom(format!(
                "{}: expected a struct value",
                self.t.name
            )));
        };
        let tys: Vec<(&str, &Ty)> = self.t.fields().collect();
        if tys.is_empty() {
            return s.serialize_u8(0);
        }
        if tys.len() != fields.len() {
            return Err(ser::Error::custom(format!(
                "{}: {} fields, the value has {}",
                self.t.name,
                tys.len(),
                fields.len()
            )));
        }
        let mut t = s.serialize_tuple(tys.len())?;
        for ((_, ty), (_, v)) in tys.iter().zip(fields) {
            t.serialize_element(&OutTy {
                schema: self.schema,
                ty,
                v,
            })?;
        }
        t.end()
    }
}

struct OutTy<'a> {
    schema: &'a Schema,
    ty: &'a Ty,
    v: &'a Value,
}

impl Serialize for OutTy<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let el = |b, v| self.el(b, v);
        match self.ty {
            Ty::One(b) => el(b, self.v).serialize(s),
            Ty::Array(b, n) => {
                let items = list(self.v, *n, true).map_err(ser::Error::custom)?;
                let mut t = s.serialize_tuple(items.len())?;
                for v in items {
                    t.serialize_element(&el(b, v))?;
                }
                t.end()
            }
            Ty::Seq(b, n) => {
                let items = list(self.v, *n, false).map_err(ser::Error::custom)?;
                let mut q = s.serialize_seq(Some(items.len()))?;
                for v in items {
                    q.serialize_element(&el(b, v))?;
                }
                q.end()
            }
        }
    }
}

impl<'a> OutTy<'a> {
    fn el(&self, b: &'a Base, v: &'a Value) -> OutBase<'a> {
        OutBase {
            schema: self.schema,
            b,
            v,
        }
    }
}

fn list(v: &Value, n: u64, exact: bool) -> Result<&[Value], String> {
    let Value::List(items) = v else {
        return Err("expected a list".into());
    };
    let len = items.len() as u64;
    if (exact && len != n) || (!exact && len >= n) {
        let want = if exact { "exactly" } else { "fewer than" };
        return Err(format!("{len} elements, the type takes {want} {n}"));
    }
    Ok(items)
}

struct OutBase<'a> {
    schema: &'a Schema,
    b: &'a Base,
    v: &'a Value,
}

impl Serialize for OutBase<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bad = |what: &str| ser::Error::custom(format!("expected {what}, got {}", self.v));
        match (self.b, self.v) {
            (Base::Scalar(sc), v) => scalar_out(*sc, v, s),
            (Base::Str(n), Value::Str(text)) => {
                if text.len() as u64 > *n {
                    return Err(ser::Error::custom(format!(
                        "a string of {} bytes, the type takes at most {n}",
                        text.len()
                    )));
                }
                s.serialize_str(text)
            }
            (Base::Str(_), _) => Err(bad("a string")),
            (Base::Bytes(n), Value::Bytes(b)) => {
                if b.len() as u64 > *n {
                    return Err(ser::Error::custom(format!(
                        "{} bytes, the type takes at most {n}",
                        b.len()
                    )));
                }
                s.serialize_bytes(b)
            }
            (Base::Bytes(_), _) => Err(bad("bytes")),
            (Base::Named(name), v) => {
                let t = def(self.schema, name).map_err(ser::Error::custom)?;
                OutDef {
                    schema: self.schema,
                    t,
                    v,
                }
                .serialize(s)
            }
        }
    }
}

fn scalar_out<S: Serializer>(sc: Scalar, v: &Value, s: S) -> Result<S::Ok, S::Error> {
    let int = |v: &Value| match v {
        Value::Int(i) => Ok(*i),
        _ => Err(ser::Error::custom(format!("expected an integer, got {v}"))),
    };
    fn fit<T: TryFrom<i128>, E: ser::Error>(i: i128) -> Result<T, E> {
        T::try_from(i).map_err(|_| E::custom(format!("{i} is out of range")))
    }
    match (sc, v) {
        (Scalar::Bool, Value::Bool(b)) => s.serialize_bool(*b),
        (Scalar::U8, v) => s.serialize_u8(fit(int(v)?)?),
        (Scalar::I8, v) => s.serialize_i8(fit(int(v)?)?),
        (Scalar::U16, v) => s.serialize_u16(fit(int(v)?)?),
        (Scalar::I16, v) => s.serialize_i16(fit(int(v)?)?),
        (Scalar::U32, v) => s.serialize_u32(fit(int(v)?)?),
        (Scalar::I32, v) => s.serialize_i32(fit(int(v)?)?),
        (Scalar::U64, v) => s.serialize_u64(fit(int(v)?)?),
        (Scalar::I64, v) => s.serialize_i64(fit(int(v)?)?),
        (Scalar::F32, Value::F32(x)) => s.serialize_f32(*x),
        (Scalar::F64, Value::F64(x)) => s.serialize_f64(*x),
        (Scalar::Time, _) => Err(ser::Error::custom(
            "Kin time has no ROS equivalent (use builtin_interfaces.Time)",
        )),
        (sc, v) => Err(ser::Error::custom(format!(
            "expected a {}, got {v}",
            sc.name()
        ))),
    }
}

/// Reads a value of type `ty` in `schema` from CDR.
#[derive(Debug, Clone, Copy)]
pub struct Seed<'a> {
    pub schema: &'a Schema,
    pub ty: &'a str,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        let t = def(self.schema, self.ty).map_err(de::Error::custom)?;
        SeedDef {
            schema: self.schema,
            t,
        }
        .deserialize(d)
    }
}

#[derive(Clone, Copy)]
struct SeedDef<'a> {
    schema: &'a Schema,
    t: &'a TypeDef,
}

impl<'de> DeserializeSeed<'de> for SeedDef<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        let n = self.t.fields().count();
        if n == 0 {
            u8::deserialize(d)?;
            return Ok(Value::Struct(Vec::new()));
        }
        d.deserialize_tuple(n, self)
    }
}

impl<'de> Visitor<'de> for SeedDef<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a {}", self.t.name)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        for (name, ty) in self.t.fields() {
            let v = a
                .next_element_seed(SeedTy {
                    schema: self.schema,
                    ty,
                })?
                .ok_or_else(|| de::Error::custom(format!("{}: ends early", self.t.name)))?;
            out.push((name.to_string(), v));
        }
        Ok(Value::Struct(out))
    }
}

#[derive(Clone, Copy)]
struct SeedTy<'a> {
    schema: &'a Schema,
    ty: &'a Ty,
}

impl<'de> DeserializeSeed<'de> for SeedTy<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        match self.ty {
            Ty::One(b) => SeedBase {
                schema: self.schema,
                b,
            }
            .deserialize(d),
            Ty::Array(_, n) => {
                let n = usize::try_from(*n).map_err(de::Error::custom)?;
                d.deserialize_tuple(n, self)
            }
            Ty::Seq(..) => d.deserialize_seq(self),
        }
    }
}

impl<'de> Visitor<'de> for SeedTy<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a {}", self.ty)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let (b, n, exact) = match self.ty {
            Ty::Array(b, n) => (b, *n, true),
            Ty::Seq(b, n) => (b, *n, false),
            Ty::One(_) => return Err(de::Error::custom("not a list type")),
        };
        // A sequence's count comes from the sender: check it before reading the elements.
        if let Some(len) = a.size_hint()
            && !exact
            && len as u64 >= n
        {
            return Err(de::Error::custom(format!(
                "{len} elements, the type takes fewer than {n}"
            )));
        }
        let mut items = Vec::new();
        let seed = SeedBase {
            schema: self.schema,
            b,
        };
        while let Some(v) = a.next_element_seed(seed)? {
            items.push(v);
            if !exact && items.len() as u64 >= n {
                return Err(de::Error::custom(format!(
                    "more elements than the type's {n}"
                )));
            }
        }
        if exact && items.len() as u64 != n {
            return Err(de::Error::custom(format!(
                "{} elements, the type has {n}",
                items.len()
            )));
        }
        Ok(Value::List(items))
    }
}

#[derive(Clone, Copy)]
struct SeedBase<'a> {
    schema: &'a Schema,
    b: &'a Base,
}

impl<'de> DeserializeSeed<'de> for SeedBase<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        let long = |len: usize, n: u64| {
            de::Error::custom(format!("{len} bytes, the type takes at most {n}"))
        };
        match self.b {
            Base::Scalar(sc) => scalar_in(*sc, d),
            Base::Str(n) => {
                let s = String::deserialize(d)?;
                if s.len() as u64 > *n {
                    return Err(long(s.len(), *n));
                }
                Ok(Value::Str(s))
            }
            Base::Bytes(n) => {
                let b = d.deserialize_byte_buf(ByteBuf)?;
                if b.len() as u64 > *n {
                    return Err(long(b.len(), *n));
                }
                Ok(Value::Bytes(b))
            }
            Base::Named(name) => {
                let t = def(self.schema, name).map_err(de::Error::custom)?;
                SeedDef {
                    schema: self.schema,
                    t,
                }
                .deserialize(d)
            }
        }
    }
}

fn scalar_in<'de, D: Deserializer<'de>>(sc: Scalar, d: D) -> Result<Value, D::Error> {
    Ok(match sc {
        Scalar::Bool => Value::Bool(bool::deserialize(d)?),
        Scalar::U8 => Value::Int(u8::deserialize(d)?.into()),
        Scalar::I8 => Value::Int(i8::deserialize(d)?.into()),
        Scalar::U16 => Value::Int(u16::deserialize(d)?.into()),
        Scalar::I16 => Value::Int(i16::deserialize(d)?.into()),
        Scalar::U32 => Value::Int(u32::deserialize(d)?.into()),
        Scalar::I32 => Value::Int(i32::deserialize(d)?.into()),
        Scalar::U64 => Value::Int(u64::deserialize(d)?.into()),
        Scalar::I64 => Value::Int(i64::deserialize(d)?.into()),
        Scalar::F32 => Value::F32(f32::deserialize(d)?),
        Scalar::F64 => Value::F64(f64::deserialize(d)?),
        Scalar::Time => {
            return Err(de::Error::custom(
                "Kin time has no ROS equivalent (use builtin_interfaces.Time)",
            ));
        }
    })
}

struct ByteBuf;

impl Visitor<'_> for ByteBuf {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(v)
    }
}

/// A value of a run-time type, as a ROS message for `ros2-client`'s services, which take
/// `Serialize + DeserializeOwned` types rather than a seed. Serializing uses the type the
/// value carries; deserializing uses the one set with [`expecting`] on this thread, which is
/// where `ros2-client` reads requests and replies.
#[derive(Debug, Clone)]
pub struct Dyn {
    pub schema: Arc<Schema>,
    pub ty: String,
    pub value: Value,
}

impl ros2_client::Message for Dyn {}

impl Serialize for Dyn {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Out {
            schema: &self.schema,
            ty: &self.ty,
            value: &self.value,
        }
        .serialize(s)
    }
}

/// Reads a [`Dyn`] of type `ty` in `schema`: for a subscription's `take_seed`.
#[derive(Debug, Clone)]
pub struct DynSeed {
    pub schema: Arc<Schema>,
    pub ty: String,
}

impl<'de> DeserializeSeed<'de> for DynSeed {
    type Value = Dyn;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Dyn, D::Error> {
        let value = Seed {
            schema: &self.schema,
            ty: &self.ty,
        }
        .deserialize(d)?;
        Ok(Dyn {
            schema: self.schema,
            ty: self.ty,
            value,
        })
    }
}

thread_local! {
    static EXPECT: RefCell<Option<(Arc<Schema>, String)>> = const { RefCell::new(None) };
}

/// Runs `f` with [`Dyn`]s deserialized on this thread as type `ty` of `schema`.
pub fn expecting<R>(schema: &Arc<Schema>, ty: &str, f: impl FnOnce() -> R) -> R {
    let old = EXPECT.with(|e| e.replace(Some((schema.clone(), ty.to_string()))));
    let r = f();
    EXPECT.with(|e| *e.borrow_mut() = old);
    r
}

impl<'de> Deserialize<'de> for Dyn {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Dyn, D::Error> {
        let Some((schema, ty)) = EXPECT.with(|e| e.borrow().clone()) else {
            return Err(de::Error::custom(
                "no type to read: deserialize within cdr::expecting",
            ));
        };
        let value = Seed {
            schema: &schema,
            ty: &ty,
        }
        .deserialize(d)?;
        Ok(Dyn { schema, ty, value })
    }
}

#[cfg(test)]
mod tests {
    use byteorder::LittleEndian as LE;
    use serde::{Deserialize, Serialize};

    use super::*;

    fn read(b: &[u8], seed: Seed<'_>) -> cdr_encoding::Result<(Value, usize)> {
        let mut d = cdr_encoding::CdrDeserializer::<LE>::new(b);
        let v = seed.deserialize(&mut d)?;
        Ok((v, d.bytes_consumed()))
    }

    const SCHEMA: &str = "type t.Inner
  a: u8
  s: string<16>

type t.Msg
  flag: bool
  x: i16
  y: f64
  name: string<32>
  data: bytes<8>
  arr: u16[3]
  seq: t.Inner[<4]
  z: u64
";

    // The same message, as generated ROS code would have it.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Inner {
        a: u8,
        s: String,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Msg {
        flag: bool,
        x: i16,
        y: f64,
        name: String,
        data: Vec<u8>,
        arr: [u16; 3],
        seq: Vec<Inner>,
        z: u64,
    }

    fn typed() -> Msg {
        Msg {
            flag: true,
            x: -3,
            y: 2.5,
            name: "kin".into(),
            data: vec![1, 2, 3],
            arr: [7, 8, 9],
            seq: vec![
                Inner {
                    a: 1,
                    s: "a".into(),
                },
                Inner {
                    a: 2,
                    s: "bc".into(),
                },
            ],
            z: u64::MAX,
        }
    }

    fn dynamic() -> Value {
        let inner = |a: i128, s: &str| {
            Value::Struct(vec![
                ("a".into(), Value::Int(a)),
                ("s".into(), Value::Str(s.into())),
            ])
        };
        Value::Struct(vec![
            ("flag".into(), Value::Bool(true)),
            ("x".into(), Value::Int(-3)),
            ("y".into(), Value::F64(2.5)),
            ("name".into(), Value::Str("kin".into())),
            ("data".into(), Value::Bytes(vec![1, 2, 3])),
            (
                "arr".into(),
                Value::List(vec![Value::Int(7), Value::Int(8), Value::Int(9)]),
            ),
            (
                "seq".into(),
                Value::List(vec![inner(1, "a"), inner(2, "bc")]),
            ),
            ("z".into(), Value::Int(u64::MAX.into())),
        ])
    }

    #[test]
    fn same_bytes_as_typed_code() {
        let schema = Schema::parse(SCHEMA).unwrap();
        let want = cdr_encoding::to_vec::<_, LE>(&typed()).unwrap();
        let v = dynamic();
        let out = Out {
            schema: &schema,
            ty: "t.Msg",
            value: &v,
        };
        assert_eq!(cdr_encoding::to_vec::<_, LE>(&out).unwrap(), want);
        let seed = Seed {
            schema: &schema,
            ty: "t.Msg",
        };
        let (back, used) = read(&want, seed).unwrap();
        assert_eq!(back, v);
        assert_eq!(used, want.len());
        // And the typed code reads what we write.
        let (m, _) = cdr_encoding::from_bytes::<Msg, LE>(&want).unwrap();
        assert_eq!(m, typed());
    }

    #[test]
    fn bounds_both_ways() {
        let schema = Schema::parse(SCHEMA).unwrap();
        let seed = Seed {
            schema: &schema,
            ty: "t.Msg",
        };
        // Too many sequence elements (the type takes fewer than 4).
        let mut m = typed();
        m.seq = (0..4)
            .map(|a| Inner {
                a,
                s: String::new(),
            })
            .collect();
        let b = cdr_encoding::to_vec::<_, LE>(&m).unwrap();
        assert!(read(&b, seed).is_err());
        // A string longer than 32 bytes, bytes longer than 8.
        let mut m = typed();
        m.name = "x".repeat(33);
        let b = cdr_encoding::to_vec::<_, LE>(&m).unwrap();
        assert!(read(&b, seed).is_err());
        let mut m = typed();
        m.data = vec![0; 9];
        let b = cdr_encoding::to_vec::<_, LE>(&m).unwrap();
        assert!(read(&b, seed).is_err());
        // A huge sequence count with no elements behind it fails without allocating them.
        let mut b = cdr_encoding::to_vec::<_, LE>(&typed()).unwrap();
        let at = b.len() - 8 - 4 - (4 + 1 + 3 + 4 + 2) - 4;
        b.truncate(at);
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read(&b, seed).is_err());
        // Writing checks too: an array of the wrong length, an integer out of range.
        let mut v = dynamic();
        let Value::Struct(f) = &mut v else { panic!() };
        f[5].1 = Value::List(vec![Value::Int(1)]);
        let out = Out {
            schema: &schema,
            ty: "t.Msg",
            value: &v,
        };
        assert!(cdr_encoding::to_vec::<_, LE>(&out).is_err());
        let mut v = dynamic();
        let Value::Struct(f) = &mut v else { panic!() };
        f[1].1 = Value::Int(40_000);
        let out = Out {
            schema: &schema,
            ty: "t.Msg",
            value: &v,
        };
        assert!(cdr_encoding::to_vec::<_, LE>(&out).is_err());
    }

    #[test]
    fn dyn_reads_with_the_expected_type() {
        let schema = Arc::new(Schema::parse(SCHEMA).unwrap());
        let b = cdr_encoding::to_vec::<_, LE>(&typed()).unwrap();
        assert!(cdr_encoding::from_bytes::<Dyn, LE>(&b).is_err());
        let (d, _) = expecting(&schema, "t.Msg", || {
            cdr_encoding::from_bytes::<Dyn, LE>(&b).unwrap()
        });
        assert_eq!(d.value, dynamic());
        assert_eq!(cdr_encoding::to_vec::<_, LE>(&d).unwrap(), b);
    }
}
