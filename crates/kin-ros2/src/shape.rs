//! Whether a Kin type and a ROS type carry the same values, and converting values between them.
//!
//! The two match when their fields, in order, have the same types: the same scalars, strings
//! with strings, byte strings with byte strings or `u8` sequences, fixed arrays of the same
//! length, sequences with sequences, and named types that match in turn. Field names and
//! bounds may differ: a Kin node's `board.Temperature { celsius: f32 }` matches ROS's
//! `std_msgs/Float32 { data: float32 }`, and a value too long for the other side's bound fails
//! when it is sent.

use kin_apps::types::value::Value;
use kin_apps::types::{Base, Scalar, Schema, Ty, TypeDef};

/// One side of a conversion: a type in its schema.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    pub schema: &'a Schema,
    pub ty: &'a str,
}

impl<'a> Side<'a> {
    fn def(&self, name: &str) -> Result<&'a TypeDef, String> {
        self.schema
            .types
            .get(name)
            .ok_or_else(|| format!("no type {name}"))
    }
}

/// Checks that values of `a` and `b` convert both ways.
pub fn check(a: Side<'_>, b: Side<'_>) -> Result<(), String> {
    check_def(a, a.def(a.ty)?, b, b.def(b.ty)?, 0)
}

/// Types nest at most this deep (ROS messages are far shallower; this stops a cycle).
const MAX_DEPTH: usize = 32;

fn check_def(
    a: Side<'_>,
    at: &TypeDef,
    b: Side<'_>,
    bt: &TypeDef,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("types nest too deep".into());
    }
    let fa: Vec<_> = at.fields().collect();
    let fb: Vec<_> = bt.fields().collect();
    if fa.len() != fb.len() {
        return Err(format!(
            "{} has {} fields, {} has {}",
            at.name,
            fa.len(),
            bt.name,
            fb.len()
        ));
    }
    for ((na, ta), (nb, tb)) in fa.iter().zip(&fb) {
        check_ty(a, ta, b, tb, depth)
            .map_err(|e| format!("{}.{na} and {}.{nb}: {e}", at.name, bt.name))?;
    }
    Ok(())
}

/// A `bytes<N>` field, or a `u8` sequence: the same on the wire.
fn byte_seq(t: &Ty) -> bool {
    matches!(
        t,
        Ty::One(Base::Bytes(_)) | Ty::Seq(Base::Scalar(Scalar::U8), _)
    )
}

fn check_ty(a: Side<'_>, ta: &Ty, b: Side<'_>, tb: &Ty, depth: usize) -> Result<(), String> {
    if byte_seq(ta) && byte_seq(tb) {
        return Ok(());
    }
    match (ta, tb) {
        (Ty::One(x), Ty::One(y)) | (Ty::Seq(x, _), Ty::Seq(y, _)) => check_base(a, x, b, y, depth),
        (Ty::Array(x, n), Ty::Array(y, m)) if n == m => check_base(a, x, b, y, depth),
        _ => Err(format!("{ta} doesn't match {tb}")),
    }
}

fn check_base(a: Side<'_>, x: &Base, b: Side<'_>, y: &Base, depth: usize) -> Result<(), String> {
    match (x, y) {
        (Base::Scalar(s), Base::Scalar(t)) if s == t && *s != Scalar::Time => Ok(()),
        (Base::Str(_), Base::Str(_)) | (Base::Bytes(_), Base::Bytes(_)) => Ok(()),
        (Base::Named(n), Base::Named(m)) => check_def(a, a.def(n)?, b, b.def(m)?, depth + 1),
        _ => Err(format!("{x} doesn't match {y}")),
    }
}

/// `v`, a value of `from`, as a value of `to` (which [`check`] said matches): the same
/// values, with `to`'s field names.
pub fn convert(v: &Value, from: Side<'_>, to: Side<'_>) -> Result<Value, String> {
    conv_def(v, from.def(from.ty)?, to, to.def(to.ty)?, from)
}

fn conv_def(
    v: &Value,
    ft: &TypeDef,
    to: Side<'_>,
    tt: &TypeDef,
    from: Side<'_>,
) -> Result<Value, String> {
    let Value::Struct(fields) = v else {
        return Err(format!("{}: expected a struct value", ft.name));
    };
    let fa: Vec<_> = ft.fields().collect();
    let fb: Vec<_> = tt.fields().collect();
    if fields.len() != fa.len() || fa.len() != fb.len() {
        return Err(format!("{}: field count", ft.name));
    }
    let mut out = Vec::with_capacity(fields.len());
    for (((_, v), (_, ta)), (nb, tb)) in fields.iter().zip(&fa).zip(&fb) {
        out.push((nb.to_string(), conv_ty(v, ta, to, tb, from)?));
    }
    Ok(Value::Struct(out))
}

fn conv_ty(v: &Value, ta: &Ty, to: Side<'_>, tb: &Ty, from: Side<'_>) -> Result<Value, String> {
    if byte_seq(ta) && byte_seq(tb) {
        let bytes: Vec<u8> = match v {
            Value::Bytes(b) => b.clone(),
            Value::List(items) => items
                .iter()
                .map(|x| match x {
                    Value::Int(i) => u8::try_from(*i).map_err(|_| format!("{i} isn't a byte")),
                    _ => Err("expected bytes".into()),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err("expected bytes".into()),
        };
        return Ok(match tb {
            Ty::One(Base::Bytes(_)) => Value::Bytes(bytes),
            _ => Value::List(bytes.into_iter().map(|b| Value::Int(b.into())).collect()),
        });
    }
    match (ta, tb) {
        (Ty::One(x), Ty::One(y)) => conv_base(v, x, to, y, from),
        (Ty::Array(x, _), Ty::Array(y, _)) | (Ty::Seq(x, _), Ty::Seq(y, _)) => {
            let Value::List(items) = v else {
                return Err("expected a list".into());
            };
            items
                .iter()
                .map(|e| conv_base(e, x, to, y, from))
                .collect::<Result<_, _>>()
                .map(Value::List)
        }
        _ => Err(format!("{ta} doesn't match {tb}")),
    }
}

fn conv_base(v: &Value, x: &Base, to: Side<'_>, y: &Base, from: Side<'_>) -> Result<Value, String> {
    match (x, y) {
        (Base::Named(n), Base::Named(m)) => conv_def(v, from.def(n)?, to, to.def(m)?, from),
        _ => Ok(v.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(t: &str) -> Schema {
        Schema::parse(t).unwrap()
    }

    #[test]
    fn matches_by_shape() {
        let kin = schema(
            "type board.Reading\n  celsius: f32\n  raw: u8[<16]\n  at: board.Stamp\n\ntype board.Stamp\n  s: i32\n  ns: u32\n",
        );
        let ros = schema(
            "type m.Reading\n  data: f32\n  blob: bytes<64>\n  stamp: builtin_interfaces.Time\n\ntype builtin_interfaces.Time\n  sec: i32\n  nanosec: u32\n",
        );
        let k = Side {
            schema: &kin,
            ty: "board.Reading",
        };
        let r = Side {
            schema: &ros,
            ty: "m.Reading",
        };
        check(k, r).unwrap();
        check(r, k).unwrap();
        let v = Value::Struct(vec![
            ("celsius".into(), Value::F32(21.5)),
            (
                "raw".into(),
                Value::List(vec![Value::Int(1), Value::Int(2)]),
            ),
            (
                "at".into(),
                Value::Struct(vec![
                    ("s".into(), Value::Int(5)),
                    ("ns".into(), Value::Int(6)),
                ]),
            ),
        ]);
        let out = convert(&v, k, r).unwrap();
        assert_eq!(
            out,
            Value::Struct(vec![
                ("data".into(), Value::F32(21.5)),
                ("blob".into(), Value::Bytes(vec![1, 2])),
                (
                    "stamp".into(),
                    Value::Struct(vec![
                        ("sec".into(), Value::Int(5)),
                        ("nanosec".into(), Value::Int(6))
                    ])
                ),
            ])
        );
        assert_eq!(convert(&out, r, k).unwrap(), v);
    }

    #[test]
    fn mismatches() {
        let a = schema("type t.A\n  x: f32\n");
        let a = Side {
            schema: &a,
            ty: "t.A",
        };
        for other in [
            "type t.B\n  x: f64\n",
            "type t.B\n  x: f32\n  y: f32\n",
            "type t.B\n  x: f32[1]\n",
            "type t.B\n  x: string<4>\n",
        ] {
            let b = schema(other);
            let b = Side {
                schema: &b,
                ty: "t.B",
            };
            assert!(check(a, b).is_err(), "{other}");
        }
        let arr = |n: u32| schema(&format!("type t.C\n  x: u16[{n}]\n"));
        let (c2, c3) = (arr(2), arr(3));
        let c = |s| Side {
            schema: s,
            ty: "t.C",
        };
        assert!(check(c(&c2), c(&c3)).is_err());
        let t = schema("type t.T\n  at: time\n");
        let t = Side {
            schema: &t,
            ty: "t.T",
        };
        assert!(check(t, t).is_err());
    }
}
