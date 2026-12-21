//! Import of ROS 2 `.msg` files as Kin schemas (`docs/spec/graph.md` §3.4).
//!
//! Each ROS type maps to one Kin type with the same fields in the same order, so a bridge can
//! convert values field by field:
//!
//! | ROS | Kin |
//! |---|---|
//! | `bool`, `byte`, `char`, `int8` … `uint64`, `float32`, `float64` | `bool`, `u8`, `u8`, `i8` … `u64`, `f32`, `f64` |
//! | `string`, `string<=N` | `string<max_string>`, `string<N>` |
//! | `T[N]`, `T[<=N]`, `T[]` | `T[N]`, `T[<N]`, `T[<max_sequence]` |
//! | `uint8[…]`, `byte[…]` sequences | `bytes<…>` (the same encoding, read in place) |
//! | `pkg/Type`, `Type`, `Header` | `pkg.Type`, `<this package>.Type`, `std_msgs.Header` |
//!
//! The bounds chosen for unbounded strings and sequences are part of the type hash. Default
//! values are ignored; constants of integer and `bool` types are kept, others (float, string)
//! are dropped with a warning. `wstring` is refused.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{Schema, SchemaError};

/// Bounds for ROS's unbounded strings and sequences.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// Byte limit for an unbounded ROS string.
    pub max_string: u64,
    /// Element limit for an unbounded ROS sequence.
    pub max_sequence: u64,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            max_string: 256,
            max_sequence: 1024,
        }
    }
}

/// One `.msg` file: its package (`sensor_msgs`), type name (`Image`) and text.
#[derive(Debug, Clone)]
pub struct MsgFile<'a> {
    /// ROS package containing the message.
    pub package: &'a str,
    /// Message name within the package.
    pub name: &'a str,
    /// Contents of the ROS message definition.
    pub text: &'a str,
}

/// The result of an import.
#[derive(Debug, Clone)]
pub struct Imported {
    /// The Kin schema text.
    pub text: String,
    /// Kin schema produced by the import.
    pub schema: Schema,
    /// Conversions that need the caller’s attention.
    pub warnings: Vec<String>,
}

/// ROS's own types that messages use without a `.msg` file of the user's.
const BUILTINS: [(&str, &str); 3] = [
    ("builtin_interfaces.Time", "  sec: i32\n  nanosec: u32\n"),
    (
        "builtin_interfaces.Duration",
        "  sec: i32\n  nanosec: u32\n",
    ),
    (
        "std_msgs.Header",
        "  stamp: builtin_interfaces.Time\n  frame_id: string<{S}>\n",
    ),
];

fn scalar(t: &str) -> Option<&'static str> {
    Some(match t {
        "bool" => "bool",
        "byte" | "char" | "uint8" => "u8",
        "int8" => "i8",
        "int16" => "i16",
        "uint16" => "u16",
        "int32" => "i32",
        "uint32" => "u32",
        "int64" => "i64",
        "uint64" => "u64",
        "float32" => "f32",
        "float64" => "f64",
        _ => return None,
    })
}

/// Imports `files` into one schema.
pub fn import(files: &[MsgFile<'_>], bounds: Bounds) -> Result<Imported, SchemaError> {
    let mut text = String::new();
    let mut warnings = Vec::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    let defined: BTreeSet<String> = files
        .iter()
        .map(|f| format!("{}.{}", f.package, f.name))
        .collect();
    for f in files {
        let e = |line: usize, msg: String| SchemaError {
            line,
            msg: format!("{}/{}: {msg}", f.package, f.name),
        };
        let _ = writeln!(text, "type {}.{}", f.package, f.name);
        for (i, raw) in f.text.lines().enumerate() {
            let line = i + 1;
            let l = raw.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            // `TYPE NAME=VALUE` is a constant; `TYPE NAME [DEFAULT]` a field.
            let (ty, rest) = l
                .split_once(char::is_whitespace)
                .ok_or_else(|| e(line, format!("expected `type name`: {l:?}")))?;
            let rest = rest.trim();
            if let Some((name, value)) = rest.split_once('=')
                && !name.contains(char::is_whitespace)
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                let (name, value) = (name.trim(), value.trim());
                match scalar(ty) {
                    Some(k) if !k.starts_with('f') => {
                        let v = if k == "bool" {
                            match value.to_ascii_lowercase().as_str() {
                                "true" | "1" => "true",
                                "false" | "0" => "false",
                                _ => return Err(e(line, format!("bad bool {value:?}"))),
                            }
                            .to_string()
                        } else {
                            value.to_string()
                        };
                        let _ = writeln!(text, "  const {name}: {k} = {v}");
                    }
                    _ => warnings.push(format!(
                        "{}/{}: constant {name} of type {ty} dropped",
                        f.package, f.name
                    )),
                }
                continue;
            }
            let name = rest.split_whitespace().next().unwrap_or("");
            let kin = convert(ty, f.package, bounds, &mut used).map_err(|m| e(line, m))?;
            let _ = writeln!(text, "  {name}: {kin}");
        }
        text.push('\n');
    }
    for (n, body) in BUILTINS {
        if used.contains(n) && !defined.contains(n) {
            let _ = writeln!(
                text,
                "type {n}\n{}",
                body.replace("{S}", &bounds.max_string.to_string())
            );
        }
    }
    // A built-in may use another (Header uses Time).
    if text.contains("builtin_interfaces.Time\n")
        && !text.contains("type builtin_interfaces.Time\n")
    {
        let (n, body) = BUILTINS[0];
        let _ = writeln!(text, "type {n}\n{body}");
    }
    let schema = Schema::parse(&text)?;
    Ok(Imported {
        text,
        schema,
        warnings,
    })
}

/// A ROS field type as a Kin type.
fn convert(
    ty: &str,
    package: &str,
    b: Bounds,
    used: &mut BTreeSet<String>,
) -> Result<String, String> {
    let (base, suffix) = match ty.find('[') {
        Some(i) => (&ty[..i], Some(&ty[i..])),
        None => (ty, None),
    };
    let bytes_ok = matches!(base, "uint8" | "byte");
    let kin_base = if let Some(s) = scalar(base) {
        s.to_string()
    } else if base == "string" {
        format!("string<{}>", b.max_string)
    } else if let Some(n) = base.strip_prefix("string<=") {
        format!("string<{n}>")
    } else if base.starts_with("wstring") {
        return Err("wstring isn't supported".into());
    } else if base == "time" || base == "duration" {
        let n = if base == "time" { "Time" } else { "Duration" };
        let n = format!("builtin_interfaces.{n}");
        used.insert(n.clone());
        n
    } else {
        let n = match base.split_once('/') {
            Some((p, t)) => format!("{p}.{t}"),
            None if base == "Header" => "std_msgs.Header".into(),
            None => format!("{package}.{base}"),
        };
        used.insert(n.clone());
        n
    };
    Ok(match suffix {
        None => kin_base,
        Some("[]") if bytes_ok => format!("bytes<{}>", b.max_sequence),
        Some("[]") => format!("{kin_base}[<{}]", b.max_sequence),
        Some(s) => {
            let inner = s
                .strip_prefix('[')
                .and_then(|x| x.strip_suffix(']'))
                .ok_or_else(|| format!("bad array {s:?}"))?;
            match inner.strip_prefix("<=") {
                Some(n) if bytes_ok => format!("bytes<{n}>"),
                Some(n) => format!("{kin_base}[<{n}]"),
                None => format!("{kin_base}[{inner}]"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_common_messages() {
        let image = "\
# An image.
std_msgs/Header header
uint32 height
uint32 width
string encoding
uint8 is_bigendian
uint32 step
uint8[] data
";
        let status = "\
int8 STATUS_NO_FIX=-1
int8 STATUS_FIX=0
float64 SCALE=0.5
int8 status
uint16 service
string<=8 tag
float32[3] v
geometry_msgs/Point[<=4] pts
";
        let point = "float64 x\nfloat64 y\nfloat64 z 0.0\n";
        let r = import(
            &[
                MsgFile {
                    package: "sensor_msgs",
                    name: "Image",
                    text: image,
                },
                MsgFile {
                    package: "sensor_msgs",
                    name: "NavSatStatus",
                    text: status,
                },
                MsgFile {
                    package: "geometry_msgs",
                    name: "Point",
                    text: point,
                },
            ],
            Bounds::default(),
        )
        .unwrap();
        let c = r.schema.canonical("sensor_msgs.Image").unwrap();
        assert!(
            c.starts_with(
                "type sensor_msgs.Image\n  header: std_msgs.Header\n  height: u32\n  width: u32\n  \
             encoding: string<256>\n  is_bigendian: u8\n  step: u32\n  data: bytes<1024>\n\
             type std_msgs.Header\n  stamp: builtin_interfaces.Time\n  frame_id: string<256>\n\
             type builtin_interfaces.Time\n"
            ),
            "{c}"
        );
        let c = r.schema.canonical("sensor_msgs.NavSatStatus").unwrap();
        assert!(c.contains("const STATUS_NO_FIX: i8 = -1\n"));
        assert!(c.contains("tag: string<8>\n  v: f32[3]\n  pts: geometry_msgs.Point[<4]\n"));
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(
            import(
                &[MsgFile {
                    package: "a",
                    name: "B",
                    text: "wstring w\n"
                }],
                Bounds::default()
            )
            .is_err()
        );
    }
}
