//! `kin types`: message type schemas for the graph (`docs/spec/graph.md` §3).
//!
//! ```text
//! kin types check <SCHEMA>...                   every type: its hash and largest encoding
//! kin types canonical <SCHEMA>... <TYPE>        the canonical form the hash is taken over
//! kin types bundle <SCHEMA>...                  the hash of all the types, for a site record's
//!                                               `types` line (docs/spec/graph.md §5)
//! kin types gen <SCHEMA>... [--out FILE]        Rust code for every type (kin_net::graph::codec)
//! kin types decode <SCHEMA>... <TYPE> <HEX>     a value, as text
//! kin types ros <PATH>... [--max-string N] [--max-sequence N]
//!                                               ROS 2 .msg files (or folders of them) as a schema
//! ```
//!
//! A `.msg` file's package is the folder above its `msg/` folder (`sensor_msgs/msg/Image.msg`),
//! or its own folder.

use std::path::{Path, PathBuf};

use kin_apps::types::ros::{self, Bounds, MsgFile};
use kin_apps::types::{Schema, hex, rust};

use crate::Result;

const USAGE: &str = "usage: kin types check <SCHEMA>... | canonical <SCHEMA>... <TYPE> | bundle <SCHEMA>... | gen <SCHEMA>... [--out FILE] | decode <SCHEMA>... <TYPE> <HEX> | ros <PATH>... [--max-string N] [--max-sequence N]";

fn load(paths: &[&str]) -> Result<Schema> {
    if paths.is_empty() {
        return Err(USAGE.into());
    }
    let mut texts = Vec::new();
    for p in paths {
        texts.push(std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?);
    }
    Schema::parse_all(texts.iter().map(String::as_str)).map_err(|e| {
        if paths.len() == 1 {
            format!("{}: {e}", paths[0])
        } else {
            format!("{e} (line numbers count from the start of each file)")
        }
    })
}

/// Splits off `--flag VALUE` pairs.
fn take_flag<'a>(rest: &mut Vec<&'a str>, flag: &str) -> Result<Option<&'a str>> {
    match rest.iter().position(|a| *a == flag) {
        None => Ok(None),
        Some(i) if i + 1 < rest.len() => {
            let v = rest[i + 1];
            rest.drain(i..=i + 1);
            Ok(Some(v))
        }
        Some(_) => Err(format!("{flag} needs a value")),
    }
}

pub fn run(rest: &[&str]) -> Result<()> {
    let Some((cmd, args)) = rest.split_first() else {
        return Err(USAGE.into());
    };
    let mut args = args.to_vec();
    match *cmd {
        "check" => {
            let s = load(&args)?;
            for name in s.types.keys() {
                let h = s.type_hash(name).unwrap_or_default();
                let max = s.max_len(name).unwrap_or(0);
                println!("{} {name} (at most {max} bytes)", hex(&h));
            }
            Ok(())
        }
        "canonical" => {
            let name = args.pop().ok_or(USAGE)?;
            let s = load(&args)?;
            let c = s.canonical(name).ok_or_else(|| format!("no type {name}"))?;
            print!("{c}");
            Ok(())
        }
        "bundle" => {
            println!("{}", hex(&load(&args)?.bundle_hash()));
            Ok(())
        }
        "gen" => {
            let out = take_flag(&mut args, "--out")?;
            let code = rust::generate(&load(&args)?);
            match out {
                Some(p) => std::fs::write(p, code).map_err(|e| format!("{p}: {e}")),
                None => {
                    print!("{code}");
                    Ok(())
                }
            }
        }
        "decode" => {
            let hx = args.pop().ok_or(USAGE)?;
            let name = args.pop().ok_or(USAGE)?;
            let s = load(&args)?;
            if !s.types.contains_key(name) {
                return Err(format!("no type {name}"));
            }
            let bytes = parse_hex(hx).ok_or("bad hex")?;
            let v = s.decode(name, &bytes).map_err(|e| format!("{name}: {e}"))?;
            println!("{v}");
            Ok(())
        }
        "ros" => {
            let mut b = Bounds::default();
            if let Some(v) = take_flag(&mut args, "--max-string")? {
                b.max_string = v.parse().map_err(|_| format!("bad --max-string {v:?}"))?;
            }
            if let Some(v) = take_flag(&mut args, "--max-sequence")? {
                b.max_sequence = v.parse().map_err(|_| format!("bad --max-sequence {v:?}"))?;
            }
            if args.is_empty() {
                return Err(USAGE.into());
            }
            let mut files = Vec::new();
            for a in &args {
                collect_msgs(Path::new(a), &mut files)?;
            }
            files.sort();
            let loaded: Vec<(String, String, String)> = files
                .iter()
                .map(|p| {
                    let text =
                        std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
                    let (pkg, name) = msg_names(p)
                        .ok_or_else(|| format!("{}: can't tell its package", p.display()))?;
                    Ok((pkg, name, text))
                })
                .collect::<Result<_>>()?;
            let msgs: Vec<MsgFile<'_>> = loaded
                .iter()
                .map(|(package, name, text)| MsgFile {
                    package,
                    name,
                    text,
                })
                .collect();
            let r = ros::import(&msgs, b).map_err(|e| e.to_string())?;
            for w in &r.warnings {
                eprintln!("kin: {w}");
            }
            print!("{}", r.text);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn collect_msgs(p: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if p.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(p)
            .map_err(|e| format!("{}: {e}", p.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for e in entries {
            if e.is_dir() || e.extension().is_some_and(|x| x == "msg") {
                collect_msgs(&e, out)?;
            }
        }
    } else {
        out.push(p.to_path_buf());
    }
    Ok(())
}

/// `.../sensor_msgs/msg/Image.msg` → (`sensor_msgs`, `Image`).
fn msg_names(p: &Path) -> Option<(String, String)> {
    let name = p.file_stem()?.to_str()?.to_string();
    let mut dir = p.parent()?;
    if dir.file_name()? == "msg" {
        dir = dir.parent()?;
    }
    Some((dir.file_name()?.to_str()?.to_string(), name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_from_path() {
        assert_eq!(
            msg_names(Path::new("/x/sensor_msgs/msg/Image.msg")),
            Some(("sensor_msgs".into(), "Image".into()))
        );
        assert_eq!(
            msg_names(Path::new("geometry_msgs/Point.msg")),
            Some(("geometry_msgs".into(), "Point".into()))
        );
        assert_eq!(parse_hex("0a0B"), Some(vec![10, 11]));
        assert_eq!(parse_hex("abc"), None);
    }
}
