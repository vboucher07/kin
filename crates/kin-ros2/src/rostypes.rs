//! ROS message, service and action definitions, read from directories at run time and imported as
//! Kin types (`docs/spec/graph.md` §3.4).
//!
//! A directory holds packages the way a ROS installation's `share` directory does:
//! `<dir>/<package>/msg/<Name>.msg` and `<dir>/<package>/srv/<Name>.srv`. A type's references
//! are followed, so only the types a bridge uses (and the ones they contain) are read. A
//! service's request and reply are the two sections of its `.srv` file, imported as
//! `<package>.<Name>Request` and `<package>.<Name>Response`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use kin_apps::types::Schema;
use kin_apps::types::ros::{self, Bounds, MsgFile};

/// A ROS type name, `pkg/msg/Name` or `pkg/srv/Name` (`pkg/Name` is taken as a message).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RosName {
    pub package: String,
    pub kind: Kind,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Msg,
    Srv,
    Action,
}

impl RosName {
    pub fn parse(s: &str) -> Result<RosName, String> {
        let parts: Vec<&str> = s.split('/').collect();
        let (package, kind, name) = match parts[..] {
            [p, "msg", n] => (p, Kind::Msg, n),
            [p, "srv", n] => (p, Kind::Srv, n),
            [p, "action", n] => (p, Kind::Action, n),
            [p, n] => (p, Kind::Msg, n),
            _ => {
                return Err(format!(
                    "{s}: expected package/msg/Name, package/srv/Name or package/action/Name"
                ));
            }
        };
        let ok =
            |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok(package) || !ok(name) {
            return Err(format!("{s}: not a ROS type name"));
        }
        Ok(RosName {
            package: package.into(),
            kind,
            name: name.into(),
        })
    }

    /// The Kin type of a message: `pkg.Name`.
    pub fn kin(&self) -> String {
        format!("{}.{}", self.package, self.name)
    }

    pub fn kin_action(&self) -> [String; 3] {
        ["Goal", "Result", "Feedback"].map(|suffix| format!("{}{suffix}", self.kin()))
    }

    /// The Kin types of a service's request and reply.
    pub fn kin_service(&self) -> (String, String) {
        (
            format!("{}.{}Request", self.package, self.name),
            format!("{}.{}Response", self.package, self.name),
        )
    }
}

impl fmt::Display for RosName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let k = match self.kind {
            Kind::Msg => "msg",
            Kind::Srv => "srv",
            Kind::Action => "action",
        };
        write!(f, "{}/{k}/{}", self.package, self.name)
    }
}

/// Types ROS provides without a file of the package's own, which the importer defines.
const BUILTIN: [(&str, &str); 3] = [
    ("builtin_interfaces", "Time"),
    ("builtin_interfaces", "Duration"),
    ("std_msgs", "Header"),
];

/// Where to find definitions, and the bounds for unbounded strings and sequences.
#[derive(Debug, Clone, Default)]
pub struct RosTypes {
    pub dirs: Vec<PathBuf>,
    pub bounds: Bounds,
}

impl RosTypes {
    /// Imports `names` and every type they refer to into one schema.
    pub fn import(&self, names: &[RosName]) -> Result<Arc<Schema>, String> {
        // (package, file name) → text, for each message, service or action section.
        let mut files: BTreeMap<(String, String), String> = BTreeMap::new();
        let mut todo: VecDeque<RosName> = names.iter().cloned().collect();
        while let Some(n) = todo.pop_front() {
            if n.kind == Kind::Msg && BUILTIN.contains(&(n.package.as_str(), n.name.as_str())) {
                continue;
            }
            let sections: Vec<(String, String)> = match n.kind {
                Kind::Msg => {
                    if files.contains_key(&(n.package.clone(), n.name.clone())) {
                        continue;
                    }
                    vec![(n.name.clone(), self.read(&n, "msg")?)]
                }
                Kind::Action => {
                    let text = self.read(&n, "action")?;
                    let (goal, rest) =
                        split_section(&text).ok_or_else(|| format!("{n}: missing result"))?;
                    let (result, feedback) =
                        split_section(rest).ok_or_else(|| format!("{n}: missing feedback"))?;
                    if split_section(feedback).is_some() {
                        return Err(format!("{n}: extra section"));
                    }
                    ["Goal", "Result", "Feedback"]
                        .into_iter()
                        .zip([goal, result, feedback])
                        .map(|(suffix, body)| (format!("{}{suffix}", n.name), body.to_owned()))
                        .collect()
                }
                Kind::Srv => {
                    let text = self.read(&n, "srv")?;
                    let (req, resp) = split_section(&text)
                        .ok_or_else(|| format!("{n}: no `---` between request and reply"))?;
                    vec![
                        (format!("{}Request", n.name), req.to_string()),
                        (format!("{}Response", n.name), resp.to_string()),
                    ]
                }
            };
            for (name, text) in sections {
                for r in references(&n.package, &text) {
                    todo.push_back(r);
                }
                files.insert((n.package.clone(), name), text);
            }
        }
        let list: Vec<MsgFile<'_>> = files
            .iter()
            .map(|((package, name), text)| MsgFile {
                package,
                name,
                text,
            })
            .collect();
        let imported = ros::import(&list, self.bounds).map_err(|e| e.to_string())?;
        Ok(Arc::new(imported.schema))
    }

    fn read(&self, n: &RosName, ext: &str) -> Result<String, String> {
        for d in &self.dirs {
            let p = d
                .join(&n.package)
                .join(ext)
                .join(format!("{}.{ext}", n.name));
            if let Ok(t) = std::fs::read_to_string(&p) {
                return Ok(t);
            }
        }
        Err(format!(
            "{n}: no {}/{ext}/{}.{ext} in {}",
            n.package,
            n.name,
            self.dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// Split a service or action definition at its first separator.
fn split_section(text: &str) -> Option<(&str, &str)> {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.split('#').next().unwrap_or("").trim() == "---" {
            return Some((&text[..at], &text[at + line.len()..]));
        }
        at += line.len();
    }
    None
}

/// The message types a definition's fields refer to.
fn references(package: &str, text: &str) -> Vec<RosName> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some(ty) = line.split_whitespace().next() else {
            continue;
        };
        // Constants (`int32 X=1`) are of scalar types; fields may have defaults after the name.
        let base = ty.split('[').next().unwrap_or(ty);
        let base = base.split("<=").next().unwrap_or(base);
        if is_primitive(base) {
            continue;
        }
        let (p, n) = match base.split_once('/') {
            Some((p, n)) => (p, n.rsplit('/').next().unwrap_or(n)),
            None if base == "Header" => ("std_msgs", "Header"),
            None => (package, base),
        };
        out.push(RosName {
            package: p.into(),
            kind: Kind::Msg,
            name: n.into(),
        });
    }
    out
}

fn is_primitive(t: &str) -> bool {
    matches!(
        t,
        "bool"
            | "byte"
            | "char"
            | "int8"
            | "uint8"
            | "int16"
            | "uint16"
            | "int32"
            | "uint32"
            | "int64"
            | "uint64"
            | "float32"
            | "float64"
            | "string"
            | "wstring"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ros")
    }

    #[test]
    fn names() {
        let n = RosName::parse("std_msgs/msg/String").unwrap();
        assert_eq!(n.kin(), "std_msgs.String");
        assert_eq!(RosName::parse("std_msgs/String").unwrap(), n);
        let s = RosName::parse("example_interfaces/srv/AddTwoInts").unwrap();
        assert_eq!(
            s.kin_service(),
            (
                "example_interfaces.AddTwoIntsRequest".into(),
                "example_interfaces.AddTwoIntsResponse".into()
            )
        );
        assert!(RosName::parse("a/b/c/d").is_err());
        assert_eq!(RosName::parse("a/action/B").unwrap().kind, Kind::Action);
    }

    #[test]
    fn follows_references() {
        let t = RosTypes {
            dirs: vec![dir()],
            bounds: Bounds::default(),
        };
        let s = t
            .import(&[
                RosName::parse("geometry_msgs/msg/PoseStamped").unwrap(),
                RosName::parse("example_interfaces/srv/AddTwoInts").unwrap(),
            ])
            .unwrap();
        for ty in [
            "geometry_msgs.PoseStamped",
            "geometry_msgs.Pose",
            "geometry_msgs.Point",
            "geometry_msgs.Quaternion",
            "std_msgs.Header",
            "builtin_interfaces.Time",
            "example_interfaces.AddTwoIntsRequest",
            "example_interfaces.AddTwoIntsResponse",
        ] {
            assert!(s.types.contains_key(ty), "{ty}");
        }
        let missing = t.import(&[RosName::parse("std_msgs/msg/Nope").unwrap()]);
        assert!(missing.unwrap_err().contains("std_msgs/msg/Nope"));
    }
}
