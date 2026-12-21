//! The bridge's configuration file.
//!
//! ```text
//! # Where the ROS definitions are: directories of <package>/msg/*.msg and <package>/srv/*.srv.
//! ros-types /opt/ros/jazzy/share
//! # Optional: ROS_DOMAIN_ID (default: the environment's, else 0), the ROS node's name
//! # (default kin_bridge), the service mapping
//! # (enhanced, the default for current ROS 2 releases; basic; cyclone), and the bounds
//! # for ROS's unbounded strings and sequences (§3.4).
//! ros-domain 0
//! ros-node kin_bridge
//! ros-service-mapping enhanced
//! ros-bounds string=256 sequence=1024
//!
//! # A ROS topic, published by the bridge's graph node as a Kin topic.
//! topic to-kin /chatter std_msgs/msg/String [name=chatter] [latest] [deadline=MS] [lifespan=MS] [history=N]
//! # A Kin node's topic, published on ROS.
//! topic to-ros <node address>/board/temperature /board/temperature std_msgs/msg/Float32 [latest] [deadline=MS] [lifespan=MS]
//! # A ROS service, served by the bridge's graph node as a Kin service.
//! service to-kin /add_two_ints example_interfaces/srv/AddTwoInts [name=add]
//! # A Kin node's service, served on ROS.
//! service to-ros <node address>/kin/time /board/time my_msgs/srv/Time
//! action to-kin /fibonacci example_interfaces/action/Fibonacci
//! action to-ros <node address>/arm/move /move my_msgs/action/Move
//! ```
//!
//! `to-kin` makes something on ROS available on Kin; `to-ros` the other way. `latest` maps
//! to ROS's best effort with depth 1 and Kin's "latest only"; without it a `to-kin` topic is
//! reliable (every value), and a `to-ros` topic takes the delivery the Kin node offers. A Kin name
//! defaults to the ROS name without its leading `/`; one that isn't a valid Kin name
//! (capital letters, say) needs `name=`.

use std::path::PathBuf;
use std::time::Duration;

use kin_apps::types::ros::Bounds;
use kin_net::graph::catalog::valid_name;
use kin_net::identity::Address;
use ros2_client::ServiceMapping;

use crate::rostypes::{Kind, RosName};

#[derive(Debug)]
pub struct Config {
    pub ros_types: Vec<PathBuf>,
    pub domain: Option<u16>,
    /// The ROS node's name.
    pub node: String,
    pub mapping: ServiceMapping,
    pub bounds: Bounds,
    pub topics: Vec<TopicCfg>,
    pub services: Vec<ServiceCfg>,
    pub actions: Vec<ServiceCfg>,
}

/// Which way a topic's values, or a service's calls, cross.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dir {
    /// From ROS: the bridge's graph node offers it under `name`.
    ToKin { name: String },
    /// From the Kin node `node`'s topic or service `name`.
    ToRos { node: Address, name: String },
}

#[derive(Debug, Clone)]
pub struct TopicCfg {
    pub dir: Dir,
    /// The ROS topic, e.g. `/chatter`.
    pub ros: String,
    pub ty: RosName,
    /// Latest value only (ROS: best effort, depth 1), else every value (reliable).
    pub latest: bool,
    pub deadline: Option<Duration>,
    pub lifespan: Option<Duration>,
    /// Values kept for late subscribers (`to-kin` only).
    pub history: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct ServiceCfg {
    pub dir: Dir,
    pub ros: String,
    pub ty: RosName,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut c = Config {
            ros_types: Vec::new(),
            domain: None,
            node: "kin_bridge".into(),
            mapping: ServiceMapping::Enhanced,
            bounds: Bounds::default(),
            topics: Vec::new(),
            services: Vec::new(),
            actions: Vec::new(),
        };
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let words: Vec<&str> = line.split_whitespace().collect();
            c.line(&words).map_err(|e| format!("line {}: {e}", i + 1))?;
        }
        if c.ros_types.is_empty()
            && !(c.topics.is_empty() && c.services.is_empty() && c.actions.is_empty())
        {
            return Err("no ros-types directory".into());
        }
        Ok(c)
    }

    fn line(&mut self, w: &[&str]) -> Result<(), String> {
        match w {
            ["ros-types", dirs @ ..] if !dirs.is_empty() => {
                self.ros_types.extend(dirs.iter().map(PathBuf::from));
            }
            ["ros-domain", d] => {
                let d: u16 = d.parse().map_err(|_| format!("bad domain {d}"))?;
                if d > 232 {
                    return Err(format!("domain {d}: ROS domains are 0 to 232"));
                }
                self.domain = Some(d);
            }
            ["ros-node", n] => {
                let ok = n.starts_with(|c: char| c.is_ascii_alphabetic())
                    && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !ok {
                    return Err(format!("{n}: not a ROS node name"));
                }
                self.node = n.to_string();
            }
            ["ros-service-mapping", m] => {
                self.mapping = match *m {
                    "enhanced" => ServiceMapping::Enhanced,
                    "basic" => ServiceMapping::Basic,
                    "cyclone" => ServiceMapping::Cyclone,
                    _ => return Err(format!("{m}: enhanced, basic or cyclone")),
                };
            }
            ["ros-bounds", opts @ ..] => {
                let o = Opts::parse(opts, &["string", "sequence"], &[])?;
                if let Some(n) = o.num("string")? {
                    self.bounds.max_string = n;
                }
                if let Some(n) = o.num("sequence")? {
                    self.bounds.max_sequence = n;
                }
            }
            ["topic", "to-kin", ros, ty, opts @ ..] => {
                let o = Opts::parse(
                    opts,
                    &["name", "deadline", "lifespan", "history"],
                    &["latest"],
                )?;
                let t = self.topic(ros, ty, &o)?;
                let name = kin_name(ros, o.get("name"))?;
                self.topics.push(TopicCfg {
                    dir: Dir::ToKin { name },
                    history: o
                        .num("history")?
                        .map(|n| u16::try_from(n).map_err(|_| "history too large"))
                        .transpose()?,
                    ..t
                });
            }
            ["topic", "to-ros", kin, ros, ty, opts @ ..] => {
                let o = Opts::parse(opts, &["deadline", "lifespan"], &["latest"])?;
                let t = self.topic(ros, ty, &o)?;
                let (node, name) = node_name(kin)?;
                self.topics.push(TopicCfg {
                    dir: Dir::ToRos { node, name },
                    ..t
                });
            }
            [
                kind @ ("action" | "service"),
                dir @ ("to-kin" | "to-ros"),
                rest @ ..,
            ] => {
                let (dir, ros, ty, opts) = match (*dir, rest) {
                    ("to-kin", [ros, ty, opts @ ..]) => {
                        let o = Opts::parse(opts, &["name"], &[])?;
                        let name = kin_name(ros, o.get("name"))?;
                        (Dir::ToKin { name }, *ros, *ty, opts)
                    }
                    ("to-ros", [kin, ros, ty, opts @ ..]) => {
                        let (node, name) = node_name(kin)?;
                        (Dir::ToRos { node, name }, *ros, *ty, opts)
                    }
                    _ => {
                        return Err(format!(
                            "{kind} to-kin ROS TYPE | {kind} to-ros NODE/NAME ROS TYPE"
                        ));
                    }
                };
                if matches!(dir, Dir::ToRos { .. }) {
                    Opts::parse(opts, &[], &[])?;
                }
                let ty = RosName::parse(ty)?;
                let entries = match (*kind, ty.kind) {
                    ("action", Kind::Action) => &mut self.actions,
                    ("service", Kind::Srv) => &mut self.services,
                    _ => return Err(format!("{ty}: expected a {kind} type")),
                };
                entries.push(ServiceCfg {
                    dir,
                    ros: ros_name(ros)?,
                    ty,
                });
            }
            _ => return Err(format!("unknown line: {}", w.join(" "))),
        }
        Ok(())
    }

    fn topic(&self, ros: &str, ty: &str, o: &Opts<'_>) -> Result<TopicCfg, String> {
        let ty = RosName::parse(ty)?;
        if ty.kind != Kind::Msg {
            return Err(format!("{ty}: a topic type is package/msg/Name"));
        }
        Ok(TopicCfg {
            dir: Dir::ToKin {
                name: String::new(),
            },
            ros: ros_name(ros)?,
            ty,
            latest: o.has("latest"),
            deadline: o.num("deadline")?.map(Duration::from_millis),
            lifespan: o.num("lifespan")?.map(Duration::from_millis),
            history: None,
        })
    }
}

/// `key=value` options and bare flags.
struct Opts<'a> {
    kv: Vec<(&'a str, &'a str)>,
    flags: Vec<&'a str>,
}

impl<'a> Opts<'a> {
    fn parse(words: &[&'a str], keys: &[&str], flags: &[&str]) -> Result<Opts<'a>, String> {
        let mut o = Opts {
            kv: Vec::new(),
            flags: Vec::new(),
        };
        for w in words {
            match w.split_once('=') {
                Some((k, v)) if keys.contains(&k) => o.kv.push((k, v)),
                None if flags.contains(w) => o.flags.push(w),
                _ => return Err(format!("unknown option {w}")),
            }
        }
        Ok(o)
    }

    fn get(&self, k: &str) -> Option<&'a str> {
        self.kv.iter().rev().find(|(x, _)| *x == k).map(|(_, v)| *v)
    }

    fn num(&self, k: &str) -> Result<Option<u64>, String> {
        self.get(k)
            .map(|v| v.parse().map_err(|_| format!("{k}={v}: not a number")))
            .transpose()
    }

    fn has(&self, f: &str) -> bool {
        self.flags.contains(&f)
    }
}

/// A ROS topic or service name: absolute, `/` separated.
fn ros_name(s: &str) -> Result<String, String> {
    let ok = s.starts_with('/')
        && s.len() > 1
        && s[1..].split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with(|c: char| c.is_ascii_digit())
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if ok {
        Ok(s.to_string())
    } else {
        Err(format!(
            "{s}: expected an absolute ROS name such as /chatter"
        ))
    }
}

/// The Kin name for ROS name `ros`: `name=` if given, else `ros` without its leading `/`.
fn kin_name(ros: &str, given: Option<&str>) -> Result<String, String> {
    let n = given.unwrap_or(ros.trim_start_matches('/'));
    if valid_name(n) {
        Ok(n.to_string())
    } else {
        Err(format!(
            "{n} isn't a valid Kin name (lowercase segments starting with a letter): give name="
        ))
    }
}

/// `ADDRESS/NAME`: a Kin node and a name in its catalog.
fn node_name(s: &str) -> Result<(Address, String), String> {
    let (a, n) = s
        .split_once('/')
        .ok_or_else(|| format!("{s}: expected NODE/NAME"))?;
    let node = Address::from_hex(a).ok_or_else(|| format!("{a}: not a node address"))?;
    if !valid_name(n) {
        return Err(format!("{n}: not a Kin name"));
    }
    Ok((node, n.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "467e44ab596f2bbccd9e33b6e8809aeb";

    #[test]
    fn parses() {
        let c = Config::parse(&format!(
            "# a bridge\nros-types /opt/ros/jazzy/share ./msgs\nros-domain 7\nros-bounds string=64\n\
             topic to-kin /chatter std_msgs/msg/String latest history=4\n\
             topic to-ros {NODE}/board/temperature /board/temperature std_msgs/Float32 deadline=100\n\
             service to-kin /add_two_ints example_interfaces/srv/AddTwoInts name=add\n\
             service to-ros {NODE}/kin/time /board/time my_msgs/srv/Time\n"
        ))
        .unwrap();
        assert_eq!(c.ros_types.len(), 2);
        assert_eq!(c.domain, Some(7));
        assert_eq!(c.bounds.max_string, 64);
        assert_eq!(c.bounds.max_sequence, 1024);
        let t = &c.topics[0];
        assert_eq!(
            t.dir,
            Dir::ToKin {
                name: "chatter".into()
            }
        );
        assert!(t.latest);
        assert_eq!(t.history, Some(4));
        let t = &c.topics[1];
        assert!(matches!(&t.dir, Dir::ToRos { name, .. } if name == "board/temperature"));
        assert_eq!(t.deadline, Some(Duration::from_millis(100)));
        assert_eq!(t.ty.to_string(), "std_msgs/msg/Float32");
        assert_eq!(c.services[0].dir, Dir::ToKin { name: "add".into() });
        assert!(matches!(&c.services[1].dir, Dir::ToRos { name, .. } if name == "kin/time"));
    }

    #[test]
    fn refuses() {
        for bad in [
            "topic to-kin /chatter std_msgs/msg/String\n", // no ros-types
            "ros-types d\ntopic to-kin chatter std_msgs/msg/String\n",
            "ros-types d\ntopic to-kin /Chatter std_msgs/msg/String\n",
            "ros-types d\ntopic to-kin /chatter std_msgs/srv/String\n",
            "ros-types d\ntopic to-kin /chatter std_msgs/msg/String reliable\n",
            "ros-types d\nservice to-kin /add example_interfaces/msg/AddTwoInts\n",
            "ros-types d\ntopic to-ros nope/x /x std_msgs/msg/String\n",
            "ros-domain 300\n",
            "ros-types d\naction to-kin /bad demo/srv/Count\n",
            "ros-types d\nservice to-kin /bad demo/action/Count\n",
            "bridge everything\n",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        // A capitalised ROS name with name= is fine.
        Config::parse("ros-types d\ntopic to-kin /Chatter std_msgs/msg/String name=chatter\n")
            .unwrap();
    }
}
