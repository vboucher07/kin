//! The graph from the command line (`docs/spec/graph.md` §13).
//!
//! ```text
//! kin graph [NODE] [--site FILE|SITE-ID] [--duration SECS]
//!                                     graph nodes and their topics, services and actions
//! kin topic echo NODE/TOPIC [--limit N] [--latest] [--history N] [--hex]
//!                 [--watch [--open] [--allow-file PATH]]
//!                                     (--watch: the latest values as a kin.web live page)
//! kin topic hz NODE/TOPIC [--limit N]          rate, once a second
//! kin topic bw NODE/TOPIC [--limit N]          bandwidth, once a second
//! kin topic pub TOPIC TYPE VALUE [--rate HZ] [--limit N] [--latest] [--history N]
//!                                     publishes VALUE (text) as this node's topic TOPIC
//! kin call NODE/SERVICE REQUEST
//! kin action send NODE/ACTION GOAL [--cancel-after SECS]
//! kin bag record NODE/PATTERN... --out FILE [--duration SECS] [--limit N]
//! kin bag play FILE [--speed X] [--loop] [--restamp] [--delay SECS] [--node NODE]
//! kin bag info FILE
//! ```
//!
//! Every command also takes `--types FILE` (repeatable): schemas for types the nodes' catalogs
//! don't carry, and the schema for `topic pub`. Values print in the text form of
//! [`kin_apps::types::value::Value`], and `topic pub`, `call` and `action send` read it.
//!
//! A bag file is `KINBAG1\n`, then records `kind u8 | len u32 LE | body`: kind 1 is a catalog
//! (`node[16] | catalog`), kind 2 a value (`node[16] | topic_id u64 | seq u64 | stamp i64 |
//! data`, little-endian). A truncated last record (a recording stopped hard) is ignored.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::types::{Schema, hex};
use kin_net::graph::catalog::{self, Catalog, CatalogWriter, Delivery, Entry, Reliability, Topic};
use kin_net::identity::Address;
use kin_std::endpoint::Endpoint;
use kin_std::graph::{
    ActionOutcome, CallError, CatalogCache, GraphClient, GraphNode, action_feedback,
};

use crate::{Opts, Result};

const T: Duration = Duration::from_secs(10);

const USAGE: &str = "usage: kin graph [NODE] [--site FILE|SITE-ID] | kin topic echo|hz|bw NODE/TOPIC | \
kin topic pub TOPIC TYPE VALUE | kin call NODE/SERVICE REQUEST | kin action send NODE/ACTION GOAL | \
kin bag record NODE/PATTERN... --out FILE | kin bag play FILE | kin bag info FILE (all take --types FILE)";

// ---------------------------------------------------------------------------------------------
// Arguments, types, references
// ---------------------------------------------------------------------------------------------

/// Positional arguments and `--flag [VALUE]` pairs.
struct Args<'a> {
    pos: Vec<&'a str>,
    flags: Vec<(&'a str, &'a str)>,
}

impl<'a> Args<'a> {
    /// `valued` flags take a value; `switches` don't.
    fn parse(args: &[&'a str], valued: &[&str], switches: &[&str]) -> Result<Args<'a>> {
        let (mut pos, mut flags) = (Vec::new(), Vec::new());
        let mut it = args.iter().copied();
        while let Some(a) = it.next() {
            if a == "--types" || valued.contains(&a) {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                flags.push((a, v));
            } else if switches.contains(&a) {
                flags.push((a, ""));
            } else if a.starts_with("--") {
                return Err(format!("unknown option {a}\n{USAGE}"));
            } else {
                pos.push(a);
            }
        }
        Ok(Args { pos, flags })
    }

    fn get(&self, flag: &str) -> Option<&'a str> {
        self.flags.iter().rev().find(|f| f.0 == flag).map(|f| f.1)
    }

    fn has(&self, flag: &str) -> bool {
        self.get(flag).is_some()
    }

    fn num<N: std::str::FromStr>(&self, flag: &str) -> Result<Option<N>> {
        self.get(flag)
            .map(|v| v.parse().map_err(|_| format!("bad {flag} {v:?}")))
            .transpose()
    }

    fn secs(&self, flag: &str) -> Result<Option<Duration>> {
        Ok(self
            .num::<f64>(flag)?
            .filter(|s| s.is_finite() && *s >= 0.0)
            .map(Duration::from_secs_f64))
    }

    /// The schemas given with `--types`.
    fn types(&self) -> Result<Types> {
        let mut t = Types::default();
        for (f, p) in &self.flags {
            if *f == "--types" {
                let text = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
                t.add(&text).map_err(|e| format!("{p}: {e}"))?;
            }
        }
        Ok(t)
    }
}

/// Schemas by type hash: from `--types` files and from catalogs' schema entries.
#[derive(Default)]
struct Types {
    schemas: Vec<Schema>,
    by_hash: HashMap<[u8; 16], (usize, String)>,
}

impl Types {
    fn add(&mut self, text: &str) -> std::result::Result<(), String> {
        let s = Schema::parse(text).map_err(|e| e.to_string())?;
        let i = self.schemas.len();
        for name in s.types.keys() {
            if let Some(h) = s.type_hash(name) {
                self.by_hash.entry(h).or_insert((i, name.clone()));
            }
        }
        self.schemas.push(s);
        Ok(())
    }

    /// Adds a catalog's schemas (ones that don't parse are skipped: values then print as hex).
    fn add_catalog(&mut self, c: &Catalog<'_>) {
        for e in c.entries() {
            if let Entry::Schema(text) = e {
                let _ = self.add(text);
            }
        }
    }

    fn name(&self, h: &[u8; 16]) -> String {
        self.by_hash
            .get(h)
            .map_or_else(|| format!("type {}", &hex(h)[..8]), |(_, n)| n.clone())
    }

    /// A value as text, or as hex if its type isn't known or it doesn't decode.
    fn show(&self, h: &[u8; 16], data: &[u8]) -> String {
        match self.by_hash.get(h) {
            Some((i, n)) => match self.schemas[*i].decode(n, data) {
                Ok(v) => v.to_string(),
                Err(e) => format!("0x{} (doesn't decode as {n}: {e})", hex(data)),
            },
            None => format!("0x{}", hex(data)),
        }
    }

    /// Text as a value of type `h`.
    fn encode(&self, h: &[u8; 16], text: &str) -> Result<Vec<u8>> {
        let (i, n) = self.by_hash.get(h).ok_or_else(|| {
            format!(
                "the node's catalog has no schema for type {}: give it with --types FILE",
                &hex(h)[..8]
            )
        })?;
        let s = &self.schemas[*i];
        let v = s.parse_text(n, text).map_err(|e| format!("{n}: {e}"))?;
        s.encode(n, &v).map_err(|e| format!("{n}: {e}"))
    }
}

/// `NODE/NAME`: a node's address and a name in its catalog (which may contain `/`).
fn split_ref(r: &str) -> Result<(Address, &str)> {
    let (a, n) = r
        .split_once('/')
        .ok_or_else(|| format!("{r:?}: expected NODE/NAME (the node's kin.graph address)"))?;
    Ok((crate::parse_addr(a)?, n))
}

/// A session with a graph node and its catalog, its schemas added to `types`.
fn open(o: &Opts, addr: &Address, types: &mut Types) -> Result<(Endpoint, GraphClient, Vec<u8>)> {
    let ep = crate::endpoint(o, 1)?;
    ep.wait_announce(addr, T)
        .map_err(|e| format!("{e}\n{}", crate::no_announce_hint()))?;
    let mut c = GraphClient::connect(&ep, addr, T).map_err(|e| format!("graph node: {e}"))?;
    let cat = c.catalog(T).map_err(|e| format!("catalog: {e}"))?;
    types.add_catalog(&Catalog::parse(&cat).map_err(|e| format!("catalog: {e}"))?);
    Ok((ep, c, cat))
}

fn find_topic<'a>(cat: &'a [u8], name: &str) -> Result<Topic<'a>> {
    Catalog::parse(cat)
        .map_err(|e| format!("catalog: {e}"))?
        .topic(name)
        .ok_or_else(|| format!("the node has no topic {name:?} (kin graph NODE lists them)"))
}

/// `1766000000.123456789`: a stamp in seconds.
fn stamp(ns: i64) -> String {
    format!(
        "{}.{:09}",
        ns.div_euclid(1_000_000_000),
        ns.rem_euclid(1_000_000_000)
    )
}

fn delivery_text(d: &Delivery) -> String {
    let mut v = Vec::new();
    match d.reliability {
        Some(Reliability::Latest) => v.push("latest".to_string()),
        Some(Reliability::Every) => v.push("every value".to_string()),
        None => {}
    }
    if let Some(r) = d.rate {
        v.push(format!("{r}/s"));
    }
    if let Some(h) = d.history.filter(|h| *h > 0) {
        v.push(format!("history {h}"));
    }
    if let Some(ms) = d.deadline_ms {
        v.push(format!("deadline {ms} ms"));
    }
    if let Some(ms) = d.lifespan_ms {
        v.push(format!("lifespan {ms} ms"));
    }
    v.join(", ")
}

// ---------------------------------------------------------------------------------------------
// kin graph
// ---------------------------------------------------------------------------------------------

pub fn graph(o: &Opts, rest: &[&str]) -> Result<()> {
    let a = Args::parse(rest, &["--site", "--duration"], &[])?;
    let mut types = a.types()?;
    let ep = crate::endpoint(o, 1)?;
    let mut roles: HashMap<Address, String> = HashMap::new();
    let nodes: Vec<Address> = if let Some(site) = a.get("--site") {
        let b = match std::fs::read(site) {
            Ok(b) => b,
            Err(_) => {
                let id = crate::area::site_arg(site)?;
                kin_web::sitedht::get(&ep, &id)?
                    .ok_or_else(|| format!("{site}: the DHT has no record for this site"))?
            }
        };
        let r = kin_apps::web::names::SiteRecord::decode(&b).map_err(|e| format!("{site}: {e}"))?;
        for m in &r.graph {
            if let Some(role) = &m.role {
                roles.insert(Address(m.address), role.clone());
            }
        }
        if let Some(t) = r.time_source {
            roles
                .entry(Address(t))
                .and_modify(|s| s.push_str(", time source"))
                .or_insert_with(|| "time source".into());
        }
        r.graph.iter().map(|m| Address(m.address)).collect()
    } else if let Some(n) = a.pos.first() {
        vec![crate::parse_addr(n)?]
    } else {
        // Every node whose announce carries a catalog hash, after listening a moment.
        thread::sleep(a.secs("--duration")?.unwrap_or(Duration::from_secs(3)));
        let mut v: Vec<Address> = ep
            .announces()
            .map_err(crate::io_err)?
            .into_iter()
            .filter(|x| catalog::hash_from_app_data(&x.app_data).is_some())
            .map(|x| x.address)
            .collect();
        v.sort_by_key(|x| x.0);
        v.dedup();
        v
    };
    if nodes.is_empty() {
        println!("no graph nodes heard");
        return Ok(());
    }
    let cache = CatalogCache::new(crate::forward::config_dir().map(|d| d.join("catalogs")));
    for addr in nodes {
        let role = roles
            .get(&addr)
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        let cat = match ep
            .wait_announce(&addr, T)
            .and_then(|_| cache.catalog(&ep, &addr, T))
        {
            Ok(c) => c,
            Err(e) => {
                println!("{}{role}: {e}", addr);
                continue;
            }
        };
        let c = match Catalog::parse(&cat) {
            Ok(c) => c,
            Err(e) => {
                println!("{}{role}: bad catalog: {e}", addr);
                continue;
            }
        };
        types.add_catalog(&c);
        println!("{}{role}  catalog {}", addr, &hex(&c.hash())[..8]);
        for e in c.entries() {
            match e {
                Entry::Topic(t) => println!(
                    "  topic   {:<24} {:<20} {}{}",
                    t.name,
                    types.name(&t.type_hash),
                    delivery_text(&t.offer),
                    match t.seal {
                        1 => ", sealed",
                        2 => ", sealed and signed",
                        _ => "",
                    }
                ),
                Entry::Service(s) => println!(
                    "  service {:<24} {} -> {}",
                    s.name,
                    types.name(&s.request_type),
                    types.name(&s.reply_type)
                ),
                Entry::Action(x) => println!(
                    "  action  {:<24} {} -> {} (feedback topic {})",
                    x.name,
                    types.name(&x.goal_type),
                    types.name(&x.result_type),
                    x.feedback_topic_id
                ),
                Entry::RepeatedBy { topic_id, repeater } => {
                    println!("  topic {topic_id} also at repeater {}", repeater)
                }
                Entry::Schema(_) => {}
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// kin topic
// ---------------------------------------------------------------------------------------------

pub fn topic(o: &Opts, rest: &[&str]) -> Result<()> {
    let Some((cmd, args)) = rest.split_first() else {
        return Err(USAGE.into());
    };
    match *cmd {
        "echo" | "hz" | "bw" => watch(o, cmd, args),
        "pub" => publish(o, args),
        _ => Err(USAGE.into()),
    }
}

fn watch(o: &Opts, cmd: &str, args: &[&str]) -> Result<()> {
    let a = Args::parse(
        args,
        &["--limit", "--history", "--allow-file"],
        &["--latest", "--hex", "--watch", "--open"],
    )?;
    let [r] = a.pos[..] else {
        return Err(format!("usage: kin topic {cmd} NODE/TOPIC"));
    };
    let (addr, name) = split_ref(r)?;
    let mut types = a.types()?;
    let (ep, mut c, cat) = open(o, &addr, &mut types)?;
    let t = find_topic(&cat, name)?;
    let req = Delivery {
        reliability: if a.has("--latest") {
            Some(Reliability::Latest)
        } else {
            None
        },
        history: a.num("--history")?,
        ..Delivery::default()
    };
    c.subscribe(t.topic_id, &req, T)
        .map_err(|e| format!("subscribe {name}: {e}"))?;
    let count: Option<u64> = a.num("--limit")?;
    let page = if cmd == "echo" && a.has("--watch") {
        Some(serve_page(
            o,
            &ep,
            &a,
            &addr,
            name,
            &types.name(&t.type_hash),
        )?)
    } else {
        None
    };
    if cmd == "echo" {
        let mut n = 0u64;
        while count.is_none_or(|c| n < c) {
            let Some(v) = c.recv(Duration::from_secs(3600)).map_err(crate::io_err)? else {
                continue;
            };
            if v.topic_id != t.topic_id {
                continue;
            }
            let text = if a.has("--hex") {
                format!("0x{}", hex(&v.data))
            } else {
                types.show(&t.type_hash, &v.data)
            };
            if let Some(p) = &page {
                p.update(|p| p.push(v.seq, stamp(v.stamp), &text));
            } else {
                println!("{} {} {text}", v.seq, stamp(v.stamp));
            }
            n += 1;
        }
        return Ok(());
    }
    // hz and bw: a line per second.
    let (mut lines, mut start) = (0u64, Instant::now());
    let (mut n, mut bytes, mut last, mut gaps) = (0u64, 0u64, None::<Instant>, Vec::new());
    while count.is_none_or(|c| lines < c) {
        let left = Duration::from_secs(1).saturating_sub(start.elapsed());
        if !left.is_zero() {
            if let Some(v) = c.recv(left).map_err(crate::io_err)?
                && v.topic_id == t.topic_id
            {
                let now = Instant::now();
                if let Some(l) = last {
                    gaps.push(now - l);
                }
                last = Some(now);
                n += 1;
                bytes += v.data.len() as u64;
            }
            continue;
        }
        let secs = start.elapsed().as_secs_f64();
        if cmd == "hz" {
            let ms = |d: &Duration| d.as_secs_f64() * 1e3;
            match (gaps.iter().min(), gaps.iter().max()) {
                (Some(lo), Some(hi)) => println!(
                    "{:.1} Hz  min {:.2} ms  max {:.2} ms",
                    n as f64 / secs,
                    ms(lo),
                    ms(hi)
                ),
                _ => println!("{:.1} Hz", n as f64 / secs),
            }
        } else {
            println!(
                "{}/s  {} values, mean {} B",
                human(bytes as f64 / secs),
                n,
                bytes.checked_div(n).unwrap_or(0)
            );
        }
        lines += 1;
        (n, bytes, start) = (0, 0, Instant::now());
        gaps.clear();
    }
    Ok(())
}

/// How many values the live page shows.
const PAGE_ROWS: usize = 20;

/// `kin topic echo --watch`: a topic's latest values as a `kin.web` live page.
struct TopicPage {
    title: String,
    ty: String,
    count: u64,
    /// Newest first: sequence number, stamp, value.
    rows: std::collections::VecDeque<(u64, String, String)>,
}

impl TopicPage {
    fn push(&mut self, seq: u64, stamp: String, text: &str) {
        self.count += 1;
        self.rows.push_front((seq, stamp, text.to_string()));
        self.rows.truncate(PAGE_ROWS);
    }

    fn source(&self) -> String {
        use crate::dashboard::plain;
        let mut s = format!("page \"{}\"\n  section main id=main\n", plain(&self.title));
        s.push_str(&format!("    heading 1 \"{}\"\n", plain(&self.title)));
        s.push_str(&format!(
            "    p \"Type {}. {} values received.\" id=summary\n",
            plain(&self.ty),
            self.count
        ));
        s.push_str("    table id=values\n      row id=head\n        cell \"Seq\" header\n        cell \"Stamp (s)\" header\n        cell \"Value\" header\n");
        for (seq, st, v) in &self.rows {
            s.push_str(&format!(
                "      row id=s{seq}\n        cell \"{seq}\"\n        cell \"{st}\"\n        cell \"{}\"\n",
                plain(v)
            ));
        }
        s
    }
}

impl kin_apps::web::live::LiveApp for TopicPage {
    fn render(&self, path: &str) -> Option<kin_apps::web::page::Page> {
        if path != "/" {
            return None;
        }
        match kin_apps::web::syntax::compile(&self.source(), &mut kin_apps::web::syntax::NoFiles) {
            Ok(kin_apps::web::page::Doc::Page(p)) => Some(p),
            _ => None,
        }
    }

    fn event(&mut self, _path: &str, _ev: &kin_apps::web::proto::Event) -> bool {
        false
    }
}

/// Hosts `kin.web` with the topic's page on this endpoint, for `kin fetch --watch` or a
/// browser; only for the keys in the allow file (as `kin web dashboard`), or anyone with
/// `--open`.
fn serve_page(
    o: &Opts,
    ep: &Endpoint,
    a: &Args<'_>,
    node: &Address,
    topic: &str,
    ty: &str,
) -> Result<std::sync::Arc<kin_apps::web::live::Live<TopicPage>>> {
    use kin_apps::web::SERVICE_WEB;
    let path = match a.get("--allow-file") {
        Some(p) => std::path::PathBuf::from(p),
        None => crate::forward::config_dir()
            .ok_or("no config dir: set HOME or --allow-file")?
            .join("web_allow"),
    };
    let open = a.has("--open");
    let allow = crate::forward::load_allow(&path)?;
    if !open && allow.as_ref().is_none_or(|x| x.is_empty()) {
        eprintln!(
            "no keys in {}: every request will be denied (add `<initiator public key>` lines, or use --open)",
            path.display()
        );
    }
    let allow = std::sync::Arc::new(
        allow
            .as_ref()
            .map(crate::forward::x25519_allow)
            .unwrap_or_default(),
    );
    let ep = ep.clone();
    let dest = crate::add_destination(o, &ep, SERVICE_WEB).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", Duration::from_secs(300))
        .map_err(crate::io_err)?;
    let live = kin_apps::web::live::Live::new(TopicPage {
        title: format!("{node}/{topic}"),
        ty: ty.to_string(),
        count: 0,
        rows: std::collections::VecDeque::new(),
    });
    eprintln!("watch it: kin fetch --watch kin://{}/", dest.address);
    let l = live.clone();
    thread::spawn(move || {
        while let Ok(c) = ep.accept() {
            let (l, allow) = (l.clone(), allow.clone());
            thread::spawn(move || crate::dashboard::serve_connection(c, l, open, allow));
        }
    });
    Ok(live)
}

fn human(b: f64) -> String {
    if b >= 1e6 {
        format!("{:.2} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} kB", b / 1e3)
    } else {
        format!("{b:.0} B")
    }
}

fn publish(o: &Opts, args: &[&str]) -> Result<()> {
    let a = Args::parse(args, &["--rate", "--limit", "--history"], &["--latest"])?;
    let [name, ty, value] = a.pos[..] else {
        return Err(
            "usage: kin topic pub TOPIC TYPE VALUE --types FILE [--rate HZ] [--limit N] [--latest] [--history N]"
                .into(),
        );
    };
    let types = a.types()?;
    let (s, h) = types
        .schemas
        .iter()
        .find_map(|s| s.type_hash(ty).map(|h| (s, h)))
        .ok_or_else(|| format!("no type {ty} in the --types files"))?;
    let data = types.encode(&h, value)?;
    let canonical = s.canonical(ty).ok_or("canonical form")?;
    let offer = Delivery {
        reliability: Some(if a.has("--latest") {
            Reliability::Latest
        } else {
            Reliability::Every
        }),
        history: Some(a.num("--history")?.unwrap_or(1)),
        ..Delivery::default()
    };
    let mut buf = vec![0u8; 1024 + canonical.len() + name.len()];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name,
        topic_id: 0,
        type_hash: h,
        offer,
        seal: 0,
    })
    .and_then(|w| w.schema(&canonical))
    .map_err(|e| format!("catalog: {e}"))?;
    let cat = w.finish().map_err(|e| format!("catalog: {e}"))?.to_vec();
    let ep = crate::endpoint(o, 1)?;
    let node = GraphNode::new(&ep, cat).map_err(crate::io_err)?;
    let serving = node.clone();
    thread::spawn(move || serving.run());
    let p = node.publisher(0).map_err(crate::io_err)?;
    eprintln!("publishing {}/{name}", node.address());
    let count: u64 = a.num("--limit")?.unwrap_or(u64::MAX);
    let Some(rate) = a.num::<f64>("--rate")?.filter(|r| *r > 0.0) else {
        // Once; the node stays up so late subscribers get it from the history.
        p.publish(&data).map_err(crate::io_err)?;
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    };
    let period = Duration::from_secs_f64(1.0 / rate);
    let mut next = Instant::now();
    for _ in 0..count {
        p.publish(&data).map_err(crate::io_err)?;
        next += period;
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }
    // Let the last values go out.
    thread::sleep(Duration::from_millis(500));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// kin call, kin action
// ---------------------------------------------------------------------------------------------

fn call_err(e: CallError) -> String {
    format!("call: {e}")
}

pub fn call(o: &Opts, rest: &[&str]) -> Result<()> {
    let a = Args::parse(rest, &[], &[])?;
    let [r, req] = a.pos[..] else {
        return Err("usage: kin call NODE/SERVICE REQUEST".into());
    };
    let (addr, name) = split_ref(r)?;
    let mut types = a.types()?;
    let (_ep, c, cat) = open(o, &addr, &mut types)?;
    let s = Catalog::parse(&cat)
        .map_err(|e| format!("catalog: {e}"))?
        .entries()
        .find_map(|e| match e {
            Entry::Service(s) if s.name == name => {
                Some((s.service_id, s.request_type, s.reply_type))
            }
            _ => None,
        })
        .ok_or_else(|| format!("the node has no service {name:?}"))?;
    let body = types.encode(&s.1, req)?;
    let reply = c.call(s.0, &body, T).map_err(call_err)?;
    println!("{}", types.show(&s.2, &reply));
    Ok(())
}

pub fn action(o: &Opts, rest: &[&str]) -> Result<()> {
    let ["send", args @ ..] = rest else {
        return Err("usage: kin action send NODE/ACTION GOAL [--cancel-after SECS]".into());
    };
    let a = Args::parse(args, &["--cancel-after"], &[])?;
    let [r, goal] = a.pos[..] else {
        return Err("usage: kin action send NODE/ACTION GOAL [--cancel-after SECS]".into());
    };
    let (addr, name) = split_ref(r)?;
    let mut types = a.types()?;
    let (ep, mut c, cat) = open(o, &addr, &mut types)?;
    let parsed = Catalog::parse(&cat).map_err(|e| format!("catalog: {e}"))?;
    let x = parsed
        .entries()
        .find_map(|e| match e {
            Entry::Action(x) if x.name == name => Some(x),
            _ => None,
        })
        .ok_or_else(|| format!("the node has no action {name:?}"))?;
    let feedback_type = parsed
        .topics()
        .find(|t| t.topic_id == x.feedback_topic_id)
        .map(|t| t.type_hash);
    let body = types.encode(&x.goal_type, goal)?;
    // Feedback first, so none is missed.
    c.subscribe(x.feedback_topic_id, &Delivery::default(), T)
        .map_err(|e| format!("feedback topic: {e}"))?;
    let id = c
        .send_goal(x.service_id, &body, T)
        .map_err(call_err)?
        .ok_or("the node refused the goal")?;
    println!("goal accepted: action {id}");
    // The outcome on a second session, while this one reads feedback.
    let (tx, rx) = mpsc::channel();
    let (sid, ep2) = (x.service_id, ep.clone());
    thread::spawn(move || {
        let r = GraphClient::connect(&ep2, &addr, T)
            .map_err(CallError::Io)
            .and_then(|c2| c2.action_result(sid, id, Duration::from_secs(u64::from(u32::MAX))));
        let _ = tx.send(r);
    });
    let cancel_at = a.secs("--cancel-after")?.map(|d| Instant::now() + d);
    loop {
        if let Ok(r) = rx.try_recv() {
            match r.map_err(call_err)? {
                ActionOutcome::Succeeded(v) => {
                    println!("succeeded: {}", types.show(&x.result_type, &v))
                }
                ActionOutcome::Canceled(v) if v.is_empty() => println!("canceled"),
                ActionOutcome::Canceled(v) => {
                    println!("canceled: {}", types.show(&x.result_type, &v));
                }
                ActionOutcome::Aborted(why) => println!("aborted: {why}"),
            }
            return Ok(());
        }
        if cancel_at.is_some_and(|t| Instant::now() >= t) {
            let running = c.cancel_action(x.service_id, id, T).map_err(call_err)?;
            println!(
                "cancel sent{}",
                if running { "" } else { " (it had ended)" }
            );
            // Cancel once.
            return wait_outcome(&rx, &types, &x.result_type);
        }
        if let Some(v) = c.recv(Duration::from_millis(50)).map_err(crate::io_err)?
            && let Some((aid, data)) = action_feedback(&v)
            && aid == id
        {
            match &feedback_type {
                Some(h) => println!("feedback: {}", types.show(h, data)),
                None => println!("feedback: 0x{}", hex(data)),
            }
        }
    }
}

fn wait_outcome(
    rx: &mpsc::Receiver<std::result::Result<ActionOutcome, CallError>>,
    types: &Types,
    result_type: &[u8; 16],
) -> Result<()> {
    let r = rx.recv().map_err(|_| "the outcome never came")?;
    match r.map_err(call_err)? {
        ActionOutcome::Succeeded(v) => println!("succeeded: {}", types.show(result_type, &v)),
        ActionOutcome::Canceled(v) if v.is_empty() => println!("canceled"),
        ActionOutcome::Canceled(v) => println!("canceled: {}", types.show(result_type, &v)),
        ActionOutcome::Aborted(why) => println!("aborted: {why}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// kin bag
// ---------------------------------------------------------------------------------------------

const MAGIC: &[u8; 8] = b"KINBAG1\n";
const REC_CATALOG: u8 = 1;
const REC_VALUE: u8 = 2;

enum Record {
    Catalog(Address, Vec<u8>),
    Value {
        node: Address,
        topic_id: u64,
        seq: u64,
        stamp: i64,
        data: Vec<u8>,
    },
}

fn write_record(w: &mut impl Write, kind: u8, body: &[&[u8]]) -> io::Result<()> {
    let len: usize = body.iter().map(|b| b.len()).sum();
    let len = u32::try_from(len).map_err(|_| io::Error::other("record over 4 GiB"))?;
    w.write_all(&[kind])?;
    w.write_all(&len.to_le_bytes())?;
    body.iter().try_for_each(|b| w.write_all(b))
}

/// Every whole record of a bag file.
fn read_bag(path: &str) -> Result<Vec<Record>> {
    let mut r = BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)
        .ok()
        .filter(|()| &magic == MAGIC)
        .ok_or_else(|| format!("{path}: not a kin bag file"))?;
    let mut out = Vec::new();
    loop {
        let mut head = [0u8; 5];
        if r.read_exact(&mut head).is_err() {
            break;
        }
        let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut b = vec![0u8; len];
        if r.read_exact(&mut b).is_err() {
            break; // truncated by a hard stop
        }
        let node = |b: &[u8]| -> Option<Address> { Some(Address(b.get(..16)?.try_into().ok()?)) };
        let u = |b: &[u8], at: usize| -> Option<[u8; 8]> { b.get(at..at + 8)?.try_into().ok() };
        let rec = match head[0] {
            REC_CATALOG => node(&b).map(|n| Record::Catalog(n, b[16..].to_vec())),
            REC_VALUE => (|| {
                Some(Record::Value {
                    node: node(&b)?,
                    topic_id: u64::from_le_bytes(u(&b, 16)?),
                    seq: u64::from_le_bytes(u(&b, 24)?),
                    stamp: i64::from_le_bytes(u(&b, 32)?),
                    data: b.get(40..)?.to_vec(),
                })
            })(),
            _ => None, // a kind from a later version
        };
        if let Some(rec) = rec {
            out.push(rec);
        } else if head[0] == REC_CATALOG || head[0] == REC_VALUE {
            return Err(format!("{path}: malformed record"));
        }
    }
    Ok(out)
}

pub fn bag(o: &Opts, rest: &[&str]) -> Result<()> {
    match rest {
        ["record", args @ ..] => record(o, args),
        ["play", args @ ..] => play(o, args),
        ["info", args @ ..] => info(args),
        _ => Err(USAGE.into()),
    }
}

fn record(o: &Opts, args: &[&str]) -> Result<()> {
    let a = Args::parse(args, &["--out", "--duration", "--limit"], &[])?;
    let out = a.get("--out").ok_or("kin bag record: --out FILE")?;
    if a.pos.is_empty() {
        return Err(
            "usage: kin bag record NODE/PATTERN... --out FILE [--duration SECS] [--limit N]".into(),
        );
    }
    // Patterns by node.
    let mut want: BTreeMap<[u8; 16], Vec<&str>> = BTreeMap::new();
    for r in &a.pos {
        let (addr, pat) = split_ref(r)?;
        want.entry(addr.0).or_default().push(pat);
    }
    let ep = crate::endpoint(o, 1)?;
    let mut w = BufWriter::new(File::create(out).map_err(|e| format!("{out}: {e}"))?);
    w.write_all(MAGIC).map_err(|e| format!("{out}: {e}"))?;
    let (tx, rx) = mpsc::channel::<Record>();
    let mut topics = 0;
    for (node, pats) in want {
        let addr = Address(node);
        ep.wait_announce(&addr, T)
            .map_err(|e| format!("{}: {e}", addr))?;
        let mut c = GraphClient::connect(&ep, &addr, T).map_err(|e| format!("graph node: {e}"))?;
        let cat = c.catalog(T).map_err(|e| format!("catalog: {e}"))?;
        let ids: Vec<(u64, String)> = Catalog::parse(&cat)
            .map_err(|e| format!("catalog: {e}"))?
            .topics()
            .filter(|t| pats.iter().any(|p| catalog::matches(p, t.name)))
            .map(|t| (t.topic_id, t.name.to_string()))
            .collect();
        if ids.is_empty() {
            return Err(format!("{}: no topic matches {pats:?}", addr));
        }
        tx.send(Record::Catalog(addr, cat))
            .map_err(|_| "recorder")?;
        let every = Delivery {
            reliability: Some(Reliability::Every),
            ..Delivery::default()
        };
        for (id, name) in &ids {
            c.subscribe(*id, &every, T)
                .map_err(|e| format!("subscribe {name}: {e}"))?;
            eprintln!("recording {}/{name}", addr);
        }
        topics += ids.len();
        let tx = tx.clone();
        thread::spawn(move || {
            while let Ok(v) = c.recv(Duration::from_secs(3600)) {
                let Some(v) = v else { continue };
                let rec = Record::Value {
                    node: addr,
                    topic_id: v.topic_id,
                    seq: v.seq,
                    stamp: v.stamp,
                    data: v.data.to_vec(),
                };
                if tx.send(rec).is_err() {
                    return;
                }
            }
        });
    }
    drop(tx);
    let end = a.secs("--duration")?.map(|d| Instant::now() + d);
    let count: u64 = a.num("--limit")?.unwrap_or(u64::MAX);
    let (mut n, mut flushed) = (0u64, Instant::now());
    eprintln!("{topics} topics; writing {out}");
    while n < count {
        let wait = end.map_or(Duration::from_secs(1), |e| {
            e.saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1))
        });
        if end.is_some() && wait.is_zero() {
            break;
        }
        let rec = match rx.recv_timeout(wait) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                w.flush().map_err(|e| format!("{out}: {e}"))?;
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let r = match &rec {
            Record::Catalog(node, cat) => write_record(&mut w, REC_CATALOG, &[&node.0, cat]),
            Record::Value {
                node,
                topic_id,
                seq,
                stamp,
                data,
            } => {
                n += 1;
                write_record(
                    &mut w,
                    REC_VALUE,
                    &[
                        &node.0,
                        &topic_id.to_le_bytes(),
                        &seq.to_le_bytes(),
                        &stamp.to_le_bytes(),
                        data,
                    ],
                )
            }
        };
        r.map_err(|e| format!("{out}: {e}"))?;
        // A hard stop loses at most a second.
        if flushed.elapsed() >= Duration::from_secs(1) {
            w.flush().map_err(|e| format!("{out}: {e}"))?;
            flushed = Instant::now();
        }
    }
    w.flush().map_err(|e| format!("{out}: {e}"))?;
    eprintln!("{n} values");
    Ok(())
}

/// The recorded topics, by (node, topic ID): name, type, offer.
type Recorded = BTreeMap<([u8; 16], u64), (String, [u8; 16], Delivery)>;

fn recorded(recs: &[Record], types: &mut Types) -> Result<Recorded> {
    let mut m = Recorded::new();
    for r in recs {
        if let Record::Catalog(node, cat) = r {
            let c = Catalog::parse(cat).map_err(|e| format!("recorded catalog: {e}"))?;
            types.add_catalog(&c);
            for t in c.topics() {
                m.insert(
                    (node.0, t.topic_id),
                    (t.name.to_string(), t.type_hash, t.offer),
                );
            }
        }
    }
    Ok(m)
}

fn info(args: &[&str]) -> Result<()> {
    let a = Args::parse(args, &[], &[])?;
    let [path] = a.pos[..] else {
        return Err("usage: kin bag info FILE".into());
    };
    let recs = read_bag(path)?;
    let mut types = a.types()?;
    let topics = recorded(&recs, &mut types)?;
    let mut counts: BTreeMap<([u8; 16], u64), (u64, u64)> = BTreeMap::new();
    let (mut first, mut last) = (i64::MAX, i64::MIN);
    for r in &recs {
        if let Record::Value {
            node,
            topic_id,
            stamp,
            data,
            ..
        } = r
        {
            let c = counts.entry((node.0, *topic_id)).or_default();
            c.0 += 1;
            c.1 += data.len() as u64;
            first = first.min(*stamp);
            last = last.max(*stamp);
        }
    }
    let n: u64 = counts.values().map(|c| c.0).sum();
    if n == 0 {
        println!("{path}: no values");
        return Ok(());
    }
    println!(
        "{path}: {n} values over {:.3} s, from {} to {}",
        (last - first) as f64 / 1e9,
        stamp(first),
        stamp(last)
    );
    for ((node, id), (k, bytes)) in &counts {
        let (name, ty) = topics
            .get(&(*node, *id))
            .map_or(("?".to_string(), "?".to_string()), |t| {
                (t.0.clone(), types.name(&t.1))
            });
        println!(
            "  {}/{name:<24} {ty:<20} {k} values, {}",
            Address(*node),
            human(*bytes as f64)
        );
    }
    Ok(())
}

fn play(o: &Opts, args: &[&str]) -> Result<()> {
    let a = Args::parse(
        args,
        &["--speed", "--delay", "--node"],
        &["--loop", "--restamp"],
    )?;
    let [path] = a.pos[..] else {
        return Err("usage: kin bag play FILE [--speed X] [--loop] [--restamp] [--delay SECS] [--node NODE]".into());
    };
    let only = a.get("--node").map(crate::parse_addr).transpose()?;
    let recs = read_bag(path)?;
    let mut types = a.types()?;
    let all = recorded(&recs, &mut types)?;
    // The values to play, in stamp order.
    let mut values: Vec<(&Address, u64, i64, &[u8])> = recs
        .iter()
        .filter_map(|r| match r {
            Record::Value {
                node,
                topic_id,
                stamp,
                data,
                ..
            } if only.is_none_or(|n| n == *node) && all.contains_key(&(node.0, *topic_id)) => {
                Some((node, *topic_id, *stamp, data.as_slice()))
            }
            _ => None,
        })
        .collect();
    values.sort_by_key(|v| v.2);
    if values.is_empty() {
        return Err(format!("{path}: no values to play"));
    }
    // One topic of this node per recorded topic that has values, under its recorded name.
    let mut ids: HashMap<([u8; 16], u64), u64> = HashMap::new();
    let mut names: HashMap<String, [u8; 16]> = HashMap::new();
    let mut entries = Vec::new();
    for (node, id, ..) in &values {
        let key = (node.0, *id);
        if ids.contains_key(&key) {
            continue;
        }
        let (name, ty, offer) = &all[&key];
        if let Some(other) = names.insert(name.clone(), node.0)
            && other != node.0
        {
            return Err(format!(
                "two recorded nodes have a topic {name:?}: play one with --node NODE"
            ));
        }
        let new = ids.len() as u64;
        ids.insert(key, new);
        entries.push((name.clone(), new, *ty, *offer));
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut w = CatalogWriter::new(&mut buf);
    for (name, id, ty, offer) in &entries {
        w.topic(&Topic {
            name,
            topic_id: *id,
            type_hash: *ty,
            offer: *offer,
            seal: 0,
        })
        .map_err(|e| format!("catalog: {e}"))?;
        if let Some((i, n)) = types.by_hash.get(ty)
            && let Some(text) = types.schemas[*i].canonical(n)
        {
            w.schema(&text).map_err(|e| format!("catalog: {e}"))?;
        }
    }
    let cat = w.finish().map_err(|e| format!("catalog: {e}"))?.to_vec();
    let ep = crate::endpoint(o, 1)?;
    let node = GraphNode::new(&ep, cat).map_err(crate::io_err)?;
    let serving = node.clone();
    thread::spawn(move || serving.run());
    let pubs: HashMap<u64, _> = entries
        .iter()
        .map(|e| node.publisher(e.1).map(|p| (e.1, p)))
        .collect::<io::Result<_>>()
        .map_err(crate::io_err)?;
    for (name, ..) in &entries {
        eprintln!("playing {}/{name}", node.address());
    }
    thread::sleep(a.secs("--delay")?.unwrap_or(Duration::from_secs(2)));
    let speed = a.num::<f64>("--speed")?.unwrap_or(1.0);
    if !(speed > 0.0 && speed.is_finite()) {
        return Err("--speed must be above 0".into());
    }
    let first = values[0].2;
    loop {
        let start = Instant::now();
        for (n, id, st, data) in &values {
            let at = Duration::from_secs_f64((st - first) as f64 / 1e9 / speed);
            thread::sleep(at.saturating_sub(start.elapsed()));
            let p = &pubs[&ids[&(n.0, *id)]];
            let r = if a.has("--restamp") {
                p.publish(data)
            } else {
                p.publish_at(data, *st)
            };
            r.map_err(crate::io_err)?;
        }
        if !a.has("--loop") {
            break;
        }
    }
    eprintln!("{} values played", values.len());
    thread::sleep(Duration::from_millis(500));
    Ok(())
}
