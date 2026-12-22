//! The graph commands (`kin graph`, `topic`, `call`, `action`, `bag`) against a graph node in
//! this process: each runs the `kin` binary with its own identity and port.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use kin_apps::types::Schema;
use kin_net::graph::catalog::{Action, CatalogWriter, Delivery, Reliability, Service, Topic};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode};

const T: Duration = Duration::from_secs(10);

const SCHEMA: &str = "\
type test.State
  x: f64
  n: u32
type test.Add
  a: i32
  b: i32
type test.Sum
  s: i32
type test.Count
  to: u32
";

fn free_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn lo(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A temporary folder, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("kin-graph-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `kin` binary, started through cargo's target runner when there is one: in a
/// cross build (such as `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUNNER=qemu-riscv64`)
/// only the test harness is run through it, not the programs the test starts.
fn kin_command() -> Command {
    let bin = env!("CARGO_BIN_EXE_kin");
    let runner = std::env::vars()
        .find(|(k, v)| k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER") && !v.is_empty());
    match runner {
        Some((_, runner)) => {
            let mut words = runner.split_whitespace();
            let mut c = Command::new(words.next().unwrap());
            c.args(words).arg(bin);
            c
        }
        None => Command::new(bin),
    }
}

/// `kin` with an identity of its own (`who`), on `port`, peering with `peer`, no daemon.
fn kin(dir: &Path, who: &str, port: u16, peer: u16) -> Command {
    let mut c = kin_command();
    c.arg("--identity")
        .arg(dir.join(format!("{who}.id")))
        .args(["--no-daemon", "--port", &port.to_string()])
        .args(["--peer", &lo(peer).to_string()])
        .env_remove("KIN_IDENTITY")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir);
    c
}

fn run(mut c: Command) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = c.output().unwrap();
    let (out, err) = (
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    );
    assert!(status.success(), "{status}\nstdout:\n{out}\nstderr:\n{err}");
    out
}

fn catalog() -> Vec<u8> {
    let s = Schema::parse(SCHEMA).unwrap();
    let h = |n: &str| s.type_hash(n).unwrap();
    let mut buf = vec![0u8; 4096];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name: "arm/state",
        topic_id: 0,
        type_hash: h("test.State"),
        offer: Delivery {
            reliability: Some(Reliability::Every),
            history: Some(4),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap();
    w.topic(&Topic {
        name: "arm/count/feedback",
        topic_id: 1,
        type_hash: h("test.Sum"),
        offer: Delivery::default(),
        seal: 0,
    })
    .unwrap();
    w.service(&Service {
        name: "arm/add",
        service_id: 1,
        request_type: h("test.Add"),
        reply_type: h("test.Sum"),
    })
    .unwrap();
    w.action(&Action {
        name: "arm/count",
        service_id: 2,
        goal_type: h("test.Count"),
        result_type: h("test.Sum"),
        feedback_topic_id: 1,
    })
    .unwrap();
    for n in ["test.State", "test.Add", "test.Sum", "test.Count"] {
        w.schema(&s.canonical(n).unwrap()).unwrap();
    }
    w.finish().unwrap().to_vec()
}

/// The node: publishes `arm/state` every 20 ms, adds, and counts.
fn node(peers: Vec<SocketAddr>) -> (Endpoint, GraphNode, Arc<AtomicBool>) {
    let mut cfg = EndpointConfig::new([0x51; 32]);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c.broadcast = false;
        c
    };
    let ep = Endpoint::bind(cfg).unwrap();
    let node = GraphNode::new(&ep, catalog()).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    let s = Schema::parse(SCHEMA).unwrap();
    node.serve_service(1, move |req| {
        let a = i32::from_le_bytes(req[..4].try_into().unwrap());
        let b = i32::from_le_bytes(req[4..8].try_into().unwrap());
        Ok((a + b).to_le_bytes().to_vec())
    })
    .unwrap();
    node.serve_action(
        2,
        |_| true,
        |goal, task| {
            let to = u32::from_le_bytes(goal[..4].try_into().unwrap());
            for i in 1..=to {
                task.feedback(&(i as i32).to_le_bytes()).unwrap();
                thread::sleep(Duration::from_millis(50));
            }
            Ok((to as i32).to_le_bytes().to_vec())
        },
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (p, st) = (node.publisher(0).unwrap(), stop.clone());
    thread::spawn(move || {
        let mut n = 0u32;
        while !st.load(Ordering::Relaxed) {
            let v = s
                .encode(
                    "test.State",
                    &s.parse_text("test.State", &format!("{{x: {}.5, n: {n}}}", n))
                        .unwrap(),
                )
                .unwrap();
            let _ = p.publish(&v);
            n += 1;
            thread::sleep(Duration::from_millis(20));
        }
    });
    (ep, node, stop)
}

#[test]
fn graph_commands() {
    let dir = Dir::new("all");
    let d = dir.0.as_path();
    std::fs::write(d.join("test.kin"), SCHEMA).unwrap();
    let (cli, publ, play, watch, fetch) = (
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
    );
    let (ep, node, stop) = node(vec![lo(cli), lo(publ), lo(play), lo(watch)]);
    let port = ep.local_addr().port();
    let a = node.address().to_string();

    // kin graph NODE: names, with types from the catalog's schemas.
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.args(["graph", &a]);
        c
    });
    for want in [
        "topic   arm/state",
        "test.State",
        "every value, history 4",
        "service arm/add",
        "test.Add -> test.Sum",
        "action  arm/count",
        "(feedback topic 1)",
    ] {
        assert!(out.contains(want), "{want:?} not in:\n{out}");
    }

    // topic echo: decoded values.
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.args(["topic", "echo", &format!("{a}/arm/state"), "--limit", "3"]);
        c
    });
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(
        lines
            .iter()
            .all(|l| l.contains("{x: ") && l.contains(", n: ")),
        "{out}"
    );

    // topic hz: at most the publisher's 50 Hz (a busy CI runner publishes less often).
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.args(["topic", "hz", &format!("{a}/arm/state"), "--limit", "2"]);
        c
    });
    let hz: f64 = out
        .lines()
        .last()
        .and_then(|l| l.split(' ').next())
        .and_then(|x| x.parse().ok())
        .unwrap_or(0.0);
    assert!(hz > 0.0 && hz <= 60.0, "{out}");

    // topic echo --watch: the values as a kin.web live page, fetched by another node.
    let mut watcher = kin(d, "w", watch, port)
        .args(["--peer", &lo(fetch).to_string()])
        .args([
            "topic",
            "echo",
            &format!("{a}/arm/state"),
            "--watch",
            "--open",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let page = read_address(
        watcher.stderr.take().unwrap(),
        "watch it: kin fetch --watch kin://",
    );
    thread::sleep(Duration::from_secs(1));
    let rwp = d.join("page.rwp");
    run({
        let mut c = kin(d, "f", fetch, watch);
        c.args(["fetch", &format!("kin://{page}/"), "--out"])
            .arg(&rwp);
        c
    });
    let out = run({
        let mut c = kin(d, "f", fetch, watch);
        c.args(["web", "show"]).arg(&rwp);
        c
    });
    assert!(
        out.contains("arm/state") && out.contains("test.State"),
        "{out}"
    );
    assert!(
        out.contains("{x: ") && out.contains("values received"),
        "{out}"
    );
    let _ = watcher.kill();
    let _ = watcher.wait();

    // call and action send: text in, text out.
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.args(["call", &format!("{a}/arm/add"), "{a: 2, b: 40}"]);
        c
    });
    assert_eq!(out.trim(), "{s: 42}");
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.args(["action", "send", &format!("{a}/arm/count"), "{to: 3}"]);
        c
    });
    assert!(out.contains("goal accepted"), "{out}");
    assert!(out.contains("feedback: {s: 3}"), "{out}");
    assert!(out.trim_end().ends_with("succeeded: {s: 3}"), "{out}");

    // A request that doesn't fit its type is refused before it's sent.
    let bad = kin(d, "c", cli, port)
        .args(["call", &format!("{a}/arm/add"), "{a: x}"])
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("test.Add"));

    // bag record, info, play.
    let bag = d.join("run.bag");
    run({
        let mut c = kin(d, "c", cli, port);
        c.args([
            "bag",
            "record",
            &format!("{a}/arm/*"),
            "--limit",
            "10",
            "--out",
        ])
        .arg(&bag);
        c
    });
    let out = run({
        let mut c = kin(d, "c", cli, port);
        c.arg("bag").arg("info").arg(&bag);
        c
    });
    assert!(out.contains("10 values"), "{out}");
    assert!(
        out.contains("arm/state") && out.contains("test.State"),
        "{out}"
    );
    stop.store(true, Ordering::Relaxed);

    let mut player = kin(d, "p", play, port)
        .arg("bag")
        .arg("play")
        .arg(&bag)
        .args(["--delay", "4", "--restamp"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let first = read_address(player.stderr.take().unwrap(), "playing ");
    ep.wait_announce(&first, T).unwrap();
    let mut c = GraphClient::connect_network(&ep, &first, T).unwrap();
    c.subscribe(
        0,
        &Delivery {
            reliability: Some(Reliability::Every),
            ..Delivery::default()
        },
        T,
    )
    .unwrap();
    let mut got = 0;
    while got < 10 {
        let Some(v) = c.recv(T).unwrap() else {
            break;
        };
        assert_eq!(v.data.len(), 12);
        got += 1;
    }
    assert_eq!(got, 10);
    assert!(player.wait().unwrap().success());

    // topic pub: a value written as text, read by a subscriber here.
    let mut publisher = kin(d, "q", publ, port)
        .args([
            "topic",
            "pub",
            "cli/state",
            "test.State",
            "{n: 7, x: -1.25}",
        ])
        .args(["--rate", "20", "--limit", "100", "--types"])
        .arg(d.join("test.kin"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let q = read_address(publisher.stderr.take().unwrap(), "publishing ");
    ep.wait_announce(&q, T).unwrap();
    let mut c = GraphClient::connect_network(&ep, &q, T).unwrap();
    c.subscribe(0, &Delivery::default(), T).unwrap();
    let v = c.recv(T).unwrap().expect("a value");
    let s = Schema::parse(SCHEMA).unwrap();
    assert_eq!(
        s.decode("test.State", &v.data).unwrap().to_string(),
        "{x: -1.25, n: 7}"
    );
    let _ = publisher.kill();
    let _ = publisher.wait();
}

/// The address in a `<prefix><address>/<topic>` line on `stderr` (the rest is drained).
fn read_address(
    stderr: impl std::io::Read + Send + 'static,
    prefix: &str,
) -> kin_net::identity::Address {
    use std::io::BufRead;
    let mut lines = std::io::BufReader::new(stderr).lines();
    let mut seen = String::new();
    let addr = loop {
        let l = lines
            .next()
            .unwrap_or_else(|| panic!("no address line; stderr:\n{seen}"))
            .unwrap();
        seen.push_str(&l);
        seen.push('\n');
        if let Some(rest) = l.strip_prefix(prefix) {
            let hex = rest.split('/').next().unwrap();
            break kin_net::identity::Address::from_hex(hex).unwrap();
        }
    };
    thread::spawn(move || for _ in lines {});
    addr
}
