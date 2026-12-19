//! Stream interfaces (`kin_std::iface::stream`): two nodes over a Unix socket, and over a
//! command's stdin/stdout (this test binary re-run as `kin link`).
#![cfg(unix)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use kin_net::identity::Address;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::iface::stream::StreamTarget;
use kin_std::iface::{IfaceConfig, IfaceKind};

const APP: &str = "test.stream";
const T: Duration = Duration::from_secs(10);
/// Set for the re-run helper: the socket it joins its stdio to.
const HELPER_ENV: &str = "KIN_TEST_LINK_SOCKET";

fn stream(name: &str, target: StreamTarget) -> IfaceConfig {
    IfaceConfig {
        name: name.into(),
        kind: IfaceKind::Stream { target, node: None },
        rate: None,
        cost: None,
        relay: true,
        relay_share: None,
        relay_policy: kin_net::node::RelayPolicy::Cap,
        mtu: None,
        key_file: None,
        area: None,
        arq: false,
    }
}

fn bind(seed: u8, iface: IfaceConfig) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.interfaces = vec![iface];
    Endpoint::bind(cfg).unwrap()
}

fn sock(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("kin-stream-{tag}-{}.sock", std::process::id()))
}

/// The server answers one stream with the bytes XORed; the client checks the answer.
/// `lossy`: the line can lose frames (the multi-drop hub's collisions), so the client's close
/// may never reach the server, which then stops waiting for it after `T`. A close isn't
/// retransmitted; the client has checked the answer by then.
fn exchange(srv: Endpoint, client: &Endpoint, dest: &Address, len: usize, lossy: bool) {
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let reply: Vec<u8> = got.iter().map(|b| b ^ 0x5a).collect();
        s.write_all(&reply).unwrap();
        s.finish().unwrap();
        let closed = conn.wait_closed(Some(T));
        if !lossy {
            closed.unwrap();
        }
    });
    let conn = client.connect(dest, T).unwrap();
    let mut s = conn.open_stream().unwrap();
    let req: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
    s.write_all(&req).unwrap();
    s.finish().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert!(
        got.iter().zip(&req).all(|(g, r)| *g == r ^ 0x5a) && got.len() == len,
        "reply corrupted"
    );
    conn.close().unwrap();
    h.join().unwrap();
}

fn serve_on(path: &Path, seed: u8) -> (Endpoint, Address) {
    let srv = bind(seed, stream("l", StreamTarget::Listen(path.to_path_buf())));
    assert_eq!(srv.interfaces()[0].kind, "stream");
    let dest = srv.add_destination(APP).unwrap();
    srv.announce_every(&dest, b"", Duration::from_millis(100))
        .unwrap();
    (srv, dest.address)
}

#[test]
fn over_a_unix_socket() {
    let path = sock("unix");
    let (srv, dest) = serve_on(&path, 1);
    let client = bind(2, stream("c", StreamTarget::Connect(path.clone())));
    client.wait_announce(&dest, T).unwrap();
    exchange(srv, &client, &dest, 1 << 20, false);
    let _ = std::fs::remove_file(path);
}

#[test]
fn over_a_command() {
    let path = sock("exec");
    let (srv, dest) = serve_on(&path, 3);
    // This test binary, re-run with only `link_helper`, is the far end (`kin link PATH`).
    let exe = std::env::current_exe().unwrap();
    let cmd = format!(
        "{HELPER_ENV}={} exec {}{} --exact link_helper --nocapture --test-threads=1 -q",
        path.display(),
        runner_prefix(),
        exe.display()
    );
    let client = bind(
        4,
        stream("x", StreamTarget::Exec(vec!["sh".into(), "-c".into(), cmd])),
    );
    client.wait_announce(&dest, T).unwrap();
    exchange(srv, &client, &dest, 256 << 10, false);
    let _ = std::fs::remove_file(path);
}

/// The cargo runner the tests run under, with a trailing space, or nothing. Cross-tests run
/// through one (`CARGO_TARGET_<TRIPLE>_RUNNER=qemu-arm`), and a foreign binary can only be
/// re-run through it: without binfmt registration the shell can't execute it directly.
fn runner_prefix() -> String {
    std::env::vars()
        .find(|(k, _)| k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        .map(|(_, v)| format!("{v} "))
        .unwrap_or_default()
}

/// Not a test of its own: `kin link` for [`over_a_command`]. The test harness's own lines on
/// stdout ("running 1 test") reach the far node too; its deframer drops them.
#[test]
fn link_helper() {
    if let Some(p) = std::env::var_os(HELPER_ENV) {
        let _ = kin_std::iface::stream::link_stdio(Path::new(&p));
    }
}

/// A shared line: every chunk any node writes reaches every node, the writer too (a two-wire
/// RS-485 adapter hears itself).
fn line_hub(path: PathBuf, nodes: usize) {
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let conns: Vec<_> = (0..nodes).map(|_| l.accept().unwrap().0).collect();
    let all: std::sync::Arc<Vec<_>> = std::sync::Arc::new(
        conns
            .iter()
            .map(|c| std::sync::Mutex::new(c.try_clone().unwrap()))
            .collect(),
    );
    for mut c in conns {
        let all = all.clone();
        thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok(k) = c.read(&mut b) {
                if k == 0 {
                    break;
                }
                for o in all.iter() {
                    let _ = o.lock().unwrap().write_all(&b[..k]);
                }
            }
        });
    }
}

#[test]
fn multidrop_four_nodes() {
    let p = sock("bus");
    let _ = std::fs::remove_file(&p);
    let hub = {
        let p = p.clone();
        thread::spawn(move || line_hub(p, 4))
    };
    while !p.exists() {
        thread::sleep(Duration::from_millis(10));
    }
    let node = |seed: u8, n: u8| {
        let mut i = stream("bus", StreamTarget::Connect(p.clone()));
        i.kind = IfaceKind::Stream {
            target: StreamTarget::Connect(p.clone()),
            node: Some(n),
        };
        i.rate = Some(50_000_000);
        bind(seed, i)
    };
    let (a, b, c, d) = (node(31, 1), node(32, 2), node(33, 3), node(34, 4));
    hub.join().unwrap();
    let da = a.add_destination(APP).unwrap();
    a.announce_every(&da, b"", Duration::from_millis(200))
        .unwrap();
    let db = b.add_destination(APP).unwrap();
    b.announce_every(&db, b"", Duration::from_millis(200))
        .unwrap();
    c.wait_announce(&db.address, T).unwrap();
    d.wait_announce(&da.address, T).unwrap();
    // Two transfers at once between different pairs on the one line: collisions are
    // recovered, and each node only takes the frames addressed to it.
    let t = thread::spawn(move || exchange(b, &c, &db.address, 128 << 10, true));
    exchange(a, &d, &da.address, 128 << 10, true);
    t.join().unwrap();
    let _ = std::fs::remove_file(&p);
}
