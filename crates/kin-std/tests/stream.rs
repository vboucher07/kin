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
        kind: IfaceKind::Stream { target },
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
fn exchange(srv: Endpoint, client: &Endpoint, dest: &Address, len: usize) {
    let h = thread::spawn(move || {
        let conn = srv.accept_timeout(T).unwrap();
        let mut s = conn.accept_stream_timeout(T).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let reply: Vec<u8> = got.iter().map(|b| b ^ 0x5a).collect();
        s.write_all(&reply).unwrap();
        s.finish().unwrap();
        conn.wait_closed(Some(T)).unwrap();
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
    exchange(srv, &client, &dest, 1 << 20);
    let _ = std::fs::remove_file(path);
}

#[test]
fn over_a_command() {
    let path = sock("exec");
    let (srv, dest) = serve_on(&path, 3);
    // This test binary, re-run with only `link_helper`, is the far end (`kin link PATH`).
    let exe = std::env::current_exe().unwrap();
    let cmd = format!(
        "{HELPER_ENV}={} exec {} --exact link_helper --nocapture --test-threads=1 -q",
        path.display(),
        exe.display()
    );
    let client = bind(
        4,
        stream("x", StreamTarget::Exec(vec!["sh".into(), "-c".into(), cmd])),
    );
    client.wait_announce(&dest, T).unwrap();
    exchange(srv, &client, &dest, 256 << 10);
    let _ = std::fs::remove_file(path);
}

/// Not a test of its own: `kin link` for [`over_a_command`]. The test harness's own lines on
/// stdout ("running 1 test") reach the far node too; its deframer drops them.
#[test]
fn link_helper() {
    if let Some(p) = std::env::var_os(HELPER_ENV) {
        let _ = kin_std::iface::stream::link_stdio(Path::new(&p));
    }
}
