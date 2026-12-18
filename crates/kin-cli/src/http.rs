//! `kin serve-http` and `kin fetch`: the `kin.http` service of docs/rtr-web.md §2 (step R0),
//! so an existing web app can be reached at `kin://<node>/` without changing it.
//!
//! # Wire
//!
//! Nothing of our own: every stream a client opens carries one plain HTTP/1.x exchange (request
//! bytes up, response bytes down; the client may send several requests on one stream if the
//! web app keeps the connection alive). The server connects each stream to a new TCP connection
//! to `--to HOST:PORT` and copies both ways, half-close preserved. When it refuses or can't
//! reach the app it answers with a short HTTP error response itself (403, 502), so a browser
//! shows a real error page.
//!
//! # Access
//!
//! Like `serve-forward` and `serve-files`: the allow file (default
//! `~/.config/kin/http_allow`, same format) lists the initiators' Ed25519 public keys
//! (`kin id show`); `host:port` patterns are ignored. Without an allow file every request is
//! denied, unless `--open` lets anyone reach the app (for public pages). The client's identity
//! is not passed to the web app yet.
//!
//! # Client (`kin fetch`)
//!
//! `kin fetch <kin://name/path> [--out FILE] [--watch]`: resolves the name (`site.rs`: a node
//! address or alias, a site ID, a site petname or a domain), then waits for the node's announce
//! (any of its addresses) and derives its other addresses from the announced key. For `kin://` it uses
//! `kin.web` when the node announces it (`serve_web::fetch`: pages are printed as trees,
//! `--watch` subscribes); otherwise, and for `kin+http://`, it sends `GET` over `kin.http` as
//! HTTP/1.0 (so the reply is never chunked), prints the status line to stderr and the body to
//! stdout or `FILE`. A status of 400 or more is an error.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kin_apps::config::AllowList;
use kin_apps::web::proto::Event;
use kin_apps::web::url::{KinUrl, Node, Scheme};
use kin_apps::web::{SERVICE_HTTP, SERVICE_WEB};
use kin_net::identity::{Address, NameHash, PqId, PublicKey};
use kin_std::endpoint::{Connection, Endpoint, Stream};

use crate::forward::{
    config_dir, connect_tcp, flag_pairs, last_flag, load_aliases, load_allow, x25519_allow,
};
use crate::site::{self, Resolved};
use crate::{Opts, Result};

const REANNOUNCE: Duration = Duration::from_secs(300);
const DISCOVER: Duration = Duration::from_secs(10);
/// How long `kin fetch` waits for a node's `kin.web` announce before using `kin.http`.
const WEB_PROBE: Duration = Duration::from_secs(3);

/// What the server enforces.
#[derive(Debug)]
pub struct HttpCfg {
    pub host: String,
    pub port: u16,
    /// Anyone may connect.
    pub open: bool,
    /// Keyed by the initiators' X25519 keys.
    pub allow: AllowList,
    pub allow_path: String,
}

fn log(msg: impl AsRef<str>) {
    eprintln!("serve-http: {}", msg.as_ref());
}

/// A minimal HTTP/1.1 response with a text body and `Connection: close`.
pub fn error_response(code: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn answer(s: &Stream, resp: &[u8]) {
    let _ = (&*s).write_all(resp);
    let _ = s.finish();
}

fn handle_stream(s: Stream, key: Option<([u8; 32], Option<[u8; 32]>)>, cfg: &HttpCfg) {
    if !cfg.open && !key.is_some_and(|(k, q)| cfg.allow.contains(&k, q.as_ref())) {
        if cfg.allow.is_empty() {
            log(format!(
                "denied: allow list is empty (create {} with lines `<initiator public key from `kin id show`>`, or use --open)",
                cfg.allow_path
            ));
        } else {
            log(format!("denied: initiator not in {}", cfg.allow_path));
        }
        return answer(
            &s,
            &error_response(
                403,
                "Forbidden",
                "This node does not allow your identity.\n",
            ),
        );
    }
    match connect_tcp(&cfg.host, cfg.port) {
        Ok(tcp) => pump_http(tcp, s),
        Err(e) => {
            log(format!("connect {}:{}: {e}", cfg.host, cfg.port));
            answer(
                &s,
                &error_response(
                    502,
                    "Bad Gateway",
                    "The web app behind this node is not reachable.\n",
                ),
            );
        }
    }
}

/// Like `forward::pump`, except that the end of the client's request doesn't half-close the
/// TCP connection to the web app: some servers drop a request whose client half-closed
/// (Kestrel, so Jellyfin, answers nothing). The connection ends when the web app closes it.
fn pump_http(tcp: TcpStream, s: Stream) {
    let _ = tcp.set_nodelay(true);
    let (Ok(mut tcp_w), Ok(mut s_r)) = (tcp.try_clone(), s.try_clone()) else {
        return;
    };
    thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match s_r.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tcp_w.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut tcp = tcp;
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match tcp.read(&mut buf) {
            Ok(0) | Err(_) => {
                let _ = s.finish();
                let _ = tcp.shutdown(Shutdown::Both);
                return;
            }
            Ok(n) => {
                if (&s).write_all(&buf[..n]).is_err() {
                    let _ = tcp.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    }
}

fn serve_connection(c: Connection, cfg: Arc<HttpCfg>) {
    let key = c
        .info()
        .and_then(|i| i.peer_static.map(|k| (k, i.peer_pq.map(|q| q.0))));
    while let Ok(s) = c.accept_stream() {
        let cfg = cfg.clone();
        thread::spawn(move || handle_stream(s, key, &cfg));
    }
}

/// Accepts connections on `ep` and serves them. Returns only when the endpoint dies.
pub fn serve_loop(ep: &Endpoint, cfg: Arc<HttpCfg>) -> io::Result<()> {
    loop {
        let c = ep.accept()?;
        let cfg = cfg.clone();
        thread::spawn(move || serve_connection(c, cfg));
    }
}

/// `host:port` (IPv6 hosts in brackets).
fn parse_target(s: &str) -> Result<(String, u16)> {
    let (h, p) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("--to {s:?}: expected HOST:PORT"))?;
    let h = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h);
    let port = p
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("--to {s:?}: bad port"))?;
    if h.is_empty() {
        return Err(format!("--to {s:?}: empty host"));
    }
    Ok((h.to_string(), port))
}

/// `kin serve-http --to HOST:PORT [--allow-file PATH] [--open]`
pub fn serve(o: &Opts, args: &[&str]) -> Result<()> {
    let open = args.contains(&"--open");
    let rest: Vec<&str> = args.iter().copied().filter(|a| *a != "--open").collect();
    let pairs = flag_pairs(&rest, &["--to", "--allow-file"])?;
    let (host, port) =
        parse_target(last_flag(&pairs, "--to").ok_or("serve-http needs --to HOST:PORT")?)?;
    let path = match last_flag(&pairs, "--allow-file") {
        Some(p) => PathBuf::from(p),
        None => config_dir()
            .ok_or("no config dir: set HOME or --allow-file")?
            .join("http_allow"),
    };
    let allow = load_allow(&path)?;
    let cfg = Arc::new(HttpCfg {
        host,
        port,
        open,
        allow: allow.as_ref().map(x25519_allow).unwrap_or_default(),
        allow_path: path.display().to_string(),
    });
    let cores = thread::available_parallelism().map_or(1, |n| n.get());
    let ep = crate::endpoint(
        o,
        o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4)),
    )?;
    let dest = crate::add_destination(o, &ep, SERVICE_HTTP).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE)
        .map_err(crate::io_err)?;
    println!(
        "serving {SERVICE_HTTP} {} on {} → http://{}:{}",
        dest.address,
        crate::bound_on(&ep),
        cfg.host,
        cfg.port
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    if open {
        println!("--open: any identity may connect");
    } else {
        match &allow {
            None => log(format!(
                "no allow file at {}: every request will be denied. Add lines `<initiator public key (kin id show)>`, or use --open",
                path.display()
            )),
            Some(a) if a.is_empty() => log(format!(
                "{} lists no keys: every request will be denied",
                path.display()
            )),
            Some(a) => println!("{} initiator key(s) allowed ({})", a.len(), path.display()),
        }
    }
    serve_loop(&ep, cfg).map_err(crate::io_err)
}

#[cfg(test)]
use kin_web::http::Head;
pub use kin_web::http::{get, split_response};

/// The key and post-quantum ID (version-2 addresses) of the node that `addr` (any of its
/// destinations) belongs to, from its announce.
pub fn node_key(ep: &Endpoint, addr: &Address) -> Result<(PublicKey, Option<PqId>)> {
    let a = ep
        .wait_announce(addr, DISCOVER)
        .map_err(|e| format!("{e}\n{}", crate::no_announce_hint()))?;
    Ok((a.public_key, a.pq_id))
}

/// The `kin.http` address of the node that `addr` (any of its destinations) belongs to.
#[cfg(test)]
pub fn http_address(ep: &Endpoint, addr: &Address) -> Result<Address> {
    let (key, pq) = node_key(ep, addr)?;
    Ok(Address::derive_any(
        &key,
        pq.as_ref(),
        &NameHash::of(SERVICE_HTTP),
    ))
}

/// `kin fetch <kin://node/path> [--out FILE] [--aliases PATH]`
pub fn fetch(o: &Opts, args: &[&str]) -> Result<()> {
    let (url, rest) = args
        .split_first()
        .ok_or("usage: fetch <kin://node/path> [--out FILE]")?;
    let watch = rest.contains(&"--watch");
    let rest: Vec<&str> = rest.iter().copied().filter(|a| *a != "--watch").collect();
    let pairs = flag_pairs(&rest, &["--out", "--aliases", "--event"])?;
    // `--event NAME[=VALUE]` (repeatable): sent after the first page; implies --watch.
    let events: Vec<Event> = pairs
        .iter()
        .filter(|(k, _)| *k == "--event")
        .map(|(_, v)| {
            let (name, value) = v.split_once('=').unwrap_or((v, ""));
            Event {
                name: name.to_string(),
                value: value.to_string(),
                form: Vec::new(),
            }
        })
        .collect();
    let url = KinUrl::parse(url).map_err(|e| format!("{url}: {e}"))?;
    let host = match &url.node {
        Node::Address(a) => kin_apps::to_hex(a),
        Node::Alias(n) => n.clone(),
    };
    let aliases = load_aliases(last_flag(&pairs, "--aliases"))?;
    let store = site::store().ok_or("no config dir: set HOME")?;
    let ep = crate::client(o)?;
    let key = match site::resolve(&ep, &host, &aliases, &store, None)? {
        Resolved::Node(addr) => node_key(&ep, &addr)?,
        Resolved::Site { site, serving, how } => {
            eprintln!("site {} ({how})", kin_apps::web::base32_encode(&site));
            // The best serving node; its locations become peers so its announces reach us.
            let s = &serving[0];
            site::add_locations(&ep, &s.locations);
            // Site records carry no post-quantum ID yet (m55-pq-records): version-1 addresses.
            (PublicKey(s.key), None)
        }
    };
    let (key, pq) = key;
    if url.scheme == Scheme::Kin {
        let web = Address::derive_any(&key, pq.as_ref(), &NameHash::of(SERVICE_WEB));
        if ep.wait_announce(&web, WEB_PROBE).is_ok() {
            return crate::serve_web::fetch(
                &ep,
                &web,
                &url.request_target(),
                last_flag(&pairs, "--out"),
                watch || !events.is_empty(),
                &events,
            );
        }
        eprintln!("note: the node serves no {SERVICE_WEB}, using {SERVICE_HTTP}");
    }
    if watch || !events.is_empty() {
        return Err("--watch and --event need kin.web".into());
    }
    let http = Address::derive_any(&key, pq.as_ref(), &NameHash::of(SERVICE_HTTP));
    let (c, _) = crate::connect(&ep, &http)?;
    let resp = get(&c, &host, &url.request_target()).map_err(|e| format!("request: {e}"))?;
    let _ = c.close();
    let (head, body) = split_response(&resp).ok_or("the node's answer is not an HTTP response")?;
    eprintln!("{}", head.line);
    match last_flag(&pairs, "--out") {
        Some(p) => std::fs::write(p, body).map_err(|e| format!("{p}: {e}"))?,
        None => io::stdout()
            .write_all(body)
            .map_err(|e| format!("stdout: {e}"))?,
    }
    if head.status >= 400 {
        return Err(format!("HTTP {}", head.status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::bind;
    use std::io::Read;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};

    const T: Duration = Duration::from_secs(20);

    fn lo(ep: &Endpoint) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
    }

    /// A tiny web app: answers every request with its request line in the body.
    fn web_app() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                thread::spawn(move || {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut b) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&b[..n]),
                        }
                    }
                    let line = String::from_utf8_lossy(&req)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let body = format!("{line}\n");
                    let resp = format!(
                        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = c.write_all(resp.as_bytes());
                });
            }
        });
        port
    }

    /// A web app like Kestrel (Jellyfin's server): it drops a request whose client half-closed
    /// the connection before the answer.
    fn half_close_sensitive_app() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                thread::spawn(move || {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut b) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&b[..n]),
                        }
                    }
                    thread::sleep(Duration::from_millis(200));
                    c.set_nonblocking(true).unwrap();
                    if let Ok(0) = c.read(&mut b) {
                        return; // half-closed: drop it
                    }
                    c.set_nonblocking(false).unwrap();
                    let _ = c.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        port
    }

    /// A running serve-http in front of `port`; returns a client endpoint and another
    /// destination address of the server's node (so the client has to derive `kin.http`).
    fn setup(port: u16, open: bool, allow_client: bool) -> (Endpoint, Address) {
        let client = bind(11, Vec::new());
        let server = bind(12, vec![lo(&client)]);
        let other = server.add_destination("kin.files").unwrap();
        server
            .announce_every(&other, b"", Duration::from_millis(100))
            .unwrap();
        let dest = server.add_destination(SERVICE_HTTP).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let text = if allow_client {
            kin_apps::to_hex(&client.public_key().0)
        } else {
            String::new()
        };
        let allow = AllowList::parse(&text).unwrap();
        let cfg = Arc::new(HttpCfg {
            host: "127.0.0.1".into(),
            port,
            open,
            allow: x25519_allow(&allow),
            allow_path: "test".into(),
        });
        thread::spawn(move || {
            let _ = serve_loop(&server, cfg);
        });
        (client, other.address)
    }

    fn fetch_on(ep: &Endpoint, any: &Address, target: &str) -> (Head, Vec<u8>) {
        let http = http_address(ep, any).unwrap();
        ep.wait_announce(&http, T).unwrap();
        let c = ep.connect(&http, T).unwrap();
        let resp = get(&c, "node", target).unwrap();
        let (h, b) = split_response(&resp).unwrap();
        (h, b.to_vec())
    }

    #[test]
    fn get_through_rtr_http() {
        let (client, any) = setup(web_app(), false, true);
        let (h, body) = fetch_on(&client, &any, "/videos?x=1");
        assert_eq!(h.status, 200);
        assert_eq!(body, b"GET /videos?x=1 HTTP/1.0\n");
    }

    #[test]
    fn web_apps_that_drop_half_closed_requests_still_answer() {
        let (client, any) = setup(half_close_sensitive_app(), false, true);
        let (h, body) = fetch_on(&client, &any, "/");
        assert_eq!(h.status, 200);
        assert_eq!(body, b"ok");
    }

    #[test]
    fn denied_and_unreachable_are_http_errors() {
        let (client, any) = setup(web_app(), false, false);
        assert_eq!(fetch_on(&client, &any, "/").0.status, 403);
        // A port nothing listens on.
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (client, any) = setup(dead, true, false);
        assert_eq!(fetch_on(&client, &any, "/").0.status, 502);
    }

    #[test]
    fn heads_and_targets() {
        let r = b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\nbody";
        let (h, b) = split_response(r).unwrap();
        assert_eq!(
            (h.status, h.line.as_str(), b),
            (404, "HTTP/1.1 404 Not Found", &b"body"[..])
        );
        assert!(split_response(b"HTTP/1.1 200 OK\r\n").is_none());
        assert!(split_response(b"SSH-2.0\r\n\r\n").is_none());
        assert_eq!(
            parse_target("127.0.0.1:8096").unwrap(),
            ("127.0.0.1".into(), 8096)
        );
        assert_eq!(parse_target("[::1]:80").unwrap(), ("::1".into(), 80));
        assert!(
            parse_target("host").is_err()
                && parse_target("h:0").is_err()
                && parse_target(":80").is_err()
        );
    }
}
