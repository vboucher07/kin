//! `kin`: the command-line tool for Kin, built on
//! [`kin_std::endpoint`] (each command binds an `Endpoint`; the listener serves each
//! connection and stream on its own thread).
//!
//! ```text
//! rtr [global options] id new|show
//! rtr [global options] listen [--name kin.files] [--dir DIR]
//! rtr [global options] peers [--wait SECS]
//! rtr [global options] msg  <address> <text>
//! rtr [global options] send <address> <file> [--sessions N]
//!                     (N sessions, each a node thread; default 1 under 64 MiB, else one per four
//!                     cores up to 3: `transfer.rs`)
//! rtr [global options] ping <address> [early] [--count N]
//! rtr [global options] trace <address>   (each relay on the path: its link, cost and queue)
//! rtr [global options] daemon [--system] [--socket PATH] [--socket-mode OCTAL]
//! rtr [global options] status [--interval SECS]
//!
//! global options:
//!   --identity PATH   identity seed file (default $KIN_IDENTITY, else the config file's
//!                     `identity`, else ~/.config/kin/identity; for `daemon --system`
//!                     the config's, else /var/lib/kin/identity)
//!   --config PATH     interfaces and identity from a config file (see
//!                     `kin_std::iface`); replaces --port's single UDP socket
//!   --port P          UDP port for unicast and broadcast (default 4243)
//!   --peer IP:PORT    also unicast announces to this address (repeatable), for networks that
//!                     don't pass broadcast
//!   --threads N       1: single-threaded; N >= 2: a receive thread plus N-1 node threads
//!                     (sessions spread over them; `kin_std::driver`). Default: 1, and
//!                     for `listen` 1 + min(4, cores - 1). Client commands use at most 2
//!                     (one session gains nothing from more: its crypto runs on one core),
//!                     except `send`: 1 + its sessions.
//!   --no-gso          send without UDP GSO
//!   --gso-loopback    use GSO only towards loopback peers (default: all peers)
//!   --socket PATH     the daemon's socket (default $XDG_RUNTIME_DIR/kin/daemon.sock,
//!                     then the system daemon's /run/kin/daemon.sock)
//!   --no-daemon       bind the UDP port even if a daemon is running (see `daemon.rs`)
//!
//! rtr serve-forward [--allow-file PATH]      serve `kin.forward` (default-deny allow file,
//!                                            default ~/.config/kin/forward_allow)
//! rtr serve-files --dir DIR [--allow-file PATH]
//!                                            serve `kintv.files` (browse/read DIR for rtv; see
//!                                            `files.rs`, default-deny allow file
//!                                            ~/.config/kin/files_allow)
//! rtr serve-http --to HOST:PORT [--allow-file PATH] [--open]
//!                                            serve `kin.http`: each stream is one HTTP connection
//!                                            to the web app at HOST:PORT (see `http.rs`; default-deny
//!                                            allow file ~/.config/kin/http_allow, or --open)
//! kin site new|sign|show|txt ...             site keys and signed site records (`site.rs`)
//! kin types check|canonical|gen|decode|ros   graph message type schemas (`types.rs`)
//! kin zone ... / resolve / dial / emergency   global names: registries, root list (`zone.rs`)
//! rtr serve-web --dir DIR [--allow-file PATH] [--open] [--site RECORD]
//!                                            serve `kin.web` from a `web build` output (`serve_web.rs`)
//! kin fetch <kin://node/path> [--out FILE] [--watch] [--event NAME[=VALUE]]...
//!                                            GET over `kin.web` (else `kin.http`), or subscribe
//! rtr web build <SRC> [--out DIR]            compile `.rwt` pages and themes to RWP (`web.rs`)
//! rtr web show <FILE.rwp>                    decode, validate and print an RWP document
//! rtr web dashboard [--open] [--allow-file PATH]  a live page of this node's status (`dashboard.rs`)
//! rtr forward [--aliases PATH] (-L|-U [bind:]lport:<addr|alias>:host:port)...
//!   TCP (-L) / UDP (-U) port forwarding to a node's `kin.forward`, like `ssh -L`
//! rtr socks [--listen 127.0.0.1:1080]        SOCKS5 proxy for `<addr|alias>.kin` names only
//! rtr alias list | add|set <name> <address> | rm <name>
//!                                            alias file (default ~/.config/kin/aliases)
//! (see `forward.rs`, `socks.rs`)
//!
//! kin pipe send <addr|alias> [--deadline MS] [--keyframe-deadline MS] [--bulk FILE] [--min-rate RATE] [--reconnect]
//! kin pipe recv [--name kin.pipe] [--reconnect]
//!   live MPEG-TS from stdin to stdout as one message per video frame (see `pipe.rs`)
//!
//! rtr bench [--conns N] [--size MiB] [--threads N] [--client-threads N] [--relay]
//!   in-process loopback benchmark (see `bench.rs`); --relay puts a relay endpoint in between
//! ```
//!
//! # Application protocol (M1, `kin.files` destinations)
//!
//! Datagrams start with a kind byte:
//! - `M` + UTF-8 text: a message. The listener prints it and answers `A`.
//! - `P` + 8 bytes: ping. The listener answers `Q` + the same 8 bytes.
//!
//! A file is sent on a stream the client opens:
//!
//! ```text
//! "KINF" | version u8 = 1 | size u64 LE | name length u16 LE | name (UTF-8) | size bytes of data | FIN
//! ```
//!
//! The name is a plain file name (no `/`, not `.` or `..`, 1–255 bytes). The receiver writes
//! `<dir>/<name>.part`, renames it to `<dir>/<name>` once exactly `size` bytes and the FIN have
//! arrived, and then finishes its own direction of the stream: that empty FIN is the sender's
//! end-to-end confirmation. On any error the receiver closes the session instead.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant as StdInstant};

use kin_net::identity::{Address, Identity, NameHash};
use kin_std::daemon::{SYSTEM_CONFIG, SYSTEM_IDENTITY};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{AreaSetup, Connection, Destination, Endpoint, EndpointConfig};
use kin_std::identity_file;
use kin_std::iface::{IfaceConfig, IfaceInfo, NetConfig};
use kin_std::udp::DEFAULT_PORT;

const DEFAULT_NAME: &str = "kin.files";
/// Servers announce this often; clients that start later find them with path requests.
pub(crate) const REANNOUNCE: Duration = Duration::from_secs(300);
const DISCOVER: Duration = Duration::from_secs(10);
/// Handshake limit after the announce was heard (the node retries at 1, 2, 4, 8 s).
const HANDSHAKE: Duration = Duration::from_secs(20);

mod area;
mod bench;
mod daemon;
mod dashboard;
mod dump;
mod files;
mod forward;
mod fw;
mod fw_lms;
mod graph;
mod http;
mod mailbox;
mod pairing;
mod pipe;
mod serve_web;
mod site;
mod socks;
mod token;
mod transfer;
mod tun;
mod tun_dns;
mod types;
mod web;
mod zone;

const USAGE: &str =
    "usage: kin [-V|--version] [--identity PATH] [--config PATH] [--port P] [--peer IP:PORT]... [--threads N] [--no-gso] [--gso-loopback] <command>
commands:
  id new | id show
  token issue AUDIENCE HOLDER RESOURCE ACTIONS EXPIRES DEPTH --out FILE
  token narrow PARENT HOLDER RESOURCE ACTIONS EXPIRES DEPTH --out FILE
  token inspect FILE | token revocations GENERATION --out FILE [SERIAL ...] | token install DIR FILE
  token clock SEQUENCE --out FILE
  listen [--name kin.files] [--dir DIR]
  peers [--wait SECS]
  msg <address> <text>
  send <address> <file> [--sessions N]   (default: 1 under 64 MiB, else one per 4 cores, up to 3)
  daemon --mailbox DIR --issuer KEY --revocations DIR [--quota BYTES] [--sender-quota BYTES]
  send --mailbox HOME RECIPIENT_KEY FILE --token FILE --expires UNIX_SECONDS
  mail HOME --out DIR
  ping <address> [early] [--count N]
  trace <address>   (each relay on the path to it: link rate, cost, queue delay, RTT)
  daemon [--system] [--socket PATH] [--socket-mode OCTAL] [--pairable [--pair-code-file PATH]]
         (others use it unless --no-daemon; --pairable: get a missing network key by pairing first)
  pair <CODE> [--device IP:PORT] [--wait SECS]   (home node: let a pairable device in, with its code)
  status [--interval SECS]   (the daemon's interfaces, paths and relayed sessions)
  netkey new <file>   (a network key for `key-file=`; copy it to each node, or pair them)
  area new <KEYFILE> | area cert <KEYFILE> <NODE KEY> [--days N] [--out FILE] | area show [CERTFILE]
       (areas: an area key, a boundary's certificate for `area-cert`, what a node or certificate says)
  dht status | dht lookup <address> [--wait SECS]   (a boundary's DHT node; look a destination up)
  bench [--conns N] [--size MiB] [--client-threads N] [--relay]
  serve-forward [--allow-file PATH]
  serve-forward --issuer KEY --revocations DIR --grant NAME=tcp@HOST:PORT (tcp, udp or tcp,udp)
  forward --token FILE (-L|-U [bind:]local_port)...
  serve-files --dir DIR [--allow-file PATH]
  serve-http --to HOST:PORT [--allow-file PATH] [--open]   (an existing web app at kin://<node>/)
  site new <KEYFILE> | site sign <SPEC> --key <KEYFILE> [--out FILE] [--rotate-from KEYFILE] | site show|txt <RECORD>
  zone init <DIR> <ZONE> --key K | zone grant <DIR> <LABEL> <HOLDER KEY> --key K [--recovery KEY] [--days N] [--hint H]...
       | zone handover <DIR> <LABEL> <NEW KEY> <HANDOVER> --key K | zone submit <DIR> <REQUEST> --key K | zone tick <DIR> --key K
       | zone list <DIR> | zone handover-sign <NEW KEY> --key OLDKEY | zone recover-sign <NAME> <NEW KEY> --key RECOVERYKEY
       | zone cancel-sign <NAME> --key HOLDERKEY | zone root <SPEC> --out FILE | zone root-sign <FILE> --key K
       | zone key <KEYFILE> | zone root-show <FILE> | zone install-root <FILE>   (global names: registries, grants, the root list)
       | zone init ... [--scripts latin,cyrillic] | zone scripts <DIR> [SCRIPT]... | zone tick <DIR> --key K [--every SECS]
       | zone claim-sign <NAME> --key K (--dns | --number [--code CODE]) [--recovery KEY] [--out FILE] | zone send <FILE>
       | zone watch <ZONE> [LABEL]... | zone heads   (claims by proof of control; watching zone logs)
  resolve <NAME> [--service S]   (a global name, through its grants)
  dial <DIGITS> [--home tel.ca] [--names-only]   (a phone number: its names, each resolved for `call`)
  emergency   (who answers calls for help here: the town this area names, or one remembered)
  link <SOCKET>   (join stdin/stdout to a stream interface's listen= socket: the far end of `iface NAME stream -- ssh HOST kin link SOCKET`)
  dump <FILE.pcap> [--udp-port P] [--label-len N] [--hex] [--max N]   (decode the Kin packets in a capture)
  types check|canonical|bundle|gen|decode <SCHEMA>... | types ros <PATH>...   (graph message types)
  graph [NODE] [--site FILE|SITE-ID] [--duration SECS]   (graph nodes, topics, services, actions)
  topic echo|hz|bw NODE/TOPIC [--limit N] [--latest] [--history N] [--hex] | topic pub TOPIC TYPE VALUE [--rate HZ] [--limit N]
  call NODE/SERVICE REQUEST | action send NODE/ACTION GOAL [--cancel-after SECS]
  bag record NODE/PATTERN... --out FILE [--duration SECS] [--limit N] | bag play FILE [--speed X] [--loop] [--restamp] | bag info FILE
    (graph commands take --types SCHEMA, repeatable; values are text like {x: 1.5, name: \"a\"})
  tun [--dev kin0] [--mtu 1280] [--idle 120] [--no-setup] [--no-dns] [--dns-port N] [--no-offload] | tun addr [ADDRESS]   (IPv6 over Kin TUN on Linux)
  serve-web --dir DIR [--allow-file PATH] [--open] [--site RECORD] [--zone ZONEDIR]   (pages built by `web build`, at kin://<node>/)
  fetch <kin://node/path> [--out FILE] [--aliases PATH] [--watch] [--event NAME[=VALUE]]...
  web build <SRC> [--out DIR] | web show <FILE.rwp>   (compile .rwt pages, inspect RWP)
  web dashboard [--open] [--allow-file PATH]   (a live status page: kin fetch --watch kin://<node>/)
  forward [--aliases PATH] (-L|-U [bind:]lport:<addr|alias>:host:port)...
  socks [--listen 127.0.0.1:1080] [--aliases PATH]
  alias list | alias add|set <name> <address> | alias rm <name>
  pipe send <addr|alias> [--deadline MS] [--keyframe-deadline MS] [--bulk FILE] [--min-rate RATE] [--reconnect]
  pipe recv [--name kin.pipe] [--reconnect]";

pub(crate) type Result<T> = std::result::Result<T, String>;

pub(crate) struct Opts {
    identity: Option<PathBuf>,
    config: Option<PathBuf>,
    ifaces: Vec<IfaceConfig>,
    /// `trace off` in the config: answer no trace probes.
    no_trace: bool,
    /// The config file's `address-v2`, `announce-chain` (default: as `address-v2`) and `pq-auth`.
    address_v2: bool,
    announce_chain: bool,
    pq_auth: bool,
    port: u16,
    peers: Vec<SocketAddr>,
    name: String,
    dir: PathBuf,
    wait: u64,
    count: u32,
    threads: Option<usize>,
    /// `send --sessions N` (`transfer.rs`).
    sessions: Option<usize>,
    no_gso: bool,
    socket: Option<PathBuf>,
    socket_mode: Option<u32>,
    system: bool,
    no_daemon: bool,
    client_threads: usize,
    conns: usize,
    size_mib: u64,
    bench_relay: bool,
    /// `daemon --pairable`: pair first if a key file is missing (`pairing.rs`).
    pairable: bool,
    pair_code_file: Option<PathBuf>,
    /// `pair --device`: skip looking for pairable devices.
    device: Option<SocketAddr>,
    /// Areas and the DHT, from the config file (M5).
    area: AreaSetup,
    /// `emergency <TOWN>` in the config: serve `kin.emergency` for the area.
    emergency: Option<String>,
    /// `names on` in the config: serve `kin.names` for the area.
    names: bool,
    /// `--global`: the destinations this command hosts are global (published in the DHT).
    global: bool,
    args: Vec<String>,
}

fn parse_args() -> Result<Opts> {
    let mut o = Opts {
        identity: None,
        config: None,
        ifaces: Vec::new(),
        no_trace: false,
        address_v2: true,
        announce_chain: false,
        pq_auth: true,
        port: DEFAULT_PORT,
        peers: Vec::new(),
        name: DEFAULT_NAME.into(),
        dir: PathBuf::from("."),
        wait: 6,
        count: 5,
        threads: None,
        sessions: None,
        no_gso: false,
        socket: None,
        socket_mode: None,
        system: false,
        no_daemon: false,
        client_threads: 1,
        conns: 1,
        size_mib: 1024,
        bench_relay: false,
        pairable: false,
        pair_code_file: None,
        device: None,
        area: AreaSetup::default(),
        emergency: None,
        names: false,
        global: false,
        args: Vec::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = |flag: &str| it.next().ok_or_else(|| format!("{flag} needs a value"));
        match a.as_str() {
            "--identity" => o.identity = Some(PathBuf::from(val("--identity")?)),
            "--config" => o.config = Some(PathBuf::from(val("--config")?)),
            "--port" => o.port = val("--port")?.parse().map_err(|_| "bad --port")?,
            "--peer" => o
                .peers
                .push(val("--peer")?.parse().map_err(|_| "bad --peer")?),
            "--name" => o.name = val("--name")?,
            "--dir" => o.dir = PathBuf::from(val("--dir")?),
            "--wait" => o.wait = val("--wait")?.parse().map_err(|_| "bad --wait")?,
            "--count" | "-c" => o.count = val("--count")?.parse().map_err(|_| "bad --count")?,
            "--sessions" => {
                o.sessions = Some(val("--sessions")?.parse().map_err(|_| "bad --sessions")?)
            }
            "--threads" => {
                o.threads = Some(val("--threads")?.parse().map_err(|_| "bad --threads")?)
            }
            "--client-threads" => {
                o.client_threads = val("--client-threads")?
                    .parse()
                    .map_err(|_| "bad --client-threads")?
            }
            "--no-gso" => o.no_gso = true,
            "--socket" => o.socket = Some(PathBuf::from(val("--socket")?)),
            "--socket-mode" => {
                o.socket_mode = Some(
                    u32::from_str_radix(&val("--socket-mode")?, 8)
                        .map_err(|_| "bad --socket-mode (octal, e.g. 660)")?,
                )
            }
            "--no-daemon" => o.no_daemon = true,
            "--global" => o.global = true,
            "--pairable" => o.pairable = true,
            "--pair-code-file" => o.pair_code_file = Some(PathBuf::from(val("--pair-code-file")?)),
            "--device" => {
                o.device = Some(
                    val("--device")?
                        .parse()
                        .map_err(|_| "bad --device (IP:PORT)")?,
                )
            }
            "--system" => o.system = true,
            "--gso-loopback" => {
                kin_std::sys::GSO_REMOTE.store(false, std::sync::atomic::Ordering::Relaxed)
            }
            "--conns" => o.conns = val("--conns")?.parse().map_err(|_| "bad --conns")?,
            "--relay" => o.bench_relay = true,
            "--size" => o.size_mib = val("--size")?.parse().map_err(|_| "bad --size")?,
            // Options of serve-forward / forward / socks / alias / pipe: parsed by their
            // modules.
            "--allow-file"
            | "--token"
            | "--mailbox"
            | "--expires"
            | "--sender-quota"
            | "--quota"
            | "--issuer"
            | "--grant"
            | "--revocations"
            | "--to"
            | "--site"
            | "--key"
            | "--rotate-from"
            | "--event"
            | "--out"
            | "--aliases"
            | "--listen"
            | "--deadline"
            | "--keyframe-deadline"
            | "--bulk"
            | "--min-rate"
            | "--interval"
            | "--dev"
            | "--mtu"
            | "--idle"
            | "--udp-port"
            | "--label-len"
            | "--max"
            | "--days"
            | "--recovery"
            | "--hint"
            | "--service"
            | "--home"
            | "--dns-port"
            | "--zone"
            | "--scripts"
            | "--every"
            | "--max-string"
            | "--max-sequence"
            | "--rate"
            | "--history"
            | "--types"
            | "--duration"
            | "--speed"
            | "--delay"
            | "--node"
            | "--cancel-after"
            | "--limit"
            | "--code" => {
                let v = val(&a)?;
                o.args.push(a);
                o.args.push(v);
            }
            // A flag without a value, for `pipe`, `tun`, `dump`, `dial` and the graph commands.
            "--reconnect" | "--open" | "--watch" | "--no-setup" | "--hex" | "--no-dns"
            | "--no-offload" | "--names-only" | "--dns" | "--number" | "--latest" | "--loop"
            | "--restamp" => o.args.push(a),
            "-h" | "--help" => return Err(USAGE.into()),
            "-V" | "--version" => {
                println!("kin {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}")),
            _ => o.args.push(a),
        }
    }
    // Identity: --identity, then $KIN_IDENTITY (not for the system daemon), then the
    // config file's, then the system daemon's or ~/.config/kin/identity.
    if o.identity.is_none() && !o.system {
        o.identity = std::env::var_os("KIN_IDENTITY").map(PathBuf::from);
    }
    if o.system && o.config.is_none() && Path::new(SYSTEM_CONFIG).exists() {
        o.config = Some(PathBuf::from(SYSTEM_CONFIG));
    }
    if let Some(p) = &o.config {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let c = NetConfig::parse(&text).map_err(|errs| {
            let lines: Vec<String> = errs
                .iter()
                .map(|e| format!("{}: {e}", p.display()))
                .collect();
            lines.join("\n")
        })?;
        if c.ifaces.is_empty() {
            return Err(format!("{}: no `iface` lines", p.display()));
        }
        if o.identity.is_none() {
            o.identity = c.identity.clone();
        }
        o.ifaces = c.ifaces.clone();
        o.no_trace = !c.trace;
        o.address_v2 = c.address_v2;
        o.announce_chain = c.announce_chain.unwrap_or(c.address_v2);
        o.pq_auth = c.pq_auth;
        o.emergency = c.emergency.clone();
        o.names = c.names;
        // A relative key file is next to the config file.
        let dir = p.parent().unwrap_or(Path::new(""));
        for i in &mut o.ifaces {
            if let Some(k) = &mut i.key_file
                && k.is_relative()
            {
                *k = dir.join(&*k);
            }
        }
        o.area = area::setup(&c, dir)?;
        if !c.relay {
            // `relay off`: this node forwards nothing for others, on any interface.
            for i in &mut o.ifaces {
                i.relay = false;
            }
        }
    }
    if o.system && o.identity.is_none() {
        o.identity = Some(PathBuf::from(SYSTEM_IDENTITY));
    }
    Ok(o)
}

/// Where `ep` listens, for startup lines: `UDP port N` for the plain single socket (or a
/// daemon), else the interface names (each gets its own line from [`print_interfaces`]).
pub(crate) fn bound_on(ep: &Endpoint) -> String {
    match ep.interfaces() {
        [] => format!("UDP port {}", ep.local_addr().port()),
        [i] if i.kind == "udp" => format!("UDP port {}", ep.local_addr().port()),
        all => {
            let names: Vec<&str> = all.iter().map(|i| i.name.as_str()).collect();
            format!(
                "interface{} {}",
                if all.len() == 1 { "" } else { "s" },
                names.join(", ")
            )
        }
    }
}

/// One line per interface, for servers' startup output (stderr, like [`print_identity`]).
pub(crate) fn print_interfaces(ifaces: &[IfaceInfo]) {
    for i in ifaces {
        let local = i.local.map_or_else(|| "-".into(), |a| a.to_string());
        eprintln!(
            "  iface {} {} {local}, {} bit/s, cost {}{}",
            i.name,
            i.kind,
            human_rate(i.rate),
            i.cost,
            if i.relay { "" } else { ", relay off" }
        );
    }
}

/// `1.5G`, `100M`, `50k`, `9600`.
pub(crate) fn human_rate(r: u64) -> String {
    for (div, suffix) in [(1_000_000_000, "G"), (1_000_000, "M"), (1_000, "k")] {
        if r >= div {
            let v = r as f64 / div as f64;
            return if r.is_multiple_of(div) {
                format!("{}{suffix}", r / div)
            } else {
                format!("{v:.1}{suffix}")
            };
        }
    }
    r.to_string()
}

/// `kin netkey new FILE`: writes a fresh network key (mode 0600, never overwrites).
fn netkey_new(path: &Path) -> Result<()> {
    kin_std::iface::netkey::NetKey::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    println!(
        "network key written to {}; copy it to every node on the link and add \
         `key-file={}` to their interfaces (or let new devices pair: kin pair)",
        path.display(),
        path.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let r = parse_args().and_then(|o| {
        let a: Vec<&str> = o.args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["id", "new"] => id_new(&o),
            ["id", "show"] => id_show(&o),
            ["listen"] => listen(&o),
            ["peers"] => peers(&o),
            ["msg", addr, text @ ..] if !text.is_empty() => msg(&o, addr, &text.join(" ")),
            ["send", addr, file] => transfer::send(&o, addr, Path::new(file)),
            ["ping", addr] => ping(&o, addr, false),
            ["ping", addr, "early"] => ping(&o, addr, true),
            ["trace", addr] => trace(&o, addr),
            ["daemon", rest @ ..] => daemon::run(&o, rest),
            ["send", "--mailbox", home, key, file, rest @ ..] => {
                mailbox::send(&o, home, key, file, rest)
            }
            ["mail", home, "--out", dir] => mailbox::pickup(&o, home, Path::new(dir)),
            ["status", rest @ ..] => daemon::status(&o, rest),
            ["netkey", "new", file] => netkey_new(Path::new(file)),
            ["pair", rest @ ..] => pairing::home(&o, rest),
            ["serve-forward", rest @ ..] => forward::serve(&o, rest),
            ["token", rest @ ..] => token::run(&o, rest),
            ["serve-files", rest @ ..] => files::serve(&o, rest),
            ["serve-http", rest @ ..] => http::serve(&o, rest),
            ["fetch", rest @ ..] => http::fetch(&o, rest),
            ["web", "dashboard", rest @ ..] => dashboard::run(&o, rest),
            ["web", rest @ ..] => web::run(rest),
            ["site", rest @ ..] => site::run(rest),
            ["zone", "send", rest @ ..] => zone::send(&o, rest),
            ["zone", "watch", rest @ ..] => zone::watch(&o, rest),
            ["zone", rest @ ..] => zone::run(rest),
            ["resolve", rest @ ..] => zone::resolve(&o, rest),
            ["dial", rest @ ..] => zone::dial(&o, rest),
            ["emergency"] => zone::emergency(&o),
            ["serve-web", rest @ ..] => serve_web::serve(&o, rest),
            ["forward", rest @ ..] => forward::forward(&o, rest),
            ["socks", rest @ ..] => socks::run(&o, rest),
            ["alias", rest @ ..] => forward::alias(rest),
            ["pipe", rest @ ..] => pipe::run(&o, rest),
            ["fw", rest @ ..] => fw::run(&o, rest),
            ["area", rest @ ..] => area::run(&o, rest),
            ["dht", rest @ ..] => area::dht(&o, rest),
            ["tun", rest @ ..] => tun::run(&o, rest),
            ["dump", rest @ ..] => dump::run(rest),
            ["types", rest @ ..] => types::run(rest),
            ["graph", rest @ ..] => graph::graph(&o, rest),
            ["topic", rest @ ..] => graph::topic(&o, rest),
            ["call", rest @ ..] => graph::call(&o, rest),
            ["action", rest @ ..] => graph::action(&o, rest),
            ["bag", rest @ ..] => graph::bag(&o, rest),
            ["link", path] => link(path),
            ["bench", "listen"] => bench::listen(&o),
            ["bench", "send", addr, bytes] => {
                let bytes: u64 = bytes
                    .parse()
                    .map_err(|_| format!("bad byte count {bytes:?}"))?;
                bench::send(&o, addr, bytes)
            }
            ["bench"] => bench::run(
                o.conns.max(1),
                o.size_mib << 20,
                o.threads.unwrap_or(1),
                o.client_threads,
                o.bench_relay,
            ),
            _ => Err(USAGE.into()),
        }
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kin: {e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

pub(crate) fn identity_path(o: &Opts) -> Result<PathBuf> {
    o.identity
        .clone()
        .or_else(identity_file::default_path)
        .ok_or_else(|| "no identity path: set --identity, KIN_IDENTITY or HOME".into())
}

fn load_seed(o: &Opts) -> Result<[u8; 32]> {
    let p = identity_path(o)?;
    identity_file::load_or_create(&p).map_err(|e| format!("{}: {e}", p.display()))
}

pub(crate) fn load_identity(o: &Opts) -> Result<Identity> {
    Ok(Identity::from_seed(&load_seed(o)?))
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn mb_s(bytes: u64, d: Duration) -> f64 {
    bytes as f64 / 1e6 / d.as_secs_f64().max(1e-9)
}

pub(crate) fn io_err(e: io::Error) -> String {
    format!("network: {e}")
}

/// The daemon's endpoint if there is one (`daemon.rs`), else binds one with `threads`
/// driver threads.
pub(crate) fn endpoint(o: &Opts, threads: usize) -> Result<Endpoint> {
    match daemon::connect(o)? {
        Some(ep) => Ok(ep),
        None => bind_endpoint(o, threads),
    }
}

/// Binds the endpoint with `threads` driver threads.
pub(crate) fn bind_endpoint(o: &Opts, threads: usize) -> Result<Endpoint> {
    let mut driver = DriverOptions {
        threads,
        ..DriverOptions::default()
    };
    driver.batch.gso = !o.no_gso;
    let id_path = identity_path(o)?;
    let seed = identity_file::load_or_create(&id_path)
        .map_err(|e| format!("{}: {e}", id_path.display()))?;
    let mut cfg = EndpointConfig::new(seed);
    cfg.port = o.port;
    cfg.peers = o.peers.clone();
    cfg.interfaces = o.ifaces.clone();
    cfg.driver = driver;
    cfg.area = o.area.clone();
    if o.no_trace {
        cfg.configure_node = Some(|n| n.answer_traces = false);
    }
    cfg.address_v2 = o.address_v2;
    cfg.announce_chain = o.announce_chain;
    cfg.pq_auth = o.pq_auth;
    let what = if o.ifaces.is_empty() {
        format!("bind UDP port {}", o.port)
    } else {
        "bind interfaces".into()
    };
    let ep = Endpoint::bind(cfg).map_err(|e| format!("{what}: {e}"))?;
    ep.set_chain_cache_path(id_path);
    Ok(ep)
}

/// Hosts `name` on `ep`, global (published in the DHT by the area's boundary) with
/// `--global`.
pub(crate) fn add_destination(o: &Opts, ep: &Endpoint, name: &str) -> io::Result<Destination> {
    let dest = ep.add_destination(name)?;
    if o.global {
        ep.set_destination_global(&dest, true)?;
    }
    Ok(dest)
}

/// Binds a client endpoint (`--threads` capped at 2: one session gains nothing from more).
/// A client with `--peer`s announces itself once to them, so that stateful firewalls on its
/// side let their packets back in (there's no announce *request* in M1).
pub(crate) fn client(o: &Opts) -> Result<Endpoint> {
    client_threads(o, o.threads.unwrap_or(1).min(2))
}

/// [`client`] with `threads` driver threads (unless through a daemon).
pub(crate) fn client_threads(o: &Opts, threads: usize) -> Result<Endpoint> {
    let ep = endpoint(o, threads)?;
    if !o.peers.is_empty() {
        match ep.add_destination(&o.name) {
            Ok(dest) => ep.announce(&dest, b"").map_err(io_err)?,
            // Through a daemon, another app (e.g. `kin listen`) may hold the name.
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    Ok(ep)
}

pub(crate) fn parse_addr(s: &str) -> Result<Address> {
    Address::from_hex(s).ok_or_else(|| format!("bad address {s:?} (32 hex digits)"))
}

/// What to check when a node's announce never came (an address belongs to one identity *and*
/// one service name, so the usual cause is the wrong user, the wrong service or a blocked port).
pub(crate) fn no_announce_hint() -> &'static str {
    "  check: is the service running? The address depends on the service name and on the identity \
     it runs under (each user and each daemon has its own): run `kin id show` as that user on that \
     machine. Without broadcast, both sides need --peer pointing at each other."
}

/// Waits for `addr`'s announce (up to [`DISCOVER`]), then connects. Returns the connection
/// and the handshake time.
pub(crate) fn connect(ep: &Endpoint, addr: &Address) -> Result<(Connection, Duration)> {
    connect_min_rate(ep, addr, 0)
}

/// [`connect`] over a path of at least `min_rate` bit/s.
pub(crate) fn connect_min_rate(
    ep: &Endpoint,
    addr: &Address,
    min_rate: u64,
) -> Result<(Connection, Duration)> {
    ep.wait_announce(addr, DISCOVER)
        .map_err(|e| format!("{e}\n{}", no_announce_hint()))?;
    let start = StdInstant::now();
    let c = ep
        .connect_min_rate(addr, min_rate, HANDSHAKE)
        .map_err(|e| format!("connect: {e}"))?;
    Ok((c, start.elapsed()))
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

fn id_new(o: &Opts) -> Result<()> {
    let p = identity_path(o)?;
    if p.exists() {
        return Err(format!("{} already exists", p.display()));
    }
    load_identity(o)?;
    println!("created {}", p.display());
    id_show(o)
}

/// Service names `rtr` and `rtv` use; `kin id show` prints the address of each.
pub(crate) const SERVICES: [&str; 8] = [
    DEFAULT_NAME,
    forward::SERVICE,
    kin_net::mailbox::SERVICE,
    kin_apps::files::SERVICE,
    pipe::PIPE_NAME,
    kin_apps::web::SERVICE_WEB,
    kin_apps::web::SERVICE_HTTP,
    kin_std::tun::SERVICE_IP,
];

fn id_show(o: &Opts) -> Result<()> {
    let p = identity_path(o)?;
    if !p.exists() {
        return Err(format!("{} doesn't exist (kin id new)", p.display()));
    }
    let id = load_identity(o)?;
    let pk = id.public_key();
    let pq_id = id.pq_id();
    println!("identity    {}", p.display());
    println!("public key  {}", hex(&pk.0));
    println!("inbox       {}", kin_net::mailbox::inbox(&pk));
    println!("pq id       {pq_id}");
    println!(
        "allow entry {}:{pq_id}  (pq-auth peers; the key alone allows any)",
        hex(&pk.0)
    );
    println!(
        "addresses   version {}",
        if o.address_v2 {
            "2 (address-v2 on)"
        } else {
            "1 (address-v2 off)"
        }
    );
    let mut names: Vec<&str> = SERVICES.to_vec();
    if !names.contains(&o.name.as_str()) {
        names.push(&o.name);
    }
    let own_pq = o.address_v2.then_some(&pq_id);
    for name in &names {
        println!(
            "{name:<11} {}",
            Address::derive_any(&pk, own_pq, &NameHash::of(name))
        );
    }
    if let Some(ep) = daemon::connect(o).ok().flatten()
        && ep.public_key() != pk
    {
        // Services started without --no-daemon run under the daemon's identity.
        let dk = ep.public_key();
        println!("\nthe daemon has another identity, used by services started through it:");
        println!("public key  {}", hex(&dk.0));
        if let Some(q) = ep.pq_id() {
            println!("pq id       {q}  (address-v2 on)");
        }
        for name in &names {
            println!("{name:<11} {}", ep.address_of(name));
        }
    }
    Ok(())
}

/// One line (on stderr: `pipe recv` writes video to stdout) saying which identity `ep` serves
/// under, printed by every server at startup,
/// because the address depends on it (each user has their own identity file, and a daemon
/// has its own).
pub(crate) fn print_identity(o: &Opts, ep: &Endpoint) {
    let user = std::env::var("USER").unwrap_or_else(|_| "?".into());
    let own = identity_path(o).ok().filter(|p| p.exists()).and_then(|p| {
        let id = Identity::from_seed(&identity_file::load_or_create(&p).ok()?);
        (id.public_key() == ep.public_key()).then_some(p)
    });
    match own {
        Some(p) => eprintln!(
            "identity {} (user {user}); other users and daemons have other addresses",
            p.display()
        ),
        None => eprintln!(
            "identity: the daemon's (public key {}); other users and daemons have other addresses",
            hex(&ep.public_key().0)
        ),
    }
}

fn peers(o: &Opts) -> Result<()> {
    let ep = client(o)?;
    std::thread::sleep(Duration::from_secs(o.wait));
    let known = NameHash::of(&o.name);
    let mut list = ep.announces().map_err(io_err)?;
    list.sort_by_key(|e| e.address);
    if list.is_empty() {
        println!("no announces heard in {} s", o.wait);
    }
    for e in list {
        let name = if e.name_hash == known {
            o.name.clone()
        } else {
            format!("#{}", hex(&e.name_hash.0))
        };
        let from = e.from.map_or_else(|| "?".into(), |a| a.to_string());
        println!(
            "{}  {name:<12} {:>5.1} s ago  via {from}",
            e.address,
            e.age.as_secs_f64()
        );
    }
    Ok(())
}

fn msg(o: &Opts, addr: &str, text: &str) -> Result<()> {
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let (c, _) = connect(&ep, &addr)?;
    let mut pkt = vec![b'M'];
    pkt.extend_from_slice(text.as_bytes());
    let mut buf = [0u8; 64];
    for _ in 0..5 {
        c.send_datagram(&pkt).map_err(|e| format!("send: {e}"))?;
        let sent = StdInstant::now();
        while let Some(left) = Duration::from_secs(1).checked_sub(sent.elapsed()) {
            match c.recv_datagram_timeout(&mut buf, left) {
                Ok(n) if buf[..n] == *b"A" => {
                    println!("delivered");
                    let _ = c.close();
                    return Ok(());
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => return Err(format!("session closed: {e}")),
            }
        }
    }
    let _ = c.close();
    Err("no acknowledgement".into())
}

/// `kin trace`: 3 probes per relay on the session's path, then the far end.
/// A relay with traces off or over its budget shows as `*`, and 3
/// of those in a row end the trace.
fn trace(o: &Opts, addr: &str) -> Result<()> {
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let (c, hs) = connect(&ep, &addr)?;
    println!(
        "trace to {addr}, handshake {:.1} ms",
        hs.as_secs_f64() * 1e3
    );
    println!(" hop  rtt min/avg        rate           cost  queue");
    let (mut silent, mut bottleneck, mut cost) = (0, u64::MAX, 0u32);
    for ttl in 1..=16u8 {
        let mut rtts = Vec::new();
        let mut last = None;
        for _ in 0..3 {
            let sent = StdInstant::now();
            if let Some(h) = c.trace(ttl, Duration::from_secs(1)).map_err(io_err)? {
                rtts.push(sent.elapsed().as_secs_f64() * 1e3);
                last = Some(h);
            }
        }
        let Some(h) = last else {
            println!("{ttl:>4}  *");
            silent += 1;
            if silent == 3 {
                break;
            }
            continue;
        };
        silent = 0;
        let min = rtts.iter().copied().fold(f64::MAX, f64::min);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let rtt = format!("{min:.2}/{avg:.2} ms");
        if h.destination {
            println!("{ttl:>4}  {rtt:<17}  (destination)");
            let how = match ttl {
                1 => "direct".to_string(),
                n => format!(
                    "relayed via {} relay{}, path cost {cost}, bottleneck {}",
                    n - 1,
                    if n == 2 { "" } else { "s" },
                    rate_str(bottleneck)
                ),
            };
            println!("session: {how}");
            let _ = c.close();
            return Ok(());
        }
        bottleneck = bottleneck.min(h.rate_bps);
        cost += u32::from(h.cost);
        println!(
            "{ttl:>4}  {rtt:<17}  {:<13}  {:>4}  {} ms",
            rate_str(h.rate_bps),
            h.cost,
            h.queue_ms
        );
    }
    let _ = c.close();
    Err("the destination didn't answer (traces off there?)".into())
}

fn rate_str(bps: u64) -> String {
    if bps == u64::MAX {
        "unknown".into()
    } else {
        format!("{}bit/s", si(bps))
    }
}

/// `1.2M`-style figure.
fn si(v: u64) -> String {
    match v {
        v if v >= 1_000_000_000 => format!("{:.1} G", v as f64 / 1e9),
        v if v >= 1_000_000 => format!("{:.1} M", v as f64 / 1e6),
        v if v >= 1_000 => format!("{:.1} k", v as f64 / 1e3),
        v => format!("{v} "),
    }
}

/// `kin ping ADDR [early]`: datagram round trips. With `early`, the first ping goes in the
/// handshake's first packet. Either way the first line after the
/// handshake is the time from starting the connect to the first reply (`cold`).
fn ping(o: &Opts, addr: &str, early: bool) -> Result<()> {
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let mut buf = [0u8; 64];
    let mut rtts = Vec::new();
    let c = if early {
        ep.wait_announce(&addr, DISCOVER)
            .map_err(|e| format!("{e}\n{}", no_announce_hint()))?;
        let mut pkt = vec![b'P'];
        pkt.extend_from_slice(&0u64.to_le_bytes());
        let start = StdInstant::now();
        let c = ep
            .connect_early(&addr, &pkt, HANDSHAKE)
            .map_err(|e| format!("connect: {e}"))?;
        println!("handshake {:.3} ms", start.elapsed().as_secs_f64() * 1e3);
        loop {
            match c.recv_datagram_timeout(&mut buf, Duration::from_secs(1)) {
                Ok(9) if buf[0] == b'Q' && buf[1..9] == 0u64.to_le_bytes() => break,
                Ok(_) => {}
                Err(e) => return Err(format!("no reply to the early ping: {e}")),
            }
        }
        let cold = start.elapsed().as_secs_f64() * 1e3;
        println!("cold request-reply {cold:.3} ms (early data)");
        c
    } else {
        let (c, hs) = connect(&ep, &addr)?;
        println!("handshake {:.3} ms", hs.as_secs_f64() * 1e3);
        c.send_datagram(&[b'P', 0, 0, 0, 0, 0, 0, 0, 0])
            .map_err(|e| format!("send: {e}"))?;
        let sent = StdInstant::now();
        loop {
            match c.recv_datagram_timeout(&mut buf, Duration::from_secs(1)) {
                Ok(9) if buf[0] == b'Q' && buf[1..9] == 0u64.to_le_bytes() => break,
                Ok(_) => {}
                Err(e) => return Err(format!("no reply: {e}")),
            }
        }
        let rtt = sent.elapsed().as_secs_f64() * 1e3;
        println!("cold request-reply {:.3} ms", hs.as_secs_f64() * 1e3 + rtt);
        rtts.push(rtt);
        c
    };
    for seq in 1..u64::from(o.count) {
        let mut pkt = vec![b'P'];
        pkt.extend_from_slice(&seq.to_le_bytes());
        let sent = StdInstant::now();
        c.send_datagram(&pkt).map_err(|e| format!("send: {e}"))?;
        let mut got = false;
        while let Some(left) = Duration::from_secs(1).checked_sub(sent.elapsed()) {
            match c.recv_datagram_timeout(&mut buf, left) {
                Ok(n) if n == 9 && buf[0] == b'Q' && buf[1..9] == seq.to_le_bytes() => {
                    got = true;
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => return Err(format!("session closed: {e}")),
            }
        }
        if got {
            let rtt = sent.elapsed();
            rtts.push(rtt.as_secs_f64() * 1e3);
            println!("reply seq={seq} rtt={:.3} ms", rtt.as_secs_f64() * 1e3);
        } else {
            println!("seq={seq} timeout");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = c.close();
    if rtts.is_empty() {
        // `early --count 1`: the cold exchange was the only one.
        return if early {
            Ok(())
        } else {
            Err("no replies".into())
        };
    }
    let min = rtts.iter().copied().fold(f64::MAX, f64::min);
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let max = rtts.iter().copied().fold(0.0, f64::max);
    println!(
        "{}/{} replies, rtt min/avg/max = {min:.3}/{avg:.3}/{max:.3} ms",
        rtts.len(),
        o.count
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------------------------

fn listen(o: &Opts) -> Result<()> {
    std::fs::create_dir_all(&o.dir).map_err(|e| format!("{}: {e}", o.dir.display()))?;
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4));
    let ep = endpoint(o, threads)?;
    let dest = add_destination(o, &ep, &o.name).map_err(io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE).map_err(io_err)?;
    let shards = ep.shards();
    println!(
        "listening on {} as {} {} ({shards} node thread{})",
        bound_on(&ep),
        o.name,
        dest.address,
        if shards == 1 { "" } else { "s" }
    );
    print_identity(o, &ep);
    print_interfaces(ep.interfaces());
    let heard = ep.clone();
    std::thread::spawn(move || {
        while let Ok(Some(a)) = heard.next_announce(None) {
            println!("heard {}", a.address);
        }
    });
    loop {
        let c = ep.accept().map_err(io_err)?;
        let dir = o.dir.clone();
        std::thread::spawn(move || serve_connection(c, dir));
    }
}

/// One connection: datagrams on this thread's helper, each stream on its own thread.
fn serve_connection(c: Connection, dir: PathBuf) {
    let id = c.id();
    let from = c
        .info()
        .and_then(|i| i.remote)
        .map_or_else(|| "?".into(), |a| a.to_string());
    println!("session {id} up from {from}");
    let dg = c.clone();
    let datagrams = std::thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok(n) = dg.recv_datagram(&mut b) {
            match b.first() {
                Some(b'M') => {
                    println!("message: {}", String::from_utf8_lossy(&b[1..n]));
                    let _ = dg.send_datagram(b"A");
                }
                Some(b'P') if n == 9 => {
                    b[0] = b'Q';
                    let _ = dg.send_datagram(&b[..9]);
                }
                _ => {}
            }
        }
    });
    // Streams of one transfer must come from one initiator (`transfer.rs`).
    let peer = c.info().and_then(|i| i.peer_static).unwrap_or([0; 32]);
    while let Ok(s) = c.accept_stream() {
        let dir = dir.clone();
        let conn = c.clone();
        std::thread::spawn(move || {
            if let Err(e) = transfer::receive_file(s, &dir, peer) {
                println!("transfer failed: {e}");
                let _ = conn.close();
            }
        });
    }
    let _ = datagrams.join();
    match c.wait_closed(None) {
        Ok(r) => println!("session {id} closed: {r:?}"),
        Err(e) => println!("session {id} closed: {e}"),
    }
}

/// `kin link SOCKET`.
#[cfg(unix)]
fn link(path: &str) -> Result<()> {
    kin_std::iface::stream::link_stdio(std::path::Path::new(path)).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn link(_: &str) -> Result<()> {
    Err("kin link: Unix sockets aren't supported on this system".into())
}

#[cfg(test)]
mod tests {
    /// Every `--flag` the usage text names is one the option parser accepts: the parser
    /// rejects unknown options, so a flag missing there fails at run time only.
    #[test]
    fn usage_flags_are_parsed() {
        let src = include_str!("main.rs");
        let parser =
            &src[src.find("fn parse_args() ->").unwrap()..src.find("unknown option {s}").unwrap()];
        let mut missing = Vec::new();
        for w in super::USAGE.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            if w.starts_with("--") && w.len() > 2 && !parser.contains(&format!("\"{w}\"")) {
                missing.push(w);
            }
        }
        assert!(
            missing.is_empty(),
            "flags in USAGE the parser rejects: {missing:?}"
        );
    }
}
