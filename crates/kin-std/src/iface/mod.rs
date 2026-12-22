//! Network interfaces of a node: their configuration, the config
//! file that lists them, and their link rate and routing cost.
//!
//! An interface is one way of reaching peers: a UDP socket (broadcast and/or static peers) or
//! a TCP link (listening for and/or connecting to other nodes, one peer per connection). The
//! node sees an interface as its index ([`kin_net::node::IfaceId`]) in the list given to
//! [`crate::driver::Runner::with_interfaces`].
//!
//! # Config file
//! ```text
//! # comment
//! identity /var/lib/kin/identity
//! relay on
//! iface lan  udp bind=0.0.0.0:4243 broadcast=on peer=192.0.2.14:4243
//! iface wan  tcp listen=0.0.0.0:4244 rate=50M
//! iface home tcp connect=example.org:4244 rate=20M cost=8
//! iface pico serial device=/dev/ttyACM0
//! iface far  stream rate=10M -- ssh far.example.org kin link /run/kin/link.sock
//! iface bus  can dev=can0 node=5 fd=on rate=1M
//! iface lan  ethernet dev=eth0
//! iface vhf  kiss connect=127.0.0.1:8001 node=12
//! iface cafe udp bind=10.0.0.5:4243 relay=off
//! ```
//! - `identity PATH`: the identity seed file (a command line `--identity` wins).
//! - `relay on|off`: whether this node forwards for others (default on).
//! - `trace on|off`: whether this node answers `kin trace` probes, as a relay and as a session's
//!   far end (default on).
//! - `iface NAME udp|tcp|serial|stream key=value...`, keys:
//!   - udp: `bind=ADDR:PORT` (required), `broadcast=on|off|IPv4` (default on: the limited
//!     broadcast address on the bound port; an IPv4 address picks a subnet broadcast address),
//!     `peer=ADDR:PORT` or `peer=HOST:PORT` (repeatable: broadcasts are also unicast to it; a
//!     host name is resolved when the endpoint starts, every 5 minutes, and when a session
//!     starts repairing its path), `keepalive=SECONDS|off` (default 25: an echo request to
//!     every peer that often, so a NAT on the way keeps its mapping open;
//!     Q6), `discover=on|off` (default on: LAN discovery, [`discover`]; peers found on the
//!     LAN become peers of the interface while their beacons keep coming).
//!   - tcp: `listen=ADDR:PORT` and/or `connect=HOST:PORT` (repeatable; reconnects forever).
//!   - serial: `device=PATH` (required), `baud=` (default 115200). One peer; rate defaults to
//!     the baud rate x 0.8 (start and stop bits). No `key-file` yet. On a multi-drop line
//!     (RS-485): `node=1..254`, this node's address, every node on the line a peer
//!     (`serial::Bus`); `rs485=auto|rts` (default auto: the adapter switches direction
//!     itself; rts: the kernel raises RTS while sending, Linux).
//!   - stream ([`stream`]): serial framing over another byte stream, one of `-- COMMAND ARGS...`
//!     (the rest of the line: a command's stdin and stdout, restarted when it exits),
//!     `connect=PATH` (a Unix socket, reconnected) or `listen=PATH` (a Unix socket; each
//!     connection, such as `kin link PATH`, is a peer). Rate defaults to 10M. No `key-file` yet.
//!     `node=1..254` (not with `listen=`): multi-drop addressing as on serial, for a shared
//!     medium behind the stream.
//!   - kiss ([`kiss`]): a TNC at `device=PATH` (with `baud=`, default 115200) or
//!     `connect=HOST:PORT` (Direwolf: 8001); `port=0..15` (TNC port, default 0); `node=1..254`
//!     for several stations on a channel. MTU defaults to 500, rate to 1200. No `key-file` yet.
//!   - ethernet ([`ethernet`], Linux `AF_PACKET`, needs `CAP_NET_RAW`): `dev=` (required),
//!     `ethertype=` (default 0x88b5). One packet per frame; every Kin machine on the segment
//!     is a peer. MTU from the device, rate from its link speed. No `key-file` yet.
//!   - can ([`can`], Linux SocketCAN): `dev=` (required), `node=1..254` (required: this node's
//!     bus address), `fd=on|off` (default off: send CAN FD frames; both kinds are received),
//!     `frame=` (data bytes per CAN FD frame, default 64), `prefix=` (13-bit identifier
//!     prefix, default 0x0b1). Rate defaults to 250k. No `key-file` yet.
//!   - both: `rate=` link rate in bit/s with an optional `k`/`M`/`G` suffix (powers of 1000;
//!     default: the speed of the NIC behind the default route, 10G on loopback),
//!     `cost=` routing cost (default from the rate, [`default_cost`]), `relay=on|off`,
//!     `relay-share=` percentage of the rate for relayed sessions (0–100; default 100 at
//!     10 Mbit/s and up, 10 below), `relay-policy=cap|share|own-first`
//!     (how the share applies: `cap` = at most that much even when idle (default); `share` =
//!     that much guaranteed, plus whatever this node's own traffic leaves idle; `own-first` =
//!     `share` with 0 %: own traffic first, all the rest relayed), `mtu=` largest packet the
//!     medium carries (e.g. 255 for LoRa; sessions over it are told at the handshake). A
//!     UDP `mtu=` above 1 400 (jumbo frames, e.g. 8900 on a 9 000-byte link) raises the node's
//!     largest packet to it; its other UDP interfaces then stay at 1 400.
//!     On slow links set `rate=` to what the link really delivers (a half-duplex radio carries
//!     acks too), since shares are shares of it.
//!   - both: `key-file=PATH`, a network key ([`netkey`]): only nodes with the same key
//!     can announce, request paths or start sessions over the interface (or through it, as
//!     a relay). On udp every datagram carries the MAC.
//!
//!   - all: `area=NAME|backbone`: the interface is in the area
//!     NAME (a local label: interfaces with the same NAME are one flooding domain; no
//!     `area=`: the implicit area, today's flat network) or on the backbone (only area
//!     announces flood there). At most 254 area names.
//!   - all: `arq=on|off` (default off): hop recovery. Frames to
//!     neighbours are numbered, acknowledged and resent once if lost, so loss on a lossy hop
//!     doesn't add up over several. For lossy radio and serial links (a 10 % hop); it costs
//!     ~2 % on a clean one. The neighbour needs a build that knows it, not the
//!     option: receiving is always on.
//!
//! Areas and the DHT:
//! - `area-cert PATH`: this node is a boundary of the certificate's area (`kin area cert`).
//!   Needs a backbone interface and an area interface.
//! - `area-hint ADDR:PORT`: the public address other boundaries may open a direct backbone
//!   link to (put in the area announce).
//! - `direct-links N`: open direct backbone links (on the first UDP backbone interface) to at
//!   most N other areas' boundaries that advertise a hint (default 0).
//! - `dht on|off`: run a DHT node on the backbone even without `area-cert` (a one-node area;
//!   a boundary always runs one).
//! - `dht-key PATH`: a closed DHT: every DHT envelope carries a MAC under this 32-byte key
//!   (made like a network key, `kin netkey new`).
//! - `global APP` (repeatable): destinations named APP are global (published in the DHT by
//!   the area's boundary); `global *` makes every destination global.
//! - `address-v2 on|off` (default off): version-2 addresses, which also hash this node's
//!   post-quantum keys. Every address of the node changes, so
//!   peers need the new ones (`kin id` prints them).
//! - `announce-chain on|off` (default: as `address-v2`): hash-chain tokens in the announces of
//!   version-2 destinations, so a quantum computer that forges Ed25519 still can't announce a
//!   newer sequence for them. Sequences become 8 s slots.
//! - `pq-auth on|off` (default off): as initiator, also authenticate with ML-KEM where the
//!   destination accepts it, so a responder sees our post-quantum ID (`pk:pq_id` in its allow
//!   files). The initiation grows to ~2.5 KB and carries no early data.
//! - `area-pq PATH`: the area's post-quantum certificate (`kin area pq`), on a boundary it
//!   lists: published in the DHT, and the area announce then requires a post-quantum record of
//!   each of the area's global destinations.
//! - `pq-records off|on|require` (default on): what a node running a DHT node asks of the
//!   post-quantum records of the destinations it resolves: `on` checks a locator against them
//!   when there are any (and requires them where the area does), `require` refuses every
//!   destination without one.
//! - `emergency TOWN-NAME`: this node tells its area that calls for help go to that town
//!   zone's `emergency` service (`kin emergency`). Usually on boundaries.
//! - `names on`: this node resolves global names for its area (`kin.names`),
//!   caching grants and records, so clients' lookups don't reach the registries. Usually on
//!   boundaries; needs a root list installed for the user the daemon runs as.
//!
//! Names are 1–15 of `a-z 0-9 - _` and must be unique.

pub mod ble;
pub mod can;
pub mod discover;
pub mod ethernet;
pub mod kiss;
pub mod netkey;
pub(crate) mod serial;
pub mod stream;
pub(crate) mod tcp;

use kin_net::node::RelayPolicy;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// Default NAT keepalive of a UDP interface's peers: UDP mappings
/// often expire after 30 s.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(25);

/// How a UDP interface broadcasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Broadcast {
    /// No broadcasts (static peers still get them).
    Off,
    /// To 255.255.255.255 on the bound port.
    Limited,
    /// To this address (a subnet broadcast address) on the bound port.
    To(Ipv4Addr),
}

/// What kind of interface, and its kind-specific settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IfaceKind {
    /// A UDP socket.
    Udp {
        /// Local address to bind (port 0 picks one).
        bind: SocketAddr,
        /// Broadcast mode.
        broadcast: Broadcast,
        /// Broadcasts are also unicast to these.
        peers: Vec<SocketAddr>,
        /// And to the addresses these `host:port` names resolve to (re-resolved by the
        /// endpoint).
        peer_names: Vec<String>,
        /// How often to send every peer an echo request (NAT keepalive, and our public
        /// address from the reply); `None`: never.
        keepalive: Option<Duration>,
        /// LAN discovery: beacons to and from the discovery
        /// group on this UDP port ([`discover::PORT`]); `None`: off.
        discover: Option<u16>,
    },
    /// TCP links, one peer per connection; packets framed by a 2-byte little-endian length.
    Tcp {
        /// Accept connections here.
        listen: Option<SocketAddr>,
        /// Keep a connection to each of these (`host:port`, resolved on every attempt).
        connect: Vec<String>,
    },
    /// A serial port (USB-UART adapter or a board's USB CDC port), one peer; packets framed
    /// with COBS + CRC-16 ([`kin_net::wire::serial`]).
    Serial {
        /// Device path, e.g. `/dev/ttyUSB0` or `/dev/serial/by-id/...`.
        device: PathBuf,
        /// Baud rate (ignored by USB CDC ports, which run at USB speed).
        baud: u32,
        /// This node's address on a multi-drop line (RS-485); `None`: point to point.
        node: Option<u8>,
        /// The kernel drives the RS-485 transmitter with RTS (`rs485=rts`, Linux).
        rs485_rts: bool,
    },
    /// A packet radio TNC speaking KISS ([`kiss`]), over serial or TCP.
    Kiss(kiss::KissConfig),
    /// Raw Ethernet frames ([`ethernet`]); every Kin machine on the segment is a peer.
    Ethernet(ethernet::EthernetConfig),
    /// A CAN bus through SocketCAN ([`can`]); every node on it is a peer.
    Can(can::CanConfig),
    /// Serial framing over a command's stdio or a Unix socket ([`stream`]).
    Stream {
        /// What it connects to.
        target: stream::StreamTarget,
        /// This node's address on a shared medium behind the stream; `None`: point to point.
        node: Option<u8>,
    },
    /// A Bluetooth LE L2CAP connection-oriented channel to one board, one peer
    /// ([`ble`]); Linux only.
    Ble {
        /// The board's address, as printed (most significant byte first).
        addr: [u8; 6],
        /// A random (static) address rather than a public one.
        random: bool,
        /// The board's L2CAP PSM.
        psm: u16,
    },
}

/// Default baud rate of a serial interface.
pub const DEFAULT_BAUD: u32 = 115_200;

/// One interface as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IfaceConfig {
    /// Name, for logs and `kin status`.
    pub name: String,
    /// Kind and settings.
    pub kind: IfaceKind,
    /// Link rate in bit/s; `None` detects it ([`detect_rate`]).
    pub rate: Option<u64>,
    /// Routing cost; `None` derives it from the rate ([`default_cost`]).
    pub cost: Option<u32>,
    /// Whether the node relays others' traffic over this interface.
    pub relay: bool,
    /// Percentage of the rate for relayed sessions; `None`: 100 at 10 Mbit/s and up, 10
    /// below (0 with `own-first`).
    pub relay_share: Option<u8>,
    /// How the share applies.
    pub relay_policy: RelayPolicy,
    /// Largest packet the medium carries; `None`: no limit.
    pub mtu: Option<u16>,
    /// Network key file, loaded when the interface starts.
    pub key_file: Option<PathBuf>,
    /// The area (`area=`): `None` is the implicit area 0.
    pub area: Option<IfaceArea>,
    /// Hop recovery (`arq=on`): frames to neighbours are numbered,
    /// acknowledged and resent once if lost. For lossy radio and serial links.
    pub arq: bool,
}

/// Which area an interface is in (`area=`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IfaceArea {
    /// A named area (a local label).
    Named(String),
    /// The backbone ([`kin_net::node::AREA_BACKBONE`]).
    Backbone,
}

/// The node's area numbers for `ifaces` ([`kin_net::node::IfaceParams::area`]): 0 for no
/// `area=`, [`kin_net::node::AREA_BACKBONE`] for the backbone, and 1, 2, … for the names in
/// order of first use.
pub fn area_numbers(ifaces: &[IfaceConfig]) -> Vec<u8> {
    let mut names: Vec<&str> = Vec::new();
    ifaces
        .iter()
        .map(|c| match &c.area {
            None => 0,
            Some(IfaceArea::Backbone) => kin_net::node::AREA_BACKBONE,
            Some(IfaceArea::Named(n)) => {
                let k = names.iter().position(|m| m == n).unwrap_or_else(|| {
                    names.push(n);
                    names.len() - 1
                });
                (k + 1).min(usize::from(kin_net::node::AREA_BACKBONE) - 1) as u8
            }
        })
        .collect()
}

impl IfaceConfig {
    /// An interface named `name` of kind `kind`, with the settings a config file gets when it
    /// leaves them out: rate and cost from the kind, relaying on with the default share, the
    /// kind's MTU, no hop key, no area, no hop recovery.
    pub fn new(name: impl Into<String>, kind: IfaceKind) -> Self {
        IfaceConfig {
            name: name.into(),
            kind,
            rate: None,
            cost: None,
            relay: true,
            relay_share: None,
            relay_policy: RelayPolicy::Cap,
            mtu: None,
            key_file: None,
            area: None,
            arq: false,
        }
    }

    /// A UDP interface on `0.0.0.0:port` with limited broadcast: what a node had before
    /// interfaces could be configured.
    pub fn udp_any(port: u16) -> Self {
        IfaceConfig::new(
            "udp",
            IfaceKind::Udp {
                bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                broadcast: Broadcast::Limited,
                peers: Vec::new(),
                peer_names: Vec::new(),
                keepalive: Some(DEFAULT_KEEPALIVE),
                // Off for interfaces made in code (tests, endpoints without a config):
                // config files turn it on.
                discover: None,
            },
        )
    }
}

/// An interface as running: what [`crate::driver::Runner::interfaces`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IfaceInfo {
    /// Name from the config.
    pub name: String,
    /// `"udp"`, `"tcp"` or `"serial"`.
    pub kind: &'static str,
    /// Bound address (UDP socket or TCP listener), if any.
    pub local: Option<SocketAddr>,
    /// Link rate in bit/s (configured or detected).
    pub rate: u64,
    /// Routing cost (configured or derived from the rate).
    pub cost: u32,
    /// Relays over this interface.
    pub relay: bool,
    /// Percentage of the rate for relayed sessions.
    pub relay_share: u8,
    /// How the share applies.
    pub relay_policy: RelayPolicy,
    /// Largest packet the medium carries (`u16::MAX`: no limit).
    pub mtu: u16,
    /// Has a network key.
    pub keyed: bool,
    /// Area number ([`area_numbers`]): 0 implicit, 255 backbone.
    pub area: u8,
    /// Hop recovery on (`arq=on`).
    pub arq: bool,
}

/// A node's network configuration: the config file's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetConfig {
    /// Identity seed file.
    pub identity: Option<PathBuf>,
    /// Node-wide relay switch.
    pub relay: bool,
    /// Answer trace probes ([`kin_net::node::NodeConfig::answer_traces`]).
    pub trace: bool,
    /// Interfaces in order (their index is the node's [`kin_net::node::IfaceId`]).
    pub ifaces: Vec<IfaceConfig>,
    /// `area-cert`: the boundary certificate file.
    pub area_cert: Option<PathBuf>,
    /// `area-hint`: our public address for direct backbone links.
    pub area_hint: Option<SocketAddr>,
    /// `direct-links`: most direct backbone links to open from other areas' hints.
    pub direct_links: usize,
    /// `dht on`: run a DHT node without a certificate.
    pub dht: bool,
    /// `dht-key`: the closed DHT's key file.
    pub dht_key: Option<PathBuf>,
    /// `global`: application names whose destinations are global (`*`: all).
    pub global: Vec<String>,
    /// `address-v2 on`: version-2 addresses ([`kin_net::node::NodeConfig::address_v2`]).
    pub address_v2: bool,
    /// `announce-chain on|off`: hash-chain announces
    /// ([`kin_net::node::NodeConfig::announce_chain`]); `None`: as `address-v2`.
    pub announce_chain: Option<bool>,
    /// `pq-auth on`: authenticate with ML-KEM as initiator
    /// ([`kin_net::node::NodeConfig::pq_auth`]).
    pub pq_auth: bool,
    /// `area-pq`: the area's post-quantum certificate file (a pq-area record, `kin area pq`).
    pub area_pq: Option<PathBuf>,
    /// `pq-records off|on|require` ([`kin_net::node::NodeConfig::pq_records`]).
    pub pq_records: Option<kin_net::node::PqRecords>,
    /// `emergency <TOWN NAME>`: tell this area which town zone's `emergency` service answers
    /// calls for help here; usually on boundaries.
    pub emergency: Option<String>,
    /// `names on`: serve `kin.names` for the area.
    pub names: bool,
}

/// A config file error on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfigError {
    /// 1-based line number.
    pub line: usize,
    /// What's wrong.
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Most interfaces per node ([`kin_net::node::IfaceId`] is a `u8`).
pub const MAX_IFACES: usize = 255;

impl NetConfig {
    /// Parses a config file (module docs). Collects every error.
    pub fn parse(text: &str) -> Result<NetConfig, Vec<ConfigError>> {
        let mut cfg = NetConfig {
            identity: None,
            relay: true,
            trace: true,
            ifaces: Vec::new(),
            area_cert: None,
            area_hint: None,
            direct_links: 0,
            dht: false,
            dht_key: None,
            global: Vec::new(),
            address_v2: true,
            announce_chain: None,
            pq_auth: true,
            area_pq: None,
            pq_records: None,
            emergency: None,
            names: false,
        };
        let mut errs = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            let words: Vec<&str> = raw
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            let mut err = |m: String| errs.push(ConfigError { line, message: m });
            match words.as_slice() {
                [] => {}
                ["identity", p] => cfg.identity = Some(PathBuf::from(p)),
                ["relay", v] => match on_off(v) {
                    Some(b) => cfg.relay = b,
                    None => err(format!("relay: expected on or off, got {v:?}")),
                },
                ["trace", v] => match on_off(v) {
                    Some(b) => cfg.trace = b,
                    None => err(format!("trace: expected on or off, got {v:?}")),
                },
                ["iface", name, kind, kv @ ..] => match parse_iface(name, kind, kv) {
                    Ok(c) if cfg.ifaces.iter().any(|o| o.name == c.name) => {
                        err(format!("duplicate interface name {name:?}"))
                    }
                    Ok(_) if cfg.ifaces.len() >= MAX_IFACES => {
                        err(format!("more than {MAX_IFACES} interfaces"))
                    }
                    Ok(c) => cfg.ifaces.push(c),
                    Err(m) => err(m),
                },
                ["area-cert", p] => cfg.area_cert = Some(PathBuf::from(p)),
                ["area-hint", a] => match a.parse::<SocketAddr>() {
                    Ok(a) => cfg.area_hint = Some(a),
                    Err(_) => err(format!("area-hint: expected ADDR:PORT, got {a:?}")),
                },
                ["direct-links", n] => match n.parse::<usize>() {
                    Ok(n) if n <= 64 => cfg.direct_links = n,
                    _ => err(format!("direct-links: expected 0-64, got {n:?}")),
                },
                ["dht", v] => match on_off(v) {
                    Some(b) => cfg.dht = b,
                    None => err(format!("dht: expected on or off, got {v:?}")),
                },
                ["dht-key", p] => cfg.dht_key = Some(PathBuf::from(p)),
                ["global", app] => cfg.global.push(app.to_string()),
                ["address-v2", v] => match on_off(v) {
                    Some(b) => cfg.address_v2 = b,
                    None => err(format!("address-v2: expected on or off, got {v:?}")),
                },
                ["announce-chain", v] => match on_off(v) {
                    Some(b) => cfg.announce_chain = Some(b),
                    None => err(format!("announce-chain: expected on or off, got {v:?}")),
                },
                ["pq-auth", v] => match on_off(v) {
                    Some(b) => cfg.pq_auth = b,
                    None => err(format!("pq-auth: expected on or off, got {v:?}")),
                },
                ["area-pq", p] => cfg.area_pq = Some(PathBuf::from(p)),
                ["emergency", town] => cfg.emergency = Some(town.to_string()),
                ["names", v] => match on_off(v) {
                    Some(b) => cfg.names = b,
                    None => err(format!("names: expected on or off, got {v:?}")),
                },
                ["pq-records", v] => {
                    use kin_net::node::PqRecords;
                    match *v {
                        "off" => cfg.pq_records = Some(PqRecords::Off),
                        "on" => cfg.pq_records = Some(PqRecords::On),
                        "require" => cfg.pq_records = Some(PqRecords::Require),
                        _ => err(format!(
                            "pq-records: expected off, on or require, got {v:?}"
                        )),
                    }
                }
                [w, ..] => err(format!(
                    "unknown or malformed directive {w:?} (identity, relay, trace, iface, \
                     area-cert, area-hint, direct-links, dht, dht-key, global, address-v2, \
                     announce-chain, pq-auth, area-pq, pq-records, emergency, names)"
                )),
            }
        }
        let names: std::collections::BTreeSet<&str> = cfg
            .ifaces
            .iter()
            .filter_map(|c| match &c.area {
                Some(IfaceArea::Named(n)) => Some(n.as_str()),
                _ => None,
            })
            .collect();
        let last = text.lines().count().max(1);
        if names.len() > 254 {
            errs.push(ConfigError {
                line: last,
                message: "more than 254 area names".into(),
            });
        }
        let backbone = cfg
            .ifaces
            .iter()
            .any(|c| c.area == Some(IfaceArea::Backbone));
        if (cfg.area_cert.is_some() || cfg.dht) && !backbone {
            errs.push(ConfigError {
                line: last,
                message: "area-cert and dht on need an interface with area=backbone".into(),
            });
        }
        if cfg.area_cert.is_some()
            && names.is_empty()
            && cfg.ifaces.iter().all(|c| c.area.is_some())
        {
            errs.push(ConfigError {
                line: last,
                message:
                    "area-cert: no interface in an area (area=NAME, or none for the implicit area)"
                        .into(),
            });
        }
        if errs.is_empty() { Ok(cfg) } else { Err(errs) }
    }
}

fn on_off(v: &str) -> Option<bool> {
    match v {
        "on" | "yes" | "true" => Some(true),
        "off" | "no" | "false" => Some(false),
        _ => None,
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 15
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn parse_iface(name: &str, kind: &str, kv: &[&str]) -> Result<IfaceConfig, String> {
    // `stream ... -- COMMAND ARGS...`: everything after `--` is the command.
    let (kv, command) = match kv.iter().position(|w| *w == "--") {
        Some(i) => (&kv[..i], Some(&kv[i + 1..])),
        None => (kv, None),
    };
    if command.is_some() && kind != "stream" {
        return Err(format!(
            "{kind}: `--` (a command) is only for stream interfaces"
        ));
    }
    let (mut stream_connect, mut stream_listen) = (None, None);
    let (mut bus_node, mut rs485_rts) = (None, false);
    let (mut can_dev, mut can_node, mut can_fd, mut can_frame) = (None, None, false, None);
    let mut can_prefix = kin_net::wire::can::DEFAULT_PREFIX;
    let mut eth_type = ethernet::DEFAULT_ETHERTYPE;
    let (mut kiss_connect, mut kiss_port) = (None, 0u8);
    if !valid_name(name) {
        return Err(format!(
            "interface name {name:?}: 1-15 of a-z 0-9 - _ expected"
        ));
    }
    let (mut rate, mut cost, mut relay, mut relay_share) = (None, None, true, None);
    let (mut relay_policy, mut own_first, mut mtu) = (RelayPolicy::Cap, false, None);
    let (mut bind, mut broadcast, mut peers) = (None, Broadcast::Limited, Vec::new());
    let (mut peer_names, mut keepalive) = (Vec::new(), Some(DEFAULT_KEEPALIVE));
    let mut discover = Some(discover::PORT);
    let (mut listen, mut connect, mut key_file) = (None, Vec::new(), None);
    let mut area = None;
    let mut arq = false;
    let (mut device, mut baud) = (None, DEFAULT_BAUD);
    let (mut ble_addr, mut ble_random, mut psm) = (None, false, ble::DEFAULT_PSM);
    for item in kv {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("{item:?}: expected key=value"));
        };
        let addr = || {
            v.parse::<SocketAddr>()
                .map_err(|_| format!("{k}: bad address {v:?} (ADDR:PORT)"))
        };
        match (kind, k) {
            (_, "rate") => {
                rate = Some(parse_rate(v).ok_or_else(|| format!("rate: bad value {v:?}"))?)
            }
            (_, "cost") => {
                cost = Some(
                    v.parse::<u32>()
                        .ok()
                        .filter(|&c| c > 0)
                        .ok_or_else(|| format!("cost: expected a positive integer, got {v:?}"))?,
                )
            }
            (_, "relay") => {
                relay = on_off(v).ok_or_else(|| format!("relay: expected on or off, got {v:?}"))?
            }
            (_, "relay-share") => {
                relay_share = Some(
                    v.trim_end_matches('%')
                        .parse::<u8>()
                        .ok()
                        .filter(|s| *s <= 100)
                        .ok_or_else(|| {
                            format!("relay-share: expected 0-100 (percent), got {v:?}")
                        })?,
                )
            }
            (_, "relay-policy") => {
                (relay_policy, own_first) = match v {
                    "cap" => (RelayPolicy::Cap, false),
                    "share" => (RelayPolicy::Share, false),
                    "own-first" => (RelayPolicy::Share, true),
                    _ => {
                        return Err(format!(
                            "relay-policy: expected cap, share or own-first, got {v:?}"
                        ));
                    }
                }
            }
            (_, "mtu") => {
                mtu = Some(
                    v.parse::<u16>()
                        .ok()
                        .filter(|&m| m >= 64)
                        .ok_or_else(|| format!("mtu: expected 64-65535 bytes, got {v:?}"))?,
                )
            }
            (_, "key-file") => key_file = Some(PathBuf::from(v)),
            (_, "arq") => {
                arq = on_off(v).ok_or_else(|| format!("arq: expected on or off, got {v:?}"))?
            }
            (_, "area") => {
                area = Some(match v {
                    "backbone" => IfaceArea::Backbone,
                    n if valid_name(n) => IfaceArea::Named(n.to_string()),
                    _ => {
                        return Err(format!(
                            "area: expected backbone or a name (1-15 of a-z 0-9 - _), got {v:?}"
                        ));
                    }
                })
            }
            ("udp", "bind") => bind = Some(addr()?),
            ("udp", "peer") => match v.parse::<SocketAddr>() {
                Ok(a) => peers.push(a),
                Err(_)
                    if v.rsplit_once(':').is_some_and(|(h, p)| {
                        !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0)
                    }) =>
                {
                    peer_names.push(v.to_string())
                }
                Err(_) => return Err(format!("peer: expected ADDR:PORT or HOST:PORT, got {v:?}")),
            },
            ("udp", "discover") => {
                discover = on_off(v)
                    .ok_or_else(|| format!("discover: expected on or off, got {v:?}"))?
                    .then_some(discover::PORT)
            }
            ("udp", "keepalive") => {
                keepalive = match v {
                    "off" => None,
                    _ => Some(Duration::from_secs(
                        v.parse::<u64>().ok().filter(|&s| s > 0).ok_or_else(|| {
                            format!("keepalive: expected seconds or off, got {v:?}")
                        })?,
                    )),
                }
            }
            ("udp", "broadcast") => {
                broadcast = match on_off(v) {
                    Some(true) => Broadcast::Limited,
                    Some(false) => Broadcast::Off,
                    None => Broadcast::To(v.parse().map_err(|_| {
                        format!("broadcast: expected on, off or an IPv4 address, got {v:?}")
                    })?),
                }
            }
            ("tcp", "listen") => listen = Some(addr()?),
            ("tcp", "connect") => {
                if !v.contains(':') {
                    return Err(format!("connect: expected HOST:PORT, got {v:?}"));
                }
                connect.push(v.to_string())
            }
            ("serial" | "kiss", "device") => device = Some(PathBuf::from(v)),
            ("kiss", "connect") => kiss_connect = Some(v.to_string()),
            ("kiss", "port") => {
                kiss_port = v
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| p <= 15)
                    .ok_or_else(|| format!("port: expected 0-15, got {v:?}"))?
            }
            ("can" | "ethernet", "dev") => can_dev = Some(v.to_string()),
            ("ethernet", "ethertype") => {
                eth_type = v
                    .strip_prefix("0x")
                    .and_then(|h| u16::from_str_radix(h, 16).ok())
                    .filter(|&t| t >= 0x0600)
                    .ok_or_else(|| format!("ethertype: expected 0x0600-0xffff, got {v:?}"))?
            }
            ("can", "node") => {
                can_node = Some(
                    v.parse::<u8>()
                        .ok()
                        .filter(|n| (1..=254).contains(n))
                        .ok_or_else(|| format!("node: expected 1-254, got {v:?}"))?,
                )
            }
            ("can", "fd") => {
                can_fd = on_off(v).ok_or_else(|| format!("fd: expected on or off, got {v:?}"))?
            }
            ("can", "frame") => {
                can_frame = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| (8..=64).contains(&n) && kin_net::wire::can::fd_len(n) == n)
                        .ok_or_else(|| {
                            format!("frame: expected 8, 12, 16, 20, 24, 32, 48 or 64, got {v:?}")
                        })?,
                )
            }
            ("can", "prefix") => {
                can_prefix = v
                    .strip_prefix("0x")
                    .map_or_else(
                        || v.parse::<u16>().ok(),
                        |h| u16::from_str_radix(h, 16).ok(),
                    )
                    .filter(|&p| p <= 0x1FFF)
                    .ok_or_else(|| format!("prefix: expected 0-0x1fff, got {v:?}"))?
            }
            ("serial" | "stream" | "kiss", "node") => {
                bus_node = Some(
                    v.parse::<u8>()
                        .ok()
                        .filter(|n| (1..=254).contains(n))
                        .ok_or_else(|| format!("node: expected 1-254, got {v:?}"))?,
                )
            }
            ("serial", "rs485") => {
                rs485_rts = match v {
                    "auto" => false,
                    "rts" => true,
                    _ => return Err(format!("rs485: expected auto or rts, got {v:?}")),
                }
            }
            ("stream", "connect") => stream_connect = Some(PathBuf::from(v)),
            ("stream", "listen") => stream_listen = Some(PathBuf::from(v)),
            ("ble", "addr") => {
                ble_addr = Some(ble::parse_addr(v).ok_or_else(|| {
                    format!("addr: expected a Bluetooth address aa:bb:cc:dd:ee:ff, got {v:?}")
                })?)
            }
            ("ble", "addr-type") => {
                ble_random = match v {
                    "public" => false,
                    "random" => true,
                    _ => return Err(format!("addr-type: expected public or random, got {v:?}")),
                }
            }
            ("ble", "psm") => {
                let n = match v.strip_prefix("0x") {
                    Some(h) => u16::from_str_radix(h, 16).ok(),
                    None => v.parse::<u16>().ok(),
                };
                // LE dynamic PSMs: 0x80-0xFF.
                psm = n.filter(|p| (0x80..=0xFF).contains(p)).ok_or_else(|| {
                    format!("psm: expected an LE dynamic PSM 0x80-0xff, got {v:?}")
                })?
            }
            ("serial" | "kiss", "baud") => {
                baud = v
                    .parse::<u32>()
                    .ok()
                    .filter(|&b| b >= 300)
                    .ok_or_else(|| format!("baud: expected a rate >= 300, got {v:?}"))?
            }
            ("udp" | "tcp" | "serial" | "stream" | "can" | "ethernet" | "kiss", _) => {
                return Err(format!("unknown {kind} key {k:?}"));
            }
            _ => {
                return Err(format!(
                    "unknown interface kind {kind:?} (udp, tcp, serial, stream, can, ethernet, kiss)"
                ));
            }
        }
    }
    let kind = match kind {
        "udp" => IfaceKind::Udp {
            bind: bind.ok_or("udp: bind=ADDR:PORT is required")?,
            broadcast,
            peers,
            peer_names,
            keepalive,
            discover,
        },
        "tcp" if listen.is_none() && connect.is_empty() => {
            return Err("tcp: needs listen= and/or connect=".into());
        }
        "tcp" => IfaceKind::Tcp { listen, connect },
        "serial" if key_file.is_some() => {
            return Err("serial: key-file isn't supported on serial interfaces yet".into());
        }
        "serial" if rs485_rts && bus_node.is_none() => {
            return Err("serial: rs485=rts is for a multi-drop line, with node=".into());
        }
        "serial" => IfaceKind::Serial {
            device: device.ok_or("serial: device=PATH is required")?,
            baud,
            node: bus_node,
            rs485_rts,
        },
        "stream" if bus_node.is_some() && stream_listen.is_some() => {
            return Err("stream: node= is for a shared medium, not listen=".into());
        }
        "kiss" if key_file.is_some() => {
            return Err("kiss: key-file isn't supported on KISS interfaces yet".into());
        }
        "kiss" => IfaceKind::Kiss(kiss::KissConfig {
            target: match (device, kiss_connect) {
                (Some(device), None) => kiss::KissTarget::Serial { device, baud },
                (None, Some(a)) => kiss::KissTarget::Tcp(a),
                _ => return Err("kiss: exactly one of device=PATH or connect=HOST:PORT".into()),
            },
            port: kiss_port,
            node: bus_node,
        }),
        "ethernet" if key_file.is_some() => {
            return Err("ethernet: key-file isn't supported on Ethernet interfaces yet".into());
        }
        "ethernet" => IfaceKind::Ethernet(ethernet::EthernetConfig {
            dev: can_dev.ok_or("ethernet: dev=NAME is required")?,
            ethertype: eth_type,
        }),
        "can" if key_file.is_some() => {
            return Err("can: key-file isn't supported on CAN interfaces yet".into());
        }
        "can" if !can_fd && can_frame.is_some_and(|f| f != 8) => {
            return Err("can: frame= above 8 needs fd=on".into());
        }
        "can" => IfaceKind::Can(can::CanConfig {
            dev: can_dev.ok_or("can: dev=NAME is required")?,
            node: can_node.ok_or("can: node=1..254 is required (this node's bus address)")?,
            fd: can_fd,
            frame_len: if can_fd { can_frame.unwrap_or(64) } else { 8 },
            prefix: can_prefix,
        }),
        "stream" if key_file.is_some() => {
            return Err("stream: key-file isn't supported on stream interfaces yet".into());
        }
        "stream" => IfaceKind::Stream {
            target: match (command, stream_connect, stream_listen) {
                (Some([]), ..) => return Err("stream: `--` needs a command after it".into()),
                (Some(c), None, None) => {
                    stream::StreamTarget::Exec(c.iter().map(|w| w.to_string()).collect())
                }
                (None, Some(p), None) => stream::StreamTarget::Connect(p),
                (None, None, Some(p)) => stream::StreamTarget::Listen(p),
                (None, None, None) => {
                    return Err(
                        "stream: needs one of `-- COMMAND...`, connect=PATH or listen=PATH".into(),
                    );
                }
                _ => {
                    return Err("stream: only one of `-- COMMAND...`, connect= and listen=".into());
                }
            },
            node: bus_node,
        },
        "ble" if key_file.is_some() => {
            return Err("ble: key-file isn't supported on Bluetooth interfaces yet".into());
        }
        "ble" => IfaceKind::Ble {
            addr: ble_addr.ok_or("ble: addr=aa:bb:cc:dd:ee:ff is required")?,
            random: ble_random,
            psm,
        },
        _ => {
            return Err(format!(
                "unknown interface kind {kind:?} (udp, tcp, serial, stream, can, ethernet, kiss, ble)"
            ));
        }
    };
    if own_first {
        if relay_share.is_some_and(|s| s > 0) {
            return Err(
                "relay-policy=own-first means relay-share=0; use share with a share".into(),
            );
        }
        relay_share = Some(0);
    }
    if relay_share == Some(0) && relay_policy == RelayPolicy::Cap {
        return Err("relay-share=0 with relay-policy=cap relays nothing: use relay=off".into());
    }
    Ok(IfaceConfig {
        name: name.to_string(),
        kind,
        rate,
        cost,
        relay,
        relay_share,
        relay_policy,
        mtu,
        key_file,
        area,
        arq,
    })
}

/// Parses a rate in bit/s: digits with an optional `k`, `M` or `G` (powers of 1000; `K` and
/// `m`/`g` accepted too). Zero is refused.
pub fn parse_rate(s: &str) -> Option<u64> {
    let (num, mul) = match s.as_bytes().last()? {
        b'k' | b'K' => (&s[..s.len() - 1], 1_000),
        b'm' | b'M' => (&s[..s.len() - 1], 1_000_000),
        b'g' | b'G' => (&s[..s.len() - 1], 1_000_000_000),
        _ => (s, 1),
    };
    num.parse::<u64>().ok()?.checked_mul(mul).filter(|&r| r > 0)
}

/// Default routing cost of a link of `rate` bit/s: `1 + ⌊100 Mbit/s ÷ rate⌋`:
/// 1 Gbit/s costs 1, 100 Mbit/s 2, 1 Mbit/s 101, 5 kbit/s 20 001.
pub fn default_cost(rate: u64) -> u32 {
    u32::try_from(1 + 100_000_000 / rate.max(1)).unwrap_or(u32::MAX)
}

/// The rate assumed for loopback and when nothing can be read.
const LOOPBACK_RATE: u64 = 10_000_000_000;
const FALLBACK_RATE: u64 = 1_000_000_000;

/// Best guess of the link rate for an interface bound to `ip`: 10 Gbit/s on loopback, else
/// the speed of the NIC behind the IPv4 default route (`/sys/class/net/<dev>/speed`), else
/// 1 Gbit/s. A specific bind address still uses the default route's NIC: configure `rate=`
/// when that's wrong.
pub fn detect_rate(ip: IpAddr) -> u64 {
    if ip.is_loopback() {
        return LOOPBACK_RATE;
    }
    default_route_dev()
        .and_then(|dev| std::fs::read_to_string(format!("/sys/class/net/{dev}/speed")).ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&mbit| mbit > 0)
        .map_or(FALLBACK_RATE, |mbit| mbit as u64 * 1_000_000)
}

/// The link speed of network device `dev` (`/sys/class/net/<dev>/speed`), else the fallback.
pub fn link_rate(dev: &str) -> u64 {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&mbit| mbit > 0)
        .map_or(FALLBACK_RATE, |mbit| mbit as u64 * 1_000_000)
}

/// The device of the IPv4 default route, from `/proc/net/route`.
fn default_route_dev() -> Option<String> {
    let t = std::fs::read_to_string("/proc/net/route").ok()?;
    t.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() > 2 && f[1] == "00000000").then(|| f[0].to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ble() {
        let c = NetConfig::parse("iface bt ble addr=02:11:22:33:44:55\n").unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Ble {
                addr: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
                random: false,
                psm: ble::DEFAULT_PSM
            }
        );
        let c = NetConfig::parse("iface bt ble addr=c0:00:00:00:00:01 addr-type=random psm=0x85\n")
            .unwrap();
        assert!(matches!(
            c.ifaces[0].kind,
            IfaceKind::Ble {
                random: true,
                psm: 0x85,
                ..
            }
        ));
        for bad in [
            "iface bt ble\n",
            "iface bt ble addr=02:11\n",
            "iface bt ble addr=02:11:22:33:44:55 psm=0x01\n",
            "iface bt ble addr=02:11:22:33:44:55 addr-type=x\n",
            "iface bt ble addr=02:11:22:33:44:55 key-file=k\n",
            "iface bt ble addr=02:11:22:33:44:55 device=/dev/x\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_kiss() {
        let c = NetConfig::parse("iface vhf kiss connect=127.0.0.1:8001 node=12 port=1\n").unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Kiss(kiss::KissConfig {
                target: kiss::KissTarget::Tcp("127.0.0.1:8001".into()),
                port: 1,
                node: Some(12),
            })
        );
        let c = NetConfig::parse("iface r kiss device=/dev/ttyUSB0 baud=9600\n").unwrap();
        assert!(matches!(
            &c.ifaces[0].kind,
            IfaceKind::Kiss(k) if k.node.is_none()
                && k.target == kiss::KissTarget::Serial { device: "/dev/ttyUSB0".into(), baud: 9600 }
        ));
        for bad in [
            "iface r kiss\n",
            "iface r kiss device=/dev/x connect=h:1\n",
            "iface r kiss connect=h:1 port=16\n",
            "iface r kiss connect=h:1 node=255\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_ethernet() {
        let c = NetConfig::parse("iface lan ethernet dev=eth0 ethertype=0x88b6\n").unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Ethernet(ethernet::EthernetConfig {
                dev: "eth0".into(),
                ethertype: 0x88B6,
            })
        );
        let c = NetConfig::parse("iface lan ethernet dev=eth0\n").unwrap();
        assert!(matches!(&c.ifaces[0].kind, IfaceKind::Ethernet(e) if e.ethertype == 0x88B5));
        for bad in [
            "iface l ethernet\n",
            "iface l ethernet dev=eth0 ethertype=0x0500\n",
            "iface l ethernet dev=eth0 ethertype=88b5\n",
            "iface l ethernet dev=eth0 node=3\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_can() {
        let c = NetConfig::parse("iface bus can dev=can0 node=5 fd=on frame=32 prefix=0x123\n")
            .unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Can(can::CanConfig {
                dev: "can0".into(),
                node: 5,
                fd: true,
                frame_len: 32,
                prefix: 0x123,
            })
        );
        let c = NetConfig::parse("iface bus can dev=vcan0 node=254\n").unwrap();
        assert!(matches!(
            &c.ifaces[0].kind,
            IfaceKind::Can(k) if k.frame_len == 8 && !k.fd && k.prefix == 0x0B1
        ));
        for bad in [
            "iface b can node=1\n",
            "iface b can dev=can0\n",
            "iface b can dev=can0 node=0\n",
            "iface b can dev=can0 node=255\n",
            "iface b can dev=can0 node=1 frame=64\n",
            "iface b can dev=can0 node=1 fd=on frame=40\n",
            "iface b can dev=can0 node=1 prefix=0x2000\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_stream() {
        let c = NetConfig::parse(
            "iface far stream rate=10M -- ssh -T far.example.org kin link /run/kin/l.sock\n",
        )
        .unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Stream {
                node: None,
                target: stream::StreamTarget::Exec(
                    [
                        "ssh",
                        "-T",
                        "far.example.org",
                        "kin",
                        "link",
                        "/run/kin/l.sock"
                    ]
                    .map(String::from)
                    .to_vec()
                )
            }
        );
        assert_eq!(c.ifaces[0].rate, Some(10_000_000));
        let c = NetConfig::parse("iface l stream listen=/run/kin/l.sock\n").unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Stream {
                target: stream::StreamTarget::Listen(PathBuf::from("/run/kin/l.sock")),
                node: None,
            }
        );
        for bad in [
            "iface s stream\n",
            "iface s stream --\n",
            "iface s stream connect=/a listen=/b\n",
            "iface s stream connect=/a -- cat\n",
            "iface s stream listen=/a key-file=k\n",
            "iface s udp bind=0.0.0.0:1 -- cat\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_multidrop() {
        let c =
            NetConfig::parse("iface rs serial device=/dev/ttyUSB0 baud=115200 node=3 rs485=rts\n")
                .unwrap();
        assert!(matches!(
            c.ifaces[0].kind,
            IfaceKind::Serial {
                node: Some(3),
                rs485_rts: true,
                ..
            }
        ));
        let c = NetConfig::parse("iface s stream node=9 connect=/run/hub.sock\n").unwrap();
        assert!(matches!(
            c.ifaces[0].kind,
            IfaceKind::Stream { node: Some(9), .. }
        ));
        for bad in [
            "iface rs serial device=/dev/x node=0\n",
            "iface rs serial device=/dev/x node=255\n",
            "iface rs serial device=/dev/x rs485=rts\n",
            "iface rs serial device=/dev/x node=2 rs485=yes\n",
            "iface s stream node=2 listen=/a\n",
            "iface u udp bind=0.0.0.0:1 node=2\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_serial() {
        let c = NetConfig::parse("iface radio serial device=/dev/ttyUSB0 baud=921600 mtu=255\n")
            .unwrap();
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Serial {
                device: PathBuf::from("/dev/ttyUSB0"),
                baud: 921_600,
                node: None,
                rs485_rts: false,
            }
        );
        assert_eq!(c.ifaces[0].mtu, Some(255));
        let c = NetConfig::parse("iface p serial device=/dev/ttyACM0\n").unwrap();
        assert!(matches!(
            c.ifaces[0].kind,
            IfaceKind::Serial {
                baud: DEFAULT_BAUD,
                ..
            }
        ));
        for bad in [
            "iface p serial\n",
            "iface p serial device=/dev/x baud=12\n",
            "iface p serial device=/dev/x key-file=k\n",
            "iface p serial device=/dev/x bind=0.0.0.0:1\n",
        ] {
            assert!(NetConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_pq_keys() {
        let c = NetConfig::parse("").unwrap();
        assert!(c.address_v2 && c.pq_auth);
        assert_eq!(c.announce_chain, None);
        let c = NetConfig::parse("address-v2 off\npq-auth no\n").unwrap();
        assert!(!c.address_v2 && !c.pq_auth);
        let c = NetConfig::parse("announce-chain off\n").unwrap();
        assert_eq!(c.announce_chain, Some(false));
        let e = NetConfig::parse("address-v2 maybe\npq-auth\n").unwrap_err();
        assert_eq!(e.iter().map(|e| e.line).collect::<Vec<_>>(), [1, 2]);
        let c = NetConfig::parse("area-pq area.pq\npq-records require\n").unwrap();
        assert_eq!(c.area_pq, Some(PathBuf::from("area.pq")));
        assert_eq!(c.pq_records, Some(kin_net::node::PqRecords::Require));
        assert!(NetConfig::parse("pq-records maybe\n").is_err());
    }

    #[test]
    fn parse_full_config() {
        let text = "\
# a relay
identity /var/lib/kin/identity
relay off
iface lan  udp bind=0.0.0.0:4243 broadcast=on peer=192.0.2.14:4243 peer=198.51.100.1:1 peer=home.example.net:4243 keepalive=10
iface sub  udp bind=192.0.2.5:0 broadcast=192.0.2.255 rate=100M relay=off relay-share=25% relay-policy=share mtu=1200
iface wan  tcp listen=0.0.0.0:4244 rate=50M key-file=/etc/kin/wan.key  # trailing comment
iface home tcp connect=example.org:4244 connect=198.51.100.2:4244 rate=20M cost=8
";
        let c = NetConfig::parse(text).unwrap();
        assert_eq!(c.identity, Some(PathBuf::from("/var/lib/kin/identity")));
        assert!(!c.relay);
        assert_eq!(c.ifaces.len(), 4);
        assert_eq!(
            c.ifaces[0].kind,
            IfaceKind::Udp {
                bind: "0.0.0.0:4243".parse().unwrap(),
                broadcast: Broadcast::Limited,
                peers: vec![
                    "192.0.2.14:4243".parse().unwrap(),
                    "198.51.100.1:1".parse().unwrap()
                ],
                peer_names: vec!["home.example.net:4243".into()],
                keepalive: Some(Duration::from_secs(10)),
                discover: Some(discover::PORT),
            }
        );
        assert!(matches!(
            c.ifaces[1].kind,
            IfaceKind::Udp { keepalive: Some(k), .. } if k == DEFAULT_KEEPALIVE
        ));
        for bad in [
            "peer=home",
            "peer=:4243",
            "peer=home:0",
            "keepalive=0",
            "keepalive=x",
            "discover=maybe",
        ] {
            let t = format!("iface u udp bind=0.0.0.0:1 {bad}\n");
            assert!(NetConfig::parse(&t).is_err(), "{bad}");
        }
        let off =
            NetConfig::parse("iface u udp bind=0.0.0.0:1 keepalive=off discover=off\n").unwrap();
        assert!(matches!(
            off.ifaces[0].kind,
            IfaceKind::Udp {
                keepalive: None,
                discover: None,
                ..
            }
        ));
        assert_eq!(c.ifaces[0].rate, None);
        assert!(c.ifaces[0].relay);
        assert!(matches!(
            c.ifaces[1].kind,
            IfaceKind::Udp { broadcast: Broadcast::To(a), .. } if a == Ipv4Addr::new(192, 0, 2, 255)
        ));
        assert_eq!(c.ifaces[1].rate, Some(100_000_000));
        assert!(!c.ifaces[1].relay);
        assert_eq!(c.ifaces[1].relay_share, Some(25));
        assert_eq!(c.ifaces[1].relay_policy, RelayPolicy::Share);
        assert_eq!(c.ifaces[1].mtu, Some(1200));
        assert_eq!(c.ifaces[0].mtu, None);
        let lora = NetConfig::parse(
            "iface lora tcp connect=a:1 rate=3k relay-policy=own-first mtu=255 arq=on\n",
        )
        .unwrap();
        assert_eq!(
            (lora.ifaces[0].relay_policy, lora.ifaces[0].relay_share),
            (RelayPolicy::Share, Some(0))
        );
        assert!(lora.ifaces[0].arq);
        assert!(!c.ifaces[0].arq);
        assert!(NetConfig::parse("iface lora tcp connect=a:1 arq=maybe\n").is_err());
        assert_eq!(c.ifaces[0].relay_share, None);
        assert_eq!(
            c.ifaces[2].kind,
            IfaceKind::Tcp {
                listen: Some("0.0.0.0:4244".parse().unwrap()),
                connect: vec![]
            }
        );
        assert_eq!(
            c.ifaces[2].key_file,
            Some(PathBuf::from("/etc/kin/wan.key"))
        );
        assert_eq!(c.ifaces[3].key_file, None);
        assert_eq!(c.ifaces[3].cost, Some(8));
        assert_eq!(
            c.ifaces[3].kind,
            IfaceKind::Tcp {
                listen: None,
                connect: vec!["example.org:4244".into(), "198.51.100.2:4244".into()]
            }
        );
        let empty = NetConfig::parse("\n# nothing\n").unwrap();
        assert!(empty.relay && empty.ifaces.is_empty() && empty.identity.is_none());
        assert!(empty.trace);
        assert!(!NetConfig::parse("trace off").unwrap().trace);
        assert!(NetConfig::parse("trace maybe").is_err());
    }

    #[test]
    fn config_errors_have_line_numbers() {
        let text = "\
iface ok udp bind=0.0.0.0:1
iface ok udp bind=0.0.0.0:2
iface x udp
iface y tcp
iface z udp bind=0.0.0.0:1 key-file
iface w udp bind=nope
iface v serial port=/dev/ttyUSB0
iface Bad udp bind=0.0.0.0:3
relay maybe
iface u udp bind=0.0.0.0:4 rate=fast
iface t udp bind=0.0.0.0:4 cost=0
iface s udp bind=0.0.0.0:4 listen=0.0.0.0:5
iface r udp bind=0.0.0.0:4 relay-share=101
frobnicate
";
        let e = NetConfig::parse(text).unwrap_err();
        let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
        assert_eq!(lines, (2..=14).collect::<Vec<_>>());
        assert!(e[11].message.contains("relay-share"), "{}", e[11]);
        assert!(e[0].message.contains("duplicate"));
        assert!(e[3].message.contains("key=value"), "{}", e[3]);
        assert!(e[12].to_string().starts_with("line 14: unknown"));
    }

    #[test]
    fn rates_and_costs() {
        assert_eq!(parse_rate("9600"), Some(9600));
        assert_eq!(parse_rate("50k"), Some(50_000));
        assert_eq!(parse_rate("100M"), Some(100_000_000));
        assert_eq!(parse_rate("1G"), Some(1_000_000_000));
        assert_eq!(parse_rate("0"), None);
        assert_eq!(parse_rate("M"), None);
        assert_eq!(parse_rate("1.5M"), None);
        assert_eq!(parse_rate("99999999999G"), None);
        assert_eq!(default_cost(10_000_000_000), 1);
        assert_eq!(default_cost(1_000_000_000), 1);
        assert_eq!(default_cost(100_000_000), 2);
        assert_eq!(default_cost(50_000_000), 3);
        assert_eq!(default_cost(1_000_000), 101);
        assert_eq!(default_cost(5_000), 20_001);
        assert_eq!(default_cost(1), 100_000_001);
        assert_eq!(detect_rate(IpAddr::V4(Ipv4Addr::LOCALHOST)), LOOPBACK_RATE);
        assert!(detect_rate(IpAddr::V4(Ipv4Addr::UNSPECIFIED)) > 0);
    }
}
