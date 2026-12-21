//! `kin-ros2`: a bridge between ROS 2 and the Kin graph.
//!
//! ```text
//! kin-ros2 BRIDGE.CONF [--identity FILE] [--kin-config FILE] [--port N] [--peer HOST:PORT]...
//! ```
//!
//! `BRIDGE.CONF` lists what to bridge ([`kin_ros2::config`]). `--identity` is the Kin
//! identity file (created if missing; default `kin-ros2.id`), `--kin-config` a `kin` config
//! file for the Kin interfaces (a serial port, say); without one the bridge uses UDP on `--port`
//! (default: any) and the LAN. `--peer` adds a Kin peer to reach over UDP.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use kin_ros2::bridge::Bridge;
use kin_ros2::config::Config;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::identity_file;
use kin_std::iface::NetConfig;

const USAGE: &str = "usage: kin-ros2 BRIDGE.CONF [--identity FILE] [--kin-config FILE] [--port N] [--peer HOST:PORT]...";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kin-ros2: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (mut conf, mut identity, mut kin_config, mut port) =
        (None, PathBuf::from("kin-ros2.id"), None, 0u16);
    let mut peers: Vec<SocketAddr> = Vec::new();
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .ok_or_else(|| format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--identity" => identity = PathBuf::from(val()?),
            "--kin-config" => kin_config = Some(val()?),
            "--port" => port = val()?.parse().map_err(|_| "--port N")?,
            "--peer" => peers.push(val()?.parse().map_err(|_| "--peer HOST:PORT")?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if conf.is_none() && !a.starts_with('-') => conf = Some(a),
            _ => return Err(format!("unknown argument {a}\n{USAGE}")),
        }
    }
    let conf = conf.ok_or(USAGE)?;
    let text = std::fs::read_to_string(&conf).map_err(|e| format!("{conf}: {e}"))?;
    let cfg = Config::parse(&text).map_err(|e| format!("{conf}: {e}"))?;

    let seed = identity_file::load_or_create(&identity)
        .map_err(|e| format!("{}: {e}", identity.display()))?;
    let mut ecfg = EndpointConfig::new(seed);
    ecfg.port = port;
    ecfg.peers = peers;
    if let Some(p) = kin_config {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?;
        let c = NetConfig::parse(&text).map_err(|e| format!("{p}: {e:?}"))?;
        ecfg.interfaces = c.ifaces;
    }
    let ep = Endpoint::bind(ecfg).map_err(|e| e.to_string())?;
    let bridge = Bridge::start(&cfg, &ep)?;
    eprintln!(
        "kin-ros2: graph node {} ({} topics, {} services, {} actions)",
        bridge.graph.address(),
        cfg.topics.len(),
        cfg.services.len(),
        cfg.actions.len()
    );
    loop {
        std::thread::park();
    }
}
