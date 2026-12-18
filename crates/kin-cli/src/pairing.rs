//! Pairing from the command line (docs/milestone-4.5.md §5).
//!
//! ```text
//! rtr --config /etc/kin/daemon.conf pair <CODE> [--device IP:PORT] [--wait SECS]
//! rtr --config dev.conf daemon --pairable [--pair-code-file PATH]
//! ```
//!
//! **Home side** (`kin pair`): reads the home daemon's config for its first keyed UDP interface
//! (its network key and port) and its identity, waits for a pairable device's beacon (or takes
//! `--device`), runs the pairing with the typed code, and records the device's identity in
//! `paired` next to the identity file. With more than one pairable device on the LAN it stops
//! and lists them: trying a code on the wrong device would cost that device a try.
//!
//! **Device side** (`kin daemon --pairable`): if a keyed interface's key file doesn't exist
//! yet, the daemon first pairs. The code is the factory code from `--pair-code-file` (8 digits;
//! valid until the first successful pairing, which creates `<file>.used`; deleting that file
//! is the factory reset), else a fresh random code printed on the log. Once paired, the network
//! key is written to the key file (mode 0600), the home node's identity is pinned in `home.pub`
//! next to the identity file, and the daemon starts as usual (LAN discovery then finds the home
//! node, since both now have the key).

use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kin_std::iface::netkey::NetKey;
use kin_std::iface::{IfaceConfig, IfaceKind, discover};
use kin_std::pair::{self, Code, Offer};

use crate::{Opts, Result, hex, identity_path, load_identity};

/// How long `kin pair` runs the exchange once it found the device.
const EXCHANGE: Duration = Duration::from_secs(10);

fn discover_port(i: &IfaceConfig) -> u16 {
    match i.kind {
        IfaceKind::Udp {
            discover: Some(p), ..
        } => p,
        _ => discover::PORT,
    }
}

/// The file `name` next to the identity file.
fn beside_identity(o: &Opts, name: &str) -> Result<PathBuf> {
    let id = identity_path(o)?;
    Ok(id.parent().unwrap_or(Path::new(".")).join(name))
}

/// `kin pair CODE`: the home node's side.
pub(crate) fn home(o: &Opts, args: &[&str]) -> Result<()> {
    let [code] = args else {
        return Err("usage: kin pair <CODE> [--device IP:PORT] [--wait SECS]".into());
    };
    let code = Code::parse(code).ok_or("a pairing code is 8 digits")?;
    let iface = o
        .ifaces
        .iter()
        .find(|i| i.key_file.is_some() && matches!(i.kind, IfaceKind::Udp { .. }))
        .ok_or(
            "kin pair needs the home daemon's config (--config PATH or --system) with a keyed \
             udp interface",
        )?;
    let IfaceKind::Udp { bind, .. } = &iface.kind else {
        unreachable!("udp")
    };
    let key_path = iface.key_file.as_deref().expect("keyed");
    let network_key = NetKey::load(key_path).map_err(|e| e.to_string())?;
    let identity = load_identity(o)?.public_key().0;
    let to = match o.device {
        Some(d) => d,
        None => {
            eprintln!("waiting for a pairable device on the LAN…");
            let found =
                pair::find_pairable(discover_port(iface), Duration::from_secs(o.wait.max(1)))
                    .map_err(|e| format!("discovery: {e}"))?;
            match found.as_slice() {
                [] => {
                    return Err(
                        "no pairable device heard (is it running `kin daemon --pairable`?)".into(),
                    );
                }
                [d] => *d,
                many => {
                    let list: Vec<String> = many.iter().map(ToString::to_string).collect();
                    return Err(format!(
                        "several pairable devices: {}; pick one with --device",
                        list.join(", ")
                    ));
                }
            }
        }
    };
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let offer = Offer {
        network_key,
        identity,
        port: bind.port(),
    };
    let d = pair::run_home(&sock, &code, offer, to, EXCHANGE).map_err(|e| e.to_string())?;
    let rec = beside_identity(o, "paired")?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&rec)
        .map_err(|e| format!("{}: {e}", rec.display()))?;
    writeln!(f, "{} {}", hex(&d.identity), d.addr).map_err(|e| e.to_string())?;
    println!("paired with {} at {}", hex(&d.identity), d.addr);
    println!("check number {:06} (the device shows the same)", d.check);
    Ok(())
}

/// `kin daemon --pairable`: pairs first if a keyed interface has no key file yet.
pub(crate) fn before_daemon(o: &Opts) -> Result<()> {
    let Some(iface) = o
        .ifaces
        .iter()
        .find(|i| i.key_file.as_ref().is_some_and(|k| !k.exists()))
    else {
        eprintln!("--pairable: nothing to pair (no keyed interface without its key file)");
        return Ok(());
    };
    let key_path = iface.key_file.clone().expect("keyed");
    let factory = o
        .pair_code_file
        .as_ref()
        .filter(|f| !used_marker(f).exists());
    let code = match factory {
        Some(f) => {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
            eprintln!("pairing with the factory code from {}", f.display());
            Code::parse(text.trim())
                .ok_or_else(|| format!("{}: not an 8-digit code", f.display()))?
        }
        None => {
            let c = Code::random();
            println!(
                "pairing code {c} (valid 10 minutes): on the home node, run `kin pair {}`",
                c.to_string().replace(' ', "")
            );
            c
        }
    };
    let identity = load_identity(o)?.public_key().0;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let p = pair::run_device(&sock, code, identity, discover_port(iface))
        .map_err(|e| format!("pairing: {e}"))?;
    p.network_key
        .save(&key_path)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    let pin = beside_identity(o, "home.pub")?;
    std::fs::write(&pin, format!("{} {}\n", hex(&p.home_identity), p.home_addr))
        .map_err(|e| format!("{}: {e}", pin.display()))?;
    if let Some(f) = factory {
        let m = used_marker(f);
        std::fs::write(&m, "").map_err(|e| format!("{}: {e}", m.display()))?;
    }
    println!(
        "paired with home node {} at {}; network key in {}",
        hex(&p.home_identity),
        p.home_addr,
        key_path.display()
    );
    println!("check number {:06} (the home node shows the same)", p.check);
    Ok(())
}

/// `<factory code file>.used`: present once the factory code paired.
fn used_marker(f: &Path) -> PathBuf {
    let mut s = f.as_os_str().to_owned();
    s.push(".used");
    PathBuf::from(s)
}
