//! Offline token management. Signing uses the selected local identity.
//! The verifier's directory contains only locally installed signed lists.
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kin_net::capability::{self, Grant, revocations};
use kin_net::rng::Rng;
use kin_net::wire::capability::{Link, MAX_LEN, MAX_LINKS};
use kin_std::rng::OsRng;

use crate::{Opts, Result, hex, io_err, load_identity};

pub fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub fn key<const N: usize>(s: &str) -> Result<[u8; N]> {
    kin_apps::parse_hex(s).ok_or_else(|| format!("expected {} hex digits", N * 2))
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut data))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() > limit {
        return Err("file exceeds format limit".into());
    }
    Ok(data)
}

pub fn token(path: &str) -> Result<Vec<u8>> {
    let bytes = read(Path::new(path), MAX_LEN)?;
    capability::inspect(&bytes, &mut [Link::EMPTY; MAX_LINKS])
        .map_err(|e| format!("invalid token: {e:?}"))?;
    Ok(bytes)
}

fn actions(s: &str) -> Result<u8> {
    let mut mask = 0;
    for item in s.split(',') {
        mask |= match item {
            "pub" => 1,
            "sub" => 2,
            "call" => 4,
            "act" => 8,
            "tcp" => 16,
            "udp" => 32,
            "deposit" => 64,
            _ => return Err(format!("unknown action {item:?}")),
        };
    }
    Ok(mask)
}

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = File::create_new(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(io_err)
}

fn list(bytes: &[u8]) -> Result<revocations::List<'_>> {
    revocations::verify(bytes, &mut vec![0; bytes.len()])
        .map_err(|e| format!("invalid revocation list: {e:?}"))
}

// Keep the verified file in the trusted local directory across restarts.
// Serialize installers and only replace the old snapshot after a full write.
pub(crate) fn install(dir: &Path, bytes: &[u8]) -> Result<()> {
    let new = list(bytes)?;
    fs::create_dir_all(dir).map_err(io_err)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(".install"))
        .map_err(io_err)?;
    lock.lock().map_err(io_err)?;
    let name = hex(new.issuer());
    let dest = dir.join(&name);
    if dest.try_exists().map_err(io_err)? {
        let old = read(&dest, revocations::MAX_LEN)?;
        if !list(&old)?.accepts(&new) {
            return Err(
                "snapshot must advance the generation and retain all revoked serials".into(),
            );
        }
    }
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    save(&tmp, bytes)?;
    fs::rename(&tmp, &dest).map_err(io_err)?;
    #[cfg(unix)]
    File::open(dir).and_then(|d| d.sync_all()).map_err(io_err)?;
    Ok(())
}

/// A service keeps this store for its lifetime. Only signed snapshots installed
/// by the local administrator may change, including across service restarts.
#[derive(Debug)]
pub struct Store {
    dir: std::path::PathBuf,
    lists: std::sync::Mutex<std::collections::HashMap<[u8; 32], Snapshot>>,
}

#[derive(Debug)]
struct Snapshot {
    bytes: Vec<u8>,
    serials: Vec<[u8; 16]>,
}

impl Store {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            lists: Default::default(),
        }
    }

    pub fn current(&self, issuer: &[u8; 32], serial: &[u8; 16]) -> bool {
        let Ok(mut cache) = self.lists.lock() else {
            return false;
        };
        let Ok(bytes) = read(&self.dir.join(hex(issuer)), revocations::MAX_LEN) else {
            return false;
        };
        let old = cache.get(issuer);
        if let Some(old) = old.filter(|o| o.bytes == bytes) {
            return old.serials.binary_search(serial).is_err();
        }
        let Ok(next) = list(&bytes) else { return false };
        if let Some(old) = old {
            let Ok(prev) = list(&old.bytes) else {
                return false;
            };
            if !prev.accepts(&next) {
                return false;
            }
        }
        if next.issuer() != issuer {
            return false;
        }
        let ok = !next.contains(serial);
        let serials = next.serials().to_vec();
        cache.insert(*issuer, Snapshot { bytes, serials });
        ok
    }
}

pub fn run(o: &Opts, args: &[&str]) -> Result<()> {
    match args {
        ["clock", sequence, "--out", path] => {
            let ms = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "clock unavailable")?
                    .as_millis(),
            )
            .map_err(|_| "time overflow")?;
            let mut buf = [0; 512];
            let n = kin_net::announce::build_announce(
                &load_identity(o)?,
                &kin_net::identity::NameHash::of("kin.clock"),
                sequence.parse().map_err(|_| "bad sequence")?,
                &ms.to_le_bytes(),
                &mut buf,
            )
            .map_err(|_| "cannot sign time")?;
            save(Path::new(path), &buf[..n])
        }
        ["inspect", path] => {
            let bytes = read(Path::new(path), MAX_LEN)?;
            let mut slots = [Link::EMPTY; MAX_LINKS];
            let links = capability::inspect(&bytes, &mut slots)
                .map_err(|e| format!("invalid token: {e:?}"))?;
            println!("Signatures and delegation verified. Trust, time and revocations unchecked.");
            for l in links {
                println!(
                    "issuer={} holder={} audience={} serial={} resource={} actions={:#04x} expires={} depth={}",
                    hex(l.issuer),
                    hex(l.holder),
                    hex(l.audience),
                    hex(l.serial),
                    String::from_utf8_lossy(l.resource),
                    l.actions,
                    l.expires,
                    l.depth
                );
            }
            Ok(())
        }
        [
            "issue" | "narrow",
            source,
            holder,
            resource,
            rights,
            expires,
            depth,
            "--out",
            out,
        ] => {
            let mut parent = None;
            let audience = if args[0] == "issue" {
                key(source)?
            } else {
                let bytes = token(source)?;
                let mut slots = [Link::EMPTY; MAX_LINKS];
                let a = *kin_net::wire::capability::decode(&bytes, &mut slots)
                    .map_err(|_| "bad parent")?[0]
                    .audience;
                parent = Some(bytes);
                a
            };
            let expires = expires
                .parse()
                .map_err(|_| "expiry must be Unix seconds or 0")?;
            if expires != 0 && now().is_none_or(|t| t >= expires) {
                return Err("expiry is in the past or time unavailable".into());
            }
            let mut serial = [0; 16];
            OsRng::new().fill_bytes(&mut serial);
            let grant = Grant {
                holder: &key(holder)?,
                resource: resource.as_bytes(),
                actions: actions(rights)?,
                expires,
                depth: depth.parse().map_err(|_| "bad depth")?,
                serial: &serial,
            };
            let mut buf = [0; MAX_LEN];
            let n = capability::issue(
                &load_identity(o)?,
                &audience,
                grant,
                parent.as_deref(),
                &mut buf,
            )
            .map_err(|e| format!("cannot issue grant: {e:?}"))?;
            save(Path::new(out), &buf[..n])?;
            println!("serial={}", hex(&serial));
            Ok(())
        }
        ["revocations", generation, "--out", out, items @ ..] => {
            let mut serials = items
                .iter()
                .map(|s| key::<16>(s))
                .collect::<Result<Vec<_>>>()?;
            serials.sort_unstable();
            let mut buf = vec![0; 127 + 16 * serials.len()];
            let data = revocations::sign(
                &load_identity(o)?,
                generation.parse().map_err(|_| "bad generation")?,
                &serials,
                &mut buf,
            )
            .map_err(|e| format!("cannot sign list: {e:?}"))?;
            save(Path::new(out), data)
        }
        ["install", dir, path] => install(
            Path::new(dir),
            &read(Path::new(path), revocations::MAX_LEN)?,
        ),
        _ => Err("invalid token command, see kin --help".into()),
    }
}
