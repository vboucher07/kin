//! Network keys (docs/milestone-3.md §8, Q11): a 32-byte secret shared by the nodes allowed on
//! an interface.
//!
//! On a keyed interface every packet except data (type 0), i.e. announces, handshakes, path
//! requests and path refusals, carries a 16-byte keyed-BLAKE2s MAC of the packet after it.
//! The receiving interface checks and strips it before the packet reaches a shard, so the node
//! never sees an unauthenticated control packet. Data packets carry no MAC: a relay only
//! forwards labels it handed out during a MAC'd handshake, the endpoints authenticate the data
//! themselves, and a TCP connection must have delivered a valid MAC before any of its data
//! packets are accepted (a stranger's connection never does).
//!
//! A keyed **UDP** interface MACs every datagram, data and the driver's echo packets included
//! (docs/milestone-4.5.md §7, option b): UDP has no connection that proves itself first, so a
//! stranger who learnt a relay label could otherwise inject data, and an unkeyed echo would
//! make the node a reflector. [`NetKey::seal_into`] and [`NetKey::open`] do it.
//!
//! The MAC carries no freshness: someone who can read a keyed link can replay its control
//! packets (announces are signed and sequenced anyway; a replayed handshake gets a relay label
//! but no session). Keys stop strangers from using a relay, they don't hide traffic.
//!
//! # Key file
//! 64 hex digits (surrounding whitespace ignored), not readable by others (mode 0600, or 0640
//! with the daemon's group). `kin netkey new FILE` makes one; copy it to every node.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use kin_crypto::blake2s::Blake2s;
use kin_crypto::util::{ct_eq, zeroize};
use kin_net::rng::Rng;

use crate::rng::OsRng;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// MAC length in bytes, appended to control packets on a keyed interface.
pub const MAC_LEN: usize = 16;

/// A network key.
#[derive(Clone, PartialEq, Eq)]
pub struct NetKey([u8; KEY_LEN]);

impl std::fmt::Debug for NetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NetKey(..)")
    }
}

impl Drop for NetKey {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

/// Whether a packet starting with `first` carries a MAC on a keyed interface: everything but
/// data packets (type 0).
pub fn needs_mac(first: u8) -> bool {
    (first >> 3) & 7 != 0
}

impl NetKey {
    /// A key from its bytes.
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        NetKey(bytes)
    }

    /// A fresh random key.
    pub fn random() -> Self {
        let mut k = [0u8; KEY_LEN];
        OsRng::new().fill_bytes(&mut k);
        NetKey(k)
    }

    /// The MAC of `packet`.
    pub fn mac(&self, packet: &[u8]) -> [u8; MAC_LEN] {
        let mut h = Blake2s::new_keyed(&self.0, MAC_LEN);
        h.update(packet);
        let mut out = [0u8; MAC_LEN];
        h.finalize(&mut out);
        out
    }

    /// `packet` as sent on a keyed interface: with its MAC appended if it needs one.
    pub fn seal(&self, packet: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(packet.len() + MAC_LEN);
        v.extend_from_slice(packet);
        if packet.first().is_some_and(|&f| needs_mac(f)) {
            v.extend_from_slice(&self.mac(packet));
        }
        v
    }

    /// Appends `packet` and its MAC to `out`, whatever its type (keyed UDP).
    pub fn seal_into(&self, packet: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(packet);
        out.extend_from_slice(&self.mac(packet));
    }

    /// Checks and strips the MAC of a received control packet (or any packet, on UDP). `None`: missing or wrong.
    pub fn open<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let body_len = packet.len().checked_sub(MAC_LEN).filter(|&n| n > 0)?;
        let (body, tag) = packet.split_at(body_len);
        ct_eq(&self.mac(body), tag).then_some(body)
    }

    /// Loads a key file (module docs). Refuses one that others can read.
    pub fn load(path: &Path) -> io::Result<NetKey> {
        let bad = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        let mut f = File::open(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            let mode = f.metadata()?.permissions().mode();
            if mode & 0o007 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}: network key mode {:o} is readable by others; chmod 600 (or 640)",
                        path.display(),
                        mode & 0o777
                    ),
                ));
            }
        }
        #[cfg(windows)]
        crate::sys::windows::check_file_owner_only(path)?;
        let mut text = String::new();
        (&mut f).take(1024).read_to_string(&mut text)?;
        let hex = text.trim();
        let mut k = [0u8; KEY_LEN];
        if hex.len() != 2 * KEY_LEN {
            return Err(bad(format!(
                "{}: a network key is {} hex digits",
                path.display(),
                2 * KEY_LEN
            )));
        }
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2).unwrap_or("x"), 16)
                .map_err(|_| bad(format!("{}: not hex", path.display())))?;
        }
        Ok(NetKey(k))
    }

    /// Writes a fresh random key to a new file at `path` (mode 0600; never overwrites).
    pub fn create(path: &Path) -> io::Result<()> {
        NetKey::random().save(path)
    }

    /// The key's bytes (pairing hands them to a new device, encrypted; `dht-key`).
    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Writes this key to a new file at `path` (mode 0600; never overwrites).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let key = self;
        let mut text: String = key.0.iter().map(|b| format!("{b:02x}")).collect();
        text.push('\n');
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(path)?;
        #[cfg(windows)]
        crate::sys::windows::restrict_file_to_owner(path)?;
        let r = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
        // Wipe the hex copy of the secret.
        let mut bytes = text.into_bytes();
        zeroize(&mut bytes);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let k = NetKey::new([7; KEY_LEN]);
        let announce = [3 << 3, 1, 2, 3];
        let sealed = k.seal(&announce);
        assert_eq!(sealed.len(), announce.len() + MAC_LEN);
        assert_eq!(k.open(&sealed), Some(&announce[..]));
        // Data packets go out as they are.
        assert_eq!(k.seal(&[0, 9, 9]), vec![0, 9, 9]);
        // Wrong key, flipped bit, truncated, MAC alone.
        assert_eq!(NetKey::new([8; KEY_LEN]).open(&sealed), None);
        let mut bad = sealed.clone();
        bad[1] ^= 1;
        assert_eq!(k.open(&bad), None);
        assert_eq!(k.open(&sealed[..sealed.len() - 1]), None);
        assert_eq!(k.open(&sealed[announce.len()..]), None);
        assert_eq!(format!("{k:?}"), "NetKey(..)");
        // Keyed UDP: data packets get one too.
        let mut v = Vec::new();
        k.seal_into(&[0, 9, 9], &mut v);
        assert_eq!(v.len(), 3 + MAC_LEN);
        assert_eq!(k.open(&v), Some(&[0, 9, 9][..]));
        assert!(needs_mac(1 << 3) && needs_mac(2 << 3) && needs_mac(4 << 3 | 1));
        assert!(!needs_mac(0));
    }

    #[test]
    fn key_files() {
        let dir = std::env::temp_dir().join(format!("kin-netkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("k");
        let _ = std::fs::remove_file(&p);
        NetKey::create(&p).unwrap();
        assert_eq!(
            NetKey::create(&p).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let k = NetKey::load(&p).unwrap();
        assert_eq!(NetKey::load(&p).unwrap(), k);
        #[cfg(unix)]
        {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(NetKey::load(&p).is_ok());
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                NetKey::load(&p).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(&p, "abcd\n").unwrap();
        assert!(
            NetKey::load(&p)
                .unwrap_err()
                .to_string()
                .contains("hex digits")
        );
        std::fs::write(&p, "zz".repeat(KEY_LEN)).unwrap();
        assert!(
            NetKey::load(&p)
                .unwrap_err()
                .to_string()
                .contains("not hex")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
