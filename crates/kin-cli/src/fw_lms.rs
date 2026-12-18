//! The owner's LMS signer for hybrid firmware manifests (`kin_net::fw`, docs/milestone-5.5.md
//! §2.7). LMS is stateful: each of its 32 768 one-time keys may sign once, and signing twice with
//! one of them lets anyone forge signatures. So the state file is the key:
//!
//! - `<identity>.fw-lms` (mode 0600): the signer's state (which one-time key is next, and the
//!   secret seed) ‖ its public key. Made on first use, 8 s or so.
//! - Every signature first saves the advanced state (a new file, synced, renamed over the old one,
//!   directory synced), and signs only once that worked: a crash can waste a one-time key but
//!   never use one twice.
//! - `<identity>.fw-lms.lock` serialises signers on this machine.
//! - Never restore an old copy of the state file (a backup, another machine): it would sign again
//!   with keys already used. Losing it is safe: make a new one and provision devices with its key.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use kin_crypto::lms::{self, LmotsParam, LmsParam, LmsPrivateKey, LmsSignTicket};
use kin_net::fw::LMS_KEY_LEN;
use kin_net::rng::Rng;
use kin_std::rng::OsRng;

use crate::Result;

pub(crate) struct LmsSigner {
    path: PathBuf,
    sk: LmsPrivateKey,
    pk: [u8; LMS_KEY_LEN],
    /// Held (exclusively locked) for as long as the signer is open.
    _lock: File,
}

/// `<identity>.fw-lms`.
pub(crate) fn path_for(identity: &Path) -> PathBuf {
    let mut p = identity.as_os_str().to_os_string();
    p.push(".fw-lms");
    PathBuf::from(p)
}

impl LmsSigner {
    /// Opens the signer at `path`, making one with the firmware parameters if there is none.
    pub(crate) fn open(path: &Path) -> Result<LmsSigner> {
        Self::open_with(path, lms::FIRMWARE_LMS_PARAM, lms::FIRMWARE_LMOTS_PARAM)
    }

    pub(crate) fn open_with(path: &Path, lp: LmsParam, lo: LmotsParam) -> Result<LmsSigner> {
        let err = |e: io::Error| format!("{}: {e}", path.display());
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(err)?;
        }
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let mut lock_opts = OpenOptions::new();
        lock_opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        lock_opts.mode(0o600);
        let lock = lock_opts.open(&lock_name).map_err(err)?;
        #[cfg(windows)]
        let _ = kin_std::identity_file::restrict_private(Path::new(&lock_name));
        lock.lock().map_err(err)?;
        match fs::read(path) {
            Ok(b) => {
                kin_std::identity_file::check_private(path).map_err(err)?;
                let bad = || format!("{}: not an LMS signer state", path.display());
                let split = b.len().checked_sub(LMS_KEY_LEN).ok_or_else(bad)?;
                let sk = LmsPrivateKey::from_state(&b[..split]).map_err(|_| bad())?;
                let pk: [u8; LMS_KEY_LEN] = b[split..].try_into().map_err(|_| bad())?;
                Ok(LmsSigner {
                    path: path.to_path_buf(),
                    sk,
                    pk,
                    _lock: lock,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!(
                    "making the LMS firmware signing key {} (a few seconds) …",
                    path.display()
                );
                let mut rng = OsRng::new();
                let mut id = [0u8; lms::ID_LEN];
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut id);
                rng.fill_bytes(&mut seed);
                let (sk, pk_full) = LmsPrivateKey::generate(lp, lo, id, &seed)
                    .map_err(|e| format!("LMS keygen: {e}"))?;
                seed.fill(0);
                let mut pk = [0u8; LMS_KEY_LEN];
                pk_full
                    .encode(&mut pk)
                    .map_err(|e| format!("LMS key: {e}"))?;
                let s = LmsSigner {
                    path: path.to_path_buf(),
                    sk,
                    pk,
                    _lock: lock,
                };
                s.save()?;
                eprintln!(
                    "{}: keep it safe and never restore an old copy (that would reuse one-time keys)",
                    path.display()
                );
                Ok(s)
            }
            Err(e) => Err(err(e)),
        }
    }

    pub(crate) fn public_key(&self) -> &[u8; LMS_KEY_LEN] {
        &self.pk
    }

    pub(crate) fn remaining(&self) -> u32 {
        self.sk.remaining()
    }

    /// The next one-time key, once the state that marks it used is safely on disk.
    pub(crate) fn reserve(&mut self) -> Result<LmsSignTicket> {
        let t = self
            .sk
            .reserve()
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        // Dropped unused if saving fails: the file still names it as next, and it never signed.
        self.save()?;
        Ok(t)
    }

    /// Writes the state to a new file, syncs it, renames it over the old one and syncs the directory.
    fn save(&self) -> Result<()> {
        let err = |e: io::Error| {
            format!(
                "{}: saving the LMS state failed, not signing: {e}",
                self.path.display()
            )
        };
        let mut buf = [0u8; lms::MAX_LMS_STATE_LEN + LMS_KEY_LEN];
        let n = self
            .sk
            .encode_state(&mut buf)
            .map_err(|e| format!("LMS state: {e}"))?;
        buf[n..n + LMS_KEY_LEN].copy_from_slice(&self.pk);
        let mut tmp = self.path.as_os_str().to_os_string();
        tmp.push(format!(".tmp{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        let _ = fs::remove_file(&tmp);
        let written = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&tmp)?;
            #[cfg(windows)]
            kin_std::identity_file::restrict_private(&tmp)?;
            f.write_all(&buf[..n + LMS_KEY_LEN])?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.path)?;
            #[cfg(unix)]
            {
                let dir = self
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                File::open(dir)?.sync_all()?;
            }
            Ok(())
        })();
        buf.fill(0);
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written.map_err(err)
    }
}

/// 32 fresh random bytes (the LMS signature's randomizer).
pub(crate) fn randomizer() -> [u8; 32] {
    let mut r = [0u8; 32];
    OsRng::new().fill_bytes(&mut r);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kin-fw-lms-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn small(p: &Path) -> Result<LmsSigner> {
        LmsSigner::open_with(p, LmsParam::Sha256M32H5, LmotsParam::Sha256N32W8)
    }

    #[test]
    fn every_reservation_is_saved_before_it_is_used() {
        let d = dir("save");
        let p = d.join("identity.fw-lms");
        let pk;
        {
            let mut s = small(&p).unwrap();
            pk = *s.public_key();
            assert_eq!(s.remaining(), 32);
            let _t = s.reserve().unwrap();
            let _t = s.reserve().unwrap();
        }
        // Reopened (another run): the two reserved keys are gone, the public key is the same.
        let mut s = small(&p).unwrap();
        assert_eq!((s.remaining(), *s.public_key()), (30, pk));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        kin_std::identity_file::check_private(&p).unwrap();
        // Exhausted: refused, nothing more saved.
        for _ in 0..30 {
            s.reserve().unwrap();
        }
        assert!(s.reserve().is_err());
        drop(s);
        assert_eq!(small(&p).unwrap().remaining(), 0);
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_state_that_cannot_be_saved_signs_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("ro");
        let p = d.join("identity.fw-lms");
        let mut s = small(&p).unwrap();
        // The directory becomes read-only: the new state can't be written, so no key is handed out.
        fs::set_permissions(&d, fs::Permissions::from_mode(0o500)).unwrap();
        // (Root ignores directory permissions: nothing to check then.)
        let root = File::create(d.join("probe")).is_ok();
        let r = s.reserve();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        if !root {
            assert!(r.is_err());
            drop(s);
            assert_eq!(small(&p).unwrap().remaining(), 32);
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_state_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("perm");
        let p = d.join("identity.fw-lms");
        drop(small(&p).unwrap());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(small(&p).is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
