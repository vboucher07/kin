//! Persistent identity seed file (32 bytes, owner-only permissions).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kin_crypto::util::zeroize;
use kin_net::chain::{AnnounceChain, CACHE_LEN};
use kin_net::identity::Address;
use kin_net::rng::Rng;

use crate::rng::OsRng;

/// Seed length in bytes.
pub const SEED_LEN: usize = 32;

/// Default identity path: `$XDG_CONFIG_HOME/kin/identity` or `$HOME/.config/kin/identity` on
/// Unix; `%APPDATA%\kin\identity` (or `%LOCALAPPDATA%` / `%USERPROFILE%`) on Windows.
pub fn default_path() -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    #[cfg(windows)]
    let base = non_empty("APPDATA")
        .or_else(|| non_empty("LOCALAPPDATA"))
        .or_else(|| non_empty("USERPROFILE"))
        .map(PathBuf::from)?;
    #[cfg(not(windows))]
    let base = match non_empty("XDG_CONFIG_HOME") {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(non_empty("HOME")?).join(".config"),
    };
    Some(base.join("kin").join("identity"))
}

/// Loads the seed at `path`, creating a fresh random one (atomically, owner-only) if the file
/// does not exist. Parent directories are created.
///
/// Errors (`InvalidData`/`PermissionDenied`) if an existing file is not exactly 32 bytes or is
/// accessible by other users.
pub fn load_or_create(path: &Path) -> io::Result<[u8; SEED_LEN]> {
    match load(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut seed = [0u8; SEED_LEN];
    OsRng::new().fill_bytes(&mut seed);

    // Write a private temp file, then publish it with hard_link, which fails instead of
    // overwriting if another process created the identity first.
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".tmp{}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
    let written = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        crate::sys::windows::restrict_file_to_owner(&tmp)?;
        f.write_all(&seed)?;
        f.sync_all()
    })();
    let result = written.and_then(|()| fs::hard_link(&tmp, path));
    let _ = fs::remove_file(&tmp);
    match result {
        Ok(()) => Ok(seed),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load(path),
        Err(e) => Err(e),
    }
}

/// Restricts `path` so only the current user can access it (mode `0600` on Unix; protected
/// owner-only DACL on Windows).
pub fn restrict_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        crate::sys::windows::restrict_file_to_owner(path)
    }
}

/// Checks that `path` is not accessible to other users (mode `& 0o077 == 0` on Unix; owner-only
/// DACL on Windows).
pub fn check_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mode = fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: file mode {:o} is accessible by group/others; chmod 600",
                    path.display(),
                    mode & 0o777
                ),
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::sys::windows::check_file_owner_only(path)
    }
}

/// Loads an existing seed, enforcing permissions and size.
fn load(path: &Path) -> io::Result<[u8; SEED_LEN]> {
    let mut f = File::open(path)?;
    #[cfg(unix)]
    {
        let mode = f.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: identity file mode {:o} is accessible by group/others; chmod 600",
                    path.display(),
                    mode & 0o777
                ),
            ));
        }
    }
    #[cfg(windows)]
    crate::sys::windows::check_file_owner_only(path)?;
    let mut data = Vec::new();
    (&mut f).take(SEED_LEN as u64 + 1).read_to_end(&mut data)?;
    <[u8; SEED_LEN]>::try_from(data.as_slice()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: identity file must be exactly {SEED_LEN} bytes",
                path.display()
            ),
        )
    })
}

/// Path of the cached announce hash chain for `addr`, stored next to `identity_path`.
pub fn chain_cache_path(identity_path: &Path, addr: &Address) -> PathBuf {
    let mut name = identity_path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".chain.{addr}"));
    identity_path.with_file_name(name)
}

/// Loads a cached [`AnnounceChain`] next to `identity_path`, enforcing owner-only permissions
/// just like the identity file (checkpoints are secrets until their slots pass).
///
/// Returns `Ok(None)` if no cache file exists or if it is for another epoch or fails MAC
/// verification; returns `Err(PermissionDenied)` if the file is accessible to other users.
pub fn load_chain(
    identity_path: &Path,
    chain_key: &[u8; 32],
    addr: &Address,
    epoch: u32,
) -> io::Result<Option<AnnounceChain>> {
    let path = chain_cache_path(identity_path, addr);
    let mut f = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    {
        let mode = f.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: announce chain cache mode {:o} is accessible by group/others; chmod 600",
                    path.display(),
                    mode & 0o777
                ),
            ));
        }
    }
    #[cfg(windows)]
    crate::sys::windows::check_file_owner_only(&path)?;
    let mut data = Vec::with_capacity(CACHE_LEN);
    (&mut f).take(CACHE_LEN as u64 + 1).read_to_end(&mut data)?;
    let chain = AnnounceChain::from_cache_bytes(chain_key, addr, epoch, &data);
    zeroize(&mut data);
    Ok(chain)
}

/// Atomically writes `chain`'s checkpoints next to `identity_path` with owner-only permissions
/// (mode `0600` on Unix; protected owner-only DACL on Windows).
pub fn save_chain(
    identity_path: &Path,
    chain_key: &[u8; 32],
    chain: &AnnounceChain,
) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let path = chain_cache_path(identity_path, &chain.address());
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(
        ".tmp{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
    let mut raw = chain.to_cache_bytes(chain_key);
    let res = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        crate::sys::windows::restrict_file_to_owner(&tmp)?;
        f.write_all(&raw)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)
    })();
    zeroize(&mut raw);
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Loads the cached [`AnnounceChain`] next to `identity_path`, or builds it once and caches it
/// privately on disk. Returns `Err(PermissionDenied)` if an existing cache file has loose
/// permissions; write errors when saving (e.g. a read-only directory) are ignored.
pub fn load_or_build_chain(
    identity_path: &Path,
    chain_key: &[u8; 32],
    addr: &Address,
    epoch: u32,
) -> io::Result<Option<AnnounceChain>> {
    if let Some(chain) = load_chain(identity_path, chain_key, addr, epoch)? {
        return Ok(Some(chain));
    }
    let Some(chain) = AnnounceChain::new(chain_key, addr, epoch) else {
        return Ok(None);
    };
    let _ = save_chain(identity_path, chain_key, &chain);
    Ok(Some(chain))
}
