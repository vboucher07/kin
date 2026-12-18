//! Persistent identity seed file (32 bytes, mode 0600).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use kin_net::rng::Rng;

use crate::rng::OsRng;

/// Seed length in bytes.
pub const SEED_LEN: usize = 32;

/// `$XDG_CONFIG_HOME/retirust/identity`, else `$HOME/.config/retirust/identity`.
/// Returns `None` if neither variable is set to a non-empty value.
pub fn default_path() -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let base = match non_empty("XDG_CONFIG_HOME") {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(non_empty("HOME")?).join(".config"),
    };
    Some(base.join("kin").join("identity"))
}

/// Loads the seed at `path`, creating a fresh random one (atomically, mode 0600) if the file does
/// not exist. Parent directories are created.
///
/// Errors (`InvalidData`/`PermissionDenied`) if an existing file is not exactly 32 bytes or is
/// accessible by group/others.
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
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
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

/// Loads an existing seed, enforcing permissions and size.
fn load(path: &Path) -> io::Result<[u8; SEED_LEN]> {
    let mut f = File::open(path)?;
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
