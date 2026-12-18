//! The local daemon (docs/milestone-2.md §6.2): one process per machine owns the node, the
//! identity and the UDP port, and applications use it over a Unix socket with the same API
//! as an in-process [`Endpoint`].
//!
//! ```no_run
//! use kin_std::daemon::{Daemon, DaemonConfig, default_socket_path};
//! use kin_std::endpoint::{Endpoint, EndpointConfig};
//!
//! # fn main() -> std::io::Result<()> {
//! # let seed = [7u8; 32];
//! // The daemon (`kin daemon`):
//! let path = default_socket_path().expect("no runtime directory");
//! let d = Daemon::start(Endpoint::bind(EndpointConfig::new(seed))?, DaemonConfig::new(&path))?;
//! // An application, in another process:
//! let ep = Endpoint::connect_daemon(&path)?;      // then use it like Endpoint::bind's
//! # drop(ep); d.stop()
//! # }
//! ```
//!
//! * **Protocol:** [`proto`] (length-prefixed frames, requests with IDs, async events, and a
//!   per-stream window credited by the receiver).
//! * **Clients:** each socket client is one application endpoint. Destinations it adds are
//!   its own: incoming sessions for them go to it, its periodic announces stop, and its
//!   sessions are closed when it disconnects. A destination name another client holds is
//!   refused (`AddrInUse`); all clients share the daemon's identity.
//! * **Access control:** file permissions. The socket is created with mode 0600 (or
//!   [`DaemonConfig::mode`], e.g. 0660 for a `retirust` group) and its directory, when the
//!   daemon creates it, with 0700. The system daemon ([`DaemonConfig::system`], one per
//!   machine, docs/milestone-3.md §5) listens on [`SYSTEM_SOCKET`] with mode 0660 and group
//!   `retirust`; clients try the user's socket first, then that one
//!   ([`client_socket_paths`]).
//! * **Departing clients:** their destinations are removed from the node
//!   ([`Endpoint::remove_destination`]), so the machine stops announcing them.
//! * **Server:** one thread polls the listener, the clients' sockets and the endpoint's
//!   ready fds ([`crate::sys::poll`], Linux for now), on top of an ordinary [`Endpoint`].
//!   It never blocks on a client: replies and stream data go through a per-client output
//!   buffer, and stream data is only pulled from the endpoint while that buffer is small and
//!   the client has credit.
//!
//! [`Endpoint`]: crate::endpoint::Endpoint

use std::path::{Path, PathBuf};

pub mod proto;
mod server;

pub use server::Daemon;

/// Platform local-IPC stream socket (`UnixStream` on Unix, Winsock `AF_UNIX` on Windows).
#[cfg(windows)]
pub use crate::sys::windows::{LocalListener, LocalStream};
/// Platform local-IPC stream socket (`UnixStream` on Unix, Winsock `AF_UNIX` on Windows).
#[cfg(unix)]
pub use std::os::unix::net::{UnixListener as LocalListener, UnixStream as LocalStream};

/// Where the system daemon listens (`kin daemon --system`, docs/milestone-3.md §5).
pub const SYSTEM_SOCKET: &str = "/run/kin/daemon.sock";
/// The system daemon's identity seed file.
pub const SYSTEM_IDENTITY: &str = "/var/lib/kin/identity";
/// The system daemon's interface configuration, used when it exists.
pub const SYSTEM_CONFIG: &str = "/etc/kin/daemon.conf";
/// The group whose members may use the system daemon.
pub const SYSTEM_GROUP: &str = "kin";

/// Where the daemon listens.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// The socket path.
    pub socket: PathBuf,
    /// The socket's file mode (default 0o600: only the owner may connect).
    pub mode: u32,
    /// The socket's group (default: the daemon's own).
    pub group: Option<u32>,
    /// Mode of the socket's directory when the daemon has to create it (default 0o700).
    pub dir_mode: u32,
}

impl DaemonConfig {
    /// Listens on `socket` with mode 0600.
    pub fn new(socket: impl AsRef<Path>) -> Self {
        DaemonConfig {
            socket: socket.as_ref().to_path_buf(),
            mode: 0o600,
            group: None,
            dir_mode: 0o700,
        }
    }

    /// The system daemon: [`SYSTEM_SOCKET`] with mode 0660, owned by group [`SYSTEM_GROUP`]
    /// when that group exists, in a world-searchable directory (0755) so the group's
    /// members can reach it.
    pub fn system() -> Self {
        DaemonConfig {
            socket: PathBuf::from(SYSTEM_SOCKET),
            mode: 0o660,
            group: group_id(SYSTEM_GROUP),
            dir_mode: 0o755,
        }
    }
}

/// The ID of group `name` from `/etc/group`, if it is there.
pub fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.nth(1)?.trim().parse().ok()
    })
}

/// The sockets a client tries, in order: the user's daemon ([`default_socket_path`]), then
/// the system daemon ([`SYSTEM_SOCKET`]).
pub fn client_socket_paths() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = default_socket_path().into_iter().collect();
    v.push(PathBuf::from(SYSTEM_SOCKET));
    v
}

/// `$XDG_RUNTIME_DIR/kin/daemon.sock`, else `/run/user/$UID/kin/daemon.sock` on Linux,
/// `$TMPDIR/kin/daemon.sock` on macOS/FreeBSD, or `%LOCALAPPDATA%\kin\daemon.sock` on Windows.
pub fn default_socket_path() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d).join("kin").join("daemon.sock"));
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Some(base.join("kin").join("daemon.sock"))
    }
    #[cfg(target_os = "macos")]
    {
        Some(std::env::temp_dir().join("kin").join("daemon.sock"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata("/proc/self") {
            let uid = m.uid();
            return Some(PathBuf::from(format!("/run/user/{uid}/kin/daemon.sock")));
        }
        Some(std::env::temp_dir().join("kin").join("daemon.sock"))
    }
}
