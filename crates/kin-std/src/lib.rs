//! OS integration for Kin (`kin-std`).
//!
//! [`kin_net`] is a sans-I/O `no_std` state machine; `kin-std` supplies the host platform
//! pieces it needs on Unix/Linux:
//!
//! - [`endpoint`]: High-level blocking [`endpoint::Endpoint`] and [`endpoint::Connection`] API for
//!   applications, hiding sockets, threads, and daemon multiplexing.
//! - [`driver`]: Single-threaded and multi-core sharded I/O loops with Linux UDP GSO/GRO
//!   batching (`recvmmsg` / `sendmmsg`).
//! - [`iface`]: Interface configuration (`NetConfig`) and transports for UDP (with LAN
//!   discovery), TCP (with optional network keys), serial/UART, and Bluetooth LE L2CAP.
//! - [`daemon`]: Background system router serving local clients over a Unix socket.
//! - [`tun`]: Linux IPv6 TUN interface (`kin0`, `fd00::/8` key-derived addresses) so
//!   unmodified tools (`ssh`, `curl`, browsers) work over Kin.
//! - [`pair`]: Short-code device pairing over CPace.
//! - [`identity_file`], [`clock`], [`rng`], [`udp`]: Persistent identity keys, monotonic
//!   clocks, OS randomness, and socket helpers.

#[cfg(not(any(unix, windows)))]
compile_error!("kin-std currently supports Unix and Windows only");

pub mod clock;
pub mod daemon;
pub mod driver;
pub mod endpoint;
pub mod identity_file;
pub mod iface;
pub mod pair;
pub mod rng;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod sys;
pub mod tun;
pub mod udp;
