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
//! - [`graph`]: Topics, services and actions shared by Kin nodes.
//!
//! Use one [`clock::MonotonicClock`] for all timestamps passed to a node.
//!
//! ```
//! use kin_std::clock::MonotonicClock;
//!
//! let clock = MonotonicClock::new();
//! let start = clock.now();
//! assert!(clock.now() >= start);
//! ```
#![warn(missing_docs)]

#[cfg(not(any(unix, windows)))]
compile_error!("kin-std currently supports Unix and Windows only");

pub mod clock;
pub mod daemon;
pub mod driver;
pub mod endpoint;
pub mod graph;
pub mod identity_file;
pub mod iface;
pub mod pair;
pub mod rng;
pub mod spool;
pub mod sys;
pub mod tun;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
mod tun_offload;
pub mod udp;
