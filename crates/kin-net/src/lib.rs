//! Kin core protocol (`kin-net`).
//!
//! `kin-net` is a `#![no_std]`, `#![forbid(unsafe_code)]`, sans-I/O protocol engine with a
//! single dependency ([`kin_crypto`]). The caller feeds received packets and timestamps into
//! [`node::Node`] and polls it for packets to transmit, session events, and the next timer
//! deadline — with no sockets, clocks, or threads inside this crate, so the exact same code
//! runs on a 128 KiB Cortex-M0+ microcontroller and on a multi-core Linux server.
//!
//! ## Architecture
//!
//! - **Self-certifying addresses ([`identity`]):** Destination addresses are 16-byte hashes of
//!   the node's public keys and service name (version-2 addresses also commit to the node's
//!   ML-KEM-768 and ML-DSA keys). Peers connect to *who* a service is, not *where* it sits.
//! - **Discovery & routing ([`announce`], [`relay`], [`area`], [`dht`], [`path_seg`]):**
//!   Signed announces propagate routes across arbitrary links, relays switch packets by short
//!   per-hop labels without holding session keys, and boundaries connect areas over a backbone
//!   DHT.
//! - **Post-quantum handshake & encryption ([`noise`], [`session`]):** 1-RTT Noise IK with
//!   hybrid X25519 + ML-KEM-768 key exchange and initiator authentication, AES-256-GCM or
//!   ChaCha20-Poly1305 AEAD, and opt-in 0-RTT early data.
//! - **Transport ([`stream`]):** Multiplexed reliable streams, deadline-bounded messages,
//!   authenticated datagrams, BBR congestion control, multipath across two links or relays,
//!   session migration, and per-hop ARQ for lossy links.
//! - **Firmware updates ([`fw`]):** Signed manifests (Ed25519 + LMS/HSS) and board configs.
//!
//! ## Cargo features
//!
//! - `alloc`: enables dynamic PC buffers, boxed [`node::StdNode`], and post-quantum records.
//! - `relay`: enables label-switched packet relaying, announce forwarding, and area tables.
//! - `pq`: enables hybrid X25519 + ML-KEM-768 handshakes and version-2 post-quantum addresses.
//! - `dht`: enables the Kademlia boundary DHT (requires `alloc`).
//! - `std`: enables `alloc`, `relay`, and `pq` for host builds.
//!
//! For OS sockets, interfaces, daemon, and high-level `Endpoint` API, see `kin-std`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod rng;
pub mod time;
pub mod wire;

// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod announce;
pub mod area;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod chain;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
#[cfg(feature = "dht")]
pub mod dht;
pub mod fw;
pub mod identity;
pub mod node;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod noise;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod path_seg;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
#[cfg(feature = "alloc")]
pub mod pqrec;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod relay;
// Internal: used by other Kin crates and tests, not part of the stable API.
#[doc(hidden)]
pub mod session;
pub mod stream;
mod zero_opt;

// Kani proofs on the wire parsers (docs/proofs/README.md).
#[cfg(kani)]
mod proofs;
