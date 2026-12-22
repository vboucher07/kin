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
//! - **Discovery & routing ([`node`], [`area`]):**
//!   Signed announces propagate routes across arbitrary links, relays switch packets by short
//!   per-hop labels without holding session keys, and boundaries connect areas over a backbone
//!   DHT.
//! - **Post-quantum handshake & encryption (inside [`node`]):** 1-RTT Noise IK with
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
//! - `unstable`: makes internal modules public (`announce`, `chain`, `dht`, `noise`, `path_seg`,
//!   `pqrec`, `relay`, `session`) for Kin's own crates, firmware and tests. They are not covered by
//!   semver and can change in any release.
//!
//! For OS sockets, interfaces, daemon, and high-level `Endpoint` API, see `kin-std`.
//!
//! Convert a timer deadline into the remaining delay for a host event loop.
//!
//! ```
//! use kin_net::time::Instant;
//!
//! let now = Instant::from_ms(100);
//! let deadline = now.add_ms(25);
//! assert_eq!(deadline.since_us(now), 25_000);
//! ```
#![no_std]
#![warn(missing_docs)]
#![forbid(unsafe_code)]
// Docs of public items may link into the internal modules, which are public with `unstable`.
#![cfg_attr(not(feature = "unstable"), allow(rustdoc::private_intra_doc_links))]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

/// Declares a module that is public only with the `unstable` feature. Without it the module is
/// private to the crate, and its items are outside the semver promise either way.
macro_rules! unstable_mod {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[cfg(feature = "unstable")]
        pub mod $name;
        $(#[$meta])*
        #[cfg(not(feature = "unstable"))]
        #[allow(dead_code, unused_imports)]
        pub(crate) mod $name;
    };
}

pub mod rng;
pub mod time;
pub mod wire;

unstable_mod!(announce);
pub mod area;
pub mod capability;
unstable_mod!(chain);
unstable_mod!(
    #[cfg(feature = "dht")]
    dht
);
pub mod fw;
pub mod graph;
pub mod identity;
pub mod mailbox;
pub mod node;
unstable_mod!(noise);
unstable_mod!(path_seg);
unstable_mod!(
    #[cfg(feature = "alloc")]
    pqrec
);
unstable_mod!(relay);
unstable_mod!(session);
pub mod stream;
mod zero_opt;

// Kani proofs on the wire parsers (docs/proofs/README.md).
#[cfg(kani)]
mod proofs;
