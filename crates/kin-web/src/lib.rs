//! Network client layer for Kin applications (`kin-web`).
//!
//! **Internal crate.** It is published because `kin-cli` depends on it, and its API changes whenever
//! the `kin` command needs it to: it is not covered by Kin's versioning rules. To build on Kin, use
//! [`kin-std`](https://docs.rs/kin-std) and [`kin-net`](https://docs.rs/kin-net).
//!
//! Bridges the sans-I/O codecs in [`kin_apps`] with live [`Endpoint`] connections from
//! [`kin_std`], powering both the `kin` CLI and native Kin browsers:
//!
//! - [`names`]: Resolving `kin://` hosts (destination addresses, local aliases, site IDs,
//!   petnames, and DNS `_kin` TXT records) to live serving nodes with TOFU key pinning and
//!   verified key rotation.
//! - [`web`]: `kin.web` request/response and live-subscription client.
//! - [`http`]: `kin.http` HTTP-over-Kin client.
//! - [`sitedht`]: Publishing and fetching signed site records and `pq-dest` records via the
//!   boundary DHT gateway (`kin.dht`).
//! - [`zone`]: Resolving global human-readable names and dialled numbers through signed zone
//!   grants and logs.
//! - [`emergency`]: Discovering local area-advertised emergency services.
//!
//! Errors are returned as short human-readable messages (`String`).
//!
//! Split a complete [`http`] response before interpreting its body.
//!
//! ```
//! use kin_web::http::split_response;
//!
//! let reply = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
//! let (head, body) = split_response(reply).unwrap();
//! assert_eq!(head.status, 200);
//! assert_eq!(body, b"ok");
//! ```
#![warn(missing_docs)]

use std::io;
use std::time::Duration;

use kin_net::identity::{Address, PublicKey};
use kin_std::endpoint::Endpoint;

pub mod emergency;
pub mod http;
pub mod names;
pub mod sitedht;
pub mod web;
pub mod zone;

/// A result with a message for the user.
pub type Result<T> = std::result::Result<T, String>;

/// The identity key of the node that `addr` (any of its destinations) belongs to, from its
/// announce (waiting up to `wait`, sending path requests).
pub fn node_key(ep: &Endpoint, addr: &Address, wait: Duration) -> io::Result<PublicKey> {
    Ok(ep.wait_announce(addr, wait)?.public_key)
}

/// The address of `service` on the node that `addr` (any of its destinations) belongs to, from
/// its announce: version 2 if the announce carries a post-quantum ID (`address-v2`), so prefer
/// this to deriving from [`node_key`].
pub fn sibling(
    ep: &Endpoint,
    addr: &Address,
    service: &str,
    wait: Duration,
) -> io::Result<Address> {
    let a = ep.wait_announce(addr, wait)?;
    Ok(Address::derive_any(
        &a.public_key,
        a.pq_id.as_ref(),
        &kin_net::identity::NameHash::of(service),
    ))
}
