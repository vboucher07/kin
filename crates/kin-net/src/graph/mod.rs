//! The graph (`docs/spec/graph.md`): typed topics, services and actions between devices.
//!
//! - [`codec`]: typed values; the code for each message type is generated from its schema by
//!   `kin types gen`.
//! - [`catalog`]: what a graph node offers, its hash, names and delivery settings.
//! - [`control`]: the control messages of a `kin.graph` session.
//! - [`mcu`]: a graph node for microcontrollers, with no heap (§15).
//! - [`sealed`]: values encrypted once under a topic key, for many subscribers (§8.2).

pub mod catalog;
pub mod codec;
pub mod control;
pub mod mcu;
pub mod sealed;
pub mod service;
pub mod time;
