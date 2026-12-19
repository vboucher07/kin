//! The graph (`docs/spec/graph.md`): typed topics, services and actions between devices.
//!
//! [`codec`] encodes and decodes typed values; the code for each message type is generated from
//! its schema by `kin types gen`.

pub mod codec;
