//! Kani proof harnesses for the decoders that read bytes from the network
//! (`docs/proofs/README.md`). Built only by `cargo kani`; each harness states its input bound.

mod area;
mod capability;
#[cfg(feature = "dht")]
mod dht;
mod frame;
mod fw;
mod graph;
mod mailbox;
mod packet;
#[cfg(feature = "alloc")]
mod pqrec;
mod varint;
