//! Global names (docs/naming.md): labels, grants, zone logs, the root list and resolution
//! rules. Sans-I/O like the rest of this crate: `kin_web::zone` fetches, `kin zone` runs a
//! registry.

pub mod bundle;
pub mod claim;
pub mod grant;
pub mod label;
pub mod log;
pub mod registry;
pub mod resolve;
pub mod root;
