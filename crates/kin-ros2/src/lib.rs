//! A bridge between ROS 2 and the Kin graph (`docs/spec/graph.md` §14).
//!
//! It runs as a ROS 2 node (DDS, through the pure-Rust `ros2-client`) and as a Kin graph node,
//! and bridges the topics, services and actions its configuration lists, in either direction. It reads
//! the ROS message definitions (`.msg`, `.srv`, `.action`) at start and imports them as Kin types (§3.4),
//! so it needs no code generated for ROS types and no ROS installation to build.

pub mod bridge;
pub mod cdr;
pub mod config;
pub mod rostypes;
pub mod shape;
