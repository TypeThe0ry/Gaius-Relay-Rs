//! Rust port of the Gaius RelayNode: a WebSocket-to-TCP Minecraft relay.
//!
//! The crate root only declares the aggregates of the component spine.
//! Each aggregate exposes a single root module.

pub mod kernel_buffers;
pub mod logging;
pub mod metrics;
pub mod minecraft;
pub mod node;
pub mod policy;
pub mod skins;
pub mod target;
pub mod tunnel;
