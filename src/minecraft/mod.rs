//! Sans-IO interpretation of Minecraft bytes: frames, the handshake, version
//! profiles, the connection phase and channel observers.
//!
//! Nothing here touches sockets, timers or async; inputs are byte slices and
//! outputs are decisions, so every rule is testable at every split point.

pub mod channels;
mod connection;
mod frame;
mod handshake;
mod profile;
pub mod varint;
pub mod versions;

pub use connection::{Connection, Events, Phase, Segment};
pub use frame::{FrameInfo, Scanner, Step};
#[cfg(test)]
pub(crate) use handshake::tests::handshake as test_handshake;
pub use handshake::{Sniff, inspect_handshake, is_definitely_not_handshake};
pub use profile::{ConfigurationIds, LoginIds, PlayIds, Profile, packet_id, payloadless};
