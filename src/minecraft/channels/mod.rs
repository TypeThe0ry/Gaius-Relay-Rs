//! Custom-payload channel observers, one module per mod.
//!
//! Adding a mod is one new file here plus one entry in [`OBSERVERS`].
//! Observers are read-only by construction.

mod payload;
#[cfg(test)]
mod test_observer;
mod trace;

pub use payload::{ChannelObserver, CustomPayload, Direction, dispatch, namespace};

/// Every channel observer, in dispatch order.
#[cfg(not(test))]
pub const OBSERVERS: &[&dyn ChannelObserver] = &[&trace::Trace];
/// Every channel observer, plus the test-only one that exercises dispatch.
#[cfg(test)]
pub const OBSERVERS: &[&dyn ChannelObserver] = &[&trace::Trace, &test_observer::Recorder];

#[cfg(test)]
pub(crate) use test_observer::{recorded, set_recording};
