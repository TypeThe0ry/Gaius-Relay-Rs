//! One browser WebSocket from `connect` to close: a remote TCP tunnel or a
//! LAN pair.

mod browser;
mod control;
mod local;
mod remote;
mod serve;
mod settings;
mod stats;
pub mod timeline;

pub use control::{
    CloseCause, ConnectRequest, parse_connect_request, parse_connect_value, parse_local_host,
};
pub use local::Sessions;
pub use serve::{Shared, TransportSlot, serve};
pub use settings::Settings;
pub use stats::{STATS, Stats, epoch_millis};
