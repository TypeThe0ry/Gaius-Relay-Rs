//! Relay skin sharing: descriptor validation, the login observer and
//! per-route rosters.

mod descriptor;
mod login;
mod roster;

pub use descriptor::{Rejection, SkinDescriptor, offline_player_uuid, parse_shape, validate};
pub use login::{Login, MAXIMUM_LOGIN_BYTES, inspect};
pub use roster::{Joined, MAXIMUM_ROSTER_MEMBERS, Member, Rosters, Telemetry};
