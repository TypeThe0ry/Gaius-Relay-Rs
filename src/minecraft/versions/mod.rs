//! Every Minecraft profile the relay frames, in ascending protocol order.
//!
//! Adding a version is one new `v<name>.rs` file plus one entry in [`ALL`].
//! Per-profile telemetry keys derive from this list. The list is
//! the one documented exception to "root files hold declarations only".

mod check;
mod v1_21_1;
mod v1_21_11;
mod v26_2;
mod v26_3;

use super::Profile;

pub use check::check_profiles;

/// The profile list; any other protocol stays an opaque byte tunnel.
pub const ALL: &[&Profile] = &[
    &v1_21_1::PROFILE,
    &v1_21_11::PROFILE,
    &v26_2::PROFILE,
    &v26_3::PROFILE,
];

const _: () = match check_profiles(ALL) {
    Ok(()) => (),
    Err(message) => panic!("{}", message),
};
