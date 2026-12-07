//! Minecraft 1.21.1 (767), the Cobblemon 1.8.1 port. It predates
//! `client_tick_end`, so a stalled 1.21.1 client never gets a synthetic tick.

use crate::minecraft::{ConfigurationIds, LoginIds, PlayIds, Profile};

pub(super) const PROFILE: Profile = Profile {
    name: "1.21.1",
    protocol_version: 767,
    login: LoginIds::COMMON,
    configuration: ConfigurationIds {
        clientbound_keep_alive: 4,
        serverbound_keep_alive: 4,
        serverbound_finish: 3,
    },
    play: PlayIds {
        clientbound_keep_alive: 38,
        clientbound_start_configuration: 105,
        clientbound_custom_payload: 25,
        serverbound_keep_alive: 24,
        serverbound_custom_payload: 18,
        serverbound_configuration_acknowledged: 12,
        serverbound_client_tick_end: None,
    },
    skin_login_hello: Some(0),
};
