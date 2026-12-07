use crate::minecraft::{ConfigurationIds, LoginIds, PlayIds, Profile};

pub(super) const PROFILE: Profile = Profile {
    name: "26.2",
    protocol_version: 776,
    login: LoginIds::COMMON,
    configuration: ConfigurationIds {
        clientbound_keep_alive: 4,
        serverbound_keep_alive: 4,
        serverbound_finish: 3,
    },
    play: PlayIds {
        clientbound_keep_alive: 44,
        clientbound_start_configuration: 118,
        clientbound_custom_payload: 24,
        serverbound_keep_alive: 28,
        serverbound_custom_payload: 22,
        serverbound_configuration_acknowledged: 16,
        serverbound_client_tick_end: Some(13),
    },
    skin_login_hello: None,
};
