use crate::minecraft::{ConfigurationIds, LoginIds, PlayIds, Profile};

pub(super) const PROFILE: Profile = Profile {
    name: "1.21.11",
    protocol_version: 774,
    login: LoginIds::COMMON,
    configuration: ConfigurationIds {
        clientbound_keep_alive: 4,
        serverbound_keep_alive: 4,
        serverbound_finish: 3,
    },
    play: PlayIds {
        clientbound_keep_alive: 43,
        clientbound_start_configuration: 116,
        clientbound_custom_payload: 24,
        serverbound_keep_alive: 27,
        serverbound_custom_payload: 21,
        serverbound_configuration_acknowledged: 15,
        serverbound_client_tick_end: Some(12),
    },
    skin_login_hello: None,
};
