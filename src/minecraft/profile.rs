//! The packet-id table of one Minecraft protocol version.
//!
//! Ids are `u8` because every id the relay uses is a one-byte VarInt (< 0x80).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub name: &'static str,
    pub protocol_version: u32,
    pub login: LoginIds,
    pub configuration: ConfigurationIds,
    pub play: PlayIds,
    /// The serverbound login hello whose layout skin sharing reads (Q6).
    pub skin_login_hello: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginIds {
    pub clientbound_encryption_request: u8,
    pub serverbound_hello: u8,
    pub serverbound_login_acknowledged: u8,
}

impl LoginIds {
    /// LOGIN ids shared by every profile.
    pub const COMMON: Self = Self {
        clientbound_encryption_request: 1,
        serverbound_hello: 0,
        serverbound_login_acknowledged: 3,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigurationIds {
    pub clientbound_keep_alive: u8,
    pub serverbound_keep_alive: u8,
    pub serverbound_finish: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayIds {
    pub clientbound_keep_alive: u8,
    pub clientbound_start_configuration: u8,
    pub clientbound_custom_payload: u8,
    pub serverbound_keep_alive: u8,
    pub serverbound_custom_payload: u8,
    pub serverbound_configuration_acknowledged: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serverbound_client_tick_end: Option<u8>,
}

/// The packet id of a frame (Q1): the byte at `header + (body[0] == 0 ? 1 : 0)`.
/// `body` is the frame body (or its captured prefix); `None` when absent.
pub fn packet_id(body: &[u8]) -> Option<u8> {
    let offset = usize::from(*body.first()? == 0);
    body.get(offset).copied()
}

/// Whether a frame with body length `body_len` is payloadless for `id`.
pub fn payloadless(body: &[u8], body_len: usize, id: u8) -> bool {
    let Some(&first) = body.first() else {
        return false;
    };
    let offset = usize::from(first == 0);
    body.get(offset) == Some(&id) && offset + 1 == body_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_id_follows_q1() {
        assert_eq!(packet_id(&[0x05]), Some(5));
        assert_eq!(packet_id(&[0x00, 0x05]), Some(5));
        assert_eq!(packet_id(&[0x00]), None);
        assert!(payloadless(&[0x03], 1, 3));
        assert!(payloadless(&[0x00, 0x03], 2, 3));
        assert!(!payloadless(&[0x03, 0x01], 2, 3));
        assert!(!payloadless(&[0x00], 1, 0));
    }
}
