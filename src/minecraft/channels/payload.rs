use std::borrow::Cow;

use crate::minecraft::Phase;
use crate::minecraft::varint::{self, VarInt};

/// Which way a payload travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Server to browser (`server` in trace output).
    Clientbound,
    /// Browser to server (`client` in trace output).
    Serverbound,
}

/// A read-only view of one inspectable custom payload.
#[derive(Debug, Clone, Copy)]
pub struct CustomPayload<'a> {
    pub direction: Direction,
    pub phase: Phase,
    /// The channel identifier, e.g. `cobblemon:spawn_pokemon_entity`.
    pub channel: &'a str,
    /// The captured first payload bytes after the channel identifier.
    pub prefix: &'a [u8],
    /// The full payload length after the channel identifier.
    pub payload_len: usize,
}

/// Read-only by construction: an observer cannot alter, drop, reorder or
/// answer traffic, which keeps relay transparency a type-level property.
pub trait ChannelObserver: Sync {
    /// Whether the observer runs at all in this process (read once at startup).
    fn enabled(&self) -> bool;
    fn claims(&self, namespace: &str) -> bool;
    fn observe(&self, payload: &CustomPayload<'_>);
}

/// The text before `:`, or `minecraft` without a colon.
pub fn namespace(channel: &str) -> &str {
    match channel.split_once(':') {
        Some((namespace, _)) => namespace,
        None => "minecraft",
    }
}

/// Decodes the channel from `body_prefix` (the captured frame body, starting
/// with the optional `0x00` marker) and calls every claiming observer.
/// `body_len` is the full body length.
pub fn dispatch(
    observers: &[&dyn ChannelObserver],
    direction: Direction,
    phase: Phase,
    body_prefix: &[u8],
    body_len: usize,
) {
    if !observers.iter().any(|observer| observer.enabled()) {
        return;
    }
    let id_offset = usize::from(body_prefix.first() == Some(&0));
    let channel_offset = id_offset + 1;
    let VarInt::Value { value, len } = varint::decode(body_prefix, channel_offset) else {
        return;
    };
    let channel_len = value as usize;
    let start = channel_offset + len;
    if channel_len < 1 || start + channel_len > body_len || start + channel_len > body_prefix.len()
    {
        return;
    }
    let channel: Cow<'_, str> = String::from_utf8_lossy(&body_prefix[start..start + channel_len]);
    let data_start = start + channel_len;
    let payload = CustomPayload {
        direction,
        phase,
        channel: &channel,
        prefix: &body_prefix[data_start..],
        payload_len: body_len - data_start,
    };
    let namespace = namespace(&channel);
    for observer in observers {
        if observer.enabled() && observer.claims(namespace) {
            observer.observe(&payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minecraft::channels::{OBSERVERS, recorded, set_recording};

    #[test]
    fn namespaces() {
        assert_eq!(namespace("cobblemon:x"), "cobblemon");
        assert_eq!(namespace("brand"), "minecraft");
        assert_eq!(namespace(":x"), "");
    }

    #[test]
    fn dispatches_to_claiming_observers() {
        set_recording(true);
        let mut body = vec![0x00, 0x18, 0x0b];
        body.extend_from_slice(b"cobblemon:x");
        body.extend_from_slice(b"data");
        dispatch(
            OBSERVERS,
            Direction::Serverbound,
            Phase::Play,
            &body,
            body.len(),
        );
        let seen = recorded();
        assert!(
            seen.iter()
                .any(|(channel, prefix, len)| channel == "cobblemon:x"
                    && prefix == b"data"
                    && *len == 4)
        );
        // A malformed channel length is ignored.
        let bad = [0x18, 0x7f, b'a'];
        dispatch(
            OBSERVERS,
            Direction::Serverbound,
            Phase::Play,
            &bad,
            bad.len(),
        );
        let zero = [0x18, 0x00];
        dispatch(
            OBSERVERS,
            Direction::Serverbound,
            Phase::Play,
            &zero,
            zero.len(),
        );
        assert_eq!(recorded().len(), seen.len());
        set_recording(false);
    }
}
