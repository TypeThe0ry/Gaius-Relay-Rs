//! The passive login-identity observer (`main.js:640-711`).

use crate::minecraft::varint::{self, FrameRead, VarInt};
use crate::minecraft::versions;

/// A handshake (host ≤ 255 UTF-8 chars) plus the login hello fit in this bound.
pub const MAXIMUM_LOGIN_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    Incomplete,
    Status,
    Rejected(&'static str),
    Identity {
        protocol_version: u32,
        username: String,
        uuid: String,
    },
}

/// `main.js:inspectRelaySkinLogin` over the bounded copy of the first bytes.
pub fn inspect(buffer: &[u8], maximum_frame_bytes: u32) -> Login {
    const OPAQUE: Login = Login::Rejected("opaque-login");
    let handshake_len = match varint::read_frame(buffer, maximum_frame_bytes) {
        FrameRead::Incomplete => return Login::Incomplete,
        FrameRead::Invalid => return OPAQUE,
        FrameRead::Frame {
            header_len,
            frame_len,
        } => (header_len, frame_len),
    };
    let (header_len, frame_len) = handshake_len;
    let frame = &buffer[..frame_len];
    let mut offset = header_len;
    let VarInt::Value { value: 0, len } = varint::decode(frame, offset) else {
        return OPAQUE;
    };
    offset += len;
    let VarInt::Value {
        value: protocol_version,
        len,
    } = varint::decode(frame, offset)
    else {
        return OPAQUE;
    };
    offset += len;
    let VarInt::Value {
        value: host_len,
        len,
    } = varint::decode(frame, offset)
    else {
        return OPAQUE;
    };
    if host_len > 255 * 3 {
        return OPAQUE;
    }
    offset += len + host_len as usize + 2;
    let VarInt::Value { value: intent, len } = varint::decode(frame, offset) else {
        return OPAQUE;
    };
    if offset + len != frame.len() {
        return OPAQUE;
    }
    match intent {
        1 => return Login::Status,
        2 => {}
        _ => return OPAQUE,
    }
    let hello_id = versions::ALL
        .iter()
        .find(|profile| profile.protocol_version == protocol_version)
        .and_then(|profile| profile.skin_login_hello);
    let Some(hello_id) = hello_id else {
        return Login::Rejected("unsupported-protocol");
    };
    let remainder = &buffer[frame_len..];
    let (header_len, frame_len) = match varint::read_frame(remainder, maximum_frame_bytes) {
        FrameRead::Incomplete => return Login::Incomplete,
        FrameRead::Invalid => return OPAQUE,
        FrameRead::Frame {
            header_len,
            frame_len,
        } => (header_len, frame_len),
    };
    let hello = &remainder[..frame_len];
    let mut offset = header_len;
    match varint::decode(hello, offset) {
        VarInt::Value { value, len } if value == u32::from(hello_id) => offset += len,
        _ => return OPAQUE,
    }
    let VarInt::Value {
        value: name_len,
        len,
    } = varint::decode(hello, offset)
    else {
        return OPAQUE;
    };
    if name_len > 16 * 3 {
        return OPAQUE;
    }
    offset += len;
    let name_end = offset + name_len as usize;
    if name_end + 16 != hello.len() {
        return OPAQUE;
    }
    Login::Identity {
        protocol_version,
        username: String::from_utf8_lossy(&hello[offset..name_end]).into_owned(),
        uuid: hello[name_end..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minecraft::test_handshake as handshake;

    fn hello(name: &str, uuid: [u8; 16]) -> Vec<u8> {
        let mut body = vec![0x00, name.len() as u8];
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&uuid);
        let mut frame = vec![body.len() as u8];
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn reads_the_login_identity() {
        let mut stream = handshake(767, "mc.example", 2);
        stream.extend_from_slice(&hello("Alex", [0xab; 16]));
        let expected = Login::Identity {
            protocol_version: 767,
            username: "Alex".into(),
            uuid: "ab".repeat(16),
        };
        assert_eq!(inspect(&stream, 1 << 24), expected);
        for split in 0..stream.len() {
            assert_eq!(
                inspect(&stream[..split], 1 << 24),
                Login::Incomplete,
                "split {split}"
            );
        }
        assert_eq!(inspect(&handshake(767, "x", 1), 1 << 24), Login::Status);
        let mut other = handshake(774, "x", 2);
        other.extend_from_slice(&hello("Alex", [0; 16]));
        assert_eq!(
            inspect(&other, 1 << 24),
            Login::Rejected("unsupported-protocol")
        );
        assert_eq!(
            inspect(&[0x80; 5], 1 << 24),
            Login::Rejected("opaque-login")
        );
    }
}
