//! Handshake sniffing (`main.js:953-1004`).

use super::varint::{self, FrameRead, VarInt};

/// The outcome of inspecting the sniffed copy of the first browser bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniff {
    /// Keep sniffing.
    Incomplete,
    /// Not framed Minecraft (`raw` and `opaque` behave identically).
    Opaque,
    /// A complete handshake; `frame_len` is where the remainder starts.
    Complete {
        protocol_version: u32,
        frame_len: usize,
    },
}

/// `main.js:inspectMinecraftHandshake`.
pub fn inspect_handshake(buffer: &[u8], maximum_frame_bytes: u32) -> Sniff {
    let (header_len, frame_len) = match varint::read_frame(buffer, maximum_frame_bytes) {
        FrameRead::Incomplete => return Sniff::Incomplete,
        FrameRead::Invalid => return Sniff::Opaque,
        FrameRead::Frame {
            header_len,
            frame_len,
        } => (header_len, frame_len),
    };
    let frame = &buffer[..frame_len];
    let VarInt::Value {
        value: 0,
        len: id_len,
    } = varint::decode(frame, header_len)
    else {
        return Sniff::Opaque;
    };
    let mut offset = header_len + id_len;
    let VarInt::Value {
        value: protocol_version,
        len,
    } = varint::decode(frame, offset)
    else {
        return Sniff::Opaque;
    };
    offset += len;
    let VarInt::Value {
        value: host_len,
        len,
    } = varint::decode(frame, offset)
    else {
        return Sniff::Opaque;
    };
    if host_len > 255 {
        return Sniff::Opaque;
    }
    offset += len;
    let host_end = offset + host_len as usize;
    if host_end + 2 > frame.len() {
        return Sniff::Opaque;
    }
    offset = host_end + 2;
    match varint::decode(frame, offset) {
        VarInt::Value { value: 1 | 2, len } if offset + len == frame.len() => Sniff::Complete {
            protocol_version,
            frame_len,
        },
        _ => Sniff::Opaque,
    }
}

/// `main.js:isDefinitelyNotMinecraftHandshake`: an invalid length VarInt, or a
/// complete packet-id VarInt that is not 0.
pub fn is_definitely_not_handshake(buffer: &[u8]) -> bool {
    match varint::decode(buffer, 0) {
        VarInt::Incomplete => false,
        VarInt::Invalid => true,
        VarInt::Value { len, .. } => {
            matches!(varint::decode(buffer, len), VarInt::Value { value, .. } if value != 0)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A handshake frame for `protocol`, `host`, port 25565 and `intent`.
    pub(crate) fn handshake(protocol: u32, host: &str, intent: u8) -> Vec<u8> {
        let mut body = vec![0x00];
        let mut out = [0; 5];
        let n = varint::encode(protocol, &mut out);
        body.extend_from_slice(&out[..n]);
        let n = varint::encode(host.len() as u32, &mut out);
        body.extend_from_slice(&out[..n]);
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&25565u16.to_be_bytes());
        body.push(intent);
        let n = varint::encode(body.len() as u32, &mut out);
        let mut frame = out[..n].to_vec();
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn classifies_handshakes() {
        let frame = handshake(767, "localhost", 2);
        assert_eq!(
            inspect_handshake(&frame, 1 << 24),
            Sniff::Complete {
                protocol_version: 767,
                frame_len: frame.len()
            }
        );
        for split in 0..frame.len() {
            assert_eq!(
                inspect_handshake(&frame[..split], 1 << 24),
                Sniff::Incomplete,
                "split {split}"
            );
        }
        assert_eq!(
            inspect_handshake(&handshake(767, "x", 3), 1 << 24),
            Sniff::Opaque
        );
        assert_eq!(
            inspect_handshake(&handshake(767, &"h".repeat(256), 1), 1 << 24),
            Sniff::Opaque
        );
        assert!(is_definitely_not_handshake(&[0x05, 0x01]));
        assert!(!is_definitely_not_handshake(&[0x05, 0x00]));
        assert!(!is_definitely_not_handshake(&[0x05]));
        assert!(is_definitely_not_handshake(&[0x80; 5]));
    }
}
