//! Minecraft VarInt decoding with the reference's exact integer semantics.

/// Result of decoding one VarInt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarInt {
    /// The buffer ends before the last byte.
    Incomplete,
    /// Five continuation bytes.
    Invalid,
    /// `value` as `decodeMinecraftVarInt` computes it (`|=` on int32, then `>>> 0`).
    Value { value: u32, len: usize },
}

/// `main.js:decodeMinecraftVarInt` at `offset`.
pub fn decode(bytes: &[u8], offset: usize) -> VarInt {
    let mut value: u32 = 0;
    for index in 0..5 {
        let Some(&current) = bytes.get(offset + index) else {
            return VarInt::Incomplete;
        };
        value |= u32::from(current & 0x7f) << (index * 7);
        if current & 0x80 == 0 {
            return VarInt::Value {
                value,
                len: index + 1,
            };
        }
    }
    VarInt::Invalid
}

/// Result of `main.js:readMinecraftFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameRead {
    Incomplete,
    Invalid,
    Frame { header_len: usize, frame_len: usize },
}

/// `main.js:readMinecraftFrame`: the length is an int32 (`|=`), negative or
/// above `maximum_frame_bytes` is invalid.
pub fn read_frame(buffer: &[u8], maximum_frame_bytes: u32) -> FrameRead {
    match decode(buffer, 0) {
        VarInt::Incomplete => FrameRead::Incomplete,
        VarInt::Invalid => FrameRead::Invalid,
        VarInt::Value { value, len } => {
            if (value as i32) < 0 || value > maximum_frame_bytes {
                return FrameRead::Invalid;
            }
            let frame_len = len + value as usize;
            if buffer.len() < frame_len {
                FrameRead::Incomplete
            } else {
                FrameRead::Frame {
                    header_len: len,
                    frame_len,
                }
            }
        }
    }
}

/// Encodes a non-negative VarInt into `out`, returning the number of bytes.
pub fn encode(mut value: u32, out: &mut [u8; 5]) -> usize {
    let mut len = 0;
    loop {
        let mut current = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            current |= 0x80;
        }
        out[len] = current;
        len += 1;
        if value == 0 {
            return len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_like_the_reference() {
        assert_eq!(decode(&[0x00], 0), VarInt::Value { value: 0, len: 1 });
        assert_eq!(
            decode(&[0xff, 0x01], 0),
            VarInt::Value { value: 255, len: 2 }
        );
        assert_eq!(decode(&[0x80], 0), VarInt::Incomplete);
        assert_eq!(decode(&[0x80; 5], 0), VarInt::Invalid);
        // int32 truncation: 0x10 << 28 drops out of 32 bits.
        assert_eq!(
            decode(&[0x85, 0x80, 0x80, 0x80, 0x10], 0),
            VarInt::Value { value: 5, len: 5 }
        );
    }

    #[test]
    fn reads_frames_like_the_reference() {
        assert_eq!(read_frame(&[0x02, 0x00], 1024), FrameRead::Incomplete);
        assert_eq!(
            read_frame(&[0x01, 0x00, 0x09], 1024),
            FrameRead::Frame {
                header_len: 1,
                frame_len: 2
            }
        );
        assert_eq!(
            read_frame(&[0xff, 0xff, 0xff, 0xff, 0x0f], u32::MAX),
            FrameRead::Invalid
        );
        assert_eq!(read_frame(&[0x80, 0x10], 1024), FrameRead::Invalid);
    }

    #[test]
    fn encodes() {
        let mut out = [0; 5];
        assert_eq!(encode(300, &mut out), 2);
        assert_eq!(&out[..2], &[0xac, 0x02]);
    }
}
