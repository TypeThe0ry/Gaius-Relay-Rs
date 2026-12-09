//! Ports the `GAIUS_TRACE_TUNNEL` custom-payload log (`main.js:1025-1050`).

use super::{ChannelObserver, CustomPayload, Direction};

pub struct Trace;

/// Bytes of payload shown after the channel.
const PREVIEW_BYTES: usize = 192;

impl ChannelObserver for Trace {
    fn enabled(&self) -> bool {
        crate::logging::trace_enabled()
    }

    fn claims(&self, _namespace: &str) -> bool {
        true
    }

    fn observe(&self, payload: &CustomPayload<'_>) {
        let direction = match payload.direction {
            Direction::Clientbound => "server",
            Direction::Serverbound => "client",
        };
        let preview_bytes = &payload.prefix[..payload.prefix.len().min(PREVIEW_BYTES)];
        crate::trace_event!(
            "PLAY custom payload {direction} channel={} preview={}",
            payload.channel,
            preview(preview_bytes)
        );
    }
}

/// Lossy UTF-8, then every UTF-16 unit outside U+0020–U+007E becomes `?`.
pub fn preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            for _ in 0..c.len_utf16() {
                out.push('?');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::preview;

    #[test]
    fn previews_printable_ascii_only() {
        assert_eq!(preview(b"ab\x00\x7f"), "ab??");
        assert_eq!(preview("é😀".as_bytes()), "???");
        assert_eq!(preview(&[0xff]), "?");
    }
}
