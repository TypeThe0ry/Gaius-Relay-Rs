//! Resumable Minecraft frame scanner.
//!
//! The scanner is fed arbitrary chunks and reports frames as
//! `(header_len, body_len, prefix)`. It keeps O(1) state: a partial length
//! VarInt, a captured prefix of at most [`MAX_PREFIX`] bytes, or a count of
//! body bytes to skip. Validity follows `framed-stream.js:parseLength`.

use super::packet_id;

/// The largest prefix ever captured (custom payloads with an enabled observer).
pub const MAX_PREFIX: usize = 512;
/// The prefix captured for every other frame.
pub const DEFAULT_PREFIX: usize = 3;

/// One frame whose prefix is complete (or, in [`Step::NeedMore`], still partial).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameInfo<'a> {
    /// Offset of the frame's first byte in the current chunk, `None` when the
    /// frame began in an earlier chunk.
    pub start: Option<usize>,
    pub header_len: usize,
    pub body_len: usize,
    /// The captured first bytes of the body.
    pub prefix: &'a [u8],
}

impl FrameInfo<'_> {
    pub fn frame_len(&self) -> usize {
        self.header_len + self.body_len
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// A frame's prefix is complete; the scanner now skips the rest of its body.
    Frame(FrameInfo<'a>),
    /// The chunk is exhausted. `pending` is a frame whose length is known but
    /// whose prefix is still being captured.
    NeedMore { pending: Option<FrameInfo<'a>> },
    /// The stream is not valid framing (sticky).
    Invalid { start: Option<usize> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Length {
        value: u64,
        len: u8,
        start: Option<usize>,
        header: [u8; 5],
    },
    Prefix {
        start: Option<usize>,
        header_len: u8,
        body_len: u32,
        captured: u16,
        want: u16,
    },
    Skip {
        remaining: u32,
    },
    Invalid {
        start: Option<usize>,
    },
}

const LENGTH_START: State = State::Length {
    value: 0,
    len: 0,
    start: None,
    header: [0; 5],
};

#[derive(Debug, Clone)]
pub struct Scanner {
    maximum_frame_bytes: u32,
    state: State,
    /// Packet id whose frames capture up to [`MAX_PREFIX`] bytes.
    extended_id: Option<u8>,
    prefix: [u8; MAX_PREFIX],
}

impl Scanner {
    pub fn new(maximum_frame_bytes: u32) -> Self {
        Self {
            maximum_frame_bytes,
            state: LENGTH_START,
            extended_id: None,
            prefix: [0; MAX_PREFIX],
        }
    }

    /// Sets the packet id that gets an extended prefix (`None`: none does).
    pub fn set_extended_id(&mut self, id: Option<u8>) {
        self.extended_id = id;
    }

    /// Marks the start of a new chunk: offsets of in-progress frames refer to
    /// earlier chunks from now on.
    pub fn begin_chunk(&mut self) {
        match &mut self.state {
            State::Length { start, .. }
            | State::Prefix { start, .. }
            | State::Invalid { start } => *start = None,
            State::Skip { .. } => {}
        }
    }

    /// Returns the scanner to a frame boundary (used when the caller holds a
    /// partial frame and will feed it again from its first byte).
    pub fn reset_to_boundary(&mut self) {
        if !matches!(self.state, State::Invalid { .. }) {
            self.state = LENGTH_START;
        }
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self.state, State::Invalid { .. })
    }

    /// Whether the scanner sits exactly between two frames.
    pub fn at_boundary(&self) -> bool {
        matches!(self.state, State::Length { len: 0, .. })
    }

    /// Advances through `data` from `*pos`, returning at the next event.
    pub fn step(&mut self, data: &[u8], pos: &mut usize) -> Step<'_> {
        loop {
            match self.state {
                State::Invalid { start } => {
                    *pos = data.len();
                    return Step::Invalid { start };
                }
                State::Skip { remaining } => {
                    let available = data.len() - *pos;
                    if available == 0 {
                        return Step::NeedMore { pending: None };
                    }
                    let take = available.min(remaining as usize);
                    *pos += take;
                    let left = remaining - take as u32;
                    self.state = if left == 0 {
                        LENGTH_START
                    } else {
                        State::Skip { remaining: left }
                    };
                }
                State::Length {
                    mut value,
                    mut len,
                    mut start,
                    mut header,
                } => {
                    if *pos >= data.len() {
                        self.state = State::Length {
                            value,
                            len,
                            start,
                            header,
                        };
                        return Step::NeedMore { pending: None };
                    }
                    if len == 0 {
                        start = Some(*pos);
                    }
                    let byte = data[*pos];
                    *pos += 1;
                    header[len as usize] = byte;
                    value += u64::from(byte & 0x7f) << (7 * u32::from(len));
                    len += 1;
                    if byte & 0x80 != 0 {
                        if len == 5 {
                            self.state = State::Invalid { start };
                            continue;
                        }
                        self.state = State::Length {
                            value,
                            len,
                            start,
                            header,
                        };
                        continue;
                    }
                    if value > 0x7fff_ffff || value > u64::from(self.maximum_frame_bytes) {
                        self.state = State::Invalid { start };
                        continue;
                    }
                    let body_len = value as u32;
                    let want = (DEFAULT_PREFIX as u32).min(body_len) as u16;
                    self.state = State::Prefix {
                        start,
                        header_len: len,
                        body_len,
                        captured: 0,
                        want,
                    };
                }
                State::Prefix {
                    start,
                    header_len,
                    body_len,
                    mut captured,
                    mut want,
                } => {
                    while captured < want && *pos < data.len() {
                        self.prefix[usize::from(captured)] = data[*pos];
                        captured += 1;
                        *pos += 1;
                        if captured == want && usize::from(want) == DEFAULT_PREFIX {
                            let extended = (MAX_PREFIX as u32).min(body_len) as u16;
                            if extended > want
                                && self.extended_id.is_some()
                                && packet_id(&self.prefix[..usize::from(captured)])
                                    == self.extended_id
                            {
                                want = extended;
                            }
                        }
                    }
                    let info = FrameInfo {
                        start,
                        header_len: usize::from(header_len),
                        body_len: body_len as usize,
                        prefix: &[],
                    };
                    if captured < want {
                        self.state = State::Prefix {
                            start,
                            header_len,
                            body_len,
                            captured,
                            want,
                        };
                        return Step::NeedMore {
                            pending: Some(FrameInfo {
                                prefix: &self.prefix[..usize::from(captured)],
                                ..info
                            }),
                        };
                    }
                    let remaining = body_len - u32::from(captured);
                    self.state = if remaining == 0 {
                        LENGTH_START
                    } else {
                        State::Skip { remaining }
                    };
                    return Step::Frame(FrameInfo {
                        prefix: &self.prefix[..usize::from(captured)],
                        ..info
                    });
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Collects (header_len, body_len, prefix) or an invalid marker.
    pub(crate) fn scan_all(
        scanner: &mut Scanner,
        chunks: &[&[u8]],
    ) -> (Vec<(usize, usize, Vec<u8>)>, bool) {
        let mut frames = Vec::new();
        for chunk in chunks {
            scanner.begin_chunk();
            let mut pos = 0;
            loop {
                match scanner.step(chunk, &mut pos) {
                    Step::Frame(info) => {
                        frames.push((info.header_len, info.body_len, info.prefix.to_vec()))
                    }
                    Step::NeedMore { .. } => break,
                    Step::Invalid { .. } => return (frames, true),
                }
            }
        }
        (frames, false)
    }

    #[test]
    fn reports_frames_and_prefixes() {
        let mut scanner = Scanner::new(1024);
        let (frames, invalid) =
            scan_all(&mut scanner, &[&[0x01, 0x05, 0x03, 0x00, 0x07, 0x09, 0x00]]);
        assert!(!invalid);
        assert_eq!(
            frames,
            vec![(1, 1, vec![5]), (1, 3, vec![0, 7, 9]), (1, 0, vec![])]
        );
    }

    #[test]
    fn invalid_lengths() {
        let mut scanner = Scanner::new(1024);
        assert!(scan_all(&mut scanner, &[&[0x80, 0x80, 0x80, 0x80, 0x80]]).1);
        let mut scanner = Scanner::new(1024);
        assert!(scan_all(&mut scanner, &[&[0x81, 0x08]]).1);
        let mut scanner = Scanner::new(u32::MAX);
        assert!(scan_all(&mut scanner, &[&[0xff, 0xff, 0xff, 0xff, 0x0f]]).1);
        let mut scanner = Scanner::new(u32::MAX);
        assert!(!scan_all(&mut scanner, &[&[0xff, 0xff, 0xff, 0xff, 0x07]]).1);
    }

    #[test]
    fn extended_prefix_for_the_selected_id() {
        let mut scanner = Scanner::new(4096);
        scanner.set_extended_id(Some(0x18));
        let mut frame = vec![0x0b, 0x18];
        frame.extend_from_slice(b"\x05a:bcd1234");
        let (frames, _) = scan_all(&mut scanner, &[&frame]);
        assert_eq!(frames[0].2, frame[1..].to_vec());
        let mut scanner = Scanner::new(4096);
        let (frames, _) = scan_all(&mut scanner, &[&frame]);
        assert_eq!(frames[0].2.len(), DEFAULT_PREFIX);
    }
}
