//! The browser side of a tunnel: the WebSocket sink with its queue, and the
//! close procedure.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use super::{CloseCause, STATS};

/// How long teardown waits for the browser's Close.
pub const CLOSE_WAIT: Duration = Duration::from_secs(30);
/// Queue slots kept after a flush empties the queue.
const QUEUE_KEEP: usize = 64;

pub type Stream<S> = SplitStream<WebSocketStream<S>>;

/// The browser queue: messages accepted for the WebSocket but not yet flushed.
pub struct Down<S> {
    sink: SplitSink<WebSocketStream<S>, Message>,
    queue: VecDeque<Message>,
    /// Binary bytes in `queue` plus those handed to the sink but not flushed.
    bytes: usize,
    in_sink: bool,
    /// Set when a flush could not complete immediately.
    pub stalled: bool,
    /// False once a Close was sent or a write failed.
    pub writable: bool,
}

impl<S> Down<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(sink: SplitSink<WebSocketStream<S>, Message>) -> Self {
        Self {
            sink,
            queue: VecDeque::new(),
            bytes: 0,
            in_sink: false,
            stalled: false,
            writable: true,
        }
    }

    pub fn push_text(&mut self, text: String) {
        self.queue.push_back(Message::text(text));
    }

    pub fn push_binary(&mut self, bytes: Bytes) {
        self.bytes += bytes.len();
        STATS.server_buffered_bytes.add(bytes.len() as u64);
        STATS
            .server_max_buffered_bytes
            .observe(STATS.server_buffered_bytes.get());
        STATS.server_max_buffered_amount.observe(self.bytes as u64);
        self.queue.push_back(Message::Binary(bytes));
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty() && !self.in_sink
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Drops everything unwritten; returns the binary bytes discarded.
    pub fn discard(&mut self) -> usize {
        self.queue.clear();
        self.in_sink = false;
        let discarded = std::mem::take(&mut self.bytes);
        STATS.server_buffered_bytes.sub(discarded as u64);
        discarded
    }

    /// Writes and flushes the queue. Cancel-safe: a message leaves the queue
    /// only inside the poll that accepts it.
    pub async fn flush(&mut self) -> Result<usize, WsError> {
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, WsError>> {
        loop {
            if !self.queue.is_empty() {
                match self.sink.poll_ready_unpin(cx) {
                    Poll::Pending => {
                        self.stalled = true;
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                let message = self.queue.pop_front().expect("non-empty queue");
                self.sink.start_send_unpin(message)?;
                self.in_sink = true;
                continue;
            }
            if self.in_sink {
                match self.sink.poll_flush_unpin(cx) {
                    Poll::Pending => {
                        self.stalled = true;
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                self.in_sink = false;
            }
            // A burst (a paused join releases thousands of slices) grows the queue's slot array; give it back once
            // drained so a tunnel in game keeps only a small queue.
            if self.queue.capacity() > QUEUE_KEEP {
                self.queue.shrink_to(QUEUE_KEEP);
            }
            let flushed = std::mem::take(&mut self.bytes);
            STATS.server_buffered_bytes.sub(flushed as u64);
            return Poll::Ready(Ok(flushed));
        }
    }

    /// Flushes queued bytes, sends Close and waits for the browser's Close,
    /// all within [`CLOSE_WAIT`]. Returns the binary bytes left unwritten.
    pub async fn close(&mut self, stream: &mut Stream<S>, cause: &CloseCause) -> usize {
        let reason = truncate(&cause.reason, 123).to_string();
        let frame = CloseFrame {
            code: CloseCode::from(cause.code),
            reason: reason.into(),
        };
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            if self.writable {
                if self.flush().await.is_err() {
                    self.writable = false;
                } else {
                    self.writable = false;
                    let _ = self.sink.send(Message::Close(Some(frame))).await;
                }
            }
            while let Some(message) = stream.next().await {
                if matches!(message, Ok(Message::Close(_)) | Err(_)) {
                    break;
                }
            }
            let _ = self.sink.close().await;
        })
        .await;
        self.discard()
    }

    /// The browser closed first: send nothing new, let the protocol reply go out.
    pub async fn finish_browser_close(&mut self) -> usize {
        let unwritten = self.discard();
        let _ = tokio::time::timeout(CLOSE_WAIT, self.sink.close()).await;
        unwritten
    }
}

/// Truncates to at most `limit` UTF-8 bytes on a character boundary.
pub fn truncate(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Maps a WebSocket read error to its close cause and log text.
pub fn read_error_cause(error: &WsError) -> CloseCause {
    match error {
        WsError::Capacity(_) => super::control::MESSAGE_TOO_BIG,
        WsError::Utf8(_) => super::control::INVALID_UTF8,
        _ => super::control::WEBSOCKET_ERROR,
    }
}

/// The reference's text for a WebSocket read error.
pub fn read_error_message(error: &WsError) -> String {
    match error {
        WsError::Capacity(_) => "Max payload size exceeded".into(),
        WsError::Utf8(_) => "Invalid WebSocket frame: invalid UTF-8 sequence".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::truncate;

    #[test]
    fn truncates_on_char_boundaries() {
        assert_eq!(truncate("abc", 2), "ab");
        assert_eq!(truncate("aé", 2), "a");
        assert_eq!(truncate("abc", 123), "abc");
    }
}
