//! A response body fed by a task through a bounded channel. Dropping the body
//! (client gone) makes the producer's next send fail, which ends its work. A
//! producer that stops without [`BodySender::finish`] aborts the response, so
//! a truncated body is never mistaken for a complete one.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use tokio::sync::mpsc;

use crate::node::http::Body;

enum Item {
    Data(Bytes),
    End,
    Fail(io::Error),
}

pub struct ChannelBody {
    receiver: mpsc::Receiver<Item>,
    done: bool,
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        let item = std::task::ready!(self.receiver.poll_recv(cx));
        Poll::Ready(match item {
            Some(Item::Data(bytes)) => Some(Ok(Frame::data(bytes))),
            Some(Item::End) => {
                self.done = true;
                None
            }
            Some(Item::Fail(error)) => {
                self.done = true;
                Some(Err(error))
            }
            None => {
                self.done = true;
                Some(Err(io::Error::other("response aborted")))
            }
        })
    }
}

/// The producer side.
pub struct BodySender(mpsc::Sender<Item>);

impl BodySender {
    /// Sends a chunk; `Err` means the client went away.
    pub async fn send(&self, bytes: Bytes) -> Result<(), ()> {
        self.0.send(Item::Data(bytes)).await.map_err(|_| ())
    }

    /// Completes the body.
    pub async fn finish(self) {
        let _ = self.0.send(Item::End).await;
    }

    /// Aborts the response with `error`.
    pub async fn fail(self, error: io::Error) {
        let _ = self.0.send(Item::Fail(error)).await;
    }

    /// Resolves when the client has gone away.
    pub async fn closed(&self) {
        self.0.closed().await;
    }
}

pub fn channel() -> (BodySender, Body) {
    let (sender, receiver) = mpsc::channel(1);
    (
        BodySender(sender),
        ChannelBody {
            receiver,
            done: false,
        }
        .boxed(),
    )
}
