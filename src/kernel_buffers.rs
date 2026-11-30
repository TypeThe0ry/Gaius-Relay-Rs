//! Kernel socket-buffer exhaustion (`ENOBUFS`) on writes.
//!
//! macOS returns `ENOBUFS` from `write` when the kernel's mbuf pool is
//! exhausted (`netstat -m`: "requests for memory denied"). libuv treats it as
//! `EAGAIN` (`uv__try_write`, libuv 1.51.0 `src/unix/stream.c`), so the Node
//! relay keeps the connection and retries. tokio reports it as an error, so a
//! socket's writes go through [`Backoff`], which retries after a short sleep
//! instead (the socket stays writable, so readiness alone would spin).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::time::Sleep;

const FIRST_DELAY: Duration = Duration::from_millis(1);
const MAXIMUM_DELAY: Duration = Duration::from_millis(50);

/// Whether `error` is `ENOBUFS`.
pub fn is_exhausted(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOBUFS)
}

/// Retries writes that fail with `ENOBUFS`, sleeping 1 ms doubling to 50 ms.
#[derive(Default)]
pub struct Backoff {
    sleep: Option<Pin<Box<Sleep>>>,
    delay: Duration,
}

impl Backoff {
    /// Polls `write`, converting `ENOBUFS` into a delayed retry.
    pub fn poll_write<T>(
        &mut self,
        cx: &mut Context<'_>,
        mut write: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            match write(cx) {
                Poll::Ready(Err(error)) if is_exhausted(&error) => {
                    self.delay = (self.delay * 2).clamp(FIRST_DELAY, MAXIMUM_DELAY);
                    self.sleep = Some(Box::pin(tokio::time::sleep(self.delay)));
                }
                other => {
                    if matches!(other, Poll::Ready(Ok(_))) {
                        self.delay = Duration::ZERO;
                    }
                    return other;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    #[tokio::test(start_paused = true)]
    async fn retries_enobufs_then_succeeds() {
        let mut backoff = Backoff::default();
        let mut failures = 3;
        let started = tokio::time::Instant::now();
        let written = poll_fn(|cx| {
            backoff.poll_write(cx, |_| {
                if failures > 0 {
                    failures -= 1;
                    Poll::Ready(Err(io::Error::from_raw_os_error(libc::ENOBUFS)))
                } else {
                    Poll::Ready(Ok(7usize))
                }
            })
        })
        .await
        .unwrap();
        assert_eq!(written, 7);
        // 1 + 2 + 4 ms of backoff.
        assert_eq!(started.elapsed(), Duration::from_millis(7));
    }

    #[tokio::test]
    async fn other_errors_pass_through() {
        let mut backoff = Backoff::default();
        let error = poll_fn(|cx| {
            backoff.poll_write(cx, |_| {
                Poll::Ready(Err::<usize, _>(io::ErrorKind::BrokenPipe.into()))
            })
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
