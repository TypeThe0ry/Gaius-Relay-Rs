//! The HTTP listener: dual-stack bind, socket options and the HTTP/1.1
//! idle keep-alive timeout.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Sleep;

/// Node's `keepAliveTimeout` default.
pub const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// `socket.setKeepAlive(true, 30_000)` (`main.js:1202-1203`).
pub const TCP_KEEPALIVE_DELAY: Duration = Duration::from_secs(30);
/// Node's `headersTimeout` default.
pub const HEADERS_TIMEOUT: Duration = Duration::from_secs(60);

/// Binds the first address the system resolver returns for `host`; `::` is
/// dual-stack (`IPV6_V6ONLY=false`).
pub async fn bind(host: &str, port: u16) -> io::Result<TcpListener> {
    let address = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("getaddrinfo ENOTFOUND {host}"),
            )
        })?;
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(511)?;
    TcpListener::from_std(socket.into())
}

/// Per-connection request accounting for the idle keep-alive timer.
#[derive(Debug, Default)]
pub struct ConnectionState {
    in_flight: AtomicUsize,
    served: AtomicBool,
    upgraded: AtomicBool,
}

impl ConnectionState {
    pub fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlight(Arc::clone(self))
    }

    pub fn mark_upgraded(&self) {
        self.upgraded.store(true, Ordering::SeqCst);
    }

    fn idle_applies(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) == 0
            && self.served.load(Ordering::SeqCst)
            && !self.upgraded.load(Ordering::SeqCst)
    }
}

/// A response body that keeps its request in flight until it has been
/// fully written (or dropped), so the 5 s idle keep-alive timer never runs
/// while a body is still streaming (Node's `keepAliveTimeout` starts when
/// the response finishes).
pub struct GuardedBody {
    inner: crate::node::http::Body,
    guard: Option<InFlight>,
}

impl GuardedBody {
    pub fn new(inner: crate::node::http::Body, guard: InFlight) -> Self {
        Self {
            inner,
            guard: Some(guard),
        }
    }
}

impl hyper::body::Body for GuardedBody {
    type Data = bytes::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, io::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if frame.is_none() {
            self.guard = None;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Held while a request's response is outstanding.
#[derive(Debug)]
pub struct InFlight(Arc<ConnectionState>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.served.store(true, Ordering::SeqCst);
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A TCP stream that reports EOF after 5 s idle between keep-alive requests.
pub struct IdleIo {
    inner: TcpStream,
    state: Arc<ConnectionState>,
    idle: Option<Pin<Box<Sleep>>>,
    backoff: crate::kernel_buffers::Backoff,
}

impl IdleIo {
    pub fn new(inner: TcpStream, state: Arc<ConnectionState>) -> Self {
        Self {
            inner,
            state,
            idle: None,
            backoff: Default::default(),
        }
    }
}

impl AsyncRead for IdleIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(ready) = result {
            if buf.filled().len() > filled || ready.is_err() {
                self.idle = None;
            }
            return Poll::Ready(ready);
        }
        if !self.state.idle_applies() {
            self.idle = None;
            return Poll::Pending;
        }
        let sleep = self
            .idle
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(KEEP_ALIVE_TIMEOUT)));
        ready!(sleep.as_mut().poll(cx));
        // Idle keep-alive expired: report EOF so hyper closes the connection.
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for IdleIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.backoff
            .poll_write(cx, |cx| Pin::new(&mut this.inner).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.backoff.poll_write(cx, |cx| {
            Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
