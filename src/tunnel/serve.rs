//! `tunnel::serve`: admission is done; run the tunnel from its first message
//! to teardown.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::browser::{Down, read_error_cause, read_error_message};
use super::control::{self, CloseCause, parse_connect_request, parse_local_host};
use super::{STATS, Settings, local, remote};
use crate::policy::{self, token_matches};
use crate::skins::Rosters;
use crate::target::{self, Resolver, Routes};
use crate::trace_event;

/// Process-wide state every tunnel shares.
#[derive(Debug)]
pub struct Shared {
    pub settings: Settings,
    pub policy: Arc<policy::Settings>,
    pub target: target::Settings,
    pub resolver: Resolver,
    pub routes: Arc<Routes>,
    pub rosters: Rosters,
    pub lan: local::Sessions,
    /// Flips to `true` when shutdown terminates every WebSocket.
    pub shutdown: watch::Receiver<bool>,
    next_id: AtomicU64,
}

impl Shared {
    pub fn new(
        settings: Settings,
        policy: Arc<policy::Settings>,
        target: target::Settings,
        resolver: Resolver,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let routes = Arc::new(Routes::new(
            target.target_affinity_ms,
            target.maximum_target_routes,
        ));
        Self {
            settings,
            policy,
            target,
            resolver,
            routes,
            rosters: Rosters::default(),
            lan: local::Sessions::default(),
            shutdown,
            next_id: AtomicU64::new(1),
        }
    }

    pub fn next_tunnel_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// A reserved transport slot (`activeTransportWebSockets`); released on drop.
#[derive(Debug)]
pub struct TransportSlot(());

impl TransportSlot {
    /// Reserves a slot atomically while fewer than `maximum` are live.
    pub fn try_acquire(maximum: u64) -> Option<Self> {
        STATS.transports.try_inc_below(maximum).then(|| Self(()))
    }
}

impl Drop for TransportSlot {
    fn drop(&mut self) {
        STATS.transports.dec();
    }
}

/// The logical lease (`activeTunnelLeases`), released at teardown step 1.
#[derive(Debug)]
pub struct Lease(bool);

impl Lease {
    pub fn acquire() -> Self {
        STATS.active_leases.inc();
        Self(true)
    }

    pub fn release(&mut self) {
        if std::mem::take(&mut self.0) {
            STATS.active_leases.dec();
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release();
    }
}

/// How a tunnel ended.
#[derive(Debug)]
pub enum Ending {
    /// The relay closes the WebSocket with this cause.
    Close(CloseCause),
    /// The browser closed first.
    BrowserClosed,
    /// Shutdown terminates the socket without a close handshake.
    Terminated,
}

/// The idle check interval, `min(idle, 5 s)`.
pub fn idle_interval(idle_ms: u64) -> tokio::time::Interval {
    let period = Duration::from_millis(idle_ms.min(5_000));
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

/// Runs one tunnel. The caller already holds its transport slot.
pub async fn serve<S>(ws: WebSocketStream<S>, shared: Arc<Shared>, slot: TransportSlot)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sink, mut stream) = ws.split();
    let mut down = Down::new(sink);
    let mut lease = Lease::acquire();
    let mut shutdown = shared.shutdown.clone();
    let idle = Duration::from_millis(shared.settings.idle_timeout_ms);
    let mut idle_check = idle_interval(shared.settings.idle_timeout_ms);
    let last_activity = Instant::now();

    let ending = loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break Ending::Terminated,
            message = stream.next() => match message {
                None | Some(Ok(Message::Close(_))) => break Ending::BrowserClosed,
                Some(Err(error)) => {
                    crate::logging::warn(format_args!("WebSocket tunnel error: {}", read_error_message(&error)));
                    break Ending::Close(read_error_cause(&error));
                }
                Some(Ok(Message::Binary(_))) => break Ending::Close(control::EXPECTED_CONNECT),
                Some(Ok(Message::Text(text))) => {
                    let request = match parse_connect_request(text.as_str()) {
                        Ok(request) => request,
                        Err(error) => {
                            crate::logging::warn(format_args!("Invalid bridge control message: {error}"));
                            break Ending::Close(control::INVALID_CONNECT);
                        }
                    };
                    if !token_matches(request.token.as_deref(), shared.policy.access_token.as_deref()) {
                        break Ending::Close(control::INVALID_TOKEN);
                    }
                    if let Some((server, session)) = parse_local_host(&request.host) {
                        let session = session.to_string();
                        break local::run(&shared, &mut down, &mut stream, &mut lease, request, server, session).await;
                    }
                    if let Some(reason) = shared.policy.destination_refusal(&request.host, request.port) {
                        break Ending::Close(CloseCause::new(1008, reason));
                    }
                    break remote::run(&shared, &mut down, &mut stream, &mut lease, request, last_activity).await;
                }
                Some(Ok(_)) => {}
            },
            _ = idle_check.tick() => {
                if last_activity.elapsed() > idle {
                    break Ending::Close(control::IDLE_TIMEOUT);
                }
            }
        }
    };
    // Steps 1–6 already ran inside the tunnel; release the lease if not.
    lease.release();
    match ending {
        Ending::Terminated => {}
        Ending::BrowserClosed => {
            let unwritten = down.finish_browser_close().await;
            STATS.server_cleanup_bytes.add(unwritten as u64);
        }
        Ending::Close(cause) => {
            trace_event!("closing tunnel code={} reason={}", cause.code, cause.reason);
            let unwritten = down.close(&mut stream, &cause).await;
            STATS.server_cleanup_bytes.add(unwritten as u64);
        }
    }
    drop(slot);
}
