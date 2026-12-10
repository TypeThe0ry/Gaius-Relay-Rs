//! The remote pump: one task, one `select!` loop, structural backpressure.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::browser::{Down, Stream, read_error_cause, read_error_message};
use super::control::{self, CloseCause, ConnectRequest, ControlMessage, parse_flow};
use super::serve::{Ending, Lease, Shared, idle_interval};
use super::{STATS, Stats, timeline};
use crate::minecraft::{Connection, Events, Profile, Segment};
use crate::skins::{self, Joined, Login, SkinDescriptor};
use crate::target::{self, DialError, route_key};
use crate::trace_event;

/// The largest TCP read.
pub const READ_SIZE: usize = 64 * 1024;
/// Server bytes the relay may hold for a slow browser in game before TCP reads stop: bytes in the browser queue, or,
/// while the browser has paused the flow, bytes held back from it. Reading on lets the relay see and answer keepalives
/// behind traffic the browser cannot take yet; the bound is this plus one read. 256 KiB is about 27 s of a halted
/// client in an idle world and 13-27 s in active play (Create_26.x RJ23: a page 50x slower paused the flow, the relay
/// stopped reading, its keepalive answers stopped and the server timed the player out).
pub const GAME_BACKLOG_BYTES: usize = 256 * 1024;
/// The bound during the join: login, configuration (registry sync) and the first [`JOIN_PLAY_WINDOW`] of PLAY
/// (initial chunks). A measured modded join sends 834 KB in 5 s and 1.05 MB in 20 s.
pub const JOIN_BACKLOG_BYTES: usize = 4 * 1024 * 1024;
/// How long after PLAY starts the join bound still applies (server time).
pub const JOIN_PLAY_WINDOW: Duration = Duration::from_secs(30);

/// The hold bound for the current phase. A tunnel that is not framed Minecraft has no keepalives to answer and
/// gets the game bound.
fn backlog_bound(connection: &Connection, play_started: Option<Instant>) -> usize {
    let joining = match connection.phase() {
        crate::minecraft::Phase::Play => {
            play_started.is_none_or(|at| at.elapsed() < JOIN_PLAY_WINDOW)
        }
        _ => true,
    };
    if joining && connection.is_framed() {
        JOIN_BACKLOG_BYTES
    } else {
        GAME_BACKLOG_BYTES
    }
}
/// How long the browser must be silent in Play before a synthetic tick.
pub const STALL_GRACE: Duration = Duration::from_millis(100);
/// Capacity of the control inbox fed by other tunnels (skin announcements).
pub const INBOX_CAPACITY: usize = 1024;

/// Telemetry for the connection tracker.
#[derive(Default)]
struct Telemetry {
    /// Offsets of the server frames that start in the current read.
    server_frame_starts: Vec<usize>,
}

impl Events for Telemetry {
    fn profile_selected(&mut self, profile: &'static Profile) {
        STATS.profiles.selected[Stats::profile_index(profile)].inc();
    }
    fn opaque_transition(&mut self) {
        STATS.opaque_transitions.inc();
    }
    fn encryption_opaque_transition(&mut self) {
        STATS.encryption_opaque_transitions.inc();
    }
    fn keepalive_proxied(&mut self, profile: &'static Profile, play: bool) {
        STATS.record_keepalive(profile, play);
    }
    fn server_frame(&mut self, start: Option<usize>) {
        if let Some(start) = start {
            self.server_frame_starts.push(start);
        }
    }

    fn coalesced(&mut self, server: bool, frame_bytes: usize) {
        if server {
            STATS.server_coalesced_frames.inc();
            STATS.server_coalesced_bytes.add(frame_bytes as u64);
        } else {
            STATS.client_coalesced_frames.inc();
            STATS.client_coalesced_bytes.add(frame_bytes as u64);
        }
    }
}

/// One item of the upstream queue.
enum UpItem {
    Data(Bytes),
    Reply([u8; 11], usize),
    Tick([u8; 3], u8, usize),
}

impl UpItem {
    fn remaining(&self) -> &[u8] {
        match self {
            UpItem::Data(bytes) => bytes,
            UpItem::Reply(reply, offset) => &reply[*offset..],
            UpItem::Tick(tick, len, offset) => &tick[*offset..usize::from(*len)],
        }
    }

    fn advance(&mut self, written: usize) {
        match self {
            UpItem::Data(bytes) => {
                let _ = bytes.split_to(written);
            }
            UpItem::Reply(_, offset) | UpItem::Tick(_, _, offset) => *offset += written,
        }
    }
}

/// The upstream queue: bytes accepted for the TCP socket but not yet written.
#[derive(Default)]
struct Up {
    queue: VecDeque<UpItem>,
    bytes: usize,
    replies: u64,
    /// `ENOBUFS` retry state for the TCP writes.
    backoff: crate::kernel_buffers::Backoff,
}

impl Up {
    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn push(&mut self, item: UpItem) {
        if matches!(item, UpItem::Reply(..)) {
            self.replies += 1;
        }
        self.bytes += item.remaining().len();
        self.queue.push_back(item);
    }

    /// Writes the whole queue; cancel-safe (progress is kept in the queue).
    async fn flush(&mut self, tcp: &mut OwnedWriteHalf) -> io::Result<()> {
        poll_fn(|cx| {
            while let Some(front) = self.queue.front_mut() {
                let remaining = front.remaining();
                if remaining.is_empty() {
                    if matches!(front, UpItem::Reply(..)) {
                        self.replies -= 1;
                    }
                    self.queue.pop_front();
                    continue;
                }
                match self
                    .backoff
                    .poll_write(cx, |cx| Pin::new(&mut *tcp).poll_write(cx, remaining))
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(written)) => {
                        self.bytes -= written;
                        front.advance(written);
                    }
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }
}

fn hex_head(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(48);
    for byte in bytes.iter().take(24) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn io_message(operation: &str, error: &io::Error) -> String {
    let code = match error.kind() {
        io::ErrorKind::ConnectionReset => "ECONNRESET",
        io::ErrorKind::BrokenPipe => "EPIPE",
        io::ErrorKind::TimedOut => "ETIMEDOUT",
        io::ErrorKind::ConnectionAborted => "ECONNABORTED",
        _ => return error.to_string(),
    };
    format!("{operation} {code}")
}

thread_local! {
    /// One read buffer per worker thread: an idle tunnel holds no read buffer.
    static SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; READ_SIZE]);
}

/// Reads at most [`READ_SIZE`] bytes (fewer when `rx` holds bytes) and
/// appends them to `rx`. Cancel-safe: the read itself is synchronous.
async fn read_some(tcp: &mut OwnedReadHalf, rx: &mut BytesMut) -> io::Result<usize> {
    loop {
        tcp.readable().await?;
        let room = READ_SIZE.saturating_sub(rx.len()).max(1);
        let result: io::Result<usize> = SCRATCH.with_borrow_mut(|scratch| {
            let read = tcp.try_read(&mut scratch[..room])?;
            rx.extend_from_slice(&scratch[..read]);
            Ok(read)
        });
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

fn packet_trace(packet: Option<(u8, usize)>) -> String {
    match packet {
        Some((id, len)) => format!("0x{id:x}/{len}"),
        None => "n/a".into(),
    }
}

/// Runs a remote tunnel after admission and the allowlists.
pub(super) async fn run<S>(
    shared: &Arc<Shared>,
    down: &mut Down<S>,
    stream: &mut Stream<S>,
    lease: &mut Lease,
    request: ConnectRequest,
    _first_activity: Instant,
) -> Ending
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let settings = &shared.settings;
    let tunnel_id = shared.next_tunnel_id();
    let route = route_key(&request.host, request.port);
    let idle = Duration::from_millis(settings.idle_timeout_ms);
    let mut idle_check = idle_interval(settings.idle_timeout_ms);
    let mut last_activity = Instant::now();
    let mut shutdown = shared.shutdown.clone();
    let tunnel_started = Instant::now();

    // Skin sharing: the tunnel's validated offer (`None` = absent or rejected).
    let mut skin_offer: Option<Option<SkinDescriptor>> = None;
    if settings.relay_skin_sharing {
        skin_offer = Some(match &request.relay_skin_descriptor {
            None => None,
            Some(value) => match skins::validate(value) {
                Ok(descriptor) => Some(descriptor),
                Err(rejection) => {
                    shared.rosters.telemetry.reject(rejection.as_str());
                    None
                }
            },
        });
    }

    down.push_text(
        ControlMessage::Connecting {
            target_connect_timeout_ms: shared.target.connect_timeout_ms,
            host: &request.host,
            port: request.port,
        }
        .to_json(),
    );

    // Dialing: any browser message closes with 1003; a close cancels the dial.
    let dialed = {
        let dial = target::dial(
            &request.host,
            request.port,
            &shared.policy,
            &shared.target,
            &shared.resolver,
        );
        tokio::pin!(dial);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    lease.release();
                    return Ending::Terminated;
                }
                result = down.flush(), if !down.is_empty() => {
                    if let Err(error) = result {
                        down.writable = false;
                        crate::logging::warn(format_args!("WebSocket tunnel error: {error}"));
                        lease.release();
                        return Ending::Close(control::WEBSOCKET_ERROR);
                    }
                }
                message = stream.next() => match message {
                    None | Some(Ok(Message::Close(_))) => {
                        lease.release();
                        return Ending::BrowserClosed;
                    }
                    Some(Err(error)) => {
                        crate::logging::warn(format_args!("WebSocket tunnel error: {}", read_error_message(&error)));
                        lease.release();
                        return Ending::Close(read_error_cause(&error));
                    }
                    Some(Ok(Message::Binary(_) | Message::Text(_))) => {
                        lease.release();
                        return Ending::Close(control::NOT_CONNECTED);
                    }
                    Some(Ok(_)) => {}
                },
                result = &mut dial => break result,
                _ = idle_check.tick() => {
                    if last_activity.elapsed() > idle {
                        lease.release();
                        return Ending::Close(control::IDLE_TIMEOUT);
                    }
                }
            }
        }
    };
    let dialed = match dialed {
        Ok(dialed) => dialed,
        Err(DialError::Refused(reason)) => {
            lease.release();
            return Ending::Close(CloseCause::new(1008, reason));
        }
        Err(DialError::Failed(message)) => {
            crate::logging::warn(format_args!("TCP tunnel setup error: Error: {message}"));
            lease.release();
            return Ending::Close(control::SETUP_FAILED);
        }
    };

    let mut route_guard = Some(shared.routes.acquire(&request.host, request.port));
    let peer = dialed.stream.peer_addr().ok();
    down.push_text(
        ControlMessage::Connected {
            host: &request.host,
            port: request.port,
            candidate_host: &dialed.candidate.host,
            candidate_port: dialed.candidate.port,
            remote_address: peer.map(|address| address.ip().to_string()),
            remote_port: peer.map(|address| address.port()),
        }
        .to_json(),
    );
    let (tcp_rx, tcp_tx) = dialed.stream.into_split();
    let mut tcp_rx = Some(tcp_rx);
    let mut tcp_tx = Some(tcp_tx);

    let (inbox_tx, mut inbox) = mpsc::channel::<String>(INBOX_CAPACITY);
    let mut connection = Connection::new(settings.proxy_keepalives, settings.maximum_frame_bytes);
    let mut telemetry = Telemetry::default();
    let mut client_carry = 0u64;
    let mut rx = BytesMut::new();
    let mut plan: Vec<Segment> = Vec::new();
    let mut up = Up::default();
    let mut browser_paused = false;
    // Server bytes read while the browser has paused the flow, released in order on resume.
    let mut held: VecDeque<Bytes> = VecDeque::new();
    let mut held_bytes = 0usize;
    let mut last_client_traffic = Instant::now();
    let mut tick_pending = false;
    let mut stall_counted = false;
    let mut read_deferred = false;
    let mut skin_copy: Vec<u8> = Vec::new();
    let mut skin_observed = skin_offer.is_none();
    let mut on_roster = false;
    let mut play_started: Option<Instant> = None;
    let mut timeline = timeline::Tunnel::new();
    let trace_target = format!("{}:{}", request.host, request.port);

    // Teardown steps 1–6; the caller sends Close and frees the slot.
    macro_rules! finish {
        ($ending:expr) => {{
            // Held server bytes go to the browser queue, which the close flushes before its Close frame: the
            // server's last packets (a disconnect reason) still reach a paused browser.
            for bytes in std::mem::take(&mut held) {
                down.push_binary(bytes);
            }
            lease.release();
            if stall_counted {
                STATS.stall_timers.dec();
            }
            if tick_pending {
                STATS.pending_synthetic_ticks.dec();
            }
            if let Some(mut guard) = route_guard.take() {
                guard.release();
            }
            if on_roster {
                shared.rosters.leave(&route, tunnel_id);
            }
            drop(tcp_rx.take());
            drop(tcp_tx.take());
            STATS.server_cleanup_bytes.add(rx.len() as u64);
            STATS.client_buffered_bytes.sub(client_carry);
            return $ending;
        }};
    }

    loop {
        // Keep the stall-timer gauge equal to the tracker's watchdog state.
        if connection.stall_armed() != stall_counted {
            stall_counted = connection.stall_armed();
            if stall_counted {
                STATS.stall_timers.inc();
            } else {
                STATS.stall_timers.dec();
                if tick_pending {
                    tick_pending = false;
                    STATS.pending_synthetic_ticks.dec();
                }
            }
        }
        if connection.phase() == crate::minecraft::Phase::Play && play_started.is_none() {
            play_started = Some(Instant::now());
        }
        let tick_due = (!tick_pending && connection.tick_frame().is_some())
            .then(|| tokio::time::Instant::from_std(last_client_traffic + STALL_GRACE));
        let backlog = if browser_paused {
            held_bytes
        } else {
            down.bytes()
        };
        let bound = backlog_bound(&connection, play_started);
        let reading_tcp = backlog < bound;
        tokio::select! {
            biased;
            _ = shutdown.changed() => finish!(Ending::Terminated),
            Some(text) = inbox.recv() => down.push_text(text),
            result = down.flush(), if !down.is_empty() => match result {
                Ok(_) => {
                    if read_deferred {
                        read_deferred = false;
                        STATS.server_resumes.inc();
                    }
                    down.stalled = false;
                    if let Some(timeline) = timeline.as_mut() {
                        timeline.flushed(false);
                    }
                }
                Err(error) => {
                    STATS.server_send_errors.inc();
                    if let Some(timeline) = timeline.as_mut() {
                        timeline.flushed(true);
                    }
                    crate::logging::warn(format_args!("WebSocket send error for {trace_target}: {error}"));
                    down.writable = false;
                    finish!(Ending::Close(control::SEND_FAILED));
                }
            },
            result = up.flush(tcp_tx.as_mut().expect("open")), if !up.is_empty() => match result {
                Ok(()) => {
                    if tick_pending {
                        tick_pending = false;
                        STATS.pending_synthetic_ticks.dec();
                        if let Some(tick) = connection.tick_frame()
                            && last_client_traffic.elapsed() >= STALL_GRACE
                        {
                            push_tick(&mut up, tick);
                            last_client_traffic = Instant::now();
                        }
                    }
                }
                Err(error) => {
                    STATS.keepalive_write_errors.add(up.replies);
                    trace_event!("client TCP write failed: {}", io_message("write", &error));
                    finish!(Ending::Close(control::TCP_WRITE_FAILED));
                }
            },
            message = stream.next(), if up.is_empty() => match message {
                None => {
                    trace_event!("WebSocket closed code=1006 reason= connected=true");
                    finish!(Ending::BrowserClosed);
                }
                Some(Ok(Message::Close(frame))) => {
                    if crate::logging::trace_enabled() {
                        let (code, reason) = frame.map_or((1005, String::new()), |frame| {
                            (u16::from(frame.code), frame.reason.to_string())
                        });
                        trace_event!("WebSocket closed code={code} reason={reason} connected=true");
                    }
                    finish!(Ending::BrowserClosed);
                }
                Some(Err(error)) => {
                    crate::logging::warn(format_args!("WebSocket tunnel error: {}", read_error_message(&error)));
                    finish!(Ending::Close(read_error_cause(&error)));
                }
                Some(Ok(Message::Text(text))) => {
                    last_activity = Instant::now();
                    match parse_flow(text.as_str()) {
                        Some(paused) => {
                            trace_event!("browser flow paused={paused} queued={} phase={}", down.bytes(), connection.phase().as_str());
                            browser_paused = paused;
                            down.push_text(ControlMessage::Flow { paused }.to_json());
                            if !paused {
                                for bytes in std::mem::take(&mut held) {
                                    down.push_binary(bytes);
                                }
                                held_bytes = 0;
                            }
                        }
                        None => finish!(Ending::Close(control::INVALID_CONTROL)),
                    }
                }
                Some(Ok(Message::Binary(data))) => {
                    last_activity = Instant::now();
                    last_client_traffic = last_activity;
                    if !skin_observed {
                        let room = skins::MAXIMUM_LOGIN_BYTES - skin_copy.len();
                        let chunk = &data[..data.len().min(room)];
                        skin_copy.extend_from_slice(chunk);
                        let result = skins::inspect(&skin_copy, settings.maximum_frame_bytes);
                        if !(result == Login::Incomplete && chunk.len() == data.len()) {
                            skin_observed = true;
                            skin_copy = Vec::new();
                            let telemetry = &shared.rosters.telemetry;
                            match result {
                                Login::Incomplete => telemetry.reject("oversized-login"),
                                Login::Status => telemetry.status_tunnels.inc(),
                                Login::Rejected(reason) => telemetry.reject(reason),
                                Login::Identity { username, uuid, .. } => {
                                    let offer = skin_offer.as_ref().and_then(Option::as_ref);
                                    if let Joined::Roster(message) =
                                        shared.rosters.join(&route, tunnel_id, inbox_tx.clone(), offer, &username, &uuid)
                                    {
                                        down.push_text(message);
                                        on_roster = true;
                                    }
                                }
                            }
                        }
                    }
                    trace_event!("client data {trace_target} bytes={} head={}", data.len(), hex_head(&data));
                    STATS.client_appended_chunks.inc();
                    STATS.client_max_drain_frames.observe(1);
                    STATS.client_max_drain_bytes.observe(data.len() as u64);
                    let inspect_started = Instant::now();
                    let was_framed = connection.is_framed();
                    connection.on_browser(&data, &mut telemetry);
                    // `clientFrameBufferedBytes`: bytes carried to the next message.
                    let carry = connection.handshake_copy_len() as u64;
                    if carry != client_carry {
                        if carry > client_carry {
                            STATS.client_buffered_bytes.add(carry - client_carry);
                        } else {
                            STATS.client_buffered_bytes.sub(client_carry - carry);
                        }
                        client_carry = carry;
                        STATS.client_max_buffered_bytes.observe(STATS.client_buffered_bytes.get());
                    }
                    STATS.client_max_drain_micros.observe(inspect_started.elapsed().as_micros() as u64);
                    if was_framed && !connection.is_framed() && !rx.is_empty() {
                        // Held keepalive-candidate bytes are now opaque: send them on.
                        let candidate = rx.split().freeze();
                        STATS.server_enqueued_frames.inc();
                        STATS.server_enqueued_bytes.add(candidate.len() as u64);
                        STATS.server_websocket_messages.inc();
                        if browser_paused {
                            held_bytes += candidate.len();
                            held.push_back(candidate);
                        } else {
                            down.push_binary(candidate);
                        }
                    }
                    up.push(UpItem::Data(data));
                }
                Some(Ok(_)) => {}
            },
            result = read_some(tcp_rx.as_mut().expect("open"), &mut rx), if reading_tcp => match result {
                Ok(0) => {
                    if crate::logging::trace_enabled() {
                        let (server, client) = connection.last_play_packets();
                        trace_event!(
                            "TCP closed {trace_target} hadError=false tunnelMs={} playMs={} phase={} configurationCycles={} lastServerPlay={} lastClientPlay={}",
                            tunnel_started.elapsed().as_millis(),
                            play_started.map_or("n/a".to_string(), |at| at.elapsed().as_millis().to_string()),
                            connection.phase().as_str(),
                            connection.configuration_cycles(),
                            packet_trace(server),
                            packet_trace(client),
                        );
                    }
                    finish!(Ending::Close(control::TCP_CLOSED));
                }
                Err(error) => {
                    crate::logging::warn(format_args!("TCP tunnel error: {}", io_message("read", &error)));
                    finish!(Ending::Close(control::TCP_FAILED));
                }
                Ok(read) => {
                    last_activity = Instant::now();
                    STATS.server_data_callbacks.inc();
                    STATS.server_appended_chunks.inc();
                    if let Some(timeline) = timeline.as_mut() {
                        timeline.tcp_data(read);
                    }
                    trace_event!(
                        "server data {trace_target} bytes={read} head={}",
                        hex_head(&rx[rx.len() - read..])
                    );
                    let drain_started = Instant::now();
                    let framed = connection.is_framed();
                    telemetry.server_frame_starts.clear();
                    let partial = connection.on_server(&rx, &mut plan, &mut telemetry);
                    let data = rx.split_to(rx.len() - partial).freeze();
                    let source_kind = if framed { "parsed-frame" } else { "opaque-direct" };
                    let mut drained_frames = 0usize;
                    for segment in &plan {
                        match segment {
                            Segment::Forward(range) => {
                                let bytes = data.slice(range.clone());
                                // An opaque chunk counts as one frame.
                                let frames = if framed {
                                    telemetry.server_frame_starts.iter().filter(|start| range.contains(start)).count()
                                } else {
                                    1
                                };
                                drained_frames += frames;
                                STATS.server_enqueued_frames.add(frames as u64);
                                STATS.server_enqueued_bytes.add(bytes.len() as u64);
                                STATS.server_websocket_messages.inc();
                                if frames > 1 {
                                    STATS.server_batch_messages.inc();
                                    STATS.server_batch_packets.add(frames as u64);
                                    STATS.server_batch_bytes.add(bytes.len() as u64);
                                }
                                if let Some(timeline) = timeline.as_mut() {
                                    let before = down.bytes();
                                    let kind = if frames > 1 { "parsed-batch" } else { source_kind };
                                    timeline.record(kind, bytes.len(), connection.phase().as_str(), before, before + bytes.len(), browser_paused);
                                }
                                if browser_paused {
                                    held_bytes += bytes.len();
                                    held.push_back(bytes);
                                } else {
                                    down.push_binary(bytes);
                                }
                            }
                            Segment::Excise { reply, .. } => {
                                if !up.is_empty() {
                                    STATS.keepalive_write_backpressure.inc();
                                }
                                up.push(UpItem::Reply(*reply, 0));
                            }
                        }
                    }
                    STATS.server_max_drain_frames.observe(drained_frames as u64);
                    STATS.server_max_drain_bytes.observe(read as u64);
                    STATS.server_max_drain_micros.observe(drain_started.elapsed().as_micros() as u64);
                }
            },
            () = sleep_until(tick_due), if tick_due.is_some() => {
                if let Some(tick) = connection.tick_frame()
                    && last_client_traffic.elapsed() >= STALL_GRACE
                {
                    if up.is_empty() {
                        push_tick(&mut up, tick);
                        last_client_traffic = Instant::now();
                    } else if !tick_pending {
                        tick_pending = true;
                        STATS.pending_synthetic_ticks.inc();
                        STATS.max_pending_synthetic_ticks.observe(STATS.pending_synthetic_ticks.get());
                        STATS.synthetic_tick_backpressure_events.inc();
                    }
                }
            },
            _ = idle_check.tick() => {
                if last_activity.elapsed() > idle {
                    finish!(Ending::Close(control::IDLE_TIMEOUT));
                }
            }
        }
        if down.stalled
            && down.bytes() >= backlog_bound(&connection, play_started)
            && !read_deferred
        {
            read_deferred = true;
            STATS.server_pauses.inc();
        }
    }
}

fn push_tick(up: &mut Up, tick: &[u8]) {
    let mut bytes = [0u8; 3];
    bytes[..tick.len()].copy_from_slice(tick);
    up.push(UpItem::Tick(bytes, tick.len() as u8, 0));
    STATS.synthetic_tick_writes.inc();
    STATS
        .synthetic_tick_max_writable_length
        .observe(up.bytes as u64);
    trace_event!("proxied observed play tick while browser was stalled");
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minecraft::{Phase, test_handshake, versions};

    struct Silent;
    impl Events for Silent {}

    /// Login and configuration, and PLAY's first [`JOIN_PLAY_WINDOW`], get the join bound; later PLAY gets the game
    /// bound; a tunnel that is not framed Minecraft gets the game bound.
    #[test]
    fn backlog_bound_follows_the_join() {
        let profile = versions::ALL[0];
        let mut connection = Connection::new(true, 16 << 20);
        assert_eq!(
            backlog_bound(&connection, None),
            GAME_BACKLOG_BYTES,
            "not framed yet"
        );
        connection.on_browser(
            &test_handshake(profile.protocol_version, "localhost", 2),
            &mut Silent,
        );
        assert_eq!(connection.phase(), Phase::Login);
        assert_eq!(backlog_bound(&connection, None), JOIN_BACKLOG_BYTES);
        connection.on_browser(
            &[1, profile.login.serverbound_login_acknowledged],
            &mut Silent,
        );
        assert_eq!(connection.phase(), Phase::Configuration);
        assert_eq!(backlog_bound(&connection, None), JOIN_BACKLOG_BYTES);
        connection.on_browser(&[1, profile.configuration.serverbound_finish], &mut Silent);
        assert_eq!(connection.phase(), Phase::Play);
        assert_eq!(
            backlog_bound(&connection, None),
            JOIN_BACKLOG_BYTES,
            "PLAY just started"
        );
        assert_eq!(
            backlog_bound(&connection, Some(Instant::now())),
            JOIN_BACKLOG_BYTES
        );
        let joined = Instant::now() - JOIN_PLAY_WINDOW - Duration::from_secs(1);
        assert_eq!(backlog_bound(&connection, Some(joined)), GAME_BACKLOG_BYTES);
    }
}
