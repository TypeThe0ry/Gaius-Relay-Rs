//! LAN tunnels: two browser WebSockets paired by a `*.gaius-local` session
//! id (`main.js:3375-3571`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio_tungstenite::tungstenite::Message;

use super::browser::{Down, Stream, read_error_cause, read_error_message};
use super::control::{self, CloseCause, ConnectRequest, ControlMessage, parse_flow};
use super::serve::{Ending, Lease, Shared};
use crate::skins::SkinDescriptor;

/// How long a session waits for its second endpoint.
pub const PAIRING_DEADLINE: Duration = Duration::from_secs(10 * 60);
pub const MAXIMUM_PRE_PAIR_MESSAGES: usize = 256;
pub const MAXIMUM_PRE_PAIR_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
enum Event {
    /// Both roles are present: send these control messages, then talk to `peer`.
    Paired {
        peer: mpsc::UnboundedSender<Event>,
        messages: Vec<String>,
    },
    /// One browser message from the peer; `credit` is returned once written.
    Frame(Bytes, Option<oneshot::Sender<()>>),
    /// The peer asked to pause or resume reading this endpoint's socket.
    Flow(bool),
    /// Close this endpoint with the cause.
    Close(CloseCause),
}

#[derive(Debug)]
struct Endpoint {
    id: u64,
    host: String,
    skin: Option<SkinDescriptor>,
    inbox: mpsc::UnboundedSender<Event>,
}

#[derive(Debug, Default)]
struct Session {
    client: Option<Endpoint>,
    server: Option<Endpoint>,
    deadline: Option<AbortHandle>,
}

impl Session {
    fn slot(&mut self, server: bool) -> &mut Option<Endpoint> {
        if server {
            &mut self.server
        } else {
            &mut self.client
        }
    }
}

/// The process-wide LAN session map.
#[derive(Debug, Default)]
pub struct Sessions {
    map: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    /// `activeLocalTunnelSessions`.
    pub fn len(&self) -> usize {
        self.map.lock().expect("sessions lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Closes every endpoint of a session and deletes it.
    fn close_session(&self, session_id: &str, cause: &CloseCause) {
        let session = self.map.lock().expect("sessions lock").remove(session_id);
        if let Some(session) = session {
            if let Some(deadline) = &session.deadline {
                deadline.abort();
            }
            for endpoint in [session.client, session.server].into_iter().flatten() {
                let _ = endpoint.inbox.send(Event::Close(cause.clone()));
            }
        }
    }

    /// Removes an endpoint and its peer's slot; returns the peer to notify.
    fn remove(
        &self,
        session_id: &str,
        server: bool,
        id: u64,
    ) -> Option<mpsc::UnboundedSender<Event>> {
        let mut map = self.map.lock().expect("sessions lock");
        let session = map.get_mut(session_id)?;
        if session
            .slot(server)
            .as_ref()
            .is_none_or(|endpoint| endpoint.id != id)
        {
            return None;
        }
        *session.slot(server) = None;
        let peer = session.slot(!server).take().map(|endpoint| endpoint.inbox);
        if session.client.is_none() && session.server.is_none() {
            if let Some(deadline) = &session.deadline {
                deadline.abort();
            }
            map.remove(session_id);
        }
        peer
    }
}

/// Runs one LAN endpoint. LAN endpoints have no idle timeout.
pub(super) async fn run<S>(
    shared: &Arc<Shared>,
    down: &mut Down<S>,
    stream: &mut Stream<S>,
    lease: &mut Lease,
    request: ConnectRequest,
    server: bool,
    session_id: String,
) -> Ending
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let id = shared.next_tunnel_id();
    let (inbox_tx, mut inbox) = mpsc::unbounded_channel::<Event>();
    let mut peer: Option<mpsc::UnboundedSender<Event>> = None;
    let mut own_messages = Vec::new();
    {
        let mut map = shared.lan.map.lock().expect("sessions lock");
        let session = map.entry(session_id.clone()).or_insert_with(|| {
            let sessions = Arc::clone(shared);
            let expiring = session_id.clone();
            let deadline = tokio::spawn(async move {
                tokio::time::sleep(PAIRING_DEADLINE).await;
                sessions
                    .lan
                    .close_session(&expiring, &control::LOCAL_TIMED_OUT);
            });
            Session {
                client: None,
                server: None,
                deadline: Some(deadline.abort_handle()),
            }
        });
        if session.slot(server).is_some() {
            lease.release();
            return Ending::Close(if server {
                control::DUPLICATE_LOCAL_SERVER
            } else {
                control::DUPLICATE_LOCAL_CLIENT
            });
        }
        *session.slot(server) = Some(Endpoint {
            id,
            host: request.host.clone(),
            skin: request.skin_descriptor.clone(),
            inbox: inbox_tx.clone(),
        });
        if let (Some(client), Some(server_endpoint)) = (&session.client, &session.server) {
            if let Some(deadline) = session.deadline.take() {
                deadline.abort();
            }
            let client_host = format!("client-{session_id}.gaius-local");
            let mut client_messages = vec![
                ControlMessage::LanConnected {
                    host: &client_host,
                    port: 25565,
                }
                .to_json(),
            ];
            let mut server_messages = vec![
                ControlMessage::LanConnected {
                    host: &server_endpoint.host,
                    port: 25565,
                }
                .to_json(),
            ];
            if let Some(skin) = &client.skin {
                server_messages.push(
                    ControlMessage::Skin {
                        skin_descriptor: skin,
                    }
                    .to_json(),
                );
            }
            if let Some(skin) = &server_endpoint.skin {
                client_messages.push(
                    ControlMessage::Skin {
                        skin_descriptor: skin,
                    }
                    .to_json(),
                );
            }
            let (mine, theirs, other, my_inbox) = if server {
                (
                    server_messages,
                    client_messages,
                    client.inbox.clone(),
                    server_endpoint.inbox.clone(),
                )
            } else {
                (
                    client_messages,
                    server_messages,
                    server_endpoint.inbox.clone(),
                    client.inbox.clone(),
                )
            };
            let _ = other.send(Event::Paired {
                peer: my_inbox,
                messages: theirs,
            });
            own_messages = mine;
            peer = Some(other);
        }
    }
    for message in own_messages {
        down.push_text(message);
    }

    let mut shutdown = shared.shutdown.clone();
    let mut pending: Vec<Bytes> = Vec::new();
    let mut pending_bytes = 0usize;
    let mut credit: Option<oneshot::Receiver<()>> = None;
    let mut acks: VecDeque<oneshot::Sender<()>> = VecDeque::new();
    let mut reads_paused = false;

    macro_rules! finish {
        ($ending:expr, $notify:expr) => {{
            lease.release();
            if let Some(peer_inbox) = shared.lan.remove(&session_id, server, id)
                && let Some(cause) = $notify
            {
                let _ = peer_inbox.send(Event::Close(cause));
            }
            return $ending;
        }};
    }
    macro_rules! fail_session {
        ($cause:expr) => {{
            let cause = $cause;
            shared.lan.close_session(&session_id, &cause);
            lease.release();
            return Ending::Close(cause);
        }};
    }

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => finish!(Ending::Terminated, None::<CloseCause>),
            event = inbox.recv() => match event {
                Some(Event::Paired { peer: other, messages }) => {
                    for message in messages {
                        down.push_text(message);
                    }
                    for frame in pending.drain(..) {
                        if other.send(Event::Frame(frame, None)).is_err() {
                            fail_session!(control::LOCAL_PRE_PAIR_FAILED);
                        }
                    }
                    pending_bytes = 0;
                    peer = Some(other);
                }
                Some(Event::Frame(bytes, ack)) => {
                    down.push_binary(bytes);
                    acks.extend(ack);
                }
                Some(Event::Flow(paused)) => reads_paused = paused,
                Some(Event::Close(cause)) => {
                    lease.release();
                    return Ending::Close(cause);
                }
                None => {}
            },
            result = down.flush(), if !down.is_empty() => match result {
                Ok(_) => {
                    for ack in acks.drain(..) {
                        let _ = ack.send(());
                    }
                }
                Err(_) => {
                    down.writable = false;
                    fail_session!(control::LOCAL_SEND_FAILED);
                }
            },
            _ = async { credit.as_mut().expect("credit").await }, if credit.is_some() => credit = None,
            message = stream.next(), if credit.is_none() && !reads_paused => match message {
                None | Some(Ok(Message::Close(_))) => finish!(Ending::BrowserClosed, Some(control::LOCAL_PEER_CLOSED)),
                Some(Err(error)) => {
                    crate::logging::warn(format_args!("WebSocket tunnel error: {}", read_error_message(&error)));
                    finish!(Ending::Close(read_error_cause(&error)), Some(control::LOCAL_PEER_CLOSED));
                }
                Some(Ok(Message::Binary(bytes))) => match &peer {
                    Some(other) => {
                        let (ack, wait) = oneshot::channel();
                        if other.send(Event::Frame(bytes, Some(ack))).is_err() {
                            fail_session!(control::LOCAL_SEND_FAILED);
                        }
                        credit = Some(wait);
                    }
                    None => {
                        if pending.len() >= MAXIMUM_PRE_PAIR_MESSAGES || pending_bytes + bytes.len() > MAXIMUM_PRE_PAIR_BYTES {
                            finish!(Ending::Close(control::LOCAL_PRE_PAIR_EXCEEDED), None::<CloseCause>);
                        }
                        pending_bytes += bytes.len();
                        pending.push(bytes);
                    }
                },
                Some(Ok(Message::Text(text))) => {
                    let Some(other) = &peer else {
                        finish!(Ending::Close(control::LOCAL_NOT_CONNECTED), None::<CloseCause>);
                    };
                    match parse_flow(text.as_str()) {
                        Some(paused) => {
                            let _ = other.send(Event::Flow(paused));
                            down.push_text(ControlMessage::Flow { paused }.to_json());
                        }
                        None => finish!(Ending::Close(control::LOCAL_INVALID_CONTROL), Some(control::LOCAL_PEER_CLOSED)),
                    }
                }
                Some(Ok(_)) => {}
            },
        }
    }
}
