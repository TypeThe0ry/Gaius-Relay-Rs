//! Exact-path routing and WebSocket upgrade admission.

use std::sync::Arc;

use base64::Engine;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha1::{Digest, Sha1};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use super::Context;
use super::http::{Body, empty, header, text};
use super::listener::ConnectionState;
use super::{manifest, proxy};
use crate::policy::is_origin_allowed;
use crate::tunnel::{self, TransportSlot};

const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn close_response(status: u16) -> Response<Body> {
    let mut response = Response::new(empty());
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// `ws`'s `abortHandshake`: status, `connection: close`, the message as body.
fn handshake_error(
    status: u16,
    message: &'static str,
    version: Option<&'static str>,
) -> Response<Body> {
    let mut response = Response::new(super::http::full(message));
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    if let Some(version) = version {
        headers.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static(version),
        );
    }
    response
}

/// `ws`'s key check: `^[+/0-9A-Za-z]{22}==$`.
fn is_websocket_key(key: &str) -> bool {
    key.len() == 24
        && key.ends_with("==")
        && key[..22]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// The first token of a `Sec-WebSocket-Protocol` list (`ws` `subprotocol.parse`);
/// `None` for an invalid or duplicate-containing list.
fn first_subprotocol(value: &str) -> Option<String> {
    let token = |item: &str| {
        !item.is_empty()
            && item
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
    };
    let items: Vec<&str> = value
        .split(',')
        .map(|item| item.trim_matches([' ', '\t']))
        .collect();
    let mut seen = std::collections::HashSet::new();
    if items.iter().any(|item| !token(item) || !seen.insert(*item)) {
        return None;
    }
    items.first().map(|item| (*item).to_string())
}

/// Routes one request; never fails (handler failures become 502).
pub async fn handle(
    request: Request<Incoming>,
    context: Arc<Context>,
    connection: Arc<ConnectionState>,
) -> Response<Body> {
    if request.headers().contains_key(header::UPGRADE) {
        return upgrade(request, context, connection);
    }
    match request.uri().path() {
        "/health" | "/relay-node/v1" | "/relay-node/v1.runtime" => {
            manifest::handle(&request, &context)
        }
        "/proxy/resource-pack" | "/proxy/texture" | "/proxy/auth" | "/proxy/realms" => {
            match proxy::handle(request, &context).await {
                Ok(response) => response,
                Err(message) => {
                    crate::logging::warn(format_args!("Bridge HTTP request failed: {message}"));
                    text(502, &[], "Upstream request failed")
                }
            }
        }
        _ => text(404, &[], "Not found"),
    }
}

/// Path, Origin and capacity in that order, then the WebSocket handshake.
fn upgrade(
    mut request: Request<Incoming>,
    context: Arc<Context>,
    connection: Arc<ConnectionState>,
) -> Response<Body> {
    if request.uri().path() != "/tunnel" {
        return close_response(404);
    }
    let origin = header(request.headers(), "origin");
    if !is_origin_allowed(origin.as_deref(), &context.config.policy.allowed_origins) {
        return close_response(403);
    }
    let Some(slot) = TransportSlot::try_acquire(context.config.listener.maximum_connections) else {
        return close_response(503);
    };
    // The checks and texts of `ws`'s `handleUpgrade`.
    let headers = request.headers();
    if request.method() != hyper::Method::GET {
        return handshake_error(405, "Invalid HTTP method", None);
    }
    if !header(headers, "upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket")) {
        return handshake_error(400, "Invalid Upgrade header", None);
    }
    let Some(key) = header(headers, "sec-websocket-key").filter(|key| is_websocket_key(key)) else {
        return handshake_error(400, "Missing or invalid Sec-WebSocket-Key header", None);
    };
    let version = header(headers, "sec-websocket-version");
    if !matches!(version.as_deref().map(str::trim), Some("13" | "8")) {
        return handshake_error(
            400,
            "Missing or invalid Sec-WebSocket-Version header",
            Some("13, 8"),
        );
    }
    let protocol = match header(headers, "sec-websocket-protocol") {
        None => None,
        Some(value) => match first_subprotocol(&value) {
            Some(first) => Some(first),
            None => return handshake_error(400, "Invalid Sec-WebSocket-Protocol header", None),
        },
    };
    let accept = base64::engine::general_purpose::STANDARD
        .encode(Sha1::digest(format!("{key}{WEBSOCKET_GUID}").as_bytes()));
    connection.mark_upgraded();
    let maximum = context.config.tunnel.maximum_frame_bytes as usize;
    let shared = Arc::clone(&context.tunnels);
    let on_upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let config = WebSocketConfig::default()
            .max_message_size(Some(maximum))
            .max_frame_size(Some(maximum))
            .write_buffer_size(64 * 1024)
            // tungstenite allocates and touches its read buffer per socket; a
            // small one keeps idle tunnels cheap. Larger frames reserve
            // their own length.
            .read_buffer_size(16 * 1024);
        let ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        tunnel::serve(ws, shared, slot).await;
    });
    let mut response = Response::new(empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(value) = HeaderValue::from_str(&accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, value);
    }
    // `ws` selects the first offered subprotocol when no handler is set.
    if let Some(value) = protocol.and_then(|protocol| HeaderValue::from_str(&protocol).ok()) {
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, value);
    }
    response
}
