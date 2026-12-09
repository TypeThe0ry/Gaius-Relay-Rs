//! The four HTTP proxies (`main.js:3589-3794`).

mod body;
pub mod resource_pack;
pub mod upstream;

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::Request;
use hyper::body::Incoming;
use url::Url;

pub use resource_pack::ResourcePacks;
pub use upstream::{Kind, Outgoing, ProxyError, Upstream};

use super::Context;
use super::http::{self, Body, cors, header, query_param, text, text_owned};
use crate::policy::{is_origin_allowed, token_matches};
use crate::trace_event;

/// Proxy state shared by every request.
#[derive(Debug, Clone)]
pub struct Proxy {
    pub upstream: Upstream,
    pub resource_packs: ResourcePacks,
}

async fn read_body(request: Request<Incoming>, maximum: u64) -> Result<Bytes, ProxyError> {
    let mut body = request.into_body();
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ProxyError::ClientDisconnected)?;
        if let Ok(data) = frame.into_data() {
            if (out.len() + data.len()) as u64 > maximum {
                return Err(ProxyError::RequestTooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

/// Handles a proxy path; `Err` becomes a 502 at the router.
pub async fn handle(
    request: Request<Incoming>,
    context: &Context,
) -> Result<hyper::Response<Body>, String> {
    let Some(kind) = Kind::from_path(request.uri().path()) else {
        return Ok(text(404, &[], "Not found"));
    };
    let policy = &context.config.policy;
    let origin = header(request.headers(), "origin");
    if !is_origin_allowed(origin.as_deref(), &policy.allowed_origins) {
        return Ok(text(403, &[], "Origin is not allowed"));
    }
    let cors_headers = cors(origin.as_deref());
    let method = request.method().as_str().to_string();
    if method == "OPTIONS" {
        return Ok(http::response(204, &cors_headers, http::empty()));
    }
    let query = request.uri().query().map(str::to_string);
    if !token_matches(
        query_param(query.as_deref(), "token").as_deref(),
        policy.access_token.as_deref(),
    ) {
        return Ok(text(403, &cors_headers, "Invalid bridge token"));
    }
    let Some(target_text) = query_param(query.as_deref(), "url") else {
        return Ok(text(400, &cors_headers, "Missing target URL"));
    };
    let target = match Url::parse(&target_text) {
        Err(_) => return Ok(text(400, &cors_headers, "Invalid URL")),
        Ok(target) => target,
    };
    if let Err(error) = upstream::validate_target(&target, kind, policy) {
        return Ok(text_owned(400, &cors_headers, error.to_string()));
    }
    trace_event!(
        "proxy {} request target={}{}",
        kind.name(),
        target.origin().ascii_serialization(),
        target.path()
    );
    if let Some(allow) = kind.disallowed(&method) {
        let mut headers = cors_headers.clone();
        headers.push(("allow", allow.into()));
        return Ok(http::response(405, &headers, http::empty()));
    }
    let headers = upstream::upstream_headers(request.headers(), kind);
    let mut body = None;
    if method == "POST" || method == "PUT" {
        let maximum = kind.maximum_request_bytes();
        let declared =
            header(request.headers(), "content-length").map(|value| super::js_number(&value));
        if declared.is_some_and(|length| length.is_finite() && length > maximum as f64) {
            return Ok(text(
                413,
                &cors_headers,
                "Proxy request exceeded size limit",
            ));
        }
        match read_body(request, maximum).await {
            Ok(bytes) => body = Some(bytes),
            Err(ProxyError::RequestTooLarge) => {
                return Ok(text(
                    413,
                    &cors_headers,
                    "Proxy request exceeded size limit",
                ));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    let outgoing = Outgoing {
        method: method.parse().map_err(|_| "Invalid method".to_string())?,
        headers,
        body,
    };
    let maximum = kind.maximum_response_bytes();
    let failure = |error: ProxyError| match error {
        ProxyError::ResponseTooLarge => Ok(text_owned(413, &cors_headers, error.to_string())),
        ProxyError::Timeout(_) if kind == Kind::ResourcePack => {
            Ok(text(504, &cors_headers, "Resource-pack upstream timed out"))
        }
        ProxyError::PrivateTarget => Ok(text_owned(403, &cors_headers, error.to_string())),
        ProxyError::InvalidTarget(message) => Ok(text(400, &cors_headers, message)),
        other => Err(other.to_string()),
    };

    let mut response_headers = cors_headers.clone();
    response_headers.push(("cache-control", "no-store".into()));
    if kind == Kind::ResourcePack {
        let stream = query_param(query.as_deref(), "stream").as_deref() == Some("1");
        let download = match context
            .proxy
            .resource_packs
            .acquire(&context.proxy.upstream, target, outgoing, stream)
            .await
        {
            Ok(download) => download,
            Err(error) => return failure(error),
        };
        let meta = &download.meta;
        trace_event!(
            "proxy resource-pack response status={} length={}",
            meta.status,
            download
                .content_length
                .map_or("unknown".to_string(), |length| length.to_string())
        );
        response_headers.push((
            "content-type",
            meta.content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".into()),
        ));
        if let Some(length) = download.content_length {
            response_headers.push(("content-length", length.to_string()));
        }
        if let Some(value) = &meta.content_disposition {
            response_headers.push(("content-disposition", value.clone()));
        }
        if let Some(value) = &meta.retry_after {
            response_headers.push(("retry-after", value.clone()));
        }
        if let Some(value) = &meta.content_encoding {
            response_headers.push(("content-encoding", value.clone()));
        }
        return Ok(http::response(
            meta.status,
            &response_headers,
            download.body,
        ));
    }

    let answer = match context.proxy.upstream.fetch(target, outgoing, kind).await {
        Ok(answer) => answer,
        Err(error) => return failure(error),
    };
    let declared = answer
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .map(super::js_number);
    let declared = declared.filter(|length| length.is_finite());
    trace_event!(
        "proxy {} response status={} length={}",
        kind.name(),
        answer.status().as_u16(),
        declared.map_or("unknown".to_string(), |length| length.to_string())
    );
    if declared.is_some_and(|length| length > maximum as f64) {
        return Ok(text(
            413,
            &cors_headers,
            "Upstream response exceeded size limit",
        ));
    }
    let header_value = |name: &str| {
        answer
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    response_headers.push((
        "content-type",
        header_value("content-type").unwrap_or_else(|| "application/octet-stream".into()),
    ));
    if let Some(value) = header_value("content-disposition") {
        response_headers.push(("content-disposition", value));
    }
    if let Some(value) = header_value("retry-after") {
        response_headers.push(("retry-after", value));
    }
    // Upstream is asked for identity and is not decoded.
    if let Some(value) = header_value("content-encoding") {
        response_headers.push(("content-encoding", value));
    }
    let status = answer.status().as_u16();
    let (sender, response_body) = body::channel();
    let name = kind.name();
    tokio::spawn(async move {
        let mut stream = answer.bytes_stream();
        let mut received = 0u64;
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return sender.fail(resource_pack::body_error("terminated")).await;
            };
            received += chunk.len() as u64;
            if received > maximum {
                return sender
                    .fail(resource_pack::body_error(
                        "Proxy response exceeded size limit",
                    ))
                    .await;
            }
            if sender.send(chunk).await.is_err() {
                return;
            }
        }
        sender.finish().await;
        trace_event!("proxy {name} complete bytes={received}");
    });
    Ok(http::response(status, &response_headers, response_body))
}
