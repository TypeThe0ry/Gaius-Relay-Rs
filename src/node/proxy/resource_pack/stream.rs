//! Streaming mode (`stream=1`): headers as soon as upstream headers arrive,
//! an independent disk spool and 256 KiB tail reads.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use url::Url;

use super::{
    Cache, Download, InflightGuard, MAXIMUM_BYTES, Retained, STREAM_WINDOW, Settings, TempFile,
    body_error, declared_length, meta_of,
};
use crate::node::proxy::body;
use crate::node::proxy::upstream::{Kind, Outgoing, ProxyError, Upstream};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Spool {
    Running(u64),
    Done(u64),
    Failed(String),
}

/// `beginStreamingResourcePack`.
pub async fn begin(
    settings: Settings,
    cache: Arc<Cache>,
    upstream: Upstream,
    target: Url,
    request: Outgoing,
    key: String,
    guard: Option<InflightGuard>,
) -> Result<Download, ProxyError> {
    let deadline = Instant::now() + Duration::from_millis(settings.stream_overall_timeout_ms);
    let headers_deadline =
        (Instant::now() + Duration::from_millis(settings.headers_timeout_ms)).min(deadline);
    let response = match tokio::time::timeout_at(
        headers_deadline,
        upstream.fetch(target, request, Kind::ResourcePack),
    )
    .await
    {
        Ok(response) => response?,
        Err(_) if headers_deadline == deadline => {
            return Err(ProxyError::Timeout("resource-pack overall timeout"));
        }
        Err(_) => return Err(ProxyError::Timeout("resource-pack headers timeout")),
    };
    let declared = declared_length(response.headers());
    if declared.is_some_and(|length| length > MAXIMUM_BYTES) {
        return Err(ProxyError::ResponseTooLarge);
    }
    let meta = meta_of(&response);
    let (temporary, mut writer) = TempFile::create()
        .await
        .map_err(|error| ProxyError::Fetch(error.to_string()))?;
    let path = temporary.path().to_path_buf();
    let mut reader = tokio::fs::File::open(&path)
        .await
        .map_err(|error| ProxyError::Fetch(error.to_string()))?;
    let (progress, mut observed) = watch::channel(Spool::Running(0));
    let holder: Arc<std::sync::Mutex<Option<Retained>>> = Arc::new(std::sync::Mutex::new(None));
    let idle = Duration::from_millis(settings.body_idle_timeout_ms);

    // The producer spools upstream independently of the client's speed.
    let producer_holder = Arc::clone(&holder);
    let producer_meta = meta.clone();
    let producer = tokio::spawn(async move {
        let _guard = guard;
        let mut body = response.bytes_stream();
        let mut produced = 0u64;
        let result: Result<u64, String> = async {
            loop {
                let next =
                    tokio::time::timeout_at(deadline.min(Instant::now() + idle), body.next()).await;
                let next = match next {
                    Ok(next) => next,
                    Err(_) if Instant::now() >= deadline => {
                        return Err("resource-pack overall timeout".into());
                    }
                    Err(_) => return Err("resource-pack body idle timeout".into()),
                };
                match next {
                    None => break,
                    Some(Err(_)) => return Err("terminated".into()),
                    Some(Ok(chunk)) => {
                        if produced + chunk.len() as u64 > MAXIMUM_BYTES {
                            return Err(ProxyError::ResponseTooLarge.to_string());
                        }
                        writer
                            .write_all(&chunk)
                            .await
                            .map_err(|error| error.to_string())?;
                        writer.flush().await.map_err(|error| error.to_string())?;
                        produced += chunk.len() as u64;
                        progress.send_replace(Spool::Running(produced));
                    }
                }
            }
            if let Some(expected) = declared
                && expected != produced
            {
                return Err(ProxyError::Truncated {
                    expected,
                    received: produced,
                }
                .to_string());
            }
            Ok(produced)
        }
        .await;
        match result {
            Ok(length) => {
                // Publish only after the complete, validated body.
                let retained = cache.retain(&key, temporary, length, producer_meta);
                *producer_holder.lock().expect("holder lock") = Some(retained);
                progress.send_replace(Spool::Done(length));
            }
            Err(message) => {
                drop(temporary);
                progress.send_replace(Spool::Failed(message));
            }
        }
        // `_guard` drops here: the in-flight slot is released when the spool
        // finishes, even if the client is still reading.
    });

    // The consumer: tail reads toward the client. The overall and body-idle
    // deadlines stay in force while the client applies backpressure.
    let (sender, body) = body::channel();
    tokio::spawn(async move {
        let _holder = holder;
        let mut sent = 0u64;
        let mut buffer = vec![0u8; STREAM_WINDOW];
        let expired = |message: &str| body_error(message);
        loop {
            let state = observed.borrow_and_update().clone();
            let available = match &state {
                Spool::Running(produced) | Spool::Done(produced) => produced - sent,
                Spool::Failed(message) => return sender.fail(body_error(message)).await,
            };
            if available == 0 {
                if matches!(state, Spool::Done(_)) {
                    return sender.finish().await;
                }
                tokio::select! {
                    changed = observed.changed() => {
                        if changed.is_err() {
                            return sender.fail(expired("resource-pack spool ended")).await;
                        }
                    }
                    () = sender.closed() => {
                        producer.abort();
                        return;
                    }
                    () = tokio::time::sleep_until(deadline) => {
                        producer.abort();
                        return sender.fail(expired("resource-pack overall timeout")).await;
                    }
                }
                continue;
            }
            let length = (available as usize).min(STREAM_WINDOW);
            if let Err(error) = reader.read_exact(&mut buffer[..length]).await {
                producer.abort();
                return sender.fail(error).await;
            }
            sent += length as u64;
            let chunk = Bytes::copy_from_slice(&buffer[..length]);
            let limit = deadline.min(Instant::now() + idle);
            match tokio::time::timeout_at(limit, sender.send(chunk)).await {
                Ok(Ok(())) => {}
                // The client went away: cancel the upstream work.
                Ok(Err(())) => {
                    producer.abort();
                    return;
                }
                Err(_) => {
                    producer.abort();
                    let reason = if Instant::now() >= deadline {
                        "resource-pack overall timeout"
                    } else {
                        "resource-pack body idle timeout"
                    };
                    return sender.fail(expired(reason)).await;
                }
            }
        }
    });
    Ok(Download {
        meta,
        content_length: declared,
        body,
    })
}
