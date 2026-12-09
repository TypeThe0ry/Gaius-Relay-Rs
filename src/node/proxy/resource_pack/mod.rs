//! The resource-pack proxy: buffered spooling with retries, the cache with
//! in-flight dedupe, and streaming tail reads (`main.js:3987-4566`).

mod cache;
mod spool;
mod stream;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use url::Url;

pub use cache::{Cache, Meta, Retained};
pub use spool::{TempFile, cleanup_temporary_files, tracked};

use super::body;
use super::upstream::{Kind, Outgoing, ProxyError, Upstream};
use crate::node::http::Body;
use crate::trace_event;

/// The largest resource pack.
pub const MAXIMUM_BYTES: u64 = 250 << 20;
/// The streaming tail-read window.
pub const STREAM_WINDOW: usize = 256 * 1024;
const ATTEMPTS: u32 = 3;

/// Resource-pack settings parsed by `node::config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub cache_ms: u64,
    pub headers_timeout_ms: u64,
    pub body_idle_timeout_ms: u64,
    pub overall_timeout_ms: u64,
    pub stream_overall_timeout_ms: u64,
    pub cache_bytes: u64,
    pub cache_entries: u64,
}

/// A download ready to be sent to the client.
pub struct Download {
    pub meta: Meta,
    pub content_length: Option<u64>,
    pub body: Body,
}

#[derive(Debug)]
struct Inflight {
    generation: u64,
    done: watch::Receiver<()>,
}

#[derive(Debug)]
struct Inner {
    settings: Settings,
    cache: Arc<Cache>,
    inflight: Mutex<(HashMap<String, Inflight>, u64)>,
}

/// The process-wide resource-pack state.
#[derive(Debug, Clone)]
pub struct ResourcePacks {
    inner: Arc<Inner>,
}

/// Holds a key's in-flight slot; dropping it wakes every waiter.
pub(crate) struct InflightGuard {
    inner: Arc<Inner>,
    key: String,
    generation: u64,
    _done: watch::Sender<()>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut inflight = self.inner.inflight.lock().expect("inflight lock");
        if inflight
            .0
            .get(&self.key)
            .is_some_and(|slot| slot.generation == self.generation)
        {
            inflight.0.remove(&self.key);
        }
    }
}

/// `parseResponseContentLength`.
pub fn declared_length(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers.get("content-length")?.to_str().ok()?;
    if crate::policy::js_trim(raw).is_empty() {
        return None;
    }
    let parsed = crate::node::js_number(raw);
    (parsed.is_finite()
        && parsed.fract() == 0.0
        && (0.0..=9_007_199_254_740_991.0).contains(&parsed))
    .then_some(parsed as u64)
}

pub fn meta_of(response: &reqwest::Response) -> Meta {
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    Meta {
        status: response.status().as_u16(),
        content_type: header("content-type"),
        content_disposition: header("content-disposition"),
        retry_after: header("retry-after"),
        content_encoding: header("content-encoding"),
    }
}

/// `resourcePackCacheKey`: the URL plus the forwarded headers, sorted.
fn cache_key(target: &Url, headers: &reqwest::header::HeaderMap) -> String {
    let mut pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    pairs.sort();
    serde_json::to_string(&(target.as_str(), pairs)).expect("key serializes")
}

/// Sends a file region to a channel body, keeping `holder` alive until done.
fn file_body<H: Send + 'static>(path: std::path::PathBuf, holder: H) -> Body {
    let (sender, body) = body::channel();
    tokio::spawn(async move {
        let _holder = holder;
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(error) => return sender.fail(error).await,
        };
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buffer).await {
                Ok(0) => return sender.finish().await,
                Ok(read) => {
                    if sender
                        .send(Bytes::copy_from_slice(&buffer[..read]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) => return sender.fail(error).await,
            }
        }
    });
    body
}

fn retained_download(retained: Retained) -> Download {
    let meta = retained.meta().clone();
    let length = retained.length();
    let body = if length == 0 {
        crate::node::http::empty()
    } else {
        file_body(retained.path(), retained)
    };
    Download {
        meta,
        content_length: Some(length),
        body,
    }
}

impl ResourcePacks {
    pub fn new(settings: Settings) -> Self {
        let cache = Cache::new(
            settings.cache_ms,
            settings.cache_bytes,
            settings.cache_entries,
        );
        Self {
            inner: Arc::new(Inner {
                settings,
                cache,
                inflight: Mutex::new((HashMap::new(), 0)),
            }),
        }
    }

    pub fn prune(&self) {
        self.inner.cache.prune();
    }

    pub fn sizes(&self) -> (usize, u64) {
        self.inner.cache.sizes()
    }

    /// `acquireResourcePackDownload`.
    pub async fn acquire(
        &self,
        upstream: &Upstream,
        target: Url,
        request: Outgoing,
        stream: bool,
    ) -> Result<Download, ProxyError> {
        let key = cache_key(&target, &request.headers);
        let cache = &self.inner.cache;
        let guard = loop {
            if let Some(reader) = cache.lookup(&key) {
                trace_event!("resource-pack cache hit bytes={}", reader.length);
                return Ok(retained_download(Retained::Cached(reader)));
            }
            let mut waiter = {
                let mut inflight = self.inner.inflight.lock().expect("inflight lock");
                match inflight.0.get(&key) {
                    Some(slot) if cache.enabled() => slot.done.clone(),
                    _ => {
                        if !cache.enabled() {
                            break None;
                        }
                        inflight.1 += 1;
                        let generation = inflight.1;
                        let (sender, receiver) = watch::channel(());
                        inflight.0.insert(
                            key.clone(),
                            Inflight {
                                generation,
                                done: receiver,
                            },
                        );
                        break Some(InflightGuard {
                            inner: Arc::clone(&self.inner),
                            key: key.clone(),
                            generation,
                            _done: sender,
                        });
                    }
                }
            };
            trace_event!("resource-pack cache wait for in-flight spool");
            // Resolves when the incumbent's guard drops; a client disconnect
            // drops this future and abandons the wait.
            let _ = waiter.changed().await;
        };
        if stream {
            return stream::begin(
                self.inner.settings.clone(),
                Arc::clone(cache),
                upstream.clone(),
                target,
                request,
                key,
                guard,
            )
            .await;
        }
        let (file, length, meta) = self
            .download_with_retries(upstream, &target, &request)
            .await?;
        let retained = cache.retain(&key, file, length, meta);
        drop(guard);
        Ok(retained_download(retained))
    }

    /// `downloadResourcePackWithRetries`.
    async fn download_with_retries(
        &self,
        upstream: &Upstream,
        target: &Url,
        request: &Outgoing,
    ) -> Result<(TempFile, u64, Meta), ProxyError> {
        let settings = &self.inner.settings;
        let deadline = Instant::now() + Duration::from_millis(settings.overall_timeout_ms);
        let mut last = None;
        for attempt in 0..ATTEMPTS {
            if Instant::now() >= deadline {
                return Err(ProxyError::Timeout("resource-pack overall timeout"));
            }
            let result =
                match tokio::time::timeout_at(deadline, self.attempt(upstream, target, request))
                    .await
                {
                    Ok(result) => result,
                    Err(_) => Err(ProxyError::Timeout("resource-pack overall timeout")),
                };
            match result {
                Ok((file, length, meta)) => {
                    trace_event!(
                        "resource-pack body ready bytes={length} attempt={}",
                        attempt + 1
                    );
                    return Ok((file, length, meta));
                }
                Err(
                    error @ (ProxyError::ResponseTooLarge
                    | ProxyError::Timeout(_)
                    | ProxyError::PrivateTarget),
                ) => {
                    return Err(error);
                }
                Err(error) => {
                    if attempt + 1 >= ATTEMPTS {
                        return Err(error);
                    }
                    trace_event!(
                        "retrying interrupted resource-pack body attempt={} error={error}",
                        attempt + 1
                    );
                    let delay = Duration::from_millis(250 << attempt)
                        .min(deadline.saturating_duration_since(Instant::now()));
                    tokio::time::sleep(delay).await;
                    last = Some(error);
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            ProxyError::Fetch("Resource-pack body download exhausted all retries".into())
        }))
    }

    async fn attempt(
        &self,
        upstream: &Upstream,
        target: &Url,
        request: &Outgoing,
    ) -> Result<(TempFile, u64, Meta), ProxyError> {
        let settings = &self.inner.settings;
        let response = tokio::time::timeout(
            Duration::from_millis(settings.headers_timeout_ms),
            upstream.fetch(target.clone(), request.clone(), Kind::ResourcePack),
        )
        .await
        .map_err(|_| ProxyError::Timeout("resource-pack headers timeout"))??;
        let declared = declared_length(response.headers());
        if declared.is_some_and(|length| length > MAXIMUM_BYTES) {
            return Err(ProxyError::ResponseTooLarge);
        }
        let meta = meta_of(&response);
        let (temporary, mut file) = TempFile::create()
            .await
            .map_err(|error| ProxyError::Fetch(error.to_string()))?;
        let idle = Duration::from_millis(settings.body_idle_timeout_ms);
        let mut body = response.bytes_stream();
        let mut length = 0u64;
        loop {
            let next = tokio::time::timeout(idle, body.next())
                .await
                .map_err(|_| ProxyError::Timeout("resource-pack body idle timeout"))?;
            match next {
                None => break,
                Some(Err(_)) => return Err(ProxyError::Fetch("terminated".into())),
                Some(Ok(chunk)) => {
                    length += chunk.len() as u64;
                    if length > MAXIMUM_BYTES {
                        return Err(ProxyError::ResponseTooLarge);
                    }
                    file.write_all(&chunk)
                        .await
                        .map_err(|error| ProxyError::Fetch(error.to_string()))?;
                }
            }
        }
        if let Some(expected) = declared
            && expected != length
        {
            return Err(ProxyError::Truncated {
                expected,
                received: length,
            });
        }
        file.flush()
            .await
            .map_err(|error| ProxyError::Fetch(error.to_string()))?;
        Ok((temporary, length, meta))
    }
}

/// Wraps an I/O error for a body channel.
pub fn body_error(message: &str) -> io::Error {
    io::Error::other(message.to_string())
}
