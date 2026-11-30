//! The opt-in server-frame timeline (`GAIUS_RELAY_FRAME_TIMELINE=1`,
//! `main.js:198-348`). Metadata only: no payload bytes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde::Serialize;
use serde_json::{Map, Value, json};

pub const SCHEMA: &str = "gaius.relay.server-frame-timeline.v1";
pub const PER_TUNNEL_LIMIT: u64 = 64;
pub const GLOBAL_LIMIT: usize = 256;

static ENABLED: AtomicBool = AtomicBool::new(false);
static NEXT_TUNNEL: AtomicU64 = AtomicU64::new(0);
static PER_TUNNEL_DROPPED: AtomicU64 = AtomicU64::new(0);
static GLOBAL: Mutex<Ring> = Mutex::new(Ring {
    records: VecDeque::new(),
    dropped: 0,
    next_id: 0,
});
static START: OnceLock<Instant> = OnceLock::new();

#[derive(Debug)]
struct Ring {
    records: VecDeque<(u64, Record)>,
    dropped: u64,
    next_id: u64,
}

/// `{monoMillis, epochMillis}`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stamp {
    mono_millis: f64,
    epoch_millis: u64,
}

impl Stamp {
    pub fn now() -> Self {
        let start = START.get_or_init(Instant::now);
        Self {
            mono_millis: start.elapsed().as_secs_f64() * 1000.0,
            epoch_millis: super::stats::epoch_millis(),
        }
    }
}

/// One schema-v1 record.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    schema_version: u8,
    tunnel_sequence: u64,
    frame_sequence: u64,
    tcp_data_sequence: u64,
    tcp_data_bytes: u64,
    drain_sequence: u64,
    source_kind: &'static str,
    bytes: u64,
    packet_count: u64,
    phase: &'static str,
    tcp_data_at: Option<Stamp>,
    frame_ready_at: Stamp,
    forward_attempt_at: Stamp,
    send_accepted_at: Option<Stamp>,
    send_callback_at: Option<Stamp>,
    buffered_amount_before: Option<u64>,
    buffered_amount_after: Option<u64>,
    paused_before: bool,
    paused_after: bool,
    send_error_after_close: bool,
    result: &'static str,
}

pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
    START.get_or_init(Instant::now);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Per-tunnel timeline state.
#[derive(Debug)]
pub struct Tunnel {
    sequence: u64,
    frames: u64,
    tcp_data: u64,
    tcp_bytes: u64,
    tcp_at: Option<Stamp>,
    /// Records whose WebSocket write has not completed.
    pending: VecDeque<u64>,
}

impl Tunnel {
    /// `None` when the timeline is disabled.
    pub fn new() -> Option<Self> {
        enabled().then(|| Self {
            sequence: NEXT_TUNNEL.fetch_add(1, Ordering::Relaxed) + 1,
            frames: 0,
            tcp_data: 0,
            tcp_bytes: 0,
            tcp_at: None,
            pending: VecDeque::new(),
        })
    }

    /// Stamps one TCP read.
    pub fn tcp_data(&mut self, bytes: usize) {
        self.tcp_data += 1;
        self.tcp_bytes = bytes as u64;
        self.tcp_at = Some(Stamp::now());
    }

    /// Records one browser-bound message.
    pub fn record(
        &mut self,
        source_kind: &'static str,
        bytes: usize,
        phase: &'static str,
        buffered_before: usize,
        buffered_after: usize,
        paused: bool,
    ) {
        self.frames += 1;
        if self.frames > PER_TUNNEL_LIMIT {
            PER_TUNNEL_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        let now = Stamp::now();
        let direct = source_kind == "opaque-direct";
        let record = Record {
            schema_version: 1,
            tunnel_sequence: self.sequence,
            frame_sequence: self.frames,
            tcp_data_sequence: self.tcp_data,
            tcp_data_bytes: self.tcp_bytes,
            drain_sequence: if direct { 0 } else { self.tcp_data },
            source_kind,
            bytes: bytes as u64,
            packet_count: 1,
            phase,
            tcp_data_at: self.tcp_at,
            frame_ready_at: now,
            forward_attempt_at: now,
            send_accepted_at: Some(now),
            send_callback_at: None,
            buffered_amount_before: Some(buffered_before as u64),
            buffered_amount_after: Some(buffered_after as u64),
            paused_before: paused,
            paused_after: paused,
            send_error_after_close: false,
            result: "enqueued",
        };
        let mut ring = GLOBAL.lock().expect("timeline lock");
        ring.next_id += 1;
        let id = ring.next_id;
        if ring.records.len() >= GLOBAL_LIMIT {
            ring.records.pop_front();
            ring.dropped += 1;
        }
        ring.records.push_back((id, record));
        self.pending.push_back(id);
    }

    /// Every pending record's WebSocket write completed (or failed).
    pub fn flushed(&mut self, failed: bool) {
        if self.pending.is_empty() {
            return;
        }
        let now = Stamp::now();
        let mut ring = GLOBAL.lock().expect("timeline lock");
        for id in self.pending.drain(..) {
            if let Some((_, record)) = ring
                .records
                .iter_mut()
                .rev()
                .find(|(candidate, _)| *candidate == id)
            {
                record.send_callback_at = Some(now);
                if failed {
                    record.result = "error";
                }
            }
        }
    }
}

/// `serverFrameTimeline` for the manifest.
pub fn snapshot() -> Value {
    let mut value = Map::new();
    value.insert("schemaVersion".into(), json!(SCHEMA));
    value.insert("enabled".into(), json!(enabled()));
    value.insert("perTunnelLimit".into(), json!(PER_TUNNEL_LIMIT));
    value.insert("globalLimit".into(), json!(GLOBAL_LIMIT));
    if !enabled() {
        return Value::Object(value);
    }
    let ring = GLOBAL.lock().expect("timeline lock");
    let per_tunnel = PER_TUNNEL_DROPPED.load(Ordering::Relaxed);
    value.insert("sampleCount".into(), json!(ring.records.len()));
    value.insert("dropped".into(), json!(ring.dropped + per_tunnel));
    value.insert("globalDropped".into(), json!(ring.dropped));
    value.insert("perTunnelDropped".into(), json!(per_tunnel));
    let samples: Vec<Value> = ring
        .records
        .iter()
        .map(|(_, record)| serde_json::to_value(record).expect("record"))
        .collect();
    value.insert("samples".into(), Value::Array(samples));
    Value::Object(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_rings_and_metadata_only_when_disabled() {
        set_enabled(false);
        let disabled = snapshot();
        assert_eq!(disabled.as_object().unwrap().len(), 4);
        assert!(Tunnel::new().is_none());
        set_enabled(true);
        let mut tunnel = Tunnel::new().unwrap();
        for _ in 0..70 {
            tunnel.tcp_data(128);
            tunnel.record("parsed-frame", 128, "play", 0, 128, false);
        }
        tunnel.flushed(false);
        let enabled = snapshot();
        assert!(enabled["samples"].as_array().unwrap().len() <= GLOBAL_LIMIT);
        assert!(enabled["perTunnelDropped"].as_u64().unwrap() >= 6);
        let sample = &enabled["samples"][0];
        assert_eq!(sample["schemaVersion"], 1);
        assert!(sample["sendCallbackAt"]["monoMillis"].is_number());
        for _ in 0..300 {
            tunnel.record("opaque-direct", 1, "login", 0, 1, false);
        }
        let full = snapshot();
        assert_eq!(full["samples"].as_array().unwrap().len(), GLOBAL_LIMIT);
        set_enabled(false);
    }
}
