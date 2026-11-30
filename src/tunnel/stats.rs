//! Process-wide tunnel telemetry.

use crate::metrics::{Counter, Gauge, Maximum};
use crate::minecraft::{Profile, versions};

const PROFILES: usize = versions::ALL.len();

/// Per-profile keepalive and selection counters, indexed like `versions::ALL`.
#[derive(Debug)]
pub struct ProfileCounters {
    pub selected: [Counter; PROFILES],
    pub configuration: [Counter; PROFILES],
    pub play: [Counter; PROFILES],
}

/// Every runtime counter the manifest reports.
#[derive(Debug)]
pub struct Stats {
    pub active_leases: Gauge,
    pub transports: Gauge,
    pub stall_timers: Gauge,
    pub synthetic_tick_writes: Counter,
    pub synthetic_tick_backpressure_events: Counter,
    pub synthetic_tick_max_writable_length: Maximum,
    pub pending_synthetic_ticks: Gauge,
    pub max_pending_synthetic_ticks: Maximum,
    pub proxied_keepalives: Counter,
    pub profiles: ProfileCounters,
    pub keepalive_last_at: Counter,
    pub keepalive_max_gap_millis: Maximum,
    pub keepalive_write_backpressure: Counter,
    pub keepalive_write_errors: Counter,
    pub opaque_transitions: Counter,
    pub encryption_opaque_transitions: Counter,
    pub server_enqueued_frames: Counter,
    pub server_enqueued_bytes: Counter,
    pub server_websocket_messages: Counter,
    pub server_batch_messages: Counter,
    pub server_batch_packets: Counter,
    pub server_batch_bytes: Counter,
    pub server_send_errors: Counter,
    pub server_send_errors_after_close: Counter,
    pub server_cleanup_bytes: Counter,
    pub server_data_callbacks: Counter,
    pub server_appended_chunks: Counter,
    pub server_coalesced_frames: Counter,
    pub server_coalesced_bytes: Counter,
    pub server_pauses: Counter,
    pub server_resumes: Counter,
    pub server_max_buffered_amount: Maximum,
    pub server_buffered_bytes: Gauge,
    pub server_max_buffered_bytes: Maximum,
    pub server_max_drain_frames: Maximum,
    pub server_max_drain_bytes: Maximum,
    /// Microseconds; reported as fractional milliseconds.
    pub server_max_drain_micros: Maximum,
    pub client_appended_chunks: Counter,
    pub client_coalesced_frames: Counter,
    pub client_coalesced_bytes: Counter,
    pub client_max_drain_frames: Maximum,
    pub client_max_drain_bytes: Maximum,
    pub client_max_drain_micros: Maximum,
    pub client_buffered_bytes: Gauge,
    pub client_max_buffered_bytes: Maximum,
}

impl Stats {
    const fn new() -> Self {
        Self {
            active_leases: Gauge::new(),
            transports: Gauge::new(),
            stall_timers: Gauge::new(),
            synthetic_tick_writes: Counter::new(),
            synthetic_tick_backpressure_events: Counter::new(),
            synthetic_tick_max_writable_length: Maximum::new(),
            pending_synthetic_ticks: Gauge::new(),
            max_pending_synthetic_ticks: Maximum::new(),
            proxied_keepalives: Counter::new(),
            profiles: ProfileCounters {
                selected: [const { Counter::new() }; PROFILES],
                configuration: [const { Counter::new() }; PROFILES],
                play: [const { Counter::new() }; PROFILES],
            },
            keepalive_last_at: Counter::new(),
            keepalive_max_gap_millis: Maximum::new(),
            keepalive_write_backpressure: Counter::new(),
            keepalive_write_errors: Counter::new(),
            opaque_transitions: Counter::new(),
            encryption_opaque_transitions: Counter::new(),
            server_enqueued_frames: Counter::new(),
            server_enqueued_bytes: Counter::new(),
            server_websocket_messages: Counter::new(),
            server_batch_messages: Counter::new(),
            server_batch_packets: Counter::new(),
            server_batch_bytes: Counter::new(),
            server_send_errors: Counter::new(),
            server_send_errors_after_close: Counter::new(),
            server_cleanup_bytes: Counter::new(),
            server_data_callbacks: Counter::new(),
            server_appended_chunks: Counter::new(),
            server_coalesced_frames: Counter::new(),
            server_coalesced_bytes: Counter::new(),
            server_pauses: Counter::new(),
            server_resumes: Counter::new(),
            server_max_buffered_amount: Maximum::new(),
            server_buffered_bytes: Gauge::new(),
            server_max_buffered_bytes: Maximum::new(),
            server_max_drain_frames: Maximum::new(),
            server_max_drain_bytes: Maximum::new(),
            server_max_drain_micros: Maximum::new(),
            client_appended_chunks: Counter::new(),
            client_coalesced_frames: Counter::new(),
            client_coalesced_bytes: Counter::new(),
            client_max_drain_frames: Maximum::new(),
            client_max_drain_bytes: Maximum::new(),
            client_max_drain_micros: Maximum::new(),
            client_buffered_bytes: Gauge::new(),
            client_max_buffered_bytes: Maximum::new(),
        }
    }

    pub fn profile_index(profile: &Profile) -> usize {
        versions::ALL
            .iter()
            .position(|candidate| candidate.protocol_version == profile.protocol_version)
            .expect("profiles come from versions::ALL")
    }

    /// `recordProxiedKeepAlive`.
    pub fn record_keepalive(&self, profile: &Profile, play: bool) {
        let now = epoch_millis();
        let last = self.keepalive_last_at.get();
        if last > 0 {
            self.keepalive_max_gap_millis
                .observe(now.saturating_sub(last));
        }
        self.keepalive_last_at.set(now);
        self.proxied_keepalives.inc();
        let index = Self::profile_index(profile);
        if play {
            &self.profiles.play[index]
        } else {
            &self.profiles.configuration[index]
        }
        .inc();
    }
}

/// The process-wide tunnel statistics.
pub static STATS: Stats = Stats::new();

/// `Date.now()`.
pub fn epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}
