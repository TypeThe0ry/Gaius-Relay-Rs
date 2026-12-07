//! `/health`, `/relay-node/v1`, `/relay-node/v1.runtime`.

use serde_json::{Map, Value, json};

use super::Context;
use super::http::{self, Body, cors, header, query_param, text, text_owned};
use crate::minecraft::versions;
use crate::policy::{is_host_allowed, is_origin_allowed, is_port_allowed, token_matches};
use crate::tunnel::{STATS, parse_connect_value, timeline};

/// `relayCapabilities` (`main.js:78-96`).
pub fn capabilities(proxy_keepalives: bool) -> Vec<&'static str> {
    let mut list = vec![
        "tcp-tunnel",
        "ephemeral-tunnel-lease",
        "target-affinity",
        "srv-resolution",
        "flow-control",
    ];
    if proxy_keepalives {
        list.extend([
            "keepalive-proxy",
            "keepalive-proxy-v2-profiled",
            "configuration-reentry",
        ]);
    }
    list.extend([
        "resource-pack-proxy",
        "resource-pack-cache",
        "public-target-guard",
        "target-attestation",
        "runtime-telemetry",
    ]);
    list
}

pub fn handle(
    request: &hyper::Request<hyper::body::Incoming>,
    context: &Context,
) -> hyper::Response<Body> {
    context.proxy.resource_packs.prune();
    let policy = &context.config.policy;
    let origin = header(request.headers(), "origin");
    if origin.is_some() && !is_origin_allowed(origin.as_deref(), &policy.allowed_origins) {
        return text(403, &[], "Origin is not allowed");
    }
    let method = request.method().as_str();
    if method == "OPTIONS" {
        let mut headers = cors(origin.as_deref());
        headers.push(("access-control-max-age", "600".into()));
        return http::response(204, &headers, http::empty());
    }
    if method != "GET" && method != "HEAD" {
        return http::response(
            405,
            &[("allow", "GET, HEAD, OPTIONS".into())],
            http::empty(),
        );
    }
    let query = request.uri().query();
    let host = query_param(query, "host");
    let port_text = query_param(query, "port");
    let mut target = None;
    if host.is_some() || port_text.is_some() {
        let (Some(host), Some(port_text)) = (host, port_text) else {
            return text(400, &[], "Target host and port must be supplied together");
        };
        let supplied = header(request.headers(), "authorization")
            .and_then(|value| value.strip_prefix("Bearer ").map(str::to_string));
        if !token_matches(supplied.as_deref(), policy.access_token.as_deref()) {
            return text(403, &[], "Invalid relay token");
        }
        let port = super::js_number(&port_text);
        let port = if port.is_finite() {
            json!(port)
        } else {
            Value::Null
        };
        let parsed =
            match parse_connect_value(&json!({"type": "connect", "host": host, "port": port})) {
                Ok(parsed) => parsed,
                Err(message) => return text_owned(400, &[], message.to_string()),
            };
        if !is_host_allowed(&parsed.host, &policy.allowed_hosts) {
            return text(403, &[], "Destination is not allowed");
        }
        if !is_port_allowed(parsed.port, policy.allowed_ports.as_deref()) {
            return text(403, &[], "Destination port is not allowed");
        }
        target = Some(context.tunnels.routes.snapshot(&parsed.host, parsed.port));
    }
    let body = body(
        context,
        target.map(|snapshot| serde_json::to_value(snapshot).expect("snapshot")),
    );
    let mut headers = vec![
        ("cache-control", "no-store".to_string()),
        (
            "content-type",
            "application/json; charset=utf-8".to_string(),
        ),
    ];
    headers.extend(cors(origin.as_deref()));
    http::response(200, &headers, http::full(body.to_string()))
}

/// The manifest body (`main.js:3855-3893`).
pub fn body(context: &Context, target: Option<Value>) -> Value {
    let config = &context.config;
    let active = STATS.active_leases.get();
    let maximum = config.listener.maximum_connections;
    let (entries, bytes) = context.proxy.resource_packs.sizes();
    let mut out = Map::new();
    out.insert("ok".into(), json!(true));
    out.insert("kind".into(), json!("gaius-relay-node"));
    out.insert("protocolVersion".into(), json!(1));
    out.insert("name".into(), json!(config.listener.name));
    out.insert("tunnelPath".into(), json!("/tunnel"));
    out.insert(
        "tunnelLease".into(),
        json!({"scope": "websocket", "protocolStreamsShared": false, "releasedOn": "websocket-close"}),
    );
    out.insert("activeConnections".into(), json!(active));
    out.insert("maximumConnections".into(), json!(maximum));
    out.insert(
        "availableConnections".into(),
        json!(maximum.saturating_sub(active)),
    );
    out.insert("transportConnections".into(), json!(STATS.transports.get()));
    out.insert(
        "maximumFrameBytes".into(),
        json!(config.tunnel.maximum_frame_bytes),
    );
    out.insert(
        "targetConnectTimeoutMs".into(),
        json!(config.target.connect_timeout_ms),
    );
    out.insert(
        "requiresToken".into(),
        json!(config.policy.access_token.is_some()),
    );
    out.insert(
        "allowsPrivateTargets".into(),
        json!(config.policy.allow_private_targets),
    );
    out.insert(
        "targetAffinityMs".into(),
        json!(config.target.target_affinity_ms),
    );
    out.insert(
        "resourcePackCache".into(),
        json!({
            "entries": entries,
            "bytes": bytes,
            "maximumBytes": config.resource_pack.cache_bytes,
            "ttlMs": config.resource_pack.cache_ms,
        }),
    );
    out.insert("runtime".into(), runtime(context));
    if let Some(target) = target {
        out.insert("target".into(), target);
    }
    out.insert(
        "registration".into(),
        json!({
            "configured": false,
            "registered": false,
            "attempts": 0,
            "successes": 0,
            "failures": 0,
            "lastSuccessAt": 0,
            "lastError": null,
        }),
    );
    out.insert(
        "capabilities".into(),
        json!(capabilities(config.tunnel.proxy_keepalives)),
    );
    Value::Object(out)
}

fn profile_fields(out: &mut Map<String, Value>, kinds: &[&str]) {
    for (index, profile) in versions::ALL.iter().enumerate() {
        for kind in kinds {
            let (key, value) = match *kind {
                "selected" => (
                    format!("profilesSelected{}", profile.protocol_version),
                    STATS.profiles.selected[index].get(),
                ),
                "configuration" => (
                    format!("proxiedKeepAlives{}Configuration", profile.protocol_version),
                    STATS.profiles.configuration[index].get(),
                ),
                _ => (
                    format!("proxiedKeepAlives{}Play", profile.protocol_version),
                    STATS.profiles.play[index].get(),
                ),
            };
            out.insert(key, json!(value));
        }
    }
}

fn millis(micros: u64) -> f64 {
    micros as f64 / 1000.0
}

/// `relayRuntimeSnapshot()` with every key in reference order.
fn runtime(context: &Context) -> Value {
    let s = &STATS;
    let config = &context.config;
    let enabled = config.tunnel.proxy_keepalives;
    let (dns_entries, dns_hits, dns_misses, dns_joins) = context.tunnels.resolver.stats();
    let resources = super::run::resources();
    let mut keepalive = Map::new();
    keepalive.insert("schemaVersion".into(), json!(2));
    keepalive.insert("enabled".into(), json!(enabled));
    profile_fields(&mut keepalive, &["selected"]);
    keepalive.insert(
        "proxiedKeepAlives".into(),
        json!(s.proxied_keepalives.get()),
    );
    profile_fields(&mut keepalive, &["configuration", "play"]);
    for (key, value) in [
        ("lastAt", s.keepalive_last_at.get()),
        ("maxGapMillis", s.keepalive_max_gap_millis.get()),
        ("writeBackpressure", s.keepalive_write_backpressure.get()),
        ("writeErrors", s.keepalive_write_errors.get()),
        ("opaqueTransitions", s.opaque_transitions.get()),
        (
            "encryptionOpaqueTransitions",
            s.encryption_opaque_transitions.get(),
        ),
    ] {
        keepalive.insert(key.into(), json!(value));
    }
    let rosters = &context.tunnels.rosters;
    let (roster_routes, roster_members) = rosters.sizes();
    let skins = json!({
        "enabled": config.tunnel.relay_skin_sharing,
        "loginIdentities": rosters.telemetry.login_identities.get(),
        "statusTunnels": rosters.telemetry.status_tunnels.get(),
        "published": rosters.telemetry.published.get(),
        "cleared": rosters.telemetry.cleared.get(),
        "rosterMessages": rosters.telemetry.roster_messages.get(),
        "delivered": rosters.telemetry.delivered.get(),
        "sendErrors": rosters.telemetry.send_errors.get(),
        "rejected": Value::Object(rosters.telemetry.rejected()),
        "rosterRoutes": roster_routes,
        "rosterMembers": roster_members,
    });
    let frames = s.server_enqueued_frames.get();
    let bytes = s.server_enqueued_bytes.get();
    let backpressure = json!({
        "enqueuedFrames": frames,
        "enqueuedBytes": bytes,
        "webSocketMessages": s.server_websocket_messages.get(),
        "webSocketBatchMessages": s.server_batch_messages.get(),
        "webSocketBatchPackets": s.server_batch_packets.get(),
        "webSocketBatchBytes": s.server_batch_bytes.get(),
        "sendErrors": s.server_send_errors.get(),
        "sendErrorsAfterClose": s.server_send_errors_after_close.get(),
        "cleanupBytes": s.server_cleanup_bytes.get(),
        "bufferedUnderflows": 0,
        "bufferedUnderflowBytes": 0,
        "drainHandleUnderflows": 0,
        "dataCallbacks": s.server_data_callbacks.get(),
        "scheduledDrains": 0,
        "drainCompletions": 0,
        "dataCallbacksAtPause": 0,
        "dataCallbacksAtDrainStart": 0,
        "dataCallbacksAtDrainCompletion": 0,
        "appendedChunks": s.server_appended_chunks.get(),
        "coalescedFrames": s.server_coalesced_frames.get(),
        "coalescedBytes": s.server_coalesced_bytes.get(),
        "retainedCompleteFrames": 0,
        "maxRetainedCompleteFrames": 0,
        "pauses": s.server_pauses.get(),
        "resumes": s.server_resumes.get(),
        "framesAfterPause": 0,
        "maxBufferedAmount": s.server_max_buffered_amount.get(),
        "bufferedFrameBytes": s.server_buffered_bytes.get(),
        "maxBufferedFrameBytes": s.server_max_buffered_bytes.get(),
        "drainBudgetYields": 0,
        "maxDrainFrames": s.server_max_drain_frames.get(),
        "maxDrainBytes": s.server_max_drain_bytes.get(),
        "maxDrainDurationMillis": millis(s.server_max_drain_micros.get()),
        "sendFrames": frames,
        "sendBytes": bytes,
    });
    let mut out = Map::new();
    let mut put = |key: &str, value: Value| {
        out.insert(key.to_string(), value);
    };
    put(
        "uptimeMillis",
        json!(context.started.elapsed().as_millis() as u64),
    );
    put("activeClientStallTimers", json!(s.stall_timers.get()));
    put(
        "activeLocalTunnelSessions",
        json!(context.tunnels.lan.len()),
    );
    put("activeTunnelLeases", json!(s.active_leases.get()));
    put("activeTransportWebSockets", json!(s.transports.get()));
    put(
        "syntheticPlayTickWrites",
        json!(s.synthetic_tick_writes.get()),
    );
    put(
        "syntheticPlayTickBackpressureEvents",
        json!(s.synthetic_tick_backpressure_events.get()),
    );
    put(
        "syntheticPlayTickMaxWritableLength",
        json!(s.synthetic_tick_max_writable_length.get()),
    );
    put(
        "pendingSyntheticPlayTicks",
        json!(s.pending_synthetic_ticks.get()),
    );
    put(
        "maxPendingSyntheticPlayTicks",
        json!(s.max_pending_synthetic_ticks.get()),
    );
    put("activeServerFrameDrainHandles", json!(0));
    put("activeServerFrameDrainTimers", json!(0));
    put("keepAliveProxy", Value::Object(keepalive));
    put("relaySkinSharing", skins);
    put("keepAliveProxyEnabled", json!(enabled));
    let mut selected = Map::new();
    profile_fields(&mut selected, &["selected"]);
    for (key, value) in selected {
        put(&key, value);
    }
    put("proxiedKeepAlives", json!(s.proxied_keepalives.get()));
    let mut per_profile = Map::new();
    profile_fields(&mut per_profile, &["configuration", "play"]);
    for (key, value) in per_profile {
        put(&key, value);
    }
    put("proxiedKeepAliveLastAt", json!(s.keepalive_last_at.get()));
    put(
        "proxiedKeepAliveMaxGapMillis",
        json!(s.keepalive_max_gap_millis.get()),
    );
    put(
        "keepAliveProxyWriteBackpressure",
        json!(s.keepalive_write_backpressure.get()),
    );
    put(
        "keepAliveProxyWriteErrors",
        json!(s.keepalive_write_errors.get()),
    );
    put(
        "keepAliveProxyOpaqueTransitions",
        json!(s.opaque_transitions.get()),
    );
    put(
        "keepAliveProxyEncryptionOpaqueTransitions",
        json!(s.encryption_opaque_transitions.get()),
    );
    put("serverFrameBackpressure", backpressure);
    put("serverFrameTimeline", timeline::snapshot());
    for (key, value) in [
        ("serverFramesSent", frames),
        ("serverFrameBytesSent", bytes),
        ("serverFrameEnqueuedFrames", frames),
        ("serverFrameEnqueuedBytes", bytes),
        ("serverFrameSendErrors", s.server_send_errors.get()),
        (
            "serverFrameSendErrorsAfterClose",
            s.server_send_errors_after_close.get(),
        ),
        ("serverFrameCleanupBytes", s.server_cleanup_bytes.get()),
        ("serverFrameBufferedUnderflows", 0),
        ("serverFrameBufferedUnderflowBytes", 0),
        ("activeServerFrameDrainHandleUnderflows", 0),
        ("serverFrameDataCallbacks", s.server_data_callbacks.get()),
        ("serverFrameScheduledDrains", 0),
        ("serverFrameDrainCompletions", 0),
        ("serverFrameDataCallbacksAtPause", 0),
        ("serverFrameDataCallbacksAtDrainStart", 0),
        ("serverFrameDataCallbacksAtDrainCompletion", 0),
        ("serverFrameAppendedChunks", s.server_appended_chunks.get()),
        (
            "serverFrameCoalescedFrames",
            s.server_coalesced_frames.get(),
        ),
        ("serverFrameCoalescedBytes", s.server_coalesced_bytes.get()),
        ("clientFrameAppendedChunks", s.client_appended_chunks.get()),
        (
            "clientFrameCoalescedFrames",
            s.client_coalesced_frames.get(),
        ),
        ("clientFrameCoalescedBytes", s.client_coalesced_bytes.get()),
        ("clientFrameDrainBudgetYields", 0),
        ("clientFrameDrainCompletions", 0),
        ("clientFrameMaxDrainFrames", s.client_max_drain_frames.get()),
        ("clientFrameMaxDrainBytes", s.client_max_drain_bytes.get()),
    ] {
        put(key, json!(value));
    }
    put(
        "clientFrameMaxDrainDurationMillis",
        json!(millis(s.client_max_drain_micros.get())),
    );
    put(
        "clientFrameBufferedBytes",
        json!(s.client_buffered_bytes.get()),
    );
    put(
        "clientFrameMaxBufferedBytes",
        json!(s.client_max_buffered_bytes.get()),
    );
    put("clientFrameReadyQueueDepth", json!(0));
    put("clientFrameReadyQueueMaxDepth", json!(0));
    put("clientFrameSchedulerScheduled", json!(false));
    put("clientFrameSchedulerRunning", json!(false));
    put("clientFrameSchedulerTurns", json!(0));
    put("clientFrameSchedulerEnqueues", json!(0));
    put("clientFrameParserHighWaterEvents", json!(0));
    put("clientFrameParserHighWaterBytes", json!(0));
    put("clientFrameStalePhaseBypasses", json!(0));
    put("clientFrameMaxStalePhaseLagMs", json!(0));
    put("clientFrameMaxLagMs", json!(0));
    put("publicDnsCacheEntries", json!(dns_entries));
    put("publicDnsCacheHits", json!(dns_hits));
    put("publicDnsCacheMisses", json!(dns_misses));
    put("publicDnsCacheInflightJoins", json!(dns_joins));
    put("serverFrameBufferedCompleteFrames", json!(0));
    put("serverFrameMaxBufferedCompleteFrames", json!(0));
    put("serverFramePauses", json!(s.server_pauses.get()));
    put("serverFrameResumes", json!(s.server_resumes.get()));
    put("serverFramesAfterPause", json!(0));
    put(
        "serverFrameMaxBufferedAmount",
        json!(s.server_max_buffered_amount.get()),
    );
    put(
        "serverFrameBufferedBytes",
        json!(s.server_buffered_bytes.get()),
    );
    put(
        "serverFrameMaxBufferedBytes",
        json!(s.server_max_buffered_bytes.get()),
    );
    put("serverFrameDrainBudgetYields", json!(0));
    put(
        "serverFrameMaxDrainFrames",
        json!(s.server_max_drain_frames.get()),
    );
    put(
        "serverFrameMaxDrainBytes",
        json!(s.server_max_drain_bytes.get()),
    );
    put(
        "serverFrameMaxDrainDurationMillis",
        json!(millis(s.server_max_drain_micros.get())),
    );
    put("rssBytes", json!(resources.rss_bytes));
    put("heapUsedBytes", json!(resources.heap_used_bytes));
    put("externalBytes", json!(0));
    put("cpuUserMicros", json!(resources.cpu_user_micros));
    put("cpuSystemMicros", json!(resources.cpu_system_micros));
    put(
        "implementation",
        json!(concat!("relay-node-rs/", env!("CARGO_PKG_VERSION"))),
    );
    Value::Object(out)
}
