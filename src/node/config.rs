//! Environment parsing (`config.js:loadConfig`).

use serde_json::{Map, Value, json};

use super::proxy::resource_pack;
use crate::policy::{self, PortEntry, js_trim};
use crate::{target, tunnel};

/// The registry refusal.
pub const REGISTRY_REFUSAL: &str =
    "GAIUS_RELAY_REGISTRY_URL is not supported by the Rust relay; unset it or run the Node relay";

/// Listener settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub host: String,
    pub port: u16,
    pub maximum_connections: u64,
    pub name: String,
}

/// Every setting the relay reads, split by owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listener: Listener,
    pub policy: policy::Settings,
    pub target: target::Settings,
    pub tunnel: tunnel::Settings,
    pub resource_pack: resource_pack::Settings,
    pub trace_tunnel: bool,
    pub frame_timeline: bool,
}

/// ECMAScript `Number(string)`; `NaN` for anything it rejects.
pub fn js_number(raw: &str) -> f64 {
    let text = js_trim(raw);
    if text.is_empty() {
        return 0.0;
    }
    match text {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let radix = |prefix: &[&str], radix: u32| {
        prefix
            .iter()
            .find_map(|p| text.strip_prefix(p))
            .map(|digits| {
                if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                    return f64::NAN;
                }
                digits.chars().fold(0.0, |value, c| {
                    value * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0))
                })
            })
    };
    if let Some(value) = radix(&["0x", "0X"], 16)
        .or_else(|| radix(&["0o", "0O"], 8))
        .or_else(|| radix(&["0b", "0B"], 2))
    {
        return value;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        index += 1;
    }
    let integer_start = index;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let mut digits = index - integer_start;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        digits += index - fraction_start;
    }
    if digits == 0 {
        return f64::NAN;
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        let exponent_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == exponent_start {
            return f64::NAN;
        }
    }
    if index != bytes.len() {
        return f64::NAN;
    }
    text.parse().unwrap_or(f64::NAN)
}

struct Env<'a> {
    get: &'a dyn Fn(&str) -> Option<String>,
}

impl Env<'_> {
    fn var(&self, name: &str) -> Option<String> {
        (self.get)(name)
    }

    fn integer(
        &self,
        name: &str,
        fallback: u64,
        minimum: u64,
        maximum: u64,
    ) -> Result<u64, String> {
        let Some(raw) = self.var(name) else {
            return Ok(fallback);
        };
        let parsed = js_number(&raw);
        if !parsed.is_finite()
            || parsed.fract() != 0.0
            || parsed < minimum as f64
            || parsed > maximum as f64
        {
            return Err(format!(
                "{name} must be an integer between {minimum} and {maximum}"
            ));
        }
        Ok(parsed as u64)
    }

    fn list(&self, name: &str, fallback: &[&str]) -> Vec<String> {
        match self.var(name) {
            None => fallback.iter().map(|item| (*item).to_string()).collect(),
            Some(raw) => split_list(&raw),
        }
    }

    fn ports(&self, name: &str) -> Result<Option<Vec<PortEntry>>, String> {
        let Some(raw) = self.var(name) else {
            return Ok(None);
        };
        let entries = split_list(&raw);
        if entries.is_empty() {
            return Err(format!("{name} must list ports, ranges (low-high) or *"));
        }
        entries
            .iter()
            .map(|entry| {
                if entry == "*" {
                    return Ok(PortEntry::Any);
                }
                let range = parse_port_range(entry);
                match range {
                    Some((min, max)) if min >= 1 && max <= 65535 && min <= max => {
                        Ok(PortEntry::Range { min: min as u16, max: max as u16 })
                    }
                    _ => Err(format!(
                        "{name} entry \"{entry}\" must be a port, a range low-high within 1-65535, or *"
                    )),
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|item| js_trim(item).to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// `^(\d{1,5})(?:-(\d{1,5}))?$`.
fn parse_port_range(entry: &str) -> Option<(u32, u32)> {
    let digits = |text: &str| {
        ((1..=5).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse::<u32>().ok())?
    };
    match entry.split_once('-') {
        None => digits(entry).map(|port| (port, port)),
        Some((low, high)) => Some((digits(low)?, digits(high)?)),
    }
}

const DEFAULT_ORIGINS: &[&str] = &[
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8780",
    "http://127.0.0.1:8780",
    "http://localhost:8781",
    "http://127.0.0.1:8781",
];

/// Parses the environment through `get`, in `loadConfig()` evaluation order.
pub fn load(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, String> {
    let env = Env { get };
    let access_token = env.var("GAIUS_BRIDGE_TOKEN");
    let proxy_keepalives = env.var("GAIUS_PROXY_KEEPALIVES").as_deref() != Some("0");
    let allowed_hosts = env.list("GAIUS_ALLOWED_HOSTS", &["*"]);
    let allowed_ports = env.ports("GAIUS_ALLOWED_PORTS")?;
    let listen_host = env
        .var("GAIUS_BRIDGE_HOST")
        .unwrap_or_else(|| "127.0.0.1".into());
    let private_setting = env.var("GAIUS_ALLOW_PRIVATE_TARGETS");
    let loopback = matches!(listen_host.as_str(), "127.0.0.1" | "::1" | "localhost");
    let listen_port = env.integer("GAIUS_BRIDGE_PORT", 8080, 1, 65535)?;
    let allowed_origins = env.list("GAIUS_ALLOWED_ORIGINS", DEFAULT_ORIGINS);
    let allow_private_targets =
        private_setting.as_deref() == Some("1") || (private_setting.is_none() && loopback);
    let allowed_resource_pack_hosts = match env.var("GAIUS_ALLOWED_RESOURCE_PACK_HOSTS") {
        None => allowed_hosts.clone(),
        Some(raw) => split_list(&raw),
    };
    let allowed_resource_pack_ports = env
        .ports("GAIUS_ALLOWED_RESOURCE_PACK_PORTS")?
        .or_else(|| allowed_ports.clone());
    let connect_timeout_ms = env.integer("GAIUS_CONNECT_TIMEOUT_MS", 10_000, 100, 60_000)?;
    let dns_retry_attempts = env.integer("GAIUS_DNS_RETRY_ATTEMPTS", 2, 0, 3)?;
    let dns_retry_delay_ms = env.integer("GAIUS_DNS_RETRY_DELAY_MS", 75, 0, 500)?;
    let idle_timeout_ms = env.integer("GAIUS_IDLE_TIMEOUT_MS", 600_000, 1_000, 3_600_000)?;
    let maximum_connections = env.integer("GAIUS_MAXIMUM_CONNECTIONS", 1024, 1, 100_000)?;
    let maximum_frame_bytes = env.integer("GAIUS_MAXIMUM_FRAME_BYTES", 16 << 20, 1024, 16 << 20)?;
    let target_affinity_ms = env.integer("GAIUS_TARGET_AFFINITY_MS", 300_000, 1_000, 3_600_000)?;
    let maximum_target_routes = env.integer("GAIUS_MAXIMUM_TARGET_ROUTES", 4096, 16, 100_000)?;
    let cache_ms = env.integer("GAIUS_RESOURCE_PACK_CACHE_MS", 300_000, 0, 86_400_000)?;
    let headers_timeout_ms = env.integer(
        "GAIUS_RESOURCE_PACK_HEADERS_TIMEOUT_MS",
        15_000,
        1_000,
        120_000,
    )?;
    let body_idle_timeout_ms = env.integer(
        "GAIUS_RESOURCE_PACK_BODY_IDLE_TIMEOUT_MS",
        15_000,
        1_000,
        120_000,
    )?;
    let overall_timeout_ms = env.integer(
        "GAIUS_RESOURCE_PACK_OVERALL_TIMEOUT_MS",
        110_000,
        5_000,
        120_000,
    )?;
    let stream_overall_timeout_ms = env.integer(
        "GAIUS_RESOURCE_PACK_STREAM_OVERALL_TIMEOUT_MS",
        300_000,
        5_000,
        600_000,
    )?;
    let cache_bytes = env.integer("GAIUS_RESOURCE_PACK_CACHE_BYTES", 512 << 20, 0, 4 << 30)?;
    let cache_entries = env.integer("GAIUS_RESOURCE_PACK_CACHE_ENTRIES", 64, 0, 4096)?;
    let relay_skin_sharing = env.var("GAIUS_RELAY_SKIN_SHARING").as_deref() == Some("1");
    let name = match env.var("GAIUS_RELAY_NODE_NAME") {
        None => "Gaius Translator Node".to_string(),
        Some(raw) => {
            let value = js_trim(&raw);
            let length = value.encode_utf16().count();
            if length == 0 || length > 80 || value.contains(['\r', '\n']) {
                return Err("GAIUS_RELAY_NODE_NAME must be a non-empty single-line value of at most 80 chars".into());
            }
            value.to_string()
        }
    };
    if env
        .var("GAIUS_RELAY_REGISTRY_URL")
        .is_some_and(|url| !js_trim(&url).is_empty())
    {
        return Err(REGISTRY_REFUSAL.into());
    }
    Ok(Config {
        listener: Listener {
            host: listen_host,
            port: listen_port as u16,
            maximum_connections,
            name,
        },
        policy: policy::Settings {
            allowed_origins,
            allowed_hosts,
            allowed_ports,
            allow_private_targets,
            access_token,
            allowed_resource_pack_hosts,
            allowed_resource_pack_ports,
        },
        target: target::Settings {
            connect_timeout_ms,
            dns_retry_attempts: dns_retry_attempts as u32,
            dns_retry_delay_ms,
            target_affinity_ms,
            maximum_target_routes: maximum_target_routes as usize,
        },
        tunnel: tunnel::Settings {
            idle_timeout_ms,
            maximum_frame_bytes: maximum_frame_bytes as u32,
            proxy_keepalives,
            relay_skin_sharing,
        },
        resource_pack: resource_pack::Settings {
            cache_ms,
            headers_timeout_ms,
            body_idle_timeout_ms,
            overall_timeout_ms,
            stream_overall_timeout_ms,
            cache_bytes,
            cache_entries,
        },
        trace_tunnel: env.var("GAIUS_TRACE_TUNNEL").as_deref() == Some("1"),
        frame_timeline: env.var("GAIUS_RELAY_FRAME_TIMELINE").as_deref() == Some("1"),
    })
}

/// Reads the process environment (lossy for non-UTF-8 values).
pub fn load_from_process() -> Result<Config, String> {
    load(&|name| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned()))
}

fn ports_json(ports: &Option<Vec<PortEntry>>) -> Option<Value> {
    ports.as_ref().map(|entries| {
        Value::Array(
            entries
                .iter()
                .map(|entry| match entry {
                    PortEntry::Any => json!("*"),
                    PortEntry::Range { min, max } => json!({"min": min, "max": max}),
                })
                .collect(),
        )
    })
}

impl Config {
    /// The `JSON.stringify(loadConfig())` shape, for the oracle.
    pub fn reference_json(&self) -> Value {
        let mut out = Map::new();
        let p = &self.policy;
        out.insert("listenHost".into(), json!(self.listener.host));
        out.insert("listenPort".into(), json!(self.listener.port));
        out.insert("allowedOrigins".into(), json!(p.allowed_origins));
        out.insert("allowedHosts".into(), json!(p.allowed_hosts));
        if let Some(ports) = ports_json(&p.allowed_ports) {
            out.insert("allowedPorts".into(), ports);
        }
        out.insert("allowPrivateTargets".into(), json!(p.allow_private_targets));
        out.insert(
            "allowedResourcePackHosts".into(),
            json!(p.allowed_resource_pack_hosts),
        );
        if let Some(ports) = ports_json(&p.allowed_resource_pack_ports) {
            out.insert("allowedResourcePackPorts".into(), ports);
        }
        if let Some(token) = &p.access_token {
            out.insert("accessToken".into(), json!(token));
        }
        let t = &self.target;
        let r = &self.resource_pack;
        for (key, value) in [
            ("connectTimeoutMs", t.connect_timeout_ms),
            ("dnsRetryAttempts", u64::from(t.dns_retry_attempts)),
            ("dnsRetryDelayMs", t.dns_retry_delay_ms),
            ("idleTimeoutMs", self.tunnel.idle_timeout_ms),
            ("maximumConnections", self.listener.maximum_connections),
            (
                "maximumFrameBytes",
                u64::from(self.tunnel.maximum_frame_bytes),
            ),
            ("targetAffinityMs", t.target_affinity_ms),
            ("maximumTargetRoutes", t.maximum_target_routes as u64),
            ("resourcePackCacheMs", r.cache_ms),
            ("resourcePackHeadersTimeoutMs", r.headers_timeout_ms),
            ("resourcePackBodyIdleTimeoutMs", r.body_idle_timeout_ms),
            ("resourcePackOverallTimeoutMs", r.overall_timeout_ms),
            (
                "resourcePackStreamOverallTimeoutMs",
                r.stream_overall_timeout_ms,
            ),
            ("maximumResourcePackCacheBytes", r.cache_bytes),
            ("maximumResourcePackCacheEntries", r.cache_entries),
        ] {
            out.insert(key.into(), json!(value));
        }
        out.insert(
            "proxyKeepAlives".into(),
            json!(self.tunnel.proxy_keepalives),
        );
        out.insert(
            "relaySkinSharing".into(),
            json!(self.tunnel.relay_skin_sharing),
        );
        out.insert("relayName".into(), json!(self.listener.name));
        Value::Object(out)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn with(vars: &[(&str, &str)]) -> Result<Config, String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        load(&move |name| map.get(name).cloned())
    }

    #[test]
    fn number_coercion_matches_ecmascript() {
        for (text, expected) in [
            ("", 0.0),
            ("  12 ", 12.0),
            ("\u{feff}7", 7.0),
            ("0x10", 16.0),
            ("0o17", 15.0),
            ("0b11", 3.0),
            ("1e3", 1000.0),
            ("5.", 5.0),
            (".5", 0.5),
            ("+3", 3.0),
        ] {
            assert_eq!(js_number(text), expected, "{text:?}");
        }
        for text in [
            "abc", "0x", "-0x10", "1_000", "inf", "NaN", "1e", ".", "12px",
        ] {
            assert!(js_number(text).is_nan(), "{text:?}");
        }
        assert_eq!(js_number("Infinity"), f64::INFINITY);
    }

    #[test]
    fn defaults_bounds_and_errors() {
        let config = with(&[]).unwrap();
        assert_eq!(config.listener.port, 8080);
        assert!(config.policy.allow_private_targets);
        assert_eq!(config.policy.allowed_hosts, vec!["*".to_string()]);
        assert_eq!(config.policy.allowed_ports, None);
        assert_eq!(config.resource_pack.stream_overall_timeout_ms, 300_000);
        assert_eq!(
            with(&[("GAIUS_BRIDGE_PORT", "0")]).unwrap_err(),
            "GAIUS_BRIDGE_PORT must be an integer between 1 and 65535"
        );
        assert_eq!(
            with(&[("GAIUS_RESOURCE_PACK_CACHE_BYTES", "-1")]).unwrap_err(),
            "GAIUS_RESOURCE_PACK_CACHE_BYTES must be an integer between 0 and 4294967296"
        );
        assert_eq!(
            with(&[("GAIUS_ALLOWED_PORTS", " , ")]).unwrap_err(),
            "GAIUS_ALLOWED_PORTS must list ports, ranges (low-high) or *"
        );
        assert_eq!(
            with(&[("GAIUS_ALLOWED_PORTS", "70000")]).unwrap_err(),
            "GAIUS_ALLOWED_PORTS entry \"70000\" must be a port, a range low-high within 1-65535, or *"
        );
        assert_eq!(
            with(&[("GAIUS_RELAY_NODE_NAME", "a\nb")]).unwrap_err(),
            "GAIUS_RELAY_NODE_NAME must be a non-empty single-line value of at most 80 chars"
        );
        assert_eq!(
            with(&[("GAIUS_RELAY_REGISTRY_URL", "https://r")]).unwrap_err(),
            REGISTRY_REFUSAL
        );
        assert!(with(&[("GAIUS_RELAY_REGISTRY_URL", "  ")]).is_ok());
        let open = with(&[
            ("GAIUS_BRIDGE_HOST", "0.0.0.0"),
            ("GAIUS_ALLOWED_PORTS", "25565, 1-2,*"),
        ])
        .unwrap();
        assert!(!open.policy.allow_private_targets);
        assert_eq!(
            open.policy.allowed_resource_pack_ports,
            open.policy.allowed_ports
        );
        assert_eq!(
            with(&[("GAIUS_IDLE_TIMEOUT_MS", "1e3")])
                .unwrap()
                .tunnel
                .idle_timeout_ms,
            1000
        );
    }
}
