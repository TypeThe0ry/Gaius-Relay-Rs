//! Tunnel control messages and close causes.

use serde::Serialize;
use serde_json::Value;

use crate::policy::{is_ip, js_trim, normalize_host};
use crate::skins::{SkinDescriptor, parse_shape};

/// One close code and reason; every contract string exists once, here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseCause {
    pub code: u16,
    pub reason: std::borrow::Cow<'static, str>,
}

impl CloseCause {
    pub const fn new(code: u16, reason: &'static str) -> Self {
        Self {
            code,
            reason: std::borrow::Cow::Borrowed(reason),
        }
    }
}

pub const TCP_CLOSED: CloseCause = CloseCause::new(1000, "TCP connection closed");
pub const LOCAL_PEER_CLOSED: CloseCause = CloseCause::new(1000, "Local tunnel peer closed");
pub const IDLE_TIMEOUT: CloseCause = CloseCause::new(1001, "Idle timeout");
pub const EXPECTED_CONNECT: CloseCause = CloseCause::new(1003, "Expected connect control message");
pub const NOT_CONNECTED: CloseCause = CloseCause::new(1003, "Tunnel is not connected");
pub const INVALID_CONTROL: CloseCause = CloseCause::new(1003, "Invalid tunnel control message");
pub const LOCAL_NOT_CONNECTED: CloseCause = CloseCause::new(1003, "Local tunnel is not connected");
pub const LOCAL_INVALID_CONTROL: CloseCause =
    CloseCause::new(1003, "Invalid local tunnel control message");
pub const INVALID_CONNECT: CloseCause = CloseCause::new(1007, "Invalid connect control message");
pub const INVALID_TOKEN: CloseCause = CloseCause::new(1008, "Invalid bridge token");
pub const DUPLICATE_LOCAL_CLIENT: CloseCause =
    CloseCause::new(1008, "Duplicate local client tunnel");
pub const DUPLICATE_LOCAL_SERVER: CloseCause =
    CloseCause::new(1008, "Duplicate local server tunnel");
pub const MESSAGE_TOO_BIG: CloseCause = CloseCause::new(1009, "");
pub const LOCAL_PRE_PAIR_EXCEEDED: CloseCause =
    CloseCause::new(1009, "Local tunnel pre-pair buffer exceeded");
pub const SETUP_FAILED: CloseCause = CloseCause::new(1011, "TCP tunnel setup failed");
pub const TCP_FAILED: CloseCause = CloseCause::new(1011, "TCP connection failed");
pub const SEND_FAILED: CloseCause = CloseCause::new(1011, "WebSocket send failed");
#[allow(dead_code)] // Unreachable: a failed TCP write closes the tunnel at once.
pub const TCP_CLOSED_DURING_FRAME: CloseCause =
    CloseCause::new(1011, "TCP connection closed during client frame");
pub const TCP_WRITE_FAILED: CloseCause = CloseCause::new(1011, "TCP client frame write failed");
pub const WEBSOCKET_ERROR: CloseCause = CloseCause::new(1011, "WebSocket error");
pub const LOCAL_SEND_FAILED: CloseCause = CloseCause::new(1011, "Local tunnel send failed");
pub const LOCAL_PRE_PAIR_FAILED: CloseCause =
    CloseCause::new(1011, "Local tunnel pre-pair frame failed");
pub const LOCAL_TIMED_OUT: CloseCause = CloseCause::new(1013, "Local server tunnel timed out");
pub const INVALID_UTF8: CloseCause = CloseCause::new(1007, "");

/// A validated `connect` request (`policy.js:parseConnectRequest`).
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectRequest {
    pub host: String,
    pub port: u16,
    pub token: Option<String>,
    pub skin_descriptor: Option<SkinDescriptor>,
    /// Carried unvalidated; checked only where skin sharing is enabled.
    pub relay_skin_descriptor: Option<Value>,
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

/// The LAN host pattern `^(client|server|lan-server)-([a-f0-9]{32})\.gaius-local$`:
/// `(server role?, session id)`.
pub fn parse_local_host(host: &str) -> Option<(bool, &str)> {
    let rest = host.strip_suffix(".gaius-local")?;
    let (role, session) = rest.rsplit_once('-')?;
    let server = match role {
        "client" => false,
        "server" | "lan-server" => true,
        _ => return None,
    };
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (session.len() == 32 && session.bytes().all(hex)).then_some((server, session))
}

fn normalize_connect_host(host: &str, port: u16) -> String {
    let value = js_trim(host).to_lowercase();
    if let Some(after) = value.strip_prefix('[') {
        let Some(closing) = value.find(']') else {
            return value;
        };
        if closing <= 1 {
            return value;
        }
        let remainder = &value[closing + 1..];
        if remainder.is_empty() || remainder == format!(":{port}") {
            return after[..closing - 1].to_string();
        }
        return value;
    }
    if let Some(first) = value.find(':')
        && first > 0
        && Some(first) == value.rfind(':')
        && value[first + 1..] == port.to_string()
    {
        return value[..first].to_string();
    }
    normalize_host(&value)
}

fn is_valid_dns_name(host: &str) -> bool {
    utf16_len(host) <= 253
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                && bytes[0] != b'-'
                && bytes[bytes.len() - 1] != b'-'
        })
}

/// Validates a parsed connect value in `policy.js` order; `Err` carries the
/// reference's TypeError text.
pub fn parse_connect_value(value: &Value) -> Result<ConnectRequest, &'static str> {
    let Value::Object(candidate) = value else {
        return Err("Control message must be an object");
    };
    if candidate.get("type") != Some(&Value::String("connect".into())) {
        return Err("First control message must have type 'connect'");
    }
    let host = match candidate.get("host") {
        Some(Value::String(host)) if utf16_len(host) <= 255 => host,
        _ => return Err("Connect host must be a string of at most 255 chars"),
    };
    let port = match candidate.get("port").and_then(Value::as_f64) {
        Some(port) if port.fract() == 0.0 && (1.0..=65535.0).contains(&port) => port as u16,
        _ => return Err("Connect port must be an integer from 1 to 65535"),
    };
    let token = match candidate.get("token") {
        None => None,
        Some(Value::String(token)) => Some(token.clone()),
        Some(_) => return Err("Connect token must be a string"),
    };
    let skin_descriptor = match candidate.get("skinDescriptor") {
        None => None,
        Some(value) => Some(parse_shape(value)?),
    };
    let host = normalize_connect_host(host, port);
    if host.is_empty() || (is_ip(&host) == 0 && !is_valid_dns_name(&host)) {
        return Err("Connect host is not a valid IP address or DNS name");
    }
    if skin_descriptor.is_some() && parse_local_host(&host).is_none() {
        return Err("Skin descriptor is only valid for a LAN tunnel");
    }
    Ok(ConnectRequest {
        host,
        port,
        token,
        skin_descriptor,
        relay_skin_descriptor: candidate.get("relaySkinDescriptor").cloned(),
    })
}

/// Parses the first text message; `Err` is the logged error text.
pub fn parse_connect_request(text: &str) -> Result<ConnectRequest, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("SyntaxError: {error}"))?;
    parse_connect_value(&value).map_err(|message| format!("TypeError: {message}"))
}

/// Parses `{"type":"flow","paused":<bool>}`.
pub fn parse_flow(text: &str) -> Option<bool> {
    let value: Value = serde_json::from_str(text).ok()?;
    if value.get("type")? != "flow" {
        return None;
    }
    value.get("paused")?.as_bool()
}

/// Outbound control messages; field order matches the reference's key order.
#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum ControlMessage<'a> {
    Connecting {
        target_connect_timeout_ms: u64,
        host: &'a str,
        port: u16,
    },
    Connected {
        host: &'a str,
        port: u16,
        candidate_host: &'a str,
        candidate_port: u16,
        remote_address: Option<String>,
        remote_port: Option<u16>,
    },
    #[serde(rename = "connected")]
    LanConnected {
        host: &'a str,
        port: u16,
    },
    Flow {
        paused: bool,
    },
    Skin {
        skin_descriptor: &'a SkinDescriptor,
    },
}

impl ControlMessage<'_> {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("control messages serialize")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn connect_parsing_follows_policy_js() {
        let ok = parse_connect_value(
            &json!({"type": "connect", "host": "Example.test:25565", "port": 25565.0}),
        )
        .unwrap();
        assert_eq!((ok.host.as_str(), ok.port), ("example.test", 25565));
        let cases = [
            (json!([]), "Control message must be an object"),
            (
                json!({"type": "x"}),
                "First control message must have type 'connect'",
            ),
            (
                json!({"type": "connect", "host": 1}),
                "Connect host must be a string of at most 255 chars",
            ),
            (
                json!({"type": "connect", "host": "a", "port": 0}),
                "Connect port must be an integer from 1 to 65535",
            ),
            (
                json!({"type": "connect", "host": "a", "port": 1.5}),
                "Connect port must be an integer from 1 to 65535",
            ),
            (
                json!({"type": "connect", "host": "a", "port": 1, "token": 5}),
                "Connect token must be a string",
            ),
            (
                json!({"type": "connect", "host": "-a", "port": 1}),
                "Connect host is not a valid IP address or DNS name",
            ),
            (
                json!({"type": "connect", "host": "a", "port": 1, "skinDescriptor": null}),
                "Skin descriptor must be an object",
            ),
        ];
        for (value, message) in cases {
            assert_eq!(parse_connect_value(&value).unwrap_err(), message, "{value}");
        }
        for (host, expected) in [
            ("[2001:db8::7]:25565", "2001:db8::7"),
            ("2001:db8::7", "2001:db8::7"),
            ("127.0.0.1:25565", "127.0.0.1"),
        ] {
            let parsed =
                parse_connect_value(&json!({"type": "connect", "host": host, "port": 25565}))
                    .unwrap();
            assert_eq!(parsed.host, expected);
        }
    }

    #[test]
    fn control_message_json_is_byte_identical() {
        let message = ControlMessage::Connected {
            host: "h",
            port: 1,
            candidate_host: "c",
            candidate_port: 2,
            remote_address: None,
            remote_port: None,
        };
        assert_eq!(
            message.to_json(),
            r#"{"type":"connected","host":"h","port":1,"candidateHost":"c","candidatePort":2,"remoteAddress":null,"remotePort":null}"#
        );
        assert_eq!(
            ControlMessage::Connecting {
                target_connect_timeout_ms: 10,
                host: "h",
                port: 1
            }
            .to_json(),
            r#"{"type":"connecting","targetConnectTimeoutMs":10,"host":"h","port":1}"#
        );
        assert_eq!(
            ControlMessage::LanConnected {
                host: "h",
                port: 25565
            }
            .to_json(),
            r#"{"type":"connected","host":"h","port":25565}"#
        );
        assert_eq!(
            ControlMessage::Flow { paused: true }.to_json(),
            r#"{"type":"flow","paused":true}"#
        );
        assert_eq!(parse_flow(r#"{"type":"flow","paused":false}"#), Some(false));
        assert_eq!(parse_flow(r#"{"type":"flow","paused":1}"#), None);
    }

    #[test]
    fn local_hosts() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_local_host(&format!("client-{id}.gaius-local")),
            Some((false, id))
        );
        assert_eq!(
            parse_local_host(&format!("lan-server-{id}.gaius-local")),
            Some((true, id))
        );
        assert_eq!(parse_local_host(&format!("other-{id}.gaius-local")), None);
        assert_eq!(parse_local_host("client-00.gaius-local"), None);
    }
}
