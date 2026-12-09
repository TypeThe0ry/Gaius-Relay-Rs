//! Reference-oracle comparisons. The expected files are
//! written by `tests/oracle/generate.mjs` from the Node relay's own modules.

use std::collections::HashMap;

use relay_node_rs::minecraft::{Scanner, Step, versions};
use relay_node_rs::node::config;
use relay_node_rs::policy::{self, PortEntry};
use relay_node_rs::skins;
use relay_node_rs::tunnel::parse_connect_request;
use serde_json::{Value, json};

fn expected(name: &str) -> Value {
    let path = format!(
        "{}/tests/oracle/expected/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).expect("oracle file"))
        .expect("oracle json")
}

fn outcome(value: Result<Value, String>) -> Value {
    match value {
        Ok(value) => json!({ "value": value }),
        Err(error) => json!({ "error": error }),
    }
}

fn strip(case: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for key in ["value", "error"] {
        if let Some(value) = case.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    Value::Object(out)
}

/// `loadConfig()` values and error texts.
#[test]
fn config_matches_load_config() {
    let mut failures = Vec::new();
    for case in expected("config.json").as_array().unwrap() {
        let env: HashMap<String, String> = case["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let actual = outcome(
            config::load(&|name| env.get(name).cloned())
                .map(|c| c.reference_json())
                .map_err(|m| format!("Error: {m}")),
        );
        if actual != strip(case) {
            failures.push(format!(
                "{}: rust {actual} node {}",
                case["name"],
                strip(case)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} config differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn ports(list: &Value) -> Option<Vec<PortEntry>> {
    list.as_array().map(|entries| {
        entries
            .iter()
            .map(|entry| match entry {
                Value::String(_) => PortEntry::Any,
                range => PortEntry::Range {
                    min: range["min"].as_u64().unwrap() as u16,
                    max: range["max"].as_u64().unwrap() as u16,
                },
            })
            .collect()
    })
}

fn strings(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn connect_json(text: &str) -> Value {
    match parse_connect_request(text) {
        Ok(request) => {
            let mut out = serde_json::Map::new();
            out.insert("type".into(), json!("connect"));
            out.insert("host".into(), json!(request.host));
            out.insert("port".into(), json!(request.port));
            if let Some(token) = request.token {
                out.insert("token".into(), json!(token));
            }
            if let Some(skin) = request.skin_descriptor {
                out.insert("skinDescriptor".into(), serde_json::to_value(skin).unwrap());
            }
            if let Some(relay) = request.relay_skin_descriptor {
                out.insert("relaySkinDescriptor".into(), relay);
            }
            json!({ "value": Value::Object(out) })
        }
        Err(error) if error.starts_with("SyntaxError") => json!({ "error": "SyntaxError" }),
        Err(error) => json!({ "error": error }),
    }
}

/// The six `policy.js` functions.
#[test]
fn policy_matches_policy_js() {
    let cases = expected("policy.json");
    let mut failures = Vec::new();
    let mut compare = |label: &str, input: &Value, actual: Value, case: &Value| {
        if actual != strip(case) {
            failures.push(format!(
                "{label} {input}: rust {actual} node {}",
                strip(case)
            ));
        }
    };
    for case in cases["isOriginAllowed"].as_array().unwrap() {
        let actual = json!({ "value": policy::is_origin_allowed(case["origin"].as_str(), &strings(&case["list"])) });
        compare("isOriginAllowed", case, actual, case);
    }
    for case in cases["isHostAllowed"].as_array().unwrap() {
        let actual = json!({ "value": policy::is_host_allowed(case["host"].as_str().unwrap(), &strings(&case["list"])) });
        compare("isHostAllowed", case, actual, case);
    }
    for case in cases["isPortAllowed"].as_array().unwrap() {
        let list = ports(&case["list"]);
        let actual = json!({ "value": policy::is_port_allowed(case["port"].as_u64().unwrap() as u16, list.as_deref()) });
        compare("isPortAllowed", case, actual, case);
    }
    for case in cases["normalizeHost"].as_array().unwrap() {
        let actual = json!({ "value": policy::normalize_host(case["host"].as_str().unwrap()) });
        compare("normalizeHost", &case["host"], actual, case);
    }
    for case in cases["isPrivateNetworkAddress"].as_array().unwrap() {
        let actual =
            json!({ "value": policy::is_private_network_address(case["host"].as_str().unwrap()) });
        compare("isPrivateNetworkAddress", &case["host"], actual, case);
    }
    for case in cases["parseConnectRequest"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        compare(
            "parseConnectRequest",
            &case["text"],
            connect_json(text),
            case,
        );
    }
    assert!(
        failures.is_empty(),
        "{} policy differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// `validateRelaySkinDescriptor` and `offlinePlayerUuid`.
#[test]
fn skins_match_policy_js() {
    let cases = expected("skins.json");
    let mut failures = Vec::new();
    for case in cases["offlinePlayerUuid"].as_array().unwrap() {
        let actual = json!({ "value": skins::offline_player_uuid(case["name"].as_str().unwrap()) });
        if actual != strip(case) {
            failures.push(format!("offlinePlayerUuid {}: {actual}", case["name"]));
        }
    }
    for case in cases["validateRelaySkinDescriptor"].as_array().unwrap() {
        let actual = match skins::validate(&case["input"]) {
            Ok(descriptor) => json!({ "descriptor": descriptor }),
            Err(rejection) => json!({ "rejected": rejection.as_str() }),
        };
        let mut wanted = case.clone();
        wanted.as_object_mut().unwrap().remove("input");
        if actual != wanted {
            failures.push(format!(
                "validate {}: rust {actual} node {wanted}",
                case["input"]
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} skin differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Every id `relay-node-rs profiles` prints equals `MINECRAFT_PROFILES`
/// (the Rust tables carry a subset), and `skinLoginHello` equals
/// `main.js`'s map.
#[test]
fn profiles_match_protocol_js() {
    let node = expected("profiles.json");
    let rust = serde_json::to_value(versions::ALL).unwrap();
    assert_eq!(
        rust.as_array().unwrap().len(),
        node.as_array().unwrap().len()
    );
    for (rust, node) in rust
        .as_array()
        .unwrap()
        .iter()
        .zip(node.as_array().unwrap())
    {
        for key in ["name", "protocolVersion", "skinLoginHello"] {
            assert_eq!(rust[key], node[key], "{} {key}", node["name"]);
        }
        for group in ["login", "configuration", "play"] {
            for (key, value) in rust[group].as_object().unwrap() {
                assert_eq!(
                    Some(value),
                    node[group].get(key),
                    "{} {group}.{key}",
                    node["name"]
                );
            }
        }
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The scanner finds the frames `MinecraftFrameAccumulator` finds.
#[test]
fn frames_match_the_accumulator() {
    let mut failures = Vec::new();
    for case in expected("frames.json").as_array().unwrap() {
        let maximum = case["maximum"].as_u64().unwrap() as u32;
        let mut scanner = Scanner::new(maximum);
        let mut reported: Vec<(usize, usize)> = Vec::new();
        let mut total = 0usize;
        let mut invalid = false;
        'chunks: for chunk in case["chunks"].as_array().unwrap() {
            let bytes = hex(chunk.as_str().unwrap());
            total += bytes.len();
            scanner.begin_chunk();
            let mut pos = 0;
            loop {
                match scanner.step(&bytes, &mut pos) {
                    Step::Frame(info) => reported.push((info.frame_len(), info.header_len)),
                    Step::NeedMore { .. } => break,
                    Step::Invalid { .. } => {
                        invalid = true;
                        break 'chunks;
                    }
                }
            }
        }
        let mut consumed = 0;
        let mut frames = Vec::new();
        for (frame_len, header_len) in reported {
            if consumed + frame_len > total {
                break;
            }
            consumed += frame_len;
            frames.push(json!({ "frameBytes": frame_len, "headerBytes": header_len }));
        }
        let actual = json!({
            "frames": frames,
            "end": if invalid { "opaque" } else { "incomplete" },
            "remaining": if invalid { Value::Null } else { json!(total - consumed) },
        });
        let wanted =
            json!({ "frames": case["frames"], "end": case["end"], "remaining": case["remaining"] });
        if actual != wanted {
            failures.push(format!("{}: rust {actual} node {wanted}", case["name"]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} frame differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
