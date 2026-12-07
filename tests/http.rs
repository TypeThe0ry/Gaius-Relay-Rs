//! Listener, routes, upgrade admission, the manifest and the proxy guard.

mod support;

use support::*;

const GET: &str = "HTTP/1.1\r\nhost: x\r\nconnection: close\r\n";

#[tokio::test]
async fn routes_and_fallbacks() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (status, _, body) = http(&relay, &format!("GET /health {GET}\r\n")).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"kind\":\"gaius-relay-node\""));
    for path in ["/relay-node/v1", "/relay-node/v1.runtime"] {
        assert_eq!(http(&relay, &format!("GET {path} {GET}\r\n")).await.0, 200);
    }
    let (status, _, body) = http(&relay, &format!("GET /nope {GET}\r\n")).await;
    assert_eq!((status, body.as_str()), (404, "Not found"));
    assert_eq!(
        http(&relay, &format!("GET /health/ {GET}\r\n")).await.0,
        404,
        "exact paths only"
    );
    let (status, _, _) = http(
        &relay,
        &format!("POST /health {GET}content-length: 0\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 405);
    let (status, head, _) = http(
        &relay,
        &format!("OPTIONS /health {GET}origin: {ORIGIN}\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 204);
    assert!(head.contains("access-control-max-age: 600"));
}

#[tokio::test]
async fn manifest_reports_the_implementation_and_target_errors() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[
        ("GAIUS_ALLOWED_HOSTS", "mc.example.com"),
        ("GAIUS_ALLOWED_PORTS", "25565"),
    ])
    .await;
    let manifest = manifest(&relay).await;
    assert!(
        manifest["runtime"]["implementation"]
            .as_str()
            .unwrap()
            .starts_with("relay-node-rs/")
    );
    assert_eq!(manifest["registration"]["configured"], false);
    assert_eq!(manifest["capabilities"][0], "tcp-tunnel");
    let auth = "authorization: Bearer secret\r\n";
    let request = |query: &str| format!("GET /relay-node/v1?{query} {GET}{auth}\r\n");
    assert_eq!(
        http(&relay, &request("host=a")).await.2,
        "Target host and port must be supplied together"
    );
    assert_eq!(
        http(
            &relay,
            &format!("GET /relay-node/v1?host=a&port=1 {GET}\r\n")
        )
        .await
        .2,
        "Invalid relay token"
    );
    assert_eq!(
        http(&relay, &request("host=a&port=x")).await.2,
        "Connect port must be an integer from 1 to 65535"
    );
    assert_eq!(
        http(&relay, &request("host=other.example&port=25565"))
            .await
            .2,
        "Destination is not allowed"
    );
    assert_eq!(
        http(&relay, &request("host=mc.example.com&port=1")).await.2,
        "Destination port is not allowed"
    );
    let (status, _, body) = http(&relay, &request("host=MC.example.com&port=25565")).await;
    assert_eq!(status, 200);
    let target: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(target["target"]["activeConnections"], 0);
    let (status, _, _) = http(
        &relay,
        &format!("GET /health {GET}origin: http://evil\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn upgrade_rejections_close_the_connection() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_MAXIMUM_CONNECTIONS", "1")]).await;
    let upgrade = "upgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-version: 13\r\n\
                   sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let (status, head, _) = http(
        &relay,
        &format!("GET /other {GET}{upgrade}origin: {ORIGIN}\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 404);
    assert!(head.contains("connection: close"));
    let (status, head, _) = http(
        &relay,
        &format!("GET /tunnel {GET}{upgrade}origin: http://evil\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 403);
    assert!(head.contains("connection: close"));
    let (status, _, _) = http(
        &relay,
        &format!(
            "GET /tunnel {GET}upgrade: h2c\r\nconnection: upgrade\r\norigin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 400, "a non-WebSocket upgrade");
    let held = connect_ws(&relay).await;
    let (status, head, _) = http(
        &relay,
        &format!("GET /tunnel {GET}{upgrade}origin: {ORIGIN}\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 503);
    assert!(head.contains("connection: close"));
    drop(held);
    wait_for("slot release", || {
        relay_node_rs::tunnel::STATS.transports.get() == 0
    })
    .await;
}

/// Concurrent upgrades never exceed the capacity.
#[tokio::test]
async fn capacity_holds_under_concurrent_upgrades() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_MAXIMUM_CONNECTIONS", "5")]).await;
    let attempts = (0..40).map(|_| tokio::spawn(try_connect(relay.address)));
    let mut open = Vec::new();
    for attempt in attempts {
        if let Some(ws) = attempt.await.unwrap() {
            open.push(ws);
        }
    }
    assert_eq!(open.len(), 5);
    assert!(relay_node_rs::tunnel::STATS.transports.get() <= 5);
    drop(open);
    wait_for("all slots released", || {
        relay_node_rs::tunnel::STATS.transports.get() == 0
    })
    .await;
}

#[tokio::test]
async fn oversize_messages_close_with_1009_and_pings_are_answered() {
    let _serial = SERIAL.lock().await;
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let relay = relay(&[("GAIUS_MAXIMUM_FRAME_BYTES", "1024")]).await;
    let mut ws = connect_ws(&relay).await;
    ws.send(Message::Ping(b"hi".to_vec().into())).await.unwrap();
    match next(&mut ws).await {
        Message::Pong(payload) => assert_eq!(&payload[..], b"hi"),
        other => panic!("expected pong, got {other:?}"),
    }
    ws.send(Message::Binary(vec![0u8; 2048].into()))
        .await
        .unwrap();
    assert_eq!(close_of(&mut ws).await.0, 1009);
}

/// Every proxy kind refuses private targets unless private targets are on.
#[tokio::test]
async fn proxies_refuse_private_targets() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[
        ("GAIUS_BRIDGE_HOST", "127.0.0.1"),
        ("GAIUS_ALLOW_PRIVATE_TARGETS", "0"),
    ])
    .await;
    let target = "http%3A%2F%2F127.0.0.1%3A9%2Fpack.zip";
    let (status, _, body) = http(
        &relay,
        &format!(
            "GET /proxy/resource-pack?token=secret&url={target} {GET}origin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (403, "Proxy target resolves to a private address")
    );
    let metadata = "http%3A%2F%2F169.254.169.254%2Fpack.zip";
    let (status, _, body) = http(
        &relay,
        &format!(
            "GET /proxy/resource-pack?token=secret&url={metadata} {GET}origin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (403, "Proxy target resolves to a private address")
    );
    // A DNS name resolving to loopback is refused too.
    let named = "http%3A%2F%2Flocalhost%3A9%2Fpack.zip";
    let (status, _, body) = http(
        &relay,
        &format!("GET /proxy/resource-pack?token=secret&url={named} {GET}origin: {ORIGIN}\r\n\r\n"),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (403, "Proxy target resolves to a private address")
    );
}

#[tokio::test]
async fn proxies_follow_the_reference_check_order() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let ask = |path: &str, extra: &str| format!("GET {path} {GET}{extra}\r\n");
    assert_eq!(
        http(
            &relay,
            &ask("/proxy/auth?token=secret&url=x", "origin: http://evil\r\n")
        )
        .await
        .2,
        "Origin is not allowed"
    );
    assert_eq!(
        http(
            &relay,
            &ask("/proxy/auth?url=x", &format!("origin: {ORIGIN}\r\n"))
        )
        .await
        .2,
        "Invalid bridge token"
    );
    assert_eq!(
        http(
            &relay,
            &ask("/proxy/auth?token=secret", &format!("origin: {ORIGIN}\r\n"))
        )
        .await
        .2,
        "Missing target URL"
    );
    assert_eq!(
        http(
            &relay,
            &ask(
                "/proxy/auth?token=secret&url=x",
                &format!("origin: {ORIGIN}\r\n")
            )
        )
        .await
        .2,
        "Invalid URL"
    );
    assert_eq!(
        http(
            &relay,
            &ask(
                "/proxy/auth?token=secret&url=https%3A%2F%2Fevil.example%2F",
                &format!("origin: {ORIGIN}\r\n")
            )
        )
        .await
        .2,
        "Authentication target is not allowed"
    );
    let (status, head, _) = http(
        &relay,
        &format!("DELETE /proxy/texture?token=secret&url=https%3A%2F%2Ftextures.minecraft.net%2Fx {GET}origin: {ORIGIN}\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 405);
    assert!(head.contains("allow: get, options"));
    let (status, _, body) = http(
        &relay,
        &format!(
            "POST /proxy/auth?token=secret&url=https%3A%2F%2Fapi.mojang.com%2F {GET}origin: {ORIGIN}\r\ncontent-length: 2000000\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (413, "Proxy request exceeded size limit")
    );
}

/// A one-shot fake upstream: answers the first request with `head`, then
/// writes `body` one byte every `gap`.
async fn fake_upstream(head: &'static str, body: &'static [u8], gap: std::time::Duration) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        socket.write_all(head.as_bytes()).await.unwrap();
        for byte in body {
            tokio::time::sleep(gap).await;
            if socket.write_all(&[*byte]).await.is_err() {
                return;
            }
        }
    });
    port
}

/// A body still streaming after 5 s is not cut by the idle keep-alive timer,
/// and `content-encoding` is forwarded.
#[tokio::test]
async fn slow_stream_body_survives_and_keeps_content_encoding() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_ALLOW_PRIVATE_TARGETS", "1")]).await;
    let port = fake_upstream(
        "HTTP/1.1 200 OK\r\ncontent-type: application/zip\r\ncontent-encoding: gzip\r\ncontent-length: 7\r\n\r\n",
        b"abcdefg",
        std::time::Duration::from_millis(1000),
    )
    .await;
    let started = std::time::Instant::now();
    let (status, head, body) = http(
        &relay,
        &format!(
            "GET /proxy/resource-pack?token=secret&stream=1&url=http%3A%2F%2F127.0.0.1%3A{port}%2Fp.zip {GET}origin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
    assert!(started.elapsed() >= std::time::Duration::from_secs(6));
    assert_eq!(status, 200);
    assert!(head.contains("content-encoding: gzip"), "{head}");
    assert!(head.contains("content-length: 7"), "{head}");
    assert_eq!(body, "abcdefg");
}

/// A redirect to a refused target is an upstream failure (`main.js:4637`).
#[tokio::test]
async fn refused_redirect_hop_is_a_502() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_ALLOW_PRIVATE_TARGETS", "1")]).await;
    let port = fake_upstream(
        "HTTP/1.1 302 Found\r\nlocation: ftp://127.0.0.1/p.zip\r\ncontent-length: 0\r\n\r\n",
        b"",
        std::time::Duration::ZERO,
    )
    .await;
    let (status, _, body) = http(
        &relay,
        &format!(
            "GET /proxy/resource-pack?token=secret&url=http%3A%2F%2F127.0.0.1%3A{port}%2Fp.zip {GET}origin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!((status, body.as_str()), (502, "Upstream request failed"));
}

#[tokio::test]
async fn websocket_handshake_follows_ws() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let key = "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let base = format!("upgrade: websocket\r\nconnection: upgrade\r\norigin: {ORIGIN}\r\n{key}");
    let (status, _, _) = http(
        &relay,
        &format!("POST /tunnel {GET}{base}sec-websocket-version: 13\r\ncontent-length: 0\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 405);
    let (status, head, _) = http(
        &relay,
        &format!("GET /tunnel {GET}{base}sec-websocket-version: 7\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 400);
    assert!(head.contains("sec-websocket-version: 13, 8"));
    let (status, head, _) = http(
        &relay,
        &format!("GET /tunnel {GET}{base}sec-websocket-version: 8\r\nsec-websocket-protocol: gaius, other\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 101);
    assert!(head.contains("sec-websocket-protocol: gaius"), "{head}");
}

fn shape(value: &serde_json::Value, path: String, out: &mut Vec<(String, &'static str)>) {
    use serde_json::Value;
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    out.push((path.clone(), kind));
    if let Value::Object(map) = value {
        for (key, child) in map {
            shape(child, format!("{path}/{key}"), out);
        }
    }
}

/// The manifest has the captured Node key set, order and JSON types,
/// plus `runtime.implementation` (`tests/fixtures/node-manifest.json`).
#[tokio::test]
async fn manifest_matches_the_captured_node_manifest() {
    let _serial = SERIAL.lock().await;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/node-manifest.json"
    );
    let node: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let relay = relay(&[("GAIUS_BRIDGE_TOKEN", "")]).await;
    let rust = manifest(&relay).await;
    let (mut wanted, mut actual) = (Vec::new(), Vec::new());
    shape(&node, String::new(), &mut wanted);
    shape(&rust, String::new(), &mut actual);
    actual.retain(|(path, _)| path != "/runtime/implementation");
    assert_eq!(actual, wanted);
    assert!(
        rust["runtime"]["implementation"]
            .as_str()
            .unwrap()
            .starts_with("relay-node-rs/")
    );
}
