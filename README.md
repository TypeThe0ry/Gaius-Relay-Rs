# Gaius-Relay-Rs

[![CI](https://github.com/pentatonick/Gaius-Relay-Rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pentatonick/Gaius-Relay-Rs/actions/workflows/ci.yml) [![codecov](https://codecov.io/gh/pentatonick/Gaius-Relay-Rs/graph/badge.svg)](https://codecov.io/gh/pentatonick/Gaius-Relay-Rs)

`relay-node-rs` is a Rust port of the Gaius RelayNode, the service that sits between Gaius browser Minecraft
clients and ordinary Minecraft Java servers.

A browser cannot open a raw TCP connection. The Gaius client therefore opens a WebSocket to the relay at
`/tunnel` and names a target server. The relay checks the page origin, the access token and the target policy,
then opens the TCP connection and carries the game's bytes in both directions. On the way it tracks Minecraft
frames, so it can answer keepalives for profiles that need it and share skins between relay players.

The relay also serves:

- `GET /health`;
- the `relay-node/v1` manifest;
- LAN pairing;
- the HTTP proxies a browser cannot do itself: resource packs, textures, auth and realms.

It reads the same `GAIUS_*` variables and speaks the same protocol as the Node relay. See
[Compatibility with the Node relay](#compatibility-with-the-node-relay).

## Quick start

Building needs Rust 1.99.0. `rust-toolchain.toml` pins it, so `rustup` installs it on first use.

```sh
cargo build --release
GAIUS_BRIDGE_PORT=8080 ./target/release/relay-node-rs node
curl http://127.0.0.1:8080/health
```

Point a Gaius client at `ws://127.0.0.1:8080/tunnel`. The default allowed origins are `localhost` and
`127.0.0.1` on ports 5173, 8780 and 8781. A client served from anywhere else needs `GAIUS_ALLOWED_ORIGINS`.

On `127.0.0.1` the relay may reach private and loopback targets. That suits a local server on the same machine.
For a public relay, read [Running in public](#running-in-public).

## Command line

```sh
relay-node-rs node       # run the relay, configured by GAIUS_* variables
relay-node-rs profiles   # print the known Minecraft protocol profiles as JSON
```

| Event | Exit status |
| --- | --- |
| a `graceful-shutdown` line on stdin | 0 |
| an invalid variable (prints `Error: <message>`) | 1 |
| any other invocation (prints usage) | 2 |
| SIGINT | 130 |
| SIGTERM | 143 |

## HTTP endpoints

| Path | Purpose |
| --- | --- |
| `/tunnel` | the WebSocket tunnel to a Minecraft server |
| `/health` | liveness |
| `/relay-node/v1`, `/relay-node/v1.runtime` | the node manifest: capabilities, per-target snapshot and runtime counters |
| `/proxy/resource-pack`, `/proxy/texture`, `/proxy/auth`, `/proxy/realms` | HTTP proxies for the browser client |

## Configuration

Every setting is an environment variable. An unset variable takes its default. An integer outside its range
stops the relay with exit status 1 and a message naming the variable.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GAIUS_BRIDGE_HOST` | `127.0.0.1` | listen address (the container image sets `0.0.0.0`) |
| `GAIUS_BRIDGE_PORT` | `8080` | listen port, 1–65535 |
| `GAIUS_BRIDGE_TOKEN` | unset | access token that clients must present; unset means no token |
| `GAIUS_ALLOWED_ORIGINS` | localhost and 127.0.0.1 on 5173, 8780, 8781 | comma-separated page origins allowed to connect |
| `GAIUS_ALLOWED_HOSTS` | `*` | comma-separated target hosts |
| `GAIUS_ALLOWED_PORTS` | any | target ports: comma-separated ports, `low-high` ranges or `*` |
| `GAIUS_ALLOW_PRIVATE_TARGETS` | on when listening on loopback, otherwise off | `1` allows targets on private or loopback addresses; any other value forbids them |
| `GAIUS_ALLOWED_RESOURCE_PACK_HOSTS` | `GAIUS_ALLOWED_HOSTS` | hosts the resource-pack proxy may fetch from |
| `GAIUS_ALLOWED_RESOURCE_PACK_PORTS` | `GAIUS_ALLOWED_PORTS` | ports the resource-pack proxy may fetch from |
| `GAIUS_MAXIMUM_CONNECTIONS` | `1024` | concurrent connections, 1–100000 |
| `GAIUS_CONNECT_TIMEOUT_MS` | `10000` | TCP connect timeout, 100–60000 |
| `GAIUS_IDLE_TIMEOUT_MS` | `600000` | tunnel idle timeout, 1000–3600000 |
| `GAIUS_MAXIMUM_FRAME_BYTES` | `16777216` | largest Minecraft frame accepted, 1024–16777216 |
| `GAIUS_DNS_RETRY_ATTEMPTS` | `2` | DNS retries, 0–3 |
| `GAIUS_DNS_RETRY_DELAY_MS` | `75` | delay between DNS retries, 0–500 |
| `GAIUS_TARGET_AFFINITY_MS` | `300000` | how long after its last connection a target still counts as recently reachable in the manifest, 1000–3600000 |
| `GAIUS_MAXIMUM_TARGET_ROUTES` | `4096` | targets tracked for the manifest's per-target snapshot, 16–100000 |
| `GAIUS_PROXY_KEEPALIVES` | on | `0` stops the relay from answering Minecraft keepalives |
| `GAIUS_RELAY_SKIN_SHARING` | off | `1` shares player skins between clients on this relay |
| `GAIUS_RELAY_NODE_NAME` | `Gaius Translator Node` | name shown in the manifest; one line, at most 80 characters |
| `GAIUS_RESOURCE_PACK_CACHE_MS` | `300000` | resource-pack cache lifetime, 0–86400000 |
| `GAIUS_RESOURCE_PACK_CACHE_BYTES` | `536870912` | resource-pack cache size, 0–4294967296 |
| `GAIUS_RESOURCE_PACK_CACHE_ENTRIES` | `64` | resource-pack cache entries, 0–4096 |
| `GAIUS_RESOURCE_PACK_HEADERS_TIMEOUT_MS` | `15000` | upstream headers timeout, 1000–120000 |
| `GAIUS_RESOURCE_PACK_BODY_IDLE_TIMEOUT_MS` | `15000` | upstream body idle timeout, 1000–120000 |
| `GAIUS_RESOURCE_PACK_OVERALL_TIMEOUT_MS` | `110000` | buffered download limit, 5000–120000 |
| `GAIUS_RESOURCE_PACK_STREAM_OVERALL_TIMEOUT_MS` | `300000` | streamed download limit, 5000–600000 |
| `GAIUS_TRACE_TUNNEL` | off | `1` logs tunnel and custom-payload traces |
| `GAIUS_RELAY_FRAME_TIMELINE` | off | `1` records the server-frame timeline |
| `GAIUS_RELAY_REGISTRY_URL` | unset | **not supported**: a non-blank value stops the relay with exit status 1 |

The `GAIUS_DNS_TEST_*` variables exist only in builds with the `test-hooks` feature. They are DNS fixtures for
the test harnesses, and release builds leave them out.

## Running in public

When the relay listens on anything other than loopback, private targets are off by default. In that case:

- Set `GAIUS_ALLOWED_ORIGINS` to the page that serves the client.
- Restrict `GAIUS_ALLOWED_HOSTS` and `GAIUS_ALLOWED_PORTS` to your servers.
- Consider `GAIUS_BRIDGE_TOKEN`.
- Terminate TLS in a reverse proxy in front of the relay, so clients use `wss://`.
- If the Minecraft server has a private address, set `GAIUS_ALLOW_PRIVATE_TARGETS=1` together with exact
  `GAIUS_ALLOWED_HOSTS` and `GAIUS_ALLOWED_PORTS`.

Each tunnel uses two file descriptors, and the relay does not raise its own limit. Above about 500 tunnels, set
`ulimit -n`, systemd `LimitNOFILE` or Docker `--ulimit nofile`.

### Container image

`Dockerfile` builds a static musl binary in a builder image pinned by digest, then copies it into a
`FROM scratch` image. The image holds only `/relay-node-rs` and an empty `/tmp`, which is used for resource-pack
spooling, and runs as uid 65532.

```sh
docker build -t gaius-relay-node-rs .
docker compose -f compose.example.yaml up
```

`compose.example.yaml` runs the relay with:

- a read-only root;
- a `tmpfs` `/tmp`;
- no capabilities;
- the port published on `127.0.0.1`, for a TLS reverse proxy.

Probe health from outside with `GET /health`, because the image has no tools for a `HEALTHCHECK`.

## Compatibility with the Node relay

The Node relay is the original RelayNode, `apps/bridge` in the Gaius repository. `relay-node-rs` is a drop-in
replacement for one relay node:

- **The same configuration.** It reads every `GAIUS_*` variable the Node relay reads, with the same defaults,
  ranges, list syntax and error messages. Numbers are coerced like JavaScript's `Number()`.
- **The same wire behaviour.** It uses:
  - the same `/tunnel` WebSocket and connect request;
  - the same Minecraft protocol profiles, packet ids and keepalive answering;
  - the same LAN pairing and skin-sharing messages;
  - the same proxy routes.

  Unchanged Gaius clients work with either relay.
- **The same manifest.** `/relay-node/v1` keeps the Node relay's keys, order and JSON types. It adds one key:
  `runtime.implementation: "relay-node-rs/<version>"`.

Deliberate differences:

- **No registry.** The relay never registers with a relay registry. A non-blank `GAIUS_RELAY_REGISTRY_URL`
  stops it at startup with exit status 1. Run the Node relay for a registered node.
- **Private-address guard on the proxies.** The HTTP proxies refuse a target that resolves to a private address,
  checking on every redirect hop, unless `GAIUS_ALLOW_PRIVATE_TARGETS` is on. The refusal is `403 Proxy target
  resolves to a private address`.
- **Structural backpressure.** A tunnel reads TCP only when the browser queue is empty, and reads the browser
  only when the TCP queue is empty. WebSocket message boundaries follow TCP reads rather than the Node relay's
  16-frame batches. Boundaries are not part of the protocol. Node scheduler counters that have no equivalent read
  `0`.
- **No file-descriptor raise at startup**, as described under [Running in public](#running-in-public).

How parity is checked:

- `tests/oracle.rs` compares configuration parsing, target policy, skin handling, protocol profiles and frame
  splitting with outputs computed by the Node relay's own modules. `tests/oracle/generate.mjs` writes those
  outputs from the pinned snapshot in [`tests/oracle/node-reference/`](tests/oracle/node-reference/).
- `tests/http.rs` compares the manifest with a captured Node manifest.

To check that this relay still follows a newer Node relay, pass the Node relay's `dist/` directory:

```sh
node tests/oracle/generate.mjs --check --node-dist <gaius>/apps/bridge/dist
```

The Node relay's test harnesses launch whichever binary `GAIUS_RELAY_BIN` names. To run them against this
relay, build with `--features test-hooks` and point `GAIUS_RELAY_BIN` at the binary.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
node tests/oracle/generate.mjs --check    # expected oracle files still match the Node reference
cargo build --release                     # target/release/relay-node-rs
```

Run one Cargo job at a time. The `test-hooks` feature compiles in the `GAIUS_DNS_TEST_*` fixtures. Release
builds leave it off.

The real-server check for Minecraft 1.21.1 needs Java 21 and the official 1.21.1 `server.jar` (SHA-1
`59353fb40c36d304f2035d51e7d6e6baa98dc05c`, from Mojang's version manifest). It starts and stops its own
offline-mode server and relay:

```sh
(cd tests/real-server && npm ci)
GAIUS_JAVA=<jdk21-home> node tests/real-server/minecraft-1.21.1.mjs target/release/relay-node-rs <server.jar>
```

## License

MIT; see [LICENSE](LICENSE).
