// Real-server check for profile 767 (Minecraft 1.21.1) through relay-node-rs.
// The Node relay's real-server harnesses accept only 1.21.11 and 26.x, so this
// covers the in-scope version directly:
//   1. starts a fresh offline-mode vanilla 1.21.1 server in a temporary
//      directory (the official server.jar, given as the second argument or
//      GAIUS_SERVER_JAR);
//   2. starts the relay binary;
//   3. runs a status query and a real login (compression, configuration, play)
//      that stays past two server keepalives without answering them;
//   4. asserts the relay selected 767 and answered the keepalives, and the
//      server logged the join and a clean disconnect; then stops both.
//
//   (cd tests/real-server && npm ci)
//   GAIUS_JAVA=<jdk21> node tests/real-server/minecraft-1.21.1.mjs <relay-node-rs binary> [<server.jar>]
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import zlib from "node:zlib";
import { WebSocket } from "ws";

const binary = resolve(process.argv[2] ?? process.env.GAIUS_RELAY_BIN ?? "");
const java = process.env.GAIUS_JAVA ? join(process.env.GAIUS_JAVA, "bin", "java") : "java";
const serverJar = resolve(process.argv[3] ?? process.env.GAIUS_SERVER_JAR ?? "");
const stayMs = 35_000;

async function freePort() {
    const server = createServer().listen(0, "127.0.0.1");
    await once(server, "listening");
    const { port } = server.address();
    await new Promise((done) => server.close(done));
    return port;
}

async function waitFor(read, pattern, what, timeoutMs = 180_000) {
    const deadline = Date.now() + timeoutMs;
    while (!pattern.test(read())) {
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}:\n${read().slice(-2000)}`);
        await delay(250);
    }
}

const varint = (value) => {
    const out = [];
    do { let byte = value & 0x7f; value >>>= 7; if (value) byte |= 0x80; out.push(byte); } while (value);
    return Buffer.from(out);
};
const readVarint = (buffer, index) => {
    let value = 0, shift = 0, byte;
    do { if (index >= buffer.length) return null; byte = buffer[index++]; value |= (byte & 0x7f) << shift; shift += 7; } while (byte & 0x80);
    return [value >>> 0, index];
};
const string = (text) => { const bytes = Buffer.from(text); return Buffer.concat([varint(bytes.length), bytes]); };

/// Opens a tunnel and runs `onPacket(id, body, send)` per decoded packet.
function tunnel(relayPort, mcPort, intent, onPacket) {
    return new Promise((resolveTunnel, rejectTunnel) => {
        const ws = new WebSocket(`ws://127.0.0.1:${relayPort}/tunnel`, { headers: { origin: "null" } });
        const state = { threshold: -1, buffer: Buffer.alloc(0), done: false };
        const send = (id, body = Buffer.alloc(0)) => {
            const packet = Buffer.concat([varint(id), body]);
            ws.send(state.threshold >= 0
                ? Buffer.concat([varint(packet.length + 1), Buffer.from([0]), packet])
                : Buffer.concat([varint(packet.length), packet]));
        };
        const finish = (value) => { state.done = true; ws.close(); resolveTunnel(value); };
        ws.on("message", (message, binaryMessage) => {
            try { receive(message, binaryMessage); }
            catch (error) { state.done = true; ws.terminate(); rejectTunnel(error); }
        });
        const receive = (message, binaryMessage) => {
            if (!binaryMessage) {
                if (JSON.parse(message.toString()).type === "connected") {
                    send(0, Buffer.concat([varint(767), string("127.0.0.1"),
                        Buffer.from([mcPort >> 8, mcPort & 255]), varint(intent)]));
                    onPacket(null, null, send, state, finish);
                }
                return;
            }
            state.buffer = Buffer.concat([state.buffer, message]);
            for (;;) {
                const header = readVarint(state.buffer, 0);
                if (header === null) return;
                const [length, at] = header;
                if (state.buffer.length < at + length) return;
                let frame = state.buffer.subarray(at, at + length);
                state.buffer = state.buffer.subarray(at + length);
                if (state.threshold >= 0) {
                    const [dataLength, offset] = readVarint(frame, 0);
                    frame = dataLength ? zlib.inflateSync(frame.subarray(offset)) : frame.subarray(offset);
                }
                const [id, bodyAt] = readVarint(frame, 0);
                onPacket(id, frame.subarray(bodyAt), send, state, finish);
            }
        };
        ws.on("open", () => ws.send(JSON.stringify({ type: "connect", host: "127.0.0.1", port: mcPort })));
        ws.on("close", (code, reason) => { if (!state.done) rejectTunnel(new Error(`tunnel closed ${code} ${reason}`)); });
        ws.on("error", rejectTunnel);
    });
}

const work = mkdtempSync(join(tmpdir(), "relay-node-rs-1211-"));
const children = [];
try {
    const mcPort = await freePort();
    const relayPort = await freePort();
    copyFileSync(serverJar, join(work, "server.jar"));
    writeFileSync(join(work, "eula.txt"), "eula=true\n");
    writeFileSync(join(work, "server.properties"), [
        "online-mode=false", `server-port=${mcPort}`, "server-ip=127.0.0.1",
        "level-type=minecraft\\:flat", "max-players=4", "spawn-protection=0", "",
    ].join("\n"));
    let serverLog = "";
    const server = spawn(java, ["-Xmx1G", "-jar", "server.jar", "nogui"], { cwd: work, stdio: ["pipe", "pipe", "pipe"] });
    children.push(server);
    server.stdout.on("data", (data) => { serverLog += data; });
    server.stderr.on("data", (data) => { serverLog += data; });
    await waitFor(() => serverLog, /Done \(/u, "the server");
    assert.match(serverLog, /Starting minecraft server version 1\.21\.1\b/u);

    let relayLog = "";
    const relay = spawn(binary, ["node"], {
        env: { PATH: process.env.PATH, GAIUS_BRIDGE_HOST: "127.0.0.1", GAIUS_BRIDGE_PORT: String(relayPort),
            GAIUS_ALLOWED_ORIGINS: "null", GAIUS_ALLOWED_HOSTS: "127.0.0.1" },
        stdio: ["pipe", "pipe", "pipe"],
    });
    children.push(relay);
    relay.stdout.on("data", (data) => { relayLog += data; });
    relay.stderr.on("data", (data) => { relayLog += data; });
    await waitFor(() => relayLog, /listening on/u, "the relay", 10_000);

    const status = await tunnel(relayPort, mcPort, 1, (id, body, send, state, finish) => {
        if (id === null) return send(0);
        if (id === 0) {
            const [length, at] = readVarint(body, 0);
            finish(JSON.parse(body.subarray(at, at + length).toString()));
        }
    });
    assert.deepEqual(status.version, { name: "1.21.1", protocol: 767 });

    const events = [];
    let phase = "login";
    await tunnel(relayPort, mcPort, 2, (id, body, send, state, finish) => {
        if (id === null) return send(0, Buffer.concat([string("GaiusRelayRs767"), Buffer.alloc(16)]));
        if (phase === "login") {
            if (id === 3) { state.threshold = readVarint(body, 0)[0]; events.push(`compression ${state.threshold}`); }
            else if (id === 2) { events.push("login success"); send(3); phase = "configuration"; }
            else assert.fail(`unexpected login packet ${id}`);
        }
        else if (phase === "configuration") {
            if (id === 0x0e) send(0x07, varint(0));
            else if (id === 0x04) assert.fail("a configuration keepalive reached the client");
            else if (id === 0x02) assert.fail("configuration disconnect");
            else if (id === 0x03) {
                send(0x03);
                phase = "play";
                events.push("play");
                setTimeout(() => { events.push("stayed"); finish(); }, stayMs);
            }
        }
        else if (id === 0x26) assert.fail("a play keepalive reached the client");
        else if (id === 0x1d) assert.fail(`play disconnect ${body.toString("latin1").slice(0, 200)}`);
    });
    assert.deepEqual(events, ["compression 256", "login success", "play", "stayed"]);

    const manifest = await fetch(`http://127.0.0.1:${relayPort}/relay-node/v1`).then((response) => response.json());
    assert.equal(manifest.runtime.profilesSelected767, 2);
    assert.ok(manifest.runtime.proxiedKeepAlives767Play >= 2, `keepalives: ${manifest.runtime.proxiedKeepAlives767Play}`);
    await waitFor(() => serverLog, /GaiusRelayRs767 left the game/u, "the disconnect", 10_000);
    assert.match(serverLog, /GaiusRelayRs767 joined the game/u);
    assert.doesNotMatch(serverLog, /Timed out/u);
    console.log(JSON.stringify({ ok: true, status: status.version, events,
        proxiedKeepAlives767Play: manifest.runtime.proxiedKeepAlives767Play,
        implementation: manifest.runtime.implementation }));
}
finally {
    for (const child of children.reverse()) {
        if (child.exitCode !== null) continue;
        if (child.spawnfile === java) child.stdin.write("stop\n"); else child.kill("SIGTERM");
        await Promise.race([once(child, "exit"), delay(15_000).then(() => child.kill("SIGKILL"))]);
    }
    rmSync(work, { recursive: true, force: true });
}
