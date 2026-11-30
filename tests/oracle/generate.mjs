#!/usr/bin/env node
// Reference oracle. Evaluates tests/oracle/cases/*.json
// with the Node relay's own modules and writes tests/oracle/expected/*.json, which
// the Rust tests (tests/oracle.rs) compare against. `--check` regenerates in memory
// and exits 1 on any difference, so a Node change the Rust relay does not follow
// fails the check.
//
// The Node modules come from tests/oracle/node-reference/, a pinned snapshot of the
// Node relay's dist/ (see its README). --node-dist <dir> evaluates a live Node relay
// dist/ directory instead, to check that the Rust relay still follows it.
//
//   node tests/oracle/generate.mjs [--check] [--node-dist <dir>]

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = new URL(".", import.meta.url);
const nodeDistArgument = process.argv.indexOf("--node-dist");
if (nodeDistArgument !== -1 && process.argv[nodeDistArgument + 1] === undefined) {
    console.error("usage: generate.mjs [--check] [--node-dist <dir>]");
    process.exit(2);
}
const dist = nodeDistArgument === -1
    ? new URL("node-reference/", here)
    : pathToFileURL(`${resolve(process.argv[nodeDistArgument + 1])}/`);
const { loadConfig } = await import(new URL("config.js", dist));
const policy = await import(new URL("policy.js", dist));
const { MINECRAFT_PROFILES } = await import(new URL("protocol.js", dist));
const { MinecraftFrameAccumulator } = await import(new URL("framed-stream.js", dist));

const check = process.argv.includes("--check");

async function cases(name) {
    return JSON.parse(await readFile(new URL(`cases/${name}.json`, here), "utf8"));
}

// Deterministic PRNG (mulberry32) for the generated cases.
function random(seed) {
    let state = seed >>> 0;
    return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}
const pick = (next, list) => list[Math.floor(next() * list.length)];

function outcome(run) {
    try {
        return { value: run() ?? null };
    }
    catch (error) {
        return { error: `${error.name}: ${error.message}` };
    }
}

// ---------------------------------------------------------------- config
function configExpected(input) {
    const saved = { ...process.env };
    const results = [];
    try {
        for (const testCase of input.cases) {
            for (const name of Object.keys(process.env)) {
                if (name.startsWith("GAIUS_")) delete process.env[name];
            }
            Object.assign(process.env, testCase.env);
            const result = outcome(() => JSON.parse(JSON.stringify(loadConfig())));
            results.push({ name: testCase.name, env: testCase.env, ...result });
        }
    }
    finally {
        for (const name of Object.keys(process.env)) delete process.env[name];
        Object.assign(process.env, saved);
    }
    return results;
}

// ---------------------------------------------------------------- policy
const hostAtoms = ["a", "B", "example", "com", "xn--p1ai", "-", "_", "1", "255", "::", "[", "]", ":",
    ".", " ", " ", "﻿", "*", "10", "ffff", "é", "0"];
function randomHost(next) {
    let host = "";
    const parts = 1 + Math.floor(next() * 5);
    for (let index = 0; index < parts; index++) host += pick(next, hostAtoms);
    return host;
}

function policyExpected(input) {
    const out = {
        isOriginAllowed: input.isOriginAllowed.map(([origin, list]) => ({
            origin, list, ...outcome(() => policy.isOriginAllowed(origin ?? undefined, list)) })),
        isHostAllowed: input.isHostAllowed.map(([host, list]) => ({
            host, list, ...outcome(() => policy.isHostAllowed(host, list)) })),
        isPortAllowed: input.isPortAllowed.map(([port, list]) => ({
            port, list, ...outcome(() => policy.isPortAllowed(port, list ?? undefined)) })),
        normalizeHost: input.normalizeHost.map((host) => ({ host, ...outcome(() => policy.normalizeHost(host)) })),
        isPrivateNetworkAddress: input.isPrivateNetworkAddress.map((host) => ({
            host, ...outcome(() => policy.isPrivateNetworkAddress(host)) })),
        parseConnectRequest: input.parseConnectRequest.map((text) => connectCase(text)),
    };
    const next = random(input.generated.seed);
    for (let index = 0; index < input.generated.count; index++) {
        const host = randomHost(next);
        const pattern = pick(next, ["*", host, `*.${randomHost(next)}`, randomHost(next)]);
        out.isHostAllowed.push({ host, list: [pattern], ...outcome(() => policy.isHostAllowed(host, [pattern])) });
        out.normalizeHost.push({ host, ...outcome(() => policy.normalizeHost(host)) });
        const address = pick(next, [
            `${Math.floor(next() * 256)}.${Math.floor(next() * 256)}.${Math.floor(next() * 256)}.${Math.floor(next() * 256)}`,
            `${pick(next, ["fe80", "fc00", "2001", "::ffff", "64:ff9b", "ff02"])}::${Math.floor(next() * 65536).toString(16)}`,
            host,
        ]);
        out.isPrivateNetworkAddress.push({ host: address, ...outcome(() => policy.isPrivateNetworkAddress(address)) });
        const port = pick(next, [Math.floor(next() * 70000), 1, 65535, 0, 25565, 1.5, "25565", -1]);
        const text = JSON.stringify({ type: pick(next, ["connect", "connect", "flow"]), host, port,
            ...(next() < 0.3 ? { token: pick(next, ["t", 5, null]) } : {}) });
        out.parseConnectRequest.push(connectCase(text));
    }
    return out;
}

function connectCase(text) {
    const result = outcome(() => policy.parseConnectRequest(text));
    // JSON.parse and serde word syntax errors differently; only the class is compared.
    if (result.error?.startsWith("SyntaxError:")) result.error = "SyntaxError";
    return { text, ...result };
}

// ---------------------------------------------------------------- skins
const tinyPng = (height) => {
    const png = Buffer.alloc(33);
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(png, 0);
    png.writeUInt32BE(13, 8);
    png.write("IHDR", 12, "latin1");
    png.writeUInt32BE(64, 16);
    png.writeUInt32BE(height, 20);
    return png;
};

function skinsExpected(input) {
    const out = {
        offlinePlayerUuid: input.offlinePlayerUuid.map((name) => ({
            name, ...outcome(() => policy.offlinePlayerUuid(name)) })),
        validateRelaySkinDescriptor: [],
    };
    const next = random(input.validateRelaySkinDescriptor.generated.seed);
    for (let index = 0; index < input.validateRelaySkinDescriptor.generated.count; index++) {
        const username = pick(next, ["Steve", "Alex_01", "x".repeat(16), "x".repeat(17), "bad name", "é"]);
        let png = tinyPng(pick(next, [64, 32, 48]));
        if (next() < 0.1) png = png.subarray(0, 20);
        if (next() < 0.1) png[1] = 0;
        let skin = { url: `data:image/png;base64,${png.toString("base64")}` };
        const variant = next();
        if (variant < 0.15) skin.metadata = { model: "slim" };
        else if (variant < 0.2) skin.metadata = { model: "wide" };
        else if (variant < 0.25) skin.extra = 1;
        else if (variant < 0.3) skin = { url: "http://textures.minecraft.net/x" };
        let textures = { textures: { SKIN: skin } };
        if (next() < 0.08) textures = { textures: { SKIN: skin, CAPE: skin } };
        if (next() < 0.05) textures.extra = true;
        let value = Buffer.from(JSON.stringify(textures)).toString("base64");
        if (next() < 0.05) value = value.replace(/=+$/u, "");
        if (next() < 0.05) value = `${value}*`;
        let uuid = policy.offlinePlayerUuid(username);
        const uuidVariant = next();
        if (uuidVariant < 0.1) uuid = uuid.toUpperCase();
        else if (uuidVariant < 0.15) uuid = ` ${uuid} `;
        else if (uuidVariant < 0.25) uuid = "0".repeat(32);
        else if (uuidVariant < 0.3) uuid = `${uuid.slice(0, 8)}-${uuid.slice(8)}`;
        const descriptor = { uuid, username, value };
        const signatureVariant = next();
        if (signatureVariant < 0.4) descriptor.signature = "";
        else if (signatureVariant < 0.5) descriptor.signature = "sig";
        else if (signatureVariant < 0.55) descriptor.signature = 5;
        const shape = next();
        const valueInput = shape < 0.03 ? null : shape < 0.06 ? [descriptor] : shape < 0.08 ? "x" : descriptor;
        const result = policy.validateRelaySkinDescriptor(valueInput);
        out.validateRelaySkinDescriptor.push({ input: valueInput, ...result });
    }
    return out;
}

// ---------------------------------------------------------------- frames
function framesExpected(input) {
    const all = [...input.cases];
    const next = random(input.generated.seed);
    for (let index = 0; index < input.generated.count; index++) {
        const maximum = pick(next, [1024, 16 * 1024 * 1024, 300]);
        let stream = [];
        const frames = 1 + Math.floor(next() * 6);
        for (let frame = 0; frame < frames; frame++) {
            const length = pick(next, [0, 1, 2, 127, 128, 299, 300, 301, Math.floor(next() * 600)]);
            let value = length;
            do {
                let byte = value & 0x7f;
                value >>>= 7;
                if (value !== 0) byte |= 0x80;
                stream.push(byte);
            } while (value !== 0);
            if (next() < 0.03) stream.push(0x80, 0x80, 0x80, 0x80, 0x80, 0x01);
            for (let byte = 0; byte < length; byte++) stream.push(Math.floor(next() * 256));
        }
        if (next() < 0.3) stream = stream.slice(0, Math.floor(next() * stream.length));
        const chunks = [];
        let offset = 0;
        while (offset < stream.length) {
            const size = 1 + Math.floor(next() * 40);
            chunks.push(Buffer.from(stream.slice(offset, offset + size)).toString("hex"));
            offset += size;
        }
        all.push({ name: `generated ${index}`, maximum, chunks });
    }
    return all.map((testCase) => {
        const accumulator = new MinecraftFrameAccumulator(testCase.maximum);
        const frames = [];
        let end = "incomplete";
        for (const chunk of testCase.chunks) {
            accumulator.append(Buffer.from(chunk, "hex"));
            for (;;) {
                const frame = accumulator.peekFrame();
                if (frame === null) {
                    end = "opaque";
                    break;
                }
                if (frame === undefined) break;
                frames.push({ frameBytes: frame.frameBytes, headerBytes: frame.headerBytes });
                accumulator.consumeFrame(frame);
            }
            if (end === "opaque") break;
        }
        return { ...testCase, frames, end, remaining: end === "opaque" ? null : accumulator.byteLength };
    });
}

// MINECRAFT_PROFILES plus the skin login-hello ids, which live in main.js.
function profilesExpected() {
    const main = readFileSync(new URL("main.js", dist), "utf8");
    const match = /const relaySkinLoginHelloPacketIds = new Map\((\[.*?\])\);/su.exec(main);
    if (match === null) throw new Error("main.js relaySkinLoginHelloPacketIds not found");
    const hello = new Map(JSON.parse(match[1].replace(/0x([0-9a-f]+)/giu, (_, hex) => String(parseInt(hex, 16)))));
    return MINECRAFT_PROFILES.map((profile) => ({
        ...JSON.parse(JSON.stringify(profile)),
        skinLoginHello: hello.get(profile.protocolVersion) ?? null,
    }));
}

const expected = {
    "config.json": configExpected(await cases("config")),
    "policy.json": policyExpected(await cases("policy")),
    "skins.json": skinsExpected(await cases("skins")),
    "profiles.json": profilesExpected(),
    "frames.json": framesExpected(await cases("frames")),
};

const directory = new URL("expected/", here);
let differences = 0;
await mkdir(directory, { recursive: true });
for (const [name, value] of Object.entries(expected)) {
    const text = `${JSON.stringify(value, null, 1)}\n`;
    const target = new URL(name, directory);
    if (check) {
        const current = await readFile(target, "utf8").catch(() => "");
        if (current !== text) {
            differences++;
            console.error(`oracle: ${fileURLToPath(target)} differs from the Node reference`);
        }
    }
    else {
        await writeFile(target, text);
    }
}
if (check && differences > 0) process.exit(1);
console.log(check ? "oracle: expected files match the Node reference" : "oracle: expected files written");
