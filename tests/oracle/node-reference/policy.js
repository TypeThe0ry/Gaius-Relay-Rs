import { createHash } from "node:crypto";
import { BlockList, isIP } from "node:net";

const privateNetworkBlockList = createPrivateNetworkBlockList();
// An allowedOrigins entry "*" (GAIUS_ALLOWED_ORIGINS="*") opens the relay to every page and to clients that send no
// Origin at all (non-browser clients can send any Origin anyway, so the check only ever stopped browsers). Without
// "*", a missing Origin is refused and an Origin must match an entry exactly.
export function isOriginAllowed(origin, allowedOrigins) {
    if (allowedOrigins.includes("*")) {
        return true;
    }
    if (origin === undefined) {
        return false;
    }
    return allowedOrigins.includes(origin);
}
// allowedPorts undefined: GAIUS_ALLOWED_PORTS is unset and every port is allowed (the relay's behaviour before the
// setting); otherwise the port must fall in an entry's range, or an entry is "*".
export function isPortAllowed(port, allowedPorts) {
    if (allowedPorts === undefined) {
        return true;
    }
    return allowedPorts.some((entry) => entry === "*" || (port >= entry.min && port <= entry.max));
}
export function isHostAllowed(host, allowedHosts) {
    const normalized = normalizeHost(host);
    return allowedHosts.some((entry) => {
        const allowed = normalizeHost(entry);
        if (allowed === "*") {
            return true;
        }
        if (allowed.startsWith("*.")) {
            const suffix = allowed.slice(1);
            return normalized.endsWith(suffix) && normalized.length > suffix.length;
        }
        return normalized === allowed;
    });
}
export function normalizeHost(host) {
    const trimmed = host.trim().toLowerCase();
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
        return trimmed.slice(1, -1);
    }
    return trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
}
export function isPrivateNetworkAddress(value) {
    const normalized = normalizeHost(value);
    const version = isIP(normalized);
    return version !== 0 && privateNetworkBlockList.check(
        normalized, version === 4 ? "ipv4" : "ipv6");
}
export function parseConnectRequest(text) {
    const value = JSON.parse(text);
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
        throw new TypeError("Control message must be an object");
    }
    const candidate = value;
    if (candidate.type !== "connect") {
        throw new TypeError("First control message must have type 'connect'");
    }
    if (typeof candidate.host !== "string" || candidate.host.length > 255) {
        throw new TypeError("Connect host must be a string of at most 255 chars");
    }
    if (typeof candidate.port !== "number" ||
        !Number.isInteger(candidate.port) ||
        candidate.port < 1 ||
        candidate.port > 65535) {
        throw new TypeError("Connect port must be an integer from 1 to 65535");
    }
    if (candidate.token !== undefined &&
        typeof candidate.token !== "string") {
        throw new TypeError("Connect token must be a string");
    }
    const skinDescriptor = parseSkinDescriptor(candidate.skinDescriptor);
    const host = normalizeConnectHost(candidate.host, candidate.port);
    if (host.length === 0 || (isIP(host) === 0 && !isValidDnsName(host))) {
        throw new TypeError("Connect host is not a valid IP address or DNS name");
    }
    if (skinDescriptor !== undefined &&
        !/^(?:client|server|lan-server)-[0-9a-f]{32}\.gaius-local$/u.test(host)) {
        throw new TypeError("Skin descriptor is only valid for a LAN tunnel");
    }
    return {
        type: "connect",
        host,
        port: candidate.port,
        ...(candidate.token === undefined ? {} : { token: candidate.token }),
        ...(skinDescriptor === undefined ? {} : { skinDescriptor }),
        // Skin offered for relay sharing (GAIUS_RELAY_SKIN_SHARING). It has its own field so
        // relays that predate sharing, or run with it disabled, ignore it instead of rejecting
        // the tunnel; validateRelaySkinDescriptor checks it only where sharing is enabled.
        ...(candidate.relaySkinDescriptor === undefined
            ? {} : { relaySkinDescriptor: candidate.relaySkinDescriptor }),
    };
}
// Minecraft's offline-mode player UUID: UUID.nameUUIDFromBytes("OfflinePlayer:" + name).
export function offlinePlayerUuid(username) {
    const digest = createHash("md5").update(`OfflinePlayer:${username}`, "utf8").digest();
    digest[6] = (digest[6] & 0x0f) | 0x30;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    return digest.toString("hex");
}
const uploadedSkinPrefix = "data:image/png;base64,";
const pngSignature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
/**
 * Strict check of a skin offered for relay sharing. Only an unsigned, lone uploaded
 * data:image/png SKIN (64x64 or 64x32 PNG within the browser decoder's 12,000-byte bound,
 * optional slim model) is shared, under the UUID offline mode derives from its name. Returns
 * {descriptor} or {rejected: reason}; a rejected skin never blocks the tunnel itself.
 */
export function validateRelaySkinDescriptor(value) {
    let descriptor;
    try {
        descriptor = parseSkinDescriptor(value);
    }
    catch {
        return { rejected: "invalid-descriptor" };
    }
    if (descriptor === undefined) {
        return { rejected: "invalid-descriptor" };
    }
    if (!/^[A-Za-z0-9_]{1,16}$/u.test(descriptor.username)) {
        return { rejected: "invalid-name" };
    }
    if (descriptor.uuid !== offlinePlayerUuid(descriptor.username)) {
        return { rejected: "uuid-mismatch" };
    }
    if (descriptor.signature !== "") {
        return { rejected: "signed" };
    }
    let skin;
    try {
        const textures = JSON.parse(strictBase64(descriptor.value).toString("utf8"));
        if (!exactKeys(textures, ["textures"]) || !exactKeys(textures.textures, ["SKIN"])) {
            return { rejected: "invalid-textures" };
        }
        skin = textures.textures.SKIN;
    }
    catch {
        return { rejected: "invalid-textures" };
    }
    if (!exactKeys(skin, ["url"]) && !(exactKeys(skin, ["url", "metadata"]) &&
        exactKeys(skin.metadata, ["model"]) && skin.metadata.model === "slim")) {
        return { rejected: "invalid-textures" };
    }
    if (typeof skin.url !== "string" || !skin.url.startsWith(uploadedSkinPrefix)) {
        return { rejected: "invalid-png" };
    }
    let png;
    try {
        png = strictBase64(skin.url.slice(uploadedSkinPrefix.length));
    }
    catch {
        return { rejected: "invalid-png" };
    }
    if (png.byteLength < 24 || png.byteLength > 12_000 ||
        !png.subarray(0, 8).equals(pngSignature) ||
        png.readUInt32BE(8) !== 13 || png.toString("latin1", 12, 16) !== "IHDR" ||
        png.readUInt32BE(16) !== 64 || (png.readUInt32BE(20) !== 64 && png.readUInt32BE(20) !== 32)) {
        return { rejected: "invalid-png" };
    }
    return { descriptor };
}
// Java's Base64.getDecoder() rejects what Buffer.from(..., "base64") would skip.
function strictBase64(text) {
    if (text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/u.test(text)) {
        throw new TypeError("Invalid base64");
    }
    return Buffer.from(text, "base64");
}
function exactKeys(value, keys) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
        return false;
    }
    const actual = Object.keys(value);
    return actual.length === keys.length && keys.every((key) => actual.includes(key));
}
function parseSkinDescriptor(value) {
    if (value === undefined) {
        return undefined;
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
        throw new TypeError("Skin descriptor must be an object");
    }
    const uuid = typeof value.uuid === "string" ? value.uuid.trim().toLowerCase() : "";
    const username = typeof value.username === "string" ? value.username : "";
    const textureValue = typeof value.value === "string" ? value.value : "";
    const signature = value.signature === undefined
        ? ""
        : typeof value.signature === "string" ? value.signature : null;
    if (!/^[0-9a-f]{32}$/u.test(uuid) || username.length < 1 || username.length > 16 ||
        textureValue.length < 1 || textureValue.length > 16384 || signature === null ||
        signature.length > 16384) {
        throw new TypeError("Skin descriptor is invalid or exceeds its size limit");
    }
    return { uuid, username, value: textureValue, signature };
}
function normalizeConnectHost(host, port) {
    const value = host.trim().toLowerCase();
    if (value.startsWith("[")) {
        const closingBracket = value.indexOf("]");
        if (closingBracket <= 1) {
            return value;
        }
        const remainder = value.slice(closingBracket + 1);
        if (remainder.length === 0) {
            return value.slice(1, closingBracket);
        }
        if (remainder === `:${port}`) {
            return value.slice(1, closingBracket);
        }
        return value;
    }
    const firstColon = value.indexOf(":");
    if (firstColon > 0 && firstColon === value.lastIndexOf(":")) {
        const suffix = value.slice(firstColon + 1);
        if (suffix === String(port)) {
            return value.slice(0, firstColon);
        }
    }
    return normalizeHost(value);
}
function isValidDnsName(host) {
    if (host.length > 253) {
        return false;
    }
    return host.split(".").every((label) => label.length >= 1 &&
        label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label));
}
function createPrivateNetworkBlockList() {
    const blockList = new BlockList();
    for (const [network, prefix] of [
        ["0.0.0.0", 8],
        ["10.0.0.0", 8],
        ["100.64.0.0", 10],
        ["127.0.0.0", 8],
        ["169.254.0.0", 16],
        ["172.16.0.0", 12],
        ["192.0.0.0", 24],
        ["192.0.2.0", 24],
        ["192.168.0.0", 16],
        ["198.18.0.0", 15],
        ["198.51.100.0", 24],
        ["203.0.113.0", 24],
        ["224.0.0.0", 4],
        ["240.0.0.0", 4],
    ]) {
        blockList.addSubnet(network, prefix, "ipv4");
    }
    for (const [network, prefix] of [
        ["::", 128],
        ["::1", 128],
        ["64:ff9b:1::", 48],
        ["100::", 64],
        ["2001:db8::", 32],
        ["2001:10::", 28],
        ["2001:20::", 28],
        ["fc00::", 7],
        ["fe80::", 10],
        ["ff00::", 8],
    ]) {
        blockList.addSubnet(network, prefix, "ipv6");
    }
    return blockList;
}
