/**
 * Shared fixture + recording builders for the capture normaliser tests.
 *
 * Real-capture material: the oracle-140 first flights are genuine Chrome 140
 * ClientHello records captured against the local capture server (hostname
 * capture.test), stored as whitespace-wrapped hex. Everything else here is
 * synthetic and built in-test.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(here, "..", "fixtures", "capture");

/** Read a wrapped-hex fixture file as raw bytes. */
export function fixtureBytes(name: string): Uint8Array {
    return hexToBytes(fixtureHex(name));
}

/** Read a wrapped-hex fixture file as one lowercase hex string. */
export function fixtureHex(name: string): string {
    return readFileSync(join(fixturesDir, name), "utf8")
        .split("\n")
        .join("")
        .trim();
}

export function hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16)!;
    }
    return bytes;
}

export function bytesToHexString(bytes: Uint8Array): string {
    let out = "";
    for (const byte of bytes) {
        out += byte.toString(16).padStart(2, "0");
    }
    return out;
}

// --- recording (JSONL) builders ------------------------------------------

/** The recording header line every JSONL document starts with. */
export function headerLine(hostname = "capture.test"): string {
    return JSON.stringify({
        type: "recordingHeader",
        formatVersion: 1,
        hostname,
        startedAtIso: "2026-11-28T00:00:00.000Z",
    });
}

export function segmentLine(connection: number, dir: "C->S" | "S->C", bytes: Uint8Array): string {
    return JSON.stringify({
        type: "segment",
        connection,
        dir,
        tMs: 1,
        wallMs: 1,
        len: bytes.length,
        hex: bytesToHexString(bytes),
    });
}

export function remoteSettingsLine(
    session: number,
    settings: readonly (readonly [string, number])[],
): string {
    return JSON.stringify({ type: "h2RemoteSettings", session, remotePort: 50001, tMs: 2, settings });
}

export function headersLine(
    session: number,
    order: readonly string[],
    kv: Readonly<Record<string, string | string[]>>,
): string {
    return JSON.stringify({ type: "h2Headers", session, remotePort: 50001, tMs: 3, order, kv });
}

export function keylogLine(session: number, line: string): string {
    return JSON.stringify({ type: "keylogLine", session, tMs: 4, line });
}

export function serverErrorLine(phase: string, message: string): string {
    return JSON.stringify({ type: "h2ServerError", tMs: 5, phase, message });
}

export function connectionClosedLine(connection: number): string {
    return JSON.stringify({ type: "connectionClosed", connection, tMs: 6 });
}

/** Recording of one connection whose first client-to-server segment is `firstFlight`. */
export function singleConnectionRecording(firstFlight: Uint8Array, connection = 1): string {
    return [headerLine(), segmentLine(connection, "C->S", firstFlight)].join("\n") + "\n";
}

/** A manifest carrying exactly the fields the normaliser consumes. */
export function captureManifest(overrides: {
    platform?: string;
    arch?: string;
    nodeVersion?: string;
    chromeUsed?: boolean;
    chromeVersion?: string | null;
    outcome?: Record<string, unknown>;
}): Record<string, unknown> {
    return {
        formatVersion: 1,
        captureDateIso: "2026-11-28T00:00:00.000Z",
        platform: overrides.platform ?? "darwin-arm64",
        arch: overrides.arch ?? "arm64",
        nodeVersion: overrides.nodeVersion ?? "v26.5.0",
        chrome: {
            used: overrides.chromeUsed ?? true,
            version: "chromeVersion" in overrides ? (overrides.chromeVersion ?? null) : "140.0.7339.207",
            binaryPath: "/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            flags: ["--headless=new"],
        },
        server: {},
        streams: { clientToServerSha256: "aa".repeat(32), serverToClientSha256: "bb".repeat(32) },
        files: {},
        outcome: overrides.outcome ?? { kind: "completed" },
        totals: {
            connections: 1,
            segmentsC2S: 1,
            segmentsS2C: 0,
            bytesC2S: 1,
            bytesS2C: 0,
            h2Sessions: 0,
            h2Requests: 0,
        },
    };
}

// --- synthetic ClientHello builder ---------------------------------------

export interface SyntheticExtension {
    /** 16-bit extension type. */
    readonly type: number;
    /** Extension data as lowercase hex (no type/length prefix). */
    readonly dataHex: string;
}

function u16(value: number): string {
    return value.toString(16).padStart(4, "0");
}

/**
 * Assemble a full TLS record carrying one ClientHello handshake message.
 *
 * Fields are pattern-filled (repeating hex digits) so tests can flip single
 * bytes and assert on exact mask offsets.
 */
export function syntheticClientHelloRecord(options: {
    /** Cipher suites in wire order. */
    readonly ciphers: readonly number[];
    /** Extensions in wire order (PSK-last is the caller's business). */
    readonly extensions: readonly SyntheticExtension[];
    /** Session id byte count (default 32, the TLS 1.3 compatibility value). */
    readonly sessionIdLength?: number;
    readonly randomHex?: string;
    readonly sessionIdHex?: string;
    readonly legacyVersion?: string;
}): Uint8Array {
    const randomHex = options.randomHex ?? "11".repeat(32);
    const sessionIdHex = options.sessionIdHex ?? "22".repeat(options.sessionIdLength ?? 32);
    const sessionIdLength = sessionIdHex.length / 2;
    const legacyVersion = options.legacyVersion ?? "0303";

    const ciphersHex = options.ciphers.map(u16).join("");
    const extensionsHex = options.extensions
        .map((extension) => u16(extension.type) + u16(extension.dataHex.length / 2) + extension.dataHex)
        .join("");

    const body =
        legacyVersion +
        randomHex +
        sessionIdLength.toString(16).padStart(2, "0") +
        sessionIdHex +
        u16(ciphersHex.length / 2) +
        ciphersHex +
        "01" + // one compression method
        "00" + // null compression
        u16(extensionsHex.length / 2) +
        extensionsHex;

    const message = "01" + Math.floor(body.length / 2).toString(16).padStart(6, "0") + body;
    const record = "16" + "0301" + Math.floor(message.length / 2).toString(16).padStart(4, "0") + message;
    return hexToBytes(record);
}

/** A Chrome-140-shaped synthetic extension set: SNI + ALPN + key_share + GREASE + versions. */
export function chromeLikeExtensions(): readonly SyntheticExtension[] {
    return [
        { type: 0x0000, dataHex: "000f00000c636170747572652e74657374" }, // SNI capture.test
        { type: 0x0005, dataHex: "0100000000" }, // status_request
        { type: 0x000a, dataHex: "000a" + u16(0x1a1a) + "11ec001d00170018" }, // groups, GREASE first
        { type: 0x0010, dataHex: "000c02683208687474702f312e31" }, // alpn h2,http/1.1
        { type: 0x1a1a, dataHex: "" }, // GREASE extension
        { type: 0x002b, dataHex: "06" + u16(0x0a0a) + "03040303" }, // versions, GREASE first
        {
            type: 0x0033,
            dataHex:
                u16(4 + 1 + 4 + 32) +
                u16(0x1a1a) +
                u16(1) +
                "7e" + // GREASE 1-byte share value
                u16(0x001d) +
                u16(32) +
                "ab".repeat(32), // x25519 share value
        },
    ];
}
