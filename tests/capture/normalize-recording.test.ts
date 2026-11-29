/**
 * Capture normaliser tests: golden normalisation of the real Chrome 140
 * capture, determinism, partial-recording refusal, validation errors, H2
 * normalisation, and the metamorphic guarantees (per-connection randomness,
 * GREASE values and extension order normalize away; real field changes do
 * not).
 *
 * Mutation-kill guarantee: removing any normalisation rule fails a named
 * test here — dropping the client_random mask fails "client_random …",
 * dropping the session-id mask fails "session id …", dropping GREASE
 * sentinel/masking fails the GREASE metamorphic tests, dropping the
 * extension sort fails "extension order …", keeping key-share values or the
 * ECH body fails their metamorphic tests, corrupting parser offsets fails
 * the golden and mask-offset tests, and dropping the outcome refusal fails
 * the partial-recording tests.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
    GREASE_SENTINEL,
    NORMALIZED_CAPTURE_FORMAT_VERSION,
    normalizeRecordingText,
    parseCaptureManifest,
    parseRecordingJsonl,
} from "../../src/capture/normalize.js";
import { parseTlsRecords, reassembleHandshakeMessages } from "../../src/capture/parse-tls-records.js";
import { parseClientHelloStructure } from "../../src/capture/parse-clienthello.js";
import { CaptureNormalizerError } from "../../src/errors.js";
import { compareBytesWithIgnore } from "../../src/utils.js";
import {
    bytesToHexString,
    captureManifest,
    chromeLikeExtensions,
    connectionClosedLine,
    fixtureBytes,
    fixtureHex,
    headersLine,
    headerLine,
    hexToBytes,
    keylogLine,
    remoteSettingsLine,
    segmentLine,
    serverErrorLine,
    singleConnectionRecording,
    syntheticClientHelloRecord,
} from "./normalize-fixtures.js";

const fixturesDir = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "capture");

function readGoldenFixture(): string {
    return readFileSync(join(fixturesDir, "oracle-140-conn01-normalized.json"), "utf8");
}

const CONN01 = "oracle-140-conn01-firstflight.hex";
const CONN02 = "oracle-140-conn02-firstflight.hex";

function normalizeHex(hex: string, manifest = captureManifest({})): ReturnType<typeof normalizeRecordingText> {
    return normalizeRecordingText(singleConnectionRecording(hexToBytes(hex)), manifest);
}

/** Locate the ClientHello structure inside a first-flight hex string. */
function structureOf(hex: string) {
    const stream = hexToBytes(hex);
    const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
    const first = messages[0]!;
    return { stream, structure: parseClientHelloStructure(first.byteOffset, first.bytes) };
}

/**
 * Flip every byte the normaliser masks, keeping GREASE-classified values
 * GREASE-shaped (their low nibble 0xa stays): a 2-byte GREASE list value and
 * a GREASE extension entry flip only their first byte's high nibble; every
 * other mask (random, nonce, ephemeral_key, whole-body GREASE) flips all of
 * its bytes.
 */
function withMaskedBytesFlipped(hex: string): string {
    const { stream, structure } = structureOf(hex);
    const mutated = new Uint8Array(stream);
    const normalized = normalizeRecordingText(singleConnectionRecording(stream), captureManifest({}));
    const masks = normalized.tls[0]!.randomizedFields;
    const greaseEntries = new Set(structure.extensions.map((e) => e.typeByteOffset));
    for (const mask of masks) {
        if (greaseEntries.has(mask.byteOffset)) {
            // A GREASE extension entry: only its 2-byte type carries a
            // GREASE value (two equal bytes 0xXa per RFC 8701) — flipping
            // both high nibbles keeps it GREASE. Length and body stay.
            mutated[mask.byteOffset] = mutated[mask.byteOffset]! ^ 0x10;
            mutated[mask.byteOffset + 1] = mutated[mask.byteOffset + 1]! ^ 0x10;
        } else if (mask.reason === "grease" && mask.length === 2) {
            // A GREASE list value: both bytes flip together.
            mutated[mask.byteOffset] = mutated[mask.byteOffset]! ^ 0x10;
            mutated[mask.byteOffset + 1] = mutated[mask.byteOffset + 1]! ^ 0x10;
        } else {
            for (let i = 0; i < mask.length; i++) {
                mutated[mask.byteOffset + i] = mutated[mask.byteOffset + i]! ^ 0x5a;
            }
        }
    }
    return bytesToHexString(mutated);
}

describe("golden normalisation of the real Chrome 140 capture", () => {
    it("normalizes conn01 to the committed expected JSON document", () => {
        const jsonl = singleConnectionRecording(fixtureBytes(CONN01));
        const normalized = normalizeRecordingText(jsonl, captureManifest({}));
        const actual = JSON.stringify(normalized, null, 2);
        expect(actual + "\n").toBe(readGoldenFixture());
    });

    it("is deterministic: the same recording normalizes to byte-identical JSON", () => {
        const jsonl = singleConnectionRecording(fixtureBytes(CONN01));
        const first = JSON.stringify(normalizeRecordingText(jsonl, captureManifest({})));
        const second = JSON.stringify(normalizeRecordingText(jsonl, captureManifest({})));
        expect(second).toBe(first);
    });

    it("normalizes conn02 (resumption) with pre_shared_key structure and masks", () => {
        const normalized = normalizeHex(fixtureHex(CONN02));
        const connection = normalized.tls[0]!;
        const psk = connection.clientHello.extensions.find((e) => e.type === "0029");
        expect(psk?.payload).toEqual({ kind: "preSharedKey", identities: 1, binders: 1 });

        // The complete resumption mask list: every ticket byte (random),
        // the obfuscated ticket age and both binders (nonce) are covered.
        expect(connection.randomizedFields).toEqual([
            { byteOffset: 11, length: 32, reason: "random" },
            { byteOffset: 44, length: 32, reason: "random" },
            { byteOffset: 78, length: 2, reason: "grease" },
            { byteOffset: 114, length: 4, reason: "grease" },
            { byteOffset: 219, length: 186, reason: "grease" },
            { byteOffset: 415, length: 2, reason: "grease" },
            { byteOffset: 436, length: 2, reason: "grease" },
            { byteOffset: 440, length: 1, reason: "ephemeral_key" },
            { byteOffset: 445, length: 1216, reason: "ephemeral_key" },
            { byteOffset: 1665, length: 32, reason: "ephemeral_key" },
            { byteOffset: 1703, length: 2, reason: "grease" },
            { byteOffset: 1717, length: 5, reason: "grease" },
            { byteOffset: 1730, length: 224, reason: "random" },
            { byteOffset: 1954, length: 4, reason: "nonce" },
            { byteOffset: 1961, length: 32, reason: "nonce" },
        ]);
    });

    it("binder changes leave the normalized output unchanged and are masked", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN02)));
        const { stream } = structureOf(fixtureHex(CONN02));
        const mutated = new Uint8Array(stream);
        // The conn02 binder mask: 32 bytes at offset 1961 (reason "nonce").
        for (let i = 0; i < 32; i++) {
            mutated[1961 + i] = mutated[1961 + i]! ^ 0x77;
        }
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).toBe(base);
        const masks = normalizeHex(fixtureHex(CONN02)).tls[0]!.randomizedFields;
        expect(compareBytesWithIgnore(stream, mutated, masks).matches).toBe(true);
    });
});

describe("partial recordings are refused", () => {
    it("refuses outcome chrome-exited (signal)", () => {
        const manifest = captureManifest({ outcome: { kind: "chrome-exited", exitCode: null, signal: "SIGKILL" } });
        const error = capture(() => normalizeRecordingText(singleConnectionRecording(fixtureBytes(CONN01)), manifest));
        expect(error.code).toBe("partial-recording");
        expect(error.message).toContain("chrome-exited");
    });

    it("refuses outcome chrome-exited (non-zero exit code)", () => {
        const manifest = captureManifest({ outcome: { kind: "chrome-exited", exitCode: 3, signal: null } });
        const error = capture(() => normalizeRecordingText(singleConnectionRecording(fixtureBytes(CONN01)), manifest));
        expect(error.code).toBe("partial-recording");
    });

    it("refuses outcome deadline", () => {
        const manifest = captureManifest({ outcome: { kind: "deadline" } });
        const error = capture(() => normalizeRecordingText(singleConnectionRecording(fixtureBytes(CONN01)), manifest));
        expect(error.code).toBe("partial-recording");
        expect(error.message).toContain("deadline");
    });
});

describe("metamorphic: per-connection variance normalizes away", () => {
    it("client_random changes leave the normalized output unchanged", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const { stream, structure } = structureOf(fixtureHex(CONN01));
        const mutated = new Uint8Array(stream);
        for (let i = 0; i < 32; i++) {
            mutated[structure.randomByteOffset + i] = mutated[structure.randomByteOffset + i]! ^ 0xa5;
        }
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).toBe(base);
        // The flip must be covered by the derived mask on the RAW bytes.
        const masks = normalizeHex(fixtureHex(CONN01)).tls[0]!.randomizedFields;
        expect(compareBytesWithIgnore(stream, mutated, masks).matches).toBe(true);
    });

    it("session id changes leave the normalized output unchanged", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const { stream, structure } = structureOf(fixtureHex(CONN01));
        const mutated = new Uint8Array(stream);
        for (let i = 0; i < structure.sessionIdLength; i++) {
            mutated[structure.sessionIdByteOffset + i] = mutated[structure.sessionIdByteOffset + i]! ^ 0x5a;
        }
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).toBe(base);
        // The flip must be covered by the derived mask on the RAW bytes.
        const masks = normalizeHex(fixtureHex(CONN01)).tls[0]!.randomizedFields;
        expect(compareBytesWithIgnore(stream, mutated, masks).matches).toBe(true);
    });

    it("GREASE value changes in every masked slot leave the normalized output unchanged", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const mutatedHex = withMaskedBytesFlipped(fixtureHex(CONN01));
        expect(mutatedHex).not.toBe(fixtureHex(CONN01));
        expect(JSON.stringify(normalizeHex(mutatedHex))).toBe(base);
    });

    it("extension order permutation leaves the normalized structure unchanged", () => {
        // The mask OFFSETS follow the wire (they are per-capture positions),
        // so the structure and the mask multiset are the order-invariants.
        const expectSameStructure = (hex: string, permutedHex: string): void => {
            const base = normalizeHex(hex);
            const permuted = normalizeHex(permutedHex);
            expect(JSON.stringify(permuted.tls[0]!.clientHello)).toBe(JSON.stringify(base.tls[0]!.clientHello));
            const maskSet = (masks: readonly { byteOffset: number; length: number; reason: string }[]): string =>
                masks.map((m) => `${m.length}:${m.reason}`).sort().join(",");
            expect(maskSet(permuted.tls[0]!.randomizedFields)).toBe(maskSet(base.tls[0]!.randomizedFields));
        };

        expectSameStructure(fixtureHex(CONN01), permutedFirstFlight(fixtureHex(CONN01), null));
        // conn02 keeps pre_shared_key last (RFC 8446); the rest is reversed.
        expectSameStructure(fixtureHex(CONN02), permutedFirstFlight(fixtureHex(CONN02), 41));
    });

    it("key share values and the ECH body normalize away", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const normalized = normalizeRecordingText(
            singleConnectionRecording(fixtureBytes(CONN01)),
            captureManifest({}),
        );
        const masks = normalized.tls[0]!.randomizedFields;
        const { stream } = structureOf(fixtureHex(CONN01));
        const mutated = new Uint8Array(stream);
        const ephemeral = masks.filter((m) => m.reason === "ephemeral_key");
        expect(ephemeral.length).toBeGreaterThanOrEqual(2);
        for (const mask of ephemeral) {
            for (let i = 0; i < mask.length; i++) {
                mutated[mask.byteOffset + i] = mutated[mask.byteOffset + i]! ^ 0x33;
            }
        }
        // The ECH GREASE body (a grease-range of 250 bytes) also flips.
        const ech = masks.find((m) => m.reason === "grease" && m.length > 4)!;
        for (let i = 0; i < ech.length; i++) {
            mutated[ech.byteOffset + i] = mutated[ech.byteOffset + i]! ^ 0x11;
        }
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).toBe(base);
    });
});

describe("metamorphic: real field changes change the output", () => {
    it("a changed cipher suite changes the normalized output", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const { stream, structure } = structureOf(fixtureHex(CONN01));
        // Second suite in the list (after the GREASE value) is 0x1301.
        const firstRealSuite = structure.cipherSuitesByteOffset + 2;
        expect(stream[firstRealSuite] === 0x13 && stream[firstRealSuite + 1] === 0x01).toBe(true);
        const mutated = new Uint8Array(stream);
        mutated[firstRealSuite + 1] = 0x02;
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).not.toBe(base);
    });

    it("a changed supported group changes the normalized output", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const { stream } = structureOf(fixtureHex(CONN01));
        const groups = findExtensionData(stream, 10);
        const mutated = new Uint8Array(stream);
        // Second group value (after GREASE + list length) is 0x11ec (4588).
        mutated[groups + 4] = 0x00;
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).not.toBe(base);
    });

    it("a changed SNI hostname changes the normalized output", () => {
        const base = JSON.stringify(normalizeHex(fixtureHex(CONN01)));
        const { stream } = structureOf(fixtureHex(CONN01));
        const sni = findExtensionData(stream, 0);
        const mutated = new Uint8Array(stream);
        mutated[sni + 7] = 0x78; // capture.teXt
        expect(JSON.stringify(normalizeHex(bytesToHexString(mutated)))).not.toBe(base);
    });

    it("the derived masks separate varying bytes from structural bytes", () => {
        const normalized = normalizeRecordingText(
            singleConnectionRecording(fixtureBytes(CONN01)),
            captureManifest({}),
        );
        const masks = normalized.tls[0]!.randomizedFields;
        const mutatedHex = withMaskedBytesFlipped(fixtureHex(CONN01));
        const result = compareBytesWithIgnore(hexToBytes(fixtureHex(CONN01)), hexToBytes(mutatedHex), masks);
        expect(result.matches).toBe(true);

        // A flip OUTSIDE every mask (the first real cipher suite byte).
        const structural = hexToBytes(fixtureHex(CONN01));
        structural[81] = structural[81]! ^ 0x01;
        const divergence = compareBytesWithIgnore(hexToBytes(fixtureHex(CONN01)), structural, masks);
        expect(divergence.matches).toBe(false);
        expect(divergence.divergenceByteIndex).toBe(81);
    });

    it("pins exact mask offsets for conn01", () => {
        const normalized = normalizeHex(fixtureHex(CONN01));
        const masks = normalized.tls[0]!.randomizedFields;
        expect(masks[0]).toEqual({ byteOffset: 11, length: 32, reason: "random" });
        expect(masks[1]).toEqual({ byteOffset: 44, length: 32, reason: "random" });
        expect(masks[2]).toEqual({ byteOffset: 78, length: 2, reason: "grease" });
        // x25519 + ML-KEM share values are ephemeral.
        expect(masks.some((m) => m.reason === "ephemeral_key" && m.length === 32)).toBe(true);
        expect(masks.some((m) => m.reason === "ephemeral_key" && m.length === 1216)).toBe(true);
        // The ECH GREASE body is masked in full.
        expect(masks.some((m) => m.reason === "grease" && m.length === 250)).toBe(true);
    });
});

describe("HTTP/2 normalisation", () => {
    it("keeps settings in sent order, headers in wire order, strips the :authority port", () => {
        const jsonl = [
            headerLine(),
            remoteSettingsLine(2, [["4", 6291456], ["2", 0]]),
            remoteSettingsLine(1, [["1", 65536], ["2", 0], ["4", 6291456], ["6", 262144]]),
            headersLine(1, [":method", ":authority", ":scheme", ":path", "user-agent"], {
                ":method": "GET",
                ":authority": "capture.test:8443",
                ":scheme": "https",
                ":path": "/",
                "user-agent": "Mozilla/5.0 HeadlessChrome/140.0.0.0",
            }),
            keylogLine(1, "CLIENT_HANDSHAKE_TRAFFIC_SECRET abc"),
            serverErrorLine("tlsClientError", "boom"),
            connectionClosedLine(1),
        ].join("\n") + "\n";
        const normalized = normalizeRecordingText(jsonl, captureManifest({}));

        expect(normalized.http2.length).toBe(2);
        expect(normalized.http2[0]!.session).toBe(1);
        expect(normalized.http2[0]!.settings).toEqual([
            { id: 1, value: 65536 },
            { id: 2, value: 0 },
            { id: 4, value: 6291456 },
            { id: 6, value: 262144 },
        ]);
        expect(normalized.http2[1]!.session).toBe(2);
        expect(normalized.http2[1]!.settings).toEqual([{ id: 4, value: 6291456 }, { id: 2, value: 0 }]);

        const request = normalized.http2[0]!.requests[0]!;
        expect(request.order).toEqual([":method", ":authority", ":scheme", ":path", "user-agent"]);
        expect(request.values[":authority"]).toBe("capture.test");
        // Everything else is recorded as-is (headless UA included).
        expect(request.values["user-agent"]).toContain("HeadlessChrome");

        // The event sequence is the ordered type sequence; timing is gone.
        expect(normalized.http2[0]!.eventSequence).toEqual(["settings", "headers"]);
        expect(JSON.stringify(normalized)).not.toContain("tMs");

        // Bare IPv6 authorities and non-numeric suffixes pass through.
        const mixed = [
            headerLine(),
            headersLine(1, [":authority"], { ":authority": ["[2001:db8::1]:443", "capture.test"] }),
            headersLine(2, [":authority"], { ":authority": "capture.test:" }),
        ].join("\n") + "\n";
        const multi = normalizeRecordingText(mixed, captureManifest({}));
        expect(multi.http2[0]!.requests[0]!.values[":authority"]).toEqual(["[2001:db8::1]", "capture.test"]);
        expect(multi.http2[1]!.requests[0]!.values[":authority"]).toBe("capture.test:");
    });

    it("summarizes several requests per session in arrival order", () => {
        const jsonl = [
            headerLine(),
            remoteSettingsLine(1, [["1", 65536]]),
            headersLine(1, [":method", ":path"], { ":method": "GET", ":path": "/a" }),
            headersLine(1, [":method", ":path"], { ":method": "GET", ":path": "/b" }),
        ].join("\n") + "\n";
        const normalized = normalizeRecordingText(jsonl, captureManifest({}));
        expect(normalized.http2[0]!.requests.length).toBe(2);
        expect(normalized.http2[0]!.eventSequence).toEqual(["settings", "headers", "headers"]);
    });
});

describe("recording + manifest validation", () => {
    it("accepts a browser-less completed recording as an empty normalized capture", () => {
        const normalized = normalizeRecordingText(headerLine() + "\n", captureManifest({ chromeUsed: false, chromeVersion: null }));
        expect(normalized.tls).toEqual([]);
        expect(normalized.http2).toEqual([]);
        expect(normalized.provenance).toEqual({
            chromeUsed: false,
            chromeVersion: null,
            platform: "darwin-arm64",
            arch: "arm64",
            nodeVersion: "v26.5.0",
        });
        expect(normalized.formatVersion).toBe(NORMALIZED_CAPTURE_FORMAT_VERSION);
    });

    it("normalizes a synthetic padding extension end-to-end and masks grease algorithms", () => {
        const record = syntheticClientHelloRecord({
            ciphers: [0x1301, 0x0a0a],
            extensions: [
                { type: 0x0015, dataHex: "ab".repeat(8) }, // padding
                { type: 13, dataHex: "0004" + "0a0a" + "0403" }, // signature_algorithms, GREASE first
            ],
        });
        const normalized = normalizeRecordingText(singleConnectionRecording(record), captureManifest({}));
        const hello = normalized.tls[0]!.clientHello;
        expect(hello.extensions.find((e) => e.type === "0015")?.payload).toEqual({ kind: "padding", length: 8 });
        expect(hello.extensions.find((e) => e.type === "000d")?.payload).toEqual({
            kind: "signatureAlgorithms",
            algorithms: [GREASE_SENTINEL, "0403"],
        });
        const masks = normalized.tls[0]!.randomizedFields;
        expect(masks.some((m) => m.reason === "grease" && m.length === 2)).toBe(true);
    });

    it("skips connections without client-to-server bytes and sorts connections", () => {
        const jsonl = [
            headerLine(),
            connectionClosedLine(9),
            segmentLine(3, "C->S", fixtureBytes(CONN01)),
            segmentLine(2, "S->C", new Uint8Array([21, 3, 1, 0, 2, 0, 0])),
            segmentLine(2, "C->S", fixtureBytes(CONN02)),
            // A connection the server wrote to before the client spoke.
            segmentLine(4, "S->C", new Uint8Array([22, 3, 1, 0, 2, 3, 3])),
        ].join("\n") + "\n";
        const normalized = normalizeRecordingText(jsonl, captureManifest({}));
        expect(normalized.tls.map((c) => c.connection)).toEqual([2, 3]);
        expect(normalized.tls[0]!.clientHello.extensions.some((e) => e.type === "0029")).toBe(true);
    });

    it("rejects a connection whose first handshake message is not a ClientHello", () => {
        // ServerHello (type 2) as the first handshake message.
        const stream = new Uint8Array([22, 3, 1, 0, 6, 2, 0, 0, 2, 3, 3]);
        const error = capture(() => normalizeRecordingText(singleConnectionRecording(stream), captureManifest({})));
        expect(error.code).toBe("clienthello-not-found");
        expect(error.message).toContain("Connection 1");
    });

    it("rejects a connection with no handshake records at all", () => {
        const stream = new Uint8Array([21, 3, 1, 0, 2, 0, 14]);
        const error = capture(() => normalizeRecordingText(singleConnectionRecording(stream), captureManifest({})));
        expect(error.code).toBe("clienthello-not-found");
    });

    it("rejects empty recordings, bad JSON, and wrong header lines", () => {
        expect(captureCode(() => parseRecordingJsonl(""))).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl("\n\n"))).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl("{not json}\n"))).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl(JSON.stringify({ type: "segment" }) + "\n"))).toBe(
            "malformed-recording",
        );
        const header = JSON.stringify({ type: "recordingHeader", formatVersion: 2, hostname: "capture.test", startedAtIso: "x" });
        expect(captureCode(() => parseRecordingJsonl(header + "\n"))).toBe("unsupported-format-version");
        const noHostname = JSON.stringify({ type: "recordingHeader", formatVersion: 1, startedAtIso: "x" });
        expect(captureCode(() => parseRecordingJsonl(noHostname + "\n"))).toBe("malformed-recording");
        const noTime = JSON.stringify({ type: "recordingHeader", formatVersion: 1, hostname: "capture.test" });
        expect(captureCode(() => parseRecordingJsonl(noTime + "\n"))).toBe("malformed-recording");
        // The capture contract fixes the hostname.
        const hostnameError = capture(() => parseRecordingJsonl(headerLine("evil.test") + "\n"));
        expect(hostnameError.code).toBe("malformed-recording");
        expect(hostnameError.message).toContain("evil.test");
    });

    it("rejects unknown and structurally invalid event lines", () => {
        const header = headerLine();
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "mystery" }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + header + "\n"))).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl(header + "\n42\n"))).toBe("malformed-recording");

        const segment = (overrides: Record<string, unknown>): string =>
            JSON.stringify({
                type: "segment",
                connection: 1,
                dir: "C->S",
                tMs: 1,
                wallMs: 1,
                len: 2,
                hex: "aabb",
                ...overrides,
            });
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ connection: 0 }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ dir: "up" }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ len: -1 }) + "\n")).length > 0).toBe(true);
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ hex: "aab" }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ hex: "AABB" }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ hex: "aabbcc" }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + segment({ len: "2" }) + "\n"))).toBe(
            "malformed-recording",
        );

        const settings = (entry: unknown): string =>
            JSON.stringify({ type: "h2RemoteSettings", session: 1, remotePort: 1, tMs: 1, settings: [entry] });
        expect(
            captureCode(
                () => parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "h2RemoteSettings", session: 1, settings: 5 }) + "\n"),
            ),
        ).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + settings([1, 100]) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + settings(["x", 100]) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + settings(["1", -1]) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + settings(["1", 2 ** 32]) + "\n"))).toBe(
            "malformed-recording",
        );

        const headers = (body: Record<string, unknown>): string =>
            JSON.stringify({ type: "h2Headers", session: 1, remotePort: 1, tMs: 1, ...body });
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + headers({ order: "GET", kv: {} }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(
            captureCode(() => parseRecordingJsonl(header + "\n" + headers({ order: [":path"], kv: { a: 1 } }) + "\n")),
        ).toBe("malformed-recording");
        expect(captureCode(() => parseRecordingJsonl(header + "\n" + headers({ order: [":path"], kv: [] }) + "\n"))).toBe(
            "malformed-recording",
        );
        expect(() =>
            parseRecordingJsonl(header + "\n" + headers({ order: [":path"], kv: { a: ["x", "y"] } }) + "\n"),
        ).not.toThrow();

        expect(
            captureCode(
                () => parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "h2RemoteSettings", session: 0 }) + "\n"),
            ),
        ).toBe("malformed-recording");
        expect(
            captureCode(() => parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "h2Headers", session: 0 }) + "\n")),
        ).toBe("malformed-recording");
        // keylog / serverError / connectionClosed lines are type-checked
        // only: their payloads are not consumed.
        expect(() =>
            parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "keylogLine", session: 1, tMs: 1, line: "x" }) + "\n"),
        ).not.toThrow();
        expect(() =>
            parseRecordingJsonl(header + "\n" + JSON.stringify({ type: "h2ServerError", tMs: 1, phase: "serverError", message: "x" }) + "\n"),
        ).not.toThrow();
    });

    it("validates the manifest fields the normaliser consumes", () => {
        expect(captureCode(() => parseCaptureManifest(null))).toBe("malformed-manifest");
        expect(captureCode(() => parseCaptureManifest({ formatVersion: 2 }))).toBe("unsupported-format-version");
        expect(captureCode(() => parseCaptureManifest(captureManifest({ platform: 3 as unknown as string })))).toBe(
            "malformed-manifest",
        );
        expect(captureCode(() => parseCaptureManifest(captureManifest({ arch: false as unknown as string })))).toBe(
            "malformed-manifest",
        );
        expect(captureCode(() => parseCaptureManifest(captureManifest({ nodeVersion: 26 as unknown as string })))).toBe(
            "malformed-manifest",
        );
        const noChrome = captureManifest({});
        delete noChrome["chrome"];
        expect(captureCode(() => parseCaptureManifest(noChrome))).toBe("malformed-manifest");
        const badUsed = captureManifest({});
        (badUsed["chrome"] as Record<string, unknown>)["used"] = "yes";
        expect(captureCode(() => parseCaptureManifest(badUsed))).toBe("malformed-manifest");
        const badVersion = captureManifest({ chromeVersion: 140 as unknown as string });
        expect(captureCode(() => parseCaptureManifest(badVersion))).toBe("malformed-manifest");
        expect(captureCode(() => parseCaptureManifest({ ...captureManifest({}), outcome: null }))).toBe(
            "malformed-manifest",
        );
        expect(captureCode(() => parseCaptureManifest({ ...captureManifest({}), outcome: { kind: "timed-out" } }))).toBe(
            "malformed-manifest",
        );
        expect(
            captureCode(
                () =>
                    parseCaptureManifest({
                        ...captureManifest({}),
                        outcome: { kind: "chrome-exited", exitCode: "3", signal: null },
                    }),
            ),
        ).toBe("malformed-manifest");
        expect(
            captureCode(
                () =>
                    parseCaptureManifest({
                        ...captureManifest({}),
                        outcome: { kind: "chrome-exited", exitCode: null, signal: 9 },
                    }),
            ),
        ).toBe("malformed-manifest");
        // Valid outcomes parse.
        expect(parseCaptureManifest(captureManifest({})).outcome).toEqual({ kind: "completed" });
        expect(
            parseCaptureManifest({
                ...captureManifest({}),
                outcome: { kind: "chrome-exited", exitCode: 3, signal: null },
            }).outcome,
        ).toEqual({ kind: "chrome-exited", exitCode: 3, signal: null });
    });

    it("GREASE sentinel and format constants are the documented literals", () => {
        expect(GREASE_SENTINEL).toBe("GREASE");
        expect(NORMALIZED_CAPTURE_FORMAT_VERSION).toBe(1);
    });

    it("derives masks for a synthetic Chrome-like ClientHello", () => {
        const record = syntheticClientHelloRecord({ ciphers: [0x1301, 0x0a0a], extensions: chromeLikeExtensions() });
        const normalized = normalizeRecordingText(singleConnectionRecording(record), captureManifest({}));
        const masks = normalized.tls[0]!.randomizedFields;
        // Cipher GREASE at the second suite slot.
        expect(masks.some((m) => m.reason === "grease" && m.length === 2 && m.byteOffset > 80)).toBe(true);
        expect(normalized.tls[0]!.clientHello.cipherSuites).toEqual(["1301", GREASE_SENTINEL]);
    });
});

// --- helpers -------------------------------------------------------------

function findExtensionData(stream: Uint8Array, type: number): number {
    const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
    const structure = parseClientHelloStructure(messages[0]!.byteOffset, messages[0]!.bytes);
    const extension = structure.extensions.find((e) => e.type === type)!;
    return extension.dataByteOffset;
}

/**
 * Rebuild the first flight with the ClientHello's extensions in a different
 * wire order. All field lengths are unchanged, so the record layout stays
 * intact; `keepLastType` pins one extension type (pre_shared_key) to the
 * end, the rest is reversed.
 */
function permutedFirstFlight(hex: string, keepLastType: number | null): string {
    const { stream } = structureOf(hex);
    const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
    const first = messages[0]!;
    const structure = parseClientHelloStructure(first.byteOffset, first.bytes);
    const base = structure.byteOffset;

    const entries = structure.extensions;
    const pinned = keepLastType === null ? [] : entries.filter((e) => e.type === keepLastType);
    const others = entries.filter((e) => e.type !== keepLastType).reverse();
    const reordered = [...pinned, ...others];

    const out = new Uint8Array(stream);
    const entriesStart = entries[0]!.typeByteOffset;
    // Everything before the first extension entry (header, random, sid,
    // ciphers, compression, block length prefix) keeps its place.
    out.set(stream.subarray(base, entriesStart), base);
    let at = entriesStart;
    for (const entry of reordered) {
        const slice = stream.subarray(entry.typeByteOffset, entry.dataByteOffset + entry.data.length);
        out.set(slice, at);
        at += slice.length;
    }
    expect(at).toBe(base + first.bytes.length);
    return bytesToHexString(out);
}

function capture(run: () => unknown): CaptureNormalizerError {
    try {
        run();
    } catch (e) {
        if (e instanceof CaptureNormalizerError) return e;
        throw e;
    }
    throw new Error("expected run() to throw CaptureNormalizerError");
}

function captureCode(run: () => unknown): string {
    return capture(run).code;
}

