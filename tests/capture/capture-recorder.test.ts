/**
 * Capture recorder unit tests — the recording format contract.
 *
 * The output must stay parseable, self-describing and verifiable: every line
 * is one typed event, the header carries the format version, and the sha256
 * stream digests in the manifest match the recorded segment bytes exactly.
 */

import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { CaptureRecorder, NO_CHROME_PROVENANCE } from "../../tools/capture/recorder.js";
import { RECORDING_FORMAT_VERSION, CAPTURE_HOSTNAME } from "../../tools/capture/types.js";
import type { H2HeadersEvent, H2RemoteSettingsEvent, KeylogLineEvent, RecordingEvent, RecordingHeaderEvent, SegmentEvent, ServerCertificateDetails } from "../../tools/capture/types.js";

function fakeCert(): ServerCertificateDetails {
    return {
        keyAlgorithm: "rsa",
        keyBits: 2048,
        subjectCn: CAPTURE_HOSTNAME,
        sanDns: [CAPTURE_HOSTNAME, "localhost"],
        sanIps: ["127.0.0.1"],
        notBeforeIso: "2026-11-28T00:00:00.000Z",
        notAfterIso: "2026-11-29T00:00:00.000Z",
        serialNumberHex: "0a0b0c0d0e0f1011",
        fingerprintSha256Hex: "aa".repeat(32),
    };
}

function recorder(): CaptureRecorder {
    return new CaptureRecorder({ hostname: CAPTURE_HOSTNAME, serverCertificate: fakeCert() });
}

function parseLines(serialized: string): (RecordingHeaderEvent | RecordingEvent)[] {
    return serialized
        .split("\n")
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as RecordingHeaderEvent | RecordingEvent);
}

describe("CaptureRecorder", () => {
    it("emits a self-describing recording header as the first line", () => {
        const events = parseLines(recorder().serialize());
        expect(events.length).toBe(1);
        const header = events[0]!;
        expect(header.type).toBe("recordingHeader");
        if (header.type !== "recordingHeader") throw new Error("unreachable");
        expect(header.formatVersion).toBe(RECORDING_FORMAT_VERSION);
        expect(header.hostname).toBe(CAPTURE_HOSTNAME);
        expect(new Date(header.startedAtIso).getTime()).toBeGreaterThan(0);
    });

    it("pins the format version to the literal 1 in header and manifest", () => {
        // Deliberately NOT `RECORDING_FORMAT_VERSION` — a comparison against
        // the constant itself is vacuous and would let any bump pass the
        // whole suite. Bumping the format is a breaking change that must
        // edit this literal deliberately.
        const rec = recorder();
        const header = parseLines(rec.serialize())[0] as RecordingHeaderEvent;
        expect(header.formatVersion).toBe(1);
        const manifest = rec.buildManifest({ "recording.jsonl": "ab".repeat(32) });
        expect(manifest.formatVersion).toBe(1);
    });

    it("every following line parses as exactly one typed recording event", () => {
        const rec = recorder();
        rec.recordSegment(1, "C->S", new Uint8Array([0x16, 0x03, 0x01, 0x00, 0x02, 0x01]));
        rec.recordConnectionClosed(1);
        rec.recordRemoteSettings(1, 50000, { headerTableSize: 4096, initialWindowSize: 65536 });
        rec.recordHeaders(1, 50000, { ":method": "GET", "x-probe": "1" });
        rec.recordKeylogLine(1, "CLIENT_HANDSHAKE_TRAFFIC_SECRET abc");
        rec.recordServerError("tlsClientError", "handshake failed");
        const events = parseLines(rec.serialize());
        expect(events.map((event) => event.type)).toEqual([
            "recordingHeader",
            "segment",
            "connectionClosed",
            "h2RemoteSettings",
            "h2Headers",
            "keylogLine",
            "h2ServerError",
        ]);
    });

    it("segment events carry direction, connection, monotonic + wall time, length and hex", () => {
        const rec = recorder();
        const bytes = new Uint8Array(32);
        for (let i = 0; i < bytes.length; i += 1) bytes[i] = i;
        rec.recordSegment(1, "C->S", bytes);
        const events = parseLines(rec.serialize());
        const segment = events[1] as SegmentEvent;
        expect(segment.type).toBe("segment");
        expect(segment.dir).toBe("C->S");
        expect(segment.connection).toBe(1);
        expect(segment.len).toBe(32);
        expect(segment.hex).toBe(Buffer.from(bytes).toString("hex"));
        expect(segment.tMs).toBeGreaterThanOrEqual(0);
        expect(segment.wallMs).toBeGreaterThan(0);
        // Second segment is monotonic non-decreasing.
        rec.recordSegment(1, "C->S", bytes);
        const second = (parseLines(rec.serialize()).at(-1)) as SegmentEvent;
        expect(second.tMs).toBeGreaterThanOrEqual(segment.tMs);
    });

    it("stream digests equal sha256 of the concatenated bytes per direction", () => {
        const rec = recorder();
        const c2sA = Buffer.from("client-hello-flight");
        const c2sB = Buffer.alloc(300, 0x42);
        const s2cA = Buffer.from("server-flight");
        rec.recordSegment(1, "C->S", c2sA);
        rec.recordSegment(1, "S->C", s2cA);
        rec.recordSegment(2, "C->S", c2sB); // different connection, same stream direction
        expect(rec.clientToServerSha256).toBe(
            createHash("sha256").update(Buffer.concat([c2sA, c2sB])).digest("hex"),
        );
        expect(rec.serverToClientSha256).toBe(createHash("sha256").update(s2cA).digest("hex"));
    });

    it("totals count connections, segments, bytes and H2 sessions/requests", () => {
        const rec = recorder();
        rec.recordSegment(1, "C->S", Buffer.alloc(10));
        rec.recordSegment(1, "C->S", Buffer.alloc(20));
        rec.recordSegment(1, "S->C", Buffer.alloc(30));
        rec.recordConnectionClosed(1);
        rec.countSession();
        rec.recordHeaders(1, null, { ":method": "GET" });
        const totals = rec.snapshotTotals();
        expect(totals).toEqual({
            connections: 1,
            segmentsC2S: 2,
            segmentsS2C: 1,
            bytesC2S: 30,
            bytesS2C: 30,
            h2Sessions: 1,
            h2Requests: 1,
        });
    });

    it("records H2 SETTINGS as ordered entries and headers in wire order", () => {
        const rec = recorder();
        rec.recordRemoteSettings(1, 51234, {
            headerTableSize: 65536,
            enablePush: false, // Node decodes ENABLE_PUSH as boolean; stored as 0
            initialWindowSize: 6291456,
            maxFrameSize: 16384,
        });
        rec.recordHeaders(1, 51234, {
            ":method": "GET",
            ":authority": "capture.test:9443",
            ":scheme": "https",
            ":path": "/",
            "sec-ch-ua": '"Chromium";v="158"',
            "x-repeated": ["a", "b"],
            "x-undefined": undefined,
        });
        const events = parseLines(rec.serialize());
        const settings = events[1] as H2RemoteSettingsEvent;
        expect(settings.type).toBe("h2RemoteSettings");
        expect(settings.session).toBe(1);
        expect(settings.remotePort).toBe(51234);
        expect(settings.settings).toEqual([
            ["headerTableSize", 65536],
            ["enablePush", 0],
            ["initialWindowSize", 6291456],
            ["maxFrameSize", 16384],
        ]);
        const headers = events[2] as H2HeadersEvent;
        expect(headers.order).toEqual([":method", ":authority", ":scheme", ":path", "sec-ch-ua", "x-repeated", "x-undefined"]);
        expect(headers.kv[":authority"]).toBe("capture.test:9443");
        expect(headers.kv["x-repeated"]).toEqual(["a", "b"]);
        expect("x-undefined" in (headers.kv as Record<string, unknown>)).toBe(false);
    });

    it("keylog lines are recorded trimmed with their session index", () => {
        const rec = recorder();
        rec.recordKeylogLine(1, "CLIENT_TRAFFIC_SECRET_0 aabbcc\n");
        const events = parseLines(rec.serialize());
        const keylog = events[1] as KeylogLineEvent;
        expect(keylog.type).toBe("keylogLine");
        expect(keylog.line).toBe("CLIENT_TRAFFIC_SECRET_0 aabbcc");
    });

    it("the manifest carries platform, node version, cert details and stream hashes", () => {
        const rec = recorder();
        rec.recordSegment(1, "C->S", Buffer.from("hello"));
        const manifest = rec.buildManifest({ "recording.jsonl": "ff".repeat(32) });
        expect(manifest.formatVersion).toBe(RECORDING_FORMAT_VERSION);
        expect(manifest.platform).toBe(`${process.platform}-${process.arch}`);
        expect(manifest.nodeVersion).toBe(process.version);
        expect(manifest.chrome).toBe(NO_CHROME_PROVENANCE);
        expect(manifest.server.hostname).toBe(CAPTURE_HOSTNAME);
        expect(manifest.server.alpnProtocols).toEqual(["h2", "http/1.1"]);
        expect(manifest.server.certificate).toEqual(fakeCert());
        expect(manifest.streams.clientToServerSha256).toBe(
            createHash("sha256").update(Buffer.from("hello")).digest("hex"),
        );
        expect(manifest.files).toEqual({ "recording.jsonl": "ff".repeat(32) });
    });

    it("the manifest records the browser provenance it is given", () => {
        const rec = recorder();
        const chrome = { used: true, version: "158.0.8127.89", binaryPath: "/usr/bin/chrome", flags: ["--headless=new"] };
        const manifest = rec.buildManifest({}, chrome);
        expect(manifest.chrome).toEqual(chrome);
    });

    it("the manifest records the given outcome and defaults to completed", () => {
        const rec = recorder();
        expect(rec.buildManifest({}).outcome).toEqual({ kind: "completed" });
        const deadline = rec.buildManifest({}, NO_CHROME_PROVENANCE, { kind: "deadline" });
        expect(deadline.outcome).toEqual({ kind: "deadline" });
        const exited = rec.buildManifest(
            {},
            NO_CHROME_PROVENANCE,
            { kind: "chrome-exited", exitCode: 7, signal: null },
        );
        expect(exited.outcome).toEqual({ kind: "chrome-exited", exitCode: 7, signal: null });
    });

    it("firstClientToServerBytes returns the first upstream segment or null", () => {
        const empty = recorder();
        expect(empty.firstClientToServerBytes()).toBeNull();
        const rec = recorder();
        rec.recordSegment(1, "S->C", Buffer.from("server-first"));
        rec.recordSegment(1, "C->S", Buffer.from([0x16, 0x03, 0x01]));
        const first = rec.firstClientToServerBytes();
        expect(first).not.toBeNull();
        expect(Array.from(first ?? [])).toEqual([0x16, 0x03, 0x01]);
    });
});
