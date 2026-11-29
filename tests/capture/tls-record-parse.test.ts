/**
 * TLS record-layer parser tests: record splitting, handshake reassembly
 * across record boundaries, and the typed-error surface for malformed
 * streams. The real-capture fixture anchors the offsets; the synthetic
 * streams drive the edge cases (fragmented handshake messages, alerts,
 * truncations).
 */

import { describe, expect, it } from "vitest";
import {
    TLS_CONTENT_TYPE,
    parseTlsRecords,
    reassembleHandshakeMessages,
} from "../../src/capture/parse-tls-records.js";
import { CaptureNormalizerError } from "../../src/errors.js";
import { fixtureBytes } from "./normalize-fixtures.js";

describe("parseTlsRecords", () => {
    it("parses the real Chrome 140 first flight into one handshake record", () => {
        const stream = fixtureBytes("oracle-140-conn01-firstflight.hex");
        const records = parseTlsRecords(stream);
        expect(records.length).toBe(1);
        expect(records[0]!.contentType).toBe(TLS_CONTENT_TYPE.handshake);
        expect(records[0]!.versionHex).toBe("0301");
        expect(records[0]!.byteOffset).toBe(0);
        expect(records[0]!.payloadByteOffset).toBe(5);
        expect(records[0]!.payload.length).toBe(stream.length - 5);
    });

    it("splits a stream of consecutive records with running offsets", () => {
        // handshake(2B body) + alert(2B) + handshake(1B) — hand-built.
        const stream = new Uint8Array([
            22, 3, 1, 0, 2, 0x01, 0x00,
            21, 3, 1, 0, 2, 0x01, 0x2d,
            22, 3, 3, 0, 1, 0x0b,
        ]);
        const records = parseTlsRecords(stream);
        expect(records.map((r) => r.contentType)).toEqual([22, 21, 22]);
        expect(records.map((r) => r.byteOffset)).toEqual([0, 7, 14]);
        expect(records.map((r) => r.payloadByteOffset)).toEqual([5, 12, 19]);
        expect(records.map((r) => r.versionHex)).toEqual(["0301", "0301", "0303"]);
        expect(records[2]!.payload).toEqual(new Uint8Array([0x0b]));
    });

    it("accepts an empty stream as zero records", () => {
        expect(parseTlsRecords(new Uint8Array([]))).toEqual([]);
    });

    it("rejects a truncated record header with the stream offset", () => {
        const error = capture(() => parseTlsRecords(new Uint8Array([22, 3, 1])));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.byteOffset).toBe(0);
    });

    it("rejects an unknown content type", () => {
        const error = capture(() => parseTlsRecords(new Uint8Array([42, 3, 1, 0, 0])));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.message).toContain("content type 42");
    });

    it("rejects a record payload exceeding the TLS maximum", () => {
        const oversized = 2 ** 14 + 2048 + 1;
        const header = new Uint8Array([23, 3, 3, oversized >> 8, oversized & 0xff]);
        const error = capture(() => parseTlsRecords(header));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.message).toContain("exceeds the TLS maximum");
    });

    it("rejects a record body running past the stream end", () => {
        const error = capture(() => parseTlsRecords(new Uint8Array([22, 3, 1, 0, 9, 1])));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.message).toContain("Truncated record payload");
    });
});

describe("reassembleHandshakeMessages", () => {
    it("returns the ClientHello message of the real first flight with its offset", () => {
        const stream = fixtureBytes("oracle-140-conn01-firstflight.hex");
        const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
        expect(messages.length).toBe(1);
        expect(messages[0]!.messageType).toBe(1);
        expect(messages[0]!.byteOffset).toBe(5);
        expect(messages[0]!.bytes.length).toBe(stream.length - 5);
        expect(messages[0]!.bytes[0]).toBe(1); // ClientHello
    });

    it("reassembles a handshake message fragmented across two records", () => {
        // One 6-byte message [01 00 00 02 ab cd] split 2 + 4 — the 4-byte
        // handshake header itself spans the record boundary.
        const stream = new Uint8Array([
            22, 3, 1, 0, 2, 0x01, 0x00,
            22, 3, 1, 0, 4, 0x00, 0x02, 0xab, 0xcd,
        ]);
        const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
        expect(messages.length).toBe(1);
        expect(messages[0]!.byteOffset).toBe(5);
        expect(messages[0]!.bytes).toEqual(new Uint8Array([1, 0, 0, 2, 0xab, 0xcd]));
    });

    it("reassembles several messages where one record carries two of them", () => {
        const stream = new Uint8Array([
            22, 3, 1, 0, 11, 0x01, 0, 0, 2, 0xaa, 0xbb, 0x02, 0, 0, 1, 0xcc,
        ]);
        const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
        expect(messages.length).toBe(2);
        expect(messages[0]!.byteOffset).toBe(5);
        expect(messages[1]!.byteOffset).toBe(11);
        expect(messages[1]!.bytes).toEqual(new Uint8Array([2, 0, 0, 1, 0xcc]));
    });

    it("skips alert and change_cipher_spec records between handshake messages", () => {
        const stream = new Uint8Array([
            22, 3, 1, 0, 4, 0x01, 0, 0, 0,
            21, 3, 1, 0, 2, 1, 0,
            20, 3, 3, 0, 1, 1,
            22, 3, 1, 0, 4, 0x02, 0, 0, 0,
        ]);
        const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
        expect(messages.map((m) => m.messageType)).toEqual([1, 2]);
        expect(messages[1]!.byteOffset).toBe(27);
    });

    it("rejects a handshake body truncated at stream end", () => {
        const stream = new Uint8Array([22, 3, 1, 0, 4, 0x01, 0, 0, 9]);
        const error = capture(() => reassembleHandshakeMessages(parseTlsRecords(stream)));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.message).toContain("Truncated handshake message");
    });

    it("rejects a handshake header truncated at stream end", () => {
        const stream = new Uint8Array([22, 3, 1, 0, 2, 0x01, 0]);
        const error = capture(() => reassembleHandshakeMessages(parseTlsRecords(stream)));
        expect(error.code).toBe("tls-stream-malformed");
        expect(error.message).toContain("Truncated handshake message");
    });
});

function capture(run: () => unknown): CaptureNormalizerError {
    try {
        run();
    } catch (e) {
        if (e instanceof CaptureNormalizerError) return e;
        throw e;
    }
    throw new Error("expected run() to throw CaptureNormalizerError");
}
