/**
 * ClientHello structure parser tests: offset annotation (the mask positions
 * the normaliser derives), payload decoding per extension, and the
 * malformed-message error surface. Anchored against the real Chrome 140
 * first flights (conn01 full handshake, conn02 resumption with
 * pre_shared_key) plus synthetic messages for the edge cases.
 */

import { describe, expect, it } from "vitest";
import { parseTlsRecords, reassembleHandshakeMessages } from "../../src/capture/parse-tls-records.js";
import { parseClientHelloStructure } from "../../src/capture/parse-clienthello.js";
import { CaptureNormalizerError } from "../../src/errors.js";
import {
    fixtureBytes,
    hexToBytes,
    syntheticClientHelloRecord,
    type SyntheticExtension,
} from "./normalize-fixtures.js";

/** Parse the ClientHello of a single-record first flight. */
function parseFlight(stream: Uint8Array) {
    const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
    const first = messages[0]!;
    return parseClientHelloStructure(first.byteOffset, first.bytes);
}

describe("parseClientHelloStructure — real Chrome 140 captures", () => {
    it("annotates the conn01 full-handshake ClientHello with stream offsets", () => {
        const structure = parseFlight(fixtureBytes("oracle-140-conn01-firstflight.hex"));
        expect(structure.byteOffset).toBe(5);
        expect(structure.legacyVersionHex).toBe("0303");
        expect(structure.legacyVersionByteOffset).toBe(9);
        // record header (5) + handshake header (4) + legacy_version (2).
        expect(structure.randomByteOffset).toBe(11);
        // random ends at 43; the length byte sits at 43, the id bytes at 44.
        expect(structure.sessionIdByteOffset).toBe(44);
        expect(structure.sessionIdLength).toBe(32);
        // 44 + 32 (session id) + 2 (cipher list length).
        expect(structure.cipherSuitesByteOffset).toBe(78);
        expect(structure.endByteOffset).toBe(1786);
    });

    it("decodes the conn01 cipher list including the leading GREASE value", () => {
        const structure = parseFlight(fixtureBytes("oracle-140-conn01-firstflight.hex"));
        expect(structure.cipherSuites).toEqual([
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]);
        expect(structure.compressionMethods).toEqual([0]);
    });

    it("decodes the conn01 extension payloads in wire order", () => {
        const structure = parseFlight(fixtureBytes("oracle-140-conn01-firstflight.hex"));
        expect(structure.extensions.map((e) => e.type)).toEqual([
            0x8a8a, 11, 17613, 18, 65037, 13, 35, 16, 23, 5, 0, 10, 51, 27, 43, 45, 0xff01, 0x7a7a,
        ]);
        expect(structure.extensions[0]!.payload).toEqual({ kind: "grease" });
        expect(structure.extensions[4]!.payload).toEqual({ kind: "encryptedClientHello" });
        expect(structure.extensions[10]!.payload).toEqual({ kind: "serverName", hostname: "capture.test" });
        expect(structure.extensions[11]!.payload).toEqual({
            kind: "supportedGroups",
            groups: [0x6a6a, 4588, 29, 23, 24],
        });
        expect(structure.extensions[6]!.payload).toEqual({ kind: "sessionTicket" });
        expect(structure.extensions[5]!.payload).toEqual({
            kind: "signatureAlgorithms",
            algorithms: [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
        });
        expect(structure.extensions[14]!.payload).toEqual({
            kind: "supportedVersions",
            versions: [0x7a7a, 0x0304, 0x0303],
        });
        expect(structure.extensions[13]!.payload).toEqual({
            kind: "compressCertificate",
            algorithms: [0x0002],
        });
        expect(structure.extensions[16]!.payload).toEqual({ kind: "renegotiationInfo", valueHex: "00" });
        expect(structure.extensions[17]!.payload).toEqual({ kind: "grease" });
    });

    it("decodes the conn01 key_share shape with contiguous absolute value offsets", () => {
        const structure = parseFlight(fixtureBytes("oracle-140-conn01-firstflight.hex"));
        const keyShare = structure.extensions.find((e) => e.type === 51)!;
        const payload = keyShare.payload;
        if (payload.kind !== "keyShare") throw new Error("expected keyShare payload");
        expect(payload.shares.map((s) => [s.group.toString(16), s.keyLength])).toEqual([
            ["6a6a", 1],
            ["11ec", 1216],
            ["1d", 32],
        ]);
        const offsets = payload.shares.map((s) => s.keyByteOffset);
        expect(offsets[1]!).toBe(offsets[0]! + 4 + 1);
        expect(offsets[2]!).toBe(offsets[1]! + 4 + 1216);
    });

    it("decodes the conn02 resumption ClientHello including pre_shared_key internals", () => {
        const structure = parseFlight(fixtureBytes("oracle-140-conn02-firstflight.hex"));
        const psk = structure.extensions.find((e) => e.type === 41)!;
        const payload = psk.payload;
        if (payload.kind !== "preSharedKey") throw new Error("expected preSharedKey payload");
        expect(payload.identities.length).toBe(1);
        expect(payload.binders.length).toBe(1);
        expect(payload.identities[0]!.ticketByteLength).toBe(224);
        const identity = payload.identities[0]!;
        const binder = payload.binders[0]!;
        expect(identity.ticketAgeByteOffset).toBe(identity.ticketByteOffset + 224);
        expect(binder.binderByteOffset).toBeGreaterThan(identity.ticketAgeByteOffset);
        expect(binder.binderByteLength).toBe(32);
        // pre_shared_key is the last extension on the wire.
        expect(structure.extensions[structure.extensions.length - 1]!.type).toBe(41);
    });
});

describe("parseClientHelloStructure — synthetic messages and error surface", () => {
    it("decodes presence-only extensions and an opaque unknown extension", () => {
        const extensions: readonly SyntheticExtension[] = [
            { type: 0x0012, dataHex: "" }, // signed_certificate_timestamp
            { type: 0x0017, dataHex: "" }, // extended_master_secret
            { type: 0x002a, dataHex: "" }, // early_data
            { type: 0x0015, dataHex: "ab".repeat(8) }, // padding
            { type: 0x0441, dataHex: "deadbeef" }, // unknown → opaque
            { type: 0x002d, dataHex: "0101" }, // psk_key_exchange_modes
        ];
        const structure = parseFlight(syntheticClientHelloRecord({ ciphers: [0x1301], extensions }));
        expect(structure.extensions[0]!.payload).toEqual({ kind: "signedCertificateTimestamp" });
        expect(structure.extensions[1]!.payload).toEqual({ kind: "extendedMasterSecret" });
        expect(structure.extensions[2]!.payload).toEqual({ kind: "earlyData" });
        expect(structure.extensions[3]!.payload).toEqual({ kind: "padding", length: 8 });
        expect(structure.extensions[4]!.payload).toEqual({ kind: "opaque", dataHex: "deadbeef" });
        expect(structure.extensions[5]!.payload).toEqual({ kind: "pskKeyExchangeModes", modes: [1] });
    });

    it("rejects a non-ClientHello handshake message", () => {
        const message = hexToBytes("02000000");
        const error = capture(() => parseClientHelloStructure(5, message));
        expect(error.code).toBe("clienthello-malformed");
        expect(error.message).toContain("Not a ClientHello");
    });

    it("rejects a length mismatch between header and message bytes", () => {
        const message = hexToBytes("01000004" + "0303");
        const error = capture(() => parseClientHelloStructure(0, message));
        expect(error.code).toBe("clienthello-malformed");
        expect(error.message).toContain("length mismatch");
    });

    it("rejects a truncated ClientHello body at each field boundary", () => {
        const A = "0303" + "11".repeat(32); // legacy version + random: 34 bytes
        const B = A + "20" + "22".repeat(32); // + session id: 67 bytes
        const C = B + "0002" + "1301"; // + cipher list: 71 bytes
        const truncations: readonly (readonly [string, string])[] = [
            ["legacy_version + random", "01000002" + "0303"],
            ["session_id length", "01000022" + A],
            ["session_id", "01000024" + A + "20" + "22"],
            ["cipher_suites length", "01000043" + B],
            ["cipher_suites", "01000047" + B + "0004" + "1301"],
            ["compression_methods length", "01000047" + C],
            ["compression_methods", "01000049" + C + "02" + "00"],
            ["extensions length", "01000049" + C + "0100"],
        ];
        for (const [label, messageHex] of truncations) {
            const error = capture(() => parseClientHelloStructure(0, hexToBytes(messageHex)));
            expect(error.code, label).toBe("clienthello-malformed");
            expect(error.message, label).toContain("truncated");
        }
    });

    it("rejects malformed extension payloads", () => {
        const tooShortSni = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 0, dataHex: "0000" }],
        });
        expect(capture(() => parseFlight(tooShortSni)).message).toContain("server_name too short");

        const noHostName = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 0, dataHex: "0003010000" }],
        });
        expect(capture(() => parseFlight(noHostName)).message).toContain("no host_name entry");

        const sniOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 0, dataHex: "000500000c6361" }],
        });
        expect(capture(() => parseFlight(sniOverrun)).message).toContain("overruns its data");

        const groupsOddLength = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 10, dataHex: "030011" }],
        });
        expect(capture(() => parseFlight(groupsOddLength)).message).toContain("supported_groups");

        const groupsOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 10, dataHex: "0004" + "001d" }],
        });
        expect(capture(() => parseFlight(groupsOverrun)).message).toContain("supported_groups");

        const alpnOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 16, dataHex: "0004040268" }],
        });
        expect(capture(() => parseFlight(alpnOverrun)).message).toContain("overruns");

        const keyShareOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 51, dataHex: "0005" + "001d" + "0020" + "aa" }],
        });
        expect(capture(() => parseFlight(keyShareOverrun)).message).toContain("key_share value overruns");

        const pskTruncated = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 41, dataHex: "0008" + "0020" + "aa" }],
        });
        expect(capture(() => parseFlight(pskTruncated)).message).toContain("pre_shared_key");

        const pskNoBinders = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 41, dataHex: "0006" + "0000" + "00000000" }],
        });
        expect(capture(() => parseFlight(pskNoBinders)).message).toContain("binders length missing");

        const pskBinderOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 41, dataHex: "0006" + "0000" + "00000000" + "0002" + "40" + "aa" }],
        });
        expect(capture(() => parseFlight(pskBinderOverrun)).message).toContain("binder overruns");

        // Extensions block declaring more bytes than the message carries
        // (handshake length 0x33 = the physically present body: 2 + 32 + 1 +
        // 2 + 2 + 1 + 1 + 2 + 8).
        const blockOverrun = hexToBytes(
            "01000033" + "0303" + "11".repeat(32) + "00" + "0002" + "1301" + "0100" +
            "0010" + "00040000deadbeef",
        );
        expect(capture(() => parseClientHelloStructure(0, blockOverrun)).message).toContain(
            "extensions block",
        );

        // One entry declaring more data than its extensions block holds.
        const entryOverrun = hexToBytes(
            "01000033" + "0303" + "11".repeat(32) + "00" + "0002" + "1301" + "0100" +
            "0008" + "ffff0006deadbeef",
        );
        expect(capture(() => parseClientHelloStructure(0, entryOverrun)).message).toContain(
            "extension 0xffff data",
        );

        // Extensions block with trailing bytes that hold no full entry.
        const blockTail = hexToBytes(
            "01000033" + "0303" + "11".repeat(32) + "00" + "0002" + "1301" + "0100" +
            "0008" + "ffff0002beef" + "aabb",
        );
        expect(capture(() => parseClientHelloStructure(0, blockTail)).message).toContain(
            "extensions block tail",
        );
    });

    it("rejects zero-length or oversized list payloads of known extensions", () => {
        const emptyLists: readonly (readonly [number, string])[] = [
            [10, "supported_groups"], // empty data: list prefix missing
            [16, "alpn too short"],
            [51, "key_share too short"],
            [41, "pre_shared_key too short"],
            [45, "psk_key_exchange_modes too short"],
        ];
        for (const [type, label] of emptyLists) {
            const record = syntheticClientHelloRecord({ ciphers: [0x1301], extensions: [{ type, dataHex: "" }] });
            const message = capture(() => parseFlight(record)).message;
            if (type === 10) expect(message, label).toContain("supported_groups too short");
            else expect(message, label).toContain(label);
        }

        const pskModesOverrun = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 45, dataHex: "0201" }],
        });
        expect(capture(() => parseFlight(pskModesOverrun)).message).toContain(
            "psk_key_exchange_modes list length 2 exceeds its data",
        );
    });

    it("derives grease masks for grease values in a signature_algorithms list", () => {
        // Chrome 140 offers no GREASE signature algorithm, but the rule is
        // value-shaped, not client-shaped.
        const record = syntheticClientHelloRecord({
            ciphers: [0x1301],
            extensions: [{ type: 13, dataHex: "0004" + "0a0a" + "0403" }],
        });
        const structure = parseFlight(record);
        const sigAlgs = structure.extensions.find((e) => e.type === 13)!;
        if (sigAlgs.payload.kind !== "signatureAlgorithms") throw new Error("expected signatureAlgorithms");
        expect(sigAlgs.payload.algorithms).toEqual([0x0a0a, 0x0403]);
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
