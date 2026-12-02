/**
 * The first real-browser golden capture: chrome-158.
 *
 * captures/chrome-158/tls/client_hello.bin is the record-wrapped first flight
 * of headless Google Chrome 158.0.8127.91 (macOS arm64, 2026-12-02) against a
 * local TLS sink — the first entry in this tree whose bytes came from a real
 * browser rather than curl-impersonate or a hand-authored fixture.
 *
 * Two proofs live here:
 *
 *   1. STRUCTURE. `parseClientHelloStructure` on the `.bin` yields the facts
 *      the handoff decoded (`tls-clienthello.json`): 19 extensions of which 2
 *      are GREASE, `trust_anchors` (0xca34) kept as an opaque 186-byte body,
 *      the signature_algorithms list with the three ML-DSA codes (mldsa44/65/87) after its
 *      GREASE head, the X25519MLKEM768 + x25519 key shares, and
 *      supported_versions = GREASE | TLS 1.3 | TLS 1.2.
 *
 *   2. EMISSION EQUALITY. The REAL stack (`connectTls` from @browsercore/tls
 *      0.6.5, driven over the in-memory CaptureTransport with deterministic
 *      randomness, exactly the pattern of emission-clienthello.test.ts) builds
 *      a ClientHello whose JA4 equals the capture's JA4 —
 *      `t13d1517h2_8daaf6152771_cb7bf5808d99`. Extension order is randomized
 *      per connection by Chrome 110+, so byte equality is NOT asserted and is
 *      not a valid test; the JA4 tag and the non-GREASE SETS are invariant to
 *      order and are what this pins.
 *
 * The inline TLS config mirrors fetch's `profileToTlsConfig` adapter and is
 * EXTENDED with the two fields `@browsercore/profiles` 0.2.10 added for
 * chrome-158: `opaqueExtensions` (the trust_anchors body, hex-decoded to
 * bytes) and `greaseSignatureAlgorithms`. Both are forwarded only when the
 * profile carries them, so older profiles keep their exact ClientHello.
 *
 * A `CompressionProvider` is injected for the same reason production fetch
 * injects one: @browsercore/tls strips ext 27 (compress_certificate) when no
 * compression backend is present (it will not advertise what it cannot
 * decompress), and without it the built hello has 16 non-GREASE extensions
 * instead of 17, so JA4_a would read t13d1516h2 and the equality would fail.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as zlib from "node:zlib";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
    CIPHER_GREASE_PLACEHOLDER,
    CIPHER_SUITE_CODES,
    NAMED_GROUP_CODES,
    SIGNATURE_SCHEME_CODES,
    connectTls,
    isGreaseValue,
    TLS_1_2,
    TLS_1_3,
} from "@browsercore/tls";
import type {
    CipherSuite,
    ClientHelloConfig,
    NamedGroup,
    SignatureScheme,
} from "@browsercore/tls";
import type { CryptoProvider } from "@browsercore/crypto";
import type { CompressionProvider } from "@browsercore/compression";
import { DeterministicRandom } from "@browsercore/transport";
import { getProfile } from "@browsercore/profiles";
import type { ProfileId } from "@browsercore/profiles";
import { parseTlsRecords, reassembleHandshakeMessages } from "../../src/capture/parse-tls-records.js";
import { parseClientHelloStructure } from "../../src/capture/parse-clienthello.js";
import type { ParsedClientHelloStructure } from "../../src/capture/parse-clienthello.js";
import { computeJa4 } from "../../src/fingerprint/ja4.js";
import { nodeCryptoProvider } from "../../src/reference/node-crypto-provider.js";
import { CaptureTransport, captureEventProvider } from "./emission-fakes.js";

const CAPTURE_PATH = join(
    import.meta.dirname,
    "..",
    "..",
    "captures",
    "chrome-158",
    "tls",
    "client_hello.bin",
);

/** Read the on-disk golden (never `~/.zcode` at test time). */
function readCapture(): Uint8Array {
    return new Uint8Array(readFileSync(CAPTURE_PATH));
}

/** Parse the ClientHello of a single-record first flight. */
function parseFlight(stream: Uint8Array): ParsedClientHelloStructure {
    const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
    const first = messages[0];
    if (first === undefined) {
        throw new Error("capture carries no handshake message");
    }
    return parseClientHelloStructure(first.byteOffset, first.bytes);
}

/** The trust_anchors (0xca34) body copied from the handoff decode (connections[0]). */
const TRUST_ANCHORS_HEX =
    "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df130214" +
    "08839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c" +
    "08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679" +
    "090804d679090a04d679090b04d679090c04d679090d04d679090f";

const GREASE_SEED = 0x5eed1234;

/** profile → tls narrowing (fetch's adapter, mirrored — see emission-clienthello.test.ts). */
function asCipherSuite(value: string): CipherSuite {
    if (value !== CIPHER_GREASE_PLACEHOLDER && !(value in CIPHER_SUITE_CODES)) {
        throw new Error(`invalid cipher suite in profile: ${value}`);
    }
    return value as CipherSuite;
}

function asNamedGroup(value: string): NamedGroup {
    if (!(value in NAMED_GROUP_CODES)) {
        throw new Error(`invalid named group in profile: ${value}`);
    }
    return value as NamedGroup;
}

function asSignatureScheme(value: string): SignatureScheme {
    if (!(value in SIGNATURE_SCHEME_CODES)) {
        throw new Error(`invalid signature scheme in profile: ${value}`);
    }
    return value as SignatureScheme;
}

/**
 * Build the TLS config for a profile exactly as fetch forwards it, including
 * the two chrome-158 fields when (and only when) the profile declares them.
 */
function profileToClientConfig(profile: ReturnType<typeof getProfile>): ClientHelloConfig {
    return {
        cipherSuites: profile.tls.cipherSuites.map(asCipherSuite),
        keyShareGroups: profile.tls.keyShareGroups.map(asNamedGroup),
        ...(profile.tls.keyShareAdvertisedGroups !== undefined
            ? { supportedGroups: profile.tls.keyShareAdvertisedGroups.map(asNamedGroup) }
            : {}),
        signatureAlgorithms: profile.tls.signatureAlgorithms.map(asSignatureScheme),
        // fetch filters to TLS 1.3 only; the emission pattern keeps both
        // advertised versions (oracle shape GREASE|0304|0303).
        supportedVersions: [TLS_1_3, TLS_1_2],
        extensionOrder: profile.tls.extensionOrder,
        grease: profile.tls.grease,
        serverName: "tls.peet.ws",
        alpnProtocols: ["h2", "http/1.1"],
        ...(profile.tls.ecPointFormats !== undefined
            ? { ecPointFormats: profile.tls.ecPointFormats }
            : {}),
        ...(profile.tls.recordPadding !== undefined
            ? { recordPadding: profile.tls.recordPadding }
            : {}),
        // The two fields @browsercore/profiles 0.2.10 adds for chrome-158.
        // Absent → key absent, so older profiles keep their exact config.
        ...(profile.tls.opaqueExtensions !== undefined
            ? {
                  opaqueExtensions: profile.tls.opaqueExtensions.map((extension) => ({
                      type: extension.type,
                      body: new Uint8Array(Buffer.from(extension.body, "hex")),
                  })),
              }
            : {}),
        ...(profile.tls.greaseSignatureAlgorithms !== undefined
            ? { greaseSignatureAlgorithms: profile.tls.greaseSignatureAlgorithms }
            : {}),
    };
}

/** A real zlib-backed CompressionProvider; the handshake parks before use. */
const compressionProvider: CompressionProvider = {
    gzip: (data) => new Uint8Array(zlib.gzipSync(Buffer.from(data))),
    gunzip: (data) => new Uint8Array(zlib.gunzipSync(Buffer.from(data))),
    deflate: (data) => new Uint8Array(zlib.deflateSync(Buffer.from(data))),
    inflate: (data) => new Uint8Array(zlib.inflateSync(Buffer.from(data))),
    inflateRaw: (data) => new Uint8Array(zlib.inflateRawSync(Buffer.from(data))),
    brotliCompress: (data) => new Uint8Array(zlib.brotliCompressSync(Buffer.from(data))),
    brotliDecompress: (data) => new Uint8Array(zlib.brotliDecompressSync(Buffer.from(data))),
    decompress: (_data, encoding) => {
        throw new Error(`decompress() not needed by this test: ${String(encoding)}`);
    },
};

const nonGrease = (values: readonly number[]): number[] =>
    values.filter((value) => !isGreaseValue(value));

describe("chrome-158 real-browser capture — parsed structure", () => {
    const captured = readCapture();
    const structure = parseFlight(captured);

    it("is the 1949-byte record-wrapped first flight", () => {
        expect(captured.length).toBe(1949);
        expect(Array.from(captured.subarray(0, 5))).toEqual([0x16, 0x03, 0x01, 0x07, 0x98]);
        expect(structure.byteOffset).toBe(5);
        expect(structure.legacyVersionHex).toBe("0303");
    });

    it("parses 19 extensions of which exactly 2 are GREASE", () => {
        expect(structure.extensions).toHaveLength(19);
        expect(structure.extensions.filter((ext) => isGreaseValue(ext.type))).toHaveLength(2);
        // GREASE first and last, like real Chrome.
        expect(isGreaseValue(structure.extensions[0]!.type)).toBe(true);
        expect(isGreaseValue(structure.extensions[18]!.type)).toBe(true);
    });

    it("keeps trust_anchors (0xca34) as an opaque 186-byte body equal to the decode", () => {
        const trustAnchors = structure.extensions.find((ext) => ext.type === 0xca34);
        expect(trustAnchors).toBeDefined();
        expect(trustAnchors!.payload).toEqual({ kind: "opaque", dataHex: TRUST_ANCHORS_HEX });
        expect(trustAnchors!.payload.kind === "opaque" && trustAnchors!.payload.dataHex).toHaveLength(
            372,
        );
        expect(trustAnchors!.data).toHaveLength(186);
    });

    it("lists the ML-DSA signature schemes after the leading GREASE value", () => {
        const sigAlgs = structure.extensions.find((ext) => ext.type === 0x000d);
        expect(sigAlgs).toBeDefined();
        if (sigAlgs!.payload.kind !== "signatureAlgorithms") {
            throw new Error("expected signatureAlgorithms payload");
        }
        const algorithms = sigAlgs!.payload.algorithms;
        expect(algorithms).toHaveLength(12);
        expect(isGreaseValue(algorithms[0]!)).toBe(true);
        // mldsa44/65/87 (ML-DSA, FIPS 204; draft-ietf-tls-mldsa-06 Table 1) —
        // the three codes Chrome 158 adds. NOT rsa_pss_pss_* (0x0809-0x080b).
        expect(algorithms.slice(1, 4)).toEqual([0x0904, 0x0905, 0x0906]);
        expect(algorithms.slice(4)).toEqual([
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]);
    });

    it("carries X25519MLKEM768 and x25519 key shares behind a GREASE share", () => {
        const keyShare = structure.extensions.find((ext) => ext.type === 0x0033);
        expect(keyShare).toBeDefined();
        if (keyShare!.payload.kind !== "keyShare") {
            throw new Error("expected keyShare payload");
        }
        const shares = keyShare!.payload.shares;
        expect(shares).toHaveLength(3);
        // The GREASE share's group value is drawn per connection; only its
        // shape (GREASE + a 1-byte 0x00 payload) is stable.
        expect(isGreaseValue(shares[0]!.group)).toBe(true);
        expect(shares[0]!.keyLength).toBe(1);
        expect(shares.map((share) => [share.group, share.keyLength])).toEqual([
            [shares[0]!.group, 1],
            [0x11ec, 1216], // X25519MLKEM768
            [0x001d, 32], // x25519
        ]);
        expect(shares[1]!.group).toBe(0x11ec);
        expect(shares[2]!.group).toBe(0x001d);
    });

    it("advertises supported_versions = GREASE | TLS 1.3 | TLS 1.2", () => {
        const supportedVersions = structure.extensions.find((ext) => ext.type === 0x002b);
        expect(supportedVersions).toBeDefined();
        if (supportedVersions!.payload.kind !== "supportedVersions") {
            throw new Error("expected supportedVersions payload");
        }
        const versions = supportedVersions!.payload.versions;
        expect(versions).toHaveLength(3);
        expect(isGreaseValue(versions[0]!)).toBe(true);
        expect(versions.slice(1)).toEqual([0x0304, 0x0303]);
    });
});

describe("chrome-158 — the emitted ClientHello has the capture's JA4", () => {
    const profile = getProfile("chrome-158" as ProfileId);
    const captured = readCapture();

    let transport: CaptureTransport;
    /** The first client write: the record-wrapped initial ClientHello. */
    let builtRecord: Uint8Array;
    let built: ParsedClientHelloStructure;
    let capturedStructure: ParsedClientHelloStructure;
    let connecting: Promise<unknown>;

    beforeAll(async () => {
        transport = new CaptureTransport();
        const deterministicRandom = new DeterministicRandom(GREASE_SEED);
        const deterministicCrypto: CryptoProvider = {
            ...nodeCryptoProvider,
            randomBytes: (length: number) => deterministicRandom.randomBytes(length),
        };

        connecting = connectTls({
            transport,
            serverName: "tls.peet.ws",
            profile: profileToClientConfig(profile),
            events: captureEventProvider(),
            crypto: deterministicCrypto,
            // Production fetch always injects a compression backend; tls
            // strips ext 27 (compress_certificate) without one.
            compression: compressionProvider,
            certificateVerification: "none",
        });
        await vi.waitFor(() => {
            expect(transport.writes.length).toBeGreaterThanOrEqual(1);
        });
        builtRecord = transport.writes[0]!;
        built = parseFlight(builtRecord);
        capturedStructure = parseFlight(captured);
    });

    afterAll(async () => {
        await transport.close();
        await expect(connecting).rejects.toThrow();
    });

    it("computes the capture's JA4 from the built ClientHello", () => {
        const builtJa4 = computeJa4(builtRecord);
        const capturedJa4 = computeJa4(captured);
        // The dispatch-pinned value; if this fails, the stack emits something
        // other than Chrome 158 (report the four parts, never adjust here).
        expect(capturedJa4).toBe("t13d1517h2_8daaf6152771_cb7bf5808d99");
        expect(builtJa4).toBe(capturedJa4);
    });

    it("emits the same non-GREASE cipher suites, extension types and signature codes", () => {
        const builtCiphers = nonGrease(built.cipherSuites).sort((a, b) => a - b);
        const capturedCiphers = nonGrease(capturedStructure.cipherSuites).sort((a, b) => a - b);
        expect(builtCiphers).toEqual(capturedCiphers);

        const builtExtensions = nonGrease(built.extensions.map((ext) => ext.type)).sort((a, b) => a - b);
        const capturedExtensions = nonGrease(
            capturedStructure.extensions.map((ext) => ext.type),
        ).sort((a, b) => a - b);
        expect(builtExtensions).toEqual(capturedExtensions);
        // 17 non-GREASE extensions: the 16 profile order entries + ALPN.
        expect(builtExtensions).toHaveLength(17);

        const builtSigAlgs = built.extensions.find((ext) => ext.type === 0x000d);
        const capturedSigAlgs = capturedStructure.extensions.find((ext) => ext.type === 0x000d);
        if (
            builtSigAlgs!.payload.kind !== "signatureAlgorithms" ||
            capturedSigAlgs!.payload.kind !== "signatureAlgorithms"
        ) {
            throw new Error("expected signatureAlgorithms payloads");
        }
        expect(nonGrease(builtSigAlgs!.payload.algorithms).sort((a, b) => a - b)).toEqual(
            nonGrease(capturedSigAlgs!.payload.algorithms).sort((a, b) => a - b),
        );
    });

    it("emits the captured trust_anchors body verbatim", () => {
        const builtTrustAnchors = built.extensions.find((ext) => ext.type === 0xca34);
        const capturedTrustAnchors = capturedStructure.extensions.find((ext) => ext.type === 0xca34);
        expect(builtTrustAnchors).toBeDefined();
        expect(capturedTrustAnchors).toBeDefined();
        expect(Array.from(builtTrustAnchors!.data)).toEqual(Array.from(capturedTrustAnchors!.data));
    });
});

describe("chrome-158 — older profiles keep their exact config", () => {
    it("omits opaqueExtensions and greaseSignatureAlgorithms when the profile lacks them", () => {
        const chrome140 = getProfile("chrome-140" as ProfileId);
        const config = profileToClientConfig(chrome140);
        expect("opaqueExtensions" in config).toBe(false);
        expect("greaseSignatureAlgorithms" in config).toBe(false);
    });

    it("forwards both fields for chrome-158", () => {
        const config = profileToClientConfig(getProfile("chrome-158" as ProfileId));
        expect(config.opaqueExtensions).toEqual([
            { type: 0xca34, body: new Uint8Array(Buffer.from(TRUST_ANCHORS_HEX, "hex")) },
        ]);
        expect(config.greaseSignatureAlgorithms).toBe(true);
    });
});
