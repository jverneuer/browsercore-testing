/**
 * @browsercore/testing — public API surface.
 *
 * Protocol verification: RFC compliance tests, browser golden packet captures,
 * integration tests, and benchmarking.
 */

import type { CaptureEntry } from "./captures/manifest.js";

export { loadGolden, compareAgainstGolden } from "./golden/golden.js";
export { runTlsCompliance, runHttp2Compliance, runHttp1Compliance } from "./rfc/rfcTests.js";
export { benchmarkTlsHandshake, benchmarkHttp2Request } from "./bench/bench.js";

export {
    CaptureNormalizerError,
    GoldenMismatchError,
    TestingError,
    UnsupportedSignatureSchemeError,
} from "./errors.js";
export type { CaptureNormalizerErrorCode } from "./errors.js";

export type {
    BenchStats,
    CaptureId,
    CaptureProtocol,
    CaptureSource,
    ComparisonResult,
    GoldenCapture,
    TestCase,
    TestCaseId,
    TestResult,
} from "./types.js";

export { assertNever, bytesToHex, compareBytes, createId } from "./utils.js";

// Test-category model (docs/TEST-SUITE.md) + the 17 vitest suite ids.
// NOTE: the categories barrel is deliberately NOT re-exported — every module
// in it calls vitest describe()/it.todo() at import time, so an eager export
// made importing @browsercore/testing from inside any vitest context throw
// ("Calling the suite function inside test function is not allowed").
// Consumers that want the suites import "@browsercore/testing/categories"
// explicitly (outside test bodies).
export { TestCategory } from "./types.js";
export type { SpecTestCase, TestCategoryId, TestRun, TestStatus } from "./types.js";

/**
 * The vitest category suites (todo skeletons). Deferred via a function so the
 * describe() calls only run when a consumer explicitly asks for them.
 */
export async function loadCategorySuites(): Promise<unknown> {
    return import("./categories/index.js");
}

// Randomized-field comparison (Cat 14 core) + capture manifest.
export { compareBytesWithIgnore } from "./utils.js";
export type { CaptureMeta, ComparisonResultWithIgnore, RandomizedField } from "./types.js";
export type { CaptureEntry } from "./captures/manifest.js";

/**
 * Lazily load the golden-capture manifest.
 *
 * The manifest reads each `.bin` from disk, so it is NOT eagerly evaluated at
 * import time (an eager re-export would force every consumer to pay the read
 * cost — and crash if the tarball lacked `captures/`). Call this only when you
 * actually need the captures.
 */
export async function loadCaptures(): Promise<readonly CaptureEntry[]> {
    const manifest = await import("./captures/manifest.js");
    return manifest.captures;
}

// Pluggable layered reference provider.
export {
    createReferenceProvider,
    CurlImpersonateProvider,
    RealBrowserCaptureProvider,
} from "./reference/reference.js";
export type {
    CurlImpersonateOptions,
    Fingerprint,
    RealBrowserOptions,
    ReferenceProvider,
    ReferenceProviderKind,
} from "./reference/reference.js";

// Fingerprint computation (JA3 / JA4) for Cat 4.
export { computeJa3, computeJa4, Ja3ParseError, parseClientHello } from "./fingerprint/index.js";
export type { Ja3Segments } from "./fingerprint/index.js";

// Akamai HTTP/2 fingerprint string builder (Cat 4).
export {
    buildAkamaiFingerprint,
    H2_SETTINGS,
} from "./fingerprint/index.js";
export type {
    AkamaiFingerprintInput,
    H2PseudoHeader,
    H2Setting,
} from "./fingerprint/index.js";

// Node.js reference oracle — deterministic comparison target for the primitive
// layers (crypto, dns, zlib, wire format). See src/reference/node-reference.ts.
export {
    nodeCrypto,
    nodeDns,
    nodeZlib,
    nodeHttp,
    toError,
    compareBytesOutcome,
} from "./reference/node-reference.js";
export type { CompareOutcome, HashAlgorithm } from "./reference/node-reference.js";

// E2E TLS sink server — live handshake verification oracle (plan
// docs/E2E_TEST_PLAN.md). The sink performs a real TLS 1.3 handshake and
// returns the raw ClientHello bytes it saw on the wire, plus parsed handshake
// inspection (protocol, cipher, ALPN, SNI). Reusable by any package that
// wants to verify its TLS stack against a real server.
export { TlsSinkServer } from "./e2e/sink-server.js";
export type { ClientHelloCapture, HandshakeResult } from "./e2e/sink-server.js";

// Self-signed ECDSA P-256 certificate generator (runtime, no openssl).
export { generateSelfSignedCert } from "./e2e/cert-gen.js";
export type { SelfSignedCert } from "./e2e/cert-gen.js";

// E2E HTTPS traffic server — local TLS termination oracle for the traffic
// gate. Spins up a real HTTPS server with a throwaway self-signed cert and
// returns a known body + marker header so a client test can assert the full
// request path (TCP → TLS → HTTP) worked. Reusable by any package that wants
// to verify its HTTP stack against a real local server.
export { TrafficServer } from "./e2e/traffic-server.js";
export type { TrafficResult } from "./e2e/traffic-server.js";

// Minimal ClientHello wire parser — structural assertions for the e2e matrix.
// (Distinct from the JA3 `parseClientHello` re-exported from fingerprint.)
// Note: `parseClientHello` is intentionally NOT re-exported here to avoid
// colliding with the JA3 `parseClientHello` from ./fingerprint/index.js.
// Consumers of the e2e parser import it directly from ./e2e/parse-clienthello.js.
export {
    parseClientHelloWire,
    peekRecordHeader,
    findExtension,
    parseSniHostname,
    parseAlpnProtocols,
    parseSupportedVersions,
    decodeSni,
    decodeAlpn,
    decodeSupportedVersions,
    isGrease,
    nonGreaseCipherSuites,
    nonGreaseExtensionTypes,
    EXT,
    GREASE_SENTINELS,
    ClientHelloParseError,
} from "./e2e/parse-clienthello.js";
export type {
    ParsedClientHello,
    ParsedExtension,
    ExtensionTypeValue,
} from "./e2e/parse-clienthello.js";

// Provider interfaces + Node-backed factories (Rule 21 — runtime independence).
// Higher layers depend on the interfaces; the factories return the production
// defaults. Tests inject fakes through the interfaces.
export { createFileSystem, createPath, NodeFileSystemProvider, NodePathProvider } from "./node-provider.js";
export type { FileSystemProvider, PathProvider } from "./provider.js";

// Capture normalisation — a recorded real-Chrome capture (tools/capture
// output) becomes a normalized capture object: order-invariant, GREASE-masked
// ClientHello structure with derived randomized-field masks, ordered H2
// settings/headers without timing, and re-capture-stable provenance. The
// recording format itself is the shared contract in
// src/capture/recording-format.ts (the harness writes it, this reads it).
export {
    GREASE_SENTINEL,
    NORMALIZED_CAPTURE_FORMAT_VERSION,
    normalizeRecording,
    normalizeRecordingText,
    parseCaptureManifest,
    parseRecordingJsonl,
} from "./capture/normalize.js";
export type {
    NormalizedCapture,
    NormalizedClientHello,
    NormalizedClientHelloExtension,
    NormalizedExtensionPayload,
    NormalizedHttp2Request,
    NormalizedHttp2Session,
    NormalizedKeyShare,
    NormalizedProvenance,
    NormalizedTlsConnection,
    ParsedRecording,
    ValidatedCaptureManifest,
} from "./capture/normalize.js";
export {
    TLS_CONTENT_TYPE,
    parseTlsRecords,
    reassembleHandshakeMessages,
} from "./capture/parse-tls-records.js";
export type {
    ReassembledHandshakeMessage,
    TlsContentType,
    TlsRecord,
} from "./capture/parse-tls-records.js";
export { CLIENT_HELLO_EXTENSION_TYPE, parseClientHelloStructure } from "./capture/parse-clienthello.js";
export type {
    ClientHelloExtensionPayload,
    ParsedClientHelloExtension,
    ParsedClientHelloStructure,
    ParsedKeyShareEntry,
    ParsedPskBinder,
    ParsedPskIdentity,
} from "./capture/parse-clienthello.js";
export {
    CAPTURE_FILE_NAMES,
    CAPTURE_HOSTNAME,
    RECORDING_FORMAT_VERSION,
} from "./capture/recording-format.js";
export type {
    CaptureManifest,
    CaptureOutcome,
    ChromeProvenance,
    H2SettingEntry,
    H2HeadersEvent,
    H2RemoteSettingsEvent,
    H2ServerErrorEvent,
    KeylogLineEvent,
    ConnectionClosedEvent,
    RecordingEvent,
    RecordingHeaderEvent,
    SegmentEvent,
    SessionIndex,
    ConnectionIndex,
} from "./capture/recording-format.js";
