/**
 * Capture normalisation: a recorded real-Chrome capture (`recording.jsonl`
 * plus `capture.manifest.json`, produced by the harness in `tools/capture`)
 * becomes a normalized capture object — the stable, order-invariant,
 * GREASE-masked shape the fixture pipeline and conformance tests consume.
 *
 * Normalisation rules:
 *
 * - client_random and the TLS 1.3 session id are replaced by mask entries
 *   (reason `random`); their values never enter the normalized output.
 * - Every GREASE value (RFC 8701 — ciphers, groups, signature algorithms,
 *   supported versions, extension types, 1-byte key shares) becomes the
 *   literal `GREASE` sentinel; its wire position is recorded as a mask entry
 *   (reason `grease`). Mask offsets are computed per capture from the parsed
 *   structure — they are not stable across connections.
 * - Extension order is per-connection in real Chrome; the normalized
 *   extension list is sorted by type (GREASE entries last) so the set and
 *   the payloads are the stable identity.
 * - key_share group ids and value lengths are preserved; the share values
 *   are masked (reason `ephemeral_key`). The ECH GREASE extension keeps its
 *   presence only; its body length varies per connection and is masked.
 * - HTTP/2 settings stay in the order the client sent them; request headers
 *   stay in wire order; the :authority port is stripped.
 * - Timing never enters the output; the H2 event flow is summarized as an
 *   ordered event-type sequence only.
 * - Provenance carries only what survives a re-capture with the same
 *   binary: Chrome usage + version, platform, arch, Node version. Capture
 *   dates, binary paths, per-run flags and certificate details stay in the
 *   capture manifest.
 *
 * The output is deterministic: the same recording normalizes to a
 * byte-identical JSON document.
 *
 * Partial recordings are refused: any manifest whose `outcome.kind` is not
 * `"completed"` is rejected with a typed error.
 */

import { isGrease } from "../e2e/parse-clienthello.js";
import { CaptureNormalizerError } from "../errors.js";
import type { H2Setting } from "../fingerprint/akamai-http2.js";
import type { RandomizedField } from "../types.js";
import {
    parseClientHelloStructure,
    type ClientHelloExtensionPayload,
    type ParsedClientHelloExtension,
    type ParsedClientHelloStructure,
} from "./parse-clienthello.js";
import {
    parseTlsRecords,
    reassembleHandshakeMessages,
} from "./parse-tls-records.js";
import {
    CAPTURE_HOSTNAME,
    RECORDING_FORMAT_VERSION,
    type CaptureOutcome,
    type H2SettingEntry,
    type RecordingEvent,
    type RecordingHeaderEvent,
    type SegmentEvent,
} from "./recording-format.js";

/** Version of the normalized capture shape itself. */
export const NORMALIZED_CAPTURE_FORMAT_VERSION = 1;

/** Literal replacing every GREASE value in normalized JSON. */
export const GREASE_SENTINEL = "GREASE";

/** A normalized ClientHello extension: hex type (or the GREASE sentinel) + decoded payload. */
export interface NormalizedClientHelloExtension {
    /** Lowercase 4-hex extension type, or {@link GREASE_SENTINEL}. */
    readonly type: string;
    readonly payload: NormalizedExtensionPayload;
}

/** Decoded extension payload with all per-connection values removed. */
export type NormalizedExtensionPayload =
    | { readonly kind: "serverName"; readonly hostname: string }
    | { readonly kind: "supportedGroups"; readonly groups: readonly string[] }
    | { readonly kind: "ecPointFormats"; readonly formats: readonly number[] }
    | { readonly kind: "signatureAlgorithms"; readonly algorithms: readonly string[] }
    | { readonly kind: "alpn"; readonly protocols: readonly string[] }
    | { readonly kind: "keyShare"; readonly shares: readonly NormalizedKeyShare[] }
    | { readonly kind: "pskKeyExchangeModes"; readonly modes: readonly number[] }
    | { readonly kind: "supportedVersions"; readonly versions: readonly string[] }
    | { readonly kind: "compressCertificate"; readonly algorithms: readonly string[] }
    | { readonly kind: "renegotiationInfo"; readonly valueHex: string }
    | { readonly kind: "sessionTicket" }
    | { readonly kind: "statusRequest" }
    | { readonly kind: "signedCertificateTimestamp" }
    | { readonly kind: "extendedMasterSecret" }
    | { readonly kind: "earlyData" }
    | { readonly kind: "padding"; readonly length: number }
    | { readonly kind: "preSharedKey"; readonly identities: number; readonly binders: number }
    | { readonly kind: "encryptedClientHello" }
    | { readonly kind: "grease" }
    | { readonly kind: "opaque"; readonly dataHex: string };

/** One key_share entry: group id (hex or GREASE) + value length; the value bytes are masked. */
export interface NormalizedKeyShare {
    readonly group: string;
    readonly keyLength: number;
}

/** The normalized ClientHello: wire-stable fields only, extensions sorted by type. */
export interface NormalizedClientHello {
    readonly legacyVersion: string;
    /** Cipher suites in wire order; GREASE values replaced by the sentinel. */
    readonly cipherSuites: readonly string[];
    readonly compressionMethods: readonly number[];
    /** Sorted by type (GREASE entries last) — wire order is per-connection. */
    readonly extensions: readonly NormalizedClientHelloExtension[];
    /** Real Chrome permutes extension order per connection. */
    readonly extensionOrder: "permuted-per-connection";
}

/** One relayed connection's ClientHello plus the mask ranges derived from its structure. */
export interface NormalizedTlsConnection {
    readonly connection: number;
    readonly clientHello: NormalizedClientHello;
    /**
     * Byte ranges of the connection's client-to-server stream that vary per
     * connection (offsets from the stream start). Feed them to
     * `compareBytesWithIgnore` when comparing raw first-flight bytes.
     */
    readonly randomizedFields: readonly RandomizedField[];
}

/** One request's headers: wire order preserved, values as recorded. */
export interface NormalizedHttp2Request {
    /** Header names (incl. pseudo-headers) in wire order. */
    readonly order: readonly string[];
    /** Decoded values keyed by name; the :authority port is stripped. */
    readonly values: Readonly<Record<string, string | string[]>>;
}

/** One HTTP/2 session: settings in sent order, requests in wire order, no timing. */
export interface NormalizedHttp2Session {
    readonly session: number;
    /** SETTINGS entries in the order the client sent them. */
    readonly settings: readonly H2Setting[];
    readonly requests: readonly NormalizedHttp2Request[];
    /** Ordered event-type sequence — structure without timing deltas. */
    readonly eventSequence: readonly ("settings" | "headers")[];
}

/** Re-capture-stable provenance; run-specific details stay in the capture manifest. */
export interface NormalizedProvenance {
    readonly chromeUsed: boolean;
    readonly chromeVersion: string | null;
    readonly platform: string;
    readonly arch: string;
    readonly nodeVersion: string;
}

/** The normalized capture: the fixture pipeline's input shape. */
export interface NormalizedCapture {
    readonly formatVersion: typeof NORMALIZED_CAPTURE_FORMAT_VERSION;
    readonly hostname: string;
    /** One entry per connection that carried a ClientHello, in connection order. */
    readonly tls: readonly NormalizedTlsConnection[];
    /** One entry per HTTP/2 session that produced events, in session order. */
    readonly http2: readonly NormalizedHttp2Session[];
    readonly provenance: NormalizedProvenance;
}

/** A validated recording: header + typed events, ready for normalization. */
export interface ParsedRecording {
    readonly header: RecordingHeaderEvent;
    readonly events: readonly RecordingEvent[];
}

/** The manifest fields the normaliser consumes (the rest is not read). */
export interface ValidatedCaptureManifest {
    readonly platform: string;
    readonly arch: string;
    readonly nodeVersion: string;
    readonly chromeUsed: boolean;
    readonly chromeVersion: string | null;
    readonly outcome: CaptureOutcome;
}

// --- Recording (JSONL) validation ---------------------------------------

/**
 * Parse and validate a `recording.jsonl` document.
 *
 * @throws {CaptureNormalizerError} with code `"malformed-recording"` for
 * structural problems (bad JSON, wrong header line, unknown event type,
 * segment hex/len mismatch) and `"unsupported-format-version"` when the
 * header declares a different format version than this package understands.
 *
 * Timing fields (`tMs`, `wallMs`) and keylog lines are not consumed by the
 * normaliser and are not validated beyond JSON.
 */
export function parseRecordingJsonl(text: string): ParsedRecording {
    const lines = text.split("\n").filter((line) => line.length > 0);
    if (lines.length === 0) {
        throw new CaptureNormalizerError("malformed-recording", "Recording is empty");
    }

    const headerValue = parseJsonLine(lines[0]!, 1);
    if (
        typeof headerValue !== "object" ||
        headerValue === null ||
        (headerValue as Record<string, unknown>)["type"] !== "recordingHeader"
    ) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            "Recording line 1 is not a recordingHeader event",
        );
    }
    const header: RecordingHeaderEvent = headerValue as RecordingHeaderEvent;
    if (header.formatVersion !== RECORDING_FORMAT_VERSION) {
        throw new CaptureNormalizerError(
            "unsupported-format-version",
            `Recording format version ${String(header.formatVersion)} is not supported (this package understands ${RECORDING_FORMAT_VERSION as number})`,
        );
    }
    if (typeof header.hostname !== "string") {
        throw new CaptureNormalizerError("malformed-recording", "Recording header hostname is not a string");
    }
    // The capture contract fixes the hostname the client connected to; a
    // recording against anything else is not this harness's output.
    if (header.hostname !== CAPTURE_HOSTNAME) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording header hostname "${header.hostname}" is not the capture hostname "${CAPTURE_HOSTNAME}"`,
        );
    }
    if (typeof header.startedAtIso !== "string") {
        throw new CaptureNormalizerError(
            "malformed-recording",
            "Recording header startedAtIso is not a string",
        );
    }

    const events: RecordingEvent[] = [];
    for (let i = 1; i < lines.length; i++) {
        events.push(parseEventLine(parseJsonLine(lines[i]!, i + 1), i + 1));
    }
    return { header, events };
}

function parseJsonLine(line: string, lineNumber: number): unknown {
    try {
        return JSON.parse(line) as unknown;
    } catch (e) {
        const cause = e instanceof Error ? e : new Error(String(e));
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber} is not valid JSON`,
            { cause },
        );
    }
}

function isTypedEvent(value: object, type: string): boolean {
    return (value as Record<string, unknown>)["type"] === type;
}

function parseEventLine(value: unknown, lineNumber: number): RecordingEvent {
    if (typeof value !== "object" || value === null) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber} is not an object`,
        );
    }
    const obj = value as Record<string, unknown>;
    const type = obj["type"];
    switch (type) {
        case "segment":
            return validateSegment(obj, lineNumber);
        case "connectionClosed":
            return validateMinimal(obj, "connectionClosed", lineNumber);
        case "h2RemoteSettings":
            return validateRemoteSettings(obj, lineNumber);
        case "h2Headers":
            return validateHeaders(obj, lineNumber);
        case "keylogLine":
            return validateMinimal(obj, "keylogLine", lineNumber);
        case "h2ServerError":
            return validateMinimal(obj, "h2ServerError", lineNumber);
        default:
            throw new CaptureNormalizerError(
                "malformed-recording",
                `Recording line ${lineNumber} has unknown event type ${JSON.stringify(type)}`,
            );
    }
}

function requireInt(value: unknown, minimum: number, field: string, lineNumber: number): number {
    if (typeof value !== "number" || !Number.isInteger(value) || value < minimum) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: ${field} must be an integer >= ${minimum}`,
        );
    }
    return value;
}

function validateSegment(obj: Record<string, unknown>, lineNumber: number): SegmentEvent {
    requireInt(obj["connection"], 1, "segment.connection", lineNumber);
    const dir = obj["dir"];
    if (dir !== "C->S" && dir !== "S->C") {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: segment.dir must be "C->S" or "S->C"`,
        );
    }
    const len = requireInt(obj["len"], 0, "segment.len", lineNumber);
    const hex = obj["hex"];
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: segment.hex must be even-length lowercase hex`,
        );
    }
    if (hex.length / 2 !== len) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: segment.len ${len} does not match hex length ${hex.length / 2}`,
        );
    }
    // Timing fields are deliberately not validated: the normaliser never
    // reads them (they stay in the raw recording only).
    return obj as unknown as SegmentEvent;
}

function validateRemoteSettings(obj: Record<string, unknown>, lineNumber: number): RecordingEvent {
    requireInt(obj["session"], 1, "h2RemoteSettings.session", lineNumber);
    const settings = obj["settings"];
    if (!Array.isArray(settings)) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: h2RemoteSettings.settings must be an array`,
        );
    }
    for (const entry of settings) {
        if (
            !Array.isArray(entry) ||
            entry.length !== 2 ||
            typeof entry[0] !== "string" ||
            !/^\d+$/.test(entry[0]) ||
            typeof entry[1] !== "number" ||
            !Number.isInteger(entry[1]) ||
            entry[1] < 0 ||
            entry[1] > 0xffff_ffff
        ) {
            throw new CaptureNormalizerError(
                "malformed-recording",
                `Recording line ${lineNumber}: h2RemoteSettings.settings entries must be [decimal-string id, uint32 value]`,
            );
        }
    }
    return obj as unknown as RecordingEvent;
}

function validateHeaders(obj: Record<string, unknown>, lineNumber: number): RecordingEvent {
    requireInt(obj["session"], 1, "h2Headers.session", lineNumber);
    const order = obj["order"];
    if (!Array.isArray(order) || order.some((name) => typeof name !== "string")) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: h2Headers.order must be an array of strings`,
        );
    }
    const kv = obj["kv"];
    if (typeof kv !== "object" || kv === null || Array.isArray(kv)) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber}: h2Headers.kv must be an object`,
        );
    }
    for (const [name, value] of Object.entries(kv)) {
        const valid =
            typeof value === "string" ||
            (Array.isArray(value) && value.every((item) => typeof item === "string"));
        if (!valid) {
            throw new CaptureNormalizerError(
                "malformed-recording",
                `Recording line ${lineNumber}: h2Headers.kv["${name}"] must be a string or string array`,
            );
        }
    }
    return obj as unknown as RecordingEvent;
}

/** Type-check an event the normaliser consumes by type only. */
function validateMinimal(value: unknown, type: string, lineNumber: number): RecordingEvent {
    if (typeof value !== "object" || value === null || !isTypedEvent(value, type)) {
        throw new CaptureNormalizerError(
            "malformed-recording",
            `Recording line ${lineNumber} is not a ${type} event`,
        );
    }
    return value as RecordingEvent;
}

// --- Manifest validation -------------------------------------------------

/**
 * Validate the capture manifest fields the normaliser consumes.
 *
 * Manifest fields the normaliser does not read (capture date, server
 * certificate details, stream/file hashes, totals, Chrome binary path and
 * flags) are not validated.
 *
 * @throws {CaptureNormalizerError} with code `"malformed-manifest"` for
 * invalid consumed fields and `"unsupported-format-version"` for a foreign
 * `formatVersion`.
 */
export function parseCaptureManifest(value: unknown): ValidatedCaptureManifest {
    if (typeof value !== "object" || value === null) {
        throw new CaptureNormalizerError("malformed-manifest", "Capture manifest is not an object");
    }
    const obj = value as Record<string, unknown>;
    if (obj["formatVersion"] !== RECORDING_FORMAT_VERSION) {
        throw new CaptureNormalizerError(
            "unsupported-format-version",
            `Capture manifest format version ${String(obj["formatVersion"])} is not supported (this package understands ${RECORDING_FORMAT_VERSION})`,
        );
    }
    const platform = requireString(obj["platform"], "platform");
    const arch = requireString(obj["arch"], "arch");
    const nodeVersion = requireString(obj["nodeVersion"], "nodeVersion");

    const chrome = obj["chrome"];
    let chromeUsed: boolean;
    let chromeVersion: string | null;
    if (typeof chrome === "object" && chrome !== null) {
        const chromeObj = chrome as Record<string, unknown>;
        if (typeof chromeObj["used"] !== "boolean") {
            throw new CaptureNormalizerError(
                "malformed-manifest",
                "Capture manifest chrome.used is not a boolean",
            );
        }
        chromeUsed = chromeObj["used"];
        const version = chromeObj["version"];
        if (version !== null && typeof version !== "string") {
            throw new CaptureNormalizerError(
                "malformed-manifest",
                "Capture manifest chrome.version is not a string or null",
            );
        }
        chromeVersion = version;
    } else {
        throw new CaptureNormalizerError(
            "malformed-manifest",
            "Capture manifest chrome is not an object",
        );
    }

    return { platform, arch, nodeVersion, chromeUsed, chromeVersion, outcome: validateOutcome(obj["outcome"]) };
}

function requireString(value: unknown, field: string): string {
    if (typeof value !== "string") {
        throw new CaptureNormalizerError(
            "malformed-manifest",
            `Capture manifest ${field} is not a string`,
        );
    }
    return value;
}

function validateOutcome(value: unknown): CaptureOutcome {
    if (typeof value !== "object" || value === null) {
        throw new CaptureNormalizerError("malformed-manifest", "Capture manifest outcome is not an object");
    }
    const obj = value as Record<string, unknown>;
    switch (obj["kind"]) {
        case "completed":
            return { kind: "completed" };
        case "chrome-exited": {
            const exitCode = obj["exitCode"];
            if (exitCode !== null && typeof exitCode !== "number") {
                throw new CaptureNormalizerError(
                    "malformed-manifest",
                    "Capture manifest outcome.exitCode is not a number or null",
                );
            }
            const signal = obj["signal"];
            if (signal !== null && typeof signal !== "string") {
                throw new CaptureNormalizerError(
                    "malformed-manifest",
                    "Capture manifest outcome.signal is not a string or null",
                );
            }
            return {
                kind: "chrome-exited",
                exitCode: exitCode as number | null,
                signal: signal as string | null,
            };
        }
        case "deadline":
            return { kind: "deadline" };
        default:
            throw new CaptureNormalizerError(
                "malformed-manifest",
                `Capture manifest outcome.kind ${JSON.stringify(obj["kind"])} is unknown`,
            );
    }
}

// --- Normalisation -------------------------------------------------------

/**
 * Validate inputs and normalize in one call from raw material.
 *
 * @param recordingJsonlText the exact contents of `recording.jsonl`
 * @param manifest the parsed `capture.manifest.json` (untrusted)
 */
export function normalizeRecordingText(recordingJsonlText: string, manifest: unknown): NormalizedCapture {
    return normalizeRecording(parseRecordingJsonl(recordingJsonlText), parseCaptureManifest(manifest));
}

/**
 * Normalize a parsed recording against a validated manifest.
 *
 * @throws {CaptureNormalizerError} with code `"partial-recording"` when the
 * manifest outcome is not `"completed"`, `"clienthello-not-found"` when a
 * connection with client-to-server traffic carries no ClientHello as its
 * first handshake message, and the parse/record codes documented on the
 * parse functions for malformed input.
 */
export function normalizeRecording(
    recording: ParsedRecording,
    manifest: ValidatedCaptureManifest,
): NormalizedCapture {
    if (manifest.outcome.kind !== "completed") {
        throw new CaptureNormalizerError(
            "partial-recording",
            `Recording is partial (outcome.kind "${manifest.outcome.kind}") and is refused; only completed captures normalize`,
        );
    }

    return {
        formatVersion: NORMALIZED_CAPTURE_FORMAT_VERSION,
        hostname: recording.header.hostname,
        tls: normalizeTlsConnections(recording.events),
        http2: normalizeHttp2Sessions(recording.events),
        provenance: {
            chromeUsed: manifest.chromeUsed,
            chromeVersion: manifest.chromeVersion,
            platform: manifest.platform,
            arch: manifest.arch,
            nodeVersion: manifest.nodeVersion,
        },
    };
}

function normalizeTlsConnections(events: readonly RecordingEvent[]): readonly NormalizedTlsConnection[] {
    const streams = new Map<number, Uint8Array[]>();
    for (const event of events) {
        if (event.type === "segment" && event.dir === "C->S") {
            const parts = streams.get(event.connection) ?? [];
            parts.push(hexToBytes(event.hex));
            streams.set(event.connection, parts);
        }
    }

    const connections: NormalizedTlsConnection[] = [];
    const connectionIds = [...streams.keys()].sort((a, b) => a - b);
    for (const connection of connectionIds) {
        const stream = concatBytes(streams.get(connection) ?? []);
        if (stream.length === 0) continue;
        const messages = reassembleHandshakeMessages(parseTlsRecords(stream));
        const first = messages[0];
        if (first === undefined || first.messageType !== 1) {
            throw new CaptureNormalizerError(
                "clienthello-not-found",
                `Connection ${connection} carries no ClientHello as its first handshake message`,
            );
        }
        const structure = parseClientHelloStructure(first.byteOffset, first.bytes);
        connections.push({
            connection,
            clientHello: normalizeClientHello(structure),
            randomizedFields: deriveRandomizedFields(structure),
        });
    }
    return connections;
}

function normalizeClientHello(structure: ParsedClientHelloStructure): NormalizedClientHello {
    const extensions = structure.extensions
        .map(normalizeExtension)
        .sort((a, b) => {
            const greaseA = a.normalized.type === GREASE_SENTINEL;
            const greaseB = b.normalized.type === GREASE_SENTINEL;
            if (greaseA !== greaseB) return greaseA ? 1 : -1;
            return a.sortType - b.sortType;
        })
        .map((entry) => entry.normalized);

    return {
        legacyVersion: structure.legacyVersionHex,
        cipherSuites: structure.cipherSuites.map((suite) => normalizeHexValue(suite)),
        compressionMethods: [...structure.compressionMethods],
        extensions,
        extensionOrder: "permuted-per-connection",
    };
}

/** Decorated normalized extension: sort keys ride along, then are stripped. */
function normalizeExtension(extension: ParsedClientHelloExtension): {
    readonly sortType: number;
    readonly normalized: NormalizedClientHelloExtension;
} {
    const grease = isGrease(extension.type);
    return {
        sortType: extension.type,
        normalized: {
            type: grease ? GREASE_SENTINEL : hex16(extension.type),
            payload: normalizeExtensionPayload(extension.type, extension.payload),
        },
    };
}

function normalizeExtensionPayload(
    wireType: number,
    payload: ClientHelloExtensionPayload,
): NormalizedExtensionPayload {
    switch (payload.kind) {
        case "serverName":
            return { kind: "serverName", hostname: payload.hostname };
        case "supportedGroups":
            return { kind: "supportedGroups", groups: payload.groups.map(normalizeHexValue) };
        case "ecPointFormats":
            return { kind: "ecPointFormats", formats: [...payload.formats] };
        case "signatureAlgorithms":
            return { kind: "signatureAlgorithms", algorithms: payload.algorithms.map(normalizeHexValue) };
        case "alpn":
            return { kind: "alpn", protocols: [...payload.protocols] };
        case "keyShare":
            return {
                kind: "keyShare",
                shares: payload.shares.map((share) => ({
                    group: normalizeHexValue(share.group),
                    keyLength: share.keyLength,
                })),
            };
        case "pskKeyExchangeModes":
            return { kind: "pskKeyExchangeModes", modes: [...payload.modes] };
        case "supportedVersions":
            return { kind: "supportedVersions", versions: payload.versions.map(normalizeHexValue) };
        case "compressCertificate":
            return { kind: "compressCertificate", algorithms: payload.algorithms.map(normalizeHexValue) };
        case "renegotiationInfo":
            return { kind: "renegotiationInfo", valueHex: payload.valueHex };
        case "padding":
            return { kind: "padding", length: payload.length };
        case "preSharedKey":
            return {
                kind: "preSharedKey",
                identities: payload.identities.length,
                binders: payload.binders.length,
            };
        default:
            return normalizePresenceOrOpaquePayload(wireType, payload);
    }
}

function normalizePresenceOrOpaquePayload(
    wireType: number,
    payload: ClientHelloExtensionPayload,
): NormalizedExtensionPayload {
    switch (payload.kind) {
        case "sessionTicket":
        case "statusRequest":
        case "signedCertificateTimestamp":
        case "extendedMasterSecret":
        case "earlyData":
        case "encryptedClientHello":
        case "grease":
            return { kind: payload.kind };
        case "opaque":
            return { kind: "opaque", dataHex: payload.dataHex };
        default:
            throw new CaptureNormalizerError(
                "clienthello-malformed",
                `Unhandled extension payload kind "${payload.kind}" for extension 0x${wireType.toString(16)}`,
            );
    }
}

/** Grease values become the sentinel; everything else becomes 4-hex lowercase. */
function normalizeHexValue(value: number): string {
    return isGrease(value) ? GREASE_SENTINEL : hex16(value);
}

function hex16(value: number): string {
    return value.toString(16).padStart(4, "0");
}

/**
 * Derive the randomized-field mask ranges from the parsed ClientHello
 * structure — offsets into the connection's client-to-server stream. Every
 * byte that varies per connection lands in exactly one range: the client
 * random and session id (random), GREASE values in every list slot plus
 * GREASE extension type fields plus the ECH GREASE body (grease), key share
 * values (ephemeral_key) and pre_shared_key tickets/ages (random) and
 * binders (nonce).
 */
function deriveRandomizedFields(structure: ParsedClientHelloStructure): readonly RandomizedField[] {
    const fields: RandomizedField[] = [
        { byteOffset: structure.randomByteOffset, length: 32, reason: "random" },
    ];
    if (structure.sessionIdLength > 0) {
        fields.push({
            byteOffset: structure.sessionIdByteOffset,
            length: structure.sessionIdLength,
            reason: "random",
        });
    }

    structure.cipherSuites.forEach((suite, index) => {
        if (isGrease(suite)) {
            fields.push({
                byteOffset: structure.cipherSuitesByteOffset + 2 * index,
                length: 2,
                reason: "grease",
            });
        }
    });

    for (const extension of structure.extensions) {
        if (isGrease(extension.type)) {
            // The whole entry is meaningless per RFC 8701 — type, length and
            // any body bytes may all vary per connection.
            fields.push({
                byteOffset: extension.typeByteOffset,
                length: 4 + extension.data.length,
                reason: "grease",
            });
        }
        deriveExtensionMask(extension, fields);
    }

    return [...fields].sort((a, b) => a.byteOffset - b.byteOffset);
}

function deriveExtensionMask(extension: ParsedClientHelloExtension, fields: RandomizedField[]): void {
    const payload = extension.payload;
    switch (payload.kind) {
        case "supportedGroups":
            payload.groups.forEach((group, index) => {
                if (isGrease(group)) {
                    fields.push({
                        byteOffset: extension.dataByteOffset + 2 + 2 * index,
                        length: 2,
                        reason: "grease",
                    });
                }
            });
            return;
        case "signatureAlgorithms":
            payload.algorithms.forEach((algorithm, index) => {
                if (isGrease(algorithm)) {
                    fields.push({
                        byteOffset: extension.dataByteOffset + 2 + 2 * index,
                        length: 2,
                        reason: "grease",
                    });
                }
            });
            return;
        case "supportedVersions":
            payload.versions.forEach((version, index) => {
                if (isGrease(version)) {
                    fields.push({
                        byteOffset: extension.dataByteOffset + 1 + 2 * index,
                        length: 2,
                        reason: "grease",
                    });
                }
            });
            return;
        case "keyShare":
            for (const share of payload.shares) {
                if (isGrease(share.group)) {
                    fields.push({ byteOffset: share.groupByteOffset, length: 2, reason: "grease" });
                }
                fields.push({
                    byteOffset: share.keyByteOffset,
                    length: share.keyLength,
                    reason: "ephemeral_key",
                });
            }
            return;
        case "preSharedKey":
            for (const identity of payload.identities) {
                fields.push({
                    byteOffset: identity.ticketByteOffset,
                    length: identity.ticketByteLength,
                    reason: "random",
                });
                fields.push({
                    byteOffset: identity.ticketAgeByteOffset,
                    length: 4,
                    reason: "nonce",
                });
            }
            for (const binder of payload.binders) {
                fields.push({
                    byteOffset: binder.binderByteOffset,
                    length: binder.binderByteLength,
                    reason: "nonce",
                });
            }
            return;
        case "encryptedClientHello":
            fields.push({
                byteOffset: extension.dataByteOffset,
                length: extension.data.length,
                reason: "grease",
            });
            return;
        default:
            return;
    }
}

function normalizeHttp2Sessions(events: readonly RecordingEvent[]): readonly NormalizedHttp2Session[] {
    interface SessionAccumulator {
        readonly settings: H2Setting[];
        readonly requests: NormalizedHttp2Request[];
        readonly eventSequence: ("settings" | "headers")[];
    }
    const sessions = new Map<number, SessionAccumulator>();
    const ensure = (session: number): SessionAccumulator => {
        const existing = sessions.get(session);
        if (existing !== undefined) return existing;
        const fresh: SessionAccumulator = { settings: [], requests: [], eventSequence: [] };
        sessions.set(session, fresh);
        return fresh;
    };

    for (const event of events) {
        if (event.type === "h2RemoteSettings") {
            const accumulator = ensure(event.session);
            accumulator.settings.push(...event.settings.map(toH2Setting));
            accumulator.eventSequence.push("settings");
        } else if (event.type === "h2Headers") {
            const accumulator = ensure(event.session);
            accumulator.requests.push({
                order: [...event.order],
                values: stripAuthorityPorts(event.kv),
            });
            accumulator.eventSequence.push("headers");
        }
    }

    return [...sessions.entries()]
        .sort(([a], [b]) => a - b)
        .map(([session, accumulator]) => ({ session, ...accumulator }));
}

/** Recording settings entries carry decimal-string ids (Node's Settings keys). */
function toH2Setting(entry: H2SettingEntry): H2Setting {
    return { id: Number(entry[0]), value: entry[1] };
}

/** The :authority port is connection-specific and stripped. */
function stripAuthorityPorts(kv: Readonly<Record<string, string | string[]>>): Record<string, string | string[]> {
    const stripped: Record<string, string | string[]> = {};
    for (const [name, value] of Object.entries(kv)) {
        stripped[name] = name === ":authority" ? stripPort(value) : value;
    }
    return stripped;
}

function stripPort(value: string | string[]): string | string[] {
    return typeof value === "string" ? stripAuthorityPort(value) : value.map(stripAuthorityPort);
}

function stripAuthorityPort(authority: string): string {
    const colon = authority.lastIndexOf(":");
    if (colon < 0) return authority;
    if (authority.lastIndexOf("]") > colon) return authority; // bare IPv6 literal
    const port = authority.slice(colon + 1);
    if (!/^\d+$/.test(port)) return authority;
    return authority.slice(0, colon);
}

function hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    }
    return bytes;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}
