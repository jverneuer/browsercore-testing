/**
 * Offset-annotated ClientHello parser for capture normalisation.
 *
 * Distinct from the JA3 parser (`src/fingerprint`, which returns JA3
 * segments) and from the e2e structural parser (`src/e2e/parse-clienthello`,
 * which returns offsets-free structure): this walk records the absolute byte
 * offset of every field inside the recorded stream so the normaliser can
 * derive the randomized-field masks the golden comparison consumes, and it
 * decodes each extension payload it needs (GREASE detection per RFC 8701,
 * key shares, ECH GREASE presence, pre_shared_key identities/binders).
 *
 * Reuses the GREASE classification from `src/e2e/parse-clienthello.ts` so
 * both parsers agree on what a GREASE value is.
 */

import { isGrease } from "../e2e/parse-clienthello.js";
import { CaptureNormalizerError } from "../errors.js";
import { bytesToHex } from "../utils.js";
import { readUint16Be, readUint24Be } from "./parse-tls-records.js";

/** ClientHello extension types the normaliser decodes structurally. */
export const CLIENT_HELLO_EXTENSION_TYPE = {
    serverName: 0x0000,
    statusRequest: 0x0005,
    supportedGroups: 0x000a,
    ecPointFormats: 0x000b,
    signatureAlgorithms: 0x000d,
    alpn: 0x0010,
    signedCertificateTimestamp: 0x0012,
    padding: 0x0015,
    extendedMasterSecret: 0x0017,
    compressCertificate: 0x001b,
    sessionTicket: 0x0023,
    supportedVersions: 0x002b,
    pskKeyExchangeModes: 0x002d,
    keyShare: 0x0033,
    earlyData: 0x002a,
    preSharedKey: 0x0029,
    renegotiationInfo: 0xff01,
    encryptedClientHello: 0xfe0d,
} as const;

/** One key_share client-share entry with its absolute stream offsets. */
export interface ParsedKeyShareEntry {
    readonly group: number;
    /** Offset of the 2-byte group id in the stream. */
    readonly groupByteOffset: number;
    readonly keyLength: number;
    /** Offset of the share's public value bytes in the stream. */
    readonly keyByteOffset: number;
}

/** One pre_shared_key identity with its absolute stream offsets. */
export interface ParsedPskIdentity {
    /** Offset + length of the opaque ticket bytes in the stream. */
    readonly ticketByteOffset: number;
    readonly ticketByteLength: number;
    /** Offset of the 4-byte obfuscated_ticket_age in the stream. */
    readonly ticketAgeByteOffset: number;
}

/** One pre_shared_key binder with its absolute stream offsets. */
export interface ParsedPskBinder {
    readonly binderByteOffset: number;
    readonly binderByteLength: number;
}

/** Decoded payload of one ClientHello extension (offsets included where lists are variable-length). */
export type ClientHelloExtensionPayload =
    | { readonly kind: "serverName"; readonly hostname: string }
    | { readonly kind: "supportedGroups"; readonly groups: readonly number[] }
    | { readonly kind: "ecPointFormats"; readonly formats: readonly number[] }
    | { readonly kind: "signatureAlgorithms"; readonly algorithms: readonly number[] }
    | { readonly kind: "alpn"; readonly protocols: readonly string[] }
    | { readonly kind: "keyShare"; readonly shares: readonly ParsedKeyShareEntry[] }
    | { readonly kind: "pskKeyExchangeModes"; readonly modes: readonly number[] }
    | { readonly kind: "supportedVersions"; readonly versions: readonly number[] }
    | { readonly kind: "compressCertificate"; readonly algorithms: readonly number[] }
    | { readonly kind: "renegotiationInfo"; readonly valueHex: string }
    | { readonly kind: "sessionTicket" }
    | { readonly kind: "statusRequest" }
    | { readonly kind: "signedCertificateTimestamp" }
    | { readonly kind: "extendedMasterSecret" }
    | { readonly kind: "earlyData" }
    | { readonly kind: "padding"; readonly length: number }
    | {
        readonly kind: "preSharedKey";
        readonly identities: readonly ParsedPskIdentity[];
        readonly binders: readonly ParsedPskBinder[];
    }
    | { readonly kind: "encryptedClientHello" }
    | { readonly kind: "grease" }
    | { readonly kind: "opaque"; readonly dataHex: string };

/** One ClientHello extension in wire order with absolute stream offsets. */
export interface ParsedClientHelloExtension {
    readonly type: number;
    /** Offset of the 2-byte extension type field in the stream. */
    readonly typeByteOffset: number;
    /** Offset of the extension data in the stream. */
    readonly dataByteOffset: number;
    readonly data: Uint8Array;
    readonly payload: ClientHelloExtensionPayload;
}

/** The full ClientHello structure with absolute offsets in the stream. */
export interface ParsedClientHelloStructure {
    /** Offset of the handshake message (its type byte) in the stream. */
    readonly byteOffset: number;
    /** Offset of the 2-byte legacy_version field in the stream. */
    readonly legacyVersionByteOffset: number;
    readonly legacyVersionHex: string;
    /** Offset of the 32-byte client random in the stream. */
    readonly randomByteOffset: number;
    /** Offset of the session id bytes in the stream (length may be 0). */
    readonly sessionIdByteOffset: number;
    readonly sessionIdLength: number;
    /** Offset of the first 2-byte cipher suite in the stream. */
    readonly cipherSuitesByteOffset: number;
    readonly cipherSuites: readonly number[];
    readonly compressionMethods: readonly number[];
    /** Extensions in wire order. */
    readonly extensions: readonly ParsedClientHelloExtension[];
    /** Absolute offset just past the handshake message. */
    readonly endByteOffset: number;
}

const HANDSHAKE_TYPE_CLIENT_HELLO = 1;
const RANDOM_LENGTH = 32;

/**
 * Parse the ClientHello handshake message found in a recorded stream.
 *
 * @param messageByteOffset absolute offset of the handshake message in the
 * recorded stream (as reported by `reassembleHandshakeMessages`); all
 * offsets in the returned structure are stream-absolute from this base.
 * @param messageBytes the complete handshake message (4-byte header + body).
 * @throws {CaptureNormalizerError} with code `"clienthello-malformed"` when
 * the message is not a ClientHello or is structurally invalid.
 */
export function parseClientHelloStructure(
    messageByteOffset: number,
    messageBytes: Uint8Array,
): ParsedClientHelloStructure {
    if (messageBytes[0] !== HANDSHAKE_TYPE_CLIENT_HELLO) {
        throw new CaptureNormalizerError(
            "clienthello-malformed",
            `Not a ClientHello: handshake type ${messageBytes[0]} at offset ${messageByteOffset}`,
            { byteOffset: messageByteOffset },
        );
    }
    const declared = readUint24Be(messageBytes, 1);
    if (declared + 4 !== messageBytes.length) {
        throw new CaptureNormalizerError(
            "clienthello-malformed",
            `ClientHello length mismatch at offset ${messageByteOffset}: header declares ${declared} body byte(s), message carries ${messageBytes.length - 4}`,
            { byteOffset: messageByteOffset },
        );
    }

    let o = 4; // relative to messageBytes; absolute = messageByteOffset + o
    const at = (relative: number): number => messageByteOffset + relative;

    if (o + 2 + RANDOM_LENGTH > messageBytes.length) {
        throw clientHelloTruncated(at(o), "legacy_version + random");
    }
    const legacyVersionByteOffset = at(o);
    const legacyVersionHex = bytesToHex(messageBytes.subarray(o, o + 2));
    o += 2;
    const randomByteOffset = at(o);
    o += RANDOM_LENGTH;

    if (o + 1 > messageBytes.length) {
        throw clientHelloTruncated(at(o), "session_id length");
    }
    const sessionIdLength = messageBytes[o]!;
    o += 1;
    const sessionIdByteOffset = at(o);
    if (o + sessionIdLength > messageBytes.length) {
        throw clientHelloTruncated(at(o), "session_id");
    }
    o += sessionIdLength;

    if (o + 2 > messageBytes.length) {
        throw clientHelloTruncated(at(o), "cipher_suites length");
    }
    const cipherSuitesByteOffset = at(o + 2);
    const cipherSuitesLength = readUint16Be(messageBytes, o);
    o += 2;
    if (o + cipherSuitesLength > messageBytes.length || cipherSuitesLength % 2 !== 0) {
        throw clientHelloTruncated(at(o), "cipher_suites");
    }
    const cipherSuites: number[] = [];
    for (let i = 0; i < cipherSuitesLength; i += 2) {
        cipherSuites.push(readUint16Be(messageBytes, o + i));
    }
    o += cipherSuitesLength;

    if (o + 1 > messageBytes.length) {
        throw clientHelloTruncated(at(o), "compression_methods length");
    }
    const compressionLength = messageBytes[o]!;
    o += 1;
    if (o + compressionLength > messageBytes.length) {
        throw clientHelloTruncated(at(o), "compression_methods");
    }
    const compressionMethods: number[] = [];
    for (let i = 0; i < compressionLength; i++) {
        compressionMethods.push(messageBytes[o + i]!);
    }
    o += compressionLength;

    if (o + 2 > messageBytes.length) {
        throw clientHelloTruncated(at(o), "extensions length");
    }
    const extensionsLength = readUint16Be(messageBytes, o);
    o += 2;
    const extensionsEnd = o + extensionsLength;
    if (extensionsEnd > messageBytes.length) {
        throw clientHelloTruncated(at(o), "extensions block");
    }

    const extensions: ParsedClientHelloExtension[] = [];
    while (o + 4 <= extensionsEnd) {
        const type = readUint16Be(messageBytes, o);
        const typeByteOffset = at(o);
        const dataLength = readUint16Be(messageBytes, o + 2);
        o += 4;
        const dataByteOffset = at(o);
        if (o + dataLength > extensionsEnd) {
            throw clientHelloTruncated(at(o), `extension 0x${type.toString(16).padStart(4, "0")} data`);
        }
        const data = messageBytes.subarray(o, o + dataLength);
        o += dataLength;
        extensions.push({
            type,
            typeByteOffset,
            dataByteOffset,
            data,
            payload: decodeExtensionPayload(type, data, dataByteOffset),
        });
    }
    if (o !== extensionsEnd) {
        throw clientHelloTruncated(at(o), "extensions block tail");
    }

    return {
        byteOffset: messageByteOffset,
        legacyVersionByteOffset,
        legacyVersionHex,
        randomByteOffset,
        sessionIdByteOffset,
        sessionIdLength,
        cipherSuitesByteOffset,
        cipherSuites,
        compressionMethods,
        extensions,
        endByteOffset: at(4 + declared),
    };
}

function clientHelloTruncated(byteOffset: number, field: string): CaptureNormalizerError {
    return new CaptureNormalizerError(
        "clienthello-malformed",
        `ClientHello truncated in ${field} at offset ${byteOffset}`,
        { byteOffset },
    );
}

function decodeExtensionPayload(
    type: number,
    data: Uint8Array,
    dataByteOffset: number,
): ClientHelloExtensionPayload {
    if (isGrease(type)) return { kind: "grease" };

    switch (type) {
        case CLIENT_HELLO_EXTENSION_TYPE.serverName:
            return decodeServerName(data, dataByteOffset);
        case CLIENT_HELLO_EXTENSION_TYPE.supportedGroups:
            return { kind: "supportedGroups", groups: decodeUint16List(data, 2, "supported_groups") };
        case CLIENT_HELLO_EXTENSION_TYPE.ecPointFormats:
            return { kind: "ecPointFormats", formats: decodeUint8List(data, "ec_point_formats") };
        case CLIENT_HELLO_EXTENSION_TYPE.signatureAlgorithms:
            return {
                kind: "signatureAlgorithms",
                algorithms: decodeUint16List(data, 2, "signature_algorithms"),
            };
        case CLIENT_HELLO_EXTENSION_TYPE.alpn:
            return { kind: "alpn", protocols: decodeAlpn(data) };
        case CLIENT_HELLO_EXTENSION_TYPE.keyShare:
            return { kind: "keyShare", shares: decodeKeyShares(data, dataByteOffset) };
        case CLIENT_HELLO_EXTENSION_TYPE.pskKeyExchangeModes:
            return { kind: "pskKeyExchangeModes", modes: decodeUint8List(data, "psk_key_exchange_modes") };
        case CLIENT_HELLO_EXTENSION_TYPE.supportedVersions:
            return {
                kind: "supportedVersions",
                versions: decodeUint16List(data, 1, "supported_versions"),
            };
        case CLIENT_HELLO_EXTENSION_TYPE.compressCertificate:
            // RFC 8879 §3: CertificateCompressionAlgorithm algorithms<2..2^8-2>
            // — a ONE-byte length prefix (data "020002" = one algorithm id
            // 0x0002 brotli), exactly what real Chrome emits.
            return {
                kind: "compressCertificate",
                algorithms: decodeUint16List(data, 1, "compress_certificate"),
            };
        case CLIENT_HELLO_EXTENSION_TYPE.renegotiationInfo:
            return { kind: "renegotiationInfo", valueHex: bytesToHex(data) };
        case CLIENT_HELLO_EXTENSION_TYPE.preSharedKey:
            return decodePreSharedKey(data, dataByteOffset);
        case CLIENT_HELLO_EXTENSION_TYPE.padding:
            return { kind: "padding", length: data.length };
        default:
            return decodePresenceOrOpaque(type, data);
    }
}

function decodePresenceOrOpaque(type: number, data: Uint8Array): ClientHelloExtensionPayload {
    switch (type) {
        case CLIENT_HELLO_EXTENSION_TYPE.sessionTicket:
            return { kind: "sessionTicket" };
        case CLIENT_HELLO_EXTENSION_TYPE.statusRequest:
            return { kind: "statusRequest" };
        case CLIENT_HELLO_EXTENSION_TYPE.signedCertificateTimestamp:
            return { kind: "signedCertificateTimestamp" };
        case CLIENT_HELLO_EXTENSION_TYPE.extendedMasterSecret:
            return { kind: "extendedMasterSecret" };
        case CLIENT_HELLO_EXTENSION_TYPE.earlyData:
            return { kind: "earlyData" };
        case CLIENT_HELLO_EXTENSION_TYPE.encryptedClientHello:
            return { kind: "encryptedClientHello" };
        default:
            return { kind: "opaque", dataHex: bytesToHex(data) };
    }
}

function decodeServerName(data: Uint8Array, dataByteOffset: number): ClientHelloExtensionPayload {
    // RFC 6066 §3: server_name_list (2-byte list length) of
    // name_type (1) + name_length (2) + name entries.
    if (data.length < 5) {
        throw malformedExtension(dataByteOffset, "server_name too short");
    }
    let o = 2; // skip the list length prefix
    while (o + 3 <= data.length) {
        const nameType = data[o]!;
        const nameLength = readUint16Be(data, o + 1);
        o += 3;
        if (o + nameLength > data.length) {
            throw malformedExtension(dataByteOffset, "server_name entry overruns its data");
        }
        if (nameType === 0) {
            return {
                kind: "serverName",
                hostname: new TextDecoder().decode(data.subarray(o, o + nameLength)),
            };
        }
        o += nameLength;
    }
    throw malformedExtension(dataByteOffset, "server_name carries no host_name entry");
}

/** Decode a uint16-value list (`prefixBytes` = 1-byte or 2-byte list length prefix). */
function decodeUint16List(data: Uint8Array, prefixBytes: 1 | 2, field: string): readonly number[] {
    if (data.length < prefixBytes) {
        throw malformedExtension(0, `${field} too short`);
    }
    const listLength = prefixBytes === 1 ? data[0]! : readUint16Be(data, 0);
    if (prefixBytes + listLength > data.length || listLength % 2 !== 0) {
        throw malformedExtension(0, `${field} list length ${listLength} does not match its data`);
    }
    const values: number[] = [];
    for (let o = prefixBytes; o + 2 <= prefixBytes + listLength; o += 2) {
        values.push(readUint16Be(data, o));
    }
    return values;
}

function decodeUint8List(data: Uint8Array, field: string): readonly number[] {
    if (data.length < 1) {
        throw malformedExtension(0, `${field} too short`);
    }
    const listLength = data[0]!;
    if (1 + listLength > data.length) {
        throw malformedExtension(0, `${field} list length ${listLength} exceeds its data`);
    }
    const values: number[] = [];
    for (let o = 1; o < 1 + listLength; o++) {
        values.push(data[o]!);
    }
    return values;
}

function decodeAlpn(data: Uint8Array): readonly string[] {
    // RFC 7301: protocol_name_list (2-byte length) of 1-byte-length names.
    const protocols: string[] = [];
    if (data.length < 2) {
        throw malformedExtension(0, "alpn too short");
    }
    const listLength = readUint16Be(data, 0);
    const end = Math.min(2 + listLength, data.length);
    let o = 2;
    while (o + 1 <= end) {
        const nameLength = data[o]!;
        o += 1;
        if (o + nameLength > end) {
            throw malformedExtension(0, "alpn protocol name overruns its list");
        }
        protocols.push(new TextDecoder().decode(data.subarray(o, o + nameLength)));
        o += nameLength;
    }
    return protocols;
}

function decodeKeyShares(data: Uint8Array, dataByteOffset: number): readonly ParsedKeyShareEntry[] {
    // RFC 8446 §4.2.8: client_shares (2-byte length) of
    // group (2) + key_exchange length (2) + value bytes.
    if (data.length < 2) {
        throw malformedExtension(dataByteOffset, "key_share too short");
    }
    const listLength = readUint16Be(data, 0);
    const end = Math.min(2 + listLength, data.length);
    const shares: ParsedKeyShareEntry[] = [];
    let o = 2;
    while (o + 4 <= end) {
        const group = readUint16Be(data, o);
        const groupByteOffset = dataByteOffset + o;
        const keyLength = readUint16Be(data, o + 2);
        o += 4;
        if (o + keyLength > end) {
            throw malformedExtension(groupByteOffset, "key_share value overruns its list");
        }
        shares.push({ group, groupByteOffset, keyLength, keyByteOffset: dataByteOffset + o });
        o += keyLength;
    }
    return shares;
}

function decodePreSharedKey(
    data: Uint8Array,
    dataByteOffset: number,
): ClientHelloExtensionPayload {
    // RFC 8446 §4.2.11: PskIdentity identities<7..2^16-1> (2-byte list
    // length; each identity = opaque identity<1..2^16-1> (2-byte length +
    // bytes) + obfuscated_ticket_age (4)), then binders<33..2^16-1> (2-byte
    // list length) of binder<32..2^8-1> (1-byte length + bytes).
    let o = 0;
    if (data.length < 2) {
        throw malformedExtension(dataByteOffset, "pre_shared_key too short");
    }
    const identitiesLength = readUint16Be(data, 0);
    o = 2;
    const identitiesEnd = Math.min(o + identitiesLength, data.length);
    const identities: ParsedPskIdentity[] = [];
    while (o + 2 <= identitiesEnd) {
        const ticketLength = readUint16Be(data, o);
        const ticketByteOffset = dataByteOffset + o + 2;
        o += 2;
        if (o + ticketLength + 4 > identitiesEnd) {
            throw malformedExtension(dataByteOffset + o, "pre_shared_key identity overruns its list");
        }
        const ticketAgeByteOffset = dataByteOffset + o + ticketLength;
        identities.push({
            ticketByteOffset,
            ticketByteLength: ticketLength,
            ticketAgeByteOffset,
        });
        o += ticketLength + 4;
    }
    o = identitiesEnd;
    if (o + 2 > data.length) {
        throw malformedExtension(dataByteOffset + o, "pre_shared_key binders length missing");
    }
    const bindersLength = readUint16Be(data, o);
    o += 2;
    const bindersEnd = Math.min(o + bindersLength, data.length);
    const binders: ParsedPskBinder[] = [];
    while (o + 1 <= bindersEnd) {
        const binderLength = data[o]!;
        o += 1;
        if (o + binderLength > bindersEnd) {
            throw malformedExtension(dataByteOffset + o, "pre_shared_key binder overruns its list");
        }
        binders.push({
            binderByteOffset: dataByteOffset + o,
            binderByteLength: binderLength,
        });
        o += binderLength;
    }
    return { kind: "preSharedKey", identities, binders };
}

function malformedExtension(byteOffset: number, reason: string): CaptureNormalizerError {
    return new CaptureNormalizerError("clienthello-malformed", `${reason} at offset ${byteOffset}`, {
        byteOffset,
    });
}
