/**
 * TLS record-layer parsing for recorded byte streams.
 *
 * The recording relay stores raw TCP bytes per connection and direction; the
 * normaliser needs the TLS record structure on top of them to locate the
 * ClientHello flight. A record header is 5 bytes: content type, legacy
 * version, 16-bit length. A handshake message may span record boundaries
 * (RFC 8446 §5.1 allows fragmentation over multiple records), so
 * {@link reassembleHandshakeMessages} stitches handshake payloads across
 * records and reports each message with its absolute offset in the stream.
 * Non-handshake records (alerts, change_cipher_spec) are skipped by the
 * reassembler, not treated as errors.
 */

import { CaptureNormalizerError } from "../errors.js";
import { bytesToHex } from "../utils.js";

/** TLS record content types (RFC 8446 §5.1, RFC 5246 §6.2.1). */
export const TLS_CONTENT_TYPE = {
    changeCipherSpec: 20,
    alert: 21,
    handshake: 22,
    applicationData: 23,
} as const;

/** One of the four known TLS record content types. */
export type TlsContentType = (typeof TLS_CONTENT_TYPE)[keyof typeof TLS_CONTENT_TYPE];

/** One parsed TLS record with its absolute offsets in the byte stream. */
export interface TlsRecord {
    readonly contentType: TlsContentType;
    /** Legacy record-layer version field, lowercase hex (e.g. "0301"). */
    readonly versionHex: string;
    /** Offset of the record header's first byte in the stream. */
    readonly byteOffset: number;
    /** Offset of the record payload in the stream. */
    readonly payloadByteOffset: number;
    readonly payload: Uint8Array;
}

/** One TLS handshake message reassembled across record boundaries. */
export interface ReassembledHandshakeMessage {
    /** Handshake message type (1 = ClientHello, RFC 8446 §4). */
    readonly messageType: number;
    /** Offset of the 4-byte handshake header in the stream. */
    readonly byteOffset: number;
    /** The complete message: 4-byte header + body. */
    readonly bytes: Uint8Array;
}

const RECORD_HEADER_LENGTH = 5;
const HANDSHAKE_HEADER_LENGTH = 4;

/** RFC 8446 §5.1: a record payload must not exceed 2^14 + 2048 bytes. */
const MAX_RECORD_LENGTH = 2 ** 14 + 2048;

const CONTENT_TYPES: readonly TlsContentType[] = [
    TLS_CONTENT_TYPE.changeCipherSpec,
    TLS_CONTENT_TYPE.alert,
    TLS_CONTENT_TYPE.handshake,
    TLS_CONTENT_TYPE.applicationData,
];

/** Read a big-endian uint16 at `offset`. */
export function readUint16Be(bytes: Uint8Array, offset: number): number {
    return (bytes[offset]! << 8) | bytes[offset + 1]!;
}

/** Read a big-endian uint24 at `offset`. */
export function readUint24Be(bytes: Uint8Array, offset: number): number {
    return (bytes[offset]! << 16) | (bytes[offset + 1]! << 8) | bytes[offset + 2]!;
}

/**
 * Split a recorded byte stream into TLS records.
 *
 * @throws {CaptureNormalizerError} with code `"tls-stream-malformed"` when a
 * record header is truncated, the content type is unknown, the declared
 * payload exceeds the TLS maximum, or the payload runs past the stream end.
 */
export function parseTlsRecords(stream: Uint8Array): readonly TlsRecord[] {
    const records: TlsRecord[] = [];
    let offset = 0;
    while (offset < stream.length) {
        if (offset + RECORD_HEADER_LENGTH > stream.length) {
            throw new CaptureNormalizerError(
                "tls-stream-malformed",
                `Truncated record header at offset ${offset}: ${stream.length - offset} byte(s) left, need ${RECORD_HEADER_LENGTH}`,
                { byteOffset: offset },
            );
        }
        const contentType = stream[offset]!;
        if (!CONTENT_TYPES.includes(contentType as TlsContentType)) {
            throw new CaptureNormalizerError(
                "tls-stream-malformed",
                `Unknown TLS record content type ${contentType} at offset ${offset}`,
                { byteOffset: offset },
            );
        }
        const versionHex = bytesToHex(stream.subarray(offset + 1, offset + 3));
        const length = readUint16Be(stream, offset + 3);
        if (length > MAX_RECORD_LENGTH) {
            throw new CaptureNormalizerError(
                "tls-stream-malformed",
                `Record payload length ${length} at offset ${offset} exceeds the TLS maximum ${MAX_RECORD_LENGTH}`,
                { byteOffset: offset },
            );
        }
        const payloadByteOffset = offset + RECORD_HEADER_LENGTH;
        if (payloadByteOffset + length > stream.length) {
            throw new CaptureNormalizerError(
                "tls-stream-malformed",
                `Truncated record payload at offset ${offset}: declared ${length} byte(s), ${stream.length - payloadByteOffset} available`,
                { byteOffset: offset },
            );
        }
        records.push({
            contentType: contentType as TlsContentType,
            versionHex,
            byteOffset: offset,
            payloadByteOffset,
            payload: stream.subarray(payloadByteOffset, payloadByteOffset + length),
        });
        offset = payloadByteOffset + length;
    }
    return records;
}

/**
 * Reassemble handshake messages from the handshake records of a parsed
 * stream. A message body may be fragmented over consecutive handshake
 * records; every other record type is skipped. Offsets are absolute in the
 * stream the records were parsed from.
 *
 * @throws {CaptureNormalizerError} with code `"tls-stream-malformed"` when a
 * handshake header or body is truncated at the end of the stream.
 */
export function reassembleHandshakeMessages(
    records: readonly TlsRecord[],
): readonly ReassembledHandshakeMessage[] {
    const messages: ReassembledHandshakeMessage[] = [];

    let headerBytes: number[] = [];
    // Offset of the FIRST header byte — a header may span records, so it is
    // pinned once, not recomputed per chunk.
    let headerByteOffset = 0;
    let pending: {
        readonly messageType: number;
        readonly byteOffset: number;
        readonly declared: number;
        chunks: Uint8Array[];
        collected: number;
    } | null = null;

    for (const record of records) {
        if (record.contentType !== TLS_CONTENT_TYPE.handshake) continue;
        let pos = 0;
        while (pos < record.payload.length) {
            if (pending === null) {
                if (headerBytes.length === 0) {
                    headerByteOffset = record.payloadByteOffset + pos;
                }
                const need = HANDSHAKE_HEADER_LENGTH - headerBytes.length;
                const take = Math.min(need, record.payload.length - pos);
                for (let i = 0; i < take; i++) {
                    headerBytes.push(record.payload[pos + i]!);
                }
                pos += take;
                if (headerBytes.length < HANDSHAKE_HEADER_LENGTH) continue;
                const messageType = headerBytes[0]!;
                const declared = readUint24Be(Uint8Array.from(headerBytes), 1);
                pending = {
                    messageType,
                    byteOffset: headerByteOffset,
                    declared,
                    chunks: [],
                    collected: 0,
                };
                headerBytes = [];
            }
            const take = Math.min(pending.declared - pending.collected, record.payload.length - pos);
            pending.chunks.push(record.payload.subarray(pos, pos + take));
            pending.collected += take;
            pos += take;
            if (pending.collected === pending.declared) {
                messages.push(finalizeMessage(pending));
                pending = null;
            }
        }
    }

    if (pending !== null || headerBytes.length > 0) {
        throw new CaptureNormalizerError(
            "tls-stream-malformed",
            `Truncated handshake message at offset ${pending?.byteOffset ?? headerByteOffset}: declared ${pending?.declared ?? HANDSHAKE_HEADER_LENGTH} byte(s), stream ended after ${pending?.collected ?? headerBytes.length}`,
            { byteOffset: pending?.byteOffset ?? headerByteOffset },
        );
    }
    return messages;
}

function finalizeMessage(pending: {
    readonly messageType: number;
    readonly byteOffset: number;
    readonly declared: number;
    readonly chunks: readonly Uint8Array[];
    readonly collected: number;
}): ReassembledHandshakeMessage {
    const total = HANDSHAKE_HEADER_LENGTH + pending.declared;
    const bytes = new Uint8Array(total);
    bytes[0] = pending.messageType;
    bytes[1] = (pending.declared >> 16) & 0xff;
    bytes[2] = (pending.declared >> 8) & 0xff;
    bytes[3] = pending.declared & 0xff;
    let at = HANDSHAKE_HEADER_LENGTH;
    for (const chunk of pending.chunks) {
        bytes.set(chunk, at);
        at += chunk.length;
    }
    return { messageType: pending.messageType, byteOffset: pending.byteOffset, bytes };
}
