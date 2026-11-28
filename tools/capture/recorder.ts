/**
 * Capture recorder — turns relay segments and server-side TLS/HTTP/2 events
 * into the versioned JSONL recording format (see ./types.ts) plus the
 * provenance metadata the capture manifest needs.
 *
 * The recorder owns the monotonic time base for the whole capture and the
 * incremental sha256 digests of the two raw byte streams, so the manifest's
 * stream hashes are computed over exactly the bytes that were recorded, not
 * over a post-hoc re-read.
 */

import { createHash } from "node:crypto";
import type { IncomingHttpHeaders, Settings } from "node:http2";
import {
    CAPTURE_ALPN_PROTOCOLS,
    COMPLETED_CAPTURE_OUTCOME,
    RECORDING_FORMAT_VERSION,
    type CaptureOutcome,
    type ChromeProvenance,
    type CaptureManifest,
    type CaptureServerProvenance,
    type H2SettingEntry,
    type RecordingEvent,
    type RecordingHeaderEvent,
    type RecordingTotals,
    type SegmentDirection,
    type ServerCertificateDetails,
    type SessionIndex,
    type ConnectionIndex,
} from "./types.js";

export interface CaptureRecorderOptions {
    /** Hostname the captured client connects to (SNI / :authority). */
    readonly hostname: string;
    /** Provenance of the throwaway server certificate. */
    readonly serverCertificate: ServerCertificateDetails;
}

/** Provenance recorded for runs without a real browser (fake clients). */
export const NO_CHROME_PROVENANCE: ChromeProvenance = {
    used: false,
    version: null,
    binaryPath: null,
    flags: [],
};

/** Mutable totals counter; frozen into `RecordingTotals` by `snapshotTotals`. */
interface TotalsAccumulator {
    connections: number;
    segmentsC2S: number;
    segmentsS2C: number;
    bytesC2S: number;
    bytesS2C: number;
    h2Sessions: number;
    h2Requests: number;
}

/**
 * Accumulates recording events for one capture run.
 *
 * All `record*` methods are append-only; the recorder never rewrites or
 * reorders events, so the JSONL line order IS the wire order.
 */
export class CaptureRecorder {
    private readonly events: RecordingEvent[] = [];
    private readonly header: RecordingHeaderEvent;
    private readonly startedAtMonotonic = process.hrtime.bigint();
    private readonly clientToServer = createHash("sha256");
    private readonly serverToClient = createHash("sha256");
    private readonly totalsInternal: TotalsAccumulator = {
        connections: 0,
        segmentsC2S: 0,
        segmentsS2C: 0,
        bytesC2S: 0,
        bytesS2C: 0,
        h2Sessions: 0,
        h2Requests: 0,
    };

    private readonly options: CaptureRecorderOptions;

    public constructor(options: CaptureRecorderOptions) {
        this.options = options;
        this.header = {
            type: "recordingHeader",
            formatVersion: RECORDING_FORMAT_VERSION,
            hostname: options.hostname,
            startedAtIso: new Date().toISOString(),
        };
    }

    /** Monotonic milliseconds since the recorder was created. */
    private nowMonotonicMs(): number {
        return Number(process.hrtime.bigint() - this.startedAtMonotonic) / 1e6;
    }

    /** Record one relayed TCP chunk byte-transparently (hex of exact bytes). */
    public recordSegment(connection: ConnectionIndex, dir: SegmentDirection, bytes: Uint8Array): void {
        const buffer = Buffer.from(bytes);
        if (dir === "C->S") {
            this.clientToServer.update(buffer);
            this.totalsInternal.segmentsC2S += 1;
            this.totalsInternal.bytesC2S += buffer.length;
        } else {
            this.serverToClient.update(buffer);
            this.totalsInternal.segmentsS2C += 1;
            this.totalsInternal.bytesS2C += buffer.length;
        }
        this.events.push({
            type: "segment",
            connection,
            dir,
            tMs: this.nowMonotonicMs(),
            wallMs: Date.now(),
            len: buffer.length,
            hex: buffer.toString("hex"),
        });
    }

    /** Record that a relayed TCP connection ended. */
    public recordConnectionClosed(connection: ConnectionIndex): void {
        this.totalsInternal.connections += 1;
        this.events.push({ type: "connectionClosed", connection, tMs: this.nowMonotonicMs() });
    }

    /** Count one server-side HTTP/2 session (no event line — TLS-level). */
    public countSession(): void {
        this.totalsInternal.h2Sessions += 1;
    }

    /** Record the client's decoded HTTP/2 SETTINGS frame. */
    public recordRemoteSettings(
        session: SessionIndex,
        remotePort: number | null,
        settings: Settings,
    ): void {
        // HTTP/2 SETTINGS values are uint32 on the wire; Node decodes
        // ENABLE_PUSH as boolean, so normalize it back to 0/1 (Chrome sends
        // id 2 = 0 — the plan's H2 settings cells include it).
        const entries: H2SettingEntry[] = [];
        for (const [id, value] of Object.entries(settings)) {
            if (typeof value === "number") entries.push([id, value]);
            else if (typeof value === "boolean") entries.push([id, value ? 1 : 0]);
        }
        this.events.push({
            type: "h2RemoteSettings",
            session,
            remotePort,
            tMs: this.nowMonotonicMs(),
            settings: entries,
        });
    }

    /** Record one request's headers in wire order (pseudo-headers first). */
    public recordHeaders(session: SessionIndex, remotePort: number | null, headers: IncomingHttpHeaders): void {
        this.totalsInternal.h2Requests += 1;
        const kv: Record<string, string | string[]> = {};
        for (const [name, value] of Object.entries(headers)) {
            if (value !== undefined) kv[name] = value;
        }
        this.events.push({
            type: "h2Headers",
            session,
            remotePort,
            tMs: this.nowMonotonicMs(),
            order: Object.keys(headers),
            kv,
        });
    }

    /** Record a server-side TLS 1.3 keylog line. */
    public recordKeylogLine(session: SessionIndex, line: string): void {
        this.events.push({
            type: "keylogLine",
            session,
            tMs: this.nowMonotonicMs(),
            line: line.trim(),
        });
    }

    /** Record a server-side TLS/HTTP/2 error (aborts, failed handshakes). */
    public recordServerError(phase: "sessionError" | "tlsClientError" | "serverError", message: string): void {
        this.events.push({ type: "h2ServerError", tMs: this.nowMonotonicMs(), phase, message });
    }

    /** sha256 hex of every C->S byte recorded so far, in order. */
    public get clientToServerSha256(): string {
        return this.clientToServer.copy().digest("hex");
    }

    /** sha256 hex of every S->C byte recorded so far, in order. */
    public get serverToClientSha256(): string {
        return this.serverToClient.copy().digest("hex");
    }

    /** Counters over the capture so far (connections, segments, bytes, H2). */
    public snapshotTotals(): RecordingTotals {
        return { ...this.totalsInternal };
    }

    /** The header + recorded events, in append order. */
    public get recordedEvents(): readonly RecordingEvent[] {
        return this.events;
    }

    /** Serialize the recording: header line first, then one JSON per event. */
    public serialize(): string {
        const lines = [JSON.stringify(this.header)];
        for (const event of this.events) {
            lines.push(JSON.stringify(event));
        }
        return lines.join("\n") + "\n";
    }

    /** The first recorded client-to-server segment's bytes, or null. */
    public firstClientToServerBytes(): Uint8Array | null {
        const first = this.events.find((event) => event.type === "segment" && event.dir === "C->S");
        if (first === undefined || first.type !== "segment") return null;
        return new Uint8Array(Buffer.from(first.hex, "hex"));
    }

    /**
     * Build the provenance manifest. `files` maps each emitted output file
     * name to its sha256 hex (recording, Chrome keylog/netlog side files);
     * `chrome` carries the browser provenance (defaults to a synthetic,
     * browser-less run); `outcome` records how the run ended (defaults to
     * completed — the caller finished the run on purpose).
     */
    public buildManifest(
        files: Readonly<Record<string, string>>,
        chrome: ChromeProvenance = NO_CHROME_PROVENANCE,
        outcome: CaptureOutcome = COMPLETED_CAPTURE_OUTCOME,
    ): CaptureManifest {
        const server: CaptureServerProvenance = {
            hostname: this.options.hostname,
            alpnProtocols: [...CAPTURE_ALPN_PROTOCOLS],
            certificate: this.options.serverCertificate,
        };
        return {
            formatVersion: RECORDING_FORMAT_VERSION,
            captureDateIso: this.header.startedAtIso,
            platform: `${process.platform}-${process.arch}`,
            arch: process.arch,
            nodeVersion: process.version,
            chrome,
            server,
            streams: {
                clientToServerSha256: this.clientToServerSha256,
                serverToClientSha256: this.serverToClientSha256,
            },
            files,
            outcome,
            totals: this.snapshotTotals(),
        };
    }
}
