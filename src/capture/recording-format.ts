/**
 * Recording format for real-Chrome traffic captures.
 *
 * A capture is a JSONL file (`recording.jsonl`): the first line is a
 * self-describing {@link RecordingHeaderEvent}, every following line is one
 * {@link RecordingEvent}. Raw byte streams are stored as hex in `segment`
 * events; everything else (H2 SETTINGS, H2 header order, TLS keylog lines)
 * is recorded server-side as the local TLS/HTTP/2 server decodes it.
 *
 * The sibling `capture.manifest.json` carries the provenance fixture
 * manifests are built from: Chrome version + exact flags when a browser was
 * used, platform, Node version, capture date, the server certificate
 * details and the sha256 of every raw stream and output file.
 *
 * This module is the single source of truth for the format. The capture
 * harness (`tools/capture`) writes it through a re-export of this module;
 * the normaliser (`src/capture/normalize.ts`) reads and validates it here.
 */

/** Bumped on any incompatible change to the JSONL event or manifest shape. */
export const RECORDING_FORMAT_VERSION = 1;

/** Hostname the capture server presents to the captured client. */
export const CAPTURE_HOSTNAME = "capture.test";

/** The ALPN offer of the capture server — part of the capture contract. */
export const CAPTURE_ALPN_PROTOCOLS = ["h2", "http/1.1"] as const;

/** The relay and the TLS server bind the loopback interface only. */
export const CAPTURE_BIND_HOST = "127.0.0.1";

/** Direction of a relayed segment: client-to-server or server-to-client. */
export type SegmentDirection = "C->S" | "S->C";

/** Monotonic timestamp in milliseconds since the recorder was created. */
export type MonotonicMs = number;

/** Wall-clock timestamp in milliseconds since the Unix epoch. */
export type WallClockMs = number;

/** Index of a relayed TCP connection, starting at 1 in acceptance order. */
export type ConnectionIndex = number;

/** Index of a server-side HTTP/2 session, starting at 1 in arrival order. */
export type SessionIndex = number;

/** One HTTP/2 SETTINGS entry as decoded server-side: `[settingId, value]`. */
export type H2SettingEntry = readonly [id: string, value: number];

/** First line of every recording: makes the file self-describing. */
export interface RecordingHeaderEvent {
    readonly type: "recordingHeader";
    readonly formatVersion: typeof RECORDING_FORMAT_VERSION;
    /** Hostname the captured client connected to (SNI / :authority). */
    readonly hostname: string;
    /** ISO-8601 wall-clock start time of the recording. */
    readonly startedAtIso: string;
}

/** One relayed TCP chunk, byte-transparent, in stream order. */
export interface SegmentEvent {
    readonly type: "segment";
    readonly connection: ConnectionIndex;
    readonly dir: SegmentDirection;
    readonly tMs: MonotonicMs;
    readonly wallMs: WallClockMs;
    readonly len: number;
    /** Lowercase hex of the exact bytes forwarded. */
    readonly hex: string;
}

/** A relayed TCP connection ended (client abort, server close or TLS close). */
export interface ConnectionClosedEvent {
    readonly type: "connectionClosed";
    readonly connection: ConnectionIndex;
    readonly tMs: MonotonicMs;
}

/** The client's HTTP/2 SETTINGS frame as decoded by the local server. */
export interface H2RemoteSettingsEvent {
    readonly type: "h2RemoteSettings";
    readonly session: SessionIndex;
    /** Remote TCP port of the session — correlates with relay connections. */
    readonly remotePort: number | null;
    readonly tMs: MonotonicMs;
    /** SETTINGS entries in decoded order (Chrome omits id 3). */
    readonly settings: readonly H2SettingEntry[];
}

/** One HTTP/2 request's headers as decoded server-side, order preserved. */
export interface H2HeadersEvent {
    readonly type: "h2Headers";
    readonly session: SessionIndex;
    readonly remotePort: number | null;
    readonly tMs: MonotonicMs;
    /** Header names (incl. pseudo-headers) in wire order. */
    readonly order: readonly string[];
    /** Decoded header values keyed by name; repeated headers become arrays. */
    readonly kv: Readonly<Record<string, string | string[]>>;
}

/** One TLS 1.3 keylog line emitted server-side during the handshake. */
export interface KeylogLineEvent {
    readonly type: "keylogLine";
    readonly session: SessionIndex;
    readonly tMs: MonotonicMs;
    /** The raw NSS keylog line, trailing newline stripped. */
    readonly line: string;
}

/** A server-side TLS/HTTP/2 error (e.g. a failed or aborted handshake). */
export interface H2ServerErrorEvent {
    readonly type: "h2ServerError";
    readonly tMs: MonotonicMs;
    readonly phase: "sessionError" | "tlsClientError" | "serverError";
    readonly message: string;
}

/** Every JSONL line after the header is exactly one of these. */
export type RecordingEvent =
    | SegmentEvent
    | ConnectionClosedEvent
    | H2RemoteSettingsEvent
    | H2HeadersEvent
    | KeylogLineEvent
    | H2ServerErrorEvent;

/** Details of the throwaway RSA server certificate used for the capture. */
export interface ServerCertificateDetails {
    readonly keyAlgorithm: "rsa";
    readonly keyBits: number;
    readonly subjectCn: string;
    readonly sanDns: readonly string[];
    readonly sanIps: readonly string[];
    readonly notBeforeIso: string;
    readonly notAfterIso: string;
    readonly serialNumberHex: string;
    /** sha256 hex of the DER-encoded certificate. */
    readonly fingerprintSha256Hex: string;
}

/** Provenance of the captured browser — `used: false` for synthetic runs. */
export interface ChromeProvenance {
    readonly used: boolean;
    /** `X.Y.Z.W` version as reported by `<binary> --version`. */
    readonly version: string | null;
    readonly binaryPath: string | null;
    /** The exact Chrome command-line flags used for the capture. */
    readonly flags: readonly string[];
}

/** Provenance of the local TLS + HTTP/2 capture server. */
export interface CaptureServerProvenance {
    readonly hostname: string;
    readonly alpnProtocols: readonly string[];
    readonly certificate: ServerCertificateDetails;
}

/** Aggregate counters over one capture. */
export interface RecordingTotals {
    readonly connections: number;
    readonly segmentsC2S: number;
    readonly segmentsS2C: number;
    readonly bytesC2S: number;
    readonly bytesS2C: number;
    readonly h2Sessions: number;
    readonly h2Requests: number;
}

/**
 * How one capture run ended. Only a `"completed"` outcome is a complete
 * recording; `"chrome-exited"` and `"deadline"` mark partial recordings —
 * the partial data is kept, and a consumer refuses it by `kind`.
 */
export type CaptureOutcome =
    | CaptureCompletedOutcome
    | CaptureChromeExitedOutcome
    | CaptureDeadlineOutcome;

/** The run reached its designed end: Chrome exited cleanly on its own with traffic captured, or the first request arrived and the grace period passed. */
export interface CaptureCompletedOutcome {
    readonly kind: "completed";
}

/** The browser process ended on its own before the run completed (non-zero exit code, killed by a signal, or a clean exit with nothing captured). */
export interface CaptureChromeExitedOutcome {
    readonly kind: "chrome-exited";
    /** Exit code; null when a signal terminated the process. */
    readonly exitCode: number | null;
    /** Signal name (e.g. "SIGKILL"); null after a normal exit. */
    readonly signal: string | null;
}

/** The hard deadline fired before the browser finished; the harness killed it. */
export interface CaptureDeadlineOutcome {
    readonly kind: "deadline";
}

/** Outcome of a run that reached its designed end — the default for browser-less runs. */
export const COMPLETED_CAPTURE_OUTCOME: CaptureOutcome = { kind: "completed" };

/**
 * Provenance manifest written next to `recording.jsonl` as
 * `capture.manifest.json` — the metadata downstream fixture manifests are
 * built from.
 */
export interface CaptureManifest {
    readonly formatVersion: typeof RECORDING_FORMAT_VERSION;
    readonly captureDateIso: string;
    readonly platform: string;
    readonly arch: string;
    readonly nodeVersion: string;
    readonly chrome: ChromeProvenance;
    readonly server: CaptureServerProvenance;
    /** sha256 hex of the reconstructed raw byte streams. */
    readonly streams: {
        readonly clientToServerSha256: string;
        readonly serverToClientSha256: string;
    };
    /** sha256 hex per emitted output file, keyed by file name. */
    readonly files: Readonly<Record<string, string>>;
    /** How the run ended — partial recordings carry a non-`"completed"` kind. */
    readonly outcome: CaptureOutcome;
    readonly totals: RecordingTotals;
}

/** Names of the files the harness writes into its output directory. */
export const CAPTURE_FILE_NAMES = {
    recording: "recording.jsonl",
    manifest: "capture.manifest.json",
    chromeKeyLog: "keylog.log",
    chromeNetLog: "netlog.json",
} as const;
