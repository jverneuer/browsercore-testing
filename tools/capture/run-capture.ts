/**
 * Capture harness entry point.
 *
 * Wires the full capture pipeline: throwaway RSA certificate → recorder →
 * local TLS 1.3 + HTTP/2 server → recording relay → (optional) headless
 * Chrome → recording + provenance manifest written into an output directory.
 *
 * Two entry points:
 *  - `startCaptureHarness` — server + relay + recorder only, for tests that
 *    drive traffic with a fake client (CI never launches Chrome).
 *  - `runCapture` — full harness including the headless Chrome launch,
 *    hermetic flags, completion wait (Chrome exit, first request + grace,
 *    or hard deadline) and teardown.
 *
 * Every byte of state lives under `os.tmpdir()` or the caller-provided
 * output directory; nothing is ever written inside the repository tree.
 */

import { createHash } from "node:crypto";
import { access, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateRsaSelfSignedCert } from "./cert-rsa.js";
import { CaptureServer } from "./capture-server.js";
import { CaptureError } from "./errors.js";
import { buildChromeFlags, detectChromeVersion, isChildAlive, launchChrome, DEFAULT_CHROME_TIMEOUT_MS } from "./launch-chrome.js";
import { CaptureRecorder, NO_CHROME_PROVENANCE } from "./recorder.js";
import { RecordingRelay } from "./recording-relay.js";
import {
    CAPTURE_FILE_NAMES,
    CAPTURE_HOSTNAME,
    type CaptureManifest,
    type ChromeProvenance,
    type RecordingEvent,
    type SegmentEvent,
} from "./types.js";

export interface CaptureHarnessOptions {
    /** Output directory for recording.jsonl + capture.manifest.json. */
    readonly outputDir: string;
    /** Hostname presented to the captured client (default capture.test). */
    readonly hostname?: string;
    /** Scratch dir for cert/profile/keylog (default: mkdtemp under tmpdir). */
    readonly workDir?: string;
}

export interface RunCaptureOptions extends CaptureHarnessOptions {
    /** Path to the Chrome binary (required for the full harness). */
    readonly chromePath: string;
    /** Chrome's own navigation timeout in ms (default 8000). */
    readonly chromeTimeoutMs?: number;
    /** Grace period after the first request before SIGTERM (default 3000). */
    readonly requestGraceMs?: number;
    /** Hard deadline before the child is killed (default 30000). */
    readonly killAfterMs?: number;
}

export interface CaptureOutput {
    /** Directory the recording + manifest were written to. */
    readonly outputDir: string;
    readonly recordingPath: string;
    readonly manifestPath: string;
    readonly manifest: CaptureManifest;
    /** First client→server bytes (the TLS ClientHello record for Chrome). */
    readonly firstClientToServerBytes: Uint8Array | null;
    /** The recorded events, already parsed (same content as recordingPath). */
    readonly events: readonly RecordingEvent[];
}

/** Everything the harness set up, for fake-client tests and `runCapture`. */
export interface CaptureHarness {
    readonly relay: RecordingRelay;
    readonly server: CaptureServer;
    readonly recorder: CaptureRecorder;
    readonly workDir: string;
    /** Where Chrome writes its SSLKEYLOGFILE (inside workDir). */
    readonly keyLogPath: string;
    /** Where Chrome writes its netlog (inside workDir). */
    readonly netLogPath: string;
    /** Fresh per-run Chrome profile dir (inside workDir). */
    readonly profileDir: string;
    /** Stop everything and write the recording + manifest. */
    finish(chrome?: ChromeProvenance): Promise<CaptureOutput>;
    /** Stop everything and discard the capture (error paths). */
    abort(): Promise<void>;
}

const DEFAULT_REQUEST_GRACE_MS = 3000;
const DEFAULT_KILL_AFTER_MS = 30_000;
const SIGTERM_GRACE_MS = 2000;

function delay(ms: number): Promise<void> {
    return new Promise((resolve) => {
        setTimeout(resolve, ms);
    });
}

async function fileExists(path: string): Promise<boolean> {
    try {
        await access(path);
        return true;
    } catch {
        return false;
    }
}

async function sha256File(path: string): Promise<string> {
    const bytes = await readFile(path);
    return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Start the capture harness without a browser: recorder + TLS/HTTP/2 server
 * + recording relay, all on ephemeral 127.0.0.1 ports. Tests drive the
 * `relay.port` themselves with a fake client; `runCapture` points Chrome at
 * it.
 */
export async function startCaptureHarness(options: CaptureHarnessOptions): Promise<CaptureHarness> {
    const hostname = options.hostname ?? CAPTURE_HOSTNAME;
    const workDir = options.workDir ?? (await mkdtemp(join(tmpdir(), "browsercore-capture-")));
    const profileDir = join(workDir, "chrome-profile");
    const keyLogPath = join(workDir, "chrome-keylog.log");
    const netLogPath = join(workDir, "chrome-netlog.json");

    const cert = generateRsaSelfSignedCert({
        dnsNames: [hostname, "localhost"],
        ipAddresses: ["127.0.0.1"],
        commonName: hostname,
    });
    const recorder = new CaptureRecorder({
        hostname,
        serverCertificate: cert.details,
    });
    const server = await CaptureServer.start({ keyPem: cert.keyPem, certPem: cert.certPem, recorder });
    const relay = await RecordingRelay.start({ tlsPort: server.port, recorder });

    let finished = false;

    return {
        relay,
        server,
        recorder,
        workDir,
        keyLogPath,
        netLogPath,
        profileDir,
        finish: (chrome: ChromeProvenance = NO_CHROME_PROVENANCE) =>
            finishCapture({
                recorder,
                relay,
                server,
                workDir,
                outputDir: options.outputDir,
                chrome,
                setFinished: () => {
                    finished = true;
                },
                isFinished: () => finished,
            }),
        abort: async () => {
            finished = true;
            await stopRelayAndServer(relay, server);
            await rm(workDir, { recursive: true, force: true });
        },
    };
}

interface FinishParams {
    readonly recorder: CaptureRecorder;
    readonly relay: RecordingRelay;
    readonly server: CaptureServer;
    readonly workDir: string;
    readonly outputDir: string;
    readonly chrome: ChromeProvenance;
    readonly setFinished: () => void;
    readonly isFinished: () => boolean;
}

/** Stop the pipeline, emit recording.jsonl + manifest, clean the workdir. */
async function finishCapture(params: FinishParams): Promise<CaptureOutput> {
    if (params.isFinished()) {
        throw new CaptureError("harness-already-finished", "capture harness finish() called twice");
    }
    params.setFinished();

    await stopRelayAndServer(params.relay, params.server);

    await mkdir(params.outputDir, { recursive: true });
    const recordingPath = join(params.outputDir, CAPTURE_FILE_NAMES.recording);
    const manifestPath = join(params.outputDir, CAPTURE_FILE_NAMES.manifest);
    await writeFile(recordingPath, params.recorder.serialize(), "utf-8");

    // Chrome side files: copy into the output dir when the browser produced
    // them (fake-client runs have neither).
    const sideFileCandidates: ReadonlyArray<[source: string, name: string]> = [
        [join(params.workDir, "chrome-keylog.log"), CAPTURE_FILE_NAMES.chromeKeyLog],
        [join(params.workDir, "chrome-netlog.json"), CAPTURE_FILE_NAMES.chromeNetLog],
    ];
    const files: Record<string, string> = {
        [CAPTURE_FILE_NAMES.recording]: await sha256File(recordingPath),
    };
    for (const [source, name] of sideFileCandidates) {
        if (await fileExists(source)) {
            const target = join(params.outputDir, name);
            await copyFile(source, target);
            files[name] = await sha256File(target);
        }
    }

    const manifest = params.recorder.buildManifest(files, params.chrome);
    await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf-8");

    // Scratch state (cert key, Chrome profile) never outlives the capture.
    await rm(params.workDir, { recursive: true, force: true });

    return {
        outputDir: params.outputDir,
        recordingPath,
        manifestPath,
        manifest,
        firstClientToServerBytes: params.recorder.firstClientToServerBytes(),
        events: params.recorder.recordedEvents,
    };
}

async function stopRelayAndServer(relay: RecordingRelay, server: CaptureServer): Promise<void> {
    try {
        await relay.stop();
    } catch {
        // best-effort teardown
    }
    try {
        await server.stop();
    } catch {
        // best-effort teardown
    }
}

type CompletionOutcome =
    | { readonly kind: "exit" }
    | { readonly kind: "spawnError"; readonly error: CaptureError }
    | { readonly kind: "requestSeen" }
    | { readonly kind: "deadline" };

const NEVER: Promise<CompletionOutcome> = new Promise(() => {});

/**
 * Wait for the capture to complete: Chrome exits on its own (dump-dom /
 * --timeout), or the first request arrived and the grace period passed
 * (SIGTERM — the capture is already complete at that point), or the hard
 * deadline fires. Terminates the child if it is still alive afterwards.
 */
async function waitForCaptureCompletion(
    child: import("node:child_process").ChildProcess,
    exitCode: Promise<number>,
    spawnError: Promise<CaptureError>,
    waitForFirstRequest: (timeoutMs: number) => Promise<void>,
    killAfterMs: number,
    requestGraceMs: number,
): Promise<void> {
    const outcome: CompletionOutcome = await Promise.race([
        spawnError.then((error): CompletionOutcome => ({ kind: "spawnError", error })),
        exitCode.then((): CompletionOutcome => ({ kind: "exit" })),
        waitForFirstRequest(killAfterMs)
            .then(async (): Promise<CompletionOutcome> => {
                await delay(requestGraceMs);
                return { kind: "requestSeen" };
            })
            .catch((): Promise<CompletionOutcome> => NEVER),
        delay(killAfterMs).then((): CompletionOutcome => ({ kind: "deadline" })),
    ]);
    if (outcome.kind === "spawnError") throw outcome.error;

    if (isChildAlive(child)) {
        child.kill("SIGTERM");
        const exitedAfterTerm = await Promise.race([
            exitCode.then(() => true),
            delay(SIGTERM_GRACE_MS).then(() => false),
        ]);
        if (!exitedAfterTerm && isChildAlive(child)) child.kill("SIGKILL");
        await exitCode;
    }
}

/**
 * Full capture run: version detection → harness → hermetic headless Chrome →
 * recording + provenance manifest.
 */
export async function runCapture(options: RunCaptureOptions): Promise<CaptureOutput> {
    const version = await detectChromeVersion(options.chromePath);
    if (version === null) {
        throw new CaptureError(
            "chrome-version-detection-failed",
            `could not detect a Chrome version from ${options.chromePath} (--version)`,
        );
    }

    const harness = await startCaptureHarness(options);
    const chromeTimeoutMs = options.chromeTimeoutMs ?? DEFAULT_CHROME_TIMEOUT_MS;
    const flags = buildChromeFlags({
        profileDir: harness.profileDir,
        relayPort: harness.relay.port,
        hostname: options.hostname ?? CAPTURE_HOSTNAME,
        keyLogPath: harness.keyLogPath,
        netLogPath: harness.netLogPath,
        timeoutMs: chromeTimeoutMs,
    });
    const chrome: ChromeProvenance = {
        used: true,
        version,
        binaryPath: options.chromePath,
        flags,
    };

    try {
        const launched = launchChrome({ binaryPath: options.chromePath, flags });
        await waitForCaptureCompletion(
            launched.child,
            launched.exitCode,
            launched.spawnError,
            (timeoutMs) => harness.server.waitForFirstRequest(timeoutMs),
            options.killAfterMs ?? DEFAULT_KILL_AFTER_MS,
            options.requestGraceMs ?? DEFAULT_REQUEST_GRACE_MS,
        );
        return await harness.finish(chrome);
    } catch (err) {
        await harness.abort();
        throw err;
    }
}

/** Narrow an event union to segment events (type guard for consumers). */
export function isSegmentEvent(event: RecordingEvent): event is SegmentEvent {
    return event.type === "segment";
}
