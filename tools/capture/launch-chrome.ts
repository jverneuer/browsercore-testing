/**
 * Headless Chrome launcher for captures.
 *
 * Builds the fixed hermetic flag set (fresh profile, DNS-mapped capture
 * hostname, background traffic disabled, keylog + netlog files) and spawns
 * the binary. The flag set keeps the run hermetic and self-terminating:
 * `--timeout` makes Chrome-for-Testing builds exit after the dump
 * (background GCM otherwise keeps them alive) and `MAP * ~NOTFOUND` keeps
 * Google background services from polluting the capture.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { join } from "node:path";
import { CaptureError } from "./errors.js";

export interface ChromeFlagOptions {
    /** Fresh per-run user-data-dir (guarantees no TLS resumption artifacts). */
    readonly profileDir: string;
    /** Port of the RECORDING RELAY — Chrome connects through it. */
    readonly relayPort: number;
    /** Hostname Chrome navigates to (mapped to 127.0.0.1 by resolver rules). */
    readonly hostname: string;
    /** Target path for `--ssl-key-log-file`. */
    readonly keyLogPath: string;
    /** Target path for `--log-net-log`. */
    readonly netLogPath: string;
    /** Value for Chrome's own `--timeout` (default 8000 ms). */
    readonly timeoutMs?: number;
}

/** How the Chrome process ended, as reported by Node's `exit` event. */
export interface ChromeExit {
    /** Exit code; null when a signal terminated the process. */
    readonly exitCode: number | null;
    /** Signal name (e.g. "SIGKILL"); null after a normal exit. */
    readonly signal: string | null;
}

export interface LaunchedChrome {
    /** The exact flags used (recorded verbatim in the manifest). */
    readonly flags: readonly string[];
    /** The spawned process (killable by the caller after the first request). */
    readonly child: ChildProcess;
    /** Resolves with how the process ended (exit code, or the killing signal). */
    readonly exit: Promise<ChromeExit>;
    /** Resolves with a typed error when the spawn itself fails. */
    readonly spawnError: Promise<CaptureError>;
}

export interface ChromeLaunchOptions {
    readonly binaryPath: string;
    readonly flags: readonly string[];
}

/** Chrome's own navigation timeout (ms) — makes CfT builds exit reliably. */
export const DEFAULT_CHROME_TIMEOUT_MS = 8000;

/**
 * Build the hermetic capture flag set. Pure function so tests can pin the
 * exact flags (they are part of the manifest provenance).
 */
export function buildChromeFlags(options: ChromeFlagOptions): readonly string[] {
    const timeoutMs = options.timeoutMs ?? DEFAULT_CHROME_TIMEOUT_MS;
    return [
        "--headless=new",
        "--dump-dom",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        `--user-data-dir=${options.profileDir}`,
        "--disable-quic",
        "--no-proxy-server",
        "--disable-background-networking",
        // Hermetic DNS: only the capture hostname resolves, and only to
        // 127.0.0.1. Everything else is NOTFOUND; localhost is exempt.
        `--host-resolver-rules=MAP ${options.hostname} 127.0.0.1,MAP * ~NOTFOUND,EXCLUDE localhost`,
        `--ssl-key-log-file=${options.keyLogPath}`,
        `--log-net-log=${options.netLogPath}`,
        `--timeout=${timeoutMs}`,
        "--ignore-certificate-errors",
        `https://${options.hostname}:${options.relayPort}/`,
    ];
}

/** True while the child process is running (exit/error not observed yet). */
export function isChildAlive(child: ChildProcess): boolean {
    return child.exitCode === null && child.signalCode === null;
}

/**
 * Launch the given binary with the given flags. Both promises returned are
 * resolve-only (never reject) so cleanup paths cannot leak unhandled
 * rejections.
 */
export function launchChrome(options: ChromeLaunchOptions): LaunchedChrome {
    const child = spawn(options.binaryPath, [...options.flags], {
        stdio: ["ignore", "pipe", "pipe"],
    });
    const exit = new Promise<ChromeExit>((resolve) => {
        child.on("exit", (code, signal) => {
            resolve({ exitCode: signal !== null ? null : (code ?? -1), signal });
        });
    });
    const spawnError = new Promise<CaptureError>((resolve) => {
        child.on("error", (err: Error) => {
            resolve(
                new CaptureError("chrome-spawn-failed", `failed to spawn ${options.binaryPath}: ${err.message}`, {
                    cause: err,
                }),
            );
        });
    });
    return { flags: [...options.flags], child, exit, spawnError };
}

/** Extracts `X.Y.Z.W` from `<binary> --version` output. */
const CHROME_VERSION_PATTERN = /(\d+\.\d+\.\d+\.\d+)/;

/**
 * Detect the Chrome version by running `<binary> --version`.
 * Returns null when the binary is missing, times out, or prints no version.
 */
export function detectChromeVersion(binaryPath: string, timeoutMs = 15_000): Promise<string | null> {
    return new Promise((resolve) => {
        let child: ChildProcess;
        try {
            child = spawn(binaryPath, ["--version"], { stdio: ["ignore", "pipe", "ignore"] });
        } catch {
            resolve(null);
            return;
        }
        let stdout = "";
        const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolve(null);
        }, timeoutMs);
        child.stdout?.on("data", (chunk: Buffer) => {
            stdout += chunk.toString();
        });
        child.on("error", () => {
            clearTimeout(timer);
            resolve(null);
        });
        // Match on 'close', not 'exit': a child can exit while its stdout is
        // still in flight, and matching at 'exit' races the pipe flush under
        // load (empty output → a spuriously undetectable binary).
        child.on("close", () => {
            clearTimeout(timer);
            const match = CHROME_VERSION_PATTERN.exec(stdout);
            resolve(match === null ? null : (match[1] ?? null));
        });
    });
}

/** Standard Chrome install locations per platform, first match wins. */
export const CHROME_CANDIDATES: readonly string[] = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", // macOS
    "/usr/bin/google-chrome", // Linux (Google)
    "/usr/bin/google-chrome-stable", // Linux (deb)
    "/usr/bin/chromium", // Linux (chromium)
    "/usr/bin/chromium-browser", // Linux (chromium, deb)
];

export interface ChromeBinaryResolution {
    /** `CAPTURE_CHROME_BIN` value, when set. */
    readonly overridePath?: string | undefined;
    /** Home directory a leading `~/` in the override expands against. */
    readonly homeDir?: string | undefined;
    /** Existence probe, injected so the resolution does no I/O itself. */
    readonly pathExists: (path: string) => boolean;
}

/** Expand a leading `~/` against the given home directory (no home: literal). */
function expandTilde(path: string, homeDir: string | undefined): string {
    if (homeDir !== undefined && path.startsWith("~/")) return join(homeDir, path.slice(2));
    return path;
}

/**
 * Resolve the Chrome binary: the `CAPTURE_CHROME_BIN` override when it
 * exists (a leading `~/` expands against `homeDir`), otherwise the first
 * existing standard install location (`CHROME_CANDIDATES`). Pure — the
 * existence probe is injected. Raises `chrome-binary-not-found` when the
 * override does not exist or no standard location does.
 */
export function resolveChromeBinary(options: ChromeBinaryResolution): string {
    if (options.overridePath !== undefined) {
        const overridePath = expandTilde(options.overridePath, options.homeDir);
        if (options.pathExists(overridePath)) return overridePath;
        throw new CaptureError(
            "chrome-binary-not-found",
            `CAPTURE_CHROME_BIN=${overridePath} does not exist`,
        );
    }
    const candidate = CHROME_CANDIDATES.find((path) => options.pathExists(path));
    if (candidate !== undefined) return candidate;
    throw new CaptureError(
        "chrome-binary-not-found",
        "no Chrome binary in the standard install locations — set CAPTURE_CHROME_BIN",
    );
}
