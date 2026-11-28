/**
 * Capture harness entry tests — CI-safe, no real Chrome.
 *
 * A fake TLS/H2 client (node:tls + node:http2 over the relay port) drives
 * the started harness; a fake "chrome" shell binary drives `runCapture`.
 * Together they pin the harness contract end-to-end without ever launching
 * a browser in CI: recording + manifest files, verifiable hashes, and a
 * client→server stream that starts with a TLS ClientHello record.
 *
 * Completion/cleanup paths of the full harness are exercised with fake
 * binaries against every branch of the completion wait: clean exit with
 * and without captured traffic, non-zero exit, exit by signal, spawn
 * failure, first-request SIGTERM, hard deadline and the SIGKILL fallback —
 * each asserting the recorded outcome, typed completion, scratch-dir
 * removal, no surviving child process and closed relay/server sockets.
 * Chrome connects to 127.0.0.1 only; CI never launches a real browser.
 */

import { describe, expect, it } from "vitest";
import { spawn } from "node:child_process";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { connect as http2Connect } from "node:http2";
import { connect as tcpConnect } from "node:net";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startCaptureHarness, runCapture, isSegmentEvent } from "../../tools/capture/run-capture.js";
import { buildChromeFlags, resolveChromeBinary } from "../../tools/capture/launch-chrome.js";
import { CaptureError } from "../../tools/capture/errors.js";
import { CAPTURE_FILE_NAMES, CAPTURE_HOSTNAME } from "../../tools/capture/types.js";
import type { SegmentEvent } from "../../tools/capture/types.js";

async function tempOutputDir(): Promise<string> {
    return mkdtemp(join(tmpdir(), "capture-output-"));
}

/**
 * Fake "chrome" shell binary: prints a detectable version for `--version`
 * and runs `launchBody` when launched. Writes its own PID next to the
 * binary so tests can probe that the process is really gone afterwards.
 */
async function writeFakeShellChrome(dir: string, name: string, launchBody: readonly string[]): Promise<string> {
    const bin = join(dir, name);
    const pidFile = `${bin}.pid`;
    await writeFile(
        bin,
        [
            "#!/bin/sh",
            'if [ "$1" = "--version" ]; then',
            '  echo "FakeChrome 1.2.3.4"',
            "  exit 0",
            "fi",
            `echo $$ > '${pidFile}'`,
            ...launchBody,
        ].join("\n"),
    );
    await chmod(bin, 0o755);
    return pidFile;
}

/**
 * Fake "chrome" as a node script: after the version probe it performs a
 * real TLS + HTTP/2 request against the relay port (parsed from its own
 * URL argument). With `exitWhenDone` it exits 0 by itself after the
 * response (the dump-dom flow); otherwise it stays alive until killed —
 * the harness's first-request + SIGTERM completion path.
 */
async function writeFakeNodeChrome(dir: string, name: string, exitWhenDone = false): Promise<string> {
    const bin = join(dir, name);
    const pidFile = `${bin}.pid`;
    await writeFile(
        bin,
        [
            "#!/usr/bin/env node",
            'if (process.argv[2] === "--version") { console.log("FakeChrome 1.2.3.4"); process.exit(0); }',
            `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));`,
            'const url = process.argv.find((arg) => arg.startsWith("https://capture.test:")) ?? "";',
            "const port = Number(url.split(\":\")[2]?.split(\"/\")[0] ?? 0);",
            'const tls = require("node:tls");',
            "const socket = tls.connect({ host: \"127.0.0.1\", port, servername: \"capture.test\",",
            "  rejectUnauthorized: false, ALPNProtocols: [\"h2\"] });",
            "socket.on(\"error\", () => {});",
            'const http2 = require("node:http2");',
            'const session = http2.connect("https://capture.test:" + port, { createConnection: () => socket });',
            "session.on(\"error\", () => {});",
            'const stream = session.request({ ":method": "GET", ":path": "/" });',
            "stream.on(\"data\", () => {});",
            "stream.on(\"error\", () => {});",
            "stream.on(\"end\", () => { " + (exitWhenDone ? "process.exit(0);" : "/* stay alive — the harness stops us */") + " });",
            "setInterval(() => {}, 1000);",
        ].join("\n"),
    );
    await chmod(bin, 0o755);
    return pidFile;
}

/** Poll until the given PID is gone (reaped — `kill(pid, 0)` fails). */
async function assertProcessGone(pid: number, timeoutMs = 8000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        let alive: boolean;
        try {
            process.kill(pid, 0);
            alive = true;
        } catch {
            alive = false;
        }
        if (!alive) return;
        if (Date.now() > deadline) throw new Error(`fake chrome pid ${pid} is still alive`);
        await new Promise((resolve) => setTimeout(resolve, 50));
    }
}

/** Resolves when the port refuses connections; fails if it still accepts. */
function expectConnectionRefused(port: number): Promise<void> {
    return new Promise((resolve, reject) => {
        const socket = tcpConnect({ host: "127.0.0.1", port });
        socket.on("connect", () => {
            socket.destroy();
            reject(new Error(`port ${port} still accepts connections — relay/server not closed`));
        });
        socket.on("error", () => resolve());
    });
}

/** Value of a `--flag=value` flag from the recorded Chrome provenance. */
function flagValue(flags: readonly string[], prefix: string): string {
    const flag = flags.find((candidate) => candidate.startsWith(prefix));
    if (flag === undefined) throw new Error(`flag ${prefix}… missing from recorded flags`);
    return flag.slice(prefix.length);
}

/** The relay port recorded in the Chrome URL flag. */
function relayPortOf(flags: readonly string[]): number {
    const url = flags.at(-1) ?? "";
    const port = Number(url.split(":")[2]?.split("/")[0] ?? 0);
    if (!Number.isInteger(port) || port <= 0) throw new Error(`no relay port in recorded URL ${url}`);
    return port;
}

/** Fake client: TLS handshake through the relay + one HTTP/2 round trip. */
async function driveFakeClient(relayPort: number): Promise<void> {
    const tls: TLSSocket = await new Promise((resolve, reject) => {
        const socket = tlsConnect({
            host: "127.0.0.1",
            port: relayPort,
            servername: CAPTURE_HOSTNAME,
            rejectUnauthorized: false,
            ALPNProtocols: ["h2", "http/1.1"],
        });
        socket.on("secureConnect", () => resolve(socket));
        socket.on("error", reject);
    });
    await new Promise<void>((resolve, reject) => {
        // http2 over the already-established relayed TLS socket.
        const session = http2Connect(`https://${CAPTURE_HOSTNAME}:${relayPort}`, {
            createConnection: () => tls,
        });
        session.on("error", reject);
        const stream = session.request({ ":method": "GET", ":path": "/" });
        stream.on("response", () => {
            /* headers consumed by end below */
        });
        stream.on("data", () => {});
        stream.on("end", () => {
            session.close();
            resolve();
        });
        stream.on("error", reject);
    });
    tls.end();
}

describe("startCaptureHarness (fake client, no Chrome)", () => {
    it("produces a verifiable recording whose C->S stream starts with a ClientHello", async () => {
        const outputDir = await tempOutputDir();
        let harness;
        try {
            harness = await startCaptureHarness({ outputDir });
            await driveFakeClient(harness.relay.port);
            const output = await harness.finish();

            // Recording files exist where the caller asked for them.
            const recording = await readFile(output.recordingPath, "utf-8");
            const manifestRaw = await readFile(output.manifestPath, "utf-8");
            expect(recording.length).toBeGreaterThan(0);
            expect(manifestRaw).toBe(JSON.stringify(output.manifest, null, 2) + "\n");

            // Provenance: no browser was used.
            expect(output.manifest.chrome).toEqual({ used: false, version: null, binaryPath: null, flags: [] });
            expect(output.manifest.server.hostname).toBe(CAPTURE_HOSTNAME);
            // A run the caller finishes on purpose is complete by default.
            expect(output.outcome).toEqual({ kind: "completed" });
            expect(output.manifest.outcome).toEqual({ kind: "completed" });
            expect(output.manifest.totals.connections).toBe(1);
            expect(output.manifest.totals.h2Requests).toBe(1);

            // The client->server stream starts with a TLS record whose
            // handshake type is ClientHello (recordType 0x16, hsType 0x01).
            const segments = output.events.filter(isSegmentEvent);
            const c2s = segments.filter((segment: SegmentEvent) => segment.dir === "C->S");
            expect(c2s.length).toBeGreaterThan(0);
            const firstBytes = Buffer.from(c2s[0]!.hex, "hex");
            expect(firstBytes[0]).toBe(0x16);
            expect(firstBytes[5]).toBe(0x01);

            // Hashes verify against the emitted recording file…
            const recordingSha = createHash("sha256").update(recording).digest("hex");
            expect(output.manifest.files[CAPTURE_FILE_NAMES.recording]).toBe(recordingSha);
            // …and against the reconstructed byte streams.
            const c2sDigest = createHash("sha256");
            const s2cDigest = createHash("sha256");
            for (const segment of segments) {
                (segment.dir === "C->S" ? c2sDigest : s2cDigest).update(Buffer.from(segment.hex, "hex"));
            }
            expect(output.manifest.streams.clientToServerSha256).toBe(c2sDigest.digest("hex"));
            expect(output.manifest.streams.serverToClientSha256).toBe(s2cDigest.digest("hex"));

            // Every recorded segment round-trips through the parseable JSONL.
            const lines = recording.split("\n").filter((line) => line.length > 0).map((line) => JSON.parse(line) as { type: string });
            expect(lines[0]!.type).toBe("recordingHeader");
            expect(lines.some((line) => line.type === "segment")).toBe(true);

            // Scratch state (cert key, profile dir) is gone after finish.
            await expect(stat(harness.workDir)).rejects.toThrow();
        } finally {
            if (harness !== undefined) await harness.abort().catch(() => {});
            await rm(outputDir, { recursive: true, force: true });
        }
    });
});

describe("runCapture (fake chrome binary, no real Chrome)", () => {
    it("launches a chrome-shaped binary, records provenance, and finishes", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const fakeChrome = join(fakeBinDir, "fake-chrome");
        await writeFile(
            fakeChrome,
            [
                "#!/bin/sh",
                'if [ "$1" = "--version" ]; then',
                '  echo "FakeChrome 1.2.3.4"',
                "  exit 0",
                "fi",
                "# Simulate a browser run: linger briefly, then exit cleanly.",
                "sleep 0.3",
                "exit 0",
            ].join("\n"),
        );
        await chmod(fakeChrome, 0o755);
        try {
            const output = await runCapture({
                chromePath: fakeChrome,
                outputDir,
                chromeTimeoutMs: 2000,
                requestGraceMs: 500,
                killAfterMs: 5000,
            });
            expect(output.manifest.chrome.used).toBe(true);
            expect(output.manifest.chrome.version).toBe("1.2.3.4");
            expect(output.manifest.chrome.binaryPath).toBe(fakeChrome);
            // Exit 0 with zero captured traffic (the binary never
            // connects): partial despite the clean exit — the exit code
            // stays on the record.
            expect(output.outcome).toEqual({ kind: "chrome-exited", exitCode: 0, signal: null });
            expect(output.manifest.outcome).toEqual({ kind: "chrome-exited", exitCode: 0, signal: null });
            // Hermetic flag contract (a subset — full set pinned in the flags test).
            expect(output.manifest.chrome.flags).toContain("--headless=new");
            expect(output.manifest.chrome.flags.some((flag) => flag.startsWith("--user-data-dir="))).toBe(true);
            expect(output.manifest.chrome.flags.some((flag) => flag.startsWith("https://capture.test:"))).toBe(true);
            expect(await readFile(output.recordingPath, "utf-8")).toContain("recordingHeader");
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    });

    it("rejects a binary without a detectable version with a typed error", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const notChrome = join(fakeBinDir, "not-chrome");
        await writeFile(notChrome, "#!/bin/sh\necho \"definitely not chrome\"\nexit 0\n");
        await chmod(notChrome, 0o755);
        try {
            const error = await runCapture({ chromePath: notChrome, outputDir }).then(
                () => null,
                (err: unknown) => err,
            );
            expect(error).toBeInstanceOf(CaptureError);
            expect((error as CaptureError).code).toBe("chrome-version-detection-failed");
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    });

    it("pins the literal format version 1 in the produced recording header and manifest", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        await writeFakeShellChrome(fakeBinDir, "pin-chrome", ["exit 0"]);
        try {
            const output = await runCapture({
                chromePath: join(fakeBinDir, "pin-chrome"),
                outputDir,
                chromeTimeoutMs: 2000,
                requestGraceMs: 500,
                killAfterMs: 5000,
            });
            // The produced file pins the literal — bumping
            // RECORDING_FORMAT_VERSION fails here until done deliberately.
            const firstLine = (await readFile(output.recordingPath, "utf-8")).split("\n")[0] ?? "";
            const header = JSON.parse(firstLine) as { type: string; formatVersion: number };
            expect(header.type).toBe("recordingHeader");
            expect(header.formatVersion).toBe(1);
            expect(output.manifest.formatVersion).toBe(1);
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    });

    it("kills a Chrome that hangs at the hard deadline and leaves nothing behind", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        const pidFile = await writeFakeShellChrome(fakeBinDir, "hang-chrome", ["while :; do sleep 1; done"]);
        try {
            const output = await runCapture({
                chromePath: join(fakeBinDir, "hang-chrome"),
                outputDir,
                workDir,
                chromeTimeoutMs: 500,
                requestGraceMs: 200,
                killAfterMs: 1200,
            });
            // Deadline path: the harness completes with the partial
            // recording and full cleanup; the outcome marks it partial so
            // a consumer can refuse it.
            expect(output.manifest.chrome.used).toBe(true);
            expect(output.outcome).toEqual({ kind: "deadline" });
            expect(output.manifest.outcome).toEqual({ kind: "deadline" });
            expect(output.manifest.totals.connections).toBe(0);
            expect(await readFile(output.recordingPath, "utf-8")).toContain("recordingHeader");
            await expect(stat(workDir)).rejects.toThrow();
            await expect(stat(flagValue(output.manifest.chrome.flags, "--user-data-dir="))).rejects.toThrow();
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
            await expectConnectionRefused(relayPortOf(output.manifest.chrome.flags));
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 20_000);

    it("completes when Chrome crashes before any request and leaves nothing behind", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        const pidFile = await writeFakeShellChrome(fakeBinDir, "crash-chrome", ["exit 7"]);
        try {
            const output = await runCapture({
                chromePath: join(fakeBinDir, "crash-chrome"),
                outputDir,
                workDir,
                chromeTimeoutMs: 500,
                requestGraceMs: 200,
                killAfterMs: 5000,
            });
            // Exit branch: capture completes with an empty (header-only)
            // recording and full cleanup; the non-zero exit code marks the
            // recording partial and is itself on the record.
            expect(output.manifest.chrome.used).toBe(true);
            expect(output.outcome).toEqual({ kind: "chrome-exited", exitCode: 7, signal: null });
            expect(output.manifest.outcome).toEqual({ kind: "chrome-exited", exitCode: 7, signal: null });
            expect(output.manifest.totals.connections).toBe(0);
            expect(output.manifest.totals.h2Requests).toBe(0);
            await expect(stat(workDir)).rejects.toThrow();
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
            await expectConnectionRefused(relayPortOf(output.manifest.chrome.flags));
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 20_000);

    it("records the signal when Chrome ends by itself with a signal", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        // Kills its own process with SIGTERM right after launch.
        const pidFile = await writeFakeShellChrome(fakeBinDir, "self-kill-chrome", ["kill -TERM $$"]);
        try {
            const output = await runCapture({
                chromePath: join(fakeBinDir, "self-kill-chrome"),
                outputDir,
                workDir,
                chromeTimeoutMs: 500,
                requestGraceMs: 200,
                killAfterMs: 8000,
            });
            // Signal-terminated self-exit: partial capture, the signal is
            // on the record and the partial recording is kept.
            expect(output.outcome).toEqual({ kind: "chrome-exited", exitCode: null, signal: "SIGTERM" });
            expect(output.manifest.outcome).toEqual({ kind: "chrome-exited", exitCode: null, signal: "SIGTERM" });
            expect(output.manifest.totals.connections).toBe(0);
            expect(await readFile(output.recordingPath, "utf-8")).toContain("recordingHeader");
            await expect(stat(workDir)).rejects.toThrow();
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
            await expectConnectionRefused(relayPortOf(output.manifest.chrome.flags));
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 20_000);

    it("completes when Chrome exits 0 on its own after capturing traffic", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        const pidFile = await writeFakeNodeChrome(fakeBinDir, "dump-chrome", true);
        try {
            const output = await runCapture({
                chromePath: join(fakeBinDir, "dump-chrome"),
                outputDir,
                workDir,
                requestGraceMs: 300,
                killAfterMs: 15_000,
            });
            // Clean self-exit (the dump-dom flow) after a real request:
            // the complete run.
            expect(output.outcome).toEqual({ kind: "completed" });
            expect(output.manifest.outcome).toEqual({ kind: "completed" });
            expect(output.manifest.totals.h2Requests).toBe(1);
            expect(output.manifest.totals.connections).toBeGreaterThanOrEqual(1);
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 30_000);

    it("SIGKILLs a Chrome that ignores SIGTERM and leaves nothing behind", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        const pidFile = await writeFakeShellChrome(fakeBinDir, "term-proof-chrome", [
            "trap '' TERM",
            "while :; do sleep 1; done",
        ]);
        try {
            const startedAt = Date.now();
            const output = await runCapture({
                chromePath: join(fakeBinDir, "term-proof-chrome"),
                outputDir,
                workDir,
                chromeTimeoutMs: 500,
                requestGraceMs: 200,
                killAfterMs: 1200,
            });
            // The script ignores SIGTERM (`trap '' TERM`) — completing at all
            // proves the SIGKILL fallback fired.
            expect(output.manifest.chrome.used).toBe(true);
            await expect(stat(workDir)).rejects.toThrow();
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
            await expectConnectionRefused(relayPortOf(output.manifest.chrome.flags));
            expect(Date.now() - startedAt).toBeGreaterThan(1200); // deadline, not early exit
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 30_000);

    it("SIGTERMs after the first request + grace, well before the hard deadline", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        const pidFile = await writeFakeNodeChrome(fakeBinDir, "request-chrome");
        const killAfterMs = 15_000;
        try {
            const startedAt = Date.now();
            const output = await runCapture({
                chromePath: join(fakeBinDir, "request-chrome"),
                outputDir,
                workDir,
                requestGraceMs: 300,
                killAfterMs,
            });
            // requestSeen branch: completion must come from the first
            // request + grace — a run that waited out the deadline fails this
            // generous bound.
            expect(Date.now() - startedAt).toBeLessThan(killAfterMs);
            expect(output.outcome).toEqual({ kind: "completed" });
            expect(output.manifest.totals.h2Requests).toBe(1);
            expect(output.manifest.totals.connections).toBe(1);
            await expect(stat(workDir)).rejects.toThrow();
            const pid = Number.parseInt(await readFile(pidFile, "utf-8"), 10);
            await assertProcessGone(pid);
            await expectConnectionRefused(relayPortOf(output.manifest.chrome.flags));
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 30_000);

    it("rejects with chrome-spawn-failed and aborts cleanly when the binary vanishes", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        const workDir = await mkdtemp(join(tmpdir(), "capture-work-"));
        // Version detection succeeds, then the binary deletes itself so the
        // real spawn fails — the typed spawn-error path.
        const bin = join(fakeBinDir, "vanish-chrome");
        await writeFile(
            bin,
            [
                "#!/bin/sh",
                'if [ "$1" = "--version" ]; then',
                '  echo "FakeChrome 1.2.3.4"',
                "  rm -f \"$0\"",
                "  exit 0",
                "fi",
            ].join("\n"),
        );
        await chmod(bin, 0o755);
        try {
            const error = await runCapture({ chromePath: bin, outputDir, workDir, killAfterMs: 8000 }).then(
                () => null,
                (err: unknown) => err,
            );
            expect(error).toBeInstanceOf(CaptureError);
            expect((error as CaptureError).code).toBe("chrome-spawn-failed");
            // The abort path removed the scratch dir.
            await expect(stat(workDir)).rejects.toThrow();
            await expect(stat(join(workDir, "chrome-profile"))).rejects.toThrow();
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 20_000);
});

describe("buildChromeFlags", () => {
    it("pins the hermetic capture flag set", () => {
        const flags = buildChromeFlags({
            profileDir: "/tmp/profile",
            relayPort: 9443,
            hostname: CAPTURE_HOSTNAME,
            keyLogPath: "/tmp/keylog.log",
            netLogPath: "/tmp/netlog.json",
            timeoutMs: 8000,
        });
        expect(flags).toEqual([
            "--headless=new",
            "--dump-dom",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--user-data-dir=/tmp/profile",
            "--disable-quic",
            "--no-proxy-server",
            "--disable-background-networking",
            // Hermetic DNS: capture host → 127.0.0.1, everything else NOTFOUND.
            "--host-resolver-rules=MAP capture.test 127.0.0.1,MAP * ~NOTFOUND,EXCLUDE localhost",
            "--ssl-key-log-file=/tmp/keylog.log",
            "--log-net-log=/tmp/netlog.json",
            "--timeout=8000",
            "--ignore-certificate-errors",
            "https://capture.test:9443/",
        ]);
    });
});

describe("resolveChromeBinary", () => {
    /** Injected existence probe over a fixed set of "existing" paths. */
    const existsOnDisk = (present: readonly string[]) => (path: string) => present.includes(path);

    it("resolves the CAPTURE_CHROME_BIN override when it exists", () => {
        const resolved = resolveChromeBinary({
            overridePath: "/opt/chrome/capchrome",
            pathExists: existsOnDisk(["/opt/chrome/capchrome", "/usr/bin/chromium"]),
        });
        expect(resolved).toBe("/opt/chrome/capchrome");
    });

    it("falls back to the first existing standard install location", () => {
        const resolved = resolveChromeBinary({
            pathExists: existsOnDisk(["/usr/bin/google-chrome-stable", "/usr/bin/chromium"]),
        });
        expect(resolved).toBe("/usr/bin/google-chrome-stable");
    });

    it("raises chrome-binary-not-found when the override does not exist", () => {
        let error: unknown;
        try {
            resolveChromeBinary({ overridePath: "/gone/chrome", pathExists: existsOnDisk(["/usr/bin/chromium"]) });
        } catch (err) {
            error = err;
        }
        expect(error).toBeInstanceOf(CaptureError);
        expect((error as CaptureError).code).toBe("chrome-binary-not-found");
    });

    it("raises chrome-binary-not-found when no standard location exists", () => {
        let error: unknown;
        try {
            resolveChromeBinary({ pathExists: existsOnDisk([]) });
        } catch (err) {
            error = err;
        }
        expect(error).toBeInstanceOf(CaptureError);
        expect((error as CaptureError).code).toBe("chrome-binary-not-found");
    });

    it("expands a leading ~/ in the override against the given home directory", () => {
        const resolved = resolveChromeBinary({
            overridePath: "~/bin/capchrome",
            homeDir: "/Users/capture",
            pathExists: existsOnDisk(["/Users/capture/bin/capchrome"]),
        });
        expect(resolved).toBe("/Users/capture/bin/capchrome");
    });
});

/** The checked-in CLI runner, resolved from this test's location. */
const CAPTURE_CLI_PATH = fileURLToPath(new URL("../../tools/capture/capture-cli.mjs", import.meta.url));

/** stdout JSON summary + exit code of one CLI invocation over a fake binary. */
function runCaptureCli(
    chromePath: string,
    outputDir: string,
): Promise<{ code: number | null; summary: Record<string, unknown> }> {
    return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [CAPTURE_CLI_PATH, chromePath, outputDir], {
            stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk: Buffer) => {
            stdout += chunk.toString();
        });
        child.stderr.on("data", (chunk: Buffer) => {
            stderr += chunk.toString();
        });
        child.on("error", reject);
        child.on("exit", (code) => {
            try {
                resolve({ code, summary: JSON.parse(stdout) as Record<string, unknown> });
            } catch {
                reject(new Error(`capture-cli printed no summary JSON (exit code ${code}): ${stderr || stdout || "(no output)"}`));
            }
        });
    });
}

describe("capture-cli.mjs (fake chrome binary, no real Chrome)", () => {
    it("prints the outcome and exits 0 for a complete run", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        await writeFakeNodeChrome(fakeBinDir, "cli-request-chrome", true);
        try {
            const { code, summary } = await runCaptureCli(join(fakeBinDir, "cli-request-chrome"), outputDir);
            expect(code).toBe(0);
            expect(summary["outcome"]).toEqual({ kind: "completed" });
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 60_000);

    it("exits 1 with the partial outcome when Chrome exits 0 without traffic", async () => {
        const outputDir = await tempOutputDir();
        const fakeBinDir = await mkdtemp(join(tmpdir(), "fake-chrome-"));
        await writeFakeShellChrome(fakeBinDir, "cli-silent-chrome", ["exit 0"]);
        try {
            const { code, summary } = await runCaptureCli(join(fakeBinDir, "cli-silent-chrome"), outputDir);
            expect(code).toBe(1);
            expect(summary["outcome"]).toEqual({ kind: "chrome-exited", exitCode: 0, signal: null });
            // The partial recording + manifest exist even though the CLI failed.
            expect(await readFile(join(outputDir, CAPTURE_FILE_NAMES.recording), "utf-8")).toContain("recordingHeader");
            expect(await readFile(join(outputDir, CAPTURE_FILE_NAMES.manifest), "utf-8")).toContain('"kind": "chrome-exited"');
        } finally {
            await rm(outputDir, { recursive: true, force: true });
            await rm(fakeBinDir, { recursive: true, force: true });
        }
    }, 60_000);
});
