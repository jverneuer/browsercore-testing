/**
 * Capture harness entry tests — CI-safe, no real Chrome.
 *
 * A fake TLS/H2 client (node:tls + node:http2 over the relay port) drives
 * the started harness; a fake "chrome" shell binary drives `runCapture`.
 * Together they pin the harness contract end-to-end without ever launching
 * a browser in CI: recording + manifest files, verifiable hashes, and a
 * client→server stream that starts with a TLS ClientHello record.
 */

import { describe, expect, it } from "vitest";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { connect as http2Connect } from "node:http2";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startCaptureHarness, runCapture, isSegmentEvent } from "../../tools/capture/run-capture.js";
import { buildChromeFlags } from "../../tools/capture/launch-chrome.js";
import { CaptureError } from "../../tools/capture/errors.js";
import { CAPTURE_FILE_NAMES, CAPTURE_HOSTNAME } from "../../tools/capture/types.js";
import type { SegmentEvent } from "../../tools/capture/types.js";

async function tempOutputDir(): Promise<string> {
    return mkdtemp(join(tmpdir(), "capture-output-"));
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
