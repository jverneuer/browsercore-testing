/**
 * Live real-Chrome capture test — env-gated exactly like the repo's other
 * live suites (tests/e2e/live-fetch.test.ts gates on RUN_LIVE_TESTS=1).
 *
 * Gated behind CAPTURE_LIVE_CHROME=1 AND a discoverable Chrome binary:
 *   CAPTURE_LIVE_CHROME=1  enable the suite
 *   CAPTURE_CHROME_BIN=/path/to/chrome   binary override
 * Without the override the binary is resolved from the platform's standard
 * install locations; the suite skips cleanly when none exists — CI never
 * launches Chrome.
 */

import { describe, expect, it } from "vitest";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCapture } from "../../tools/capture/run-capture.js";

const LIVE_ENABLED = process.env["CAPTURE_LIVE_CHROME"] === "1";

/** Standard Chrome install locations per platform, first match wins. */
const CHROME_CANDIDATES: readonly string[] = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", // macOS
    "/usr/bin/google-chrome", // Linux (Google)
    "/usr/bin/google-chrome-stable", // Linux (deb)
    "/usr/bin/chromium", // Linux (chromium)
    "/usr/bin/chromium-browser", // Linux (chromium, deb)
];

const CHROME_BIN: string | null =
    process.env["CAPTURE_CHROME_BIN"] ?? CHROME_CANDIDATES.find((candidate) => existsSync(candidate)) ?? null;
const CHROME_AVAILABLE = CHROME_BIN !== null && existsSync(CHROME_BIN);

(LIVE_ENABLED && CHROME_AVAILABLE ? describe : describe.skip)("live Chrome capture", () => {
    it("captures a real ClientHello from headless Chrome through the relay", async () => {
        if (CHROME_BIN === null) throw new Error("live capture requires a discoverable Chrome binary");
        const outputDir = await mkdtemp(join(tmpdir(), "capture-live-"));
        try {
            const output = await runCapture({ chromePath: CHROME_BIN, outputDir });

            // Provenance: real Chrome, real flags.
            expect(output.manifest.chrome.used).toBe(true);
            expect(output.manifest.chrome.version).toMatch(/^\d+\.\d+\.\d+\.\d+$/);

            // The first client->server bytes are a TLS record carrying a
            // ClientHello — the whole point of the harness.
            const first = output.firstClientToServerBytes;
            expect(first).not.toBeNull();
            expect(first?.[0]).toBe(0x16); // TLS handshake record
            expect(first?.[5]).toBe(0x01); // handshake type ClientHello

            // Chrome completed an HTTP/2 request against the capture server.
            expect(output.manifest.totals.h2Requests).toBeGreaterThanOrEqual(1);
            expect(output.manifest.totals.bytesC2S).toBeGreaterThan(0);

            // Recording + manifest on disk and mutually consistent.
            const manifestFiles = Object.keys(output.manifest.files);
            expect(manifestFiles).toContain("recording.jsonl");

            console.log(
                `[live-chrome] version=${output.manifest.chrome.version} ` +
                    `clientHelloBytes=${first?.length} connections=${output.manifest.totals.connections} ` +
                    `bytesC2S=${output.manifest.totals.bytesC2S}`,
            );
        } finally {
            await rm(outputDir, { recursive: true, force: true });
        }
    }, 90_000);
});
