#!/usr/bin/env node
/**
 * CLI entry for the real-Chrome capture harness.
 *
 * Usage: node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>
 *
 * Plain-node runner for the TypeScript tools: registers the .js→.ts resolve
 * hook (Node's type stripping has no extension rewriting) and calls the
 * runCapture entry. The recording + provenance manifest land in <output-dir>.
 */
import { registerHooks } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const { resolve } = await import(pathToFileURL(join(here, "ts-esm-resolver.mjs")).href);
registerHooks({ resolve });

const { runCapture } = await import(pathToFileURL(join(here, "run-capture.ts")).href);

const chromePath = process.argv[2];
const outputDir = process.argv[3];
if (chromePath === undefined || outputDir === undefined) {
    console.error("usage: node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>");
    process.exitCode = 2;
} else {
    try {
        const output = await runCapture({ chromePath, outputDir });
        const first = output.firstClientToServerBytes;
        console.log(
            JSON.stringify(
                {
                    outputDir: output.outputDir,
                    outcome: output.outcome,
                    chromeVersion: output.manifest.chrome.version,
                    connections: output.manifest.totals.connections,
                    h2Requests: output.manifest.totals.h2Requests,
                    bytesC2S: output.manifest.totals.bytesC2S,
                    bytesS2C: output.manifest.totals.bytesS2C,
                    clientHelloBytes: first === null ? 0 : first.length,
                    looksLikeClientHello: first !== null && first[0] === 0x16 && first[5] === 0x01,
                    recordingSha256: output.manifest.files["recording.jsonl"] ?? null,
                },
                null,
                2,
            ),
        );
        // A partial run (deadline, Chrome exit before traffic) fails the CLI.
        if (output.outcome.kind !== "completed") process.exitCode = 1;
    } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exitCode = 1;
    }
}
