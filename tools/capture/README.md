# Real-Chrome capture harness (tools)

Local tooling that captures **real Chrome TLS/HTTP/2 traffic** as reproducible
recordings: a byte-transparent recording relay in front of a local TLS 1.3 +
HTTP/2 server, a headless Chrome launch with hermetic flags, and a versioned,
self-describing recording format with a full provenance manifest.

This directory is a **local ritual, not published**: it is not part of the npm
package (`files`), it is not covered by the coverage gate (which measures
`src/**`), and CI never launches Chrome. The lint gate scans `src/` and
`tools/` together (`oxlint --type-aware src/ tools/`); typechecking of these
files happens transitively through the tests in `tests/capture/`.

## Layout

| File | Purpose |
| --- | --- |
| `types.ts` | Recording format + manifest types (`RECORDING_FORMAT_VERSION`) |
| `recorder.ts` | `CaptureRecorder` — JSONL events, stream sha256, manifest builder |
| `recording-relay.ts` | `RecordingRelay` — byte-transparent TCP tap on 127.0.0.1, half-close aware |
| `capture-server.ts` | `CaptureServer` — local TLS 1.3 + HTTP/2 (ALPN h2,http/1.1) |
| `cert-rsa.ts` | `generateRsaSelfSignedCert` — throwaway RSA-2048 cert (ECDSA fails against real Chrome on this Node/OpenSSL; keys are never committed) |
| `launch-chrome.ts` | Hermetic Chrome flag set + binary resolution (`CAPTURE_CHROME_BIN`) + spawn/version detection |
| `run-capture.ts` | `startCaptureHarness` (server+relay only) / `runCapture` (full run) |
| `capture-cli.mjs` | CLI entry (`node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>`); registers a `.js→.ts` resolve hook so the TypeScript tools run with plain Node |
| `ts-esm-resolver.mjs` | The resolve hook used by the CLI |

## What one capture produces

- `recording.jsonl` — first line a `recordingHeader` (format version,
  hostname, start time), then one JSON event per line:
  `{type:"segment", connection, dir:"C->S"|"S->C", tMs, wallMs, len, hex}`
  (every relayed chunk, hex-exact), `connectionClosed`, `h2RemoteSettings`
  (decoded client SETTINGS, in order), `h2Headers` (server-side decoded
  request headers, wire order), `keylogLine`, `h2ServerError`.
- `capture.manifest.json` — format version, capture date, platform + arch,
  Node version, Chrome version/binary/exact flags when a browser was used,
  server hostname + ALPN + certificate details (RSA-2048, SANs, validity,
  serial, sha256 fingerprint), sha256 of both raw byte streams, sha256 of
  every output file, how the run ended (`outcome`), and
  connection/segment/byte/H2 totals.
- `keylog.log`, `netlog.json` — Chrome's own TLS key log and netlog frame
  transcript, copied into the output dir when present.

## Completion

A run ends in one of three ways, recorded in the manifest's `outcome` field
(a discriminated union on `kind`):

| `outcome.kind` | When the run ends this way | Recording |
| --- | --- | --- |
| `completed` | Chrome exited cleanly on its own with traffic captured (the `--dump-dom` / `--timeout` flow, exit code 0), or the first request arrived and the grace period passed before the deadline | complete |
| `chrome-exited` | the Chrome process ended on its own before the run completed — a non-zero `exitCode`, termination by a `signal`, or a clean exit 0 with no captured connection (all carried on the outcome) | partial |
| `deadline` | the hard deadline (`killAfterMs`) fired and the harness SIGTERM/SIGKILLed the browser | partial |

A partial recording keeps everything captured up to that point —
`recording.jsonl`, the Chrome side files, all hashes and totals; nothing is
discarded. A consumer recognises one by `outcome.kind`: any manifest whose
outcome is not `completed` is partial and can be refused on that basis
alone. Runs without a browser (`startCaptureHarness` + `finish()`) record
`completed`.

## Run it

Full capture (needs a local Chrome binary; nothing else is downloaded):

```sh
node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>
```

The CLI prints the summary JSON — including the manifest's `outcome` — and
exits non-zero on a partial run (`outcome.kind` other than `completed`);
the recording and manifest are written either way.

Programmatic use (tools are plain ESM modules — import them by path, e.g.
`import { runCapture } from "../tools/capture/run-capture.js"` from a test;
they are deliberately **not** re-exported from the package entry):

```ts
import { runCapture, startCaptureHarness } from "<repo>/tools/capture/run-capture.js";
```

Tests drive the harness with a fake `node:tls`/`node:http2` client via
`startCaptureHarness` (CI-safe, no Chrome); the real-Chrome suite is
env-gated exactly like the other live suites and skips cleanly without it:

```sh
CAPTURE_LIVE_CHROME=1 npx vitest run tests/capture/live-chrome.test.ts
# optional binary override (defaults to the platform's installed Chrome;
# a leading ~/ expands against the home directory):
CAPTURE_CHROME_BIN=/path/to/chrome CAPTURE_LIVE_CHROME=1 npx vitest run tests/capture/live-chrome.test.ts
```

## Scope

Recording only. The harness records relayed raw bytes and server-side decoded
events into `recording.jsonl` plus `capture.manifest.json`; normalisation
(GREASE/randomized-field masking, extension-order canonicalisation), fixture
writing and conformance tests are not part of this directory — the recordings
produced here are their input. The harness writes recordings; nothing here
reads or validates them.

## Errors

The harness raises typed `CaptureError`s (`errors.ts`) with exactly four
codes; callers branch on `code`, never on message text:

| Code | Meaning |
| --- | --- |
| `chrome-binary-not-found` | binary resolution failed: `CAPTURE_CHROME_BIN` is set but does not exist, or no standard install location exists |
| `chrome-version-detection-failed` | `<binary> --version` printed no `X.Y.Z.W` version |
| `chrome-spawn-failed` | the spawn after version detection failed (child-process `error`, e.g. binary vanished or became unexecutable) |
| `harness-already-finished` | `finish()` was called twice on one harness |

## Capture hygiene (hard rules baked into the flags)

- Everything binds 127.0.0.1; Chrome gets
  `--host-resolver-rules=MAP capture.test 127.0.0.1,MAP * ~NOTFOUND,EXCLUDE localhost`
  so background traffic cannot resolve anything else.
- Every run gets a fresh `--user-data-dir` (no TLS resumption artifacts).
- `--ssl-key-log-file`, `--log-net-log` and `--timeout` are always set.
- The server certificate is RSA-2048, generated per run, keys deleted with
  the scratch dir when the capture finishes.
