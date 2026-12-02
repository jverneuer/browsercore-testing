# @browsercore/testing


[![npm version](https://img.shields.io/npm/v/@browsercore/testing)](https://www.npmjs.com/package/@browsercore/testing)
[![CI](https://img.shields.io/github/actions/workflow/status/jverneuer/browsercore-testing/ci.yml?label=ci)](https://github.com/jverneuer/browsercore-testing/actions/workflows/ci.yml)

Protocol verification: RFC compliance tests, golden packet captures,
integration tests, and benchmarking. It compares what our packages put on the
wire against the pinned browser targets those bytes impersonate. Profile
definitions and wire captures are validated against the tls.peet.ws oracle.
Nothing in this package ever runs in production; it just keeps the ones that do
honest.

## Install

```sh
npm install @browsercore/testing
```

## Quick start

```ts
import { runHttp2Compliance } from "@browsercore/testing";

const result = runHttp2Compliance();
console.log(result.pass); // true
```

## Responsibility

Verify that the protocol stacks produce byte-identical output to their pinned
browser profiles (RFC compliance) and measure their performance (benchmarking).
Depends on the protocol packages of the stack: contracts, transport, tls,
crypto, compression, cookies, http1, http2, profiles and fetch. Nothing depends
on it. It's purely a test/QA tool.

## What it does

There are 17 test categories, layered from unit checks up through real-world
interoperability. The suites live in `src/categories/`:

| # | Category | Layer |
| --- | --- | --- |
| 1 | TCP Transport | unit / loopback |
| 2 | TLS Serialization | serialization |
| 3 | Browser Profile Comparison | golden |
| 4 | TLS Fingerprint | serialization |
| 5 | HTTP/1.1 | RFC compliance |
| 6 | HTTP/2 | serialization |
| 7 | Header Profiles | golden |
| 8 | Cookie Behavior | unit |
| 9 | Compression | unit |
| 10 | Redirect Handling | unit |
| 11 | Session Resumption | serialization |
| 12 | Connection Reuse | unit |
| 13 | Error Handling | unit |
| 14 | Packet Capture Comparison | golden / reference |
| 15 | Real World Compatibility | reference |
| 16 | Regression Tests | unit |
| 17 | Performance Benchmarks | benchmark |

In short:

- **Golden packet testing**: load `.bin` captures generated with
  curl-impersonate / curl_cffi against the `tls.peet.ws` oracle. Wire captures
  exist for chrome-131, firefox-133, and safari-17, and we compare our generated
  TLS ClientHellos, HTTP/2 SETTINGS/HEADERS frames, etc. against them.
  `captures/chrome-158/tls/client_hello.bin` is the **first real-browser
  capture** — headless Chrome 158.0.8127.91 on macOS arm64 — and its JA4 equality
  proof (`computeJa4(built) === computeJa4(captured)`, asserted in
  `tests/e2e/chrome158-capture.test.ts`) pins that the stack emits what Chrome
  158 emits. The chrome-140 and firefox-128 TLS ClientHello bins remain
  synthetic 96-byte test fixtures (see
  [captures/README.md](captures/README.md)). Safari 18, Edge 140, and Firefox
  135 captures are not in this tree.
- **RFC compliance**: run focused test suites for TLS 1.3 (RFC 8446), HTTP/2
  (RFC 9113), HTTP/1.1 (RFC 9110). These are deterministic checks against the
  golden captures and profile definitions, with no live network.
- **Benchmarking**: measure ClientHello fingerprint and golden-comparison
  latency at p50/p95/p99.

The reference `nodeCryptoProvider` double implements the four optional TLS 1.2
primitives (`aesCbcEncrypt`, `aesCbcDecrypt`, `hmacSha1`, `rsaEncryptPkcs1`),
so it keeps mirroring browsersmith's production `NodeCryptoProvider`;
`tests/node-crypto-provider-tls12.test.ts` pins them against NIST SP 800-38A
F.2.1/F.2.2/F.2.5/F.2.6, RFC 2202 cases 1, 2 and 6, an RSA round trip and the
PKCS#1 v1.5 size limit. That same test file pins the ML-DSA fail-closed rule:
`verifySignature("mldsa44" | "mldsa65" | "mldsa87", …)` throws
`UnsupportedSignatureSchemeError` — the documented behaviour of the stack:
no `CryptoProvider` of this stack verifies ML-DSA (jverneuer/browsercore-tls#133;
the missing backend is tracked in jverneuer/browsercore-crypto#74). node:crypto
on Node 26 can generate and verify ML-DSA keys, so the fail-closed rule is a
stack decision, not a platform limit.
`tests/node-crypto-provider-tls12.test.ts` additionally asserts the negative
cases — a partial CBC block, a wrong key/IV length, an over-long PKCS#1 input
and a malformed RSA key all throw — so the double fails loudly rather than
emitting padded, truncated or silently-misdecoded ciphertext.

## Real-Chrome capture harness

Seven of the thirteen `.meta.json` sidecars in `captures/` say
`source: "curl-impersonate"`; five say `"synthetic-fixture"` (the
chrome-140 and firefox-128 TLS ClientHello stubs plus the three `test-*`
inputs); and one — `chrome-158/tls/client_hello.meta.json` — says
`"real-browser"`, the first entry recorded from a real browser by the harness
described below. The chrome-131, firefox-133 and safari-17 ClientHello bins came from
the curl_cffi scripts under `captures/_probe/`;
[captures/README.md](captures/README.md) documents the
capture method and the provenance of every file. This package
also ships the harness that captures **real Chrome** instead: a local
recording server on 127.0.0.1 (TLS 1.3 + HTTP/2, RSA-2048 throwaway
certificate; ECDSA fails against real Chrome on current Node/OpenSSL)
behind a byte-transparent recording relay, with headless Chrome driven
against it under hermetic flags (fresh profile, DNS mapped to the loopback
capture hostname with everything else NOTFOUND, background networking
disabled, TLS key log and netlog enabled).

One capture run produces a versioned, self-describing `recording.jsonl`
(every relayed chunk as direction + monotonic/wall timestamps + length +
hex, the decoded HTTP/2 SETTINGS and ordered request headers, keylog lines)
plus a `capture.manifest.json` provenance manifest (Chrome version and
exact flags, platform, Node version, capture date, server certificate
details, sha256 of both raw byte streams and every output file). Run it
locally with:

```sh
node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>
```

or import `runCapture` / `startCaptureHarness` from
`tools/capture/run-capture.ts` (tool import path, not part of the public
package API). Requirements and limits:

- **A local Chrome binary is required** for a real capture; the harness is
  never run in CI. Tests exercise it with a fake TLS/H2 client instead, and
  the real-Chrome suite is env-gated (`CAPTURE_LIVE_CHROME=1`) and skips
  cleanly when the binary or the env var is absent.
- **Recording only**: the fixture writer is not part of the harness. The
  recordings it produces are the normaliser's input.

## Capture normalisation

`normalizeRecordingText` turns a recording into a **normalized capture
object**: the stable shape conformance fixtures are built from. It lives in
`src/capture/` and is exported from the package entry point; the recording
format it reads is the same contract the harness writes
(`src/capture/recording-format.ts`).

```ts
import { normalizeRecordingText } from "@browsercore/testing";

const normalized = normalizeRecordingText(recordingJsonl, manifest);
// { formatVersion, hostname, tls: [...], http2: [...], provenance }
```

What the normaliser guarantees:

- **Completed captures only.** Any manifest whose `outcome.kind` is not
  `"completed"` is refused with a `CaptureNormalizerError` (`code`
  `"partial-recording"`); partial recordings are never normalized.
- **Per-connection randomness is masked, not kept.** The client random, the
  TLS 1.3 session id, every key-share value, pre_shared_key tickets and
  binders are replaced by mask entries on
  `tls[].randomizedFields`: byte ranges into that connection's
  client-to-server stream, ready for `compareBytesWithIgnore`. The values
  themselves never enter the output.
- **GREASE normalizes away.** Every RFC 8701 GREASE value (cipher suites,
  groups, signature algorithms, supported versions, extension types, whole
  GREASE extensions) becomes the literal `GREASE` sentinel; the ECH GREASE
  extension keeps its presence only. Its wire position is recorded as a
  mask entry.
- **Extension order is canonical.** Real Chrome permutes extension order
  per connection; the normalized extension list is sorted by type (GREASE
  entries last), so the set plus the decoded payloads is the stable
  identity. Decoded payloads cover SNI, ALPN, key_share (group + value
  length), supported_versions, groups, signature algorithms,
  compress_certificate, psk modes, pre_shared_key structure and ECH
  presence; unknown extensions pass through as opaque hex.
- **HTTP/2 keeps order, drops timing.** Settings stay in the order the
  client sent them, request headers in wire order; the `:authority` port is
  stripped; the session's event flow is summarized as an ordered
  `eventSequence` (`"settings"` / `"headers"`), never as timing deltas.
- **Provenance survives a re-capture.** Chrome usage + version, platform,
  arch and Node version are carried on the normalized object; capture
  dates, binary paths, per-run flags and certificate details stay in the
  capture manifest.
- **Deterministic output.** The same recording normalizes to a
  byte-identical JSON document.

Where it stops: the normaliser is a pure transformation; it writes no
files. The on-disk fixture layout
(`captures/<profile>/<protocol>/<record>.{bin,meta.json,normalized.json}`)
is produced by the fixture writer. A recording with client-to-server
traffic whose first handshake message is not a ClientHello, or malformed
TLS records / JSONL / manifest input, is rejected with a typed
`CaptureNormalizerError` (`code` names the failure: `malformed-recording`,
`malformed-manifest`, `unsupported-format-version`, `tls-stream-malformed`,
`clienthello-not-found`, `clienthello-malformed`).

## Public API

```ts
import {
    compareAgainstGolden,
    type CaptureId,
    runTlsCompliance,
    benchmarkTlsHandshake,
    GoldenMismatchError,
} from "@browsercore/testing";

// Compare our ClientHello against a Chrome 140 capture:
const result = compareAgainstGolden(myClientHello, "chrome-140/tls/client_hello" as CaptureId);
console.log(result.matches);

// Run the TLS RFC compliance suite (deterministic, no live network):
const tlsResult = runTlsCompliance();
console.log(tlsResult.pass);

// Benchmark ClientHello fingerprinting over 100 iterations:
const stats = benchmarkTlsHandshake(100);
console.log("p99:", stats.p99, "ms");

// Fingerprint a ClientHello and an HTTP/2 connection (Cat 4):
import { computeJa3, buildAkamaiFingerprint } from "@browsercore/testing";
const ja3 = computeJa3(clientHelloBytes);
const akamai = buildAkamaiFingerprint({
    settings: [{ id: 1, value: 65536 }],
    windowUpdateIncrement: 15663105,
    priorityFrameCount: 0,
    pseudoHeaderOrder: [":method", ":authority", ":scheme", ":path"],
});
```

## Types

| Export | Kind | Purpose |
| --- | --- | --- |
| `compareAgainstGolden()` | function | Compare bytes against a golden capture |
| `loadGolden()` | function | Load a golden capture by id |
| `runTlsCompliance()` | function | TLS RFC 8446 compliance suite |
| `runHttp2Compliance()` | function | HTTP/2 RFC 9113 compliance suite |
| `runHttp1Compliance()` | function | HTTP/1.1 RFC 9110 compliance suite |
| `benchmarkTlsHandshake()` | function | TLS handshake benchmark |
| `benchmarkHttp2Request()` | function | HTTP/2 request benchmark |
| `computeJa3()` | function | JA3 TLS ClientHello fingerprint digest |
| `computeJa4()` | function | JA4 four-part TLS ClientHello fingerprint tag |
| `buildAkamaiFingerprint()` | function | Akamai HTTP/2 fingerprint string from connection params |
| `normalizeRecordingText()` | function | Turn a capture recording into the normalized capture object |
| `normalizeRecording()` | function | Normalize a parsed recording against a validated manifest |
| `parseRecordingJsonl()` | function | Parse + validate a `recording.jsonl` document |
| `parseCaptureManifest()` | function | Validate the manifest fields the normaliser consumes |
| `parseTlsRecords()` | function | Split a recorded byte stream into TLS records |
| `reassembleHandshakeMessages()` | function | Stitch handshake messages across record boundaries, with stream offsets |
| `parseClientHelloStructure()` | function | Offset-annotated ClientHello parse with decoded extension payloads |
| `CaptureNormalizerError` | class | Typed normalisation failure (`code` + optional `byteOffset`) |
| `NormalizedCapture` | interface | The normalized capture object the fixture pipeline consumes |
| `GoldenCapture` | interface | A recorded packet capture |
| `ComparisonResult` | interface | Outcome of a golden comparison |
| `BenchStats` | interface | p50/p95/p99 latency stats |

## Dependency graph

```
@browsercore/testing
  ├─ @browsercore/compression
  ├─ @browsercore/contracts
  ├─ @browsercore/cookies
  ├─ @browsercore/crypto
  ├─ @browsercore/fetch
  ├─ @browsercore/http1
  ├─ @browsercore/http2
  ├─ @browsercore/profiles
  ├─ @browsercore/tls
  └─ @browsercore/transport
```

`@browsercore/testing` sits at the very top: it depends on the ten packages
listed and nothing depends on it.

## Stack versions

The suite runs against the **platform-v2 stack**: a canonical `Clock` and the
optional `Platform` / engine-injection surface defined in
[`@browsercore/contracts`](https://github.com/jverneuer/browsercore-contracts)
and assembled by [`browsersmith`](https://github.com/jverneuer/browsersmith),
the composition root. Runtime capabilities (events, TCP, DNS, crypto,
compression, time) are injected through the `Platform` object rather than
reached from the protocol layers, so every stack under test stays deterministic
and fake-friendly. Platform-v2 is a type/wiring/injection change only:
nothing wire-visible differs, and golden captures plus emission expectations
apply unchanged.

| Package | Version |
| --- | --- |
| `@browsercore/contracts` | 0.2.14 |
| `@browsercore/transport` | 0.2.14 |
| `@browsercore/crypto` | 0.2.9 |
| `@browsercore/tls` | 0.6.5 |
| `@browsercore/http1` | 0.2.14 |
| `@browsercore/http2` | 0.3.1 |
| `@browsercore/profiles` | 0.2.10 |
| `@browsercore/cookies` | 0.2.4 |
| `@browsercore/compression` | 0.2.4 |
| `@browsercore/fetch` | 0.5.3 |

## Contributing

Contributions are welcome: bug reports, reproductions, docs and code alike. Start with [CONTRIBUTING.md](CONTRIBUTING.md); the full guide lives in the [browsersmith repo](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md). First timer? Check the [`good first issue`](https://github.com/jverneuer/browsercore-testing/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label. Security issues: [SECURITY.md](SECURITY.md), never a public issue.

## License

MIT
