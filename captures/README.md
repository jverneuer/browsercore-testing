# captures/: in-repo golden packet storage

Pre-recorded golden captures used by `@browsercore/testing` for serialization and
packet-capture comparison (test categories 2, 3, 6, 14).

## Provenance (verified 2026-12-02)

All 13 `.meta.json` files in this tree carry a truthful per-file `source`
(checked: 7 say `"curl-impersonate"`, 5 say `"synthetic-fixture"`, 1 says
`"real-browser"`). Everything here descends from curl-impersonate / curl_cffi
runs, is a hand-authored fixture, or — for one entry — was recorded from a
real browser. What is actually on disk (file count and byte sizes verified):

- `chrome-158/tls/client_hello.bin`, the **first real-browser capture** in
  this tree: the 1949-byte record-wrapped first flight of headless Google
  Chrome 158.0.8127.91 (`--headless=new`) on macOS arm64, captured
  2026-12-02 against a local TLS recording sink (connection `c10-5f66a1` of
  39). Chrome 110+ randomizes the order of the 17 non-GREASE extensions on
  every connection (all 39 captured orders are distinct), so this file is
  ONE of 39 distinct orders: **byte comparison against a differently-ordered
  ClientHello is not a test** — compare parsed structure or JA4
  (`t13d1517h2_8daaf6152771_cb7bf5808d99`).
- `chrome-131/`, `firefox-133/`, `safari-17/`, recorded 2026-08-04 by the
  automated curl_cffi probe of the `tls.peet.ws` oracle (see
  `_probe/`); TLS ClientHellos 1753 / 1797 / 517
  bytes, HTTP/2 SETTINGS 33 / 33 / 27 bytes.
- `chrome-140/http2/settings.bin`, regenerated in 0.2.9 from the chrome-131
  oracle ground truth; byte-identical to `chrome-131/http2/settings.bin`
  (verified with `cmp`).
- `chrome-140/tls/client_hello.bin` and `firefox-128/tls/client_hello.bin`:
  **synthetic test fixtures, not captures** (`source: "synthetic-fixture"`):
  96 bytes each with 2 cipher suites, no GREASE, and sequential
  `client_random` (`00010203…` / `80818283…`); they differ only in the masked
  32-byte random (verified with `cmp -l`).
- `test-malformed/`, `test-no-extensions/`, `test-wrong-type/`, synthetic
  malformed inputs (5 / 52 / 9 bytes) driving the golden-comparison failure
  paths; fixtures, not captures (`source: "synthetic-fixture"`).

## Layout

```
captures/
  <profile>/                  # e.g. chrome-140, firefox-128
    <protocol>/               # tls | http2 | http1
      <record>.bin            # raw bytes as seen on the wire
      <record>.meta.json      # typed metadata (CaptureMeta)
```

- `<profile>` is a branded `ProfileId` (see `@browsercore/profiles`).
- `<protocol>` is one of `tls`, `http2`, `http1`.
- `<record>` names the message: `client_hello`, `settings`, `headers`,
  `server_hello`, …

The typed manifest lives in `src/captures/manifest.ts` (it must stay under
`src/` to satisfy `rootDir`); it discovers entries from this directory.

## How to regenerate

WIRE captures are produced with
[curl-impersonate](https://github.com/lwthiker/curl-impersonate), which
impersonates a browser's TLS + HTTP fingerprints. This recipe produced the
chrome-131, firefox-133, and safari-17 captures (see Provenance above):

```bash
# TLS ClientHello from an impersonation target against the oracle host
curl-impersonate --chrome-131 -o captures/chrome-131/tls/client_hello.bin \
  --trace-ascii /dev/null https://example.com

# First HTTP/2 SETTINGS frame (capture the TLS-decrypted frames)
curl-impersonate --chrome-131 ...
```

The chrome-158 real-browser capture was made with the package's own real-Chrome
harness (see "Real-Chrome capture harness" in the package README):
`node tools/capture/capture-cli.mjs <chrome-binary> <output-dir>` drives
headless Chrome against a local recording relay (`runCapture` /
`startCaptureHarness` in `tools/capture/run-capture.ts`) and writes a
`recording.jsonl`; the connection's record-wrapped first-flight ClientHello is
then converted from hex to this `.bin` and its masks derived from the parsed
structure. The harness records only — it never runs in CI.

After regenerating a wire-capture `.bin`, update its sibling `.meta.json`
(especially `randomizedFields` and `createdAt`), then re-run the
golden-comparison tests.

Do NOT aim this recipe at `chrome-140/tls/` or `firefox-128/tls/`: those two
ClientHello bins are the synthetic fixtures documented under Provenance:
96-byte, hand-maintained test bytes, not impersonator output. They are
maintained by hand (2 cipher suites, no GREASE, sequential `client_random`)
so the comparison tests have small deterministic stubs; if you must touch one,
edit the bytes deliberately, keep the fixture shape, and update its
`.meta.json` description and `randomizedFields` to match (today: only the
32-byte `client_random` at offset 12 is masked; the fixtures carry no
ephemeral key).

## Randomized fields

Some fields are intentionally randomized by protocol specs and CANNOT be
byte-matched. Each `.meta.json` lists them under `randomizedFields`:

| reason          | what it covers                                           |
| --------------- | -------------------------------------------------------- |
| `random`        | TLS `client_random` (32 bytes)                           |
| `ephemeral_key` | ECDHE key-share public key                               |
| `grease`        | RFC 8701 GREASE values (when randomized)                 |
| `nonce`         | Protocol nonces                                          |

The comparison helper `compareBytesWithIgnore` (in `src/utils.ts`) accepts
these ranges and masks them before comparing. This is the core mechanism
behind Category 14 (packet capture comparison). Fields NOT in this list MUST
match byte-for-byte, or the comparison fails the build.
