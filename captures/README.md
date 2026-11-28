# captures/ — in-repo golden packet storage

Pre-recorded golden captures used by `@browsercore/testing` for serialization and
packet-capture comparison (docs/TEST-SUITE.md, Categories 2, 3, 6, 14).

## Provenance (verified 2026-11-28)

Every `.meta.json` in this tree carries `"source": "curl-impersonate"` (checked:
all 12 of 12 files). The bytes behind them come from curl-impersonate /
curl_cffi runs — **none of the content in this directory was recorded from a
real browser**. What is actually on disk (file count and byte sizes verified):

- `chrome-131/`, `firefox-133/`, `safari-17/` — recorded 2026-08-04 by the
  automated curl_cffi probe of the `tls.peet.ws` oracle (see
  DIVERGENCE_REPORT.md and `_probe/`); TLS ClientHellos 1753 / 1797 / 517
  bytes, HTTP/2 SETTINGS 33 / 33 / 27 bytes.
- `chrome-140/http2/settings.bin` — regenerated in 0.2.9 from the chrome-131
  oracle ground truth; byte-identical to `chrome-131/http2/settings.bin`
  (verified with `cmp`).
- `chrome-140/tls/client_hello.bin` and `firefox-128/tls/client_hello.bin` —
  **synthetic test fixtures, not captures**: 96 bytes each with 2 cipher
  suites, no GREASE, and sequential `client_random` (`00010203…` /
  `80818283…`); they differ only in the masked 32-byte random (verified with
  `cmp -l`). Their `.meta.json` still says `curl-impersonate` — that field is
  uniform boilerplate here, not a per-file attestation. See
  DIVERGENCE_REPORT.md §2.2.
- `test-malformed/`, `test-no-extensions/`, `test-wrong-type/` — synthetic
  malformed inputs (5 / 52 / 9 bytes) driving the golden-comparison failure
  paths; fixtures, not captures.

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

Captures are produced with [curl-impersonate](https://github.com/lwthiker/curl-impersonate),
which impersonates a real browser's TLS + HTTP fingerprints:

```bash
# TLS ClientHello for Chrome 140 against example.com
curl-impersonate --chrome-140 -o captures/chrome-140/tls/client_hello.bin \
  --trace-ascii /dev/null https://example.com

# First HTTP/2 SETTINGS frame (capture the TLS-decrypted frames)
curl-impersonate --chrome-140 ...
```

After regenerating a `.bin`, update its sibling `.meta.json` (especially
`randomizedFields` and `createdAt`), then re-run the golden-comparison tests.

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
these ranges and masks them before comparing — this is the core mechanism
behind Category 14 (packet capture comparison). Fields NOT in this list MUST
match byte-for-byte, or the comparison fails the build.
