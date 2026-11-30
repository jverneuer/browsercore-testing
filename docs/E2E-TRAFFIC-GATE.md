# E2E traffic gate

The traffic gate drives the `@browsercore/tls` client against a real TLS 1.3 server on loopback and
reads back an encrypted HTTP response. It pins Bug 6, the AES-128-GCM record-decryption path: the
client must decrypt the server's whole flight, handshake and application data, or the read fails.

## Server

`TrafficServer` in `src/e2e/traffic-server.ts` listens on an ephemeral port on 127.0.0.1 with a
self-signed certificate from `generateSelfSignedCert()`. It uses `node:net`'s `createServer` and wraps
each connection in a `node:tls.TLSSocket` in server mode with ALPN `["h2", "http/1.1"]`. After the
handshake it writes one fixed response: a `text/plain` body `TRAFFIC_GATE_OK_BUG6` under
`X-Traffic-Gate: bug6`. `waitForHandshake()` resolves with the negotiated protocol version, cipher
suite and ALPN protocol, and `stop()` closes the listener. The server exposes `host`, `port` and the
DER leaf `certDer`.

## Client

The test calls `connectTls` from `@browsercore/tls` and injects its own dependencies instead of
importing browsersmith: a `TcpClientTransport` implements `Transport` over a real `node:net` socket,
a `NodeEventProvider` implements `EventProvider` over `node:events`; `crypto` is `nodeCryptoProvider`.
One synthetic `TRAFFIC_PROFILE` pins `TLS_AES_128_GCM_SHA256`, GREASE off, and ALPN
`["h2", "http/1.1"]`.

## Cases

Two Bug-6 cases pass `certificateVerification: "none"`: the gate pins record decryption, not chain
verification. `completes handshake and decrypts server response` asserts TLSv1.3, an AES cipher suite,
state `"open"` and a payload containing `TRAFFIC_GATE_OK_BUG6`; `negotiates ALPN and decrypts
response` asserts the ALPN is `http/1.1` or `h2` and the same payload.

Three certificate-default cases pin the tls 0.5.0 default, where an absent `certificateVerification`
verifies. `rejects an absent certificateVerification with no anchors before any I/O` expects
`TlsOptionsError` and zero bytes written; `fails an untrusted leaf with a typed certificate error
under the default` expects `TlsCertificateError` with reason `"self-signed"`; `verifies the server
leaf pinned to the supplied anchor under the default` passes `trustAnchors: [server.certDer]` and
asserts TLSv1.3 plus the body.

## Files and running

The two files are `src/e2e/traffic-server.ts` and `tests/e2e/traffic-gate.test.ts`. Run the gate with
`npm run test:traffic`, which runs `vitest run tests/e2e/traffic-gate.test.ts`.
