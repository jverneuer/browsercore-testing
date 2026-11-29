/**
 * Capture server tests — ALPN contract, fixed-body service, and the
 * server-side decoded event capture (SETTINGS, header order, TLS keylog).
 *
 * All traffic is a Node TLS/HTTP/2 client against 127.0.0.1 — no Chrome.
 */

import { describe, expect, it } from "vitest";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { connect as http2Connect } from "node:http2";
import { generateRsaSelfSignedCert } from "../../tools/capture/cert-rsa.js";
import { CaptureRecorder } from "../../tools/capture/recorder.js";
import { CaptureServer } from "../../tools/capture/capture-server.js";
import { CAPTURE_ALPN_PROTOCOLS, CAPTURE_HOSTNAME } from "../../tools/capture/types.js";
import type { H2HeadersEvent, H2RemoteSettingsEvent, KeylogLineEvent, RecordingEvent, ServerCertificateDetails } from "../../tools/capture/types.js";

function recorderWithCert(details: ServerCertificateDetails): CaptureRecorder {
    return new CaptureRecorder({ hostname: CAPTURE_HOSTNAME, serverCertificate: details });
}

function eventsOf(recorder: CaptureRecorder): readonly RecordingEvent[] {
    return recorder.recordedEvents;
}

/** One structured HTTP/2 request/response round trip over a new session. */
async function h2RoundTrip(
    port: number,
    headers: Record<string, string>,
): Promise<{ status: number; body: string }> {
    return new Promise((resolve, reject) => {
        const session = http2Connect(`https://${CAPTURE_HOSTNAME}:${port}`, {
            // The authority stays capture.test (what a browser would send);
            // the socket connects to the loopback IP directly — a plain Node
            // client has no Chrome host-resolver MAP rule.
            host: "127.0.0.1",
            port,
            // The cert is throwaway and self-signed by design.
            rejectUnauthorized: false,
        });
        session.on("error", reject);
        const stream = session.request({ ":method": "GET", ":path": "/", ...headers });
        const parts: Buffer[] = [];
        stream.on("response", (responseHeaders) => {
            expect(responseHeaders[":status"]).toBe(200);
        });
        stream.on("data", (chunk: Buffer) => parts.push(chunk));
        stream.on("end", () => {
            session.close();
            resolve({ status: 200, body: Buffer.concat(parts).toString() });
        });
        stream.on("error", reject);
    });
}

describe("CaptureServer", () => {
    it("negotiates h2 via ALPN on the loopback interface only", async () => {
        const cert = generateRsaSelfSignedCert();
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder: recorderWithCert(cert.details),
        });
        try {
            expect(server.host).toBe("127.0.0.1");
            const socket: TLSSocket = await new Promise((resolve, reject) => {
                const tls = tlsConnect({
                    host: "127.0.0.1",
                    port: server.port,
                    servername: CAPTURE_HOSTNAME,
                    rejectUnauthorized: false,
                    ALPNProtocols: ["h2", "http/1.1"],
                });
                tls.on("secureConnect", () => resolve(tls));
                tls.on("error", reject);
            });
            expect(socket.alpnProtocol).toBe("h2");
            socket.destroy();
        } finally {
            await server.stop();
        }
    });

    it("declares and enforces the h2-only capture ALPN contract", async () => {
        // The declared contract feeds the manifest; Node's http2 server
        // always offers h2, so the wire assertions below pin the behavior.
        expect([...CAPTURE_ALPN_PROTOCOLS]).toEqual(["h2", "http/1.1"]);
        const cert = generateRsaSelfSignedCert();
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder: recorderWithCert(cert.details),
        });
        try {
            const http1OnlyOutcome = await new Promise<string>((resolve) => {
                const socket = tlsConnect({
                    host: "127.0.0.1",
                    port: server.port,
                    servername: CAPTURE_HOSTNAME,
                    rejectUnauthorized: false,
                    ALPNProtocols: ["http/1.1"],
                });
                socket.on("secureConnect", () => {
                    const alpn = typeof socket.alpnProtocol === "string" ? socket.alpnProtocol : "no-alpn";
                    resolve(alpn === "" ? "no-alpn" : alpn);
                    socket.destroy();
                });
                socket.on("error", (err: NodeJS.ErrnoException) => resolve(`refused:${err.code ?? "unknown"}`));
            });
            // allowHTTP1:false — an http/1.1-only client must NOT complete.
            expect(http1OnlyOutcome).toMatch(/^refused:/);
        } finally {
            await server.stop();
        }
    });

    it("serves the fixed JSON body so a client completes a full request", async () => {
        const cert = generateRsaSelfSignedCert();
        const recorder = recorderWithCert(cert.details);
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder,
        });
        try {
            const result = await h2RoundTrip(server.port, { "x-probe": "body-contract" });
            expect(result.status).toBe(200);
            expect(JSON.parse(result.body)).toEqual({ ok: true, service: "browsercore-capture" });
            expect(server.requestCount).toBe(1);
        } finally {
            await server.stop();
        }
    });

    it("records the request headers in wire order server-side", async () => {
        const cert = generateRsaSelfSignedCert();
        const recorder = recorderWithCert(cert.details);
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder,
        });
        try {
            await h2RoundTrip(server.port, { "x-probe": "order-check", "user-agent": "node-test" });
            const headerEvents = eventsOf(recorder).filter((event): event is H2HeadersEvent => event.type === "h2Headers");
            expect(headerEvents.length).toBe(1);
            const headers = headerEvents[0]!;
            // Pseudo-headers first; the probe headers follow in send order.
            expect(headers.order[0]).toBe(":method");
            expect(headers.order[1]).toBe(":path");
            expect(headers.order.indexOf("x-probe")).toBeLessThan(headers.order.indexOf("user-agent"));
            expect(headers.kv["x-probe"]).toBe("order-check");
            expect(headers.kv["user-agent"]).toBe("node-test");
        } finally {
            await server.stop();
        }
    });

    it("records the client's H2 SETTINGS and TLS keylog lines", async () => {
        const cert = generateRsaSelfSignedCert();
        const recorder = recorderWithCert(cert.details);
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder,
        });
        try {
            await h2RoundTrip(server.port, { "x-probe": "settings-check" });
            const settingsEvents = eventsOf(recorder).filter(
                (event): event is H2RemoteSettingsEvent => event.type === "h2RemoteSettings",
            );
            expect(settingsEvents.length).toBe(1);
            const settings = settingsEvents[0]!;
            // Node's client SETTINGS, deterministic for this Node build:
            // initialWindowSize 65535 and ENABLE_PUSH 0 (recorded as number).
            const initialWindow = settings.settings.find(([id]) => id === "initialWindowSize");
            expect(initialWindow?.[1]).toBe(65535);
            const enablePush = settings.settings.find(([id]) => id === "enablePush");
            expect(enablePush?.[1]).toBe(1); // Node client sends ENABLE_PUSH=1; Chrome sends 0
            expect(settings.remotePort).not.toBeNull();

            const keylogEvents = eventsOf(recorder).filter(
                (event): event is KeylogLineEvent => event.type === "keylogLine",
            );
            expect(keylogEvents.length).toBeGreaterThan(0);
            expect(keylogEvents.some((event) => event.line.startsWith("CLIENT_HANDSHAKE_TRAFFIC_SECRET"))).toBe(true);
        } finally {
            await server.stop();
        }
    });

    it("resolves waitForFirstRequest when a request arrives and rejects on timeout", async () => {
        const cert = generateRsaSelfSignedCert();
        const recorder = recorderWithCert(cert.details);
        const server = await CaptureServer.start({
            keyPem: cert.keyPem,
            certPem: cert.certPem,
            recorder,
        });
        try {
            await expect(server.waitForFirstRequest(200)).rejects.toThrow(/no request within/);
            await h2RoundTrip(server.port, {});
            await expect(server.waitForFirstRequest(5000)).resolves.toBeUndefined();
        } finally {
            await server.stop();
        }
    });
});
