/**
 * Local TLS 1.3 + HTTP/2 capture server — the termination point behind the
 * recording relay.
 *
 * Serves a fixed JSON body so the captured client completes a full request,
 * and feeds everything the server sees client-side into the recorder:
 * the decoded client SETTINGS frame, the ordered header list of every
 * request, the TLS 1.3 keylog lines, and TLS/H2 errors. Only the loopback
 * interface is ever bound.
 *
 * The RSA-2048 certificate (see ./cert-rsa.ts) is required for real-Chrome
 * interop; the ALPN offer is exactly ["h2", "http/1.1"].
 */

import {
    createSecureServer,
    type Http2SecureServer,
    type Http2Session,
    type Http2Stream,
    type IncomingHttpHeaders,
    type ServerHttp2Stream,
} from "node:http2";
import { CAPTURE_ALPN_PROTOCOLS, CAPTURE_BIND_HOST } from "./types.js";
import type { CaptureRecorder } from "./recorder.js";
import type { SessionIndex } from "./types.js";

/** The fixed JSON body served to every request (completion signal). */
const RESPONSE_BODY = JSON.stringify({ ok: true, service: "browsercore-capture" });

export interface CaptureServerOptions {
    /** PEM private key of the throwaway RSA certificate. */
    readonly keyPem: string;
    /** PEM certificate (SANs must cover the capture hostname). */
    readonly certPem: string;
    /** Recorder receiving server-side decoded events. */
    readonly recorder: CaptureRecorder;
    /** Listen port (default: ephemeral). */
    readonly port?: number;
}

/**
 * TLS 1.3 + HTTP/2 server bound to 127.0.0.1 with full server-side event
 * capture.
 */
export class CaptureServer {
    private readonly server: Http2SecureServer;
    private readonly recorder: CaptureRecorder;
    public readonly host: string;
    public readonly port: number;
    private sessionCounter: SessionIndex = 0;
    private requestCounter = 0;
    private readonly firstRequestWaiters: Array<(session: SessionIndex) => void> = [];
    private stopped = false;

    private constructor(
        server: Http2SecureServer,
        host: string,
        port: number,
        recorder: CaptureRecorder,
    ) {
        this.server = server;
        this.host = host;
        this.port = port;
        this.recorder = recorder;
    }

    /** Start listening on 127.0.0.1 and resolve once the port is bound. */
    public static start(options: CaptureServerOptions): Promise<CaptureServer> {
        return new Promise((resolve, reject) => {
            const server = createSecureServer({
                key: options.keyPem,
                cert: options.certPem,
                // The ALPN offer is part of the capture contract — the
                // fingerprint-relevant behavior depends on it. Node's http2
                // server always offers h2 anyway; the constant pins the
                // declared contract and feeds the manifest.
                ALPNProtocols: [...CAPTURE_ALPN_PROTOCOLS],
                allowHTTP1: false,
            });
            server.on("error", reject);
            server.listen(options.port ?? 0, CAPTURE_BIND_HOST, () => {
                const address = server.address();
                if (address === null || typeof address === "string") {
                    reject(new Error("capture server did not bind a TCP port"));
                    return;
                }
                const capture = new CaptureServer(server, address.address, address.port, options.recorder);
                capture.attach();
                resolve(capture);
            });
        });
    }

    private attach(): void {
        const recorder = this.recorder;

        this.server.on("session", (session: Http2Session) => {
            const sessionIndex = ++this.sessionCounter;
            recorder.countSession();
            this.sessionIndexCache.set(session, sessionIndex);
            const remotePort = session.socket.remotePort ?? null;
            session.on("remoteSettings", (settings) => {
                recorder.recordRemoteSettings(sessionIndex, remotePort, settings);
            });
        });

        this.server.on("stream", (stream: ServerHttp2Stream, headers: IncomingHttpHeaders) => {
            const sessionIndex = this.sessionOf(stream) ?? this.sessionCounter;
            const remotePort = stream.session?.socket.remotePort ?? null;
            recorder.recordHeaders(sessionIndex, remotePort, headers);
            this.requestCounter += 1;
            if (this.requestCounter === 1) {
                const waiters = this.firstRequestWaiters.splice(0);
                for (const waiter of waiters) waiter(sessionIndex);
            }
            stream.respond({
                ":status": 200,
                "content-type": "application/json",
            });
            stream.end(RESPONSE_BODY);
        });

        // TLS 1.3 keylog lines (server-side secret derivation).
        this.server.on("keylog", (line: Buffer) => {
            recorder.recordKeylogLine(this.sessionCounter, line.toString());
        });

        // TLS/H2 failures — Node forwards session errors here; recorded, and
        // never crash the capture.
        this.server.on("tlsClientError", (err: Error) => {
            recorder.recordServerError("tlsClientError", String(err?.message ?? err));
        });
        this.server.on("sessionError", (err: Error) => {
            recorder.recordServerError("sessionError", String(err?.message ?? err));
        });
    }

    private readonly sessionIndexCache = new WeakMap<Http2Session, SessionIndex>();

    private sessionOf(stream: Http2Stream): SessionIndex | null {
        // Session arrival order is the only identity the server has; map the
        // stream's session back to its arrival index.
        const streamSession = stream.session;
        if (streamSession === undefined) return null;
        return this.sessionIndexCache.get(streamSession) ?? null;
    }

    /** Number of completed HTTP/2 requests observed. */
    public get requestCount(): number {
        return this.requestCounter;
    }

    /** Resolves when the first request arrives; rejects after `timeoutMs`. */
    public waitForFirstRequest(timeoutMs: number): Promise<void> {
        if (this.requestCounter >= 1) return Promise.resolve();
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                const index = this.firstRequestWaiters.indexOf(wake);
                if (index >= 0) this.firstRequestWaiters.splice(index, 1);
                reject(new Error(`capture server saw no request within ${timeoutMs}ms`));
            }, timeoutMs);
            // A lost race must not keep the process alive: the run's hard
            // deadline is enforced by the harness's own timer.
            timer.unref();
            const wake = (): void => {
                clearTimeout(timer);
                resolve();
            };
            this.firstRequestWaiters.push(wake);
        });
    }

    /** Stop the server; resolves once the listener is closed. */
    public stop(): Promise<void> {
        this.stopped = true;
        return new Promise((resolve, reject) => {
            this.server.close((err) => {
                if (err !== undefined) reject(err);
                else resolve();
            });
        });
    }

    /** Whether stop() was called (guards double-stop in cleanup paths). */
    public get isStopped(): boolean {
        return this.stopped;
    }
}
