/**
 * Recording TCP relay — the byte-transparent tap between the captured client
 * (real Chrome or a fake test client) and the local TLS/HTTP/2 capture
 * server.
 *
 * Accepts plain TCP on 127.0.0.1, opens one upstream TCP connection to the
 * TLS server per client connection, records every chunk with direction,
 * monotonic + wall timestamps, byte length and hex BEFORE forwarding it, and
 * pumps bytes both ways with explicit backpressure (pause the source socket
 * when `write()` buffers, resume on drain).
 *
 * Half-close: both sockets run with `allowHalfOpen`, and a FIN received in
 * one direction is forwarded as an `end()` on that direction only — the
 * other direction keeps flowing until it sees its own FIN. The pair is
 * closed (and the close recorded exactly once) only when both sockets are
 * fully closed; a socket that closes without a graceful FIN (abort, error)
 * tears the whole pair down immediately.
 *
 * Byte transparency is a hard contract: the recording is only useful as a
 * fingerprint fixture if the forwarded bytes are exactly the recorded bytes.
 */

import { createServer, connect as tcpConnect, type Server, type Socket } from "node:net";
import { CAPTURE_BIND_HOST } from "./types.js";
import type { CaptureRecorder } from "./recorder.js";

export interface RecordingRelayOptions {
    /** Port of the local TLS capture server (upstream target). */
    readonly tlsPort: number;
    /** Recorder that receives one `segment` event per forwarded chunk. */
    readonly recorder: CaptureRecorder;
    /** Listen port (default: ephemeral). */
    readonly port?: number;
}

/** One relayed connection's socket pair. */
interface RelayedPair {
    readonly client: Socket;
    readonly upstream: Socket;
    /** The client side sent a FIN (graceful `end` observed). */
    clientEnded: boolean;
    /** The server side sent a FIN (graceful `end` observed). */
    upstreamEnded: boolean;
    closeRecorded: boolean;
}

/**
 * Byte-transparent recording relay on 127.0.0.1.
 */
export class RecordingRelay {
    private readonly server: Server;
    private readonly tlsPort: number;
    private readonly recorder: CaptureRecorder;
    public readonly host: string;
    public readonly port: number;
    private readonly activePairs = new Set<RelayedPair>();
    private connectionCounter = 0;
    private stopped = false;

    private constructor(
        server: Server,
        tlsPort: number,
        recorder: CaptureRecorder,
        host: string,
        port: number,
    ) {
        this.server = server;
        this.tlsPort = tlsPort;
        this.recorder = recorder;
        this.host = host;
        this.port = port;
    }

    /** Start listening on 127.0.0.1 and resolve once the port is bound. */
    public static start(options: RecordingRelayOptions): Promise<RecordingRelay> {
        return new Promise((resolve, reject) => {
            // allowHalfOpen keeps the accepted socket writable after the
            // client's FIN — the server->client direction must keep flowing.
            const server = createServer({ allowHalfOpen: true });
            server.on("error", reject);
            server.listen(options.port ?? 0, CAPTURE_BIND_HOST, () => {
                const address = server.address();
                if (address === null || typeof address === "string") {
                    reject(new Error("recording relay did not bind a TCP port"));
                    return;
                }
                const relay = new RecordingRelay(
                    server,
                    options.tlsPort,
                    options.recorder,
                    address.address,
                    address.port,
                );
                server.on("connection", (clientSocket) => relay.onConnection(clientSocket));
                resolve(relay);
            });
        });
    }

    /** Number of currently open socket pairs. */
    public get activeConnections(): number {
        return this.activePairs.size;
    }

    /** Total connections accepted so far (including closed ones). */
    public get totalConnections(): number {
        return this.connectionCounter;
    }

    private onConnection(clientSocket: Socket): void {
        if (this.stopped) {
            clientSocket.destroy();
            return;
        }
        const connection = ++this.connectionCounter;
        const recorder = this.recorder;
        // allowHalfOpen on the upstream too: the server's FIN must not close
        // the client->server direction automatically.
        const upstream = tcpConnect({ host: CAPTURE_BIND_HOST, port: this.tlsPort, allowHalfOpen: true });
        const pair: RelayedPair = {
            client: clientSocket,
            upstream,
            clientEnded: false,
            upstreamEnded: false,
            closeRecorded: false,
        };

        this.activePairs.add(pair);

        // Pump client -> upstream. Record BEFORE forwarding so the recording
        // is causally ordered with the wire. Pause on buffered writes; the
        // upstream "drain" handler resumes.
        clientSocket.on("data", (chunk: Buffer) => {
            recorder.recordSegment(connection, "C->S", chunk);
            if (!upstream.write(chunk)) clientSocket.pause();
        });
        upstream.on("drain", () => clientSocket.resume());

        // Pump upstream -> client, symmetric.
        upstream.on("data", (chunk: Buffer) => {
            recorder.recordSegment(connection, "S->C", chunk);
            if (!clientSocket.write(chunk)) upstream.pause();
        });
        clientSocket.on("drain", () => upstream.resume());

        // Half-close contract: a FIN in one direction ends only that
        // direction — the peer keeps receiving until its own FIN — and the
        // close is recorded exactly once, only once BOTH sockets are fully
        // closed. A socket that closes without a graceful end (abort, RST,
        // error) tears the whole pair down.
        const recordClosedOnce = (): void => {
            if (pair.closeRecorded) return;
            pair.closeRecorded = true;
            recorder.recordConnectionClosed(connection);
            this.activePairs.delete(pair);
        };
        const destroyBoth = (): void => {
            recordClosedOnce();
            clientSocket.destroy();
            upstream.destroy();
        };

        let clientClosed = false;
        let upstreamClosed = false;

        clientSocket.on("end", () => {
            pair.clientEnded = true;
            upstream.end();
        });
        upstream.on("end", () => {
            pair.upstreamEnded = true;
            clientSocket.end();
        });

        clientSocket.on("close", () => {
            if (!pair.clientEnded) {
                destroyBoth();
                return;
            }
            clientClosed = true;
            if (upstreamClosed) recordClosedOnce();
        });
        upstream.on("close", () => {
            if (!pair.upstreamEnded) {
                destroyBoth();
                return;
            }
            upstreamClosed = true;
            if (clientClosed) recordClosedOnce();
        });
        clientSocket.on("error", destroyBoth);
        upstream.on("error", destroyBoth);
    }

    /**
     * Stop the relay: close the listener and destroy every open pair.
     * Resolves once the listener is closed; teardown events may still flush
     * into the recorder right after (that is fine — they are real events).
     */
    public stop(): Promise<void> {
        this.stopped = true;
        for (const pair of this.activePairs) {
            pair.client.destroy();
            pair.upstream.destroy();
        }
        this.activePairs.clear();
        return new Promise((resolve, reject) => {
            this.server.close((err) => {
                if (err !== undefined) reject(err);
                else resolve();
            });
        });
    }
}
