/**
 * Recording relay unit tests — CI-safe, no Chrome, raw node:net clients only.
 *
 * Contract under test: byte transparency (forwarded bytes == recorded bytes
 * == received bytes, both directions, order preserved), per-connection
 * recording separation, close/abort handling (client abort, server close,
 * TLS close), half-close propagation (a FIN in one direction ends only that
 * direction) and backpressure (a slow reader must not lose or corrupt data).
 */

import { describe, expect, it } from "vitest";
import { connect as tcpConnect, createServer as createTcpServer, type Server, type Socket } from "node:net";
import { createHash } from "node:crypto";
import { CaptureRecorder } from "../../tools/capture/recorder.js";
import { RecordingRelay } from "../../tools/capture/recording-relay.js";
import type { RecordingEvent, SegmentEvent } from "../../tools/capture/types.js";

/** Minimal deterministic TCP sink: records what it receives, can push back. */
interface TcpSink {
    readonly port: number;
    readonly receivedByConnection: Buffer[][];
    /** Whether each accepted connection saw a FIN from its peer. */
    readonly endedByConnection: boolean[];
    sendToLastConnection(bytes: Uint8Array): void;
    closeLastConnection(): void;
    /** Pause/resume reading on every accepted socket (backpressure control). */
    pauseReading(): void;
    resumeReading(): void;
    stop(): Promise<void>;
}

function startSink(options: { paused?: boolean; allowHalfOpen?: boolean } = {}): Promise<TcpSink> {
    const receivedByConnection: Buffer[][] = [];
    const endedByConnection: boolean[] = [];
    const sockets: Socket[] = [];
    const server: Server = createTcpServer({ allowHalfOpen: options.allowHalfOpen === true }, (socket) => {
        const index = receivedByConnection.length;
        receivedByConnection.push([]);
        endedByConnection.push(false);
        sockets.push(socket);
        if (options.paused === true) socket.pause();
        socket.on("data", (chunk: Buffer) => {
            receivedByConnection[index]!.push(Buffer.from(chunk));
        });
        socket.on("end", () => {
            endedByConnection[index] = true;
        });
    });
    return new Promise((resolve, reject) => {
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
            const address = server.address();
            if (address === null || typeof address === "string") {
                reject(new Error("sink did not bind"));
                return;
            }
            resolve({
                port: address.port,
                receivedByConnection,
                endedByConnection,
                sendToLastConnection: (bytes) => sockets[sockets.length - 1]!.write(bytes),
                closeLastConnection: () => sockets[sockets.length - 1]!.end(),
                pauseReading: () => {
                    for (const socket of sockets) socket.pause();
                },
                resumeReading: () => {
                    for (const socket of sockets) socket.resume();
                },
                stop: () =>
                    new Promise((res, rej) => {
                        for (const socket of sockets) socket.destroy();
                        server.close((err) => (err !== undefined ? rej(err) : res()));
                    }),
            });
        });
    });
}

function freshRecorder(): CaptureRecorder {
    return new CaptureRecorder({
        hostname: "capture.test",
        serverCertificate: {
            keyAlgorithm: "rsa",
            keyBits: 2048,
            subjectCn: "capture.test",
            sanDns: ["capture.test"],
            sanIps: ["127.0.0.1"],
            notBeforeIso: new Date().toISOString(),
            notAfterIso: new Date().toISOString(),
            serialNumberHex: "00",
            fingerprintSha256Hex: "00",
        },
    });
}

function segmentsOf(events: readonly RecordingEvent[], dir: "C->S" | "S->C", connection?: number): SegmentEvent[] {
    return events.filter(
        (event): event is SegmentEvent =>
            event.type === "segment" && event.dir === dir && (connection === undefined || event.connection === connection),
    );
}

function concatSegments(segments: readonly SegmentEvent[]): Buffer {
    const parts = segments.map((segment) => Buffer.from(segment.hex, "hex"));
    return Buffer.concat(parts);
}

/** Await until the predicate holds, polling on the event loop. */
async function waitFor(predicate: () => boolean, timeoutMs = 15_000, stepMs = 5): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
        if (Date.now() > deadline) throw new Error("waitFor: condition not met in time");
        await new Promise((resolve) => setTimeout(resolve, stepMs));
    }
}

/** Yield a few full event-loop turns (I/O polls included) — an ordering aid, not a wait. */
async function settle(turns = 10): Promise<void> {
    for (let i = 0; i < turns; i += 1) {
        await new Promise((resolve) => setImmediate(resolve));
        await new Promise((resolve) => setTimeout(resolve, 0));
    }
}

/** Write a whole buffer and wait until it is handed to the OS. */
function writeAll(socket: Socket, bytes: Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
        socket.write(bytes, (err) => (err ? reject(err) : resolve()));
    });
}

/** Open a raw TCP connection to the relay and wait for it to be established. */
function connectRaw(port: number, options: { allowHalfOpen?: boolean } = {}): Promise<Socket> {
    return new Promise((resolve, reject) => {
        const socket = tcpConnect({ host: "127.0.0.1", port, allowHalfOpen: options.allowHalfOpen === true });
        socket.on("connect", () => resolve(socket));
        socket.on("error", reject);
    });
}

/** Drain a socket into a buffer until `endBytes` of close or count reached. */
function drain(socket: Socket, expectedBytes: number): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        socket.on("data", (chunk: Buffer) => {
            chunks.push(chunk);
            const total = chunks.reduce((sum, c) => sum + c.length, 0);
            if (total >= expectedBytes) resolve(Buffer.concat(chunks));
        });
        socket.on("error", reject);
        socket.on("close", () => resolve(Buffer.concat(chunks)));
    });
}

describe("RecordingRelay", () => {
    it("forwards client bytes to the server byte-exactly and in order", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const payload = Buffer.concat([
                Buffer.from("CONNECT-HELLO-"),
                Buffer.alloc(2048, 0xab),
                Buffer.alloc(96, 0xcd),
            ]);
            const sinkGot = new Promise<void>((resolve) => {
                const poll = setInterval(() => {
                    const total = (sink.receivedByConnection[0] ?? []).reduce((s, c) => s + c.length, 0);
                    if (total >= payload.length) {
                        clearInterval(poll);
                        resolve();
                    }
                }, 5);
            });
            // Three awaited writes: boundaries are preserved one-by-one.
            await writeAll(client, payload.subarray(0, 100));
            await writeAll(client, payload.subarray(100, 1100));
            await writeAll(client, payload.subarray(1100));
            await sinkGot;
            client.destroy();

            const received0 = Buffer.concat(sink.receivedByConnection[0] ?? []);
            expect(received0.equals(payload)).toBe(true);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "C->S")).equals(payload)).toBe(true);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("forwards server bytes back to the client byte-exactly and in order", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const response = Buffer.concat([Buffer.alloc(4096, 0x11), Buffer.from("SERVER-FLIGHT-END")]);
            const drained = drain(client, response.length);
            // The sink's accepted socket IS the relay's upstream: wait for
            // the acceptance instead of guessing a delay, then push twice.
            await waitFor(() => sink.receivedByConnection.length >= 1);
            sink.sendToLastConnection(response.subarray(0, 2048));
            sink.sendToLastConnection(response.subarray(2048));
            const received = await drained;

            expect(received.equals(response)).toBe(true);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "S->C")).equals(response)).toBe(true);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("records direction labels, order, chunk lengths and hex per segment", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const chunkA = Buffer.alloc(64, 0x5a);
            const chunkB = Buffer.from("SECOND-CHUNK");
            const recordedTotal = (): number =>
                segmentsOf(recorder.recordedEvents, "C->S").reduce((sum, s) => sum + s.len, 0);
            // Round-trip synchronization: wait until the relay has recorded
            // each write before sending the next, so TCP coalescing cannot
            // merge the two — boundaries are deterministic here.
            await writeAll(client, chunkA);
            await waitFor(() => recordedTotal() >= chunkA.length);
            await writeAll(client, chunkB);
            await waitFor(() => recordedTotal() >= chunkA.length + chunkB.length);
            client.destroy();

            const upstream = segmentsOf(recorder.recordedEvents, "C->S");
            expect(upstream.length).toBeGreaterThanOrEqual(2);
            expect(Buffer.from(upstream[0]!.hex, "hex").equals(chunkA)).toBe(true);
            expect(concatSegments(upstream).equals(Buffer.concat([chunkA, chunkB]))).toBe(true);
            for (const [index, segment] of upstream.entries()) {
                expect(segment.dir).toBe("C->S");
                expect(segment.connection).toBe(1);
                expect(segment.len).toBe(segment.hex.length / 2);
                expect(segment.tMs).toBeGreaterThanOrEqual(0);
                expect(segment.wallMs).toBeGreaterThan(0);
                if (index > 0) {
                    expect(segment.tMs).toBeGreaterThanOrEqual(upstream[index - 1]!.tMs);
                }
            }
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("keeps per-connection recordings separate across many sequential connections", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        const openedClients: Socket[] = [];
        try {
            const connectionCount = 8;
            for (let i = 0; i < connectionCount; i += 1) {
                const client = await connectRaw(relay.port);
                openedClients.push(client);
                const payload = Buffer.from(`conn-${i}-payload-`.repeat(4));
                const sinkHasConnection = waitFor(() => sink.receivedByConnection.length >= i + 1);
                const sinkGot = waitFor(() => {
                    const total = (sink.receivedByConnection[i] ?? []).reduce((s, c) => s + c.length, 0);
                    return total >= payload.length;
                });
                await sinkHasConnection;
                await writeAll(client, payload);
                await sinkGot;
            }
            for (const client of openedClients) client.destroy();

            expect(relay.totalConnections).toBe(connectionCount);
            for (let i = 0; i < connectionCount; i += 1) {
                const connection = i + 1;
                const upstream = segmentsOf(recorder.recordedEvents, "C->S", connection);
                const recorded = concatSegments(upstream);
                expect(recorded.toString()).toContain(`conn-${i}-payload-`);
                // No other connection's payload leaked into this one.
                for (let j = 0; j < connectionCount; j += 1) {
                    if (j === i) continue;
                    expect(recorded.includes(Buffer.from(`conn-${j}-payload-`))).toBe(false);
                }
            }
        } finally {
            for (const client of openedClients) client.destroy();
            await relay.stop();
            await sink.stop();
        }
    });

    it("survives a client abort and records exactly one close per connection", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const aborter = await connectRaw(relay.port);
            const payload = Buffer.from("ABORTED-MID-FLIGHT");
            const sinkGot = waitFor(() => (sink.receivedByConnection[0] ?? []).length > 0);
            await writeAll(aborter, payload);
            await sinkGot;
            aborter.destroy(); // abrupt RST-style abort, no FIN handshake

            await waitFor(() => relay.totalConnections === 1 && relay.activeConnections === 0);
            await waitFor(() => recorder.recordedEvents.some((e) => e.type === "connectionClosed"));
            const closes = recorder.recordedEvents.filter((e) => e.type === "connectionClosed");
            expect(closes.length).toBe(1);

            // The relay must remain fully usable after the abort.
            const survivor = await connectRaw(relay.port);
            const survivorPayload = Buffer.from("AFTER-ABORT-OK");
            const sinkSecondConn = waitFor(() => sink.receivedByConnection.length >= 2);
            const sinkGotSecond = waitFor(
                () => (sink.receivedByConnection[1] ?? []).reduce((s, c) => s + c.length, 0) >= survivorPayload.length,
            );
            await sinkSecondConn;
            await writeAll(survivor, survivorPayload);
            await sinkGotSecond;
            survivor.destroy();
            expect(
                Buffer.concat(sink.receivedByConnection[1] ?? []).equals(survivorPayload),
            ).toBe(true);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("propagates a server-side close to the client without losing recorded bytes", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const serverFlight = Buffer.from("SERVER-CLOSES-AFTER-THIS");
            const drained = drain(client, serverFlight.length);
            // The sink's accepted socket IS the relay's upstream: wait for
            // the acceptance instead of guessing a delay.
            await waitFor(() => sink.receivedByConnection.length >= 1);
            sink.sendToLastConnection(serverFlight);
            sink.closeLastConnection(); // FIN (like a TLS close_notify + close)
            const received = await drained;
            expect(received.equals(serverFlight)).toBe(true);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "S->C")).equals(serverFlight)).toBe(true);

            await waitFor(() => relay.activeConnections === 0);
            expect(recorder.recordedEvents.some((e) => e.type === "connectionClosed")).toBe(true);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("client half-close ends only the client direction; the server keeps writing", async () => {
        // The sink must run half-open too: with Node's default behavior a
        // server socket auto-ends its writable side upon FIN, which would
        // hide exactly the behavior under test (writing after the client's
        // FIN — the reviewer's truncation probe).
        const sink = await startSink({ allowHalfOpen: true });
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const request = Buffer.from("CLIENT-FULL-REQUEST");
            await writeAll(client, request);
            await waitFor(() => (sink.receivedByConnection[0] ?? []).reduce((s, c) => s + c.length, 0) >= request.length);

            // Client half-closes: FIN forwards to the server, but the pair
            // stays open — no connectionClosed may be recorded yet.
            const sinkSawFin = waitFor(() => sink.endedByConnection[0] === true);
            client.end();
            await sinkSawFin;
            expect(relay.activeConnections).toBe(1);
            expect(recorder.recordedEvents.some((e) => e.type === "connectionClosed")).toBe(false);

            // The server writes AFTER the client's FIN: every byte must be
            // recorded and forwarded byte-exactly (half-close truncation).
            const response = Buffer.concat([Buffer.alloc(32 * 1024, 0x5c), Buffer.from("AFTER-FIN-FLIGHT")]);
            const drained = drain(client, response.length);
            sink.sendToLastConnection(response);
            const received = await drained;
            expect(received.equals(response)).toBe(true);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "S->C")).equals(response)).toBe(true);

            // Still open: only the client direction has finished.
            expect(relay.activeConnections).toBe(1);

            // The connection closes only once both sides finished: the
            // server FIN completes the pair, recorded exactly once.
            sink.closeLastConnection();
            await waitFor(() => relay.activeConnections === 0);
            expect(recorder.recordedEvents.filter((e) => e.type === "connectionClosed")).toHaveLength(1);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "C->S")).equals(request)).toBe(true);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("server half-close ends only the server direction; the client keeps writing", async () => {
        const sink = await startSink({ allowHalfOpen: true });
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            // The raw client must run half-open as well: a default socket
            // auto-closes on FIN and could not send after the server's FIN.
            const client = await connectRaw(relay.port, { allowHalfOpen: true });
            const serverFlight = Buffer.from("SERVER-HALF-CLOSES-HERE");
            const drained = drain(client, serverFlight.length);
            // Wait for the relay's upstream to be accepted by the sink so
            // the sink socket exists before writing.
            await waitFor(() => sink.receivedByConnection.length >= 1);
            sink.sendToLastConnection(serverFlight);
            sink.closeLastConnection(); // server FIN (readable side stays open)
            const received = await drained;
            expect(received.equals(serverFlight)).toBe(true);
            expect(recorder.recordedEvents.some((e) => e.type === "connectionClosed")).toBe(false);

            // The client writes AFTER the server's FIN: byte-exact delivery.
            const lateRequest = Buffer.concat([Buffer.from("CLIENT-AFTER-SERVER-FIN-"), Buffer.alloc(16 * 1024, 0x3d)]);
            await writeAll(client, lateRequest);
            await waitFor(() => (sink.receivedByConnection[0] ?? []).reduce((s, c) => s + c.length, 0) >= lateRequest.length);
            expect(Buffer.concat(sink.receivedByConnection[0] ?? []).equals(lateRequest)).toBe(true);
            expect(concatSegments(segmentsOf(recorder.recordedEvents, "C->S")).equals(lateRequest)).toBe(true);
            expect(relay.activeConnections).toBe(1);

            // The client FIN completes the pair: closed and recorded once.
            const sinkSawFin = waitFor(() => sink.endedByConnection[0] === true);
            client.end();
            await sinkSawFin;
            await waitFor(() => relay.activeConnections === 0);
            expect(recorder.recordedEvents.filter((e) => e.type === "connectionClosed")).toHaveLength(1);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });

    it("delivers every byte under backpressure when the client reads slowly", async () => {
        const sink = await startSink();
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const chunk = Buffer.alloc(64 * 1024, 0x77);
            const recordedTotal = (): number =>
                segmentsOf(recorder.recordedEvents, "S->C").reduce((sum, s) => sum + s.len, 0);

            // Collect what the client receives; the expected byte total is
            // only known once the stalled phase is over (see `expectedBytes`).
            const receivedChunks: Buffer[] = [];
            let receivedTotal = 0;
            let expectedBytes = Number.POSITIVE_INFINITY;
            const fullyDrained = new Promise<void>((resolve) => {
                client.on("data", (received: Buffer) => {
                    receivedChunks.push(received);
                    receivedTotal += received.length;
                    if (receivedTotal >= expectedBytes) resolve();
                });
            });
            client.pause();

            // The sink's accepted socket IS the relay's upstream: wait for
            // the acceptance before any sink-side push.
            await waitFor(() => sink.receivedByConnection.length >= 1);

            // Push paced chunks until the recording freezes. An eagerly
            // reading relay records every offered chunk within a couple of
            // event turns — until the paused client's backpressure makes its
            // write() return false and it pauses the upstream. Two
            // consecutive unchanged snapshots (after the first recorded
            // chunk) are the deterministic pause signal; they are sound
            // because a paused relay stays frozen, and a relay without flow
            // control never freezes and hits the bounded cap instead. No
            // wall-clock quantity is asserted anywhere.
            let pushedChunks = 0;
            let previousRecorded = 0;
            let frozenChecks = 0;
            for (let i = 0; i < 1000 && frozenChecks < 2; i += 1) {
                sink.sendToLastConnection(chunk);
                pushedChunks += 1;
                await settle(2);
                const recorded = recordedTotal();
                if (recorded > previousRecorded) frozenChecks = 0;
                else if (previousRecorded > 0) frozenChecks += 1;
                previousRecorded = recorded;
            }
            if (frozenChecks < 2) {
                throw new Error("relay never applied backpressure toward the paused client");
            }
            const stalled = previousRecorded;
            expect(stalled).toBeGreaterThan(0);

            // While the upstream is paused nothing more may be recorded, no
            // matter how much more the sink offers. A relay without flow
            // control keeps recording here and fails the frozen-total check.
            for (let i = 0; i < 8; i += 1) {
                sink.sendToLastConnection(chunk);
                pushedChunks += 1;
                await settle(2);
            }
            expect(recordedTotal()).toBe(stalled);

            // Resume: every pushed byte arrives byte-exactly and in order,
            // and the recording covers exactly those bytes (records precede
            // forwards, so full delivery proves a full recording).
            expectedBytes = pushedChunks * chunk.length;
            client.resume();
            await fullyDrained;
            const received = Buffer.concat(receivedChunks);
            expect(received.length).toBe(expectedBytes);
            const expectedDigest = createHash("sha256")
                .update(Buffer.concat(Array.from({ length: pushedChunks }, () => chunk)))
                .digest("hex");
            expect(createHash("sha256").update(received).digest("hex")).toBe(expectedDigest);
            expect(createHash("sha256").update(concatSegments(segmentsOf(recorder.recordedEvents, "S->C"))).digest("hex")).toBe(
                expectedDigest,
            );
        } finally {
            await relay.stop();
            await sink.stop();
        }
    }, 30_000);

    it("delivers every byte under C->S backpressure when the sink reads slowly", async () => {
        const sink = await startSink({ paused: true });
        const recorder = freshRecorder();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder });
        try {
            const client = await connectRaw(relay.port);
            const chunk = Buffer.alloc(64 * 1024, 0x33);
            const recordedTotal = (): number =>
                segmentsOf(recorder.recordedEvents, "C->S").reduce((sum, s) => sum + s.len, 0);
            const sinkReceived = (): number =>
                (sink.receivedByConnection[0] ?? []).reduce((sum, c) => sum + c.length, 0);

            // The sink's accepted socket IS the relay's upstream: wait for
            // the acceptance before pushing into the relay.
            await waitFor(() => sink.receivedByConnection.length >= 1);

            // Sink paused from the start: the relay's write() into its
            // upstream must buffer past the high-water mark and pause the
            // client socket. Push paced chunks until the recording freezes
            // — an eagerly reading relay records every offered chunk within
            // a couple of event turns, so two consecutive unchanged
            // snapshots (after the first recorded chunk) mean the relay has
            // stopped reading, i.e. it applied backpressure. Sound because
            // a paused relay stays frozen, and a relay without flow control
            // never freezes and hits the bounded cap instead. No
            // wall-clock quantity is asserted anywhere.
            let pushedChunks = 0;
            let previousRecorded = 0;
            let frozenChecks = 0;
            for (let i = 0; i < 1000 && frozenChecks < 2; i += 1) {
                client.write(chunk);
                pushedChunks += 1;
                await settle(2);
                const recorded = recordedTotal();
                if (recorded > previousRecorded) frozenChecks = 0;
                else if (previousRecorded > 0) frozenChecks += 1;
                previousRecorded = recorded;
            }
            if (frozenChecks < 2) {
                throw new Error("relay never applied backpressure toward the paused sink");
            }
            const stalled = previousRecorded;
            expect(stalled).toBeGreaterThan(0);

            // While the relay is not reading, nothing more may be recorded:
            // additional pushes stay in the client socket's queues. A relay
            // without flow control keeps reading and recording here and
            // fails the frozen-total check.
            for (let i = 0; i < 8; i += 1) {
                client.write(chunk);
                pushedChunks += 1;
                await settle(2);
            }
            expect(recordedTotal()).toBe(stalled);

            // Resume the sink: the relay's upstream drains, the client
            // socket resumes, and every pushed byte arrives byte-exactly
            // and in order — recording equals delivery.
            sink.resumeReading();
            await waitFor(() => sinkReceived() >= pushedChunks * chunk.length, 20_000);
            const received = Buffer.concat(sink.receivedByConnection[0] ?? []);
            expect(received.length).toBe(pushedChunks * chunk.length);
            const expectedDigest = createHash("sha256")
                .update(Buffer.concat(Array.from({ length: pushedChunks }, () => chunk)))
                .digest("hex");
            expect(createHash("sha256").update(received).digest("hex")).toBe(expectedDigest);
            expect(createHash("sha256").update(concatSegments(segmentsOf(recorder.recordedEvents, "C->S"))).digest("hex")).toBe(
                expectedDigest,
            );
        } finally {
            await relay.stop();
            await sink.stop();
        }
    }, 30_000);

    it("binds the loopback interface only and starts on an ephemeral port", async () => {
        const sink = await startSink();
        const relay = await RecordingRelay.start({ tlsPort: sink.port, recorder: freshRecorder() });
        try {
            expect(relay.host).toBe("127.0.0.1");
            expect(relay.port).toBeGreaterThan(0);
            expect(relay.port).toBeLessThan(65536);
        } finally {
            await relay.stop();
            await sink.stop();
        }
    });
});
