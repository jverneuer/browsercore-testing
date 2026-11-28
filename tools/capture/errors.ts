/**
 * Typed errors for the capture harness. Errors are part of the API: callers
 * branch on the machine-readable `code`, never on message text.
 */

/** Every failure mode the capture harness reports. */
export type CaptureErrorCode =
    | "chrome-version-detection-failed"
    | "chrome-spawn-failed"
    | "chrome-binary-not-found"
    | "harness-already-finished";

/** Typed error raised by the capture harness; `code` names the failure. */
export class CaptureError extends Error {
    public readonly code: CaptureErrorCode;

    public constructor(code: CaptureErrorCode, message: string, options?: { cause?: unknown }) {
        super(message, options);
        this.name = "CaptureError";
        this.code = code;
    }
}
