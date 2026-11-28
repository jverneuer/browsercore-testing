import { describe, expect, it } from "vitest";
import {
    compareBytes,
    bytesToHex,
    TestingError,
    UnsupportedSignatureSchemeError,
} from "../src/index.js";

describe("bytesToHex", () => {
    it("formats bytes as lowercase hex with no separators", () => {
        expect(bytesToHex(new Uint8Array([0, 1, 255]))).toBe("0001ff");
    });

    it("returns an empty string for an empty buffer", () => {
        expect(bytesToHex(new Uint8Array([]))).toBe("");
    });
});

describe("compareBytes", () => {
    it("reports matching for equal bytes", () => {
        const a = new Uint8Array([1, 2, 3]);
        const b = new Uint8Array([1, 2, 3]);
        const result = compareBytes(a, b);
        expect(result.matches).toBe(true);
        expect(result.divergenceByteIndex).toBeUndefined();
        expect(result.message).toBe("equal");
    });

    it("reports the first divergence index for unequal bytes", () => {
        const a = new Uint8Array([1, 2, 3, 4]);
        const b = new Uint8Array([1, 2, 9, 4]);
        const result = compareBytes(a, b);
        expect(result.matches).toBe(false);
        expect(result.divergenceByteIndex).toBe(2);
    });

    it("reports divergence at the prefix when lengths differ", () => {
        const a = new Uint8Array([1, 2, 3]);
        const b = new Uint8Array([1, 2]);
        const result = compareBytes(a, b);
        expect(result.matches).toBe(false);
        expect(result.divergenceByteIndex).toBe(2);
    });
});

describe("UnsupportedSignatureSchemeError — barrel export", () => {
    it("exports the typed error from the package root with its scheme field", () => {
        // Consumers catch the error thrown by verifySignature for a scheme
        // outside the recipe table; the barrel must re-export it alongside
        // the other testing errors.
        const error = new UnsupportedSignatureSchemeError("rsa_md5_sha1");
        expect(error).toBeInstanceOf(TestingError);
        expect(error.kind).toBe("TestingError");
        expect(error.scheme).toBe("rsa_md5_sha1");
        expect(error.message).toBe("Unsupported signature scheme: rsa_md5_sha1");
        expect(error.name).toBe("UnsupportedSignatureSchemeError");
    });
});
