/**
 * The TLS 1.2 fallback primitives of the local NodeCryptoProvider double:
 * AES-CBC (both key sizes), HMAC-SHA1 and RSA PKCS#1 v1.5 encryption, plus the
 * ML-DSA fail-closed pin. Every test runs the real method against a published
 * vector or a round trip with node:crypto as the oracle; nothing here is a
 * synthetic `expect(true)`.
 *
 * Vectors are the same ones browsersmith 0.1.6 uses for its production
 * provider (`tests/platform/crypto/node/tls12-primitives.test.ts`): NIST SP
 * 800-38A appendix F.2.1/F.2.2 (CBC-AES128) and F.2.5/F.2.6 (CBC-AES256),
 * RFC 2202 test cases 1, 2 and 6 for HMAC-SHA1, an RSA round trip and the
 * PKCS#1 v1.5 size limit.
 */

import { constants, createHmac, generateKeyPairSync, privateDecrypt } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { CryptoProvider } from "@browsercore/crypto";
import { UnsupportedSignatureSchemeError } from "../src/errors.js";
import { nodeCryptoProvider } from "../src/reference/node-crypto-provider.js";

/**
 * The four TLS 1.2 primitives are OPTIONAL on the CryptoProvider contract;
 * this double implements all of them, so narrow the type for the vectors
 * below (the cast is checked by the calls themselves).
 */
type TLS12PrimitiveProvider = CryptoProvider & {
    aesCbcEncrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): Uint8Array;
    aesCbcDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Uint8Array;
    hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array;
    rsaEncryptPkcs1(publicKey: Uint8Array, plaintext: Uint8Array): Uint8Array;
};

const provider = nodeCryptoProvider as TLS12PrimitiveProvider;
const fromHex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, "hex"));
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

// NIST SP 800-38A, appendix F.1: the four plaintext blocks shared by the ECB
// and CBC examples.
const NIST_PLAINTEXT_BLOCKS = [
    "6bc1bee22e409f96e93d7e117393172a",
    "ae2d8a571e03ac9c9eb76fac45af8e51",
    "30c81c46a35ce411e5fbc1191a0a52ef",
    "f69f2445df4f9b17ad2b417be66c3710",
];
const NIST_IV = "000102030405060708090a0b0c0d0e0f";

describe("nodeCryptoProvider — aesCbcEncrypt / aesCbcDecrypt", () => {
    it("matches NIST SP 800-38A F.2.1 and F.2.2 for AES-128-CBC", () => {
        const key = fromHex("2b7e151628aed2a6abf7158809cf4f3c");
        const ciphertext = [
            "7649abac8119b246cee98e9b12e9197d",
            "5086cb9b507219ee95db113a917678b2",
            "73bed6b8e3c1743b7116e69e22229516",
            "3ff1caa1681fac09120eca307586e1a7",
        ];
        expect(
            toHex(provider.aesCbcEncrypt(key, fromHex(NIST_IV), fromHex(NIST_PLAINTEXT_BLOCKS.join("")))),
        ).toBe(ciphertext.join(""));
        expect(toHex(provider.aesCbcDecrypt(key, fromHex(NIST_IV), fromHex(ciphertext.join(""))))).toBe(
            NIST_PLAINTEXT_BLOCKS.join(""),
        );
    });

    it("matches NIST SP 800-38A F.2.5 and F.2.6 for AES-256-CBC", () => {
        const key = fromHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        const ciphertext = [
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
            "9cfc4e967edb808d679f777bc6702c7d",
            "39f23369a9d9bacfa530e26304231461",
            "b2eb05e2c39be9fcda6c19078c6a9d1b",
        ];
        expect(
            toHex(provider.aesCbcEncrypt(key, fromHex(NIST_IV), fromHex(NIST_PLAINTEXT_BLOCKS.join("")))),
        ).toBe(ciphertext.join(""));
        expect(toHex(provider.aesCbcDecrypt(key, fromHex(NIST_IV), fromHex(ciphertext.join(""))))).toBe(
            NIST_PLAINTEXT_BLOCKS.join(""),
        );
    });

    it("chains across the IV: the same block under a different IV encrypts differently", () => {
        const key = fromHex("2b7e151628aed2a6abf7158809cf4f3c");
        const block = fromHex(NIST_PLAINTEXT_BLOCKS[0] ?? "");
        const otherIv = fromHex("ffffffffffffffffffffffffffffffff");
        expect(toHex(provider.aesCbcEncrypt(key, otherIv, block))).not.toBe(
            "7649abac8119b246cee98e9b12e9197d",
        );
        expect(toHex(provider.aesCbcDecrypt(key, otherIv, provider.aesCbcEncrypt(key, otherIv, block)))).toBe(
            toHex(block),
        );
    });

    it("adds no padding of its own and rejects a partial block or wrong key/IV length", () => {
        const key = new Uint8Array(16);
        const iv = new Uint8Array(16);
        expect(provider.aesCbcEncrypt(key, iv, new Uint8Array(32))).toHaveLength(32);
        expect(() => provider.aesCbcEncrypt(key, iv, new Uint8Array(15))).toThrow();
        expect(() => provider.aesCbcDecrypt(key, iv, new Uint8Array(17))).toThrow();
        expect(() => provider.aesCbcEncrypt(new Uint8Array(24), iv, new Uint8Array(16))).toThrow();
        expect(() => provider.aesCbcDecrypt(key, new Uint8Array(8), new Uint8Array(16))).toThrow();
    });
});

describe("nodeCryptoProvider — hmacSha1", () => {
    it("matches RFC 2202 test case 1 (key 0x0b x 20, data \"Hi There\")", () => {
        const mac = provider.hmacSha1(
            new Uint8Array(20).fill(0x0b),
            new TextEncoder().encode("Hi There"),
        );
        expect(toHex(mac)).toBe("b617318655057264e28bc0b6fb378c8ef146be00");
    });

    it("matches RFC 2202 test case 2 (key \"Jefe\", data \"what do ya want for nothing?\")", () => {
        const mac = provider.hmacSha1(
            new TextEncoder().encode("Jefe"),
            new TextEncoder().encode("what do ya want for nothing?"),
        );
        expect(toHex(mac)).toBe("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    });

    it("matches RFC 2202 test case 6 (key 0xaa x 80, 54-byte data)", () => {
        const mac = provider.hmacSha1(
            new Uint8Array(80).fill(0xaa),
            new TextEncoder().encode("Test Using Larger Than Block-Size Key - Hash Key First"),
        );
        expect(toHex(mac)).toBe("aa4ae5e15272d00e95705637ce8a3b55ed402112");
        expect(mac).toHaveLength(20);
    });

    it("agrees with node:crypto for arbitrary input", () => {
        const key = new Uint8Array(20).fill(7);
        const data = new TextEncoder().encode("seq_num || type || version || length || fragment");
        expect(toHex(provider.hmacSha1(key, data))).toBe(
            createHmac("sha1", key).update(data).digest("hex"),
        );
    });
});

describe("nodeCryptoProvider — rsaEncryptPkcs1", () => {
    it("produces a modulus-sized ciphertext the private key opens with PKCS#1 v1.5 padding", () => {
        const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
        const preMasterSecret = new Uint8Array(48).fill(0x5a);
        const ciphertext = provider.rsaEncryptPkcs1(spki, preMasterSecret);
        expect(ciphertext).toHaveLength(256);
        expect(
            new Uint8Array(privateDecrypt({ key: privateKey, padding: constants.RSA_PKCS1_PADDING }, ciphertext)),
        ).toEqual(preMasterSecret);
    });

    it("is randomized: two encryptions of the same input differ", () => {
        const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
        const input = new Uint8Array(48);
        expect(provider.rsaEncryptPkcs1(spki, input)).not.toEqual(provider.rsaEncryptPkcs1(spki, input));
    });

    it("enforces the PKCS#1 v1.5 size limit and rejects a malformed key", () => {
        // RSAES-PKCS1-v1_5 needs at least 11 bytes of padding (RFC 8017 §7.2.1),
        // so a 2048-bit key takes at most 256 - 11 = 245 bytes.
        const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
        expect(provider.rsaEncryptPkcs1(spki, new Uint8Array(245))).toHaveLength(256);
        expect(() => provider.rsaEncryptPkcs1(spki, new Uint8Array(246))).toThrow();
        expect(() => provider.rsaEncryptPkcs1(new Uint8Array(16), new Uint8Array(48))).toThrow();
    });
});

describe("nodeCryptoProvider — ML-DSA schemes fail closed", () => {
    // No CryptoProvider of this stack verifies ML-DSA (node:crypto on Node 26
    // can, but the stack fails closed by design), so a profile offering
    // mldsa44/65/87 (chrome-158 does) must be rejected rather than guessed at.
    // This is the documented behaviour of the stack (jverneuer/browsercore-tls#133).
    it.each(["mldsa44", "mldsa65", "mldsa87"])(
        "verifySignature(%j, …) throws UnsupportedSignatureSchemeError",
        (scheme) => {
            expect(() =>
                provider.verifySignature(
                    scheme,
                    new Uint8Array(8),
                    new Uint8Array(8),
                    new Uint8Array(8),
                ),
            ).toThrow(UnsupportedSignatureSchemeError);
        },
    );

    it("carries the offending scheme on the error", () => {
        try {
            provider.verifySignature("mldsa44", new Uint8Array(8), new Uint8Array(8), new Uint8Array(8));
            expect.unreachable("should have thrown");
        } catch (e) {
            expect(e).toBeInstanceOf(UnsupportedSignatureSchemeError);
            expect((e as UnsupportedSignatureSchemeError).scheme).toBe("mldsa44");
        }
    });
});
