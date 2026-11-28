/**
 * Local Node-backed CryptoProvider double — coverage tests.
 *
 * Exercises the `nodeCryptoProvider` implementation against node:crypto
 * reference values for every primitive path: hash, HMAC, HKDF, all AEAD
 * cipher suites (AES-128/256-GCM, AES-128-CCM, ChaCha20-Poly1305), X25519,
 * ECDH (secp256r1, secp384r1), random bytes, signature verification, and
 * AES-ECB. These tests cover the branches that the oracle comparison file
 * does not (cipher suites, hash algorithms, key exchange, signatures).
 */

import {
    constants,
    createHash,
    createHmac,
    createSign,
    generateKeyPairSync,
    hkdfSync,
    randomBytes,
    sign as nodeSign,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import { UnsupportedSignatureSchemeError } from "../src/errors.js";
import { nodeCryptoProvider as crypto } from "../src/reference/node-crypto-provider.js";

const KEY_16 = new Uint8Array(16).fill(0xab);
const KEY_32 = new Uint8Array(32).fill(0xcd);
const NONCE = new Uint8Array(12).fill(0x11);
const AAD = new TextEncoder().encode("additional-data");
const PLAINTEXT = new TextEncoder().encode("hello world, this is a test payload");

/** Hex-encode a byte array for readable assertion messages. */
function toHex(bytes: Uint8Array): string {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("nodeCryptoProvider — hash", () => {
    it("sha256 matches node:crypto reference", () => {
        const data = new TextEncoder().encode("test data");
        const expected = new Uint8Array(createHash("sha256").update(data).digest());
        expect(crypto.sha256(data)).toEqual(expected);
        expect(crypto.sha256(data)).toHaveLength(32);
    });

    it("sha384 matches node:crypto reference", () => {
        const data = new TextEncoder().encode("test data");
        const expected = new Uint8Array(createHash("sha384").update(data).digest());
        expect(crypto.sha384(data)).toEqual(expected);
        expect(crypto.sha384(data)).toHaveLength(48);
    });

    it("sha256 of empty buffer is correct", () => {
        const digest = crypto.sha256(new Uint8Array(0));
        expect(toHex(digest)).toBe(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
    });
});

describe("nodeCryptoProvider — hmac", () => {
    it("hmac sha256 matches node:crypto reference", () => {
        const key = new TextEncoder().encode("secret-key");
        const data = new TextEncoder().encode("message");
        const expected = new Uint8Array(createHmac("sha256", key).update(data).digest());
        expect(crypto.hmac("SHA-256", key, data)).toEqual(expected);
    });

    it("hmac sha384 matches node:crypto reference (exercises hashName sha384 branch)", () => {
        const key = new TextEncoder().encode("secret-key");
        const data = new TextEncoder().encode("message");
        const expected = new Uint8Array(createHmac("sha384", key).update(data).digest());
        expect(crypto.hmac("SHA-384", key, data)).toEqual(expected);
        expect(crypto.hmac("SHA-384", key, data)).toHaveLength(48);
    });
});

describe("nodeCryptoProvider — hkdf", () => {
    it("hkdf sha256 matches node:crypto.hkdfSync reference", () => {
        const salt = new Uint8Array(16).fill(0x01);
        const ikm = new Uint8Array(32).fill(0x02);
        const info = new TextEncoder().encode("test-info");
        const length = 48;
        const expected = new Uint8Array(hkdfSync("sha256", ikm, salt, info, length));
        expect(crypto.hkdf("SHA-256", salt, ikm, info, length)).toEqual(expected);
    });

    it("hkdf sha384 matches node:crypto.hkdfSync reference", () => {
        const salt = new Uint8Array(16).fill(0x03);
        const ikm = new Uint8Array(32).fill(0x04);
        const info = new TextEncoder().encode("test-info-384");
        const length = 64;
        const expected = new Uint8Array(hkdfSync("sha384", ikm, salt, info, length));
        expect(crypto.hkdf("SHA-384", salt, ikm, info, length)).toEqual(expected);
    });
});

describe("nodeCryptoProvider — AEAD AES-128-GCM", () => {
    it("encrypts and decrypts round-trip", () => {
        const ciphertext = crypto.aes128GcmEncrypt(KEY_16, NONCE, PLAINTEXT, AAD);
        const decrypted = crypto.aes128GcmDecrypt(KEY_16, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(PLAINTEXT);
    });

    it("produces 16-byte tag appended", () => {
        const ciphertext = crypto.aes128GcmEncrypt(KEY_16, NONCE, PLAINTEXT, AAD);
        expect(ciphertext.length).toBe(PLAINTEXT.length + 16);
    });

    it("handles empty plaintext", () => {
        const ciphertext = crypto.aes128GcmEncrypt(KEY_16, NONCE, new Uint8Array(0), AAD);
        expect(ciphertext.length).toBe(16);
        const decrypted = crypto.aes128GcmDecrypt(KEY_16, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(new Uint8Array(0));
    });

    it("fails authentication on tampered ciphertext", () => {
        const ciphertext = crypto.aes128GcmEncrypt(KEY_16, NONCE, PLAINTEXT, AAD);
        // noUncheckedIndexedAccess: GCM ciphertext is never empty, but the
        // tamper target must be proven present rather than assumed.
        const firstByte = ciphertext[0];
        if (firstByte === undefined) {
            throw new Error("GCM ciphertext unexpectedly empty — cannot tamper");
        }
        ciphertext[0] = firstByte ^ 0xff;
        expect(() => crypto.aes128GcmDecrypt(KEY_16, NONCE, ciphertext, AAD)).toThrow();
    });
});

describe("nodeCryptoProvider — AEAD AES-256-GCM", () => {
    it("encrypts and decrypts round-trip", () => {
        const ciphertext = crypto.aes256GcmEncrypt(KEY_32, NONCE, PLAINTEXT, AAD);
        const decrypted = crypto.aes256GcmDecrypt(KEY_32, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(PLAINTEXT);
    });

    it("produces 16-byte tag appended", () => {
        const ciphertext = crypto.aes256GcmEncrypt(KEY_32, NONCE, PLAINTEXT, AAD);
        expect(ciphertext.length).toBe(PLAINTEXT.length + 16);
    });

    it("handles empty plaintext", () => {
        const ciphertext = crypto.aes256GcmEncrypt(KEY_32, NONCE, new Uint8Array(0), AAD);
        expect(ciphertext.length).toBe(16);
        const decrypted = crypto.aes256GcmDecrypt(KEY_32, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(new Uint8Array(0));
    });
});

describe("nodeCryptoProvider — AEAD AES-128-CCM", () => {
    it("encrypts and decrypts round-trip", () => {
        const ciphertext = crypto.aes128CcmEncrypt(KEY_16, NONCE, PLAINTEXT, AAD);
        const decrypted = crypto.aes128CcmDecrypt(KEY_16, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(PLAINTEXT);
    });

    it("produces 16-byte tag appended", () => {
        const ciphertext = crypto.aes128CcmEncrypt(KEY_16, NONCE, PLAINTEXT, AAD);
        expect(ciphertext.length).toBe(PLAINTEXT.length + 16);
    });
});

describe("nodeCryptoProvider — AEAD ChaCha20-Poly1305", () => {
    it("encrypts and decrypts round-trip", () => {
        const ciphertext = crypto.chacha20Poly1305Encrypt(KEY_32, NONCE, PLAINTEXT, AAD);
        const decrypted = crypto.chacha20Poly1305Decrypt(KEY_32, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(PLAINTEXT);
    });

    it("produces 16-byte tag appended", () => {
        const ciphertext = crypto.chacha20Poly1305Encrypt(KEY_32, NONCE, PLAINTEXT, AAD);
        expect(ciphertext.length).toBe(PLAINTEXT.length + 16);
    });

    it("handles empty plaintext", () => {
        const ciphertext = crypto.chacha20Poly1305Encrypt(KEY_32, NONCE, new Uint8Array(0), AAD);
        expect(ciphertext.length).toBe(16);
        const decrypted = crypto.chacha20Poly1305Decrypt(KEY_32, NONCE, ciphertext, AAD);
        expect(decrypted).toEqual(new Uint8Array(0));
    });
});

describe("nodeCryptoProvider — X25519", () => {
    it("generates a key pair with 32-byte keys", () => {
        const kp = crypto.x25519GenerateKeyPair();
        expect(kp.publicKey).toHaveLength(32);
        expect(kp.secretKey).toHaveLength(32);
    });

    it("shared secret is symmetric (Alice/Bob agree)", () => {
        const alice = crypto.x25519GenerateKeyPair();
        const bob = crypto.x25519GenerateKeyPair();
        const secretAB = crypto.x25519SharedSecret(alice.secretKey, bob.publicKey);
        const secretBA = crypto.x25519SharedSecret(bob.secretKey, alice.publicKey);
        expect(secretAB).toEqual(secretBA);
        expect(secretAB).toHaveLength(32);
    });

    it("all-zero public key yields all-zero shared secret (RFC 7748 §5)", () => {
        const alice = crypto.x25519GenerateKeyPair();
        const zero = new Uint8Array(32);
        const shared = crypto.x25519SharedSecret(alice.secretKey, zero);
        expect(shared).toEqual(new Uint8Array(32));
    });
});

describe("nodeCryptoProvider — ECDH", () => {
    it("secp256r1: generates valid key pair and shared secret agrees", () => {
        const alice = crypto.ecdhGenerateKeyPair("secp256r1");
        const bob = crypto.ecdhGenerateKeyPair("secp256r1");
        expect(alice.publicKey).toHaveLength(65); // 0x04 || x || y
        expect(bob.publicKey).toHaveLength(65);
        const secretAB = crypto.ecdhSharedSecret("secp256r1", alice.secretKey, bob.publicKey);
        const secretBA = crypto.ecdhSharedSecret("secp256r1", bob.secretKey, alice.publicKey);
        expect(secretAB).toEqual(secretBA);
        expect(secretAB).toHaveLength(32);
    });

    it("secp384r1: generates valid key pair and shared secret agrees", () => {
        const alice = crypto.ecdhGenerateKeyPair("secp384r1");
        const bob = crypto.ecdhGenerateKeyPair("secp384r1");
        expect(alice.publicKey).toHaveLength(97); // 0x04 || x || y
        expect(bob.publicKey).toHaveLength(97);
        const secretAB = crypto.ecdhSharedSecret("secp384r1", alice.secretKey, bob.publicKey);
        const secretBA = crypto.ecdhSharedSecret("secp384r1", bob.secretKey, alice.publicKey);
        expect(secretAB).toEqual(secretBA);
        expect(secretAB).toHaveLength(48);
    });
});

describe("nodeCryptoProvider — randomBytes", () => {
    it("returns exact requested length", () => {
        expect(crypto.randomBytes(0)).toHaveLength(0);
        expect(crypto.randomBytes(1)).toHaveLength(1);
        expect(crypto.randomBytes(32)).toHaveLength(32);
        expect(crypto.randomBytes(1024)).toHaveLength(1024);
    });

    it("produces non-deterministic output", () => {
        const a = crypto.randomBytes(16);
        const b = crypto.randomBytes(16);
        expect(a).not.toEqual(b);
    });
});

describe("nodeCryptoProvider — signature verification", () => {
    it("verifies a valid ECDSA secp384r1 signature (exercises sha384 branch)", () => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", {
            namedCurve: "secp384r1",
        });
        const data = String("ecdsa-secp384 test data: ")
            .repeat(Math.ceil(6 / String("ecdsa-secp384 test data: ").length))
            .slice(0, 6);
        const dataBuf = Buffer.from(data);
        const signer = createSign("sha384");
        signer.update(dataBuf);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "ecdsa_secp384r1_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(dataBuf),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid RSA-PKCS1-SHA384 signature (exercises sha384 branch)", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa sha384 test data");
        const signer = createSign("RSA-SHA384");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pkcs1_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid RSA-PSS-SHA256 signature (exercises rsa_pss branch)", () => {
        // The signature is real RSASSA-PSS (salt length 32 = sha256 digest
        // length, per RFC 8446 §4.2.3). The previous version of this fixture
        // signed PKCS1-v1_5 and passed only because verifySignature did not
        // pin padding; with padding pinned, only a genuine PSS signature
        // verifies under the rsa_pss_* scheme name.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa-pss sha256 test data");
        const signer = createSign("sha256");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha256",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid ECDSA secp256r1 signature", () => {
        // Generate an EC key pair with KeyObject encoding so sign/verify work.
        const { privateKey, publicKey } = generateKeyPairSync("ec", {
            namedCurve: "prime256v1",
        });
        const data = Buffer.from("test data to sign");
        const signer = createSign("sha256");
        signer.update(data);
        const signature = signer.sign(privateKey);
        // Export public key as SPKI DER for the verifySignature contract
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "ecdsa_secp256r1_sha256",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid RSA-PKCS1-SHA256 signature", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa test data");
        const signer = createSign("RSA-SHA256");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pkcs1_sha256",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("rejects an invalid signature", () => {
        const { publicKey } = generateKeyPairSync("ec", {
            namedCurve: "prime256v1",
        });
        const data = Buffer.from("test data");
        const fakeSig = new Uint8Array(64).fill(0x42);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "ecdsa_secp256r1_sha256",
            new Uint8Array(spkiDer),
            fakeSig,
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    // ── sha512 RSA families, EC P-521, Ed25519 (previously unsupported) ────

    it("verifies a valid RSA-PSS-SHA512 signature (salt length 64)", () => {
        // RFC 8446 §4.2.3: RSASSA-PSS with MGF1-SHA512 and salt length equal
        // to the digest length — 64 for sha512.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa-pss sha512 test data");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid RSA-PKCS1-SHA512 signature", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa-pkcs1 sha512 test data");
        const signer = createSign("RSA-SHA512");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pkcs1_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid ECDSA secp521r1 SHA-512 signature", () => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", {
            namedCurve: "secp521r1",
        });
        const data = Buffer.from("ecdsa secp521 sha512 test data");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "ecdsa_secp521r1_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("verifies a valid Ed25519 signature over raw data (not pre-hashed)", () => {
        // Ed25519 signs the message itself (RFC 8032); node:crypto takes a
        // null digest for it. If verifySignature pre-hashed (createVerify),
        // this exact (data, signature) pair would fail — the passing
        // assertion is the proof that it does not pre-hash.
        const { privateKey, publicKey } = generateKeyPairSync("ed25519");
        const data = Buffer.from("ed25519 raw message");
        const signature = nodeSign(null, data, privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "ed25519",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("rejects a PSS-SHA512 signature with a salt length other than the digest length", () => {
        // RFC 8446 §4.2.3 fixes the salt length at the digest length (64 for
        // sha512); a signature built with salt 32 must not verify.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pss sha512 wrong salt length");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    it("rejects a PKCS1-v1_5 signature under the PSS-SHA512 scheme", () => {
        // The scheme name promises RSASSA-PSS; a v1.5 signature is a
        // different encoding and no TLS 1.3 peer would accept it under this
        // name, so verifySignature must reject it too.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pkcs1 sig, pss scheme");
        const signer = createSign("RSA-SHA512");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    it("rejects a PSS signature under the PKCS1-SHA512 scheme (vice versa)", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pss sig, pkcs1 scheme");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pkcs1_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    // ── rsa_pss_rsae_sha384 group (sha384 PSS was previously unverified) ────

    it("verifies a valid RSA-PSS-SHA384 signature (salt length 48)", () => {
        // RFC 8446 §4.2.3: RSASSA-PSS with MGF1-SHA384 and salt length equal
        // to the digest length — 48 for sha384.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("rsa-pss sha384 test data");
        const signer = createSign("sha384");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 48,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(true);
    });

    it("rejects a PSS-SHA384 signature with a salt length other than the digest length", () => {
        // RFC 8446 §4.2.3 fixes the salt length at the digest length (48 for
        // sha384); a signature built with salt 32 must not verify.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pss sha384 wrong salt length");
        const signer = createSign("sha384");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    it("rejects a PKCS1-v1_5 signature under the PSS-SHA384 scheme", () => {
        // A v1.5 signature is a different encoding than the RSASSA-PSS the
        // scheme name promises; it must not verify.
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pkcs1 sig, pss sha384 scheme");
        const signer = createSign("RSA-SHA384");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pss_rsae_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    it("rejects a PSS signature under the PKCS1-SHA384 scheme (vice versa)", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("pss sig, pkcs1 sha384 scheme");
        const signer = createSign("sha384");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 48,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const ok = crypto.verifySignature(
            "rsa_pkcs1_sha384",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(data),
        );
        expect(ok).toBe(false);
    });

    it("rsa_pss_rsae_sha512: rejects a tampered signature and altered data", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("tamper check pss512");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign({
            key: privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
        });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const tampered = Uint8Array.from(signature);
        tampered[0] = (tampered[0] ?? 0) ^ 0xff;
        const flipped = crypto.verifySignature(
            "rsa_pss_rsae_sha512",
            new Uint8Array(spkiDer),
            tampered,
            new Uint8Array(data),
        );
        expect(flipped).toBe(false);
        const altered = crypto.verifySignature(
            "rsa_pss_rsae_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(Buffer.from("tamper check pss512?")),
        );
        expect(altered).toBe(false);
    });

    it("rsa_pkcs1_sha512: rejects a tampered signature and altered data", () => {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
            modulusLength: 2048,
        });
        const data = Buffer.from("tamper check pkcs1-512");
        const signer = createSign("RSA-SHA512");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const tampered = Uint8Array.from(signature);
        tampered[10] = (tampered[10] ?? 0) ^ 0xff;
        const flipped = crypto.verifySignature(
            "rsa_pkcs1_sha512",
            new Uint8Array(spkiDer),
            tampered,
            new Uint8Array(data),
        );
        expect(flipped).toBe(false);
        const altered = crypto.verifySignature(
            "rsa_pkcs1_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(Buffer.from("tamper check pkcs1-512!")),
        );
        expect(altered).toBe(false);
    });

    it("ecdsa_secp521r1_sha512: rejects a tampered signature and altered data", () => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", {
            namedCurve: "secp521r1",
        });
        const data = Buffer.from("tamper check p521");
        const signer = createSign("sha512");
        signer.update(data);
        const signature = signer.sign(privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const tampered = Uint8Array.from(signature);
        tampered[20] = (tampered[20] ?? 0) ^ 0xff;
        const flipped = crypto.verifySignature(
            "ecdsa_secp521r1_sha512",
            new Uint8Array(spkiDer),
            tampered,
            new Uint8Array(data),
        );
        expect(flipped).toBe(false);
        const altered = crypto.verifySignature(
            "ecdsa_secp521r1_sha512",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(Buffer.from("tamper check p521!")),
        );
        expect(altered).toBe(false);
    });

    it("ed25519: rejects a tampered signature and altered data", () => {
        const { privateKey, publicKey } = generateKeyPairSync("ed25519");
        const data = Buffer.from("tamper check ed25519");
        const signature = nodeSign(null, data, privateKey);
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const tampered = Uint8Array.from(signature);
        tampered[0] = (tampered[0] ?? 0) ^ 0xff;
        const flipped = crypto.verifySignature(
            "ed25519",
            new Uint8Array(spkiDer),
            tampered,
            new Uint8Array(data),
        );
        expect(flipped).toBe(false);
        const altered = crypto.verifySignature(
            "ed25519",
            new Uint8Array(spkiDer),
            new Uint8Array(signature),
            new Uint8Array(Buffer.from("tamper check ed25519!")),
        );
        expect(altered).toBe(false);
    });

    it("throws UnsupportedSignatureSchemeError for a scheme outside the table", () => {
        // A scheme name the recipes do not cover is a caller bug: it must
        // throw its typed error, not silently fall back to a default digest.
        const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
        const thrower = () =>
            crypto.verifySignature(
                "rsa_md5_sha1",
                new Uint8Array(spkiDer),
                new Uint8Array(64).fill(0x42),
                new Uint8Array(Buffer.from("any data")),
            );
        expect(thrower).toThrow(UnsupportedSignatureSchemeError);
        try {
            thrower();
            expect.unreachable("verifySignature must throw for an unknown scheme");
        } catch (e) {
            expect(e).toBeInstanceOf(UnsupportedSignatureSchemeError);
            expect((e as UnsupportedSignatureSchemeError).scheme).toBe("rsa_md5_sha1");
        }
    });
});

describe("nodeCryptoProvider — AES-ECB", () => {
    it("encrypts a single 16-byte block with AES-128-ECB", () => {
        const block = new Uint8Array(16).fill(0x55);
        const out = crypto.aesEcbEncrypt(KEY_16, block);
        expect(out).toHaveLength(16);
        // ECB: encrypting the same block twice gives the same output
        const out2 = crypto.aesEcbEncrypt(KEY_16, block);
        expect(out).toEqual(out2);
    });

    it("encrypts a single 16-byte block with AES-256-ECB", () => {
        const block = new Uint8Array(16).fill(0x77);
        const out = crypto.aesEcbEncrypt(KEY_32, block);
        expect(out).toHaveLength(16);
        const out2 = crypto.aesEcbEncrypt(KEY_32, block);
        expect(out).toEqual(out2);
    });
});

describe("nodeCryptoProvider — hash oracle consistency", () => {
    it("sha256 matches node:crypto for large input", () => {
        const data = randomBytes(4096);
        const expected = new Uint8Array(createHash("sha256").update(data).digest());
        expect(crypto.sha256(new Uint8Array(data))).toEqual(expected);
    });

    it("sha384 matches node:crypto for large input", () => {
        const data = randomBytes(4096);
        const expected = new Uint8Array(createHash("sha384").update(data).digest());
        expect(crypto.sha384(new Uint8Array(data))).toEqual(expected);
    });
});
