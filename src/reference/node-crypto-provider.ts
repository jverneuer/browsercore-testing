/**
 * Local Node-backed CryptoProvider double.
 *
 * @browsercore/crypto 0.2.2 exports only types, errors, and utilities — the
 * runtime NodeCryptoProvider implementation lives in
 * `browsersmith/src/platform/crypto/node/`. This repo (Layer 4) cannot depend
 * on browsersmith (Layer 5), so we provide a local Node-backed implementation
 * of the `CryptoProvider` contract for tests and e2e harnesses.
 *
 * This double mirrors the production NodeCryptoProvider behavior:
 * - Hashing via node:crypto (sha256, sha384)
 * - HKDF via node:crypto.hkdfSync
 * - HMAC via node:crypto.createHmac
 * - TLS 1.2 CBC primitives: AES-128/256-CBC with padding switched off
 *   (the TLS layer pads, RFC 5246 §6.2.3.2) and HMAC-SHA1
 * - RSA PKCS#1 v1.5 public-key encryption via node:crypto.publicEncrypt
 *   (the static-RSA TLS 1.2 suites, RFC 5246 §7.4.7.1)
 * - AEAD via node:crypto.createCipheriv/createDecipheriv (GCM, CCM, ChaCha20)
 * - X25519 via NobleX25519Backend (pure JS, no native binding)
 * - ML-KEM-768 via NobleMlKem768Backend (pure JS, FIPS 203 — added for the
 *   X25519MLKEM768 hybrid key-share group in @browsercore/crypto 0.2.5 /
 *   @browsercore/tls 0.4.13)
 * - ECDH via node:crypto.ECDH
 * - Signatures via node:crypto.createVerify (RSA schemes pin PKCS1-v1_5 or
 *   PSS padding per RFC 8446 §4.2.3; Ed25519 via node:crypto.verify with a
 *   null digest — EdDSA is never pre-hashed); unknown schemes throw
 *   UnsupportedSignatureSchemeError
 * - Random bytes via node:crypto.randomBytes
 *
 * The production provider uses the same primitives — this double exists only
 * because the package boundary moved the implementation to a higher layer.
 */

import {
    constants as cryptoConstants,
    createCipheriv,
    createDecipheriv,
    createECDH,
    createHash,
    createHmac,
    createPublicKey,
    createVerify,
    hkdfSync,
    publicEncrypt,
    randomBytes,
    verify as nodeVerify,
} from "node:crypto";
import type {
    CryptoProvider,
    EcdhCurve,
    EcdhKeyPair,
    HashId,
    MLKEM768KeyPair,
    X25519KeyPair,
} from "@browsercore/crypto";
import { NobleMlKem768Backend, NobleX25519Backend } from "@browsercore/crypto";
import { UnsupportedSignatureSchemeError } from "../errors.js";
import { assertNever } from "../utils.js";

const noble = new NobleX25519Backend();
const mlkem = new NobleMlKem768Backend();

/** Curve → node:crypto named curve + expected coordinate length. */
const ECDH_CURVE_PARAMS: Record<EcdhCurve, { readonly nodeCurve: string; readonly coordLen: number }> = {
    secp256r1: { nodeCurve: "prime256v1", coordLen: 32 },
    secp384r1: { nodeCurve: "secp384r1", coordLen: 48 },
};

/** Map our HashId branded union to node:crypto's hash algorithm name. */
function hashName(hash: HashId): string {
    return hash === "SHA-256" ? "sha256" : "sha384";
}

/**
 * Convert a Uint8Array to a node Buffer for cipher APIs.
 * Newer @types/node BinaryLike excludes bare ArrayBuffer — Buffer is always safe.
 */
function toBuf(data: Uint8Array): Buffer {
    return Buffer.from(data);
}

/**
 * Map a 12-byte AEAD nonce to a node:crypto IV (Buffer).
 * Used uniformly by every AEAD path so the conversion happens in one place.
 */
function toIv(nonce: Uint8Array): Buffer {
    return Buffer.from(nonce);
}

/**
 * Node-backed CryptoProvider implementation.
 *
 * Satisfies the full `CryptoProvider` contract using node:crypto + noble-curves.
 * Safe for tests and e2e harnesses — never imported by production protocol code.
 */
export const nodeCryptoProvider: CryptoProvider = {
    randomBytes(length: number): Uint8Array {
        return new Uint8Array(randomBytes(length));
    },

    sha256(data: Uint8Array): Uint8Array {
        return new Uint8Array(createHash("sha256").update(toBuf(data)).digest());
    },

    sha384(data: Uint8Array): Uint8Array {
        return new Uint8Array(createHash("sha384").update(toBuf(data)).digest());
    },

    hkdf(hash: HashId, salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number): Uint8Array {
        return new Uint8Array(hkdfSync(hashName(hash), toBuf(ikm), toBuf(salt), toBuf(info), length));
    },

    hmac(hash: HashId, key: Uint8Array, data: Uint8Array): Uint8Array {
        return new Uint8Array(createHmac(hashName(hash), toBuf(key)).update(toBuf(data)).digest());
    },

    // HMAC-SHA1 is the MAC of the TLS 1.2 CBC suites (RFC 5246 §6.2.3.1). It is
    // a method of its own rather than routed through `hmac`: that method takes
    // a HashId, and SHA-1 deliberately stays out of HashId, which selects the
    // HKDF and PRF hash everywhere else.
    hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
        return new Uint8Array(createHmac("sha1", toBuf(key)).update(toBuf(data)).digest());
    },

    // Raw AES-CBC with no padding of its own: TLS 1.2 pads the plaintext
    // before it gets here (RFC 5246 §6.2.3.2), so the cipher must not add
    // PKCS#7 on top. The key length selects the AES variant, as for ECB.
    aesCbcEncrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): Uint8Array {
        const cipher = createCipheriv(
            key.length === 16 ? "aes-128-cbc" : "aes-256-cbc",
            toBuf(key),
            toIv(iv),
        );
        cipher.setAutoPadding(false);
        return new Uint8Array(Buffer.concat([cipher.update(toBuf(plaintext)), cipher.final()]));
    },

    aesCbcDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Uint8Array {
        const decipher = createDecipheriv(
            key.length === 16 ? "aes-128-cbc" : "aes-256-cbc",
            toBuf(key),
            toIv(iv),
        );
        decipher.setAutoPadding(false);
        return new Uint8Array(Buffer.concat([decipher.update(toBuf(ciphertext)), decipher.final()]));
    },

    aes128GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
        const cipher = createCipheriv("aes-128-gcm", toBuf(key), toIv(nonce));
        cipher.setAAD(toBuf(aad));
        const ciphertext = Buffer.concat([cipher.update(toBuf(plaintext)), cipher.final()]);
        const tag = cipher.getAuthTag();
        return new Uint8Array(Buffer.concat([ciphertext, tag]));
    },

    aes128GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
        const tagLen = 16;
        const enc = ciphertext.subarray(0, ciphertext.length - tagLen);
        const tag = ciphertext.subarray(ciphertext.length - tagLen);
        const decipher = createDecipheriv("aes-128-gcm", toBuf(key), toIv(nonce));
        decipher.setAuthTag(toBuf(tag));
        decipher.setAAD(toBuf(aad));
        return new Uint8Array(Buffer.concat([decipher.update(toBuf(enc)), decipher.final()]));
    },

    aes256GcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
        const cipher = createCipheriv("aes-256-gcm", toBuf(key), toIv(nonce));
        cipher.setAAD(toBuf(aad));
        const ciphertext = Buffer.concat([cipher.update(toBuf(plaintext)), cipher.final()]);
        const tag = cipher.getAuthTag();
        return new Uint8Array(Buffer.concat([ciphertext, tag]));
    },

    aes256GcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
        const tagLen = 16;
        const enc = ciphertext.subarray(0, ciphertext.length - tagLen);
        const tag = ciphertext.subarray(ciphertext.length - tagLen);
        const decipher = createDecipheriv("aes-256-gcm", toBuf(key), toIv(nonce));
        decipher.setAuthTag(toBuf(tag));
        decipher.setAAD(toBuf(aad));
        return new Uint8Array(Buffer.concat([decipher.update(toBuf(enc)), decipher.final()]));
    },

    aes128CcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
        const cipher = createCipheriv("aes-128-ccm", toBuf(key), toIv(nonce), {
            authTagLength: 16,
        });
        cipher.setAAD(toBuf(aad), { plaintextLength: plaintext.length });
        const ciphertext = Buffer.concat([cipher.update(toBuf(plaintext)), cipher.final()]);
        const tag = cipher.getAuthTag();
        return new Uint8Array(Buffer.concat([ciphertext, tag]));
    },

    aes128CcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
        const tagLen = 16;
        const enc = ciphertext.subarray(0, ciphertext.length - tagLen);
        const tag = ciphertext.subarray(ciphertext.length - tagLen);
        const decipher = createDecipheriv("aes-128-ccm", toBuf(key), toIv(nonce), {
            authTagLength: 16,
        });
        decipher.setAuthTag(toBuf(tag));
        decipher.setAAD(toBuf(aad), { plaintextLength: enc.length });
        return new Uint8Array(Buffer.concat([decipher.update(toBuf(enc)), decipher.final()]));
    },

    chacha20Poly1305Encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
        const cipher = createCipheriv("chacha20-poly1305", toBuf(key), toIv(nonce), {
            authTagLength: 16,
        });
        cipher.setAAD(toBuf(aad));
        const ciphertext = Buffer.concat([cipher.update(toBuf(plaintext)), cipher.final()]);
        const tag = cipher.getAuthTag();
        return new Uint8Array(Buffer.concat([ciphertext, tag]));
    },

    chacha20Poly1305Decrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
        const tagLen = 16;
        const enc = ciphertext.subarray(0, ciphertext.length - tagLen);
        const tag = ciphertext.subarray(ciphertext.length - tagLen);
        const decipher = createDecipheriv("chacha20-poly1305", toBuf(key), toIv(nonce), {
            authTagLength: 16,
        });
        decipher.setAuthTag(toBuf(tag));
        decipher.setAAD(toBuf(aad));
        return new Uint8Array(Buffer.concat([decipher.update(toBuf(enc)), decipher.final()]));
    },

    x25519GenerateKeyPair(): X25519KeyPair {
        const secretKey = this.randomBytes(32);
        const publicKey = noble.publicKey(secretKey);
        return { publicKey, secretKey };
    },

    x25519SharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
        return noble.sharedSecret(secretKey, peerPublicKey);
    },

    mlkem768GenerateKeyPair(): MLKEM768KeyPair {
        return mlkem.generateKeyPair();
    },

    mlkem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
        return mlkem.decapsulate(secretKey, ciphertext);
    },

    x25519MLKEM768SharedSecret(
        x25519SecretKey: Uint8Array,
        x25519PeerPublicKey: Uint8Array,
        mlkemSecretKey: Uint8Array,
        mlkemCiphertext: Uint8Array,
    ): Uint8Array {
        // draft-ietf-tls-ecdhe-mlkem: mlkem_shared_secret || x25519_shared_secret
        // (post-quantum first) — order verified against OpenSSL's X25519MLKEM768.
        const mlkemShared = mlkem.decapsulate(mlkemSecretKey, mlkemCiphertext);
        const x25519Shared = noble.sharedSecret(x25519SecretKey, x25519PeerPublicKey);
        const hybrid = new Uint8Array(mlkemShared.length + x25519Shared.length);
        hybrid.set(mlkemShared, 0);
        hybrid.set(x25519Shared, mlkemShared.length);
        return hybrid;
    },

    ecdhGenerateKeyPair(curve: EcdhCurve): EcdhKeyPair {
        const params = ECDH_CURVE_PARAMS[curve];
        const ecdh = createECDH(params.nodeCurve);
        ecdh.generateKeys();
        const publicKey = ecdh.getPublicKey(null, "uncompressed");
        const secretKey = ecdh.getPrivateKey();
        return {
            curve,
            publicKey: new Uint8Array(publicKey),
            secretKey: new Uint8Array(secretKey),
        };
    },

    ecdhSharedSecret(curve: EcdhCurve, secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
        const params = ECDH_CURVE_PARAMS[curve];
        const ecdh = createECDH(params.nodeCurve);
        ecdh.setPrivateKey(toBuf(secretKey));
        const shared = ecdh.computeSecret(toBuf(peerPublicKey));
        return new Uint8Array(shared.subarray(shared.length - params.coordLen));
    },

    verifySignature(scheme: string, publicKey: Uint8Array, signature: Uint8Array, data: Uint8Array): boolean {
        // Ed25519 is pure EdDSA: the message is signed directly and MUST NOT
        // be pre-hashed (RFC 8032) — node:crypto takes a null digest for it.
        // Routing it through createVerify would double-hash and every real
        // Ed25519 signature would fail to verify.
        if (scheme === "ed25519") {
            return nodeVerify(
                null,
                toBuf(data),
                { key: toBuf(publicKey), format: "der", type: "spki" },
                toBuf(signature),
            );
        }
        const recipe = SIGNATURE_RECIPES[scheme];
        if (recipe === undefined) {
            // A scheme outside the table is a caller bug, not a mismatch:
            // silently defaulting the digest (the previous behavior) made
            // every unknown scheme "verify" against the wrong hash.
            throw new UnsupportedSignatureSchemeError(scheme);
        }
        const verifier = createVerify(recipe.hash);
        verifier.update(toBuf(data));
        // Literal types pinned so the spread into the verify options object
        // keeps matching node's VerifyPublicKeyInput ("der" | "pem", not string).
        const key: { key: Buffer; format: "der"; type: "spki" } = {
            key: toBuf(publicKey),
            format: "der",
            type: "spki",
        };
        if (recipe.rsaPadding === undefined) {
            return verifier.verify(key, toBuf(signature));
        }
        // RSA schemes MUST pin the padding to the one the scheme name
        // promises. Without it node:crypto defaults to PKCS1 v1.5, which
        // accepted v1.5 signatures under rsa_pss_* names — a signature no
        // TLS 1.3 peer would ever send.
        return verifier.verify({ ...key, ...verifyOptions(recipe.rsaPadding) }, toBuf(signature));
    },

    // RSAES-PKCS1-v1_5 (RFC 8017 §7.2): a TLS 1.2 client encrypts the 48-byte
    // pre-master secret with the server's RSA key for the static-RSA suites
    // (RFC 5246 §7.4.7.1). node:crypto adds the random padding; `publicKey` is
    // the certificate's DER SubjectPublicKeyInfo.
    rsaEncryptPkcs1(publicKey: Uint8Array, plaintext: Uint8Array): Uint8Array {
        const key = createPublicKey({ key: toBuf(publicKey), format: "der", type: "spki" });
        return new Uint8Array(
            publicEncrypt({ key, padding: cryptoConstants.RSA_PKCS1_PADDING }, toBuf(plaintext)),
        );
    },

    aesEcbEncrypt(key: Uint8Array, block: Uint8Array): Uint8Array {
        const cipher = createCipheriv(
            key.length === 16 ? "aes-128-ecb" : "aes-256-ecb",
            toBuf(key),
            null,
        );
        cipher.setAutoPadding(false);
        return new Uint8Array(cipher.update(toBuf(block)));
    },
};

/**
 * How an RSA scheme's signature is padded (RFC 8446 §4.2.3): `pkcs1` is
 * RSASSA-PKCS1-v1_5 (rsa_pkcs1_* schemes); `pss` is RSASSA-PSS with MGF1
 * and salt length equal to the digest length (rsa_pss_rsae_* schemes —
 * 32/48/64 for sha256/384/512).
 */
type RsaPadding =
    | { readonly kind: "pkcs1" }
    | { readonly kind: "pss"; readonly saltLength: number };

/** Per-scheme verification recipe: pre-hash digest + RSA padding, if any. */
interface SignatureRecipe {
    readonly hash: "sha256" | "sha384" | "sha512";
    readonly rsaPadding?: RsaPadding;
}

/**
 * Every TLS signature scheme this provider verifies, keyed by RFC 8446
 * §4.2.3 scheme name. A scheme missing from this table throws
 * {@link UnsupportedSignatureSchemeError} — never guess a digest.
 */
const SIGNATURE_RECIPES: Record<string, SignatureRecipe> = {
    ecdsa_secp256r1_sha256: { hash: "sha256" },
    ecdsa_secp384r1_sha384: { hash: "sha384" },
    ecdsa_secp521r1_sha512: { hash: "sha512" },
    rsa_pkcs1_sha256: { hash: "sha256", rsaPadding: { kind: "pkcs1" } },
    rsa_pkcs1_sha384: { hash: "sha384", rsaPadding: { kind: "pkcs1" } },
    rsa_pkcs1_sha512: { hash: "sha512", rsaPadding: { kind: "pkcs1" } },
    rsa_pss_rsae_sha256: { hash: "sha256", rsaPadding: { kind: "pss", saltLength: 32 } },
    rsa_pss_rsae_sha384: { hash: "sha384", rsaPadding: { kind: "pss", saltLength: 48 } },
    rsa_pss_rsae_sha512: { hash: "sha512", rsaPadding: { kind: "pss", saltLength: 64 } },
};

/** Translate a recipe's padding family into node:crypto verify options. */
function verifyOptions(padding: RsaPadding): { padding: number; saltLength?: number } {
    switch (padding.kind) {
        case "pkcs1":
            return { padding: cryptoConstants.RSA_PKCS1_PADDING };
        case "pss":
            return {
                padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                saltLength: padding.saltLength,
            };
        default:
            return assertNever(padding);
    }
}
