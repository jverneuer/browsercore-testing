/**
 * Throwaway RSA-2048 self-signed certificate generator for the capture
 * server.
 *
 * Deliberately NOT a reuse of `src/e2e/cert-gen.ts` (ECDSA P-256): on this
 * Node/OpenSSL combination (OpenSSL 3.6.3) an ECDSA server certificate fails
 * against real Chrome 158 ("no suitable signature algorithm" / post-ServerHello
 * decode error). An RSA-2048 certificate interops cleanly, and the server
 * certificate type does not influence the captured client fingerprint bytes.
 *
 * Certificates are generated in memory at capture time — no key material is
 * ever committed. DER is built by hand (same builder pattern as the e2e
 * cert-gen) so no `openssl` binary and no extra dependency is needed.
 */

import {
    createHash,
    createSign,
    generateKeyPairSync,
    createPublicKey,
    X509Certificate,
} from "node:crypto";
import type { ServerCertificateDetails } from "./types.js";

/** A self-signed RSA leaf certificate plus the provenance details derived from it. */
export interface RsaSelfSignedCert {
    /** PEM-encoded certificate (for `http2.createSecureServer`). */
    readonly certPem: string;
    /** PEM-encoded PKCS#8 private key. */
    readonly keyPem: string;
    /** DER-encoded certificate. */
    readonly certDer: Uint8Array;
    /** Provenance details for the capture manifest. */
    readonly details: ServerCertificateDetails;
}

export interface RsaCertOptions {
    /** DNS SANs (default: the capture hostname + localhost). */
    readonly dnsNames?: readonly string[];
    /** IP SANs in dotted-quad form (default: 127.0.0.1). */
    readonly ipAddresses?: readonly string[];
    /** Subject CN (default: the capture hostname). */
    readonly commonName?: string;
    /** Leaf validity window in days (default 1 — capture certs are throwaway). */
    readonly validityDays?: number;
    /** RSA modulus length (default 2048 — the Chrome-verified posture). */
    readonly modulusLength?: number;
}

// --- DER builders (TLV, universal tags) ---------------------------------

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

function derLength(length: number): Uint8Array {
    if (length < 0x80) return new Uint8Array([length]);
    if (length < 0x100) return new Uint8Array([0x81, length]);
    return new Uint8Array([0x82, (length >> 8) & 0xff, length & 0xff]);
}

function derTagged(tag: number, content: Uint8Array): Uint8Array {
    return concatBytes(new Uint8Array([tag]), derLength(content.length), content);
}

function derSequence(...parts: readonly Uint8Array[]): Uint8Array {
    return derTagged(0x30, concatBytes(...parts));
}
function derSet(...parts: readonly Uint8Array[]): Uint8Array {
    return derTagged(0x31, concatBytes(...parts));
}
function derNull(): Uint8Array {
    return new Uint8Array([0x05, 0x00]);
}
function derBooleanTrue(): Uint8Array {
    return new Uint8Array([0x01, 0x01, 0xff]);
}
function derInteger(value: Uint8Array): Uint8Array {
    // DER minimal-length rule: a leading 0x00 octet is legal only to keep a
    // value positive (next octet's high bit set). Random serials can start
    // with 0x00 — padding zeros make the INTEGER non-minimal, and strict
    // X509 parsers (OpenSSL) reject the whole certificate for it.
    let start = 0;
    while (start + 1 < value.length && value[start] === 0x00 && (value[start + 1]! & 0x80) === 0) {
        start += 1;
    }
    const content = value.subarray(start);
    const needsPad = (content[0]! & 0x80) !== 0;
    return derTagged(0x02, needsPad ? concatBytes(new Uint8Array([0x00]), content) : content);
}
function derBitString(content: Uint8Array): Uint8Array {
    return derTagged(0x03, concatBytes(new Uint8Array([0x00]), content));
}
function derOctetString(content: Uint8Array): Uint8Array {
    return derTagged(0x04, content);
}
function derUtf8String(bytes: Uint8Array): Uint8Array {
    return derTagged(0x0c, bytes);
}
function derGeneralizedTime(text: string): Uint8Array {
    return derTagged(0x18, new TextEncoder().encode(text));
}
function derOid(oid: string): Uint8Array {
    const parts = oid.split(".").map((part) => Number.parseInt(part, 10));
    const first = parts[0]! * 40 + parts[1]!;
    const rest: number[] = [];
    for (const arc of parts.slice(2)) {
        if (arc === 0) {
            rest.push(0);
            continue;
        }
        const bytes: number[] = [];
        let value = arc;
        while (value > 0) {
            bytes.unshift((value & 0x7f) | (bytes.length === 0 ? 0 : 0x80));
            value >>= 7;
        }
        rest.push(...bytes);
    }
    return derTagged(0x06, new Uint8Array([first, ...rest]));
}
/** Context-specific primitive: `[n] IMPLICIT <content>`. */
function derImplicitOctetString(tag: number, content: Uint8Array): Uint8Array {
    return derTagged(0x80 | tag, content);
}
/** Context-specific explicit wrapper: `[n] EXPLICIT <content>`. */
function derExplicitTagged(tag: number, content: Uint8Array): Uint8Array {
    return derTagged(0xa0 | tag, content);
}

// --- OIDs ----------------------------------------------------------------

const OID = {
    sha256WithRSAEncryption: "1.2.840.113549.1.1.11",
    commonName: "2.5.4.3",
    subjectAltName: "2.5.29.17",
    keyUsage: "2.5.29.15",
    basicConstraints: "2.5.29.19",
} as const;

/** Format a Date as a DER GeneralizedTime string: `YYYYMMDDHHMMSSZ`. */
function toGeneralizedTime(date: Date): string {
    return date.toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z";
}

function derToPem(der: Uint8Array, label: string): string {
    const base64 = Buffer.from(der).toString("base64");
    const lines = [`-----BEGIN ${label}-----`];
    for (let i = 0; i < base64.length; i += 64) lines.push(base64.slice(i, i + 64));
    lines.push(`-----END ${label}-----`);
    return lines.join("\n");
}

const DEFAULT_DNS_NAMES = ["capture.test", "localhost"] as const;
const DEFAULT_IP_ADDRESSES = ["127.0.0.1"] as const;
const DEFAULT_COMMON_NAME = "capture.test";
const DEFAULT_VALIDITY_DAYS = 1;
const DEFAULT_MODULUS_LENGTH = 2048;

/**
 * Generate a fresh throwaway self-signed RSA certificate.
 *
 * Every call produces a new key pair and a random serial number, so no two
 * captures share key material.
 */
export function generateRsaSelfSignedCert(options: RsaCertOptions = {}): RsaSelfSignedCert {
    const dnsNames = options.dnsNames ?? DEFAULT_DNS_NAMES;
    const ipAddresses = options.ipAddresses ?? DEFAULT_IP_ADDRESSES;
    const commonName = options.commonName ?? DEFAULT_COMMON_NAME;
    const validityDays = options.validityDays ?? DEFAULT_VALIDITY_DAYS;
    const modulusLength = options.modulusLength ?? DEFAULT_MODULUS_LENGTH;

    // The `as const` literal keeps the encoding formats as literal types, so
    // `KeyPairExportResult` resolves privateKey to `string` (PEM) — no cast.
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
        modulusLength,
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    } as const);
    const spki = new Uint8Array(publicKey);

    const notBefore = new Date();
    const notAfter = new Date(notBefore.getTime() + validityDays * 24 * 60 * 60 * 1000);

    // Subject / issuer: CN=<capture hostname> (self-signed ⇒ issuer === subject).
    const cnValue = derUtf8String(new TextEncoder().encode(commonName));
    const name = derSequence(derSet(derSequence(derOid(OID.commonName), cnValue)));

    // SubjectAlternativeName entries: [2] DNS name, [7] raw 4-byte IP.
    const sanEntries: Uint8Array[] = [];
    for (const dns of dnsNames) {
        sanEntries.push(derImplicitOctetString(2, new TextEncoder().encode(dns)));
    }
    for (const ip of ipAddresses) {
        const octets = ip.split(".").map((part) => Number.parseInt(part, 10));
        sanEntries.push(derImplicitOctetString(7, new Uint8Array(octets)));
    }
    const sanExt = derSequence(derOid(OID.subjectAltName), derOctetString(derSequence(...sanEntries)));

    // KeyUsage: digitalSignature only — critical.
    const keyUsageExt = derSequence(
        derOid(OID.keyUsage),
        derBooleanTrue(),
        derOctetString(new Uint8Array([0x03, 0x02, 0x07, 0x80])),
    );

    // BasicConstraints: CA=false — critical.
    const basicConstraintsExt = derSequence(
        derOid(OID.basicConstraints),
        derBooleanTrue(),
        derOctetString(derSequence()),
    );

    // Random 8-byte positive serial (top bit clear keeps DER padding simple).
    const serialBytes = new Uint8Array(8);
    for (let i = 0; i < serialBytes.length; i += 1) {
        serialBytes[i] = Math.floor(Math.random() * 128);
    }
    const serial = derInteger(serialBytes);

    const signatureAlgorithm = derSequence(derOid(OID.sha256WithRSAEncryption), derNull());
    const validity = derSequence(
        derGeneralizedTime(toGeneralizedTime(notBefore)),
        derGeneralizedTime(toGeneralizedTime(notAfter)),
    );

    const tbs = derSequence(
        derExplicitTagged(0, derInteger(new Uint8Array([0x02]))), // [0] version = v3
        serial,
        signatureAlgorithm,
        name,
        validity,
        name,
        spki,
        derExplicitTagged(3, derSequence(sanExt, keyUsageExt, basicConstraintsExt)), // [3] extensions
    );

    // Self-sign the TBS with RSA PKCS#1 v1.5 over SHA-256.
    const signer = createSign("SHA256");
    signer.update(Buffer.from(tbs));
    const signature = new Uint8Array(signer.sign(privateKey));

    const certDer = derSequence(concatBytes(tbs, signatureAlgorithm, derBitString(signature)));
    const certPem = derToPem(certDer, "CERTIFICATE");

    const details: ServerCertificateDetails = {
        keyAlgorithm: "rsa",
        keyBits: modulusLength,
        subjectCn: commonName,
        sanDns: [...dnsNames],
        sanIps: [...ipAddresses],
        notBeforeIso: notBefore.toISOString(),
        notAfterIso: notAfter.toISOString(),
        serialNumberHex: Buffer.from(serialBytes).toString("hex"),
        fingerprintSha256Hex: createHash("sha256").update(Buffer.from(certDer)).digest("hex"),
    };
    return { certPem, keyPem: privateKey, certDer, details };
}

/**
 * Assert the generated key and certificate belong together (SPKI compare).
 * Used by tests; kept exported so the harness can sanity-check a cert pair
 * before starting the server.
 */
export function certMatchesKey(certPem: string, keyPem: string): boolean {
    const certKey = new X509Certificate(certPem);
    const certSpki = certKey.publicKey.export({ type: "spki", format: "pem" });
    const keySpki = createPublicKey(keyPem).export({ type: "spki", format: "pem" });
    return certSpki === keySpki;
}
