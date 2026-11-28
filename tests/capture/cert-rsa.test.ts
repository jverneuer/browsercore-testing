/**
 * RSA certificate generator tests.
 *
 * The capture server's certificate is part of the Chrome-interop contract:
 * it must be RSA-2048 (ECDSA fails against real Chrome on this
 * Node/OpenSSL), cover the capture hostname SANs, and pair with its key.
 */

import { describe, expect, it, vi } from "vitest";
import { createHash, createPublicKey, X509Certificate } from "node:crypto";
import { certMatchesKey, generateRsaSelfSignedCert } from "../../tools/capture/cert-rsa.js";

describe("generateRsaSelfSignedCert", () => {
    it("generates an RSA-2048 private key in PKCS#8 PEM form", () => {
        const { keyPem } = generateRsaSelfSignedCert();
        const key = createPublicKey(keyPem);
        expect(key.asymmetricKeyType).toBe("rsa");
        expect(key.asymmetricKeyDetails?.["modulusLength"]).toBe(2048);
        expect(keyPem).toContain("-----BEGIN PRIVATE KEY-----");
    });

    it("covers the capture hostname, localhost and the loopback IP in the SANs", () => {
        const { certPem } = generateRsaSelfSignedCert();
        const cert = new X509Certificate(certPem);
        expect(cert.subjectAltName).toContain("DNS:capture.test");
        expect(cert.subjectAltName).toContain("DNS:localhost");
        expect(cert.subjectAltName).toContain("IP Address:127.0.0.1");
        expect(cert.subject).toContain("CN=capture.test");
    });

    it("produces a certificate whose public key matches the private key", () => {
        const { certPem, keyPem } = generateRsaSelfSignedCert();
        expect(certMatchesKey(certPem, keyPem)).toBe(true);
        // And detects a mismatched pair.
        const other = generateRsaSelfSignedCert();
        expect(certMatchesKey(certPem, other.keyPem)).toBe(false);
    });

    it("derives the certificate details carried into the manifest", () => {
        const { certPem, certDer, details } = generateRsaSelfSignedCert();
        const cert = new X509Certificate(certPem);
        expect(details.keyAlgorithm).toBe("rsa");
        expect(details.keyBits).toBe(2048);
        expect(details.subjectCn).toBe("capture.test");
        expect(details.sanDns).toEqual(["capture.test", "localhost"]);
        expect(details.sanIps).toEqual(["127.0.0.1"]);
        // Fingerprint: sha256 over the DER cert, matching Node's own digest.
        expect(details.fingerprintSha256Hex).toBe(
            createHash("sha256").update(Buffer.from(certDer)).digest("hex"),
        );
        expect(cert.fingerprint256.replaceAll(":", "").toLowerCase()).toBe(details.fingerprintSha256Hex);
        // Validity window is ~1 day and starts "now".
        const notBefore = new Date(details.notBeforeIso).getTime();
        const notAfter = new Date(details.notAfterIso).getTime();
        expect(notAfter - notBefore).toBe(24 * 60 * 60 * 1000);
        expect(Math.abs(Date.now() - notBefore)).toBeLessThan(60_000);
    });

    it("generates a fresh key pair and serial number per call", () => {
        const a = generateRsaSelfSignedCert();
        const b = generateRsaSelfSignedCert();
        expect(a.keyPem).not.toBe(b.keyPem);
        expect(a.details.serialNumberHex).not.toBe(b.details.serialNumberHex);
    });

    it("keeps the serial a minimally encoded DER INTEGER even for leading-zero randomness", () => {
        // Zeroing every random octet forces the worst case: a serial whose
        // DER INTEGER would carry padding zeros. Strict X509 parsers
        // (OpenSSL) reject non-minimal INTEGERs, so this pins the encoder
        // against the ~1/128-per-generation failure that regressed here.
        const randomSpy = vi.spyOn(Math, "random").mockReturnValue(0);
        try {
            const { certPem, details } = generateRsaSelfSignedCert();
            expect(details.serialNumberHex).toBe("0000000000000000");
            // Strict parse succeeds; the DER serial reads back minimal (0).
            const cert = new X509Certificate(certPem);
            expect(cert.serialNumber).toBe("0");
        } finally {
            randomSpy.mockRestore();
        }
    });

    it("accepts custom SANs, CN, validity and modulus", () => {
        const custom = generateRsaSelfSignedCert({
            dnsNames: ["example.test"],
            ipAddresses: ["10.1.2.3"],
            commonName: "example.test",
            validityDays: 7,
            modulusLength: 3072,
        });
        const cert = new X509Certificate(custom.certPem);
        expect(cert.subjectAltName).toContain("DNS:example.test");
        expect(cert.subjectAltName).toContain("IP Address:10.1.2.3");
        expect(custom.details.keyBits).toBe(3072);
        expect(custom.details.subjectCn).toBe("example.test");
        const validityMs = new Date(custom.details.notAfterIso).getTime() - new Date(custom.details.notBeforeIso).getTime();
        expect(validityMs).toBe(7 * 24 * 60 * 60 * 1000);
    });
});
