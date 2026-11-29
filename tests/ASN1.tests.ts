import { describe, expect, test } from "vitest";
import {
    decodeDERECDSASignature,
    decodeDERSubjectPublicKeyInfo
} from "@open-charging-cloud/chargy-core";

describe("ASN.1 DER decoder (src/ASN1.ts)", () => {

    test("decodes a standard P-256 SubjectPublicKeyInfo", () => {

        const spkiHex =
            "3059301306072a8648ce3d020106082a8648ce3d030107034200" +
            "04" + "11".repeat(32) + "22".repeat(32);

        const decoded = decodeDERSubjectPublicKeyInfo(Buffer.from(spkiHex, "hex"));

        expect(decoded.algorithmOID).toBe("1.2.840.10045.2.1");
        expect(decoded.parameterOID).toBe("1.2.840.10045.3.1.7");
        expect(decoded.oids).toEqual([ "1.2.840.10045.2.1", "1.2.840.10045.3.1.7" ]);
        expect(decoded.unusedBits).toBe(0);
        expect(decoded.publicKey.length).toBe(65);
        expect(decoded.publicKey[0]).toBe(0x04);

    });

    test("decodes an Ed25519 SubjectPublicKeyInfo without parameter OID", () => {

        const spkiHex = "302a300506032b6570032100" + "ab".repeat(32);
        const decoded = decodeDERSubjectPublicKeyInfo(Buffer.from(spkiHex, "hex"));

        expect(decoded.algorithmOID).toBe("1.3.101.112");
        expect(decoded.parameterOID).toBeUndefined();
        expect(decoded.oids).toEqual([ "1.3.101.112" ]);
        expect(decoded.publicKey.length).toBe(32);

    });

    test("rejects SPKI with trailing bytes, unused bits, or non-minimal DER length", () => {

        const validEd25519 = Buffer.from("302a300506032b6570032100" + "ab".repeat(32), "hex");

        // Trailing garbage byte
        expect(() => decodeDERSubjectPublicKeyInfo(Buffer.concat([ validEd25519, Buffer.from([ 0x00 ]) ])))
            .toThrow(/trailing/i);

        // Non-zero unused bits in BIT STRING
        const badUnusedBits = Buffer.from("302a300506032b6570032101" + "ab".repeat(32), "hex");
        expect(() => decodeDERSubjectPublicKeyInfo(badUnusedBits)).toThrow(/unused bits/i);

        // Non-minimal long-form length (0x81 0x2a instead of 0x2a)
        const nonMinimalLength = Buffer.from("30812a300506032b6570032100" + "ab".repeat(32), "hex");
        expect(() => decodeDERSubjectPublicKeyInfo(nonMinimalLength)).toThrow(/non-minimal/i);

    });

    test("decodes a valid DER ECDSA signature", () => {

        // SEQUENCE { INTEGER 0x01, INTEGER 0x80 (encoded as 00 80) }
        const der = Buffer.from("300702010102020080", "hex");
        const sig = decodeDERECDSASignature(der);

        expect(sig.r).toBe(1n);
        expect(sig.s).toBe(0x80n);
        expect(sig.rHex).toBe("1");
        expect(sig.sHex).toBe("80");

    });

    test("rejects negative, zero, non-minimal, or trailing-data DER ECDSA signatures", () => {

        // Negative integer r (0x80 without leading 0x00)
        expect(() => decodeDERECDSASignature(Buffer.from("3006020180020101", "hex"))).toThrow(/negative/i);

        // Zero integer
        expect(() => decodeDERECDSASignature(Buffer.from("3006020100020101", "hex"))).toThrow(/positive/i);

        // Non-minimal leading zero (0x00 0x01)
        expect(() => decodeDERECDSASignature(Buffer.from("300702020001020101", "hex"))).toThrow(/non-minimal/i);

        // Trailing data
        expect(() => decodeDERECDSASignature(Buffer.from("3006020101020101ff", "hex"))).toThrow(/trailing/i);

    });

});
