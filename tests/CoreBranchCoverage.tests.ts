import { readFileSync } from "node:fs";
import { describe, expect, test, vi } from "vitest";
import { DOMParser } from "@oozcitak/dom";
import { sha384, sha512 } from "@noble/hashes/sha2.js";
import Decimal from "decimal.js";
import {
    Alfen,
    AlfenCrypt01,
    ChargePoint,
    ChargePointCrypt01,
    Chargy,
    createCompatibleCurve,
    CreateWarning,
    decodeDERECDSASignature,
    decodeDERSubjectPublicKeyInfo,
    EMHCrypt01,
    generateSignatureKeyPair,
    getSignatureSuite,
    IsAChargeTransparencyRecord,
    isJSONLDObject,
    isPCDFText,
    JSONSignatureVerificationStatus,
    Mennekes,
    MennekesCrypt01,
    ocmfSessionMaterial,
    PCDF,
    PCDFCrypt01,
    readLiveLinkPublicKey,
    readPublicKey,
    SAFEXML,
    secp224k1,
    SetInt64D,
    SetUInt64D,
    signJSONMessage,
    SignMessage,
    WarningLevel,
    canonicalJSONBytes,
    canonicalJSONStringify,
    verifyDocumentSignatures,
    verifyDocumentSignaturesWithKeys,
    verifyEmbeddedSignatures,
    verifyJSONMessageSignatureResults,
    verifyJSONMessageSignatures,
    SessionVerificationResult,
    VerificationResult
} from "@open-charging-cloud/chargy-core";
import type {
    IAlfenMeasurementValue,
    IChargingSession,
    IEMHMeasurementValue,
    IMeasurementDetailModel,
    IMeasurementValue,
    IMennekesMeasurementValue,
    IPCDFMeasurementValue,
    SignedJSONMessage
} from "@open-charging-cloud/chargy-core";
import coreI18n from "../i18n.json";
import { createTestChargy } from "./chargyTestRuntime";

vi.stubGlobal("DOMParser", DOMParser);
vi.stubGlobal("window", { navigator: { language: "en-US" } });

function fixtureBytes(relativePath: string): Uint8Array {
    return new Uint8Array(readFileSync(new URL(`./fixtures/${relativePath}`, import.meta.url)));
}

function fixtureText(relativePath: string): string {
    return readFileSync(new URL(`./fixtures/${relativePath}`, import.meta.url), "utf8");
}

function makeChargy(): Chargy {
    return createTestChargy(Chargy, {
        i18n:        coreI18n,
        uiLanguages: ["en", "de"]
    });
}

function hexBytes(hex: string): Uint8Array {
    const clean = hex.replace(/\s+/g, "");
    const out   = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
}

describe("ASN.1 DER strict decoding branch coverage", () => {

    test("rejects malformed DER lengths and truncated elements", () => {
        expect(() => decodeDERSubjectPublicKeyInfo(new Uint8Array([]))).toThrow(/Truncated/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30"))).toThrow(/Truncated/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 80"))).toThrow(/Unsupported/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 85 01 02 03 04 05"))).toThrow(/Unsupported/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 81"))).toThrow(/Truncated/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 81 00"))).toThrow(/Non-minimal/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 82 01"))).toThrow(/Truncated/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 81 7f"))).toThrow(/Non-minimal/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 05 01 02"))).toThrow(/Truncated/);
    });

    test("rejects malformed SubjectPublicKeyInfo structures and OIDs", () => {
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("02 01 01"))).toThrow(/SEQUENCE/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 00 00"))).toThrow(/trailing data/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 03 02 01 01"))).toThrow(/AlgorithmIdentifier/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 05 30 03 02 01 01"))).toThrow(/OBJECT IDENTIFIER/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 04 30 02 06 00"))).toThrow(/Empty ASN.1 OBJECT IDENTIFIER/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 06 30 04 06 02 80 01"))).toThrow(/Non-minimal/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 05 30 03 06 01 81"))).toThrow(/Truncated/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 0f 30 0d 06 0b 81 ff ff ff ff ff ff ff ff ff 01"))).toThrow(/overflow/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 0a 30 08 06 02 2a 01 05 00 05 00"))).toThrow(/trailing parameters/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 09 30 07 06 02 2a 01 02 01 01"))).toThrow(/Unsupported AlgorithmIdentifier parameter/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 09 30 07 06 02 2a 01 05 01 00"))).toThrow(/Unsupported AlgorithmIdentifier parameter/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 09 30 04 06 02 2a 01 04 01 00"))).toThrow(/BIT STRING/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 0c 30 04 06 02 2a 01 03 02 00 aa 05 00"))).toThrow(/trailing fields/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 08 30 04 06 02 2a 01 03 00"))).toThrow(/BIT STRING is empty/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 0a 30 04 06 02 2a 01 03 02 01 aa"))).toThrow(/unused bits/);
        expect(() => decodeDERSubjectPublicKeyInfo(hexBytes("30 09 30 04 06 02 2a 01 03 01 00"))).toThrow(/no key material/);

        const keyMaterial  = new Uint8Array(130).fill(0xab);
        const bitStringLen = keyMaterial.length + 1;
        const algSeq       = hexBytes("30 06 06 02 01 02 05 00");
        const outerLen     = algSeq.length + 3 + bitStringLen;
        const spki         = new Uint8Array([
            0x30, 0x81, outerLen,
            ...algSeq,
            0x03, 0x81, bitStringLen, 0x00,
            ...keyMaterial
        ]);
        const decoded0 = decodeDERSubjectPublicKeyInfo(spki);
        expect(decoded0.algorithmOID).toBe("0.1.2");
        expect(decoded0.parameterOID).toBeUndefined();
        expect(decoded0.publicKey.length).toBe(130);

        const spkiArc2 = hexBytes("30 0a 30 04 06 02 58 03 03 02 00 ff");
        const decoded2 = decodeDERSubjectPublicKeyInfo(spkiArc2);
        expect(decoded2.algorithmOID).toBe("2.8.3");
    });

    test("rejects malformed ECDSA DER signatures", () => {
        expect(() => decodeDERECDSASignature(hexBytes("02 01 01"))).toThrow(/SEQUENCE/);
        expect(() => decodeDERECDSASignature(hexBytes("30 06 02 01 01 02 01 02 00"))).toThrow(/trailing data/);
        expect(() => decodeDERECDSASignature(hexBytes("30 06 04 01 01 02 01 02"))).toThrow(/INTEGER r/);
        expect(() => decodeDERECDSASignature(hexBytes("30 06 02 01 01 04 01 02"))).toThrow(/INTEGER s/);
        expect(() => decodeDERECDSASignature(hexBytes("30 09 02 01 01 02 01 02 02 01 03"))).toThrow(/trailing fields/);
        expect(() => decodeDERECDSASignature(hexBytes("30 05 02 00 02 01 01"))).toThrow(/Empty ASN.1 DER INTEGER/);
        expect(() => decodeDERECDSASignature(hexBytes("30 06 02 01 80 02 01 01"))).toThrow(/Negative ASN.1 DER INTEGER/);
        expect(() => decodeDERECDSASignature(hexBytes("30 07 02 02 00 7f 02 01 01"))).toThrow(/Non-minimal ASN.1 DER INTEGER/);
        expect(() => decodeDERECDSASignature(hexBytes("30 06 02 01 00 02 01 01"))).toThrow(/strictly positive/);

        const valid = decodeDERECDSASignature(hexBytes("30 08 02 02 00 81 02 02 00 ff"));
        expect(valid.r).toBe(0x81n);
        expect(valid.s).toBe(0xffn);
    });

});

describe("SignatureCrypto, secp224k1 and CryptoUtils branch coverage", () => {

    test("exercises NobleECDSA, NobleEdDSA and NobleMLDSA suites and error branches", () => {
        const msg = new TextEncoder().encode("metrological-payload");

        const p256Suite = getSignatureSuite("ECDSA-P256");
        const p256Key   = p256Suite.generateKeyPair();
        expect(p256Suite.isValidPrivateKey(p256Key.privateKey)).toBe(true);
        expect(p256Suite.isValidPublicKey(p256Suite.getPublicKey(p256Key.privateKey))).toBe(true);
        expect(() => p256Suite.sign(msg, p256Key.privateKey, { encoding: "raw" })).toThrow(/compact or DER/);
        const derSig = p256Suite.sign(msg, p256Key.privateKey, { extraEntropy: false });
        expect(p256Suite.verify(msg, derSig, p256Key.publicKey ?? new Uint8Array(), { encoding: "raw" })).toBe(false);
        expect(p256Suite.verify(msg, derSig, p256Key.publicKey ?? new Uint8Array())).toBe(true);

        const edCtxSuite = getSignatureSuite("Ed25519ctx");
        const edKey      = edCtxSuite.generateKeyPair();
        const ctx        = new TextEncoder().encode("ctx");
        expect(edCtxSuite.isValidPrivateKey(edKey.privateKey)).toBe(true);
        expect(edCtxSuite.isValidPublicKey(edCtxSuite.getPublicKey(edKey.privateKey))).toBe(true);
        expect(() => edCtxSuite.sign(msg, edKey.privateKey)).toThrow(/non-empty context/);
        expect(() => edCtxSuite.sign(msg, edKey.privateKey, { context: ctx, prehashed: true })).toThrow(/Ed25519ph/);
        expect(() => edCtxSuite.sign(msg, edKey.privateKey, { context: ctx, encoding: "der" })).toThrow(/raw encoding/);
        expect(() => edCtxSuite.sign(msg, edKey.privateKey, { context: ctx, extraEntropy: false })).toThrow(/extraEntropy/);
        const edSig = edCtxSuite.sign(msg, edKey.privateKey, { context: ctx });
        expect(edCtxSuite.verify(msg, edSig, edKey.publicKey ?? new Uint8Array(), { context: ctx })).toBe(true);

        const mlSuite = getSignatureSuite("ML-DSA-44");
        const mlKey   = mlSuite.generateKeyPair();
        expect(mlSuite.isValidPrivateKey(mlKey.privateKey)).toBe(true);
        expect(mlSuite.isValidPublicKey(mlSuite.getPublicKey(mlKey.privateKey))).toBe(true);
        expect(() => mlSuite.sign(msg, mlKey.privateKey, { prehashed: true })).toThrow(/pre-hash/);
        expect(() => mlSuite.sign(msg, mlKey.privateKey, { encoding: "der" })).toThrow(/raw encoding/);
        const mlSig = mlSuite.sign(msg, mlKey.privateKey, { context: ctx, extraEntropy: false });
        expect(mlSuite.verify(msg, mlSig, mlKey.publicKey ?? new Uint8Array(), { context: ctx })).toBe(true);
    });

    test("exercises CompatibleCurve and CompatiblePublicKey normalization & error paths", () => {
        const p256Curve = createCompatibleCurve("secp256r1");
        const p384Curve = createCompatibleCurve("p384");
        const p521Curve = createCompatibleCurve("p521");
        const p192Curve = createCompatibleCurve("secp192r1");
        expect(p384Curve).toBeDefined();
        expect(p521Curve).toBeDefined();

        const kp   = generateSignatureKeyPair("ECDSA-P256");
        const pub  = kp.publicKey ?? new Uint8Array();
        const hex  = Buffer.from(pub).toString("hex");
        const xHex = hex.slice(2, 66);
        const yHex = hex.slice(66);

        expect(() => p256Curve.keyFromPublic(hex, "base64")).toThrow(/hexadecimal/);
        expect(() => p256Curve.keyFromPublic("zz", "hex")).toThrow(/hexadecimal/);
        expect(() => p256Curve.keyFromPublic("04aabb", "hex")).toThrow(/SEC1/);
        expect(() => p256Curve.keyFromPublic({ x: "01", y: "01" }, "hex")).toThrow(/valid point/);

        const invalidP192 = p192Curve.keyFromPublic({ x: "01", y: "01" }, "hex");
        expect(invalidP192.validate().result).toBe(false);
        expect(invalidP192.verify("00".repeat(32), "00".repeat(48))).toBe(false);

        const keyFromXY  = p256Curve.keyFromPublic({ x: xHex, y: yHex }, "hex");
        const keyFromRaw = p256Curve.keyFromPublic(xHex + yHex, "hex");
        expect(keyFromXY.validate().result).toBe(true);
        expect(keyFromRaw.validate().result).toBe(true);

        const hash       = new Uint8Array(32).fill(0x11);
        const compactSig = getSignatureSuite("ECDSA-P256").sign(hash, kp.privateKey, { prehashed: true, encoding: "compact" });
        const compactHex = Buffer.from(compactSig).toString("hex");
        const rBytes     = compactSig.subarray(0, 32);
        const sBytes     = compactSig.subarray(32, 64);

        expect(keyFromXY.verify(hash, compactHex)).toBe(true);
        expect(keyFromXY.verify(hash, compactSig)).toBe(true);
        expect(keyFromXY.verify(hash, Array.from(compactSig))).toBe(true);
        expect(keyFromXY.verify(hash, { r: rBytes, s: sBytes })).toBe(true);
        expect(keyFromXY.verify(hash, { r: BigInt("0x" + compactHex.slice(0, 64)), s: BigInt("0x" + compactHex.slice(64)) })).toBe(true);
        expect(keyFromXY.verify(hash, { r: 1, s: 2 })).toBe(false);
        expect(keyFromXY.verify(hash, { r: { toString: (): string => "a" }, s: { toString: (): string => "b" } })).toBe(false);
        expect(() => keyFromXY.verify(hash, { r: null, s: 1 })).toThrow(/Invalid ECDSA signature component/);
        expect(() => keyFromXY.verify(hash, 12345)).toThrow(/Unsupported ECDSA signature/);
        expect(() => keyFromXY.verify(hash, { r: "ff".repeat(40), s: "01" })).toThrow(/does not fit/);
    });

    test("covers remaining secp224k1 boundary branches", () => {
        const curve = new secp224k1();
        const P     = 0xfffffffffffffffffffffffffffffffffffffffffffffffeffffe56dn;
        const Gx    = 0xa1455b334df099df30fc28a169a467e9e47075a90f7e650eb6b7a45cn;
        const Gy    = 0x7e089fed7fba344282cafbd6f7e319f7c0b0bd59e2ca4bdb556d61a5n;
        const negGy = P - Gy;

        expect(curve.validate(0n, 1n, 1n, [Gx, Gy])).toBe(false);
        expect(curve.validate(5n, 5n, 7n, [Gx, negGy])).toBe(false);
        expect(curve.isOnCurve([])).toBe(false);
        expect(curve.isOnCurve([-1n, Gy])).toBe(false);
        expect(curve.isOnCurve([P, Gy])).toBe(false);
    });

    test("covers CryptoUtils signing variants, failure statuses and canonicalJSON edge cases", async () => {
        expect(await signJSONMessage(null, [])).toBe(false);
        expect(await signJSONMessage({ a: 1 }, [])).toBe(false);
        expect(await signJSONMessage({ a: 1, signatures: "bad" as unknown as [] }, [generateSignatureKeyPair("ECDSA-P256")])).toBe(false);

        // Derived publicKey when omitted + legacy curve names + extraEntropy + ML-DSA-87
        for (const [alg, curveName] of [
            ["ECDSA-secp256k1", "secp256k1"],
            ["ECDSA-P256",      "secp256r1"],
            ["ECDSA-P384",      "secp384r1"],
            ["ECDSA-P521",      "secp521r1"]
        ] as const)
        {
            const generated = generateSignatureKeyPair(alg);
            const msg: SignedJSONMessage = { curve: curveName, v: 1 };
            expect(await signJSONMessage(msg, [{ algorithm: alg, privateKey: generated.privateKey }], {
                curve:           curveName,
                signatureFormat: "DER",
                extraEntropy:    false
            })).toBe(true);
            expect(await verifyJSONMessageSignatures(msg)).toBe(true);
        }

        const ml87Key = generateSignatureKeyPair("ML-DSA-87");
        const ml87Msg: SignedJSONMessage = { pq: "ml-dsa-87" };
        expect(await SignMessage(ml87Msg, ml87Key)).toBe(true);
        expect(await verifyJSONMessageSignatures(ml87Msg)).toBe(true);

        const nonCanonicalMsg: SignedJSONMessage = { z: 1, a: 2 };
        expect(await signJSONMessage(nonCanonicalMsg, [null, generateSignatureKeyPair("ECDSA-P256")], { canonical: false, curve: "unknown-fallback" })).toBe(true);
        expect(await verifyJSONMessageSignatures(nonCanonicalMsg, { canonical: false })).toBe(true);

        expect((await verifyJSONMessageSignatureResults(null)).status).toBe(JSONSignatureVerificationStatus.InvalidJSON);
        expect((await verifyJSONMessageSignatureResults({ a: 1 })).status).toBe(JSONSignatureVerificationStatus.MissingSignatures);
        expect((await verifyJSONMessageSignatureResults({ a: 1, signatures: "bad" as unknown as [] })).status).toBe(JSONSignatureVerificationStatus.InvalidSignaturesArray);
        expect((await verifyJSONMessageSignatureResults({ a: 1, signatures: [] })).status).toBe(JSONSignatureVerificationStatus.MissingSignatures);

        const badStruct = await verifyJSONMessageSignatureResults({
            a: 1,
            signatures: [null as unknown as NonNullable<SignedJSONMessage["signatures"]>[number]]
        });
        expect(badStruct.status).toBe(JSONSignatureVerificationStatus.False);
        expect(Object.values(badStruct.signatures)[0]?.status).toBe(JSONSignatureVerificationStatus.InvalidSignatureStructure);

        const badEnc = await verifyJSONMessageSignatureResults({
            a: 1,
            signatures: [{
                algorithm:    "ECDSA-P256",
                publicKey:    "not-valid-hex!",
                publicKeyHEX: "not-valid-hex!",
                signature:    "00",
                signatureHEX: "00"
            }]
        });
        expect(badEnc.status).toBe(JSONSignatureVerificationStatus.False);
        expect(Object.values(badEnc.signatures)[0]?.status).toBe(JSONSignatureVerificationStatus.InvalidSignatureEncoding);

        const badPubBytes = hexBytes("04" + "01".repeat(64));
        const badSigBytes = hexBytes("00".repeat(64));
        const badPubKey = await verifyJSONMessageSignatureResults({
            a: 1,
            signatures: [{
                algorithm:    "ECDSA-P256",
                publicKey:    Buffer.from(badPubBytes).toString("base64"),
                publicKeyHEX: Buffer.from(badPubBytes).toString("hex"),
                signature:    Buffer.from(badSigBytes).toString("base64"),
                signatureHEX: Buffer.from(badSigBytes).toString("hex")
            }]
        });
        expect(badPubKey.status).toBe(JSONSignatureVerificationStatus.False);
        expect(Object.values(badPubKey.signatures)[0]?.status).toBe(JSONSignatureVerificationStatus.InvalidPublicKey);

        // canonicalJSONStringify edge cases including circular refs & symbols
        expect(canonicalJSONStringify(-0)).toBe("0");
        expect(canonicalJSONStringify({ b: [1, true, null, "a\"b\\c\n\t"], a: "ok" })).toBe('{"a":"ok","b":[1,true,null,"a\\"b\\\\c\\n\\t"]}');
        expect(() => canonicalJSONStringify({ a: undefined })).toThrow();
        expect(() => canonicalJSONStringify(() => 1)).toThrow();
        expect(() => canonicalJSONStringify(1n)).toThrow();
        expect(() => canonicalJSONStringify(Symbol("s"))).toThrow();
        expect(() => canonicalJSONStringify(Number.NaN)).toThrow();
        expect(() => canonicalJSONStringify(Number.POSITIVE_INFINITY)).toThrow();
        const circular: Record<string, unknown> = {};
        circular["self"] = circular;
        expect(() => canonicalJSONStringify(circular)).toThrow(/Circular/);
        const symObj: Record<PropertyKey, unknown> = { a: 1 };
        symObj[Symbol("k")] = 2;
        expect(() => canonicalJSONStringify(symObj)).toThrow(/Symbol/);
    });

    test("covers isJSONLDObject type guard", () => {
        expect(isJSONLDObject({ "@context": "https://open.charging.cloud/contexts/CTR+json" })).toBe(true);
        expect(isJSONLDObject({ "@context": ["https://example.org/ctx"] })).toBe(true);
        expect(isJSONLDObject({ "@context": 42 })).toBe(false);
        expect(isJSONLDObject(null)).toBe(false);
        expect(isJSONLDObject([])).toBe(false);
        expect(isJSONLDObject("string")).toBe(false);
    });

});

describe("DocumentSignatures and LiveLinkPublicKeys branch coverage", () => {

    test("verifies P-384, P-521, Ed448, ML-DSA-44/65/87, SHA-384/512 keyIds, base64 encodings and rejects malformed inputs", () => {
        const suitesToTest = [
            { docAlg: "ECDSA-secp384r1-SHA384", noble: "ECDSA-P384", hashAlg: "SHA-384" },
            { docAlg: "ECDSA-secp521r1-SHA512", noble: "ECDSA-P521", hashAlg: "SHA-512" },
            { docAlg: "EdDSA-Ed448",            noble: "Ed448",      hashAlg: "SHA-256" },
            { docAlg: "ML-DSA-44",              noble: "ML-DSA-44",  hashAlg: "SHA-256" },
            { docAlg: "ML-DSA-65",              noble: "ML-DSA-65",  hashAlg: "SHA-256" },
            { docAlg: "ML-DSA-87",              noble: "ML-DSA-87",  hashAlg: "SHA-256" }
        ] as const;

        for (const item of suitesToTest)
        {
            const suite   = getSignatureSuite(item.noble);
            const kp      = suite.generateKeyPair();
            const pub     = kp.publicKey ?? new Uint8Array();
            const payload = {
                "@id":                   `doc-${item.docAlg}`,
                keyIdGeneration:         ["raw", item.hashAlg, "base64"],
                chargingStationOperator: {
                    publicKeys: [{
                        algorithm: item.docAlg,
                        encodings: ["raw", "base64"],
                        value:     Buffer.from(pub).toString("base64"),
                        keyUsage:  ["signing"]
                    }]
                }
            };
            const digest = item.hashAlg === "SHA-384"
                ? sha384(pub)
                : item.hashAlg === "SHA-512"
                    ? sha512(pub)
                    : new Uint8Array(0);
            const keyId = item.hashAlg === "SHA-256"
                ? undefined
                : Buffer.from(digest).toString("base64");

            if (keyId !== undefined)
            {
                const sigBytes = suite.sign(canonicalJSONBytes(payload), kp.privateKey);
                const doc = {
                    ...payload,
                    signatures: [{
                        keyId,
                        algorithm:  item.docAlg,
                        encodings:  ["base64"],
                        value:      Buffer.from(sigBytes).toString("base64"),
                        signedData: {
                            excludedProperties: ["signatures"]
                        }
                    }]
                };
                const res = verifyDocumentSignatures(doc);
                expect(res.status).toBe("allValid");
                expect(res.validCount).toBe(1);
            }
            else
            {
                const docBase = {
                    "@id":                   `doc-${item.docAlg}`,
                    keyIdGeneration:         ["raw", "base64"],
                    chargingStationOperator: {
                        publicKeys: [{
                            algorithm: item.docAlg,
                            encodings: ["raw", "base64"],
                            value:     Buffer.from(pub).toString("base64"),
                            keyUsage:  ["signing"]
                        }]
                    }
                };
                const sigBytes = suite.sign(canonicalJSONBytes(docBase), kp.privateKey);
                const doc = {
                    ...docBase,
                    signatures: [{
                        keyId:     Buffer.from(pub).toString("base64"),
                        algorithm: item.docAlg,
                        encodings: ["base64"],
                        value:     Buffer.from(sigBytes).toString("base64")
                    }]
                };
                const res = verifyDocumentSignatures(doc);
                expect(res.status).toBe("allValid");
            }
        }

        // Unsigned and unsupported signedData encodings / malformed public keys
        expect(verifyDocumentSignaturesWithKeys({ "@id": "u" }, []).status).toBe("unsigned");
        const badEncRes = verifyDocumentSignatures({
            "@id":                   "bad-enc",
            chargingStationOperator: {
                publicKeys: [
                    { algorithm: "", encodings: ["hex"], value: "aa" },
                    { algorithm: "ECDSA-secp256r1-SHA256", encodings: ["raw", "base64"], value: Buffer.from(hexBytes("04" + "01".repeat(64))).toString("base64"), keyUsage: ["signing"] }
                ]
            },
            signatures: [{
                keyId:      "missing",
                algorithm:  "ECDSA-secp256r1-SHA256",
                encodings:  ["hex"],
                value:      "00",
                signedData: { encodings: ["XML", "UTF-8"] }
            }]
        });
        expect(badEncRes.signatures[0]?.status).toBe("unsupportedAlgorithm");
    });

    test("covers LiveLinkPublicKeys invalid base64, COSE keyType mismatch, off-curve EC2, unknown ECPoint curve", () => {
        // Invalid base64 & base64url
        expect(readPublicKey("!!!not-base64!!!", ["SubjectPublicKeyInfo", "DER", "base64"]).keyHex).toBeUndefined();
        expect(readPublicKey("+++not-url+++",    ["SubjectPublicKeyInfo", "DER", "base64url"]).keyHex).toBeUndefined();
        // Invalid hex, unknown encodings, and empty encodings (verbatim fallback)
        expect(readPublicKey("zzzz", ["SubjectPublicKeyInfo", "DER", "hex"]).keyHex).toBeUndefined();
        expect(readPublicKey("aabb", ["SubjectPublicKeyInfo", "DER", "rot13"]).keyHex).toBeUndefined();
        expect(readPublicKey("aabb", []).keyHex).toBe("aabb");
        // ECPoint without known curve in algorithm
        expect(readPublicKey("04" + "11".repeat(64), ["ECPoint", "hex"], "UnknownCurve").keyHex).toBeUndefined();

        // COSE symmetric key (kty = 4) rejected: CBOR { 1: 4, -1: h'11...11'(16) }
        const symCOSE = "a201042050" + "11".repeat(16);
        expect(readPublicKey(symCOSE, ["COSE_Key", "CBOR", "hex"]).keyHex).toBeUndefined();

        // COSE OKP key with EC2 curve (crv = 1 P-256) rejected: CBOR { 1: 1, -1: 1, -2: h'11...11'(32) }
        const mismatchCOSE = "a301012001215820" + "11".repeat(32);
        expect(readPublicKey(mismatchCOSE, ["COSE_Key", "CBOR", "hex"]).keyHex).toBeUndefined();

        // COSE EC2 key with off-curve point rejected: CBOR { 1: 2, -1: 1, -2: h'01..'(32), -3: h'01..'(32) }
        const offCurveCOSE = "a401022001215820" + "01".repeat(32) + "225820" + "01".repeat(32);
        expect(readPublicKey(offCurveCOSE, ["COSE_Key", "CBOR", "hex"]).keyHex).toBeUndefined();
    });

});

describe("PCDF and SAFE_XML manipulation & error branch coverage", () => {

    test("covers PCDF parsing, validation, DER signature, and error branches", async () => {
        const chargy = makeChargy();
        const pcdf   = new PCDF(chargy);
        const raw    = fixtureText("PCDF/pcdf-valid-session-01.pcdf").trim();

        expect(isPCDFText(undefined)).toBe(false);
        expect(isPCDFText(`"${raw}"`)).toBe(true);

        // Quoted input accepted
        const quotedRes = await pcdf.TryToParsePCDFDocument(`"${raw}"`);
        expect(IsAChargeTransparencyRecord(quotedRes)).toBe(true);

        // Mismatched external public key rejected
        const wrongKey = await pcdf.TryToParsePCDFDocument(raw, "04" + "aa".repeat(64));
        expect(IsAChargeTransparencyRecord(wrongKey)).toBe(false);
        if (!IsAChargeTransparencyRecord(wrongKey))
            expect(wrongKey.status).toBe(SessionVerificationResult.InvalidPublicKey);

        // Malformed PCDF cases: missing SG, duplicate/missing fields, invalid dates/durations/energies/session/PK/SG
        const badInputs = [
            "128;0;ST:240101120000",
            raw.replace("(HW:", "(XX:"),
            raw.replace(/\(CS:[^)]+\)/, "(CS:zzzz)"),
            raw.replace(/\(HW:[^)]+\)/, "(HW:SHORT)"),
            raw.replace(/\(PK:[^)]+\)/, "(PK:nothex!)"),
            raw.replace(/\(PK:[^)]+\)/, "(PK:04aabb)"),
            raw.replace(/\(PK:[^)]+\)/, "(PK:" + "02" + "11".repeat(64) + ")"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:020101)"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:30020201)"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:3004040101)"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:3083010101)"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:3008020100020100)"),
            raw.replace(/\(SG:[^)]+\)/, "(SG:3006020101020101ff)"),
            raw.replace(/\(ST:[^)]+\)/, "(ST:bad)"),
            raw.replace(/\(ST:[^)]+\)/, "(ST:180101120000)"),
            raw.replace(/\(ST:[^)]+\)/, "(ST:240230120000)"),
            raw.replace(/\(CT:[^)]+\)/, "(CT:200101000000)"),
            raw.replace(/\(CD:[^)]+\)/, "(CD:009999)"),
            raw.replace(/\(CD:[^)]+\)/, "(CD:abc)"),
            raw.replace(/\(TV:[^)]+\)/, "(TV:2)"),
            raw.replace(/\(CSC:[^)]+\)/, "(CSC:abc)"),
            raw.replace(/\(RV:[^)]+\)/, "(RV:abc)"),
            raw.replace(/\(SI:[^)]+\)/, "(SI:onlyone)"),
            raw.replace(/\(SI:[^)]+\)/, "(SI:tag*9*tx)")
        ];
        for (const bad of badInputs)
        {
            const res = await pcdf.TryToParsePCDFDocument(bad);
            expect(IsAChargeTransparencyRecord(res)).toBe(false);
        }

        // Tampered PCDF payload (valid syntax/fields, altered reading value -> InvalidSignature)
        const tampered = raw.replace(/\(RV:0000\.001\*kWh\)/, "(RV:9999.999*kWh)");
        const tamperedTarget = tampered === raw
            ? raw.replace(/\(RV:(\d{4}\.\d{3})\*kWh\)/, "(RV:9999.999*kWh)")
            : tampered;
        const tamperedRes = await pcdf.TryToParsePCDFDocument(tamperedTarget);
        expect(IsAChargeTransparencyRecord(tamperedRes)).toBe(true);
        if (IsAChargeTransparencyRecord(tamperedRes))
        {
            const session = tamperedRes.chargingSessions?.[0];
            expect(session).toBeDefined();
            if (session !== undefined)
            {
                const verifySess = await new PCDFCrypt01(chargy).VerifyChargingSession(session);
                expect(verifySess.status).toBe(SessionVerificationResult.InvalidSignature);
            }
        }

        // Direct PCDFCrypt01 null-document & missing-measurement branches
        const crypt = new PCDFCrypt01(chargy);
        const nullDocVal: IPCDFMeasurementValue = { timestamp: "", value: new Decimal(0) };
        const verifyRes = await crypt.VerifyMeasurement(nullDocVal);
        expect(verifyRes.status).toBe(VerificationResult.InvalidMeasurement);
        expect(await crypt.BuildMeasurementDetails(nullDocVal)).toBeInstanceOf(Error);
        const emptySess = await crypt.VerifyChargingSession({ "@id": "empty", measurements: [] });
        expect(emptySess.status).toBe(SessionVerificationResult.InvalidSessionFormat);
    });

    test("covers SAFE_XML error and malformed container branches", async () => {
        const chargy = makeChargy();
        const safe   = new SAFEXML(chargy);

        const badXmlCases = [
            "<notSafe/>",
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><chargingStation/><chargingStation/></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="UNKNOWN">abc</signedData></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value/></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="plain">a</signedData></value><value><signedData format="ALFEN" encoding="plain">b</signedData></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="plain">a</signedData></value><value><signedData format="OCMF" encoding="base64">Yg==</signedData></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="plain">   </signedData></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="plain">a</signedData><publicKey encoding="hex">aa</publicKey></value><value><signedData format="OCMF" encoding="plain">b</signedData><publicKey encoding="base64">aa</publicKey></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="plain">a</signedData><publicKey encoding="hex">aa</publicKey></value><value><signedData format="OCMF" encoding="plain">b</signedData><publicKey encoding="hex">bb</publicKey></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"><value><signedData format="OCMF" encoding="rot13">abc</signedData></value></values>',
            '<values xmlns="http://www.safe-ev.de/spec/safe-transparencysoftware"></values>'
        ];

        for (const xml of badXmlCases)
        {
            const doc = new DOMParser().parseFromString(xml, "text/xml");
            const res = await safe.tryToParseSAFEXML(doc);
            expect(IsAChargeTransparencyRecord(res)).toBe(false);
        }

        // SAFE XML metadata & encoding paths (firmware, geoLocation, connector, base32/base64/hex)
        const metaXml = `<?xml version="1.0" encoding="UTF-8"?>
<values>
  <chargingStation id="DE*TEST*CS1" xmlns="https://open.charging.cloud/CTR/2020/01">
    <firmware><version>1.2.3</version><checksum>deadbeef</checksum></firmware>
    <geoLocation><latitude>50.38</latitude><longitude>10.43</longitude></geoLocation>
    <EVSE id="DE*TEST*E1">
      <connector id="1"><type>Type-2</type></connector>
    </EVSE>
  </chargingStation>
  <value><signedData format="edl_40_p" encoding="hex">deadbeef</signedData></value>
</values>`;
        const metaDoc = new DOMParser().parseFromString(metaXml, "text/xml");
        const infos = SAFEXML.ParseContainerInfos(metaDoc, chargy);
        expect(infos.chargingStations?.[0]?.firmware?.version).toBe("1.2.3");
        expect(infos.chargingStations?.[0]?.firmware?.checksum).toBe("deadbeef");
        expect(infos.chargingStations?.[0]?.geoLocation?.lat).toBeCloseTo(50.38);
        expect(infos.chargingStations?.[0]?.EVSEs?.[0]?.connectors?.[0]?.type).toBe("Type-2");

        // Also exercise base64 and base32 decoding paths in tryToParseSAFEXML
        for (const [enc, val] of [
            ["base64", Buffer.from("OCMF|{}|{}").toString("base64")],
            ["base32", "JBSWY3DPEBLW64TMMQ======"],
            ["hex",    "4f434d46"]
        ] as const)
        {
            const encXml = `<values><value><signedData format="OCMF" encoding="${enc}">${val}</signedData></value></values>`;
            const encDoc = new DOMParser().parseFromString(encXml, "text/xml");
            expect(await safe.tryToParseSAFEXML(encDoc)).toBeDefined();
        }
    });

});

describe("Round 3 format manipulation, status flags & verifier error branch coverage", () => {

    test("covers ChargePoint Format 1 parsing and ChargePointCrypt01 multi-curve verification & error paths", async () => {
        const chargy = makeChargy();
        const cp     = new ChargePoint(chargy);

        // Non-object input rejected
        expect(IsAChargeTransparencyRecord(cp.TryToParseChargepointFormat(null))).toBe(false);
        expect(IsAChargeTransparencyRecord(cp.TryToParseChargepointFormat({}))).toBe(false);

        // Format 1 complete structure
        const format1 = {
            company_name:    "ChargePoint EU QA EUR",
            display_unit:    3600,
            energy: [
                {
                    active_charging: 0,
                    duration:        421,
                    end_time:        1543841929,
                    end_time_utc:    1543838329,
                    line_item_cost:  0,
                    seq_num:         1,
                    start_time:      1543841508,
                    start_time_utc:  1543837908,
                    type:            "ENERGY",
                    unit_price:      "0.05000",
                    units:           0.059
                },
                {
                    duration:        421,
                    energy_subtotal: 0,
                    seq_num:         "SUBTOTAL",
                    type:            "ENERGY",
                    units:           0.059
                }
            ],
            flat: [{ flat_fee: 0, flat_fee_subtotal: 0, numSubSessions: 1, type: "FLAT" }],
            minMaxAdj: [{ session_length: 0, session_min: 0.07, session_min_adjustment: 0.06, session_total: 0.01, type: "SESS_MIN_ADJ" }],
            parking: [
                {
                    duration:       421,
                    end_time:       1543841929,
                    end_time_utc:   1543838329,
                    line_item_cost: 0.01,
                    overstay:       0,
                    seq_num:        1,
                    start_time:     1543841508,
                    start_time_utc: 1543837908,
                    type:           "PARKING",
                    unit_price:     "0.10",
                    units:          421
                }
            ],
            subtotal:                   0.07,
            subtotal_before_adjustment: 0.01,
            tax: [{ tax: 0.01, taxPercent: "19.0000", taxRuleName: "MwSt.", type: "TAX" }],
            totalAmount:                0.08,
            additional_info: {
                outlet:             2,
                session_id:         2,
                station_mac:        "0024:b100:0002:e300",
                driver_info:        "urn:nema:5evse:dn:v1:chargepoint.com:cdid:cncp000009afd2",
                meter_serial:       "240008S",
                currency_code:      "EUR",
                meter_startreading: 3078,
                meter_endreading:   3137,
                energy_units:       "Wh"
            }
        };
        const parsed1 = cp.TryToParseChargepointFormat(format1);
        expect(IsAChargeTransparencyRecord(parsed1)).toBe(true);

        // Format 1 with invalid additional_info triggers catch branch
        expect(IsAChargeTransparencyRecord(cp.TryToParseChargepointFormat({ ...format1, additional_info: "bad" }))).toBe(false);

        // ChargePointCrypt01 multi-curve verification (P-256, P-384, P-521 valid + tampered, missing ctr, missing public keys)
        const cpCrypt = new ChargePointCrypt01(chargy);
        const noCtrRes = await cpCrypt.VerifyChargingSession({ "@id": "no-ctr" });
        expect(noCtrRes.status).toBe(SessionVerificationResult.InvalidSignature);

        const noKeyRes = await cpCrypt.VerifyChargingSession({
            "@id":      "no-key",
            ctr:        { "@id": "c", "@context": "c", certainty: 1, publicKeys: [] },
            original:   Buffer.from("hello").toString("base64"),
            signature:  { r: "01", s: "01" }
        });
        expect(noKeyRes.status).toBe(SessionVerificationResult.PublicKeyNotFound);

        const curveCases: Array<{ cpAlg: "secp256r1" | "secp384r1" | "secp521r1"; suiteAlg: "ECDSA-P256" | "ECDSA-P384" | "ECDSA-P521" }> = [
            { cpAlg: "secp256r1", suiteAlg: "ECDSA-P256" },
            { cpAlg: "secp384r1", suiteAlg: "ECDSA-P384" },
            { cpAlg: "secp521r1", suiteAlg: "ECDSA-P521" }
        ];
        for (const item of curveCases)
        {
            const kp       = generateSignatureKeyPair(item.suiteAlg);
            const suite    = getSignatureSuite(item.suiteAlg);
            const text     = `chargepoint-${item.cpAlg}-payload`;
            const derSig   = suite.sign(new TextEncoder().encode(text), kp.privateKey);
            const pubBytes = kp.publicKey;
            expect(pubBytes).toBeDefined();
            const pubHex   = Buffer.from(pubBytes ?? new Uint8Array(0)).toString("hex");

            const session: IChargingSession = {
                "@id":     `cp-${item.cpAlg}`,
                EVSEId:    "0024:b100-1",
                original:  Buffer.from(text).toString("base64"),
                signature: Buffer.from(derSig).toString("hex"),
                ctr: {
                    "@id":      "ctr",
                    "@context": "ctr",
                    certainty:  1,
                    publicKeys: [{
                        "@id":       "0024b100_1",
                        algorithm:   item.cpAlg,
                        value:       pubHex,
                        description: { en: "test" }
                    }]
                }
            };
            const validRes = await cpCrypt.VerifyChargingSession(session);
            expect(validRes.status).toBe(SessionVerificationResult.ValidSignature);

            // Tampered payload fails verification
            const badSession: IChargingSession = {
                ...session,
                original: Buffer.from(text + "!").toString("base64")
            };
            const badRes = await cpCrypt.VerifyChargingSession(badSession);
            expect(badRes.status).toBe(SessionVerificationResult.InvalidSignature);
        }
    });

    test("covers Alfen error branches, status bitmasks and verification failures", async () => {
        const chargy = makeChargy();
        const alfen  = new Alfen(chargy);

        // Parse invalid Alfen inputs (wrong element count, invalid format id, inconsistent public key)
        expect(IsAChargeTransparencyRecord(alfen.TryToParseALFENFormat("bad;data", {}))).toBe(false);
        expect(IsAChargeTransparencyRecord(alfen.TryToParseALFENFormat("XX;0;3;AA;BB;CC", {}))).toBe(false);

        // Extract valid Alfen signedData lines from fixture and test tampering / field mismatch
        const xmlText = fixtureText("ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml");
        const doc     = new DOMParser().parseFromString(xmlText, "text/xml");
        const rawLines = Array.from(doc.getElementsByTagName("signedData")).map(el => el.textContent.trim());
        expect(rawLines.length).toBeGreaterThanOrEqual(2);

        // String-joined input (covers typeof Content === 'string')
        const fromString = alfen.TryToParseALFENFormat(rawLines.join("\n"), {
            warnings: [CreateWarning({ en: "w" })]
        });
        expect(IsAChargeTransparencyRecord(fromString)).toBe(true);

        // Inconsistent public key between lines
        const parts1 = (rawLines[1] ?? "").split(";");
        if (parts1.length >= 6)
        {
            const altKey = (parts1[3] ?? "").startsWith("A") ? "B" + (parts1[3] ?? "").slice(1) : "A" + (parts1[3] ?? "").slice(1);
            const mismatched = [rawLines[0] ?? "", [parts1[0], parts1[1], parts1[2], altKey, parts1[4], parts1[5]].join(";")];
            expect(IsAChargeTransparencyRecord(alfen.TryToParseALFENFormat(mismatched, {}))).toBe(false);
        }

        // Exercise AlfenCrypt01 error branches and all status bitmask flags via BuildMeasurementDetails
        const alfenCrypt = new AlfenCrypt01(chargy);
        expect((await alfenCrypt.VerifyChargingSession({ "@id": "empty", measurements: [] })).status).toBe(SessionVerificationResult.UnknownSessionFormat);
        const orphanAlfenVal: IAlfenMeasurementValue = {
            timestamp:     "",
            value:         new Decimal(0),
            statusMeter:   "0000",
            statusAdapter: "0000",
            secondsIndex:  0,
            sessionId:     "0",
            paginationId:  0
        };
        expect((await alfenCrypt.VerifyMeasurement(orphanAlfenVal)).status).toBe(VerificationResult.InvalidMeasurement);
        expect(await alfenCrypt.BuildMeasurementDetails(orphanAlfenVal)).toBeInstanceOf(Error);

        const alfenParsed = await chargy.DetectAndConvertContentFormat([{
            name: "alfen.xml",
            type: "application/xml",
            data: fixtureBytes("ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml")
        }]);
        expect(IsAChargeTransparencyRecord(alfenParsed)).toBe(true);
        if (IsAChargeTransparencyRecord(alfenParsed) && alfenParsed.chargingSessions?.[0] !== undefined)
        {
            const session = alfenParsed.chargingSessions[0];
            const val0 = session.measurements?.[0]?.values[0] as IAlfenMeasurementValue | undefined;
            if (val0 !== undefined)
            {
                const resValid = await alfenCrypt.VerifyChargingSession(session);
                expect(resValid.status).toBe(SessionVerificationResult.ValidSignature);

                // Exercise all meter & adapter status bits (0xffff) in BuildMeasurementDetails
                // The link to the measurement is not enumerable: a spread copies the data only.
                const statusClone: IAlfenMeasurementValue = {
                    ...val0,
                    measurement:   val0.measurement,
                    statusMeter:   "ffff",
                    statusAdapter: "ffff"
                };
                const statusModel = await alfenCrypt.BuildMeasurementDetails(statusClone);
                expect(statusModel).not.toBeInstanceOf(Error);

                // Tamper measurement value -> InvalidSignature
                const origVal = val0.value;
                val0.value = origVal.plus(1);
                const resTampered = await alfenCrypt.VerifyChargingSession(session);
                expect(resTampered.status).toBe(SessionVerificationResult.InvalidSignature);
                val0.value = origVal;

                // Remove public keys -> PublicKeyNotFound
                const meter = alfenParsed.chargingPools?.[0]?.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0];
                if (meter !== undefined)
                {
                    const savedKeys = meter.publicKeys;
                    meter.publicKeys = [];
                    const noKeyRes = await alfenCrypt.VerifyMeasurement(val0);
                    expect(noKeyRes.status).toBe(VerificationResult.PublicKeyNotFound);
                    meter.publicKeys = savedKeys;
                }

                // Unknown meter id -> EnergyMeterNotFound
                if (val0.measurement !== undefined)
                {
                    const savedMeterId = val0.measurement.energyMeterId;
                    val0.measurement.energyMeterId = "NONEXISTENT-METER";
                    const noMeterRes = await alfenCrypt.VerifyMeasurement(val0);
                    expect(noMeterRes.status).toBe(VerificationResult.EnergyMeterNotFound);
                    val0.measurement.energyMeterId = savedMeterId;
                }
            }
        }
    });

    test("covers EMHCrypt01 tampering, status flags and missing-key/meter branches", async () => {
        const chargy   = makeChargy();
        const emhCrypt = new EMHCrypt01(chargy);

        expect((await emhCrypt.VerifyChargingSession({ "@id": "empty", measurements: [] })).status).toBe(SessionVerificationResult.UnknownSessionFormat);
        const orphanVal: IEMHMeasurementValue = {
            timestamp:    "",
            value:        new Decimal(0),
            infoStatus:   "00",
            secondsIndex: 0,
            paginationId: "0",
            logBookIndex: "0"
        };
        expect((await emhCrypt.VerifyMeasurement(orphanVal)).status).toBe(VerificationResult.InvalidMeasurement);

        const parsed = await chargy.DetectAndConvertContentFormat([{
            name: "emh.chargy",
            type: "application/json",
            data: fixtureBytes("chargeIT/chargeIT-Testdata-02.chargy")
        }]);
        expect(IsAChargeTransparencyRecord(parsed)).toBe(true);
        if (IsAChargeTransparencyRecord(parsed) && parsed.chargingSessions?.[0] !== undefined)
        {
            const session = parsed.chargingSessions[0];
            const val0 = session.measurements?.[0]?.values[0] as IEMHMeasurementValue | undefined;
            if (val0 !== undefined)
            {
                // Exercise all status bits (0xff) via BuildMeasurementDetails
                // The link to the measurement is not enumerable: a spread copies the data only.
                const statusClone: IEMHMeasurementValue = {
                    ...val0,
                    measurement: val0.measurement,
                    infoStatus: "ff"
                };
                expect(await emhCrypt.BuildMeasurementDetails(statusClone)).not.toBeInstanceOf(Error);

                // Tamper value -> InvalidSignature
                const origVal = val0.value;
                val0.value = origVal.plus(10);
                expect((await emhCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.InvalidSignature);
                val0.value = origVal;

                // Missing public keys -> PublicKeyNotFound; bad key -> InvalidPublicKey
                const meter = parsed.chargingPools?.[0]?.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0];
                if (meter !== undefined)
                {
                    const savedKeys = meter.publicKeys;
                    meter.publicKeys = [];
                    expect((await emhCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.PublicKeyNotFound);
                    meter.publicKeys = [{ "@id": "bad", algorithm: "secp192r1", value: "04" + "01".repeat(48), description: { en: "bad" } }];
                    expect((await emhCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.InvalidPublicKey);
                    meter.publicKeys = savedKeys;
                }

                // Missing meter -> EnergyMeterNotFound
                if (val0.measurement !== undefined)
                {
                    const savedMeterId = val0.measurement.energyMeterId;
                    val0.measurement.energyMeterId = "MISSING-EMH";
                    expect((await emhCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.EnergyMeterNotFound);
                    val0.measurement.energyMeterId = savedMeterId;
                }
            }
        }
    });

    test("covers Mennekes XML error, law-check and tampering branches", async () => {
        const chargy   = makeChargy();
        const mennekes = new Mennekes(chargy);
        const xmlText  = fixtureText("Mennekes/test1.xml");

        // Empty / invalid XML roots
        for (const badXml of [
            "<NotMennekes/>",
            "<Billing/>",
            "<Billing><ChargingProcesses/></Billing>"
        ])
        {
            const doc = new DOMParser().parseFromString(badXml, "text/xml");
            expect(IsAChargeTransparencyRecord(await mennekes.tryToParseMennekesXML(doc))).toBe(false);
        }

        // Tamper Mennekes signature & law-check errors (eventCounter mismatch, reversed pagination/energy)
        const parsed = await chargy.DetectAndConvertContentFormat([{
            name: "mennekes.xml",
            type: "application/xml",
            data: new TextEncoder().encode(xmlText)
        }]);
        expect(IsAChargeTransparencyRecord(parsed)).toBe(true);
        if (IsAChargeTransparencyRecord(parsed) && parsed.chargingSessions?.[0] !== undefined)
        {
            const mCrypt = new MennekesCrypt01(chargy);
            expect((await mCrypt.VerifyChargingSession({ "@id": "empty", measurements: [] })).status).toBe(SessionVerificationResult.UnknownSessionFormat);

            const session = parsed.chargingSessions[0];
            const meas    = session.measurements?.[0];
            const val0    = meas?.values[0] as IMennekesMeasurementValue | undefined;
            if (meas !== undefined && val0 !== undefined)
            {
                // Tamper value -> InvalidSignature
                const origVal = val0.value;
                val0.value = origVal.plus(5);
                const badSess = await mCrypt.VerifyChargingSession(session);
                expect(badSess.status).toBe(SessionVerificationResult.InvalidSignature);
                val0.value = origVal;

                // Law check error: eventCounter mismatch
                const val1 = meas.values[1] as IMennekesMeasurementValue | undefined;
                if (val1 !== undefined)
                {
                    const savedEv = val1.eventCounter;
                    val1.eventCounter = val0.eventCounter + 99;
                    expect((await mCrypt.VerifyChargingSession(session)).status).not.toBe(SessionVerificationResult.ValidSignature);
                    val1.eventCounter = savedEv;
                }

                // Bad public key length -> InvalidPublicKey; missing public key -> PublicKeyNotFound; missing meter -> EnergyMeterNotFound
                const meter = parsed.chargingPools?.[0]?.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0];
                if (meter !== undefined)
                {
                    const savedKeys = meter.publicKeys;
                    meter.publicKeys = [{ "@id": "short", algorithm: "secp192r1", value: "aabb", description: { en: "short" } }];
                    expect((await mCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.InvalidPublicKey);
                    meter.publicKeys = [];
                    expect((await mCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.PublicKeyNotFound);
                    meter.publicKeys = savedKeys;
                }
                const savedMeterId = meas.energyMeterId;
                meas.energyMeterId = "MISSING-MENNEKES";
                expect((await mCrypt.VerifyMeasurement(val0)).status).toBe(VerificationResult.EnergyMeterNotFound);
                meas.energyMeterId = savedMeterId;
            }
        }
    });

    test("covers remaining LiveLinkPublicKeys, DocumentSignatures and MeterKeyVerification edge cases", () => {
        expect(readLiveLinkPublicKey({ value: "" })).toBeUndefined();
        expect(readLiveLinkPublicKey({ value: "aabb", encodings: [123] })?.keyHex).toBeUndefined();

        // Embedded signatures empty/unsigned branch
        expect(verifyEmbeddedSignatures({ "@id": "e" }, { "@id": "p" }).status).toBe("unsigned");

        // ocmfSessionMaterial error branches
        expect(() => ocmfSessionMaterial({ "@id": "s", measurements: [] })).toThrow();
        expect(() => ocmfSessionMaterial({
            "@id": "s",
            measurements: [{
                name:          "energy",
                obis:          "1-0:1.8.0",
                scale:         0,
                energyMeterId: "M1",
                values:        [{ timestamp: "", value: new Decimal(0) }]
            }]
        })).toThrow();
    });

});

describe("BuildMeasurementDetails and tampering branch coverage across all verifiers", () => {

    async function assertDetailsForFixture(fileName: string, data: Uint8Array, mimeType: string): Promise<void> {
        const chargy = makeChargy();
        const result = await chargy.DetectAndConvertContentFormat([{ name: fileName, type: mimeType, data }]);
        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            return;

        const sessions = result.chargingSessions ?? [];
        expect(sessions.length).toBeGreaterThan(0);

        let inspected = 0;
        for (const session of sessions)
        {
            for (const measurement of session.measurements ?? [])
            {
                for (const value of measurement.values)
                {
                    if (value.method === undefined)
                        continue;

                    const model = await value.method.BuildMeasurementDetails(value);
                    expect(model).not.toBeInstanceOf(Error);
                    const detail = model as IMeasurementDetailModel;
                    expect(detail.intro.methodName.length).toBeGreaterThan(0);
                    expect(detail.hashedPlainText.value.length).toBeGreaterThanOrEqual(0);
                    inspected++;

                    for (const altStatus of [
                        VerificationResult.InvalidSignature,
                        VerificationResult.InvalidPublicKey,
                        VerificationResult.PublicKeyNotFound,
                        VerificationResult.EnergyMeterNotFound,
                        VerificationResult.UnknownCTRFormat
                    ])
                    {
                        // The link to the measurement is not enumerable: a spread copies the data only.
                        const invalidClone: IMeasurementValue = {
                            ...value,
                            measurement: value.measurement,
                            result: value.result !== undefined
                                ? { ...value.result, status: altStatus }
                                : { status: altStatus }
                        };
                        const invalidModel = await value.method.BuildMeasurementDetails(invalidClone);
                        expect(invalidModel).not.toBeInstanceOf(Error);
                        if (altStatus === VerificationResult.InvalidSignature &&
                            fileName !== "chargepoint.chargy" &&
                            fileName !== "chargepoint.zip")
                        {
                            expect((invalidModel as IMeasurementDetailModel).signatureCheck?.valid).toBe(false);
                        }
                    }

                    const emptyValue: IMeasurementValue = {
                        ...value,
                        measurement: undefined
                    };
                    const errOrModel = await value.method.BuildMeasurementDetails(emptyValue);
                    expect(errOrModel instanceof Error || typeof errOrModel === "object").toBe(true);
                }
            }
        }
        expect(inspected).toBeGreaterThan(0);
    }

    test("builds DOM-free detail models for Alfen, BSM, EMH, EDL40, Mennekes, OCMF, PCDF, PTB, and ChargePoint fixtures", async () => {
        await assertDetailsForFixture("alfen.xml",         fixtureBytes("ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml"),                 "application/xml");
        await assertDetailsForFixture("bsm.json",          fixtureBytes("chargeIT/bsm/bsm-ws36a-good.json"),                             "application/json");
        await assertDetailsForFixture("emh.chargy",        fixtureBytes("chargeIT/chargeIT-Testdata-02.chargy"),                         "application/json");
        await assertDetailsForFixture("edl40plus.xml",     fixtureBytes("EDL40plus/edl40plus-sml-within-safe-xml-container-01.xml"),       "application/xml");
        await assertDetailsForFixture("isa-edl40.xml",     fixtureBytes("ISA_EDL40/isa-edl-40p-ok.xml"),                                 "application/xml");
        await assertDetailsForFixture("mennekes.xml",      fixtureBytes("Mennekes/test1.xml"),                                           "application/xml");
        await assertDetailsForFixture("safe-ocmf.xml",     fixtureBytes("SAFE/SAFE-Testdata-02_withoutXMLNamespace.xml"),                 "application/xml");
        await assertDetailsForFixture("pcdf.pcdf",         fixtureBytes("PCDF/pcdf-valid-session-01.pcdf"),                              "text/plain");
        await assertDetailsForFixture("ptb.json",          fixtureBytes("PTBContainer/ptb-ocmf-testdata-01.json"),                       "application/json");
        await assertDetailsForFixture("chargepoint.chargy", fixtureBytes("ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy"),      "application/json");
        await assertDetailsForFixture("chargepoint.zip",   fixtureBytes("ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_withPublicKey.zip"), "application/zip");
    });

});

describe("PTB audit hardening regressions (64-bit bounds, energy plausibility, meter-key conflicts)", () => {

    test("SetUInt64D and SetInt64D enforce disjoint 64-bit ranges and prevent -1 vs 2^64-1 collisions", async () => {
        const dv = new DataView(new ArrayBuffer(8));

        // Unsigned 64-bit: [0, 2^64 - 1]
        expect(SetUInt64D(dv, new Decimal(0), 0, true)).toBe("0000000000000000");
        expect(SetUInt64D(dv, new Decimal("18446744073709551615"), 0, true)).toBe("ffffffffffffffff");
        expect(() => SetUInt64D(dv, new Decimal(-1), 0, true)).toThrow(RangeError);
        expect(() => SetUInt64D(dv, new Decimal("18446744073709551616"), 0, true)).toThrow(RangeError);
        expect(() => SetUInt64D(dv, new Decimal("1.5"), 0, true)).toThrow(RangeError);

        // Signed 64-bit: [-2^63, 2^63 - 1]
        expect(SetInt64D(dv, new Decimal(-1), 0, true)).toBe("ffffffffffffffff");
        expect(SetInt64D(dv, new Decimal("-9223372036854775808"), 0, true)).toBe("0000000000000080");
        expect(SetInt64D(dv, new Decimal("9223372036854775807"), 0, true)).toBe("ffffffffffffff7f");
        expect(() => SetInt64D(dv, new Decimal("9223372036854775808"), 0, true)).toThrow(RangeError);
        expect(() => SetInt64D(dv, new Decimal("18446744073709551615"), 0, true)).toThrow(RangeError);
        expect(() => SetInt64D(dv, new Decimal("-9223372036854775809"), 0, true)).toThrow(RangeError);

        // Alfen & EMH verifiers fail closed with InvalidMeasurement on out-of-range tampered values
        const chargy = makeChargy();
        const alfenParsed = await chargy.DetectAndConvertContentFormat([{
            name: "alfen.xml",
            type: "application/xml",
            data: fixtureBytes("ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml")
        }]);
        expect(IsAChargeTransparencyRecord(alfenParsed)).toBe(true);
        if (IsAChargeTransparencyRecord(alfenParsed))
        {
            const alfenVal = alfenParsed.chargingSessions?.[0]?.measurements?.[0]?.values[0] as IAlfenMeasurementValue | undefined;
            expect(alfenVal).toBeDefined();
            if (alfenVal !== undefined)
            {
                const res = await new AlfenCrypt01(chargy).VerifyMeasurement({
                    ...alfenVal,
                    value: new Decimal("18446744073709551615")
                });
                expect(res.status).toBe(VerificationResult.InvalidMeasurement);
            }
        }

        const emhParsed = await chargy.DetectAndConvertContentFormat([{
            name: "emh.chargy",
            type: "application/json",
            data: fixtureBytes("chargeIT/chargeIT-Testdata-02.chargy")
        }]);
        expect(IsAChargeTransparencyRecord(emhParsed)).toBe(true);
        if (IsAChargeTransparencyRecord(emhParsed))
        {
            const emhVal = emhParsed.chargingSessions?.[0]?.measurements?.[0]?.values[0] as IEMHMeasurementValue | undefined;
            expect(emhVal).toBeDefined();
            if (emhVal !== undefined)
            {
                const res = await new EMHCrypt01(chargy).VerifyMeasurement({
                    ...emhVal,
                    value: new Decimal(-1)
                });
                expect(res.status).toBe(VerificationResult.InvalidMeasurement);
            }
        }
    });

    test("default validationRules allow e-truck charging up to 1500 kWh and apply plausibility to BSM sessions", async () => {
        const defaultChargy = new Chargy(coreI18n, ["en"]);
        expect(defaultChargy.validationRules.chargingSession?.totalEnergy?.rule).toEqual([">", "1500", "kWh"]);

        // BSM session must be evaluated by the shared total-energy plausibility check
        const strictBSMChargy = new Chargy(coreI18n, ["en"], {
            chargingSession: { totalEnergy: { rule: [">", "1", "Wh"], level: WarningLevel.low } }
        });
        const bsmResult = await strictBSMChargy.DetectAndConvertContentFormat([{
            name: "bsm-ws36a-good.json",
            type: "application/json",
            data: fixtureBytes("chargeIT/bsm/bsm-ws36a-good.json")
        }]);
        expect(IsAChargeTransparencyRecord(bsmResult)).toBe(true);
        if (IsAChargeTransparencyRecord(bsmResult))
            expect(bsmResult.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.InplausibleMeasurement);

        // Relaxed rule lets the same BSM session pass
        const normalBSMResult = await defaultChargy.DetectAndConvertContentFormat([{
            name: "bsm-ws36a-good.json",
            type: "application/json",
            data: fixtureBytes("chargeIT/bsm/bsm-ws36a-good.json")
        }]);
        expect(IsAChargeTransparencyRecord(normalBSMResult)).toBe(true);
        if (IsAChargeTransparencyRecord(normalBSMResult))
            expect(normalBSMResult.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
    });

    test("flags negative total energy deltas as implausible even when signatures verify", async () => {
        const chargy = makeChargy();
        const lines  = fixtureText("ALFEN/signed-negative-scale.alfen").trim().split(/\r?\n/);
        expect(lines.length).toBe(2);

        // Parse raw Alfen CTR (9007199254740992 -> 9007199254740993, scale -1), then reverse values -> -0.1 Wh delta
        const rawCTR = new Alfen(chargy).TryToParseALFENFormat(lines, {});
        expect(IsAChargeTransparencyRecord(rawCTR)).toBe(true);
        if (IsAChargeTransparencyRecord(rawCTR))
        {
            const values = rawCTR.chargingSessions?.[0]?.measurements?.[0]?.values;
            expect(values?.length).toBe(2);
            values?.reverse();

            const rechecked = await chargy.DetectAndConvertContentFormat([{
                name: "reversed.chargy",
                type: "application/json",
                data: new TextEncoder().encode(JSON.stringify(rawCTR))
            }]);
            expect(IsAChargeTransparencyRecord(rechecked)).toBe(true);
            if (IsAChargeTransparencyRecord(rechecked))
                expect(rechecked.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.InplausibleMeasurement);
        }
    });

    test("rejects ambiguous global meter lookup while verifying each independent CTR with its own key", async () => {
        const chargy    = makeChargy();
        const firstRaw  = fixtureText("chargeIT/chargeIT-Testdata-02.chargy");
        const secondObj = JSON.parse(firstRaw) as {
            signedMeterValues?: Array<{ meterInfo?: { publicKey?: string } }>;
        };
        const entries = secondObj.signedMeterValues ?? [];
        expect(entries.length).toBeGreaterThan(0);
        for (const entry of entries)
        {
            if (entry.meterInfo !== undefined)
                entry.meterInfo.publicKey = "04" + "ff".repeat(48);
        }

        const conflictResult = await chargy.DetectAndConvertContentFormat([
            { name: "first.chargy",  type: "application/json", data: new TextEncoder().encode(firstRaw)                  },
            { name: "second.chargy", type: "application/json", data: new TextEncoder().encode(JSON.stringify(secondObj)) }
        ]);
        expect(IsAChargeTransparencyRecord(conflictResult)).toBe(true);
        if (IsAChargeTransparencyRecord(conflictResult))
        {
            expect(conflictResult.errors?.length ?? 0).toBeGreaterThan(0);
            const [good, bad] = conflictResult.chargingSessions ?? [];
            expect(conflictResult.errors?.some(e => e.code === "AMBIGUOUS_METER_KEY")).toBe(true);
            expect(chargy.GetMeter(good?.measurements?.[0]?.energyMeterId ?? "")).toBeNull();
            expect(good?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
            expect(bad?.verificationResult?.status).not.toBe(SessionVerificationResult.ValidSignature);
        }
    });

});
