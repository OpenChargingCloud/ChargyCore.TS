import { createHash } from "node:crypto";
import { describe, expect, test } from "vitest";

import {
    JSONSignatureVerificationStatus,
    SignMessage,
    createCompatibleCurve,
    type SignedJSONMessage,
    generateSignatureKeyPair,
    getSignatureSuite,
    parseAndVerifyJSONSignatures,
    signJSONMessage,
    signMessage,
    verifyJSONMessageSignatureResults,
    verifyJSONMessageSignatures,
    verifyJSONSignature
} from "@open-charging-cloud/chargy-core";
import { parseSignedJSONMessage } from "./chargyTestRuntime";

const concat = (...parts: Uint8Array[]): Uint8Array => new Uint8Array(Buffer.concat(parts));

describe("CryptoUtils", () => {

    test.each([
        "ECDSA-secp256k1",
        "ECDSA-P256",
        "ECDSA-P384",
        "ECDSA-P521",
        "Ed25519",
        "Ed25519ctx",
        "Ed25519ph",
        "Ed448",
        "Ed448ph",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ] as const)("signs and verifies with the %s provider", algorithm => {

        const suite     = getSignatureSuite(algorithm);
        const keyPair   = suite.generateKeyPair();
        const message   = new TextEncoder().encode("Chargy signature provider test");
        // Ed25519ctx is only defined with a non-empty context (RFC 8032).
        const options   = algorithm === "Ed25519ctx"
                              ? { context: new TextEncoder().encode("ChargyCore/provider-test/v1") }
                              : {};
        const signature = suite.sign(message, keyPair.privateKey, options);
        const publicKey = keyPair.publicKey ?? suite.getPublicKey(keyPair.privateKey);

        expect(suite.isValidPublicKey(publicKey)).toBe(true);
        expect(suite.verify(message, signature, publicKey, options)).toBe(true);
        expect(suite.verify(new TextEncoder().encode("tampered"), signature, publicKey, options)).toBe(false);

    });

    test.each([ "Ed25519", "ML-DSA-65" ] as const)("round-trips %s signatures through JSON", async algorithm => {

        const message: SignedJSONMessage = { chargingSession: "DE*TEST*E1", energy: 12.5 };
        const keyPair = generateSignatureKeyPair(algorithm);

        await expect(signMessage(message, keyPair)).resolves.toBe(true);
        expect(message.signatures?.[0]).toMatchObject({
            algorithm,
            publicKeyEncoding: "raw",
            signatureEncoding: "raw"
        });
        await expect(verifyJSONMessageSignatures(JSON.stringify(message))).resolves.toBe(true);

    });

    test.each([
        [ "no context",    undefined ],
        [ "empty context", new Uint8Array(0) ]
    ])("rejects Ed25519ctx with %s when signing and verifying", (_name, context) => {

        const suite     = getSignatureSuite("Ed25519ctx");
        const keyPair   = suite.generateKeyPair();
        const message   = new TextEncoder().encode("Chargy Ed25519ctx context test");
        const signature = suite.sign(message, keyPair.privateKey, { context: new TextEncoder().encode("ctx") });
        const publicKey = keyPair.publicKey ?? suite.getPublicKey(keyPair.privateKey);
        const options   = context == null ? {} : { context };

        expect(() => suite.sign(message, keyPair.privateKey, options)).toThrow(/non-empty context/);
        expect(() => suite.verify(message, signature, publicKey, options)).toThrow(/non-empty context/);

    });

    test("reports a stored Ed25519ctx signature without its context as invalid", async () => {

        const message: SignedJSONMessage = { chargingSession: "context-stripped" };
        const keyPair = generateSignatureKeyPair("Ed25519ctx");

        await expect(signJSONMessage(message, [ keyPair ], {
            context: new TextEncoder().encode("ChargyCore/session-signature/v1")
        })).resolves.toBe(true);
        await expect(signJSONMessage({ chargingSession: "no-context" }, [ keyPair ])).rejects.toThrow(/non-empty context/);

        const signature = message.signatures?.[0];
        if (signature == null) throw new Error("Expected a signature");
        delete signature.context;
        delete signature.contextHEX;

        const result = await verifyJSONSignature(message, signature);
        expect(result).toBe(false);
        const results = await verifyJSONMessageSignatureResults(JSON.stringify(message));
        expect(results).toMatchObject({
            status:     JSONSignatureVerificationStatus.False,
            signatures: { "0": { status: JSONSignatureVerificationStatus.InvalidSignature } }
        });
        expect(results.signatures["0"]?.description).toMatch(/non-empty context/);

    });

    test("persists an Ed25519ctx domain-separation context", async () => {

        const message: SignedJSONMessage = { chargingSession: "context-bound" };
        const keyPair = generateSignatureKeyPair("Ed25519ctx");
        const context = new TextEncoder().encode("ChargyCore/session-signature/v1");

        await expect(signJSONMessage(message, [ keyPair ], { context })).resolves.toBe(true);
        expect(message.signatures?.[0]?.contextHEX).toBe(Buffer.from(context).toString("hex"));
        await expect(verifyJSONMessageSignatures(JSON.stringify(message))).resolves.toBe(true);

    });

    describe.each([
        { algorithm: "Ed25519" as const,   publicKeyLength: 32,   signatureLength: 64 },
        { algorithm: "ML-DSA-65" as const, publicKeyLength: 1952, signatureLength: 3309 }
    ])("ECDSA lifecycle copied to $algorithm", ({ algorithm, publicKeyLength, signatureLength }) => {

        test(`${algorithm} re-signs the canonical ECDSA payload`, async () => {

            const keyPair = generateSignatureKeyPair(algorithm);
            const message: SignedJSONMessage = {
                z: 1,
                a: {
                    b: true,
                    a: "text"
                }
            };

            await expect(signMessage(message, keyPair)).resolves.toBe(true);

            const signature = message.signatures?.[0];
            expect(signature).toMatchObject({
                algorithm,
                publicKeyEncoding: "raw",
                signatureEncoding: "raw"
            });
            expect(Buffer.from(signature?.publicKeyHEX ?? "", "hex")).toHaveLength(publicKeyLength);
            expect(Buffer.from(signature?.signatureHEX ?? "", "hex")).toHaveLength(signatureLength);

            if (signature === undefined)
                throw new Error("Missing re-signed signature");

            await expect(verifyJSONSignature(message, signature)).resolves.toBe(true);
            await expect(verifyJSONMessageSignatures(JSON.stringify(message))).resolves.toBe(true);

        });

        test(`${algorithm} keeps two re-signatures independent of the signatures array`, async () => {

            const keyPair1 = generateSignatureKeyPair(algorithm);
            const keyPair2 = generateSignatureKeyPair(algorithm);
            const message: SignedJSONMessage = { b: 2, a: 1 };

            await expect(signJSONMessage(message, [ keyPair1, keyPair2 ])).resolves.toBe(true);
            expect(message.signatures).toHaveLength(2);

            for (const signature of message.signatures ?? [])
                await expect(verifyJSONSignature(message, signature)).resolves.toBe(true);

            await expect(parseAndVerifyJSONSignatures(JSON.stringify(message))).resolves.toBe(true);

        });

        test(`${algorithm} rejects the same payload manipulation as the ECDSA test`, async () => {

            const keyPair = generateSignatureKeyPair(algorithm);
            const message: SignedJSONMessage = { a: 1, b: 2 };

            await expect(signMessage(message, keyPair)).resolves.toBe(true);

            const tamperedMessage = parseSignedJSONMessage(JSON.stringify(message));
            tamperedMessage["b"] = 3;

            await expect(verifyJSONMessageSignatures(tamperedMessage)).resolves.toBe(false);
            await expect(verifyJSONMessageSignatureResults(tamperedMessage)).resolves.toMatchObject({
                status: JSONSignatureVerificationStatus.False,
                signatures: {
                    "0": {
                        status: JSONSignatureVerificationStatus.False
                    }
                }
            });

        });

    });

    test("adds a P-256 ECDSA signature over canonical JSON without existing signatures", async () => {

        const keyPair = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = {
            z: 1,
            a: {
                b: true,
                a: "text"
            }
        };

        await expect(signMessage(message, keyPair)).resolves.toBe(true);

        expect(message.signatures).toHaveLength(1);
        expect(message.signatures?.[0]?.publicKeyHEX).toBe(Buffer.from(keyPair.publicKey ?? []).toString("hex"));
        expect(message.signatures?.[0]?.publicKey).toBe(Buffer.from(keyPair.publicKey ?? []).toString("base64"));
        expect(message.signatures?.[0]?.signatureHEX).toMatch(/^30[0-9a-f]+$/);

        if (message.signatures && message.signatures.length > 0)
        {

            const signature0 = message.signatures.at(0);

            if (signature0 === undefined)
                throw new Error("Missing signature");

            expect(signature0.signature).toBe(Buffer.from(signature0.signatureHEX, "hex").toString("base64"));

            await expect(verifyJSONSignature(message, signature0)).resolves.toBe(true);
            await expect(verifyJSONMessageSignatures(JSON.stringify(message))).resolves.toBe(true);

        }

        await expect(verifyJSONMessageSignatureResults(JSON.stringify(message))).resolves.toMatchObject({
            status:     JSONSignatureVerificationStatus.True,
            signatures: {
                "0": {
                    status: JSONSignatureVerificationStatus.True
                }
            }
        });

    });

    test("signatures do not sign previous signatures", async () => {

        const keyPair1  = generateSignatureKeyPair("ECDSA-P256");
        const keyPair2  = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = { b: 2, a: 1 };

        await expect(signJSONMessage(message, [keyPair1, keyPair2])).resolves.toBe(true);

        expect(message.signatures).toHaveLength(2);
        if (message.signatures && message.signatures.length > 0)
        {
            const signature0 = message.signatures.at(0);
            const signature1 = message.signatures.at(1);

            if (signature0 === undefined || signature1 === undefined)
                throw new Error("Missing signatures");

            await expect(verifyJSONSignature(message, signature0)).resolves.toBe(true);
            await expect(verifyJSONSignature(message, signature1)).resolves.toBe(true);
        }
        await expect(parseAndVerifyJSONSignatures(JSON.stringify(message))).resolves.toBe(true);

    });

    test("returns false when signed JSON has been changed", async () => {

        const keyPair = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = {
            a: 1,
            b: 2
        };

        await expect(signMessage(message, keyPair)).resolves.toBe(true);

        const tamperedMessage = parseSignedJSONMessage(JSON.stringify(message));
        tamperedMessage["b"] = 3;

        await expect(verifyJSONMessageSignatures(tamperedMessage)).resolves.toBe(false);
        await expect(verifyJSONMessageSignatures(JSON.stringify(tamperedMessage))).resolves.toBe(false);
        await expect(verifyJSONMessageSignatureResults(tamperedMessage)).resolves.toMatchObject({
            status:     JSONSignatureVerificationStatus.False,
            signatures: {
                "0": {
                    status: JSONSignatureVerificationStatus.False
                }
            }
        });

    });

    test("returns false for missing or malformed signatures", async () => {

        const keyPair = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = { a: 1 };

        await expect(verifyJSONMessageSignatures("{ nope")).resolves.toBe(false);
        await expect(verifyJSONMessageSignatures({ a: 1 })).resolves.toBe(false);
        await expect(verifyJSONMessageSignatures({ a: 1, signatures: [] })).resolves.toBe(false);
        await expect(verifyJSONMessageSignatures({ a: 1, signatures: "invalid" })).resolves.toBe(false);
        await expect(verifyJSONMessageSignatureResults("{ nope")).resolves.toMatchObject({
            status: JSONSignatureVerificationStatus.InvalidJSON
        });
        await expect(verifyJSONMessageSignatureResults({ a: 1 })).resolves.toMatchObject({
            status: JSONSignatureVerificationStatus.MissingSignatures
        });
        await expect(verifyJSONMessageSignatureResults({ a: 1, signatures: "invalid" })).resolves.toMatchObject({
            status: JSONSignatureVerificationStatus.InvalidSignaturesArray
        });

        await expect(signMessage(message, keyPair)).resolves.toBe(true);

        const malformedSignatureMessage = parseSignedJSONMessage(JSON.stringify(message));
        if (malformedSignatureMessage.signatures && malformedSignatureMessage.signatures.length > 0)
        {
            const signature = malformedSignatureMessage.signatures.at(0);

            if (signature !== undefined)
                signature.signature = "this-is-not-the-same-base64";
        }

        await expect(verifyJSONMessageSignatures(malformedSignatureMessage)).resolves.toBe(false);
        await expect(verifyJSONMessageSignatureResults(malformedSignatureMessage)).resolves.toMatchObject({
            status:     JSONSignatureVerificationStatus.False,
            signatures: {
                "0": {
                    status: JSONSignatureVerificationStatus.InvalidSignatureEncoding
                }
            }
        });

    });

    test("reports invalid public keys per signature", async () => {

        const keyPair = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = { a: 1 };

        await expect(signMessage(message, keyPair)).resolves.toBe(true);

        const invalidPublicKeyMessage = parseSignedJSONMessage(JSON.stringify(message));
        if (invalidPublicKeyMessage.signatures && invalidPublicKeyMessage.signatures.length > 0)
        {
            const signature = invalidPublicKeyMessage.signatures.at(0);

            if (signature !== undefined)
            {
                signature.publicKeyHEX = "04";
                signature.publicKey    = Buffer.from("04", "hex").toString("base64");
            }
        }

        await expect(verifyJSONMessageSignatureResults(invalidPublicKeyMessage)).resolves.toMatchObject({
            status:     JSONSignatureVerificationStatus.False,
            signatures: {
                "0": {
                    status: JSONSignatureVerificationStatus.InvalidPublicKey
                }
            }
        });

    });

    test("returns false for missing input or non-array signatures", async () => {

        const keyPair = generateSignatureKeyPair("ECDSA-P256");

        await expect(signJSONMessage(null, [keyPair])).resolves.toBe(false);
        await expect(signJSONMessage({}, [])).resolves.toBe(false);
        await expect(signJSONMessage({ signatures: "invalid" } as never, [keyPair])).resolves.toBe(false);

    });

    test("reports failure when no key pair could be used, and keeps the alias matching the C# name", async () => {

        const invalidKey = {
            algorithm:  "ECDSA-P256" as const,
            privateKey: new Uint8Array()
        };
        const message: SignedJSONMessage = { a: 1 };

        // Signing must not report success when it produced no signature at all,
        // otherwise a caller could mistake an unsigned message for a signed one.
        await expect(SignMessage(message, invalidKey)).resolves.toBe(false);
        expect(message.signatures).toBeUndefined();

    });

    test("skips invalid key pairs but still signs with the usable ones", async () => {

        const invalidKey = {
            algorithm:  "ECDSA-P256" as const,
            privateKey: new Uint8Array()
        };
        const validKey = generateSignatureKeyPair("ECDSA-P256");
        const message: SignedJSONMessage = { a: 1 };

        await expect(signJSONMessage(message, [ invalidKey, validKey ])).resolves.toBe(true);
        expect(message.signatures).toHaveLength(1);
        await expect(verifyJSONMessageSignatures(JSON.stringify(message))).resolves.toBe(true);

    });

    describe("published and malformed signatures", () => {

        const hex  = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "hex"));
        const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

        // RFC 8032, sections 7.1 (TEST 1 and 2), 7.2 ("foo"), 7.3 ("abc") and 7.4 ("Blank").
        test.each([
            [ "Ed25519, empty message", "Ed25519",
              "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
              "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "",
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" ],
            [ "Ed25519, one byte", "Ed25519",
              "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
              "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "",
              "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
              "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" ],
            [ "Ed25519ctx, context foo", "Ed25519ctx",
              "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
              "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
              "f726936d19c800494e3fdaff20b276a8", "666f6f",
              "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a" +
              "8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d" ],
            [ "Ed25519ph, abc", "Ed25519ph",
              "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
              "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf", "616263", "",
              "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41" +
              "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406" ],
            [ "Ed448, empty message", "Ed448",
              "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3" +
              "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
              "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778" +
              "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180", "", "",
              "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f" +
              "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a" +
              "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db" +
              "b61149f05a7363268c71d95808ff2e652600" ]
        ] as const)("reproduces the RFC 8032 test vector %s", (_name, algorithm, privateKey, publicKey, message, context, expected) => {

            const suite   = getSignatureSuite(algorithm);
            const options = context === "" ? {} : { context: hex(context) };
            const key     = hex(publicKey);

            expect(Buffer.from(suite.getPublicKey(hex(privateKey))).toString("hex")).toBe(publicKey);
            expect(Buffer.from(suite.sign(hex(message), hex(privateKey), options)).toString("hex")).toBe(expected);
            expect(suite.verify(hex(message), hex(expected), key, options)).toBe(true);
            expect(suite.verify(hex(message + "00"), hex(expected), key, options)).toBe(false);

            if (algorithm === "Ed25519ctx")
                expect(suite.verify(hex(message), hex(expected), key, { context: hex("626172") })).toBe(false);

        });

        test("a pre-hash signature is no signature of the plain algorithm and the other way round", () => {

            const [ plain, prehash ] = [ getSignatureSuite("Ed25519"), getSignatureSuite("Ed25519ph") ];
            const { privateKey } = plain.generateKeyPair();
            const publicKey = plain.getPublicKey(privateKey);
            const message   = utf8("abc");

            expect(plain.  verify(message, prehash.sign(message, privateKey), publicKey)).toBe(false);
            expect(prehash.verify(message, plain.  sign(message, privateKey), publicKey)).toBe(false);
            expect(() => plain.sign(message, privateKey, { prehashed: true })).toThrow(/Ed25519ph/);
            expect(() => plain.sign(message, privateKey, { encoding: "der" })).toThrow(/raw encoding/);

        });

        test.each([ [ "Ed25519", 32 ], [ "Ed448", 57 ] ] as const)("accepts only points as %s public keys", (algorithm, size) => {

            const suite = getSignatureSuite(algorithm);
            const first = (y: number): Uint8Array => { const key = new Uint8Array(size); key[0] = y; return key; };
            const isKey = (key: Uint8Array): boolean => suite.isValidPublicKey(key);

            for (let count = 0; count < 4; count++)
                expect(isKey(suite.generateKeyPair().publicKey ?? new Uint8Array())).toBe(true);

            // About half of all y belong to no point.
            const points = Array.from({ length: 100 }, (_value, index) => first(index + 2)).filter(isKey).length;
            expect(points).toBeGreaterThan(30);
            expect(points).toBeLessThan(70);

            expect(isKey(new Uint8Array(size).fill(0xff))).toBe(false);
            expect(isKey(new Uint8Array())).toBe(false);

        });

        const curves = [ [ "ECDSA-secp256k1", 32 ], [ "ECDSA-P256", 32 ], [ "ECDSA-P384", 48 ], [ "ECDSA-P521", 66 ] ] as const;

        test.each(curves)("%s signatures verify in both encodings without saying which one", (algorithm, size) => {

            const suite   = getSignatureSuite(algorithm);
            const keyPair = suite.generateKeyPair();
            const key     = keyPair.publicKey ?? new Uint8Array();
            const message = utf8("measurement");
            const der     = suite.sign(message, keyPair.privateKey, { encoding: "der" });
            const compact = suite.sign(message, keyPair.privateKey, { encoding: "compact" });

            expect(der[0]).toBe(0x30);
            expect(compact).toHaveLength(size * 2);
            expect(suite.verify(message, der, key)).toBe(true);
            expect(suite.verify(message, compact, key)).toBe(true);

            // A compressed key is the same key.
            const compressed = concat(Uint8Array.of(2 + ((key.at(-1) ?? 0) & 1)), key.subarray(1, size + 1));
            expect(suite.verify(message, der, compressed)).toBe(true);

        });

        test.each(curves)("%s accepts no zero, no order and no truncated signature", (algorithm, size) => {

            const suite   = getSignatureSuite(algorithm);
            const keyPair = suite.generateKeyPair();
            const key     = keyPair.publicKey ?? new Uint8Array();
            const message = utf8("measurement");
            const compact = suite.sign(message, keyPair.privateKey, { encoding: "compact" });
            const der     = suite.sign(message, keyPair.privateKey, { encoding: "der" });
            const [ r, s ] = [ compact.subarray(0, size), compact.subarray(size) ];
            const zero     = new Uint8Array(size);
            const one      = new Uint8Array(size); one[size - 1] = 1;
            const tooLarge = new Uint8Array(size).fill(0xff);
            const verifies = (signature: Uint8Array, publicKey: Uint8Array = key): boolean => {
                // Both are a refusal: a caller treats an exception as an invalid signature.
                try { return suite.verify(message, signature, publicKey); } catch { return false; }
            };

            expect(verifies(compact)).toBe(true);

            for (const [ left, right ] of [ [ zero, s ], [ r, zero ], [ zero, zero ], [ zero, one ], [ one, one ], [ tooLarge, s ], [ r, tooLarge ] ] as const)
                expect(verifies(concat(left, right))).toBe(false);

            for (let length = 0; length < der.length; length++)
                expect(verifies(der.subarray(0, length)), `DER of ${length.toString()} bytes`).toBe(false);

            expect(verifies(concat(der, Uint8Array.of(0)))).toBe(false);

            // No key, a truncated key, and bytes that are no point of the curve.
            const noPoint = key.slice();
            noPoint[noPoint.length - 1] = (noPoint.at(-1) ?? 0) ^ 1;
            for (const invalid of [ new Uint8Array(), Uint8Array.of(4, 1), key.subarray(0, -1), new Uint8Array(key.length), noPoint ]) {
                expect(verifies(compact, invalid)).toBe(false);
                expect(suite.isValidPublicKey(invalid)).toBe(false);
            }

        });

        test.each([
            [ "secp192r1", 24 ], [ "secp192k1", 24 ], [ "secp256k1", 32 ], [ "secp256r1", 32 ], [ "p384", 48 ], [ "p521", 66 ]
        ] as const)("meter signatures on %s with r = 0 or s = 0 are refused", (name, size) => {

            const generators = {
                secp192r1: [ "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012", "07192b95ffc8da78631011ed6b24cdd573f977a11e794811" ],
                secp192k1: [ "db4ff10ec057e9ae26b07d0280b7f4341da5d1b1eae06c7d", "9b2f2f6d9c5628a7844163d015be86344082aa88d95e2f9d" ]
            };
            const suites = { secp256k1: "ECDSA-secp256k1", secp256r1: "ECDSA-P256", p384: "ECDSA-P384", p521: "ECDSA-P521" } as const;
            const key    = name === "secp192r1" || name === "secp192k1"
                               ? createCompatibleCurve(name).keyFromPublic({ x: generators[name][0] ?? "", y: generators[name][1] ?? "" }, "hex")
                               : createCompatibleCurve(name).keyFromPublic(Buffer.from(generateSignatureKeyPair(suites[name]).publicKey ?? []).toString("hex"), "hex");

            expect(key.validate().result).toBe(true);
            const verifies = (signature: unknown): boolean => { try { return key.verify("11".repeat(32), signature); } catch { return false; } };

            for (const [ r, s ] of [ [ "00", "00" ], [ "00", "01" ], [ "01", "00" ] ])
                expect(verifies({ r, s })).toBe(false);
            expect(verifies("00".repeat(size * 2))).toBe(false);
            expect(verifies("3006020100020101")).toBe(false);
            expect(verifies("3006020101020100")).toBe(false);

        });

        test("a secp192r1 signature whose r begins with 0x30 is not read as DER", () => {

            // Made by OpenSSL. One signature in 256 begins like this, and Alfen records are signed on this curve.
            const key  = createCompatibleCurve("secp192r1").keyFromPublic(
                "04d4abb069569a2564674102f71a697780a9648d9fca87797ee0627a91567f3573e0d0f736b98eb308d5281d52af45089e", "hex");
            const hash = createHash("sha256").update("ChargyCore secp192r1, r beginning with 0x30").digest("hex");
            const r    = "308337986832093f681cfe214979fd4b146c515a0c0c3569";
            const s    = "b426efa8e917d324abfaaa1680b25bb871545ea0d6320939";

            expect(key.verify(hash, r + s)).toBe(true);
            expect(key.verify(hash, { r, s })).toBe(true);
            expect(key.verify(hash, `30350218${r}021900${s}`)).toBe(true);
            expect(key.verify(hash, r + s.slice(0, -1) + "8")).toBe(false);
            expect(key.verify(createHash("sha256").update("other").digest("hex"), r + s)).toBe(false);

        });

        test.each(curves)("a compact %s signature that begins with 0x30 is not read as DER", algorithm => {

            const suite   = getSignatureSuite(algorithm);
            const keyPair = suite.generateKeyPair();
            const first   = algorithm === "ECDSA-P521" ? 0x00 : 0x30;

            // P-521 begins with 0x00 or 0x01, so it cannot be mistaken; the others need about 256 attempts.
            for (let count = 0; ; count++) {
                const message   = utf8(`measurement ${count.toString()}`);
                const signature = suite.sign(message, keyPair.privateKey, { encoding: "compact" });
                if (signature[0] !== first) continue;
                expect(suite.verify(message, signature, keyPair.publicKey ?? new Uint8Array())).toBe(true);
                break;
            }

        });

        test("a hash is not hashed again only when the caller says so", () => {

            const suite     = getSignatureSuite("ECDSA-P256");
            const keyPair   = suite.generateKeyPair();
            const key       = keyPair.publicKey ?? new Uint8Array();
            const hash      = new Uint8Array(createHash("sha256").update("measurement").digest());
            const signature = suite.sign(hash, keyPair.privateKey, { prehashed: true });

            expect(suite.verify(hash, signature, key, { prehashed: true })).toBe(true);
            expect(suite.verify(hash, signature, key)).toBe(false);
            expect(suite.verify(utf8("measurement"), signature, key)).toBe(true);

        });

        test("a signature of one curve does not verify on another", () => {

            const [ p256, k1 ] = [ getSignatureSuite("ECDSA-P256"), getSignatureSuite("ECDSA-secp256k1") ];
            const keyPair   = p256.generateKeyPair();
            const message   = utf8("measurement");
            const signature = p256.sign(message, keyPair.privateKey);

            expect(k1.isValidPublicKey(keyPair.publicKey ?? new Uint8Array())).toBe(false);
            expect(k1.verify(message, signature, k1.getPublicKey(keyPair.privateKey))).toBe(false);

        });

        test.each([ "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" ] as const)("%s binds the context into the signature", algorithm => {

            const suite   = getSignatureSuite(algorithm);
            const keyPair = suite.generateKeyPair();
            const key     = keyPair.publicKey ?? new Uint8Array();
            const message = utf8('OCMF|{"FV":"1.4"}');
            const [ record, invoice ] = [ { context: utf8("chargy-transparency") }, { context: utf8("chargy-invoice") } ];
            const signed  = suite.sign(message, keyPair.privateKey, record);
            const plain   = suite.sign(message, keyPair.privateKey);

            expect(suite.verify(message, signed, key, record)).toBe(true);
            expect(suite.verify(message, signed, key, invoice)).toBe(false);
            expect(suite.verify(message, signed, key)).toBe(false);
            expect(suite.verify(message, plain,  key, record)).toBe(false);
            expect(suite.verify(message, plain,  key)).toBe(true);
            // An empty context is no context (FIPS 204).
            expect(suite.verify(message, plain,  key, { context: new Uint8Array() })).toBe(true);

        });

        test("ML-DSA refuses a context longer than the 255 bytes of FIPS 204", () => {

            const suite     = getSignatureSuite("ML-DSA-44");
            const keyPair   = suite.generateKeyPair();
            const key       = keyPair.publicKey ?? new Uint8Array();
            const longest   = { context: new Uint8Array(255) };
            const tooLong   = { context: new Uint8Array(256) };
            const signature = suite.sign(Uint8Array.of(1), keyPair.privateKey, longest);

            expect(suite.verify(Uint8Array.of(1), signature, key, longest)).toBe(true);
            expect(() => suite.sign  (Uint8Array.of(1), keyPair.privateKey, tooLong)).toThrow();
            expect(() => suite.verify(Uint8Array.of(1), signature, key, tooLong)).toThrow();

        });

    });

});
