import { generateKeyPairSync } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { publicKeyIdFromFileName } from "../src/ImportKeys";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
    Chargy,
    IsAPublicKeyLookup
} from "@open-charging-cloud/chargy-core";
import type {
    IFileInfo,
    IPublicKeyLookup
} from "@open-charging-cloud/chargy-core";
import { createTestChargy } from "./chargyTestRuntime";


const chargePointFixtureRoot = new URL("fixtures/ChargePoint/", import.meta.url);
const modernKeyFixtureRoot   = new URL("fixtures/OCMF/BET_TariffTextExtension/001/", import.meta.url);

function publicKeyFile(name: string): IFileInfo {

    return {
        name: name.substring(name.lastIndexOf("/") + 1),
        type: name.endsWith(".pem") ? "application/x-pem-file" : "application/chargy",
        data: new Uint8Array(readFileSync(new URL(name, chargePointFixtureRoot)))
    };

}

async function loadPublicKeys(...names: string[]): Promise<IPublicKeyLookup> {

    const result = await createTestChargy(Chargy).DetectAndConvertContentFormat(
        names.map(publicKeyFile)
    );

    expect(IsAPublicKeyLookup(result)).toBe(true);

    if (!IsAPublicKeyLookup(result))
        throw new Error("Expected a public key lookup");

    return result;

}

describe("Public key file processing", () => {

    test.each([
        [ "001-01_Ed25519.publicKey.pem",   "1.3.101.112",              "Ed25519",   "EdDSA",  32   ],
        [ "001-01_Ed448.publicKey.pem",     "1.3.101.113",              "Ed448",     "EdDSA",  57   ],
        [ "001-01_ML-DSA-44.publicKey.pem", "2.16.840.1.101.3.4.3.17", "ML-DSA-44", "ML-DSA", 1312 ],
        [ "001-01_ML-DSA-65.publicKey.pem", "2.16.840.1.101.3.4.3.18", "ML-DSA-65", "ML-DSA", 1952 ],
        [ "001-01_ML-DSA-87.publicKey.pem", "2.16.840.1.101.3.4.3.19", "ML-DSA-87", "ML-DSA", 2592 ]
    ])("recognizes %s", async (fileName, oid, algorithm, type, keyLength) => {

        const result = await createTestChargy(Chargy).DetectAndConvertContentFormat([{
            name: fileName,
            type: "application/x-pem-file",
            data: new Uint8Array(readFileSync(new URL(fileName, modernKeyFixtureRoot)))
        }]);

        expect(IsAPublicKeyLookup(result)).toBe(true);
        if (!IsAPublicKeyLookup(result))
            throw new Error("Expected a public key lookup");

        expect(result.publicKeys).toHaveLength(1);
        expect(result.publicKeys[0]).toMatchObject({
            algorithm: { oid, name: algorithm },
            type
        });
        expect(result.publicKeys[0]?.value).toHaveLength(keyLength * 2);

    });

    test("returns a lookup for one PEM file", async () => {

        const lookup = await loadPublicKeys(
            "Testdata-2020-02/0024b1000002e300_2.pem"
        );

        expect(lookup.publicKeys).toHaveLength(1);

    });

    test("returns a lookup for one public-key .chargy file", async () => {

        const lookup = await loadPublicKeys(
            "Testdata-2020-02/0024b1000002e300_2-publicKey.chargy"
        );

        expect(lookup.publicKeys).toHaveLength(1);

    });

    test("combines multiple PEM files into one lookup", async () => {

        const lookup = await loadPublicKeys(
            "Testdata-2020-02/0024b1000002e300_2.pem",
            "Testdata-secp256r1/1/compressed/0024b10000027b29_1-publicKey.pem"
        );

        expect(lookup.publicKeys).toHaveLength(2);

    });

    test("combines multiple public-key .chargy files into one lookup", async () => {

        const lookup = await loadPublicKeys(
            "Testdata-2020-02/0024b1000002e300_2-publicKey.chargy",
            "Testdata-2020-02/0024b1000002e300_2-publicKey_minimal.chargy"
        );

        expect(lookup.publicKeys).toHaveLength(2);

    });

    test("combines PEM and public-key .chargy files into one lookup", async () => {

        const lookup = await loadPublicKeys(
            "Testdata-2020-02/0024b1000002e300_2.pem",
            "Testdata-2020-02/0024b1000002e300_2-publicKey.chargy"
        );

        expect(lookup.publicKeys).toHaveLength(2);

    });

});

describe("Public key files that must not be read as something else", () => {

    test.each([
        ["a/b\\meter-publicKey.pem",  "meter"],
        ["public_key.der",            ""],
        ["0901-Public-Key.x.y",       "0901"],
        ["meter.ocmf",                "meter"],
        ["publickeys",                "s"],
        ["my-public-file-public-key", "my-public-file"]
    ])("the file name %s names the key '%s'", (name, id) => {
        expect(publicKeyIdFromFileName(name)).toBe(id);
    });

    const pem = (der: Buffer): string => `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----`;
    const load = async (der: Buffer): Promise<string | undefined> => {
        const result = await createTestChargy(Chargy).DetectAndConvertContentFormat([{
            name: "meter-publicKey.pem", type: "application/x-pem-file", data: new TextEncoder().encode(pem(der))
        }]);
        if (!IsAPublicKeyLookup(result)) return undefined;
        const algorithm = result.publicKeys[0]?.algorithm;
        return typeof algorithm === "string" ? algorithm : algorithm?.name;
    };
    const key = (paramEncoding: "named" | "explicit", namedCurve = "prime256v1"): Buffer =>
        generateKeyPairSync("ec", { namedCurve, paramEncoding, publicKeyEncoding: { type: "spki", format: "der" },
                                    privateKeyEncoding: { type: "pkcs8", format: "pem" } }).publicKey;

    // Whoever chooses the generator can make a key verify signatures of their
    // own (CVE-2020-0601), so nothing may be taken for P-256 that only looks like it.
    test("refuses curves that a key describes itself", async () => {
        expect(await load(key("named"))).toBe("secp256r1");
        const explicit = key("explicit");
        const text     = explicit.toString("hex");
        const base     = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
                         "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        const doubled  = Buffer.from(p256.Point.BASE.double().toBytes(false)).toString("hex");
        expect(text).toContain(base);
        for (const der of [explicit, Buffer.from(text.replace(base, doubled), "hex"), key("explicit", "secp224r1")])
            expect(await load(der)).not.toBe("secp256r1");
        // An unknown curve is not given the name of a known one.
        expect(await load(key("named", "secp224r1"))).not.toMatch(/^secp/);
    });

    test.each([
        ["a key that is cut off",       (der: Buffer): Buffer => der.subarray(0, -1)],
        ["a key with data after it",    (der: Buffer): Buffer => Buffer.concat([der, Buffer.from([0])])],
        ["no DER",                      (): Buffer => Buffer.from([0, 0, 0])],
        ["nothing",                     (): Buffer => Buffer.alloc(0)]
    ])("refuses %s", async (_, change) => {
        expect(await load(change(key("named")))).toBeUndefined();
    });
});
