/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */



import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { Chargy, CloneCTR, IsAChargeTransparencyRecord, MAX_KEY_ATTEMPTS, OCMF, SessionVerificationResult, VerificationResult, createVerificationReport,
    type IChargingSession, type IFileInfo, type IMeasurementDetailModel, type IMeasurementValue, type OCMFPublicKeys } from "@open-charging-cloud/chargy-core";
import { createTestChargy } from "./chargyTestRuntime";
import { archive } from "./testArchive";

type File = { name: string; data: Buffer };

const fixture = (name: string): Buffer => readFileSync(new URL("./fixtures/" + name, import.meta.url));
const spki    = (key: KeyObject): Buffer => key.export({ type: "spki", format: "der" });

/** A meter with its own key. Ed25519 keys are written as they are, all others as SPKI. */
function meter(serial: string, type: "prime256v1" | "secp384r1" | "ed25519" = "prime256v1"): {
    document: (stop?: number, signedStop?: number) => string;
    file:     (name: string, stop?: number, signedStop?: number) => File;
    key:      (name: string) => File;
} {
    const { privateKey, publicKey } = type === "ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: type });
    const algorithm = { prime256v1: "ECDSA-secp256r1-SHA256", secp384r1: "ECDSA-secp384r1-SHA384", ed25519: "EdDSA-Ed25519" }[type];
    const document  = (stop = 2, signedStop = stop): string => {
        const payload = (value: number): string => JSON.stringify({
            FV: "1.0", GI: "GW", GS: "GW-1", GV: "1.0", PG: "T1", MV: "Test", MM: "Meter", MS: serial, MF: "1.0", IS: true, IT: "NONE", ID: "",
            RD: [{ TM: "2026-01-01T10:00:00,000+0100 S", TX: "B", RV: 1,     RI: "01-00:01.08.00*FF", RU: "kWh", ST: "G" },
                 { TM: "2026-01-01T10:30:00,000+0100 S", TX: "E", RV: value, RI: "01-00:01.08.00*FF", RU: "kWh", ST: "G" }]
        });
        const hash = { prime256v1: "sha256", secp384r1: "sha384", ed25519: null }[type];
        return `OCMF|${payload(stop)}|${JSON.stringify({ SA: algorithm, SD: sign(hash, Buffer.from(payload(signedStop)), privateKey).toString("hex") })}`;
    };
    return {
        document,
        file: (name: string, stop?: number, signedStop?: number): File => ({ name, data: Buffer.from(document(stop, signedStop)) }),
        key:  (name: string): File => ({ name, data: Buffer.from(spki(publicKey).toString("hex")) })
    };
}

/** A document with a signature that nobody made. */
function signedBy(SA: string, SD: string, SE?: string): string {
    const [, payload] = meter("A").document().split("|");
    return `OCMF|${payload ?? ""}|${JSON.stringify({ SA, SD, ...(SE !== undefined ? { SE } : {}) })}`;
}

/** What a report says about the sessions, in the order of the files. */
async function signatures(...files: File[]): Promise<(string | undefined)[]> {
    return (await createVerificationReport(files)).sessions.map(session => session.dimensions.signature);
}

async function sessions(...files: IFileInfo[]): Promise<IChargingSession[]> {
    const record = await createTestChargy(Chargy).DetectAndConvertContentFormat(files);
    if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing record: " + JSON.stringify(record));
    return record.chargingSessions ?? [];
}

const readingOf = (session: IChargingSession | undefined): { status: VerificationResult | undefined; codes: unknown[] } => {
    const result = session?.measurements?.[0]?.values[0]?.result;
    return { status: result?.status, codes: result?.errors?.map(error => error.code) ?? [] };
};

describe("Separate public key files", () => {

    test("every OCMF document finds its key by the signature, whatever the files are called and in any order", async () => {
        const [a, b, c] = [meter("A"), meter("B", "secp384r1"), meter("C", "ed25519")];
        const documents = [a.file("one.ocmf"), b.file("two.ocmf"), c.file("three.ocmf")];
        const keys      = [c.key("publicKey.txt"), a.key("two_publicKey.txt"), b.key("x-public-key.hex"), meter("D").key("one_publicKey.txt")];
        for (const files of [[...documents, ...keys], [...keys, ...documents], [...[...keys].reverse(), ...documents]])
            expect(await signatures(...files)).toEqual(["valid", "valid", "valid"]);
    });

    test.each(["publicKey.txt", "a_publicKey.txt", "meter_publicKey.txt"])("one key named %s verifies all documents of its meter", async name => {
        const a = meter("A");
        expect(await signatures(a.file("a.ocmf"), a.key(name))).toEqual(["valid"]);
        expect(await signatures(a.file("a.ocmf"), a.file("b.ocmf", 3), a.key(name))).toEqual(["valid", "valid"]);
    });

    test("a changed document stays invalid beside its key and says so when several keys were tried", async () => {
        const [a, b] = [meter("A"), meter("B")];
        for (const keys of [[a.key("a_publicKey.txt")], [a.key("publicKey.txt")], [b.key("b_publicKey.txt"), a.key("a_publicKey.txt")], [b.key("b_publicKey.txt")]]) {
            expect(await signatures(a.file("a.ocmf", 9, 2), ...keys)).toEqual(["invalid"]);
            expect(readingOf((await sessions(a.file("a.ocmf", 9, 2), ...keys))[0])).toEqual({
                status: VerificationResult.InvalidSignature,
                codes:  ["Verification_SignatureMismatch", ...(keys.length > 1 ? ["Verification_NoSuppliedKeyFits"] : [])]
            });
        }
    });

    test("a key for another algorithm does not hide that a fitting one was refused", async () => {
        const [a, b] = [meter("A"), meter("B", "secp384r1")];
        for (const keys of [[a.key("1_publicKey.txt"), b.key("2_publicKey.txt")], [a.key("2_publicKey.txt"), b.key("1_publicKey.txt")]])
            expect(readingOf((await sessions(a.file("a.ocmf", 9, 2), ...keys))[0]).status).toBe(VerificationResult.InvalidSignature);
        for (const keys of [[b.key("b_publicKey.txt")], [b.key("b_publicKey.txt"), meter("C", "secp384r1").key("c_publicKey.txt")]])
            expect(readingOf((await sessions(a.file("a.ocmf"), ...keys))[0])).toEqual({
                status: VerificationResult.InvalidPublicKey,
                codes:  ["Verification_PublicKeyDecodingFailed", ...(keys.length > 1 ? ["Verification_NoSuppliedKeyFits"] : [])]
            });
    });

    test("a document without any key reports the missing key", async () => {
        const [a, b] = [meter("A"), meter("B")];
        expect(readingOf((await sessions(a.file("a.ocmf"), b.file("b.ocmf")))[0])).toEqual({ status: VerificationResult.PublicKeyNotFound, codes: [] });
    });

    test("keys are only tried within their own archive", async () => {
        const [a, b] = [meter("A"), meter("B")];
        const first  = { name: "first.tar.gz",  data: archive(a.file("a.ocmf"), b.key("b_publicKey.txt")) };
        const second = { name: "second.tar.gz", data: archive(b.file("b.ocmf"), a.key("a_publicKey.txt")) };
        expect(await signatures(first, second)).toEqual(["invalid", "invalid"]);
    });

    test("with too many combinations only the key with the name of the document is used", async () => {
        const [a, b] = [meter("A"), meter("B")];
        const files  = [a.file("a.ocmf"), { name: "c.ocmf", data: Buffer.from("OCMF|".repeat(MAX_KEY_ATTEMPTS / 2)) }, b.key("x_publicKey.txt")];
        expect(readingOf((await sessions(...files, a.key("other_publicKey.txt")))[0]).status).toBe(VerificationResult.PublicKeyNotFound);
        expect(readingOf((await sessions(...files, a.key("a_publicKey.txt")))[0]).status).toBe(VerificationResult.ValidSignature);
    });

    test("foreign keys do not disturb a PCDF document, its own key is still compared", async () => {
        const document = { name: "a.pcdf", data: fixture("PCDF/pcdf-valid-session-01.pcdf") };
        const own      = /\(PK:([0-9A-Fa-f]+)\)/u.exec(document.data.toString())?.[1];
        if (own === undefined) throw new Error("Missing PCDF key");
        const key      = (name: string): File => ({ name, data: Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200" + own) });
        const other    = meter("B");
        expect(await signatures(document, other.key("b_publicKey.txt"))).toEqual(["valid"]);
        expect(await signatures(document, other.key("x/a_publicKey.txt"), key("y/a_publicKey.txt"))).toEqual(["valid"]);
        const refused = await createTestChargy(Chargy).DetectAndConvertContentFormat([document, other.key("a_publicKey.txt")]);
        expect(IsAChargeTransparencyRecord(refused) && (refused.chargingSessions ?? []).length > 0).toBe(false);
    });

});

describe("Separate ChargePoint key files", () => {

    const directory = "ChargePoint/Testdata-secp256r1/1/compressed/";
    const payload   = { name: "payload.tar.bz2", data: fixture(directory + "0024b10000027b29_1_121708795_payload.FLAT_SESSION.tar.bz2") };
    const pem       = (name: string): File => ({ name, data: fixture(directory + "0024b10000027b29_1-publicKey.pem") });
    const stated    = (EVSEId: string): File => ({ name: "key.chargy", data: Buffer.from(JSON.stringify({
        "@id": "key", "@context": "https://open.charging.cloud/contexts/publicKey+json", subject: { EVSEId }, algorithm: "secp256r1",
        value: Buffer.from(pem("").data.toString().replace(/-----[^-]+-----|\s/gu, ""), "base64").subarray(-65).toString("hex") })) });

    test("finds the key by the signature, whatever the files are called and in any order", async () => {
        const others = [meter("A").key("0024b10000027b29_1-publicKey.txt"), meter("B", "ed25519").key("b_publicKey.txt"), meter("C", "secp384r1").key("c_publicKey.txt")];
        for (const files of [[payload, pem("key.pem")], [payload, ...others, pem("key.pem")], [pem("key.pem"), ...others, payload]])
            expect((await sessions(...files))[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
    });

    test("a broken key does not prevent the right one from being used", async () => {
        const broken = { name: "broken.chargy", data: Buffer.from(stated("x").data.toString().replace('"subject":{"EVSEId":"x"},', "").replace(/"value":"04[0-9a-f]{20}/u, '"value":"0400000000000000000000')) };
        expect((await sessions(payload, broken, pem("key.pem")))[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        expect((await sessions(payload, broken))[0]?.verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
    });

    test("a key that does not fit is refused and names both possible reasons", async () => {
        const result = (await sessions(payload, meter("A").key("a_publicKey.txt")))[0]?.verificationResult;
        expect(result?.status).toBe(SessionVerificationResult.InvalidSignature);
        expect(result?.errors?.map(error => error.code)).toEqual(["Verification_NoSuppliedKeyFits"]);
    });

    test("a key that states another EVSE itself is not tried", async () => {
        expect((await sessions(payload, stated("0024b10000027b29_1")))[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        expect((await sessions(payload, stated("0024b10000027b29_2")))[0]?.verificationResult?.status).toBe(SessionVerificationResult.PublicKeyNotFound);
    });

    test("keys for other algorithms only mean that the key is missing", async () => {
        expect((await sessions(payload, meter("B", "ed25519").key("b_publicKey.txt")))[0]?.verificationResult?.status).toBe(SessionVerificationResult.PublicKeyNotFound);
    });

});

describe("An unusable OCMF key", () => {

    const documents = { ECDSA: meter("A").document(), EdDSA: meter("B", "ed25519").document() };

    test.each([
        ["of the wrong length", "aabb",              "hex",     VerificationResult.InvalidPublicKey,       ["Verification_PublicKeyDecodingFailed"]],
        ["that is no hex",      "?!",                "hex",     VerificationResult.UnknownPublicKeyFormat, ["Verification_PublicKeyDecodingFailed"]],
        ["that is no base64",   "?!",                "base64",  VerificationResult.UnknownPublicKeyFormat, ["Verification_PublicKeyDecodingFailed"]],
        ["in no known form",    "?!",                undefined, VerificationResult.UnknownPublicKeyFormat, ["Verification_PublicKeyDecodingFailed"]],
        ["that is empty",       "",                  "hex",     VerificationResult.PublicKeyNotFound,      []],
        ["that is blank",       "  ",                undefined, VerificationResult.PublicKeyNotFound,      []]
    ] as const)("%s is named as such for every algorithm", async (_, key, encoding, status, codes) => {
        for (const [algorithm, document] of Object.entries(documents)) {
            const record = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(document, key, encoding);
            expect(readingOf(IsAChargeTransparencyRecord(record) ? record.chargingSessions?.[0] : undefined), algorithm).toEqual({ status, codes });
        }
    });

    test("without coordinates is not reported as a malformed signature", async () => {
        const read = async (value: string): Promise<unknown> => {
            const key    = JSON.parse(JSON.stringify({ algorithm: "secp256r1", encoding: "hex", format: "XY", value })) as OCMFPublicKeys;
            const record = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(documents.ECDSA, key, "hex");
            return readingOf(IsAChargeTransparencyRecord(record) ? record.chargingSessions?.[0] : undefined);
        };
        expect(await read("aabb")).toEqual({ status: VerificationResult.InvalidPublicKey,  codes: ["Verification_PublicKeyDecodingFailed"] });
        expect(await read("")).    toEqual({ status: VerificationResult.PublicKeyNotFound, codes: [] });
    });

    test.each(["00", "ff"])("made of %s bytes is never a valid one", async byte => {
        const record = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(documents.EdDSA, byte.repeat(32), "hex");
        const result = readingOf(IsAChargeTransparencyRecord(record) ? record.chargingSessions?.[0] : undefined);
        expect(result).toEqual(byte === "ff"
            ? { status: VerificationResult.InvalidPublicKey, codes: ["Verification_PublicKeyDecodingFailed"] }
            : { status: VerificationResult.InvalidSignature, codes: ["Verification_SignatureMismatch"] });
    });

    test.each([
        ["EdDSA-Ed25519",               VerificationResult.InvalidPublicKey,       "Verification_PublicKeyDecodingFailed"],
        ["ML-DSA-44",                   VerificationResult.InvalidPublicKey,       "Verification_PublicKeyDecodingFailed"],
        ["ECDSA-secp256r1-SHA256",      VerificationResult.InvalidPublicKey,       "Verification_PublicKeyDecodingFailed"],
        ["ECDSA-brainpool256r1-SHA256", VerificationResult.UnknownSignatureFormat, "Verification_UnknownSignatureFormat"],
        ["RSA-PSS-2048",                VerificationResult.UnknownSignatureFormat, "Verification_UnknownSignatureFormat"]
    ] as const)("is kept with a %s document, so that an exported record gives the same reason again", async (algorithm, status, code) => {
        const document = { name: "a.ocmf", data: Buffer.from(signedBy(algorithm, "3006020101020101")) };
        const [session] = await sessions(document, meter("B", "secp384r1").key("publicKey.txt"));
        expect(readingOf(session)).toMatchObject({ status, codes: expect.arrayContaining([code]) as unknown });

        const record = await createTestChargy(Chargy).DetectAndConvertContentFormat([document, meter("B", "secp384r1").key("publicKey.txt")]);
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing record");
        const [again] = await sessions({ name: "a.chargy", data: Buffer.from(JSON.stringify(CloneCTR(record))) });
        expect(readingOf(again)).toEqual({ status, codes: [code] });
    });

});

describe("An OCMF signature that cannot be checked", () => {

    const key = meter("A").key("publicKey.txt");
    const read = async (document: string, ...keys: File[]): Promise<ReturnType<typeof readingOf>> =>
        readingOf((await sessions({ name: "a.ocmf", data: Buffer.from(document) }, ...keys))[0]);

    test.each(["aabb", "3006020101020101"])("by an unknown algorithm is named as such, whatever the signature %s looks like", async signature => {
        const expected = { status: VerificationResult.UnknownSignatureFormat, codes: ["Verification_UnknownSignatureFormat"] };
        expect(await read(signedBy("RSA-PSS-2048", signature))).     toEqual(expected);
        expect(await read(signedBy("RSA-PSS-2048", signature), key)).toEqual(expected);
        expect(await read(signedBy("ECDSA-secp256r1-SHA256", signature, "rot13"), key)).toEqual(expected);
    });

    test("because it cannot be read names this reason", async () => {
        const expected = { status: VerificationResult.InvalidSignature, codes: ["Verification_SignatureMalformed"] };
        expect(await read(signedBy("ECDSA-secp256r1-SHA256", "aabb"))).     toEqual(expected);
        expect(await read(signedBy("ECDSA-secp256r1-SHA256", "aabb"), key)).toEqual(expected);
    });

    describe.each(["prime256v1", "ed25519"] as const)("of a %s key", type => {

        const signer   = meter("A", type);
        const original = signer.document();
        const parts    = original.split("|");
        const hex      = (JSON.parse(parts[2] ?? "") as { SD: string }).SD;
        const base64   = Buffer.from(hex, "hex").toString("base64");
        const reading  = async (SD: unknown, SE?: string): Promise<IMeasurementValue | undefined> => {
            const document = `OCMF|${parts[1] ?? ""}|${JSON.stringify({ ...(JSON.parse(parts[2] ?? "") as object), SD, SE })}`;
            return (await sessions({ name: "a.ocmf", data: Buffer.from(document) }, signer.key("publicKey.txt")))[0]?.measurements?.[0]?.values[0];
        };
        const details = async (value: IMeasurementValue | undefined): Promise<IMeasurementDetailModel> => {
            const model = value === undefined ? undefined : await value.method?.BuildMeasurementDetails(value);
            if (model === undefined || model instanceof Error) throw new Error("Missing details");
            return model;
        };

        test.each<[string, unknown, string?]>([
            ["hex with other characters behind it",     hex + "ZZ"],
            ["hex with a single digit behind it",       hex + "a"],
            ["hex with a space inside",                 hex.slice(0, 20) + " " + hex.slice(20)],
            ["hex with a prefix",                       "0x" + hex, "hex"],
            ["Base64 without its encoding",             base64],
            ["Base64 with other characters inside",     base64.slice(0, 20) + "!" + base64.slice(20), "base64"],
            ["Base64 with other characters behind it",  base64 + "!!", "base64"],
            ["Base64 without its padding",              base64.replace(/=+$/u, "") + (base64.endsWith("=") ? "" : "A"), "base64"],
            ["a list of the right bytes",               [...Buffer.from(hex, "hex")]],
            ["a list of the right bytes as Base64",     [...Buffer.from(hex, "hex")], "base64"],
            ["a number",                                5],
            ["an object",                               { value: hex }],
            ["nothing",                                 ""],
            ["only white space",                        " \n", "base64"]
        ])(`with a ${type} key, %s is refused as unreadable and can still be shown`, async (_name, SD, SE) => {
            const value = await reading(SD, SE);
            expect({ status: value?.result?.status, codes: value?.result?.errors?.map(error => error.code) }).toEqual({
                status: VerificationResult.InvalidSignature,
                codes:  ["Verification_SignatureMalformed"]
            });
            expect((await details(value)).expectedSignature).toBeUndefined();
        });

        test.each<[string, string, string?]>([
            ["hex",                                     hex],
            ["hex in capital letters",                  hex.toUpperCase(), "HEX"],
            ["hex with an empty encoding",              hex, ""],
            ["hex between white space",                 " \t" + hex + "\r\n"],
            ["Base64",                                  base64, "base64"],
            ["Base64 between white space",              "\n" + base64 + " ", "Base64"],
            ["Base64 in several lines",                 base64.replace(/.{64}/gu, "$&\r\n"), "base64"]
        ])(`with a ${type} key, %s is read completely`, async (_name, SD, SE) => {
            const value = await reading(SD, SE);
            expect(value?.result?.status).toBe(VerificationResult.ValidSignature);
            expect(JSON.stringify((await details(value)).expectedSignature).replace(/[^0-9A-Za-z]/gu, "").toLowerCase()).toContain(hex.slice(-64));
        });

    });

    test("is shown without an expected signature when its encoding is unknown", async () => {
        const value = (await sessions({ name: "a.ocmf", data: Buffer.from(signedBy("ECDSA-secp256r1-SHA256", "aabb", "rot13")) }))[0]?.measurements?.[0]?.values[0];
        const model = value === undefined ? undefined : await value.method?.BuildMeasurementDetails(value);
        expect(model).not.toBeInstanceOf(Error);
        expect(model).not.toHaveProperty("expectedSignature");
    });

});
