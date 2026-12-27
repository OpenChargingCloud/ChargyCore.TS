/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
    Chargy, IsAChargeTransparencyRecord, OCMF, SessionVerificationResult, VerificationResult, WarningLevel,
    type IChargeTransparencyRecord, type IWarning
} from "../src/index";
import { createTestChargy } from "./chargyTestRuntime";
import { verifyChargeData } from "./testHelper";

const Valid = SessionVerificationResult.ValidSignature;

function record(result: unknown): IChargeTransparencyRecord {
    if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a record");
    return result;
}
async function fixture(path: string): Promise<IChargeTransparencyRecord> {
    return record(await verifyChargeData(path, new Uint8Array(readFileSync(new URL("./fixtures/" + path, import.meta.url)))));
}
const warnings = (from: IChargeTransparencyRecord): (IWarning[] | undefined)[] =>
    (from.chargingSessions ?? []).map(session => session.verificationResult?.warnings);
const algorithms = (from: IChargeTransparencyRecord): (string | undefined)[] =>
    warnings(from).map(list => list?.find(({ code }) => code === "Verification_OutdatedCryptography")?.details);
const statuses = (from: IChargeTransparencyRecord): unknown[] =>
    (from.chargingSessions ?? []).map(session => session.verificationResult?.status);

function signedOCMF(namedCurve: string, SA: string): { document: string; key: string } {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve });
    const payload = JSON.stringify({
        FV: "1.0", GI: "Test", GS: "GATEWAY-1", PG: "T1", MV: "Test", MM: "Meter", MS: "METER-1",
        IS: true, IL: "VERIFIED", IF: [], IT: "ISO14443", ID: "USER-1",
        RD: ([["10", "B", 10], ["11", "E", 20]] as const).map(([hour, TX, RV]) => ({
            TM: `2026-01-01T${hour}:00:00,000+0000 S`, TX, RV, RI: "1-b:1.8.0", RU: "kWh", EF: "", ST: "G" }))
    });
    const SD = sign("sha256", Buffer.from(payload), privateKey).toString("hex");
    return { document: `OCMF|${payload}|${JSON.stringify({ SA, SD })}`,
             key: publicKey.export({ type: "spki", format: "der" }).toString("hex") };
}
const xml = ({ document, key }: { document: string; key: string }): string =>
    `<values><value><signedData format="OCMF" encoding="plain">${document}</signedData><publicKey encoding="plain">${key}</publicKey></value></values>`;

describe("OCMF on 192 bit curves", () => {

    const profiles = [["secp192k1", "ECDSA-secp192k1-SHA256"], ["prime192v1", "ECDSA-secp192r1-SHA256"]] as const;

    test.each(profiles)("verifies %s and adds a warning", async (curve, SA) => {
        const result = record(await verifyChargeData("record.xml", xml(signedOCMF(curve, SA))));
        expect(statuses(result)).toEqual([Valid]);
        expect(warnings(result)).toEqual([[{
            level: WarningLevel.medium, code: "Verification_OutdatedCryptography", details: SA,
            message: { de: expect.stringContaining("veralteten") as unknown, en: expect.stringContaining("outdated") as unknown }
        }]]);
        // The counters of a verification report cover the warnings of the record.
        expect(result.warnings ?? []).toEqual([]);
        const again = record(await verifyChargeData("exported.json", JSON.stringify(result)));
        expect(statuses(again)).toEqual([Valid]);
        expect(algorithms(again)).toEqual([SA]);
    });

    test.each(profiles)("refuses changed data and foreign keys on %s", async (curve, SA) => {
        const signed = signedOCMF(curve, SA);
        const changed = record(await verifyChargeData("record.xml", xml({ ...signed, document: signed.document.replace('"RV":20', '"RV":21') })));
        expect(statuses(changed)).toEqual([SessionVerificationResult.InvalidSignature]);
        expect(algorithms(changed)).toEqual([undefined]);

        const foreign = record(await verifyChargeData("record.xml", xml({ ...signed, key: signedOCMF(curve, SA).key })));
        expect(statuses(foreign)).toEqual([SessionVerificationResult.InvalidSignature]);

        // The two curves have keys of the same length.
        const other = signedOCMF(curve === "secp192k1" ? "prime192v1" : "secp192k1", SA).key;
        for (const key of [other, signed.key.slice(0, -2) + (signed.key.endsWith("00") ? "01" : "00")]) {
            const invalid = record(await verifyChargeData("record.xml", xml({ ...signed, key })));
            expect(statuses(invalid)).toEqual([SessionVerificationResult.InvalidPublicKey]);
        }
    });

    test("checks the coordinates of a key that is given without its curve", async () => {
        const { document, key } = signedOCMF("prime192v1", "ECDSA-secp192r1-SHA256");
        const [x, y] = [key.slice(-96, -48), key.slice(-48)];
        const parse = async (publicKey: { x: string; y: string }): Promise<unknown> => {
            const result = record(await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocuments([document],
                { algorithm: "secp192r1", format: "XY", encoding: "hex", value: "", ...publicKey }));
            return result.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status;
        };
        expect(await parse({ x, y })).toBe(VerificationResult.ValidSignature);
        expect(await parse({ x: y, y: x })).toBe(VerificationResult.InvalidPublicKey);
    });

    test("verifies the SAFE test data signed on secp192k1", async () => {
        const result = await fixture("SAFE/SAFE-Testdata-04.xml");
        expect(statuses(result)).toEqual([Valid, Valid]);
        expect(algorithms(result)).toEqual(["ECDSA-secp192k1-SHA256", "ECDSA-secp192k1-SHA256"]);
    });

});

describe("Outdated cryptography of other formats", () => {

    const p192 = "ECDSA-secp192r1-SHA256";

    test.each([
        ["Alfen",       "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml", p192],
        ["EMH",         "chargeIT/chargeIT-Testdata-02.chargy", p192],
        ["EDL40",       "EDL40plus/edl40plus-sml-within-safe-xml-container-01.xml", p192],
        ["EDL XML",     "format-audit/edl.xml", p192],
        ["Mennekes",    "Mennekes/test1.xml", p192],
        ["ChargePoint", "ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy", "ECDSA-secp224k1-SHA256"]
    ])("%s sessions stay valid and get the warning", async (_, path, algorithm) => {
        const result = await fixture(path);
        expect(statuses(result)).toEqual([Valid]);
        expect(algorithms(result)).toEqual([algorithm]);
    });

    test.each([
        "ISA_EDL40/isa-edl-40p-ok.xml", "PCDF/pcdf-valid-session-01.pcdf",
        "POISession/completed-session-with-evse-proof.chargy", "SAFE/SAFE-Testdata-02_withXMLNamespace.xml"
    ])("%s with a 256 bit curve gets none", async path => {
        const result = await fixture(path);
        expect(statuses(result)).toEqual([Valid]);
        expect(warnings(result)).toEqual([undefined]);
    });

    test("a file cannot state or remove the warning", async () => {
        const result = await fixture("POISession/completed-session-with-evse-proof.chargy");
        const exported = JSON.parse(JSON.stringify(result)) as { chargingSessions: { verificationResult: object }[] };
        const session = exported.chargingSessions[0];
        if (session === undefined) throw new Error("Expected a session");
        session.verificationResult = { status: Valid, warnings: [{ level: "high", message: { en: "forged" }, code: "Verification_OutdatedCryptography" }] };
        expect(warnings(record(await verifyChargeData("exported.json", JSON.stringify(exported))))).toEqual([undefined]);
    });

});
