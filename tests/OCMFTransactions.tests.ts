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

import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
    Chargy, IsAChargeTransparencyRecord, OCMF, SessionVerificationResult,
    type IChargeTransparencyRecord, type IChargingSession, type IOCMFMeasurementValue
} from "../src/index";
import { createTestChargy } from "./chargyTestRuntime";
import { verifyChargeData } from "./testHelper";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const key = publicKey.export({ type: "spki", format: "der" }).toString("hex");

type Reading = readonly [time: string, transaction: string | undefined, value: number, obis?: string];

/** Signs what a meter would, one document per call. Times are hours and minutes of one day. */
function signed(pg: string, readings: readonly Reading[], fields: Record<string, unknown> = {}): string {
    const payload = JSON.stringify({
        FV: "1.0", GI: "Test", GS: "GATEWAY-1", PG: pg, MV: "Test", MM: "Meter", MS: "METER-1",
        IS: true, IL: "VERIFIED", IF: [], IT: "ISO14443", ID: "USER-1",
        RD: readings.map(([time, TX, RV, RI = "1-b:1.8.0"]) => ({
            TM: `2026-01-01T${time}:00,000+0000 S`, ...(TX === undefined ? {} : { TX }), RV, RI, RU: "kWh", EF: "", ST: "G"
        })),
        ...fields
    });
    const SD = sign("sha256", Buffer.from(payload), privateKey).toString("hex");
    return `OCMF|${payload}|${JSON.stringify({ SA: "ECDSA-secp256r1-SHA256", SD })}`;
}

async function parse(...documents: string[]): Promise<IChargeTransparencyRecord> {
    const text = `<values>${documents.map(document =>
        `<value><signedData format="OCMF" encoding="plain">${document}</signedData><publicKey encoding="plain">${key}</publicKey></value>`
    ).join("")}</values>`;
    const result = await verifyChargeData("record.xml", text);
    if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a record: " + JSON.stringify(result));
    return result;
}

const readings = (session: IChargingSession | undefined): string[] =>
    (session?.measurements ?? []).flatMap(measurement => measurement.values as IOCMFMeasurementValue[]).
        map(value => `${value.transaction ?? "-"} ${value.value.toString()}`);
const shown = (record: IChargeTransparencyRecord): string[][] => (record.chargingSessions ?? []).map(readings);
const completeness = (record: IChargeTransparencyRecord): unknown[] =>
    (record.chargingSessions ?? []).map(session => session.verificationResult?.dimensions?.completeness);
const statuses = (record: IChargeTransparencyRecord): unknown[] =>
    (record.chargingSessions ?? []).map(session => session.verificationResult?.status);

const Valid = SessionVerificationResult.ValidSignature;

describe("Several charging sessions within one OCMF file", () => {

    test("keeps two sessions of the same user at the same meter apart", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]]));
        expect(shown(record)).toEqual([["B 10", "E 20"], ["B 50", "E 55"]]);
        expect(statuses(record)).toEqual([Valid, Valid]);
        expect(completeness(record)).toEqual(["complete", "complete"]);
        expect(record.chargingSessions?.map(({ begin, end }) => [begin, end])).toEqual([
            ["2026-01-01T10:00:00.000+00:00", "2026-01-01T11:00:00.000+00:00"],
            ["2026-01-01T12:00:00.000+00:00", "2026-01-01T13:00:00.000+00:00"]
        ]);
        expect([record.begin, record.end]).toEqual(["2026-01-01T10:00:00.000+00:00", "2026-01-01T13:00:00.000+00:00"]);
        expect(record["contract"]).toMatchObject({ "@id": "USER-1" });
        expect(record.contracts).toBeUndefined();
    });

    test("shows the sessions of every user and assigns no contract to all of them", async () => {
        const record = await parse(
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]], { ID: "USER-2", TT: "two" }),
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]], { TT: "one" }));
        expect(shown(record)).toEqual([["B 50", "E 55"], ["B 10", "E 20"]]);
        expect(record["contract"]).toBeUndefined();
        expect(record.contracts?.map(contract => contract["@id"])).toEqual(["USER-2", "USER-1"]);
        expect(record.chargingTariffs?.map(tariff => tariff["@id"])).toEqual(["two", "one"]);
        expect(record["ocmf"]).toMatchObject({ meterSerial: "METER-1" });
        expect(record["ocmf"]).not.toHaveProperty("tariffText");
        expect(record.begin).toBe("2026-01-01T10:00:00.000+00:00");
    });

    test("pairs separate start and end documents by their counters, whatever their order in the file", async () => {
        const [b1, e1, b2, e2] = [
            signed("T9",  [["10:00", "B", 10]]), signed("T10", [["11:00", "E", 20]]),
            signed("T11", [["12:00", "B", 50]]), signed("T12", [["13:00", "R", 55]])] as const;
        expect(shown(await parse(b1, e1, b2, e2))).toEqual([["B 10", "E 20"], ["B 50", "R 55"]]);
        const mixed = await parse(b2, b1, e2, e1);
        expect(shown(mixed)).toEqual([["B 50", "R 55"], ["B 10", "E 20"]]);
        expect(statuses(mixed)).toEqual([Valid, Valid]);
        // The order within a session stays as given, and is judged as for a file of its own.
        const reversed = await parse(e2, b1, e1, b2);
        expect(shown(reversed)).toEqual([["R 55", "B 50"], ["B 10", "E 20"]]);
        expect(statuses(reversed)).toEqual([...statuses(await parse(e2, b2)), Valid]);
    });

    test("separates sessions of a clock that was never set", async () => {
        const record = await parse(
            signed("T1", [["00:00", "B", 10]]), signed("T2", [["00:00", "E", 20]]),
            signed("T3", [["00:00", "B", 50]]), signed("T4", [["00:00", "E", 55]]));
        expect(shown(record)).toEqual([["B 10", "E 20"], ["B 50", "E 55"]]);
    });

    test("keeps a start reading that is signed again together with the end in one session", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10]]),
            signed("T2", [["10:00", "B", 10], ["11:00", "E", 20]]));
        expect(shown(record)).toEqual([["B 10", "B 10", "E 20"]]);
    });

    test("keeps a complete record after its separate parts in one session", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10]]), signed("T2", [["11:00", "E", 20]]),
            signed("T3", [["10:00", "B", 10], ["11:00", "E", 20]]));
        expect(shown(record)).toHaveLength(1);
    });

    test("does not add readings after an end to the session before", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T3", [["12:30", "C", 52], ["13:00", "E", 55]]));
        expect(shown(record)).toEqual([["B 10", "E 20"], ["C 52", "E 55"]]);
        expect(completeness(record)).toEqual(["complete", "incomplete"]);
    });

    test("separates two begins even when a vendor repeats the counter", async () => {
        const record = await parse(
            signed("T7", [["10:00", "B", 10]]), signed("T7", [["11:00", "E", 20]]),
            signed("T7", [["12:00", "B", 50]]), signed("T7", [["13:00", "E", 55]]));
        expect(shown(record)).toEqual([["B 10", "E 20"], ["B 50", "E 55"]]);
        expect(completeness(record)).toEqual(["complete", "complete"]);
    });

    test("keeps fiscal readings out of several sessions", async () => {
        const fiscal = signed("F1", [["11:30", undefined, 30]]);
        const first  = signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]);
        expect(shown(await parse(first, fiscal))).toEqual([["B 10", "E 20", "- 30"]]);
        expect(shown(await parse(first, fiscal, signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]])))).
            toEqual([["B 10", "E 20"], ["- 30"], ["B 50", "E 55"]]);
    });

    test("gives a session the same id within a file and on its own", async () => {
        const documents = [
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]])] as const;
        const ids = (await parse(...documents)).chargingSessions?.map(session => session["@id"]);
        expect(ids).toEqual([
            (await parse(documents[0])).chargingSessions?.[0]?.["@id"],
            (await parse(documents[1])).chargingSessions?.[0]?.["@id"]
        ]);
        expect(new Set(ids).size).toBe(2);
    });

    test("verifies each session on its own", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]]).replace('"RV":55', '"RV":95'));
        expect(statuses(record)).toEqual([Valid, SessionVerificationResult.InvalidSignature]);
        expect(record.status).not.toBe(Valid);
    });

    test("reports sessions that cannot be read instead of dropping them", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]], { FV: "9.9" }));
        expect(shown(record)).toEqual([["B 10", "E 20"]]);
        expect(record.errors?.map(error => error.code)).toEqual(["OCMF_RECORDS_UNREADABLE"]);
        expect(record.errors?.[0]?.message["de"]).toContain("Nicht alle OCMF-Datensätze");
    });

    test("reports OCMF data that is no complete document beside a readable session", async () => {
        const good = signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]);
        const next = signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]]);
        const unsigned = next.slice(0, next.lastIndexOf("|"));
        const alone = await parse(good);
        expect(alone.errors).toBeUndefined();
        for (const rest of [unsigned, "garbage"]) {
            const record = await parse(good, rest);
            expect(record.errors?.map(error => error.code)).toEqual(["OCMF_RECORDS_UNREADABLE"]);
            expect(record.chargingSessions?.[0]?.["@id"]).toBe(alone.chargingSessions?.[0]?.["@id"]);
        }
        const errors = async (...documents: string[]): Promise<unknown> => {
            const result = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocuments(documents, key, "hex");
            if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a record");
            return result.errors?.length ?? 0;
        };
        expect(await errors(good + "\n" + next)).toBe(0);
        expect(await errors(good + "\n" + unsigned)).toBe(1);
        expect(await errors("Your receipt:\n" + good + "\n", " ")).toBe(0);
    });

    test("names an invalid counter instead of guessing an order", async () => {
        const result = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocuments([
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("X2", [["12:00", "B", 50], ["13:00", "E", 55]])], key, "hex");
        expect(result).toMatchObject({ status: SessionVerificationResult.InvalidSessionFormat });
    });

    test("an OCPI envelope describes one session and refuses two", async () => {
        const envelope = async (...documents: string[]): Promise<unknown> => verifyChargeData("cdr.json", JSON.stringify({
            encoding_method: "OCMF", public_key: key, signed_values: documents.map(signed_data => ({ nature: "", plain_data: "", signed_data }))
        }));
        const first = signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]);
        const documents = [first, signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]])];
        const ocmf = new OCMF(createTestChargy(Chargy));
        expect(IsAChargeTransparencyRecord(await ocmf.TryToParseOCMFDocuments([first], key, "hex", undefined, true))).toBe(true);
        expect(await ocmf.TryToParseOCMFDocuments(documents, key, "hex", undefined, true)).
            toMatchObject({ status: SessionVerificationResult.InvalidSessionFormat });
        expect(IsAChargeTransparencyRecord(await envelope(...documents))).toBe(false);
    });

    test("verifies every session again after an export as CTR JSON", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]),
            signed("T2", [["12:00", "B", 50], ["13:00", "E", 55]], { ID: "USER-2" }));
        const again = await verifyChargeData("exported.json", JSON.stringify(record));
        if (!IsAChargeTransparencyRecord(again)) throw new Error("Expected a record");
        expect(shown(again)).toEqual([["B 10", "E 20"], ["B 50", "E 55"]]);
        expect(statuses(again)).toEqual([Valid, Valid]);
    });

});

describe("OCMF pagination", () => {

    test("a missing document makes a session incomplete, its signatures stay valid", async () => {
        const begin = signed("T4", [["10:00", "B", 10]]);
        const between = signed("T5", [["10:30", "C", 15]]);
        const end = signed("T6", [["11:00", "E", 20]]);
        expect(completeness(await parse(begin, between, end))).toEqual(["complete"]);
        const gap = await parse(begin, end);
        expect(completeness(gap)).toEqual(["incomplete"]);
        expect(statuses(gap)).toEqual([Valid]);
        expect(gap.chargingSessions?.[0]?.verificationResult?.dimensions?.signature).toBe("valid");
    });

    test("counts the documents of the session, not of a single register", async () => {
        const other = "1-b:2.8.0";
        const record = await parse(
            signed("T4", [["10:00", "B", 10], ["10:00", "B", 1, other]]),
            signed("T5", [["10:30", "C", 15]]),
            signed("T6", [["11:00", "E", 20], ["11:00", "E", 2, other]]));
        expect(completeness(record)).toEqual(["complete"]);
    });

    test("counts a document without a transaction reference, but no fiscal one", async () => {
        const begin = signed("T4", [["10:00", "B", 10]]);
        const end   = signed("T6", [["11:00", "E", 20]]);
        expect(completeness(await parse(begin, signed("T5", [["10:30", undefined, 15]]), end))).toEqual(["not-evaluated"]);
        expect(completeness(await parse(begin, signed("F5", [["10:30", undefined, 15]]), end))).toEqual(["incomplete"]);
    });

    test("documents of one session may share a counter", async () => {
        const record = await parse(signed("T42", [["10:00", "B", 10]]), signed("T42", [["11:00", "E", 20]]));
        expect(completeness(record)).toEqual(["complete"]);
    });

});

describe("A single reading of a further register", () => {

    const further = "1-b:1.9.0";

    test("a KEBA record on its own is valid and complete", async () => {
        const text  = readFileSync(new URL("./fixtures/KEBA/KEBA_container.xml", import.meta.url), "utf8");
        const start = text.indexOf("<value>");
        const one   = text.slice(0, text.indexOf("</value>", start) + "</value>".length) + "</values>";
        const record = await verifyChargeData("keba.xml", one);
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected a record");
        expect(shown(record)).toEqual([["B 1234.56", "E 1234.56", "E 0"]]);
        expect(statuses(record)).toEqual([Valid]);
        expect(completeness(record)).toEqual(["complete"]);
    });

    test("needs the begin and the end in the same signed document", async () => {
        const separate = await parse(
            signed("T1", [["10:00", "B", 10]]),
            signed("T2", [["11:00", "E", 20], ["11:00", "E", 0, further]]));
        expect(statuses(separate)).toEqual([SessionVerificationResult.AtLeastTwoMeasurementsRequired]);
        expect(completeness(separate)).toEqual(["incomplete"]);
        const divided = await parse(signed("T1", [["10:00", "B", 10], ["11:00", "E", 0, further]]));
        expect(statuses(divided)).toEqual([SessionVerificationResult.AtLeastTwoMeasurementsRequired]);
    });

    test("does not excuse a reading removed from an exported record", async () => {
        const record = await parse(signed("T1", [
            ["10:00", "B", 10], ["11:00", "E", 20], ["10:00", "B", 1, further], ["11:00", "E", 2, further]]));
        expect(statuses(record)).toEqual([Valid]);
        interface Exported { chargingSessions: { measurements: { obis: string; values: {
            ocmfDocument: { payload: { RD: unknown[] } } }[] }[] }[] }
        const exported = JSON.parse(JSON.stringify(record)) as Exported;
        const series = exported.chargingSessions[0]?.measurements.find(({ obis }) => obis === further);
        series?.values.shift();
        // The unsigned copy of the payload in the file claims that nothing is missing.
        series?.values[0]?.ocmfDocument.payload.RD.splice(2, 1);
        const again = await verifyChargeData("exported.json", JSON.stringify(exported));
        if (!IsAChargeTransparencyRecord(again)) throw new Error("Expected a record");
        expect(shown(again)).toEqual([["B 10", "E 20", "E 2"]]);
        expect(statuses(again)).toEqual([SessionVerificationResult.AtLeastTwoMeasurementsRequired]);
        expect(completeness(again)).toEqual(["incomplete"]);
    });

    test("a changed further reading is not accepted", async () => {
        const record = await parse(
            signed("T1", [["10:00", "B", 10], ["11:00", "E", 20], ["11:00", "E", 0, further]]).replace('"RV":0,', '"RV":7,'));
        expect(statuses(record)).toEqual([SessionVerificationResult.InvalidSignature]);
    });

});

describe("Payloads of another shape", () => {

    const refused = async (fields: Record<string, unknown>): Promise<unknown> => {
        const result = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocuments([signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]], fields)]);
        return IsAChargeTransparencyRecord(result) ? "record" : result.status;
    };

    test("fields of a wrong type are not read", async () => {
        expect(await refused({})).toBe("record");
        for (const fields of [{ PG: 1 }, { PG: null }, { PG: "Tx" }, { PG: "X1" }, { FV: "2.0" }, { RD: [] }, { RD: {} }, { RD: null }])
            expect(await refused(fields), JSON.stringify(fields)).toBe(SessionVerificationResult.InvalidSessionFormat);
    });

    test("a document that is divided between two parts of a container is read", async () => {
        const document = signed("T1", [["10:00", "B", 10], ["11:00", "E", 20]]);
        const middle   = document.indexOf("}|{") + 1;
        const result   = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocuments([document.slice(0, middle), document.slice(middle)], key, "hex");
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a record");
        expect(shown(result)).toEqual([["B 10", "E 20"]]);
        expect(result.errors ?? []).toEqual([]);
    });

});
