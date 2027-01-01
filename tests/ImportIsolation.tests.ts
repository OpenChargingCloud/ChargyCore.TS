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


import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { Chargy, IsAChargeTransparencyRecord, createVerificationReport, WarningLevel, verifySessionEVData, MAX_ARCHIVE_NESTING_DEPTH,
    CloneCTR, getSessionSourceFile, verifyEmbeddedSignatures, canonicalJSONBytes, reconcileDualCTRs,
    type IChargeTransparencyRecord, type IDocumentPublicKey, type IEVMeasurementValueVerificationResult } from "@open-charging-cloud/chargy-core";
import fixture from "./fixtures/CTR-EV/signed-reading.json";
import { archive } from "./testArchive";

function source(id: string, encoding?: "hex" | "base64"): typeof fixture {
    const ctr = structuredClone(fixture);
    ctr["@id"] = id;
    const session = ctr.chargingSessions[0];
    const key = ctr.electricVehicles[0]?.publicKeys[0];
    const signature = session?.evMeasurements[0]?.values[0]?.signatures[0];
    if (!session || !key || !signature) throw new Error("Missing test receipt");
    session["@id"] = id;
    if (encoding) {
        Object.assign(ctr, { keyIdGeneration: ["raw", "SHA-256", encoding] });
        Reflect.deleteProperty(key, "@id");
        signature.keyId = createHash("sha256").update(Buffer.from(key.value, "hex")).digest(encoding);
    }
    return ctr;
}

function files(...records: typeof fixture[]): { name: string; data: Buffer }[] {
    return records.map(r => ({ name: r["@id"] + ".json", data: Buffer.from(JSON.stringify(r)) }));
}

async function imported(records: typeof fixture[], pins?: IDocumentPublicKey[]): Promise<IChargeTransparencyRecord> {
    const result = await new Chargy({}, ["en"], undefined, false, undefined, pins).DetectAndConvertContentFormat(files(...records));
    if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected CTR");
    return result;
}

describe("Source-local CTR verification", () => {
    test("indexes operator, pool, station and EVSE paths without adding parents to the source", async () => {
        type Id = { "@id": string };
        type EVSE = Id & { energyMeters: Id[] };
        type Station = Id & { EVSEs: EVSE[] };
        const evse = (id: string): EVSE => ({ "@id": id, energyMeters: [{ "@id": "m-" + id }] });
        const station = (id: string): Station => ({ "@id": id, EVSEs: [evse(id)] });
        const pool = (id: string): Id & { chargingStations: Station[] } => ({ "@id": id, chargingStations: [station(id)] });
        const ctr = {
            ...source("hierarchy"),
            chargingStationOperators: [{
                "@id": "operator",
                chargingPools: [pool("operator-pool")],
                chargingStations: [station("operator-station")],
                EVSEs: [evse("operator-evse")]
            }],
            chargingPools: [pool("pool")],
            chargingStations: [station("station"), { "@id": "direct", energyMeters: [{ "@id": "meter" }] }]
        };
        const chargy = new Chargy({}, ["en"]);
        const result = await chargy.DetectAndConvertContentFormat(files(ctr));
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Missing indexed record");
        for (const id of ["operator-pool", "operator-station", "pool", "station"]) {
            const meter = chargy.GetMeter("m-" + id);
            expect(meter).toMatchObject({ EVSEId: id, chargingStationId: id });
            expect(meter?.EVSE).toBe(chargy.GetEVSE(id));
            expect(meter?.chargingStation).toBe(chargy.GetChargingStation(id));
            expect(meter?.EVSE?.chargingStation).toBe(meter?.chargingStation);
        }
        expect(chargy.GetChargingPool("operator-pool")?.chargingStations?.[0]).toBe(chargy.GetChargingStation("operator-pool"));
        expect(chargy.GetMeter("m-operator-evse")?.EVSE).toBe(chargy.GetEVSE("operator-evse"));
        expect(chargy.GetMeter("m-operator-evse")?.chargingStation).toBeUndefined();
        expect(chargy.GetMeter("meter")?.chargingStation).toBe(chargy.GetChargingStation("direct"));
        expect(chargy.GetMeter("meter")?.EVSE).toBeUndefined();
        expect(chargy.currentCTR.chargingStationOperators).toEqual(ctr.chargingStationOperators);
        expect(chargy.currentCTR.chargingPools).toEqual(ctr.chargingPools);
        expect(chargy.currentCTR.chargingStations).toEqual(ctr.chargingStations);
    });

    test("preserves source bytes and decisions at the archive depth limit and resets the budget per import", async () => {
        const name = "signed-negative-scale.alfen";
        const data = readFileSync(new URL("./fixtures/ALFEN/" + name, import.meta.url));
        let nested = {name, data};
        for (let depth = 0; depth < MAX_ARCHIVE_NESTING_DEPTH; depth++)
            nested = {name: nested.name + ".gz", data: gzipSync(nested.data)};
        const over = {name: nested.name + ".gz", data: gzipSync(nested.data)};
        const chargy = new Chargy({}, ["en"]);
        expect(IsAChargeTransparencyRecord(await chargy.DetectAndConvertContentFormat([over]))).toBe(false);
        const checked = await chargy.DetectAndConvertContentFormat([nested]);
        if (!IsAChargeTransparencyRecord(checked)) throw new Error("Missing nested CTR");
        const session = checked.chargingSessions?.[0];
        if (!session) throw new Error("Missing nested session");
        expect(getSessionSourceFile(session)).toMatchObject({name, data: Uint8Array.from(data)});
        expect(session.verificationResult?.dimensions?.signature).toBe("valid");
        const plain = await createVerificationReport([{name, data}]);
        expect((await createVerificationReport([nested])).sessions).toEqual(plain.sessions);
    });

    test("publishes only the completed aggregate and keeps the failed input beside its verified sibling", async () => {
        const chargy = new Chargy({}, ["en"]);
        const valid = files(source("a", "base64"));
        const malformed = {name: "broken.json", data: Buffer.from('{"@context":}')};
        const checked = await chargy.DetectAndConvertContentFormat([malformed, ...valid]);
        if (!IsAChargeTransparencyRecord(checked)) throw new Error("Missing mixed CTR");
        expect(chargy.internalCTR).toBe(checked);
        expect(checked.invalidDataSets).toMatchObject([{name: malformed.name, result: {status: "InvalidSessionFormat"}}]);
        expect(checked.chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status).toBe("allValid");
        const original = chargy.currentCTR;
        expect(original.chargingSessions?.[0]?.verificationResult).toBeUndefined();
        await chargy.DetectAndConvertContentFormat([malformed]);
        expect(chargy.internalCTR).toBe(checked);
        expect(chargy.currentCTR).toBe(original);
    });

    test("only advertises an identical explicit pipeline on a combined view, even for partial records", () => {
        const merge = (inputs: IChargeTransparencyRecord[]): IChargeTransparencyRecord =>
            new Chargy({}, ["en"]).MergeChargeTransparencyRecords(inputs);
        const partial = { "@id": "a", "@context": "ctr", certainty: 1 };
        const explicit = { ...partial, keyIdGeneration: ["raw", "SHA-256", "base64"] };
        const common = merge([explicit, explicit]);
        expect(common.keyIdGeneration).toEqual(explicit.keyIdGeneration);
        expect(common.keyIdGeneration).not.toBe(explicit.keyIdGeneration);
        expect(merge([partial, explicit]).keyIdGeneration).toBeUndefined();
        expect(merge([explicit, partial, explicit]).keyIdGeneration).toBeUndefined();
    });

    test("keeps what an OCMF document states beside its sessions only where all records agree, in any order", () => {
        const merge = (...inputs: (Record<string, unknown> | undefined)[]): unknown =>
            new Chargy({}, ["en"]).MergeChargeTransparencyRecords(inputs.map(ocmf =>
                ({ "@id": "a", "@context": "ctr", certainty: 1, ...(ocmf ? { ocmf } : {}) })))["ocmf"];
        const a = { formatVersion: "1.0", tariffText: "001;EUR;35", tariffTextInterpretation: { energyFeeCentsPerKWh: 35 } };
        const b = { formatVersion: "1.0", tariffText: "001;EUR;59" };
        expect(merge(a)).toEqual(a);
        expect(merge(a, a)).toEqual(a);
        for (const inputs of [[a, b], [b, a], [a, b, a], [b, a, a]])
            expect(merge(...inputs)).toEqual({ formatVersion: "1.0" });
        // The text of one document does not belong to the session of another format.
        for (const inputs of [[a, undefined], [undefined, a], [undefined, a, a], [a, undefined, a]])
            expect(merge(...inputs)).toBeUndefined();
        expect(merge(undefined, undefined)).toBeUndefined();
    });

    test("isolates detached OCMF keys between archives and diagnoses duplicate IDs within one scope", async () => {
        const doc = { name: "meter.ocmf", data: readFileSync(new URL("./fixtures/OCMF/OCMF-Testdata-01.ocmf", import.meta.url)) };
        const key = { name: "meter_publicKey.txt", data: readFileSync(new URL("./fixtures/OCMF/OCMF-Testdata-01_publicKey.txt", import.meta.url)) };
        const wrong = { name: key.name, data: Buffer.from(generateKeyPairSync("ec", { namedCurve: "prime256v1" })
            .publicKey.export({ type: "spki", format: "der" }).toString("hex")) };
        const a = { name: "a.tar.gz", data: archive(doc, key) };
        const b = { name: "b.tar.gz", data: archive(doc, wrong) };
        const good = (await createVerificationReport([doc, key])).sessions[0];
        const bad = (await createVerificationReport([doc, wrong])).sessions[0];
        expect(good?.dimensions.signature).toBe("valid");
        expect(bad?.dimensions.signature).toBe("invalid");
        expect((await createVerificationReport([a, b])).sessions).toEqual([good, bad]);
        expect((await createVerificationReport([b, a])).sessions).toEqual([bad, good]);
        for (const pair of [[key, wrong], [wrong, key]]) {
            const report = await createVerificationReport([doc, ...pair]);
            expect(report.sessions[0]?.errorCodes).toContain("AMBIGUOUS_EXTERNAL_KEY");
            expect(report.sessions[0]?.dimensions.signature).not.toBe("valid");
        }
    });

    test("keeps the original source bytes and scopes direct and repeated verification", async () => {
        const a = source("a", "base64");
        const b = source("b", "hex");
        const original = JSON.stringify(a);
        const merged = await imported([a, b]);
        const session = merged.chargingSessions?.[0];
        if (!session) throw new Error("Missing session");
        const raw = getSessionSourceFile(session);
        expect(raw?.name).toBe("a.json");
        expect(new TextDecoder().decode(raw?.data)).toBe(original);
        if (raw?.data instanceof Uint8Array) raw.data.fill(0);
        expect(new TextDecoder().decode(getSessionSourceFile(session)?.data)).toBe(original);
        expect(session.ctr?.keyIdGeneration).toEqual(["raw", "SHA-256", "base64"]);
        expect(merged.keyIdGeneration).toBeUndefined();
        const direct = new Chargy({}, ["en"]).MergeChargeTransparencyRecords([a, b].map(item => ({ ...item, certainty: 1 }) as unknown as IChargeTransparencyRecord));
        const embedded = a.chargingSessions[0]?.evMeasurements[0]?.values[0];
        if (!embedded) throw new Error("Missing reading");
        expect(verifyEmbeddedSignatures(embedded, direct).status).toBe("allValid");
        expect(verifyEmbeddedSignatures(structuredClone(embedded), direct).status).toBe("noneValid");
        expect(verifySessionEVData(session, merged)?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status).toBe("allValid");
        const cloned = CloneCTR(merged);
        const copy = cloned.chargingSessions?.[0];
        if (!copy) throw new Error("Missing copied session");
        expect(new TextDecoder().decode(getSessionSourceFile(copy)?.data)).toBe(original);
        expect(verifySessionEVData(copy, cloned)?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status).toBe("allValid");
    });

    test("resolves derived external IDs exactly and rejects ambiguous bindings regardless of order", async () => {
        const a = source("a", "base64");
        const key = a.electricVehicles[0]?.publicKeys[0];
        const signature = a.chargingSessions[0]?.evMeasurements[0]?.values[0]?.signatures[0];
        if (!key || !signature) throw new Error("Missing fixture");
        const pin: IDocumentPublicKey = { ...key };
        const b = source("b");
        const check = async (pins?: IDocumentPublicKey[]): Promise<IEVMeasurementValueVerificationResult | undefined> =>
            (await imported([a, b], pins)).chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0];
        expect((await check([pin]))?.signatureVerification.status).toBe("allValid");
        expect((await check([]))?.signatureVerification.status).toBe("noneValid");
        const id = signature.keyId;
        signature.keyId = id.toLowerCase();
        expect((await check())?.signatureVerification.status).toBe("noneValid");
        signature.keyId = id;
        const other = { ...pin, id, value: generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey
            .export({ type: "spki", format: "der" }).subarray(-65).toString("hex") };
        for (const pins of [[pin, other], [other, pin]]) {
            const result = await check(pins);
            expect(result?.signatureVerification.signatures[0]?.status).toBe("ambiguousPublicKey");
            expect(result?.findings.some(f => f.code === "EV_SIGNATURE_AMBIGUOUS_KEY")).toBe(true);
        }
        Object.assign(a, { publicKeys: [{ ...other, "@id": id }] });
        expect((await check())?.signatureVerification.signatures[0]?.status).toBe("ambiguousPublicKey");
    });

    test("uses the vehicle's pipeline for both signatures in a dual CTR", () => {
        const vehicle = source("session", "base64");
        const station = source("session", "hex");
        const reading = vehicle.chargingSessions[0]?.evMeasurements[0]?.values[0];
        const stationSession = station.chargingSessions[0];
        if (!reading || !stationSession) throw new Error("Missing sample");
        stationSession.evMeasurements = [];
        const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const raw = pair.publicKey.export({ type: "spki", format: "der" }).subarray(-65);
        const keyId = createHash("sha256").update(raw).digest("base64");
        Object.assign(reading.signatures[0] ?? {}, { signedData: { excludedProperties: ["signatures", "stationCountersignatures"] } });
        Object.assign(vehicle, { publicKeys: [{ algorithm: "ECDSA-secp256r1", encodings: ["raw", "hex"], value: raw.toString("hex") }] });
        Object.assign(reading, { stationCountersignatures: [{ keyId, algorithm: "ECDSA-secp256r1-SHA256",
            encodings: ["Ecdsa-Sig-Value", "DER", "base64"],
            value: sign("sha256", canonicalJSONBytes(reading), pair.privateKey).toString("base64") }] });
        const result = reconcileDualCTRs(station as unknown as IChargeTransparencyRecord, vehicle as unknown as IChargeTransparencyRecord);
        if (!IsAChargeTransparencyRecord(result.mergedCTR)) throw new Error("Missing dual CTR");
        const sample = result.mergedCTR.chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0];
        expect(sample?.signatureVerification.status).toBe("allValid");
        expect(sample?.countersignatureVerification?.status).toBe("allValid");
    });

    test("a conflicting EVSE cannot inherit the signature of the station", () => {
        const read = (name: string): Record<string, unknown> & { chargingSessions: { EVSEId: string }[] } =>
            JSON.parse(readFileSync(new URL("fixtures/CTR-EV/" + name, import.meta.url), "utf8")) as ReturnType<typeof read>;
        const codes = (EVSEId?: string): { codes: string[]; merged: unknown } => {
            const station = { ...read("dual-ctr-station.json"), signatures: [{}] }, vehicle = read("dual-ctr-vehicle.json");
            if (EVSEId !== undefined) Object.assign(vehicle.chargingSessions[0] ?? {}, { EVSEId });
            const result = reconcileDualCTRs(station as unknown as IChargeTransparencyRecord, vehicle as unknown as IChargeTransparencyRecord);
            expect(station.signatures).toHaveLength(1);
            return { codes: result.sessionComparisons[0]?.findings.map(finding => finding.code) ?? [], merged: result.mergedCTR };
        };
        expect(codes().codes).not.toContain("DUAL_CTR_SESSION_IDENTITY_CONFLICT");
        const conflict = codes("other");
        expect(conflict.codes).toContain("DUAL_CTR_SESSION_IDENTITY_CONFLICT");
        expect(conflict.merged).toHaveProperty("chargingSessions");
        expect(conflict.merged).not.toHaveProperty("signatures");
    });

    test.each(["hex", "base64", undefined] as const)("preserves independent pipelines with %s", async encoding => {
        const a = source("a", "base64");
        const b = source("b", encoding);
        const first = (await imported([a])).chargingSessions?.[0]?.evVerificationResult;
        expect(first?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status).toBe("allValid");
        for (const pair of [[a, b], [b, a]]) {
            const merged = await imported(pair);
            const session = merged.chargingSessions?.find(s => s["@id"] === "a");
            expect(session?.evVerificationResult).toEqual(first);
            expect((await createVerificationReport(files(...pair))).sessions.find(s => s.id === "a"))
                .toEqual((await createVerificationReport(files(a))).sessions[0]);
        }
    });

    test("a second record cannot supply the missing issuer or public key", async () => {
        const missing = source("missing");
        missing.electricVehicles = [];
        const donor = source("donor");
        const result = await imported([missing, donor]);
        const original = result.chargingSessions?.[0]?.evVerificationResult;
        expect(original?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.signatures[0]?.status).toBe("unknownPublicKey");
        expect(original).toEqual((await imported([missing])).chargingSessions?.[0]?.evVerificationResult);
    });

    test("independent documents can reuse the same explicit key ID for different valid keys", async () => {
        const a = source("a");
        const b = source("b");
        const key = b.electricVehicles[0]?.publicKeys[0];
        const receipt = b.chargingSessions[0]?.evMeasurements[0]?.values[0];
        const signature = receipt?.signatures[0];
        if (!key || !receipt || !signature) throw new Error("Missing fixture");
        const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        key.value = pair.publicKey.export({ type: "spki", format: "der" }).subarray(-65).toString("hex");
        signature.value = sign("sha256", canonicalJSONBytes({ timestamp: receipt.timestamp, value: receipt.value }),
            pair.privateKey).toString("base64");
        for (const records of [[a, b], [b, a]]) {
            const result = await imported(records);
            for (const session of result.chargingSessions ?? []) {
                const reading = session.evVerificationResult?.evMeasurementResults[0]?.valueResults[0];
                expect(reading?.signatureVerification.status).toBe("allValid");
                expect(reading?.findings.some(f => f.code === "EV_SIGNATURE_AMBIGUOUS_KEY")).toBe(false);
            }
        }
    });

    test("a broken neighboring record cannot suppress a valid session", async () => {
        const a = source("a", "base64");
        const broken = source("broken");
        Object.assign(broken.chargingSessions[0] ?? {}, { measurements: [{ values: [{ value: "invalid" }] }] });
        const alone = await createVerificationReport(files(a));
        for (const pair of [[a, broken], [broken, a]]) {
            const combined = await createVerificationReport(files(...pair));
            expect(combined.sessions).toEqual(alone.sessions);
            expect(combined.invalidDataSetCount).toBe(1);
        }
    });
});

describe("Legacy chargeIT register", () => {
    test("reports the exact scaled delta and applies a zero Wh import threshold", async () => {
        const name = "chargeIT-Testdata-02.chargy";
        const data = readFileSync(new URL("./fixtures/chargeIT/" + name, import.meta.url));
        const report = await createVerificationReport([{ name, data }], { validationRules: {
            chargingSession: { totalEnergy: { rule: [">", "0", "Wh"], level: WarningLevel.low } }
        } });
        expect(report.sessions[0]?.dimensions.totalEnergyPlausibility).toBe("implausible");
        expect(report.sessions[0]?.measurements[0]?.energyDelta).toBe("2334240 J");
    });
});
