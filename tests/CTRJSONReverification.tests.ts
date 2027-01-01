import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
    IsAChargeTransparencyRecord,
    SessionVerificationResult,
    VerificationResult
} from "@open-charging-cloud/chargy-core";
import type { IChargeTransparencyRecord, IValidationRules } from "@open-charging-cloud/chargy-core";
import { verifyChargeData } from "./testHelper";

// A record that an application verified, exported as CTR JSON and later reads
// again - an archive, a download, a file passed on. Its readings still carry
// the original signed documents, so they must be verified again, from those
// documents and never from a status the file states.

type JSONObject = Record<string, unknown>;

function readFixture(path: string): string {
    return readFileSync(new URL("./fixtures/" + path, import.meta.url), "utf8");
}

async function importRecord(name: string, input: string, type?: string): Promise<IChargeTransparencyRecord> {
    const record = await verifyChargeData(name, input, type);
    if (!IsAChargeTransparencyRecord(record))
        throw new Error("Expected a charge transparency record: " + JSON.stringify(record).slice(0, 300));
    return record;
}

// Links inside a verified record are not enumerable, so this is the record as
// an application writes it out.
function exportRecord(record: IChargeTransparencyRecord): JSONObject {
    return JSON.parse(JSON.stringify(record)) as JSONObject;
}

function sessionStatus(record: IChargeTransparencyRecord): unknown {
    return record.chargingSessions?.[0]?.verificationResult?.status;
}

function readingStatuses(record: IChargeTransparencyRecord): unknown[] {
    return (record.chargingSessions?.[0]?.measurements ?? []).flatMap(measurement => measurement.values.map(value => value.result?.status));
}

function exportedReadings(exported: JSONObject): JSONObject[] {
    const sessions = exported["chargingSessions"] as JSONObject[];
    const measurements = sessions[0]?.["measurements"] as JSONObject[];
    return measurements.flatMap(measurement => measurement["values"] as JSONObject[]);
}

describe("OCMF records read again as CTR JSON", () => {

    async function exportedOCMF(): Promise<JSONObject> {
        const record = await importRecord("ptb-ocmf-testdata-01.json", readFixture("PTBContainer/ptb-ocmf-testdata-01.json"));
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        return exportRecord(record);
    }

    test("verifies the readings again from their original OCMF documents", async () => {
        const exported = await exportedOCMF();
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again).every(status => status === VerificationResult.ValidSignature)).toBe(true);
    });

    test("does not take a stored OCMF document status for a signature check", async () => {
        const exported = await exportedOCMF();
        for (const reading of exportedReadings(exported)) {
            const document = reading["ocmfDocument"] as JSONObject;
            // Break the signature, but claim the document was verified.
            const raw = document["raw"] as string;
            document["raw"] = raw.replace(/"SD":"([0-9A-Fa-f]{8})/, (_, hex: string) => `"SD":"${hex === "00000000" ? "11111111" : "00000000"}`);
            document["validationStatus"] = VerificationResult.ValidSignature;
        }
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).not.toContain(VerificationResult.ValidSignature);
    });

    test("refuses a displayed value that differs from the signed reading", async () => {
        const exported = await exportedOCMF();
        const readings = exportedReadings(exported);
        const last = readings[readings.length - 1];
        if (last === undefined) throw new Error("Expected readings");
        last["value"] = String(Number(last["value"]) + 5);
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.InvalidMeasurement);
        expect(readingStatuses(again)).toContain(VerificationResult.InvalidMeasurement);
        expect(again.chargingSessions?.[0]?.verificationResult?.dimensions).toMatchObject({
            verifierStatus: SessionVerificationResult.InvalidMeasurement, signature: "partial",
            readings: { valid: 1, invalid: 0, notEvaluated: 1 }
        });
    });

    test("refuses a displayed unit that differs from the signed reading", async () => {
        const exported = await exportedOCMF();
        const sessions = exported["chargingSessions"] as JSONObject[];
        const measurement = (sessions[0]?.["measurements"] as JSONObject[])[0];
        if (measurement === undefined) throw new Error("Expected a measurement");
        measurement["unit"] = measurement["unit"] === "MWh" ? "kWh" : "MWh";
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
    });

    test("verifies a session of several signed documents, each reading with its document's counter", async () => {
        const record = await importRecord("KEBA_container.xml", readFileSync(new URL("./fixtures/KEBA/KEBA_container.xml", import.meta.url)).toString("utf8"), "application/xml");
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        for (const measurement of record.chargingSessions?.[0]?.measurements ?? [])
            for (const value of measurement.values as Array<{ pagination?: unknown; ocmfDocument?: { payload?: { PG?: unknown } } }>)
                expect("T" + String(value.pagination)).toBe(value.ocmfDocument?.payload?.PG);
        const again = await importRecord("exported.json", JSON.stringify(exportRecord(record)));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
    });

    test("stays unvalidated without an original document", async () => {
        const exported = await exportedOCMF();
        for (const reading of exportedReadings(exported))
            delete reading["ocmfDocument"];
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.Unvalidated);
        expect(again.chargingSessions?.[0]?.verificationResult?.dimensions?.signature).toBe("not-evaluated");
    });

    test.each([0, 1])("never counts an unchecked OCMF reading as valid at index %i", async index => {
        const exported = await exportedOCMF();
        const reading = exportedReadings(exported)[index];
        if (reading === undefined) throw new Error("Missing reading");
        delete reading["ocmfDocument"];
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(again.chargingSessions?.[0]?.verificationResult?.dimensions).toMatchObject({
            signature: "partial", readings: { valid: 1, invalid: 0, notEvaluated: 1 }
        });
    });

});

describe("EDL40 records read again as CTR JSON", () => {

    async function exportedEDL40(): Promise<JSONObject> {
        const record = await importRecord("isa-edl-40p-ok.xml", readFixture("ISA_EDL40/isa-edl-40p-ok.xml"), "application/xml");
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        return exportRecord(record);
    }

    test("verifies the readings again from their original signed data", async () => {
        const again = await importRecord("exported.json", JSON.stringify(await exportedEDL40()));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again).every(status => status === VerificationResult.ValidSignature)).toBe(true);
    });

    test("refuses a displayed EDL40 value that differs from the signed reading, whatever the document claims", async () => {
        const exported = await exportedEDL40();
        const readings = exportedReadings(exported);
        const last = readings[readings.length - 1];
        if (last === undefined) throw new Error("Expected readings");
        last["value"] = String(Number(last["value"]) + 5);
        (last["edl40Document"] as JSONObject)["validationStatus"] = VerificationResult.ValidSignature;
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).toContain(VerificationResult.InvalidMeasurement);
    });

    test("does not take a stored EDL40 document status for a signature check", async () => {
        const exported = await exportedEDL40();
        for (const reading of exportedReadings(exported)) {
            const document = reading["edl40Document"] as JSONObject;
            // A different, well-formed key cannot have made these signatures.
            const publicKey = document["publicKey"] as string;
            document["publicKey"] = publicKey.slice(0, -2) + (publicKey.endsWith("00") ? "01" : "00");
            document["validationStatus"] = VerificationResult.ValidSignature;
        }
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).not.toContain(VerificationResult.ValidSignature);
    });

    test("stays unvalidated without the original signed data", async () => {
        const exported = await exportedEDL40();
        for (const reading of exportedReadings(exported))
            delete (reading["edl40Document"] as JSONObject)["raw"];
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).not.toContain(VerificationResult.ValidSignature);
    });

});

describe("PCDF records read again as CTR JSON", () => {

    async function exportedPCDF(): Promise<JSONObject> {
        const record = await importRecord("pcdf-valid-session-01.pcdf", readFixture("PCDF/pcdf-valid-session-01.pcdf"));
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        return exportRecord(record);
    }

    test("verifies the reading again from its original document", async () => {
        const again = await importRecord("exported.json", JSON.stringify(await exportedPCDF()));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
    });

    test("refuses a displayed PCDF value that differs from the signed reading, whatever the document claims", async () => {
        const exported = await exportedPCDF();
        const reading = exportedReadings(exported)[0];
        if (reading === undefined) throw new Error("Expected a reading");
        reading["value"] = String(Number(reading["value"]) + 5);
        (reading["pcdfDocument"] as JSONObject)["validationStatus"] = VerificationResult.ValidSignature;
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.InvalidMeasurement);
        expect(readingStatuses(again)).toContain(VerificationResult.InvalidMeasurement);
    });

    test("does not take a stored PCDF document status for a signature check", async () => {
        const exported = await exportedPCDF();
        const reading = exportedReadings(exported)[0];
        if (reading === undefined) throw new Error("Expected a reading");
        const document = reading["pcdfDocument"] as JSONObject;
        // Change the signed reading inside the original document.
        const raw = document["raw"] as string;
        const changed = raw.replace(/\(RV:(\d+)\.(\d+)/, (_, whole: string, fraction: string) => `(RV:${whole}.${String((Number(fraction) + 1) % 10 ** fraction.length).padStart(fraction.length, "0")}`);
        expect(changed).not.toBe(raw);
        document["raw"] = changed;
        document["validationStatus"] = VerificationResult.ValidSignature;
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).not.toContain(VerificationResult.ValidSignature);
    });

});

describe("BSM records read again as CTR JSON", () => {

    async function exportedBSM(): Promise<JSONObject> {
        const record = await importRecord("bsm-ws36a-good.json", readFixture("chargeIT/bsm/bsm-ws36a-good.json"));
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        return exportRecord(record);
    }

    test("verifies the readings again from their signed data", async () => {
        const again = await importRecord("exported.json", JSON.stringify(await exportedBSM()));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
    });

    test("refuses a displayed value that differs from the signed RCR", async () => {
        const exported = await exportedBSM();
        const readings = exportedReadings(exported);
        const last = readings[readings.length - 1];
        if (last === undefined) throw new Error("Expected readings");
        last["value"] = String(Number(last["value"]) + 5);
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).toContain(VerificationResult.InvalidMeasurement);
    });

});

describe("chargeIT EMH records read again as CTR JSON", () => {

    type Descriptor = { unit: string; unitEncoded: number; scale: number };

    async function exportedEMH(): Promise<JSONObject> {
        const record = await importRecord("chargeIT-Testdata-02.chargy", readFixture("chargeIT/chargeIT-Testdata-02.chargy"));
        expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        return exportRecord(record);
    }

    function exportedMeasurement(exported: JSONObject): JSONObject {
        const measurement = ((exported["chargingSessions"] as JSONObject[])[0]?.["measurements"] as JSONObject[])[0];
        if (measurement === undefined) throw new Error("Expected a measurement");
        return measurement;
    }

    test("verifies the readings again with the signed unit code and scale", async () => {
        const exported = await exportedEMH();
        expect(exportedMeasurement(exported)).toMatchObject({ unitEncoded: 30, scale: -1 });
        expect(exportedReadings(exported)[0]?.["emhUnit"]).toMatchObject({ unitEncoded: 30, scale: -1 });
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again).every(status => status === VerificationResult.ValidSignature)).toBe(true);
    });

    // The displayed energy is value * 10^measurement.scale. A per-reading
    // descriptor that keeps the signed scale must not let the displayed one move.
    test.each([
        ["a displayed scale", (measurement: JSONObject): void => { measurement["scale"] = 0; }],
        ["a displayed unit code", (measurement: JSONObject): void => { measurement["unitEncoded"] = 31; }]
    ])("refuses %s that differs from the signed reading", async (_, change) => {
        const exported = await exportedEMH();
        change(exportedMeasurement(exported));
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)).not.toContain(VerificationResult.ValidSignature);
        expect(readingStatuses(again)).toContain(VerificationResult.InvalidMeasurement);
    });

    test("refuses a per-reading descriptor that differs from the measurement", async () => {
        const exported = await exportedEMH();
        const first = exportedReadings(exported)[0];
        if (first === undefined) throw new Error("Expected readings");
        (first["emhUnit"] as Descriptor).scale = 0;
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingStatuses(again)[0]).toBe(VerificationResult.InvalidMeasurement);
        expect(again.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.errors?.[0]?.code)
            .toBe("Verification_UnitDescriptorMismatch");
    });

    test("signs the measurement descriptor when no per-reading descriptor is stored", async () => {
        const exported = await exportedEMH();
        for (const reading of exportedReadings(exported)) delete reading["emhUnit"];
        const again = await importRecord("exported.json", JSON.stringify(exported));
        expect(sessionStatus(again)).toBe(SessionVerificationResult.ValidSignature);
    });

});

describe("What a file states about an earlier import", () => {

    const example = async (): Promise<JSONObject> =>
        exportRecord(await importRecord("ptb-ocmf-testdata-01.json", readFixture("PTBContainer/ptb-ocmf-testdata-01.json")));

    test("keeps stored errors and warnings without taking them for a verdict", async () => {
        const exported = await example();
        exported["errors"]   = [{ level: "medium", message: { en: "Unreadable", de: "Unlesbar" }, code: "Some_Code", details: "line 4" }];
        exported["warnings"] = [{ level: "high", message: { en: "Suspicious" } }];
        const again = await importRecord("exported.json", JSON.stringify(exported));
        const twice = await importRecord("exported.json", JSON.stringify(exportRecord(again)));
        for (const record of [again, twice]) {
            expect(record.errors).toEqual(exported["errors"]);
            expect(record.warnings).toEqual(exported["warnings"]);
            expect(sessionStatus(record)).toBe(SessionVerificationResult.ValidSignature);
        }
    });

    test("a stored warning does not replace the one of this import", async () => {
        const rules  = { chargingSession: { totalEnergy: { rule: [">=", "648.4", "Wh"], level: "low" } } } as unknown as IValidationRules;
        const verify = async (name: string, data: string): Promise<IChargeTransparencyRecord> => {
            const record = await verifyChargeData(name, data, undefined, rules);
            if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected a charge transparency record");
            return record;
        };
        const record = await verify("a.chargy", readFixture("chargeIT/chargeIT-Testdata-02.chargy"));
        const again  = await verify("again.json", JSON.stringify(record));
        expect(sessionStatus(record)).toBe(SessionVerificationResult.InplausibleMeasurement);
        expect(record.warnings).toHaveLength(1);
        expect(again.warnings).toHaveLength(2);
    });

    test("BSM readings that contradict each other do not become valid by an export", async () => {
        const original = JSON.parse(readFixture("chargeIT/bsm/bsm-ws36a-good.json")) as { signedMeterValues: unknown[] };
        original.signedMeterValues.splice(1, 0, structuredClone(original.signedMeterValues[0]));
        const record = await importRecord("repeated.json", JSON.stringify(original));
        const again  = await importRecord("exported.json", JSON.stringify(exportRecord(record)));
        expect(readingStatuses(record)).toContain(VerificationResult.ValidationError);
        expect(readingStatuses(again)).toEqual(readingStatuses(record));
        expect(sessionStatus(again)).toBe(sessionStatus(record));
        expect(sessionStatus(again)).not.toBe(SessionVerificationResult.ValidSignature);
    });

});
