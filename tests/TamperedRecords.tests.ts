import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { IsAChargeTransparencyRecord, SessionVerificationResult, VerificationResult } from "../src/index";
import type { IChargeTransparencyRecord } from "../src/index";
import { fitsHex, fitsSigned, fitsText, fitsTime32, fitsUnsigned, isUnitOfCode, isWholeOBIS } from "../src/SignedReadings";
import { verifyChargeData } from "./testHelper";

// An application exports a verified record as CTR JSON, someone edits what it
// shows, and another application opens it. The signatures still hold, because
// they cover the original bytes, so the verifiers must compare what is shown.

type JSONObject = Record<string, unknown>;
type Change = (measurement: JSONObject, readings: JSONObject[], session: JSONObject, record: JSONObject) => void;

const formats = {
    Alfen:       ["ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml",            "application/xml"],
    BSM:         ["chargeIT/bsm/bsm-ws36a-good.json",                         "application/json"],
    ChargePoint: ["ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy",  "application/json"],
    EDL:         ["format-audit/edl.xml",                                     "application/xml"],
    EDL40:       ["ISA_EDL40/isa-edl-40p-ok.xml",                             "application/xml"],
    EMH:         ["chargeIT/chargeIT-Testdata-02.chargy",                     "application/json"],
    Mennekes:    ["Mennekes/test1.xml",                                       "application/xml"],
    OCMF:        ["SAFE/SAFE-Testdata-02_emptyXMLNamespace.xml",              "application/xml"],
    PCDF:        ["PCDF/pcdf-valid-session-01.pcdf",                          "text/plain"]
} as const;
type Format = keyof typeof formats;

async function read(name: string, input: string, type: string): Promise<IChargeTransparencyRecord> {
    const record = await verifyChargeData(name, input, type);
    if (!IsAChargeTransparencyRecord(record))
        throw new Error("Expected a charge transparency record: " + JSON.stringify(record).slice(0, 300));
    return record;
}

const originals = new Map<Format, Promise<string>>();
async function exported(format: Format): Promise<string> {
    const [file, type] = formats[format];
    const known = originals.get(format) ??
        read(file.split("/").at(-1) ?? file, readFileSync(new URL("./fixtures/" + file, import.meta.url), "utf8"), type).
            then(record => {
                expect(record.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
                return JSON.stringify(record);
            });
    originals.set(format, known);
    return known;
}

async function changed(format: Format, change: Change): Promise<IChargeTransparencyRecord> {
    const record      = JSON.parse(await exported(format)) as JSONObject;
    const session     = (record["chargingSessions"] as JSONObject[])[0] ?? {};
    const measurement = (session["measurements"] as JSONObject[])[0] ?? {};
    change(measurement, measurement["values"] as JSONObject[], session, record);
    return read("changed.chargy", JSON.stringify(record), "application/json");
}

const statusOf   = (record: IChargeTransparencyRecord): unknown => record.chargingSessions?.[0]?.verificationResult?.status;
const readingsOf = (record: IChargeTransparencyRecord): unknown[] =>
    record.chargingSessions?.[0]?.measurements?.[0]?.values.map(value => value.result?.status) ?? [];

const last       = (readings: JSONObject[]): JSONObject => readings.at(-1) ?? {};
const add        = (target: JSONObject, field: string, amount: number): void => {
    target[field] = typeof target[field] === "string" ? String(Number(target[field]) + amount) : Number(target[field]) + amount;
};
const append     = (target: JSONObject, field: string, text: string): void => { target[field] = String(target[field]) + text; };
const phenomenon = (measurement: JSONObject, index = 0): JSONObject => (measurement["phenomena"] as JSONObject[])[index] ?? {};

// Rename the meter wherever the record names it, so that its key is still found.
const renameMeter = (rename: (id: string) => string): Change => (measurement, _readings, _session, record) => {
    const id = measurement["energyMeterId"] as string;
    const walk = (value: unknown): void => {
        if (typeof value !== "object" || value === null) return;
        for (const [key, entry] of Object.entries(value as JSONObject))
            if (key.endsWith("Document")) continue;
            else if (entry === id) (value as JSONObject)[key] = rename(id);
            else walk(entry);
    };
    walk(record);
};
const otherMeter = renameMeter(id => (id.startsWith("1") ? "2" : "1") + id.slice(1));

const common: [string, Change][] = [
    ["the value",                    (_, readings): void => { add(last(readings), "value", 100); }],
    ["the timestamp",                (_, readings): void => { last(readings)["timestamp"] = "2035-01-01T00:00:00Z"; }],
    ["the scale",                    (measurement): void => { measurement["scale"] = 3; }],
    ["the OBIS code",                (measurement): void => { measurement["obis"] = "1-0:2.8.0*255"; }],
    ["the meter",                    otherMeter],
    ["the meter of the session",     (_measurement, _readings, session): void => { session["meterId"] = "00".repeat(10); }]
];
const unit: [string, Change] =
    ["the unit",                     (measurement): void => { measurement["unit"] = measurement["unit"] === "kWh" ? "Wh" : "kWh"; }];
const phenomena: [string, Change][] = [
    ["an additional phenomenon",     (measurement): void => { measurement["phenomena"] = [{ value: "value", unit: "kWh", scale: 3 }]; }],
    ["a phenomenon in no array",     (measurement): void => { measurement["phenomena"] = { 0: { unit: "kWh" }, length: 1 }; }]
];
const scaled: [string, Change] =
    ["a flag that drops the scale",  (measurement): void => { measurement["alreadyScaled"] = true; }];
const noFlag: [string, Change] =
    ["a flag that is no boolean",    (measurement): void => { measurement["alreadyScaled"] = "true"; }];
const numbers: [string, Change][] = [
    ["a scale that is no integer",   (measurement): void => { measurement["scale"] = Number(measurement["scale"] ?? 0) + 0.4; }],
    ["a scale that is a text",       (measurement): void => { measurement["scale"] = String(Number(measurement["scale"] ?? 0)); }],
    ["a scale of 2^32",              (measurement): void => { measurement["scale"] = 2 ** 32; }]
];
const wraps = (field: string, bits: number): [string, Change] =>
    [`${field} + 2^${String(bits)}`, (_, readings): void => { add(last(readings), field, 2 ** bits); }];
const wrappedTime: [string, Change] =
    ["a time 2^32 seconds later",    (_, readings): void => {
        last(readings)["timestamp"] = new Date(Date.parse(last(readings)["timestamp"] as string) + 2 ** 32 * 1000).toISOString();
    }];

const changes: Record<Format, [string, Change][]> = {
    Alfen: [ ...common, unit, ...phenomena, scaled, noFlag, ...numbers, wraps("secondsIndex", 32), wraps("paginationId", 32), wrappedTime,
        ["the unit code + 2^16",     (measurement): void => { add(measurement, "unitEncoded", 65536); }],
        ["another adapter",          (measurement): void => { measurement["adapterId"] = "00".repeat(10); }],
        ["the unit code + 256",      (measurement): void => { add(measurement, "unitEncoded", 256); }],
        ["a unit code that is a text", (measurement): void => { measurement["unitEncoded"] = "30"; measurement["unit"] = "MW"; }],
        ["the scale + 256",          (measurement): void => { add(measurement, "scale", 256); }],
        ["text after the OBIS code", (measurement): void => { append(measurement, "obis", "x"); }],
        ["a longer firmware version", (measurement): void => { append(measurement, "adapterFWVersion", "x"); }],
        ["a shorter meter status",   (_, readings): void => { last(readings)["statusMeter"] = "1"; }],
        ["the session counter",      (_measurement, _readings, session): void => { add(session, "internalSessionId", 2 ** 32); }],
        ["a longer meter id",        renameMeter(id => id + "FF")],
        ["a letter after the meter id", renameMeter(id => id + "x")]
    ],
    BSM: [ ...common, unit, ["a phenomenon in no array", phenomena[1]?.[1] ?? ((): void => undefined)], scaled, noFlag, ...numbers, wrappedTime,
        ...["Typ", "RCR", "TotWhImp", "RCnt", "OS", "Epoch", "EpochSetCnt", "EpochSetOS", "DI", "DO", "Evt", "W", "TZO"].map(field => wraps(field, 32)),
        ["RCR and the value + 2^32", (_, readings): void => { add(last(readings), "RCR", 2 ** 32); add(last(readings), "value", 2 ** 32); }],
        ["Epoch and the time + 2^32", (_, readings): void => {
            add(last(readings), "Epoch", 2 ** 32);
            last(readings)["timestamp"] = new Date(Number(last(readings)["Epoch"]) * 1000).toISOString();
        }],
        ["the unit of the phenomenon",      (measurement): void => { phenomenon(measurement)["unit"] = "kWh"; }],
        ["the unit code of the phenomenon", (measurement): void => { phenomenon(measurement)["unitEncoded"] = 22; }],
        ["the scale of the phenomenon",     (measurement): void => { add(phenomenon(measurement), "scale", 1); }],
        ["the OBIS code of the phenomenon", (measurement): void => { phenomenon(measurement)["obis"] = "1-0:2.8.0*255"; }],
        ["the register of the phenomenon",  (measurement): void => { phenomenon(measurement)["value"] = "TotWhImp"; }],
        ["an unknown register",             (measurement): void => { phenomenon(measurement, 1)["value"] = "constructor"; }],
        ["the unit of the total register",  (measurement): void => { phenomenon(measurement, 1)["unit"] = "kWh"; }],
        ["the scale of the total register", (measurement): void => { phenomenon(measurement, 1)["scale"] = 3; }],
        ["the order of the phenomena",      (measurement): void => { (measurement["phenomena"] as unknown[]).reverse(); }],
        ["an entry that is no phenomenon",  (measurement): void => { (measurement["phenomena"] as unknown[]).push("x"); }],
        ["the scale factor + 2^32",         (_, readings): void => { add(last(readings), "RCR_SF", 2 ** 32); }],
        ["the scale factor + 256",          (_, readings): void => { add(last(readings), "RCR_SF", 256); }],
        // The signed meter id is MA1. All other places, the key included, can be renamed together.
        ["the meter except its signed id", (measurement, readings, session, record): void => {
            const signed = readings.map(reading => reading["MA1"]);
            otherMeter(measurement, readings, session, record);
            readings.forEach((reading, index) => { reading["MA1"] = signed[index]; });
        }],
        ["the unit of RCR",                 (_, readings): void => { last(readings)["RCR_Unit"] = "kWh"; }],
        ["the unit of the power",           (_, readings): void => { last(readings)["W_Unit"] = "kW"; }]
    ],
    ChargePoint: [ ...common, unit, ...phenomena, scaled, noFlag, ...numbers, wrappedTime,
        ["the first value",          (_, readings): void => { add(readings[0] ?? {}, "value", -10); }],
        ["an additional reading",    (_, readings): void => { readings.push({ ...last(readings) }); }],
        ["the order of the readings", (_, readings): void => { readings.reverse(); }],
        ["no unit",                  (measurement): void => { delete measurement["unit"]; }]
    ],
    EDL: [ ...common, unit, ...phenomena, scaled, noFlag, ...numbers, wraps("secondsIndex", 32), wrappedTime ],
    EDL40: [ ...common, unit, ...phenomena, ...numbers,
        ["the public key",           (measurement): void => { measurement["publicKey"] = "00"; }],
        ["the unit code",            (measurement): void => { measurement["unitEncoded"] = 22; }],
        ["the server id",            (measurement): void => { measurement["serverId"] = "00".repeat(10); }],
        ["no flag for the scaled value", (measurement): void => { delete measurement["alreadyScaled"]; }]
    ],
    EMH: [ ...common, unit, ...phenomena, scaled, noFlag, ...numbers, wraps("secondsIndex", 32), wrappedTime,
        ["a unit of no energy",      (measurement): void => { measurement["unit"] = "xyz"; }],
        ["a unit that is no text",   (measurement): void => { measurement["unit"] = 5; }],
        ["a unit code that is a text", (measurement): void => { measurement["unitEncoded"] = "30"; }],
        ["another status beside the signed", (_, readings): void => { last(readings)["statusMeter"] = last(readings)["infoStatus"]; last(readings)["infoStatus"] = "00"; }],
        ["the unit of a reading",    (_, readings): void => { (last(readings)["emhUnit"] as JSONObject)["unit"] = "kWh"; }],
        ["text after the OBIS code", (measurement): void => { append(measurement, "obis", "x"); }],
        ["a longer pagination",      (_, readings): void => { append(last(readings), "paginationId", "F"); }],
        ["a longer meter id",        renameMeter(id => id + "FF")]
    ],
    Mennekes: [ ...common, unit, ...phenomena, scaled, noFlag, ...numbers, wraps("secondsIndex", 32), wraps("paginationId", 32), wrappedTime,
        ["the unit code",            (measurement): void => { measurement["unitEncoded"] = 22; }],
        ["the scale + 256",          (measurement): void => { add(measurement, "scale", 256); }],
        ["the meter status shown",   (_, readings): void => { last(readings)["statusMeter"] = "1"; }],
        ["the logbook index shown",  (_, readings): void => { last(readings)["logBookIndex"] = "1"; }],
        ["the event counter + 2^16", (_, readings): void => { for (const reading of readings) { add(reading, "eventCounter", 65536); add(reading, "logBookIndex", 65536); } }]
    ],
    OCMF: [ ...common, unit, ...phenomena, ...numbers,
        // The last reading had no result, and the session took over that of the reading before.
        ["a value without its signed document", (_, readings): void => { add(last(readings), "value", 500); delete last(readings)["ocmfDocument"]; }],
        ["a value without its signed text",     (_, readings): void => { add(last(readings), "value", 500); delete (last(readings)["ocmfDocument"] as JSONObject)["raw"]; }],
        ["the public key shown",                (_, readings): void => {
            const key = (last(readings)["ocmfDocument"] as JSONObject)["publicKey"] as JSONObject;
            key["value"] = (key["value"] as string).replace(/.{4}$/u, end => end === "AAAA" ? "BBBB" : "AAAA");
        }],
        ["a public key that is no text",        (_, readings): void => { ((last(readings)["ocmfDocument"] as JSONObject)["publicKey"] as JSONObject)["value"] = 5; }]
    ],
    PCDF: [ ...common, unit, ...phenomena, ...numbers ]
};

describe.each(Object.keys(formats) as Format[])("A tampered %s record", format => {

    test(`keeps an unchanged ${format} record valid`, async () => {
        expect(statusOf(await changed(format, () => undefined))).toBe(SessionVerificationResult.ValidSignature);
    });

    test.each(changes[format])(`refuses a ${format} record with a change of: %s`, async (_, change) => {
        const record = await changed(format, change);
        expect(statusOf(record)).toBeTypeOf("string");
        expect(statusOf(record)).not.toBe(SessionVerificationResult.ValidSignature);
        expect(readingsOf(record).every(status => status === VerificationResult.ValidSignature)).toBe(false);
    });

});

describe("A tampered record", () => {

    test("names the unit as the reason", async () => {
        const record = await changed("Mennekes", measurement => { measurement["unit"] = "kWh"; });
        const result = record.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result;
        expect(result?.status).toBe(VerificationResult.InvalidMeasurement);
        expect(result?.errors?.map(error => error.code)).toEqual(["Verification_UnitDescriptorMismatch"]);
    });

    const codesOf = (record: IChargeTransparencyRecord): unknown[] =>
        record.chargingSessions?.[0]?.measurements?.[0]?.values.at(-1)?.result?.errors?.map(error => error.code) ?? [];

    test.each(Object.keys(formats) as Format[])("names the reason when the value of a %s record was changed", async format => {
        expect(codesOf(await changed(format, (_, readings) => { add(last(readings), "value", 100); }))).toEqual(["Verification_SignatureMismatch"]);
    });

    test.each([
        ["the unit",        "Verification_UnitDescriptorMismatch", unit[1]],
        ["the scale",       "Verification_UnitDescriptorMismatch", (measurement): void => { measurement["scale"] = 5; }],
        ["a phenomenon",    "Verification_UnitDescriptorMismatch", phenomena[0]?.[1] ?? ((): void => undefined)],
        ["the unit and the value", "Verification_UnitDescriptorMismatch", (measurement, readings, session, record): void => {
            unit[1](measurement, readings, session, record);
            add(last(readings), "value", 100);
        }],
        ["the timestamp",   "Verification_SignatureMismatch",      (_, readings): void => { last(readings)["timestamp"] = "2035-01-01T00:00:00Z"; }],
        ["the OBIS code",   "Verification_SignatureMismatch",      (measurement): void => { measurement["obis"] = "1-0:2.8.0*255"; }],
        ["the meter",       "Verification_SignatureMismatch",      (_measurement, _readings, session): void => { session["meterId"] = "00".repeat(10); }]
    ] as [string, string, Change][])("names the reason in OCMF, EDL40 and PCDF records with a change of: %s", async (_, code, change) => {
        for (const format of ["OCMF", "EDL40", "PCDF"] as const) {
            const record = await changed(format, change);
            expect(record.chargingSessions?.[0]?.measurements?.[0]?.values.at(-1)?.result?.status, format).toBe(VerificationResult.InvalidMeasurement);
            expect(codesOf(record), format).toEqual([code]);
        }
    });

    test.each(["OCMF", "EDL40", "PCDF"] as const)("states no reason in an unchanged %s record", async format => {
        expect(codesOf(await changed(format, () => undefined))).toEqual([]);
    });

    test.each(Object.keys(formats) as Format[])("does not keep the result a %s record claims for the series", async format => {
        const record = await changed(format, (measurement, readings) => {
            measurement["verificationResult"] = { status: VerificationResult.ValidSignature };
            add(last(readings), "value", 100);
        });
        expect(record.chargingSessions?.[0]?.measurements?.[0]?.verificationResult?.status).not.toBe(VerificationResult.ValidSignature);
    });

    test("marks only the ChargePoint reading that is not signed", async () => {
        const record = await changed("ChargePoint", (_, readings) => { add(last(readings), "value", 100); });
        const session = record.chargingSessions?.[0];
        expect(session?.verificationResult).toMatchObject({
            status: SessionVerificationResult.InvalidMeasurement, dimensions: { signature: "not-evaluated" }
        });
        expect(session?.verificationResult?.errors?.map(error => error.code)).toEqual(["Verification_SignatureMismatch"]);
        expect(readingsOf(record)).toEqual([VerificationResult.StartValue, VerificationResult.InvalidMeasurement]);
    });

    test("keeps the application's copy of the first BSM phenomenon", async () => {
        const record = await changed("BSM", measurement => {
            const { name, obis, unit: symbol, unitEncoded, valueType, scale } = phenomenon(measurement);
            Object.assign(measurement, { name, obis, unit: symbol, unitEncoded, valueType, scale });
        });
        expect(statusOf(record)).toBe(SessionVerificationResult.ValidSignature);
    });

    test("keeps the same instant in another time zone where the meter signs UTC", async () => {
        const record = await changed("BSM", (_, readings) => {
            for (const reading of readings) reading["timestamp"] = new Date(reading["timestamp"] as string).toISOString();
        });
        expect(statusOf(record)).toBe(SessionVerificationResult.ValidSignature);
    });

    test.each(["OCMF", "EDL40", "PCDF"] as const)("does not keep the status a %s document claims when nothing was verified", async format => {
        const field  = format.toLowerCase() + "Document";
        const record = await changed(format, (_, readings) => {
            for (const reading of readings) {
                const document = reading[field] as JSONObject;
                if (format === "OCMF") delete document["publicKey"]; else delete document["raw"];
                document["validationStatus"] = VerificationResult.ValidSignature;
            }
        });
        expect(statusOf(record)).not.toBe(SessionVerificationResult.ValidSignature);
        for (const value of record.chargingSessions?.[0]?.measurements?.[0]?.values ?? [])
            expect((value as unknown as Record<string, JSONObject>)[field]?.["validationStatus"]).toBe(VerificationResult.Unvalidated);
    });

    test("shows the signed OCMF payload, not the one the record states", async () => {
        const record = await changed("OCMF", (_, readings) => {
            add(last(readings), "value", 100);
            const readingsStated = ((last(readings)["ocmfDocument"] as JSONObject)["payload"] as JSONObject)["RD"] as JSONObject[];
            for (const stated of readingsStated) stated["RV"] = 9999;
        });
        expect(statusOf(record)).toBe(SessionVerificationResult.InvalidMeasurement);
        expect(JSON.stringify(record)).not.toContain("9999,");
    });

    // The station states 32 bits, but the format signs the lowest byte only.
    test("cannot check the upper bits of a Mennekes meter status", async () => {
        const record = await changed("Mennekes", (_, readings) => {
            add(last(readings), "meterStatusNumber", 256);
            last(readings)["statusMeter"] = String(last(readings)["meterStatusNumber"]);
        });
        expect(statusOf(record)).toBe(SessionVerificationResult.ValidSignature);
    });

});

describe("Entries and fields of another type", () => {

    const all = Object.keys(formats) as Format[];

    // The status of the session, or that of the whole file where it is refused as no record.
    const outcome = async (format: Format, change: Change): Promise<unknown> => {
        const record      = JSON.parse(await exported(format)) as JSONObject;
        const session     = (record["chargingSessions"] as JSONObject[])[0] ?? {};
        const measurement = (session["measurements"] as JSONObject[])[0] ?? {};
        change(measurement, measurement["values"] as JSONObject[], session, record);
        const result      = await verifyChargeData("changed.chargy", JSON.stringify(record), "application/json");
        return IsAChargeTransparencyRecord(result) ? statusOf(result) : (result as { status?: unknown }).status;
    };

    // They cannot be verified, but a report and the energy calculation would find them in the record all the same.
    const entries: [string, Change][] = [
        ["a reading without a timestamp",       (_, readings): void => { readings.push({ value: 999999 }); }],
        ["a reading without a value",           (_, readings): void => { readings.push({ timestamp: "2030-01-01T00:00:00Z" }); }],
        ["a reading that is no object",         (_, readings): void => { (readings as unknown[]).push(999999); }],
        ["a measurement that is no object",     (_measurement, _readings, session): void => { (session["measurements"] as unknown[]).unshift("none"); }]
    ];

    test.each(all.flatMap(format => entries.map(([name, change]) => [format, name, change] as const)))(
        "a %s record does not stay valid with %s", async (format, _, change) => {
            const status = await outcome(format, change);
            expect(status).toBeTypeOf("string");
            expect(status).not.toBe(SessionVerificationResult.ValidSignature);
        });

    const otherTypes = ["{}", "[]", "1e19", "1e300", "true"] as const;

    test.each(all.flatMap(format => (["value", "meterId"] as const).map(field => [format, field] as const)))(
        "a %s record refuses a %s of another type", async (format, field) => {
            for (const value of otherTypes)
                expect(statusOf(await changed(format, (_, readings, session) => {
                    (field === "value" ? last(readings) : session)[field] = JSON.parse(value) as unknown;
                })), value).not.toBe(SessionVerificationResult.ValidSignature);
        });

    test.each((["Alfen", "BSM", "EMH", "Mennekes", "OCMF"] as const).flatMap(format =>
        (["scale", "unit", "unitEncoded", "obis", "energyMeterId"] as const).map(field => [format, field] as const)))(
        "a %s record answers a %s of another type with a status", async (format, field) => {
            for (const value of ["null", "{}", "[]", "1e19", "true"]) {
                const status = statusOf(await changed(format, measurement => { measurement[field] = JSON.parse(value) as unknown; }));
                expect(status, value).toBeTypeOf("string");
                // A missing field is no contradiction, and an OCMF document signs the unit itself and no code.
                if (value !== "null" && !(format === "OCMF" && field === "unitEncoded"))
                    expect(status, value).not.toBe(SessionVerificationResult.ValidSignature);
            }
        });

    test.each([[null, true], ["Wh", true], ["MW", false], ["xyz", false]] as const)(
        "compares the unit %s with an Alfen unit code written as a text", async (shown, valid) => {
            const record = await changed("Alfen", measurement => { measurement["unitEncoded"] = "30"; measurement["unit"] = shown; });
            expect(statusOf(record) === SessionVerificationResult.ValidSignature).toBe(valid);
        });

    test("reads the contract of an EDL40 session from the signed data", async () => {
        const original = JSON.parse(await exported("EDL40")) as IChargeTransparencyRecord;
        const contract = (record: IChargeTransparencyRecord): unknown[] => (record.chargingSessions?.[0]?.measurements?.[0]?.values ?? []).
            map(value => (value as unknown as Record<string, JSONObject>)["edl40Document"]?.["contractId"]);
        const record = await changed("EDL40", (_measurement, readings) => {
            for (const reading of readings) (reading["edl40Document"] as JSONObject)["contractId"] = "FORGED";
        });
        expect(contract(original).every(id => typeof id === "string" && id !== "FORGED")).toBe(true);
        expect(contract(record)).toEqual(contract(original));
    });

});

describe("Signed fields", () => {

    test("hold a number only within their width", () => {
        expect([0, 255, "255"].every(value => fitsUnsigned(value, 8))).toBe(true);
        expect([-1, 256, 1.5, NaN, null, undefined, "1x", "-1", "", " 1", "+1", "1.0", true].some(value => fitsUnsigned(value, 8))).toBe(false);
        expect([-128, 0, 127].every(value => fitsSigned(value, 8))).toBe(true);
        expect([-129, 128, 0.5, NaN, "1", null].some(value => fitsSigned(value, 8))).toBe(false);
    });

    test("hold a text only within their width", () => {
        expect(fitsHex("0aFF", 2)).toBe(true);
        expect(["0aF", "0aFFF", "0aFg", "", 10, null].some(value => fitsHex(value, 2))).toBe(false);
        expect(fitsText("äb", 3)).toBe(true);
        expect(["äbc", 1, undefined].some(value => fitsText(value, 3))).toBe(false);
    });

    test("hold a time only within 32 bits", () => {
        expect(["1969-12-31T23:00:00Z", "2020-01-01T00:00:00+02:00", "2106-02-07T06:28:15Z"].every(fitsTime32)).toBe(true);
        expect(["1960-01-01T00:00:00Z", "2107-01-01T00:00:00Z", "?", 5, undefined].some(fitsTime32)).toBe(false);
    });

    test("hold an OBIS code only as a whole", () => {
        expect(["1-0:1.8.0*255", "1.8.0", "128.8.0"].every(isWholeOBIS)).toBe(true);
        expect(["1-0:1.8.0*256", "x1-0:1.8.0", "1-0:1.8.0*255x", "1-0:1.8.0\n", "1.8.0*99999999999999999999", "1.8.0*\u0660", "", undefined].some(isWholeOBIS)).toBe(false);
    });

    test("name the unit of their code", () => {
        for (const [unitShown, code] of [["Wh", 30], ["WATT_HOUR", 30], [undefined, 30], [null, 30], [" ", 30], ["J", 22], ["J", 25],
                                         ["W", 27], ["Watt", 27], ["var", 29], ["kWh", 0], ["kWh", 255]] as const)
            expect(isUnitOfCode(unitShown, code)).toBe(true);
        for (const [unitShown, code] of [["kWh", 30], ["J", 30], ["xyz", 30], [5, 30], ["kJ", 25], ["Wh", 22], ["kW", 27], ["Wh", 27], ["Wh", 29]] as const)
            expect(isUnitOfCode(unitShown, code)).toBe(false);
    });

});
