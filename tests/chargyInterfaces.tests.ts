import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import {
    Chargy,
    IsAChargeTransparencyRecord,
    SessionVerificationResult,
    isIFileInfo
} from '@open-charging-cloud/chargy-core';


describe('IFileInfo', () => {

    test('accepts browser file payloads backed by ArrayBuffer or Uint8Array', () => {

        expect(isIFileInfo({
            name: 'record.json',
            data: new ArrayBuffer(4)
        })).toBe(true);

        expect(isIFileInfo({
            name: 'clipboard',
            data: new Uint8Array([ 0x7b, 0x7d ])
        })).toBe(true);

    });

    test('rejects malformed file info objects', () => {

        expect(isIFileInfo({ data: new ArrayBuffer(4) })).toBe(false);
        expect(isIFileInfo({ name: 'record.json', data: 'not binary' })).toBe(false);
        expect(isIFileInfo(null)).toBe(false);

    });

});



describe('Chargy multilanguage handling', () => {

    test('completes generated multilanguage texts for all configured UI languages', () => {

        const chargy = new Chargy(
            {
                Greeting: {
                    de: "Hallo",
                    en: "Hello"
                },
                OnlyGerman: {
                    de: "Nur deutsch"
                },
                WithParameter: {
                    de: "Wert %p",
                    en: "Value %p"
                }
            },
            [ "de", "en" ]
        );

        expect(chargy.GetLocalizedMessage("Greeting")).toBe("Hallo");
        expect(chargy.GetMultilanguageText("Missing")).toMatchObject({
            de: "Missing",
            en: "Missing"
        });
        expect(chargy.GetMultilanguageText("OnlyGerman")).toMatchObject({
            de: "Nur deutsch",
            en: "Nur deutsch"
        });
        expect(chargy.GetMultilanguageTextWithParameter("WithParameter", 7)).toMatchObject({
            de: "Wert 7",
            en: "Value 7"
        });

    });

});


describe('CTR-EV file import', () => {

    const baseContext = "https://open.charging.cloud/contexts/CTR+json";
    const evContext = "https://open.charging.cloud/contexts/CTR-EV/v1+json";
    const signedRecord = readFileSync(new URL("./fixtures/CTR-EV/signed-reading.json", import.meta.url), "utf8");
    const fixture = JSON.parse(signedRecord) as Record<string, unknown>;

    async function importRecord(json: string): ReturnType<Chargy["DetectAndConvertContentFormat"]> {
        return new Chargy({}, ["en"]).DetectAndConvertContentFormat([{
            name: "session.json", data: new TextEncoder().encode(json)
        }]);
    }

    test("verifies the same signed reading for single and extended CTR contexts", async () => {
        const findings = [];
        for (const context of [baseContext, [baseContext, evContext], [evContext, baseContext]]) {
            const json = JSON.stringify({ ...fixture, "@context": context });
            const record = await importRecord(json);
            if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
            const result = record.chargingSessions?.[0]?.evVerificationResult;
            expect(result?.status).toBe("warning");
            expect(result?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status).toBe("allValid");
            findings.push(result);
        }
        expect(findings[1]).toEqual(findings[0]);
        expect(findings[2]).toEqual(findings[0]);
    });

    test("recognizes neither an extension-only context array nor an unrelated array as a CTR", async () => {
        for (const context of [[evContext], ["urn:test:other"]]) {
            const json = JSON.stringify({ ...fixture, "@context": context });
            expect(IsAChargeTransparencyRecord(await importRecord(json))).toBe(false);
        }
    });

    test("imports a session record without a record-level begin", async () => {
        const { begin: _begin, ...withoutBegin } = fixture;
        const record = await importRecord(JSON.stringify(withoutBegin));
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        expect(record.begin).toBeUndefined();
        expect(record.chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status)
            .toBe("allValid");
    });

    test("reports malformed CTR envelopes for both context forms", async () => {
        for (const context of [baseContext, [baseContext, evContext]]) {
            for (const fields of [
                {}, { chargingSessions: null }, { chargingSessions: {} }, { chargingSessions: "session" },
                { chargingSessions: [null] }, { chargingSessions: [{}] }, { chargingSessions: [{ "@id": 1 }] },
                { chargingSessions: [], begin: null }, { chargingSessions: [], begin: 1 }, { chargingSessions: [], end: {} }
            ]) {
                const input = { "@context": context, ...fields };
                expect(IsAChargeTransparencyRecord(input)).toBe(false);
                expect(await importRecord(JSON.stringify(input))).toMatchObject({
                    status: SessionVerificationResult.InvalidSessionFormat, certainty: 0
                });
            }
        }
        expect(IsAChargeTransparencyRecord(await importRecord(JSON.stringify({
            "@context": baseContext, chargingSessions: []
        })))).toBe(true);
    });

    test("keeps a malformed record out of the merged sessions and reports its source file", async () => {
        const inputs = [
            { "@context": baseContext, chargingSessions: [{ "@id": "session" }] },
            { "@context": baseContext, chargingSessions: "invalid" }
        ];
        const record = await new Chargy({}, ["en"]).DetectAndConvertContentFormat(inputs.map((input, i) => ({
            name: `record-${i}.json`, data: new TextEncoder().encode(JSON.stringify(input))
        })));
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected merged CTR");
        expect(record.chargingSessions?.map(session => session["@id"])).toEqual(["session"]);
        expect(record.invalidDataSets).toMatchObject([{
            name: "record-1.json", result: { status: SessionVerificationResult.InvalidSessionFormat }
        }]);
    });

    test("discards stored EV verification results on a session without EV evidence", async () => {
        const record = await importRecord(JSON.stringify({
            "@context": baseContext, begin: "2026-12-01T10:00:00Z",
            chargingSessions: [{ "@id": "session", evVerificationResult: { status: "valid" } }]
        }));
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        expect(record.chargingSessions?.[0]).not.toHaveProperty("evVerificationResult");
    });

    test("checks the original signed reading before removing stored inline results", async () => {
        const json = JSON.stringify(fixture, (key, value: unknown) =>
            key === "values" && Array.isArray(value)
                ? value.map((sample: Record<string, unknown>) => ({ ...sample, result: { status: "valid" } }))
                : value);
        const record = await importRecord(json);
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        const session = record.chargingSessions?.[0];
        expect(session?.evVerificationResult?.status).toBe("invalid");
        expect(session?.verificationResult?.dimensions?.ev).toBe("invalid");
        expect(session?.evMeasurements?.[0]?.values[0]).not.toHaveProperty("result");
    });

    test("shows no stored result for a station reading no verifier checked", async () => {
        const record = await importRecord(readFileSync(new URL("./fixtures/CTR-EV/full-session-ctr-ev.json", import.meta.url), "utf8"));
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        const session = record.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.UnknownSessionFormat);
        const values = session?.measurements?.flatMap(measurement => measurement.values) ?? [];
        expect(values.length).toBeGreaterThan(0);
        for (const value of values)
            expect(value).not.toHaveProperty("result");
    });

});


describe('Charge transparency records read as JSON', () => {

    const ocmfSession = "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json";

    // Readings that claim a valid signature, with neither a signature, a key nor
    // the OCMF document they would have been read from.
    function claimedReadings(count: number): Array<Record<string, unknown>> {
        return Array.from({ length: count }, (_, index) => ({
            timestamp: `2026-12-01T1${String(index)}:00:00Z`,
            value:     String(1000 + 40 * index),
            result:    { status: "ValidSignature" }
        }));
    }

    async function importSession(session: Record<string, unknown>): ReturnType<Chargy["DetectAndConvertContentFormat"]> {
        return new Chargy({}, ["en"]).DetectAndConvertContentFormat([{
            name: "session.json",
            data: new TextEncoder().encode(JSON.stringify({
                "@id": "ctr", "@context": "https://open.charging.cloud/contexts/CTR+json",
                begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z",
                chargingSessions: [{ "@id": "session", begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z", ...session }]
            }))
        }]);
    }

    test("does not take a stored valid signature for an OCMF session's verdict", async () => {
        const record = await importSession({
            "@context":   ocmfSession,
            verificationResult: {
                status: "ValidSignature",
                dimensions: { signature: "valid", keyTrust: "trusted", completeness: "complete", ev: "valid" }
            },
            measurements: [{ energyMeterId: "M1", name: "ENERGY", obis: "1-b:1.8.0", unit: "kWh", scale: 0, values: claimedReadings(2) }]
        });
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        const session = record.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.Unvalidated);
        expect(session?.verificationResult?.dimensions).toMatchObject({
            signature: "not-evaluated", readings: { valid: 0, invalid: 0, notEvaluated: 2 },
            keyTrust: "not-evaluated", completeness: "not-evaluated", ev: "not-evaluated"
        });
        for (const value of session?.measurements?.[0]?.values ?? [])
            expect(value).not.toHaveProperty("result");
    });

    test("shows no stored result for a reading of a measurement too short to verify", async () => {
        const record = await importSession({
            "@context":   ocmfSession,
            measurements: [{ name: "ENERGY", obis: "1-b:1.8.0", unit: "kWh", values: claimedReadings(1) }]
        });
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected CTR");
        expect(record.chargingSessions?.[0]?.measurements?.[0]?.values[0]).not.toHaveProperty("result");
        expect(record.chargingSessions?.[0]?.verificationResult?.dimensions).toMatchObject({
            signature: "not-evaluated", completeness: "incomplete", timestampOrder: "not-evaluated"
        });
    });

});

describe('Merging charge transparency records', () => {

    function makeChargy(): Chargy {
        return new Chargy({}, [ "en" ]);
    }

    test("preserves input arrays, embedded keys and the actual time interval in both merge paths", async () => {
        const records = ["2026-10-15T12:00:00+02:00", "2026-10-15T11:00:00Z"].map((time, index) => ({
            "@id": String(index), "@context": "https://open.charging.cloud/contexts/CTR+json",
            begin: time, end: time, certainty: 1,
            description: { en: String(index) },
            chargingSessions: [{ "@id": "session-" + String(index) }],
            contracts: [{ "@id": "contract-" + String(index) }],
            publicKeys: [{ subject: "meter", algorithm: "test", value: String(index) }]
        }));
        const before = JSON.stringify(records);
        const chargy = makeChargy();
        const merged = chargy.MergeChargeTransparencyRecords(records);
        expect(JSON.stringify(records)).toBe(before);
        const imported = await chargy.DetectAndConvertContentFormat(records.map(record => ({
            name: record["@id"] + ".json", data: new TextEncoder().encode(JSON.stringify(record))
        })));
        if (!IsAChargeTransparencyRecord(imported)) throw new Error("Expected merged CTR");
        for (const result of [merged, imported]) {
            expect(result.begin).toBe("2026-10-15T12:00:00+02:00");
            expect(result.end).toBe("2026-10-15T11:00:00Z");
            expect(result.publicKeys?.map(k => k.value)).toEqual(["0", "1"]);
            expect(result.contracts?.map(c => c["@id"])).toEqual(["contract-0", "contract-1"]);
            expect(result.chargingSessions?.map(s => s["@id"])).toEqual(["session-0", "session-1"]);
            expect(result.description).toEqual({ en: "0" });
        }
    });

    test('keeps the parties of every record, grid operators included', () => {

        const merged = makeChargy().MergeChargeTransparencyRecords([
            {
                "@id":              "ctr-1",
                "@context":         "https://open.charging.cloud/contexts/CTR+json",
                certainty:           1,
                gridOperators:     [ { "@id": "DE*VEN" } ],
                eMobilityProviders:[ { "@id": "DE*GDF", description: { en: "GraphDefined" }, chargingTariffs: [] } ]
            },
            {
                "@id":              "ctr-2",
                "@context":         "https://open.charging.cloud/contexts/CTR+json",
                certainty:           1,
                gridOperators:     [ { "@id": "DE*50H" } ],
                mediationServices: [ { "@id": "DE*MED", description: { en: "Mediation" } } ]
            }
        ]);

        expect(merged.gridOperators?.map(gridOperator => gridOperator["@id"])).
            toEqual([ "DE*VEN", "DE*50H" ]);

        expect(merged.eMobilityProviders).toHaveLength(1);
        expect(merged.mediationServices).toHaveLength(1);

    });

    test('takes the grid operators of the second record when the first has none', () => {

        const merged = makeChargy().MergeChargeTransparencyRecords([
            {
                "@id":          "ctr-1",
                "@context":     "https://open.charging.cloud/contexts/CTR+json",
                certainty:       1
            },
            {
                "@id":          "ctr-2",
                "@context":     "https://open.charging.cloud/contexts/CTR+json",
                certainty:       1,
                gridOperators: [ { "@id": "DE*VEN" } ]
            }
        ]);

        expect(merged.gridOperators?.map(gridOperator => gridOperator["@id"])).toEqual([ "DE*VEN" ]);

    });


    // A time without an offset must mean the same on every computer.
    test('compares the times of merged records as instants in UTC', () => {
        const merged = (...times: string[]): unknown[] => {
            const { begin, end } = makeChargy().MergeChargeTransparencyRecords(times.map((time, index) => ({
                "@id": String(index), "@context": "https://open.charging.cloud/contexts/CTR+json", certainty: 1, begin: time, end: time })));
            return [begin, end];
        };
        for (const [earlier, later] of [
            ["2026-10-15T12:00:00+02:00", "2026-10-15T10:30:00Z"],
            ["2026-10-15T12:00:00+02:00", "2026-10-15T11:00:00"],
            ["2026-10-15T11:00:00",       "2026-10-15T11:00:00,500Z"],
            ["2026-10-15T11:00:00,500",   "2026-10-15T13:00:01+02:00"]
        ] as const) {
            expect(merged(earlier, later)).toEqual([earlier, later]);
            expect(merged(later, earlier)).toEqual([earlier, later]);
        }
    });
});


test("parallel imports keep each session and its signed readings bound to their own meter", async () => {
    const chargy = new Chargy({}, ["en"]);
    const files = ["chargeIT/chargeIT-Testdata-02.chargy", "chargeIT/bsm/bsm-ws36a-good.json"];
    const results = await Promise.all(files.map(async name => chargy.DetectAndConvertContentFormat([{
        name, data: readFileSync(new URL("fixtures/" + name, import.meta.url))
    }])));

    expect(results[0]).not.toBe(results[1]);
    expect(results.map(result => {
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a CTR");
        const session = result.chargingSessions?.[0];
        expect(session?.ctr).toBe(result);
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        return [session?.["@id"], session?.measurements?.[0]?.energyMeterId];
    })).toEqual([
        ["1546961267168:463645022654661183:1", "0901454D4800007F9F3E"],
        ["001BZR1521070003-1638272327", "001BZR1521070003"]
    ]);
});
