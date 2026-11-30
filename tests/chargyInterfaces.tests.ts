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
