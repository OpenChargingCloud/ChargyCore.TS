import { describe, expect, test } from 'vitest';
import { readFileSync } from "node:fs";
import { IsAChargeTransparencyRecord } from '@open-charging-cloud/chargy-core';
import { expectArchiveVerificationReport, verifyChargeData } from './testHelper';


describe('KEBA Tests', () => {

    test("KEBA Testdata within a SAFE XML container", async () => {
        await expectArchiveVerificationReport(
            "KEBA/KEBA_container.xml",
            "KEBA/KEBA_container.expected.txt"
        );
    });

    // 285 readings. With the links to parents and verifiers as ordinary
    // properties, the result was cyclic, and every reading carried the whole
    // record again through value -> method -> Chargy -> current record: a
    // cycle-tolerant serialiser (as the DesktopApp's HTTP API uses) produced
    // about 238 MB and needed more than 30 seconds in the app.
    test("KEBA Testdata serialises as data only, the links stay usable", async () => {

        const fileName = "KEBA/KEBA_container.xml";
        const result   = await verifyChargeData(
                             fileName,
                             new Uint8Array(readFileSync(new URL("fixtures/" + fileName, import.meta.url)))
                         );

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            return;

        const json = JSON.stringify(result);
        expect(json.length).toBeLessThan(2_000_000);

        const session     = result.chargingSessions?.[0];
        const measurement = session?.measurements?.[0];
        const value       = measurement?.values[0];

        expect(session?.ctr).toBe(result);
        expect(session?.method).toBeDefined();
        expect(measurement?.chargingSession).toBe(session);
        expect(value?.measurement).toBe(measurement);
        expect(value?.method).toBeDefined();

        expect(Object.keys(session ?? {})).not.toContain("ctr");
        expect(Object.keys(session ?? {})).not.toContain("method");
        expect(Object.keys(measurement ?? {})).not.toContain("chargingSession");
        expect(Object.keys(value ?? {})).not.toContain("measurement");
        expect(Object.keys(value ?? {})).not.toContain("method");

        // Still the full data: every reading, with its verification result.
        const parsed = JSON.parse(json) as typeof result;
        expect(parsed.chargingSessions?.[0]?.measurements?.[0]?.values.length).toBe(measurement?.values.length);
        expect(parsed.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status).toBe(value?.result?.status);

    });

});
