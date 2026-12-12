import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import {
    Chargy,
    IsAChargeTransparencyRecord,
    PTB,
    SessionVerificationResult,
    toSessionVerificationResults,
    VerificationResult,
    WarningLevel,
    type IValidationRules,
    type IOCMFMeasurementValue,
    type IPTBContainer,
    type IPTBValidationError
} from '@open-charging-cloud/chargy-core';
import { createTestChargy } from './chargyTestRuntime';


function readPTBFixture(fileName: string): IPTBContainer {
    const content: unknown = JSON.parse(
        readFileSync(new URL("fixtures/PTBContainer/" + fileName, import.meta.url), "utf8")
    );

    return content as IPTBContainer;
}

async function detectPTBContainer(container: IPTBContainer, validationRules?: IValidationRules): ReturnType<Chargy["DetectAndConvertContentFormat"]> {

    return new Chargy({}, ["en"], validationRules).DetectAndConvertContentFormat([{
        name: "ptb.json",
        type: "application/json",
        data: new TextEncoder().encode(JSON.stringify(container))
    }]);

}


describe('PTB Container Tests', () => {

    test("maps PTB metadata using a repeated start document (adapter only)", async () => {

        // The PTB format requires separate begin and end records. This fixture
        // deliberately reuses the already verified OCMF-Testdata-01 record for
        // both positions so that the test remains focused on the container.
        const container = readPTBFixture("ptb-ocmf-testdata-01.json");
        const result    = await detectPTBContainer(container);

        const sourceOCMF      = readFileSync(new URL("fixtures/OCMF/OCMF-Testdata-01.ocmf",          import.meta.url), "utf8").trim();
        const sourcePublicKey = readFileSync(new URL("fixtures/OCMF/OCMF-Testdata-01_publicKey.txt", import.meta.url), "utf8").trim();

        expect(container.ocmfBegin).toBe(sourceOCMF);
        expect(container.ocmfEnd).  toBe(sourceOCMF);
        expect(container.publicKey).toBe(Buffer.from(sourcePublicKey, "hex").toString("base64"));

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            throw new Error("Expected a charge transparency record");

        expect(result.chargingStations).toMatchObject([{
            "@id":       container.chargeboxIdentifier,
            address:     {
                city:       "Berlin",
                street:     "Teststrasse 1",
                postalCode: "10115",
                country:    "DE"
            },
            geoLocation: {
                lat: 52.5,
                lng: 13.4
            },
            EVSEs: [{
                "@id": container.chargeboxIdentifier
            }]
        }]);

        const session     = result.chargingSessions?.[0];
        expect(session?.verificationResult?.dimensions).toMatchObject({
            signature: "valid", completeness: "incomplete", timestampOrder: "non-increasing",
            keyTrust: "not-evaluated", readings: { valid: 2, invalid: 0, notEvaluated: 0 }
        });
        const measurement = session?.measurements?.[0];
        const values      = measurement?.values as IOCMFMeasurementValue[] | undefined;

        expect(session?.EVSEId).toBe(container.chargeboxIdentifier);
        expect(measurement?.energyMeterId).toBe("******240084S");
        expect(measurement?.unit).toBe("kWh");
        expect(values).toHaveLength(2);
        expect(values?.map(value => value.result?.status)).toEqual([
            VerificationResult.ValidSignature,
            VerificationResult.ValidSignature
        ]);
        expect(values?.map(value => value.ocmfDocument?.raw)).toEqual([
            container.ocmfBegin,
            container.ocmfEnd
        ]);

    });

    // The POI example is a PTB envelope with two distinct, signed OCMF documents.
    function completedSession(): IPTBContainer {
        return JSON.parse(readFileSync(new URL("fixtures/POISession/completed-session-with-evse-proof.chargy", import.meta.url), "utf8")) as IPTBContainer;
    }

    test("verifies the complete PTB session against independent SHA-256 and OpenSSL results", async () => {
        const container = completedSession();
        const result = await detectPTBContainer(container);
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a complete PTB session");

        expect(result.chargingStations?.[0]?.address).toMatchObject({ city: "Jena", postalCode: "07743" });
        expect(result.chargingSessions).toHaveLength(1);
        const session = result.chargingSessions?.[0];
        expect(session?.EVSEId).toBe("DE*POI*E1*1");
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        const dimensions = session?.verificationResult?.dimensions;
        expect(dimensions).toEqual({
            verifierStatus: SessionVerificationResult.ValidSignature, format: "recognized", signatureScope: "readings",
            signature: "valid", readings: { valid: 2, invalid: 0, notEvaluated: 0 },
            publicKey: "used", keyTrust: "not-evaluated",
            completeness: "complete", timestampOrder: "increasing",
            totalEnergyPlausibility: "plausible", ev: "not-evaluated",
            evReconciliation: { charge: "not-evaluated", discharge: "not-evaluated" }
        });
        expect(JSON.parse(JSON.stringify(toSessionVerificationResults(result)))).toMatchObject([{ dimensions }]);
        const measurement = session?.measurements?.[0];
        expect(measurement).toMatchObject({
            energyMeterId: "CHARGY-POI-METER-001", name: "ENERGY_TOTAL", obis: "1-b:1.8.0", unit: "kWh", scale: 0
        });
        const values = measurement?.values as IOCMFMeasurementValue[] | undefined;
        expect(values).toHaveLength(2);
        expect(values?.map(v => [v.transaction, v.timestamp, v.value.toString()])).toEqual([
            ["B", "2026-10-31T23:41:21.000+00:00", "1000"],
            ["E", "2026-11-01T00:11:21.000+00:00", "1011"]
        ]);

        const key = createPublicKey({ format: "der", type: "spki", key: Buffer.from(container.publicKey, "base64") });
        for (const [index, raw, digest] of [
            [0, container.ocmfBegin, "d19a88d74b7c9a87635dec91595270d67678fdba1ed1d05dd0caaa93ca544212"],
            [1, container.ocmfEnd,   "5c46b318d4b3231c227df585f1065da465e3b28acab3e39e56365297f02874dc"]
        ] as const) {
            const value = values?.[index];
            expect(value?.ocmfDocument?.raw).toBe(raw);
            expect(value?.result?.status).toBe(VerificationResult.ValidSignature);
            const split = raw.lastIndexOf("|");
            const payload = Buffer.from(raw.slice("OCMF|".length, split));
            const signature = JSON.parse(raw.slice(split + 1)) as { SD: string };
            expect(createHash("sha256").update(payload).digest("hex")).toBe(digest);
            expect(verify("sha256", payload, key, Buffer.from(signature.SD, "hex"))).toBe(true);
            if (!value?.method) throw new Error("Missing detail method");
            const details = await value.method.BuildMeasurementDetails(value);
            if (details instanceof Error) throw details;
            expect(details.hashedPlainText.value.replace(/\s/g, "")).toBe(digest);
        }
    });

    test.each([
        [">",  "10",    "kWh", true],
        [">",  "11",    "kWh", false],
        [">=", "11000", "Wh",  true],
        [">",  "1500",  "kWh", false]
    ] as const)("checks the signed 11 kWh import against %s %s %s", async (operator, threshold, unit, warn) => {
        const result = await detectPTBContainer(completedSession(), {
            chargingSession: { totalEnergy: { rule: [operator, threshold, unit], level: WarningLevel.low } }
        });
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a PTB session");
        const session = result.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(warn ? SessionVerificationResult.InplausibleMeasurement : SessionVerificationResult.ValidSignature);
        expect(session?.verificationResult?.totalEnergyPlausibility).toBe(warn ? "implausible" : "plausible");
        expect(session?.verificationResult?.dimensions).toMatchObject({
            verifierStatus: SessionVerificationResult.ValidSignature, signature: "valid",
            totalEnergyPlausibility: warn ? "implausible" : "plausible"
        });
        expect(result.warnings ?? []).toHaveLength(warn ? 1 : 0);
        expect(session?.measurements?.[0]?.values.map(v => v.result?.status)).toEqual([
            VerificationResult.ValidSignature, VerificationResult.ValidSignature
        ]);
    });

    test("distinguishes a missing or unusable energy rule from a passed check", async () => {
        for (const rules of [
            {},
            { chargingSession: { totalEnergy: { rule: [">", "10", "kW"], level: WarningLevel.low } } }
        ] satisfies IValidationRules[]) {
            const result = await detectPTBContainer(completedSession(), rules);
            if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a PTB session");
            expect(result.chargingSessions?.[0]?.verificationResult).toMatchObject({
                status: SessionVerificationResult.ValidSignature, totalEnergyPlausibility: "not-evaluated",
                dimensions: { signature: "valid", totalEnergyPlausibility: "not-evaluated" }
            });
        }
    });

    test.each(["ocmfBegin", "ocmfEnd"] as const)("preserves the other reading when %s fails verification", async field => {
        const container = completedSession();
        container[field] = container[field].replace(/"RV":\d+/, '"RV":1001');
        const result = await detectPTBContainer(container);
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a PTB session");
        const session = result.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
        expect(session?.verificationResult?.dimensions).toMatchObject({
            signature: "invalid", readings: { valid: 1, invalid: 1, notEvaluated: 0 },
            completeness: "complete", totalEnergyPlausibility: "not-evaluated"
        });
        expect(session?.verificationResult?.totalEnergyPlausibility).toBe("not-evaluated");
        expect(session?.measurements?.[0]?.values.map(v => v.result?.status)).toEqual([
            field === "ocmfBegin" ? VerificationResult.InvalidSignature : VerificationResult.ValidSignature,
            field === "ocmfEnd"   ? VerificationResult.InvalidSignature : VerificationResult.ValidSignature
        ]);
    });

    test.each(["ptb-simple.json", "ptb-simple-signature_invalid.json"])("rejects incomplete legacy OCMF in %s", async name => {
        const result = await detectPTBContainer(readPTBFixture(name));
        expect(IsAChargeTransparencyRecord(result)).toBe(false);
        expect(result.status).toBe(SessionVerificationResult.InvalidSessionFormat);
    });

    test("normalizes legacy town and zipCode aliases", async () => {

        const original = completedSession();
        const container: IPTBContainer = {
            ...original,
            address: {
                street:  "Testweg",
                zipCode: "10115",
                town:    "Berlin"
            }
        };

        const result = await new PTB(createTestChargy(Chargy)).TryToParsePTBContainer(container);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            throw new Error("Expected a charge transparency record");

        expect(result.chargingStations?.[0]?.address).toMatchObject({
            city:       "Berlin",
            postalCode: "10115"
        });

    });


    test("returns all container schema violations as a structured error", async () => {

        const original = readPTBFixture("ptb-simple.json");
        const invalidContainer: unknown = {
            ...original,
            formatVersion: "2.0",
            publicKey:     "not base64!",
            address: {
                street: "",
                town:   ""
            },
            geoLocation: {
                lat:      91,
                lng:      "13.4",
                altitude: 34
            },
            ocmfBegin: "changed"
        };

        const result = await new PTB(createTestChargy(Chargy)).TryToParsePTBContainer(invalidContainer);

        expect(IsAChargeTransparencyRecord(result)).toBe(false);
        expect(result.status).toBe(SessionVerificationResult.InvalidSessionFormat);

        const validationError = result as IPTBValidationError;
        expect(validationError.format).toBe("ptb");
        expect(validationError.issues.map(issue => issue.path)).toEqual(expect.arrayContaining([
            "$.formatVersion",
            "$.publicKey",
            "$.address.street",
            "$.address",
            "$.geoLocation.lat",
            "$.geoLocation.lng",
            "$.geoLocation.altitude",
            "$.ocmfBegin"
        ]));

    });

});
