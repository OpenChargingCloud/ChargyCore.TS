import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { IsAChargeTransparencyRecord, type ISessionVerificationDimensions } from "@open-charging-cloud/chargy-core";
import { verifyChargeData } from "./testHelper";

async function dimensions(name: string, data: string | Uint8Array): Promise<ISessionVerificationDimensions> {
    const record = await verifyChargeData(name, data);
    if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing record");
    const result = record.chargingSessions?.[0]?.verificationResult?.dimensions;
    if (!result) throw new Error("Missing dimensions");
    return result;
}

describe("Session verification dimensions", () => {
    test.each([
        ["0024b1000002e300_2.chargy", "valid", "used"],
        ["0024b1000002e300_2_123017065_payload.tar.bz2", "not-evaluated", "missing"]
    ])("separates the ChargePoint session signature from individual readings in %s", async (file, signature, publicKey) => {
        const path = "ChargePoint/Testdata-2020-02/" + file;
        const result = await dimensions(path, readFileSync(new URL("./fixtures/" + path, import.meta.url)));
        expect(result).toMatchObject({
            signatureScope: "session", signature, publicKey, keyTrust: "not-evaluated",
            readings: { valid: 0, invalid: 0, notEvaluated: 2 }
        });
    });

    test("reports a changed ChargePoint session signature without inventing failed reading signatures", async () => {
        const path = "ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy";
        const original = readFileSync(new URL("./fixtures/" + path, import.meta.url), "utf8");
        const changed = original.replace("303c021c2340aa91", "303c021c2340aa92");
        expect(changed).not.toBe(original);
        expect(await dimensions(path, changed)).toMatchObject({
            signatureScope: "session", signature: "invalid", readings: { valid: 0, invalid: 0 }
        });
    });

    test("keeps a rejected format distinct from an unknown one", async () => {
        const result = await dimensions("session.json", JSON.stringify({
            "@id": "test", "@context": "https://open.charging.cloud/contexts/CTR+json",
            chargingSessions: [{
                "@id": "1", "@context": "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json",
                measurements: []
            }]
        }));
        expect(result).toMatchObject({ format: "invalid", signature: "not-evaluated" });
    });

    // Structural checks operate on displayed values independently of cryptographic coverage.
    const start = "2026-01-01T10:00:00.001+01:00";
    const end = "2026-01-01T09:00:00.002Z";
    function series(transactions: (string | undefined)[], timestamps: string[] = [start, end]): object {
        return {
            energyMeterId: "M1", name: "ENERGY_TOTAL", obis: "1.8.0", unit: "Wh", scale: 0,
            values: transactions.map((transaction, i) => ({ transaction, timestamp: timestamps[i], value: i }))
        };
    }

    async function structural(...measurements: object[]): Promise<ISessionVerificationDimensions> {
        return dimensions("session.json", JSON.stringify({
            "@id": "test", "@context": "https://open.charging.cloud/contexts/CTR+json",
            chargingSessions: [{
                "@id": "1", "@context": "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json",
                measurements
            }]
        }));
    }

    test.each(["E", "L", "R", "A", "P"])("recognizes OCMF end code %s without asserting authenticity", async stop => {
        expect(await structural(series(["B", stop]))).toMatchObject({
            completeness: "complete", timestampOrder: "increasing", signature: "not-evaluated"
        });
    });

    test.each(["B", "E"])("rejects a second transaction boundary %s inside a series", async tx => {
        expect((await structural(series(["B", tx, "E"], [start, end, end]))).completeness).toBe("incomplete");
    });

    test("distinguishes an absent end from an intermediate reading without a transaction reference", async () => {
        expect((await structural(series(["B", undefined]))).completeness).toBe("incomplete");
        expect((await structural(series(["B", undefined, "E"], [start, end, "2026-01-01T10:00:00Z"]))).completeness)
            .toBe("not-evaluated");
    });

    test.each(["2026-01-01T12:00:00", "2026-02-30T12:00:00Z", "invalid"])(
        "does not infer an instant for %s", async timestamp => {
            expect((await structural(series(["B", "E"], [start, timestamp]))).timestampOrder).toBe("not-evaluated");
        }
    );

    test("keeps a failure across other complete and skipped series in either order", async () => {
        const good = series(["B", "E"]);
        const skipped = series(["B"]);
        const bad = series(["E", "B"], [end, start]);
        for (const order of [[good, skipped, bad], [bad, skipped, good]]) {
            expect(await structural(...order)).toMatchObject({
                completeness: "incomplete", timestampOrder: "non-increasing",
                readings: { valid: 0, invalid: 0, notEvaluated: 5 }
            });
        }
    });

    test.each([
        ["2026-01-01T10:30:00,5+0100",    "increasing"],       // a comma, and an offset without a colon
        ["2026-01-01T10:00:00,001+0100",  "non-increasing"],   // the same instant as the start
        ["2026-01-01T12:00:00.1234Z",     "not-evaluated"],    // more digits than a comparison keeps
        ["2026-02-29T12:00:00Z",          "not-evaluated"],
        ["2028-02-29T12:00:00Z",          "increasing"],
        ["2026-01-01T24:00:00Z",          "not-evaluated"]
    ])("orders the spelling %s as %s", async (timestamp, order) => {
        expect((await structural(series(["B", "E"], [start, timestamp]))).timestampOrder).toBe(order);
    });

});
