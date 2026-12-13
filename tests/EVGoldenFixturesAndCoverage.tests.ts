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

import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Decimal } from "decimal.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { CoseAlgorithms, CoseCurves, CoseKey, CoseSign1, HeaderLabel } from "@vanaheimr/cose";
import { cbor, decode as decodeCbor, encode as encodeCbor, METROLOGICAL_VALUE_TAG } from "@vanaheimr/metrological-cbor";
import {
    Chargy,
    collectDocumentPublicKeys,
    decodeMcborToEVObject,
    encodeEVObjectToMcbor,
    EVMcborValidationError,
    formatKWhAsMetrologicalText,
    formatMsAsMetrologicalText,
    IsAChargeTransparencyRecord,
    reconcileDualCTRs,
    parseMetrologicalDurationToMs,
    parseMetrologicalMeasurement,
    verifyEVObjectCose,
    verifySessionEVData,
    type IChargeTransparencyRecord,
    type IEVConfirmation
} from "../src/index";
import coreI18n from "../i18n.json";
import { createTestChargy } from "./chargyTestRuntime";


const fixturesDir = path.resolve(process.cwd(), "tests/fixtures/CTR-EV");

function loadJsonFixture(filename: string): unknown {
    return JSON.parse(readFileSync(path.join(fixturesDir, filename), "utf8")) as unknown;
}


describe("CTR-EV Frozen Golden Fixtures & Targeted Branch Coverage", () => {

    it("verifies the frozen full-session-ctr-ev.json golden fixture end-to-end via Chargy", async () => {

        const rawBytes = readFileSync(path.join(fixturesDir, "full-session-ctr-ev.json"));
        const chargy   = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en", "de"] });
        const result   = await chargy.DetectAndConvertContentFormat([{
            name: "full-session-ctr-ev.json",
            type: "application/json",
            data: new Uint8Array(rawBytes)
        }]);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            return;

        const session = result.chargingSessions?.[0];
        expect(session).toBeDefined();
        if (session === undefined)
            return;

        // 1. Without caller-pinned public keys, embedded keys are mathematically valid but authorization is unproven (warning)
        expect(session.evVerificationResult?.status).toBe("warning");
        expect(session.verificationResult?.dimensions).toMatchObject({
            format: "unknown", signature: "not-evaluated", ev: "warning",
            evReconciliation: { charge: "unknown", discharge: "not-evaluated" }
        });

        // 2. With caller-pinned public keys, every signed CTR-EV component verifies as "valid"
        //    The reconciliation gives the signed difference but neither residual nor verdict:
        //    the station uncertainty and the cable loss estimate are unsigned (-> "warning").
        const pinnedKeys = collectDocumentPublicKeys(result);
        const ev = verifySessionEVData(session, result, { publicKeys: pinnedKeys });
        expect(ev).toBeDefined();
        expect(ev?.status).toBe("warning");
        expect(ev?.vehicleResolved).toBe(true);
        expect(ev?.clockComparisonResults).toHaveLength(1);
        expect(ev?.clockComparisonResults[0]?.status).toBe("valid");
        expect(ev?.evMeasurementResults).toHaveLength(1);
        expect(ev?.evMeasurementResults[0]?.status).toBe("valid");
        expect(ev?.evMeasurementResults[0]?.delta).toBe("24.9 kWh");
        expect(ev?.evConfirmationResults).toHaveLength(1);
        expect(ev?.evConfirmationResults?.[0]?.status).toBe("valid");
        expect(ev?.evConfirmationResults?.[0]?.stationReadingMatched).toBe(true);
        expect(ev?.evConfirmationResults?.[0]?.evReadingMatched).toBe(true);
        expect(ev?.scheduledReadingResults).toHaveLength(1);
        expect(ev?.scheduledReadingResults?.[0]?.status).toBe("valid");
        expect(ev?.scheduledReadingResults?.[0]?.stationFulfilled).toBe(true);
        expect(ev?.scheduledReadingResults?.[0]?.evFulfilled).toBe(true);
        expect(ev?.reconciliationResult?.status).toBe("warning");
        expect(ev?.reconciliationResult?.charge?.verdict).toBe("unknown");
        expect(ev?.reconciliationResult?.charge?.findings.map(f => f.code))
            .toEqual(expect.arrayContaining(["RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED", "RECONCILIATION_UNRESOLVED"]));
        expect(ev?.reconciliationResult?.charge?.difference).toBe("0.1 kWh");
        expect(ev?.reconciliationResult?.charge?.residual).toBeUndefined();

    });

    it("merges the frozen dual-ctr-station.json and dual-ctr-vehicle.json golden fixtures preserving conflicts and merging countersignatures & auxiliary evidence", () => {

        const stationCTR = loadJsonFixture("dual-ctr-station.json") as IChargeTransparencyRecord;
        const vehicleCTR = loadJsonFixture("dual-ctr-vehicle.json") as IChargeTransparencyRecord;

        const merged = reconcileDualCTRs(stationCTR, vehicleCTR);
        expect(merged.status).toBe("invalid");

        // Session 1 matched in both, has 1 confirmation conflict (accepted vs rejected)
        const cmp1 = merged.sessionComparisons.find(c => c.sessionId === "urn:session:fixture:1");
        expect(cmp1).toBeDefined();
        expect(cmp1?.matchedInBoth).toBe(true);
        expect(cmp1?.confirmationConflicts).toHaveLength(1);
        expect(cmp1?.confirmationConflicts?.[0]?.confirmationId).toBe("urn:ev-confirm:conflict:1");
        expect(cmp1?.confirmationConflicts?.[0]?.station[0]?.decision).toBe("accepted");
        expect(cmp1?.confirmationConflicts?.[0]?.vehicle[0]?.decision).toBe("rejected");

        // Merged session gained vehicle clockComparisons, scheduledReadingRequests, log messages, reconciliation, and countersignature
        const mergedRecord = merged.mergedCTR as IChargeTransparencyRecord;
        const mergedSession = mergedRecord.chargingSessions?.find(s => s["@id"] === "urn:session:fixture:1");
        expect(mergedSession?.clockComparisons).toHaveLength(1);
        expect(mergedSession?.scheduledReadingRequests).toHaveLength(1);
        expect(mergedSession?.legallyRelevantLogMessages).toHaveLength(1);
        expect(mergedSession?.evReconciliation).toBeDefined();

        const sharedConfirm = mergedSession?.evConfirmations?.find(c => c["@id"] === "urn:ev-confirm:fixture:1");
        expect(sharedConfirm?.stationCountersignatures).toHaveLength(1);

        // Station-only session 2 is flagged as missing in vehicle CTR
        expect(merged.findings.some(f => f.code === "DUAL_CTR_SESSION_MISSING_IN_VEHICLE_CTR")).toBe(true);

    });

    it("verifies the frozen binary confirmation-countersigned.cose golden fixture and its CBOR Tag 44252 structure", () => {

        const coseBytes = new Uint8Array(readFileSync(path.join(fixturesDir, "confirmation-countersigned.cose")));
        const keys      = loadJsonFixture("confirmation-countersigned.keys.json") as {
            evPublicKeyCborHex:      string;
            stationPublicKeyCborHex: string;
            expectedSha256:          string;
        };

        // Confirm frozen artifact hash has not drifted
        expect(bytesToHex(sha256(coseBytes))).toBe(keys.expectedSha256);

        const evPubKey = CoseKey.parse(hexToBytes(keys.evPublicKeyCborHex));
        const stPubKey = CoseKey.parse(hexToBytes(keys.stationPublicKeyCborHex));

        // 1. Verify with both EV and station public keys
        const full = verifyEVObjectCose<IEVConfirmation>(coseBytes, evPubKey, stPubKey);
        expect(full.verified).toBe(true);
        expect(full.primaryVerified).toBe(true);
        expect(full.algorithm).toBe("ES256");
        expect(full.countersignatureCount).toBe(1);
        expect(full.countersignatureVerified).toBe(true);
        expect(full.countersignatures[0]?.verified).toBe(true);
        expect(full.countersignatures[0]?.algorithm).toBe("ES256");
        expect(full.payload?.["@id"]).toBe("urn:ev-confirm:cose:golden:1");
        expect(full.payload?.stationReadingRef.reading).toBe("(1025.000 ±0.250) kWh, k=2");
        expect(full.payload?.evReadingRef?.reading).toBe("(48024.900 ±0.100) kWh, k=2");
        expect(full.payload?.comparisonSummary?.["residual"]).toBe("0.100 kWh");

        // 2. Verify without stationPublicKey -> primary verified, countersignature explicitly reported as unverified
        const evOnly = verifyEVObjectCose<IEVConfirmation>(coseBytes, evPubKey);
        expect(evOnly.verified).toBe(true);
        expect(evOnly.countersignatureCount).toBe(1);
        expect(evOnly.countersignatureVerified).toBeUndefined();
        expect(evOnly.countersignatures[0]?.verified).toBe(false);
        expect(evOnly.countersignatures[0]?.reason).toBe("No station public key provided");

        // 3. Inspect embedded CBOR payload directly to verify Tag 44252 on quantities and plain text on description
        const parsed = CoseSign1.parse(coseBytes);
        expect(parsed.payload).not.toBeNull();
        if (parsed.payload !== null) {
            const ast = decodeCbor(parsed.payload);
            expect(cbor.isMap(ast)).toBe(true);
            if (cbor.isMap(ast)) {
                const descEntry = ast.entries.find(([k]) => cbor.isText(k) && k.value === "description");
                expect(descEntry).toBeDefined();
                if (descEntry !== undefined && cbor.isMap(descEntry[1])) {
                    const enEntry = descEntry[1].entries.find(([k]) => cbor.isText(k) && k.value === "en");
                    expect(enEntry !== undefined && cbor.isText(enEntry[1])).toBe(true);
                }
                const summaryEntry = ast.entries.find(([k]) => cbor.isText(k) && k.value === "comparisonSummary");
                expect(summaryEntry).toBeDefined();
                if (summaryEntry !== undefined && cbor.isMap(summaryEntry[1])) {
                    const resEntry = summaryEntry[1].entries.find(([k]) => cbor.isText(k) && k.value === "residual");
                    expect(resEntry !== undefined && cbor.isTagged(resEntry[1], METROLOGICAL_VALUE_TAG)).toBe(true);
                }
            }
        }

    });

    it("covers EVMetrologicalCBOR duration, energy, formatting, and non-strict/malformed-header branches", () => {

        // Duration parsing branches: ISO 8601, s, ms, µs, min, h, d, empty, invalid
        expect(parseMetrologicalDurationToMs("P2DT4H11M12.340S")?.toString()).toBe("187872340");
        expect(parseMetrologicalDurationToMs("PT15M")?.toString()).toBe("900000");
        expect(parseMetrologicalDurationToMs("P")).toBeNull();
        expect(parseMetrologicalDurationToMs("PT")).toBeNull();
        expect(parseMetrologicalDurationToMs("")).toBeNull();
        expect(parseMetrologicalDurationToMs("500 µs")?.toString()).toBe("0.5");
        expect(parseMetrologicalDurationToMs("2 min")?.toString()).toBe("120000");
        expect(parseMetrologicalDurationToMs("1 h")?.toString()).toBe("3600000");
        expect(parseMetrologicalDurationToMs("1 d")?.toString()).toBe("86400000");
        expect(parseMetrologicalDurationToMs("10 kWh")).toBeNull();
        expect(parseMetrologicalDurationToMs("not-a-duration")).toBeNull();

        // Measurement parsing branches: J, MJ, mWh, MWh, non-energy unit, invalid
        expect(parseMetrologicalMeasurement("3600000 J")?.energyKWh?.toString()).toBe("1");
        expect(parseMetrologicalMeasurement("3.6 MJ")?.energyKWh?.toString()).toBe("1");
        expect(parseMetrologicalMeasurement("1000 mWh")?.energyJoules?.toString()).toBe("3600");
        expect(parseMetrologicalMeasurement("1 MWh")?.energyKWh?.toString()).toBe("1000");
        const volt = parseMetrologicalMeasurement("400 V");
        expect(volt).not.toBeNull();
        expect(volt?.energyJoules).toBeNull();
        expect(volt?.energyKWh).toBeNull();
        expect(parseMetrologicalMeasurement("")).toBeNull();
        expect(parseMetrologicalMeasurement("invalid-text")).toBeNull();

        // Formatters
        expect(formatMsAsMetrologicalText(new Decimal("120.5"))).toBe("120.5 ms");
        expect(formatKWhAsMetrologicalText(new Decimal("68.42"))).toBe("68.42 kWh");

        // Non-text (numeric) CBOR on a metrological field rejected under strict mode, allowed under non-strict mode
        const numericCbor = encodeCbor(cbor.map([
            [cbor.text("timestamp"), cbor.text("2026-12-03T12:00:00Z")],
            [cbor.text("offset"),    cbor.int(120)]
        ]));
        expect(() => decodeMcborToEVObject(numericCbor)).toThrow(EVMcborValidationError);
        expect(decodeMcborToEVObject(numericCbor, { strictMetrologicalTags: false })).toEqual({
            timestamp: "2026-12-03T12:00:00Z",
            offset:    120
        });

        // Malformed protected header algorithm in COSE_Sign1 handled without throwing
        const evKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000031"),
            { algorithm: CoseAlgorithms.ES256 }
        );
        const badProtected = encodeCbor(cbor.map([[cbor.int(HeaderLabel.algorithm), cbor.bool(true)]]));
        const malformedAlgCose = new CoseSign1(
            badProtected,
            null,
            encodeEVObjectToMcbor({ timestamp: "2026-12-03T12:00:00Z", value: "1 kWh" }),
            new Uint8Array(64),
            true
        ).toBytes();
        const algErrResult = verifyEVObjectCose(malformedAlgCose, evKey.publicKey());
        expect(algErrResult.verified).toBe(false);
        expect(algErrResult.failureReason).toBeDefined();

    });

    it("covers EVDualCTRMerge station reading contradiction and empty-CTR warning branches", () => {

        // Empty CTRs -> warning status
        const emptyResult = reconcileDualCTRs(
            { "@id": "urn:empty:s", "@context": "https://open.charging.cloud/contexts/CTR+json", certainty: 1, chargingSessions: [] },
            { "@id": "urn:empty:v", "@context": "https://open.charging.cloud/contexts/CTR+json", certainty: 1, chargingSessions: [] }
        );
        expect(emptyResult.status).toBe("warning");

        // Station reading contradiction (vehicle confirmation references wrong station reading value)
        const stationCTR = loadJsonFixture("dual-ctr-station.json") as IChargeTransparencyRecord;
        const vehicleCTR = loadJsonFixture("dual-ctr-vehicle.json") as IChargeTransparencyRecord;
        const firstConfirm = vehicleCTR.chargingSessions?.[0]?.evConfirmations?.[0];
        if (firstConfirm !== undefined) {
            firstConfirm.stationReadingRef.reading = "9999.000 kWh";
        }
        const conflictRes = reconcileDualCTRs(stationCTR, vehicleCTR);
        const cmp = conflictRes.sessionComparisons.find(c => c.sessionId === "urn:session:fixture:1");
        expect(cmp?.conflictingStationReadings).toContain("urn:meter:station:fixture:1");
        expect(cmp?.findings.some(f => f.code === "DUAL_CTR_STATION_READING_CONFLICT")).toBe(true);

    });

    it("verifies simulated 40-min DC winter session (18 intermediate readings, tapering power, variable EV heating, 10-min clock sync, 20 signed confirmations)", async () => {

        const rawBytes = readFileSync(path.join(fixturesDir, "dc-session-40min-winter-heating.json"));
        const chargy   = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en", "de"] });
        const result   = await chargy.DetectAndConvertContentFormat([{
            name: "dc-session-40min-winter-heating.json",
            type: "application/json",
            data: new Uint8Array(rawBytes)
        }]);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            return;

        const session = result.chargingSessions?.[0];
        expect(session).toBeDefined();
        if (session === undefined)
            return;

        // 20 total points (B + 18 intermediate T + E) spanning 40 minutes
        const stValues = session.measurements?.[0]?.values ?? [];
        expect(stValues).toHaveLength(20);
        expect(stValues.filter(v => v.trigger === "T")).toHaveLength(18);

        // Verify power tapers toward end of session (peak interval energy > final interval energy)
        const peakStep  = Number(stValues[2]?.value) - Number(stValues[1]?.value);
        const finalStep = Number(stValues[19]?.value) - Number(stValues[18]?.value);
        expect(peakStep).toBeGreaterThan(finalStep);

        // Full CTR-EV verification with caller-pinned keys
        const pinnedKeys = collectDocumentPublicKeys(result);
        const ev = verifySessionEVData(session, result, { publicKeys: pinnedKeys });
        expect(ev).toBeDefined();

        // 1. 10-minute clock comparisons (5 samples: 0, 10, 20, 30, 40 min)
        expect(ev?.clockComparisonResults).toHaveLength(1);
        expect(ev?.clockComparisonResults[0]?.status).toBe("valid");
        expect(ev?.clockComparisonResults[0]?.sampleCount).toBe(5);
        expect(ev?.clockComparisonResults[0]?.chainValid).toBe(true);
        expect(ev?.clockComparisonResults[0]?.initialOffset).toBe("18 ms");
        expect(ev?.clockComparisonResults[0]?.finalOffset).toBe("34 ms");

        // 2. EV BMS + EV Auxiliary (heating) hash-chained & countersigned series
        expect(ev?.evMeasurementResults).toHaveLength(2);
        const bmsRes = ev?.evMeasurementResults.find(r => r.measuringPoint === "bms");
        const auxRes = ev?.evMeasurementResults.find(r => r.measuringPoint === "auxiliary");
        expect(bmsRes?.status).toBe("valid");
        expect(bmsRes?.sampleCount).toBe(20);
        expect(bmsRes?.chainValid).toBe(true);
        expect(bmsRes?.monotonicValid).toBe(true);
        expect(auxRes?.status).toBe("valid");
        expect(auxRes?.sampleCount).toBe(20);
        expect(auxRes?.chainValid).toBe(true);
        expect(auxRes?.monotonicValid).toBe(true);

        // 3. All 20 EV confirmations (signed back to station & countersigned) are valid & matched
        expect(ev?.evConfirmationResults).toHaveLength(20);
        for (const c of ev?.evConfirmationResults ?? []) {
            expect(c.status).toBe("valid");
            expect(c.decision).toBe("accepted");
            expect(c.stationReadingMatched).toBe(true);
            expect(c.evReadingMatched).toBe(true);
            expect(c.chainValid).toBe(true);
        }

        // 4. Reconciliation reports the variable heating auxiliary energy. The cable and OBC
        //    loss estimates are unsigned, so neither residual nor verdict exists.
        expect(ev?.reconciliationResult?.charge?.verdict).toBe("unknown");
        expect(ev?.reconciliationResult?.charge?.difference).toBe("2.114 kWh");
        expect(ev?.reconciliationResult?.charge?.residual).toBeUndefined();
        expect(ev?.reconciliationResult?.charge?.evAuxiliaryEnergy).toBeDefined();

    });

    it("verifies simulated 40-min DC anomaly session where station overbilling triggers signed EV rejections and an unexplained residual", async () => {

        const rawBytes = readFileSync(path.join(fixturesDir, "dc-session-40min-station-deviation.json"));
        const chargy   = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en", "de"] });
        const result   = await chargy.DetectAndConvertContentFormat([{
            name: "dc-session-40min-station-deviation.json",
            type: "application/json",
            data: new Uint8Array(rawBytes)
        }]);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result))
            return;

        const session = result.chargingSessions?.[0];
        expect(session).toBeDefined();
        if (session === undefined)
            return;

        const pinnedKeys = collectDocumentPublicKeys(result);
        const ev = verifySessionEVData(session, result, { publicKeys: pinnedKeys });
        expect(ev).toBeDefined();

        // All 20 confirmations remain cryptographically valid & hash-chained: 12 accepted + 8 rejected
        const confs = ev?.evConfirmationResults ?? [];
        expect(confs).toHaveLength(20);
        expect(confs.filter(c => c.decision === "accepted")).toHaveLength(12);
        expect(confs.filter(c => c.decision === "rejected")).toHaveLength(8);
        for (const c of confs) {
            expect(c.status).toBe("valid");
            expect(c.stationReadingMatched).toBe(true);
            expect(c.chainValid).toBe(true);
        }
        expect(confs[12]?.errorCode).toBe("METERING_DEVIATION_EXCEEDED");

        // The signed difference contains the station overbilling. Without signed loss
        // estimates and station uncertainty, residual and verdict stay open.
        expect(ev?.reconciliationResult?.charge?.verdict).toBe("unknown");
        expect(ev?.reconciliationResult?.charge?.difference).toBe("7.314 kWh");
        expect(ev?.reconciliationResult?.charge?.residual).toBeUndefined();

        // Neither an inflated station uncertainty nor a declared loss that absorbs the
        // overbilling may turn it into "withinTolerance".
        for (const measurement of session.measurements ?? [])
            for (const value of measurement.values) value.measurementUncertainty = "10000 kWh";
        const declared = session.evReconciliation?.directions.charge;
        if (declared) declared.estimatedCableLoss = "(5.200 ±0.001) kWh, k=2";
        const inflated = verifySessionEVData(session, result, { publicKeys: pinnedKeys, energyBalance: {
            tolerance: "1 kWh", coverageFactor: "2", unlistedCorrelations: "independent", alignmentUncertainty: "1 Wh"
        } })?.reconciliationResult?.charge;
        expect(inflated?.verdict).toBe("unknown");
        expect(inflated?.uncertaintyBound).toBeUndefined();
        expect(inflated?.difference).toBe("7.314 kWh");
        expect(inflated?.residual).toBeUndefined();
        expect(inflated?.metrology?.budget).toMatchObject({ terms: [], decision: "notEvaluated", reason: "BALANCE_UNAVAILABLE" });
        expect(inflated?.findings).toContainEqual({ code: "RECONCILIATION_UNRESOLVED", severity: "warning",
            details: "Unsigned interval estimate: estimatedCableLoss" });
        expect(inflated?.findings).toContainEqual(expect.objectContaining({
            code: "RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED", severity: "informational" }));

    });

});
