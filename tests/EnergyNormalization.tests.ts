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


import { readFileSync } from "node:fs";
import { Decimal } from "decimal.js";
import { MAX_MANTISSA_DIGITS, MAX_DECIMAL_EXPONENT } from "@vanaheimr/metrological-cbor";
import { describe, expect, test } from "vitest";
import {
    createVerificationReport, encodeVerificationReportToMcbor, decodeVerificationReportMcbor,
    resolveEnergyUnit, SessionVerificationResult, stationDeltaEnergy, stationReadingEnergy, WarningLevel, verifySessionEVData, verifyEVConfirmations,
    type IChargingSession, type IMeasurement, type IMeasurementValue
} from "@open-charging-cloud/chargy-core";
import { stationEnergyJoules } from "../src/EnergyQuantities";

const input = readFileSync(new URL("./fixtures/chargeIT/chargeIT-Testdata-02.chargy", import.meta.url), "utf8");
const session: IChargingSession = { "@id": "test" };
function sample(value: string): IMeasurementValue {
    return { timestamp: "2026-01-01T00:00:00Z", value: new Decimal(value) };
}

describe("Shared station energy quantities", () => {
    test.each([
        ["Wh", 30, "3600"], ["WATT_HOUR", 30, "3600"], ["kWh", 30, "3600000"],
        ["MWh", 30, "3600000000"], ["mWh", 30, "3.6"],
        ["J", 22, "1"], ["kJ", 25, "1000"], ["MJ", 25, "1000000"], ["mJ", 25, "0.001"],
        [undefined, 30, "3600"], [undefined, 22, "1"], [undefined, 25, "1"]
    ] as const)("converts %s with DLMS code %s to %s J", (unit, code, result) => {
        expect(stationEnergyJoules("1", unit, 0, code)?.toFixed()).toBe(result);
    });

    test.each([
        [undefined, undefined, "ENERGY_UNIT_MISSING"], ["", undefined, "ENERGY_UNIT_MISSING"],
        ["mwh", 30, "ENERGY_UNIT_AMBIGUOUS"], ["mj", 25, "ENERGY_UNIT_AMBIGUOUS"],
        ["W", 30, "ENERGY_UNIT_UNKNOWN"], ["kWh", 27, "ENERGY_UNIT_UNKNOWN"],
        ["J", 30, "ENERGY_UNIT_CONFLICT"], ["Wh", 25, "ENERGY_UNIT_CONFLICT"]
    ] as const)("diagnoses %s and %s", (unit, encoded, issue) => {
        expect(resolveEnergyUnit(unit, encoded)).toMatchObject({ issue });
        expect(stationEnergyJoules("1", unit, 0, encoded)).toBeNull();
    });

    test("subtracts beyond binary64 precision, applies scale once and respects CBOR bounds", () => {
        const base = "9".repeat(220);
        const first = sample(base + ".000000001");
        const last = sample(base + ".000000002");
        const meter: IMeasurement = { energyMeterId: "test", name: "ENERGY_TOTAL", obis: "1-0:1.8.0",
            scale: -1, unit: "WATT_HOUR", unitEncoded: 30, values: [first, last] };
        expect(stationDeltaEnergy(session, meter).joules?.toFixed()).toBe("0.00000036");
        expect(stationDeltaEnergy(session, { ...meter, scale: 2 }).joules?.toFixed()).toBe("0.00036");
        expect(stationDeltaEnergy(session, { ...meter, alreadyScaled: true }).joules?.toFixed()).toBe("0.0000036");
        expect(stationReadingEnergy(session, { ...meter, scale: 0.5 }, last).issue).toBe("ENERGY_INVALID_SCALE");
        expect(stationEnergyJoules("1", "J", MAX_DECIMAL_EXPONENT + 1)).toBeNull();
        expect(stationEnergyJoules("9".repeat(MAX_MANTISSA_DIGITS + 1), "J", 0)).toBeNull();
        expect(stationEnergyJoules("9".repeat(MAX_MANTISSA_DIGITS), "Wh", 0)).toBeNull();
        expect(stationEnergyJoules("1", "mJ", -MAX_DECIMAL_EXPONENT)).toBeNull();
        expect(stationEnergyJoules("NaN", "Wh", 0)).toBeNull();
        expect(stationDeltaEnergy(session, { ...meter, values: [first, sample("NaN"), last] }).issue)
            .toBe("ENERGY_INVALID_VALUE");
        expect(stationEnergyJoules("1", "Wh", 0)?.toFixed()).toBe("3600");
        expect(first.value.toFixed()).toBe(base + ".000000001");
    });

    test.each([[">", false], [">=", true], ["<", false], ["<=", true], ["=", true], ["==", true]] as const)(
        "compares the chargeIT register exactly at the %s limit", async (operator, matched) => {
            const report = await createVerificationReport([{ name: "chargeIT.chargy", data: Buffer.from(input) }], {
                validationRules: { chargingSession: { totalEnergy: { rule: [operator, "648.4", "Wh"], level: WarningLevel.low } } }
            });
            expect(report.sessions[0]?.dimensions.totalEnergyPlausibility).toBe(matched ? "implausible" : "plausible");
            expect(report.sessions[0]?.measurements[0]?.energyDelta).toBe("2334240 J");
            expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
        });

    // The signature holds, but it signs Wh. A reading shown with another unit is not the signed one.
    test("reports a unit that contradicts the signed DLMS code and does not call the reading valid", async () => {
        const data = Buffer.from(input.replaceAll("WATT_HOUR", "J"));
        const report = await createVerificationReport([{ name: "contradiction.chargy", data }]);
        expect(report.sessions[0]?.dimensions).toMatchObject({
            verifierStatus: SessionVerificationResult.InvalidSignature, signature: "not-evaluated",
            readings: { valid: 0, invalid: 0, notEvaluated: 2 }, totalEnergyPlausibility: "not-evaluated"
        });
        expect(report.sessions[0]?.measurements[0]?.readings[0]).toMatchObject({
            energy: null, errorCodes: ["Verification_UnitDescriptorMismatch", "ENERGY_UNIT_CONFLICT"]
        });
    });

    test("checks each signed chargeIT scale and the unit of the final sample separately", async () => {
        const read = async (json: string): ReturnType<typeof createVerificationReport> =>
            createVerificationReport([{ name: "test.chargy", data: Buffer.from(json) }]);
        // The apps display every reading with one scale, so mixed signed scales are no valid chargeIT data.
        const changedScale = await read(input.replace(/"scale": -1(?![\s\S]*"scale")/, '"scale": 0'));
        expect(changedScale.sessions).toEqual([]);
        expect(changedScale.importStatus).toBe(SessionVerificationResult.InvalidSessionFormat);
        const changedSymbol = await read(input.replace(/WATT_HOUR(?![\s\S]*WATT_HOUR)/, "kWh"));
        expect(changedSymbol.sessions[0]?.measurements[0]?.readings[0]?.energy).toBe("39701160 J");
        expect(changedSymbol.sessions[0]?.measurements[0]?.readings[1]?.errorCodes).toContain("ENERGY_UNIT_CONFLICT");
        expect(changedSymbol.sessions[0]?.measurements[0]?.energyDelta).toBeNull();
    });

    test("distinguishes a matching quantity without payload evidence from a unit conflict in an EV confirmation", () => {
        const value = sample("6484");
        const station: IMeasurement = { energyMeterId: "meter", obis: "1-0:1.8.0", name: "ENERGY_TOTAL",
            unit: "WATT_HOUR", unitEncoded: 30, scale: -1, values: [value] };
        const check = (unit: string): string[] => verifyEVConfirmations([{
            "@id": "confirmation", timestamp: value.timestamp, decision: "accepted",
            stationReadingRef: { energyMeterId: "meter", reading: "2334240 J", timestamp: value.timestamp,
                rawPayloadHash: "sha256:" + "0".repeat(64) }
        }], { ...session, measurements: [{ ...station, unit }] }, {})[0]?.findings.map(f => f.code) ?? [];
        expect(check("WATT_HOUR")).toContain("EV_CONFIRMATION_ORIGINAL_UNAVAILABLE");
        expect(check("J")).toContain("ENERGY_UNIT_CONFLICT");
    });

    test("reconciles independent import and export registers without netting their different prefixes", () => {
        const both: IChargingSession = {
            "@id": "both",
            measurements: [
                { energyMeterId: "meter", name: "ENERGY_TOTAL", obis: "1-0:1.8.0", unit: "WATT_HOUR",
                    unitEncoded: 30, scale: -1, values: [sample("110281"), sample("116765")] },
                { energyMeterId: "meter", name: "ENERGY_TOTAL", obis: "1-0:2.8.0", unit: "mJ",
                    unitEncoded: 25, scale: 3, values: [sample("0"), sample("3600000")] }
            ],
            evMeasurements: (["charge", "discharge"] as const).map(direction => ({
                energyMeterId: "ev", name: direction === "charge" ? "EV_ENERGY_CHARGED" : "EV_ENERGY_DISCHARGED",
                obis: direction === "charge" ? "1-0:1.8.0" : "1-0:2.8.0",
                measuringPoint: "inlet", independentOfEVSE: true, direction, values: []
            }))
        };
        const result = verifySessionEVData(both, {})?.reconciliationResult;
        expect(result?.charge?.stationEnergy).toBe("0.6484 kWh");
        expect(result?.discharge?.stationEnergy).toBe("1 kWh");
    });
});

describe("chargeIT per-reading descriptors", () => {
    const emhSession: IChargingSession = { "@id": "emh",
        "@context": "https://open.charging.cloud/contexts/SessionSignatureFormats/EMHCrypt01+json" };
    const meter: IMeasurement = { energyMeterId: "meter", name: "ENERGY_TOTAL", obis: "1-0:1.8.0",
        unit: "WATT_HOUR", unitEncoded: 30, scale: -1, values: [] };
    const reading = (emhUnit?: { unit: string; unitEncoded: number; scale: number }): IMeasurementValue =>
        ({ ...sample("6484"), ...(emhUnit === undefined ? {} : { emhUnit }) });

    test("uses the signed measurement scale, never a different one of the reading", () => {
        expect(stationReadingEnergy(emhSession, meter, reading()).joules?.toFixed()).toBe("2334240");
        expect(stationReadingEnergy(emhSession, meter, reading({ unit: "WATT_HOUR", unitEncoded: 30, scale: -1 }))
            .joules?.toFixed()).toBe("2334240");
        expect(stationReadingEnergy(emhSession, { ...meter, scale: 0 }, reading({ unit: "WATT_HOUR", unitEncoded: 30, scale: -1 })))
            .toMatchObject({ joules: null, issue: "ENERGY_UNIT_CONFLICT" });
        expect(stationReadingEnergy(emhSession, meter, reading({ unit: "WATT_HOUR", unitEncoded: 22, scale: -1 })))
            .toMatchObject({ joules: null, issue: "ENERGY_UNIT_CONFLICT" });
    });
});
