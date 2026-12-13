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
import { describe, expect, test } from "vitest";
import Ajv from "ajv";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import schema from "../schemas/verification-report-v4.schema.json";
import logSchema from "../schemas/verification-decision-log-v1.schema.json";
import bindings from "./fixtures/VerificationReport/historical.key-policy.json";
import local from "./fixtures/VerificationReport/poi-trust.json";
import {
    calculateEnergyBalance, createVerificationReport, createVerificationDecisionLog,
    createVerificationEvidencePackage, decodeVerificationEvidencePackage, reproduceEvidencePackage,
    parseVerificationReport, serializeVerificationReport, type IEnergyBalancePolicy, type IEnergyBalanceTerm,
    verificationReportSchemaV4, evidencePolicySha256, createWWCPPOIEvidenceVerifier, type IMeterKeyTrustPolicy,
    type IVerificationReport
} from "@open-charging-cloud/chargy-core";

const policy: IEnergyBalancePolicy = {
    tolerance: "120 Wh", coverageFactor: "2", unlistedCorrelations: "independent"
};
const terms: IEnergyBalanceTerm[] = [
    { id: "begin", sign: "-", energy: "1000 Wh", uncertainty: "10 Wh" },
    { id: "end", sign: "+", energy: "1100 Wh", uncertainty: "10 Wh" }
];
const correlate = (rho: string): IEnergyBalancePolicy => ({ ...policy, correlations: [{ a: "begin", b: "end", rho }] });

describe("Energy uncertainty budget", () => {
    test.each([["1", "0 J"], ["0.5", "36000 J"], ["-1", "72000 J"]])("propagates rho %s", (rho, expected) => {
        expect(calculateEnergyBalance(terms, correlate(rho))).toMatchObject({
            residual: "360000 J", combinedStandardUncertainty: expected
        });
    });

    test("distinguishes a shared gain error from a cancelling offset", () => {
        const gain = terms.map(term => ({ ...term, uncertainty: "2 %", coverageFactor: "2" }));
        expect(calculateEnergyBalance(gain, correlate("1")).combinedStandardUncertainty).toBe("3600 J");
    });

    test("applies the guard band before rounding, including both boundaries", () => {
        for (const [tolerance, decision] of [
            ["120 Wh", "conforming"], ["119.9999999999999999999999999999999999999 Wh", "indeterminate"],
            ["80 Wh", "indeterminate"], ["79.9999999999999999999999999999999999999 Wh", "nonConforming"]
        ] as const)
            expect(calculateEnergyBalance(terms, { ...correlate("0.5"), tolerance }).decision).toBe(decision);
        expect(calculateEnergyBalance(terms, policy).decision).toBe("indeterminate");
    });

    test("adds independent rectangular quantization variance only once", () => {
        const quantization = terms.map(t => ({ id: t.id, step: "1 Wh", included: false }));
        expect(calculateEnergyBalance(terms, { ...correlate("1"), quantization }).varianceJoulesSquared).toBe("2160000");
        expect(calculateEnergyBalance(terms, { ...correlate("1"), quantization:
            quantization.map(q => ({ ...q, included: true })) }).varianceJoulesSquared).toBe("0");
    });

    test("rejects incomplete or inconsistent assumptions, including non-PSD correlation matrices", () => {
        expect(calculateEnergyBalance(terms, { ...policy, unlistedCorrelations: "unknown" }).reason).toBe("CORRELATION_UNKNOWN");
        expect(calculateEnergyBalance(terms.map(t => ({ ...t, uncertainty: null })), policy).decision).toBe("notEvaluated");
        expect(calculateEnergyBalance(terms, correlate("1.1")).decision).toBe("notEvaluated");
        expect(calculateEnergyBalance(terms, { ...policy, coverageFactor: "0" }).decision).toBe("notEvaluated");
        const extra: IEnergyBalanceTerm = { id: "aux", energy: "0 J", uncertainty: "1 J", sign: "-" };
        expect(calculateEnergyBalance([...terms, extra], { ...policy, correlations: [
            { a: "begin", b: "end", rho: "1" }, { a: "end", b: "aux", rho: "1" }
        ] }).reason).toBe("INVALID_CORRELATION_MATRIX");
        expect(calculateEnergyBalance([...terms, extra], { ...policy, correlations: [
            { a: "begin", b: "end", rho: "0.9" }, { a: "end", b: "aux", rho: "0.9" }
        ] }).reason).toBe("INVALID_CORRELATION_MATRIX");
        expect(calculateEnergyBalance(terms, { ...policy, correlations: [
            { a: "begin", b: "end", rho: "0" }, { a: "end", b: "begin", rho: "0" }
        ] }).reason).toBe("INVALID_CORRELATION");
        expect(calculateEnergyBalance(terms, { ...policy, quantization: [{ id: "aux", step: "1 J", included: false }] })
            .reason).toBe("INVALID_QUANTIZATION");
        expect(calculateEnergyBalance(terms, { ...policy, tolerance: "-1 J" }).decision).toBe("notEvaluated");
        expect(calculateEnergyBalance([], policy).reason).toBe("BALANCE_UNAVAILABLE");
        expect(calculateEnergyBalance([...terms, ...terms], policy).reason).toBe("INVALID_TERM");
        expect(calculateEnergyBalance(Array.from({ length: 10 }).flatMap(() => terms), policy).reason).toBe("BUDGET_LIMIT_EXCEEDED");
        for (const uncertainty of ["-1 Wh", "-1 %", "NaN", "1 W"]) {
            expect(calculateEnergyBalance(terms.map(t => ({ ...t, uncertainty })), policy).reason).toBe("UNCERTAINTY_UNAVAILABLE");
        }
    });

    test("keeps a non-terminating variance exact at a guard-band boundary", () => {
        const one: IEnergyBalanceTerm = { id: "x", energy: "1 J", sign: "-", uncertainty: "1 J", coverageFactor: "3" };
        expect(calculateEnergyBalance([one], { ...policy, coverageFactor: "3", tolerance: "2 J" }))
            .toMatchObject({ residual: "-1 J", varianceJoulesSquared: "1/9", decision: "conforming" });
        expect(calculateEnergyBalance([{ ...one, energy: "1 W" }], policy).reason).toBe("INVALID_ENERGY");
    });
});

const name = "full-session-ctr-ev.json";
const data = readFileSync(new URL("./fixtures/CTR-EV/" + name, import.meta.url));
const options = { validationRules: { chargingSession: { energyBalance: { ...policy, alignmentUncertainty: "1 Wh" } } } };

test("v4 binds the EV budget to reports, decision logs and VEP replay without changing v1", async () => {
    const original = await createVerificationReport([{ name, data }]);
    expect(original["@context"]).toMatch(/v1$/);
    const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(5), { algorithm: CoseAlgorithms.ES384 });
    const bytes = await createVerificationEvidencePackage([{ name, data }], {
        verification: options, signing: { manifestKey: key, reportKey: key }
    });
    const trust = { trustedManifestSigner: key.publicKey(), trustedReportSigner: key.publicKey() };
    const { report } = decodeVerificationEvidencePackage(bytes, trust);
    expect(report["@context"]).toMatch(/v4$/);
    expect(verificationReportSchemaV4).toEqual(schema);
    expect(new Ajv().validate(schema, report)).toBe(true);
    const session = report.sessions[0];
    expect(session?.dimensions).toEqual(original.sessions[0]?.dimensions);
    const charge = session?.energyBalances?.charge;
    // The fixture measures at the inlet: its cable loss estimate is unsigned, so no budget exists.
    expect(charge?.budget).toMatchObject({ terms: [], residual: null, decision: "notEvaluated", reason: "BALANCE_UNAVAILABLE" });
    expect(charge?.calibration).toMatchObject({ declared: true, verification: "notEvaluated" });
    const log = createVerificationDecisionLog(report);
    expect(new Ajv().validate(logSchema, log)).toBe(true);
    expect(log.decisions.find(d => d.ruleId === "Metrology.EnergyBalance")).toMatchObject({
        result: "notEvaluated", reason: "BALANCE_UNAVAILABLE",
        guardBand: { tolerance: "120 Wh", residual: null, varianceJoulesSquared: null }
    });
    expect((await reproduceEvidencePackage(bytes, { trust, verification: options })).reproduced).toBe(true);
    expect((await reproduceEvidencePackage(bytes, { trust, approvedPolicySha256: evidencePolicySha256(options) })).reproduced).toBe(true);
    expect((await reproduceEvidencePackage(bytes, { trust })).reproduced).toBe(false);
    expect(() => parseVerificationReport(serializeVerificationReport(report).replace('"decision":"notEvaluated"', '"decision":"conforming"'))).toThrow();
});

/** The report with the charge budget a reference meter would yield for the same readings. */
function withReferenceBudget(report: IVerificationReport, extra: IEnergyBalanceTerm[] = []): string {
    const changed = structuredClone(report);
    const balances = changed.sessions[0]?.energyBalances;
    const charge = balances?.charge;
    const rule = changed.policy.energyBalance;
    if (!balances || !charge || !rule) throw new Error("Missing energy balance");
    const vehicle = (id: string, sign: "+" | "-", energy: string, source: string): IEnergyBalanceTerm =>
        ({ id, sign, energy, uncertainty: "360000 J", coverageFactor: "2", source });
    balances.charge = { ...charge, budget: calculateEnergyBalance([
        { id: "station.begin", sign: "-", energy: "3600000000 J", uncertainty: null, coverageFactor: "1", source: null },
        { id: "station.end", sign: "+", energy: "3690000000 J", uncertainty: null, coverageFactor: "1", source: null },
        vehicle("vehicle.begin", "+", "172800000000 J", "(48000.000 ±0.100) kWh, k=2"),
        vehicle("vehicle.end", "-", "172889640000 J", "(48024.900 ±0.100) kWh, k=2"),
        { id: "alignment", sign: "+", energy: "0 J", uncertainty: rule.alignmentUncertainty, coverageFactor: "1", source: null },
        ...extra
    ], rule) };
    return serializeVerificationReport(changed);
}

test("v4 accepts station and vehicle terms only, without uncertainty for the station", async () => {
    const report = await createVerificationReport([{ name, data }], options);
    const json = withReferenceBudget(report);
    expect(parseVerificationReport(json).sessions[0]?.energyBalances?.charge?.budget).toMatchObject({
        residual: "360000 J", decision: "notEvaluated", reason: "UNCERTAINTY_UNAVAILABLE"
    });
    expect(() => parseVerificationReport(json.replace('"source":null,"standardUncertainty":null,"uncertainty":null}',
        '"source":"0.050 kWh","standardUncertainty":null,"uncertainty":"0.050 kWh"}'))).toThrow("Invalid station uncertainty");
    // An unsigned loss estimate may not reappear as a budget term.
    expect(() => parseVerificationReport(withReferenceBudget(report, [{ id: "estimatedCableLoss", sign: "-",
        energy: "360000 J", uncertainty: "180000 J", coverageFactor: "2", source: "(0.100 ±0.050) kWh, k=2" }])))
        .toThrow("Invalid balance interval or register count");
    for (const [before, after] of [
        ['"id":"vehicle.begin"', '"id":"vehicle.end"'],
        ['"source":"(48000.000 ±0.100) kWh, k=2"', '"source":"(48000.000 ±0.100) kWh, k=3"'],
        ['"uncertainty":"1 Wh"', '"uncertainty":"0 Wh"']
    ] as const) {
        expect(json).toContain(before);
        expect(() => parseVerificationReport(json.replace(before, after))).toThrow();
    }
});

test("v4 refuses an implicit zero time contribution and keeps trust declarations separate", async () => {
    const report = await createVerificationReport([{ name, data }], {
        validationRules: { chargingSession: { energyBalance: policy } }
    });
    expect(parseVerificationReport(withReferenceBudget(report)).sessions[0]?.energyBalances?.charge?.budget).toMatchObject({
        decision: "notEvaluated", reason: "ALIGNMENT_UNCERTAINTY_UNAVAILABLE"
    });
    const changed = structuredClone(report);
    const balances = changed.sessions[0]?.energyBalances;
    if (!balances) throw new Error("Missing energy balances");
    balances.charge = null;
    expect(() => parseVerificationReport(JSON.stringify(changed))).toThrow(/balance/);
});

test("v4 supports both existing key provenance modes", async () => {
    const historical = readFileSync(new URL("./fixtures/POISession/historical-session.chargy", import.meta.url));
    for (const meterKeyTrust of [bindings as IMeterKeyTrustPolicy, {
        association: "historical-attestation" as const, evaluatedAt: Date.parse("2026-11-01T00:16:21Z"),
        verifiers: [createWWCPPOIEvidenceVerifier({ ...local, historical: { requirePublication: true } })]
    }]) {
        const report = await createVerificationReport([{ name: "test.chargy", data: historical }], { ...options, meterKeyTrust });
        expect(report["@context"]).toMatch(/v4$/);
        expect(new Ajv().validate(schema, report)).toBe(true);
        expect(report.sessions[0]?.dimensions.keyTrust).toBe("verified");
        expect(report.sessions[0]?.energyBalances).toEqual({ charge: null, discharge: null });
    }
});
