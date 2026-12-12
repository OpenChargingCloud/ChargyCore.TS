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
import { createHash } from "node:crypto";
import Ajv from "ajv";
import schema from "../schemas/verification-decision-log-v1.schema.json";
import { describe, expect, test } from "vitest";
import {
    createVerificationDecisionLog, serializeVerificationDecisionLog, verifyVerificationDecisionLog,
    createVerificationReport, serializeVerificationReport, parseVerificationReport, WarningLevel
} from "@open-charging-cloud/chargy-core";
import embedded from "./fixtures/VerificationReport/historical.embedded.report.json";

const name = "chargeIT-Testdata-02.chargy";
const data = readFileSync(new URL("./fixtures/chargeIT/" + name, import.meta.url));

describe("Decision log v1", () => {
    test("distinguishes a valid signature from a triggered energy rule and binds exact decimal operands", async () => {
        const report = await createVerificationReport([{ name, data }], {
            validationRules: { chargingSession: { totalEnergy: { rule: [">=", "648.4", "Wh"], level: WarningLevel.low } } }
        });
        const log = createVerificationDecisionLog(report);
        expect(new Ajv().validate(schema, log)).toBe(true);
        expect(log.reportSha256).toBe(createHash("sha256").update(serializeVerificationReport(report)).digest("hex"));
        expect(log.decisions).toContainEqual(expect.objectContaining({ ruleId: "Session.Signature", result: "valid" }));
        expect(log.decisions).toContainEqual(expect.objectContaining({
            ruleId: "Energy.ImportLimit", result: "implausible", reason: "ENERGY_RULE_MATCHED",
            operands: { delta: "2334240 J", operator: ">=", threshold: "2334240 J" }
        }));
        const json = serializeVerificationDecisionLog(log);
        expect(verifyVerificationDecisionLog(json, report)).toBe(true);
        expect(verifyVerificationDecisionLog(json.replace('"ruleVersion":1', '"ruleVersion":2'), report)).toBe(false);
        expect(verifyVerificationDecisionLog(json.replace('"ruleVersion":1', '"ruleVersion":1,"ruleVersion":1'), report)).toBe(false);
        expect(verifyVerificationDecisionLog(json.replace("2334240 J", "0 J"), report)).toBe(false);
        expect(verifyVerificationDecisionLog(json, await createVerificationReport([{ name, data }]))).toBe(false);
    });

    test("distinguishes an unavailable limit from a failed signature", async () => {
        const without = await createVerificationReport([{ name, data }], { validationRules: {} });
        expect(createVerificationDecisionLog(without).decisions).toContainEqual(expect.objectContaining({
            ruleId: "Energy.ImportLimit", result: "not-evaluated", reason: "ENERGY_RULE_UNAVAILABLE"
        }));
        const changed = Buffer.from(data.toString().replace("116765", "116766"));
        const invalid = await createVerificationReport([{ name, data: changed }]);
        expect(createVerificationDecisionLog(invalid).decisions).toContainEqual(expect.objectContaining({
            ruleId: "Energy.ImportLimit", result: "not-evaluated", reason: "VERIFIER_NOT_VALID"
        }));
    });

    test("links EV finding codes and keeps both energy directions separate", async () => {
        const ev = readFileSync(new URL("./fixtures/CTR-EV/full-session-ctr-ev.json", import.meta.url));
        const report = await createVerificationReport([{ name: "ev.json", data: ev }]);
        const log = createVerificationDecisionLog(report);
        const session = report.sessions[0];
        if (!session) throw new Error("Missing EV session");
        expect(log.decisions.filter(d => d.ruleId === "EV.Finding").map(d => d.reason)).toEqual(session.evFindingCodes);
        expect(log.decisions.find(d => d.ruleId === "EV.Reconciliation.Charge")?.result).toBe(session.dimensions.evReconciliation.charge);
        expect(log.decisions.find(d => d.ruleId === "EV.Reconciliation.Discharge")?.result).toBe(session.dimensions.evReconciliation.discharge);
    });

    test("indexes proof and per-document decisions without ambiguous session identifiers", () => {
        const report = parseVerificationReport(JSON.stringify(embedded));
        const log = createVerificationDecisionLog(report);
        expect(log.decisions.filter(d => d.ruleId === "OCMF.MeterKey.HistoricalBinding")).toHaveLength(2);
        expect(log.decisions).toContainEqual(expect.objectContaining({ ruleId: "MeterKey.InclusionProof", result: "verified" }));
        for (const decision of log.decisions) {
            for (const pointer of decision.evidence) {
                let item: unknown = report;
                for (const field of pointer.slice(1).split("/")) {
                    expect(Object.hasOwn(item as object, field), pointer).toBe(true);
                    item = (item as Record<string, unknown>)[field];
                }
            }
        }
        const json = serializeVerificationDecisionLog(log);
        expect(verifyVerificationDecisionLog(json.replace("HistoricalBinding", "Snapshot"), report)).toBe(false);
        expect(verifyVerificationDecisionLog("{}", report)).toBe(false);
    });
});
