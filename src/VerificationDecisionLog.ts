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

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { Decimal } from "decimal.js";
import { canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { SessionVerificationResult } from "./interfaces/chargyInterfaces";
import { assessImportLimit } from "./EnergyQuantities";
import {
    parseVerificationReport, serializeVerificationReport, verificationReportContextV6, verificationReportContextV7,
    type IVerificationReport
} from "./VerificationReportSchema";

export const verificationDecisionLogContext = "https://open.charging.cloud/contexts/evqi/verificationDecisionLog/v1";
export const verificationDecisionLogContextV2 = "https://open.charging.cloud/contexts/evqi/verificationDecisionLog/v2";

export const verificationDecisionLogContextV3 = "https://open.charging.cloud/contexts/evqi/verificationDecisionLog/v3";

const implementations = {
    "Billing.Evidence": "CTRSource.ts",
    "Software.Components": "VerificationProvenance.ts",
    "Trust.Configuration": "VerificationProvenance.ts",
    "Record.Import": "chargy.ts",
    "Record.RejectedInputs": "chargy.ts",
    "Session.Format": "SessionVerification.ts",
    "Session.Signature": "SessionVerification.ts",
    "Session.PublicKey": "SessionVerification.ts",
    "Session.Completeness": "SessionVerification.ts",
    "Session.TimestampOrder": "SessionVerification.ts",
    "Session.Status": "chargy.ts",
    "Session.Finding": "VerificationReport.ts",
    "Reading.Finding": "VerificationReport.ts",
    "EV.Finding": "VerificationReport.ts",
    "Reading.Verification": "VerificationReport.ts",
    "Energy.ImportLimit": "EnergyQuantities.ts",
    "Metrology.EnergyBalance": "MeasurementUncertainty.ts",
    "Energy.TotalPlausibility": "chargy.ts",
    "MeterKey.InclusionProof": "EmbeddedEvidence.ts",
    "MeterKey.Publication": "WWCPPOIEvidence.ts",
    "OCMF.MeterKey.HistoricalBinding": "MeterKeyTrust.ts",
    "OCMF.MeterKey.CurrentBinding": "MeterKeyTrust.ts",
    "MeterKey.Trust": "chargy.ts",
    "EV.Verification": "SessionVerification.ts",
    "EV.Reconciliation.Charge": "EVReconciliation.ts",
    "EV.Reconciliation.Discharge": "EVReconciliation.ts",
    "DCC.Certificate": "DCCVerification.ts"
} as const;

export interface IVerificationDecision {
    readonly ruleId: keyof typeof implementations;
    readonly ruleVersion: 1;
    readonly implementation: string;
    /** Original dimension vocabulary. No combined pass/fail score. */
    readonly result: string;
    readonly reason: string;
    /** JSON Pointers relative to the report identified by reportSha256. */
    readonly evidence: readonly string[];
    readonly operands?: { readonly delta: string; readonly operator: string | null; readonly threshold: string | null };
    readonly guardBand?: {
        readonly direction: "charge" | "discharge";
        readonly tolerance: string;
        readonly residual: string | null;
        readonly varianceJoulesSquared: string | null;
        readonly coverageFactor: string;
        readonly expandedUncertainty: string | null;
    };
}

export interface IVerificationDecisionLog {
    readonly "@context": typeof verificationDecisionLogContext | typeof verificationDecisionLogContextV2 | typeof verificationDecisionLogContextV3;
    readonly reportSha256: string;
    readonly policySha256: string;
    readonly decisions: readonly IVerificationDecision[];
}

function code(status: string): string {
    return status.replace(/([a-z])([A-Z])/g, "$1_$2").replaceAll("-", "_").toUpperCase();
}

/** Derive an auditable index of reported decisions. This does not authenticate a supplied report. */
export function createVerificationDecisionLog(input: IVerificationReport): IVerificationDecisionLog {
    const json = serializeVerificationReport(input);
    const report = parseVerificationReport(json);
    const decisions: IVerificationDecision[] = [];
    function add(ruleId: IVerificationDecision["ruleId"], result: string, evidence: string[],
                 reason = code(result), operands?: IVerificationDecision["operands"], guardBand?: IVerificationDecision["guardBand"]): void {
        decisions.push(Object.freeze({
            ruleId, ruleVersion: 1 as const, implementation: implementations[ruleId], result, reason,
            evidence: Object.freeze(evidence), ...(operands === undefined ? {} : { operands: Object.freeze(operands) }),
            ...(guardBand === undefined ? {} : { guardBand: Object.freeze(guardBand) })
        }));
    }
    add("Record.Import", report.importStatus, ["/importStatus", "/inputs", "/recordWarningCount", "/recordErrorCount"]);
    add("Record.RejectedInputs", String(report.invalidDataSetCount), ["/invalidDataSetCount", "/inputs"],
        report.invalidDataSetCount === 0 ? "NO_REJECTIONS_REPORTED" : "REJECTED_INPUTS");
    const audit = report["@context"] === verificationReportContextV7;
    const isV6 = audit || report["@context"] === verificationReportContextV6;
    if (audit) {
        add("Software.Components", "reported", ["/software/components"], "BUILD_INPUTS_RECORDED");
        add("Trust.Configuration", "reported", ["/policy/trust", "/policySha256"], "LOCAL_POLICY_RECORDED");
    }
    report.sessions.forEach((session, i) => {
        const s = "/sessions/" + String(i);
        session.costEvidence?.forEach((item, index) => {
            add("Billing.Evidence", item.verification, [s + "/costEvidence/" + String(index), "/inputs"],
                item.meterSignature === "not-covered" ? "OUTSIDE_METER_SIGNATURE" : "BILLING_NOT_EVALUATED");
        });
        const d = s + "/dimensions";
        const dim = session.dimensions;
        if (isV6 && session.dccVerification !== undefined) {
            session.dccVerification.meters.forEach((meter, j) => {
                const m = s + "/dccVerification/meters/" + String(j);
                add("DCC.Certificate", meter.status,
                    [m + "/binding", m + "/schema", m + "/signature", m + "/signer", "/policy/dccTrustSha256"],
                    code(meter.status));
            });
        }
        for (const direction of ["charge", "discharge"] as const) {
            const dccBalance = session.dccVerification?.balances[direction] ?? null;
            const balance = session.energyBalances?.[direction] ?? null;
            const rule = report.policy.energyBalance;
            if (dccBalance && rule) {
                const { decision, reason, residual, expandedUncertainty, varianceJoulesSquared } = dccBalance.budget;
                add("Metrology.EnergyBalance", decision,
                    [s + "/dccVerification/balances/" + direction, "/policy/energyBalance", "/policy/dccTrustSha256", d + "/evReconciliation/" + direction],
                    reason, undefined, { direction, residual, varianceJoulesSquared, expandedUncertainty,
                        coverageFactor: rule.coverageFactor, tolerance: rule.tolerance });
            } else if (balance && rule) {
                const { decision, reason, residual, expandedUncertainty, varianceJoulesSquared } = balance.budget;
                add("Metrology.EnergyBalance", decision,
                    [s + "/energyBalances/" + direction, "/policy/energyBalance", d + "/evReconciliation/" + direction],
                    reason, undefined, { direction, residual, varianceJoulesSquared, expandedUncertainty,
                        coverageFactor: rule.coverageFactor, tolerance: rule.tolerance });
            }
        }
        session.errorCodes.forEach((finding, j) => {
            add("Session.Finding", "reported", [s + "/errorCodes/" + String(j), s + "/status"], finding || "UNSPECIFIED");
        });
        add("Session.Format", dim.format, [d + "/format", s + "/context", d + "/verifierStatus"]);
        add("Session.Signature", dim.signature, [d + "/signature", d + "/signatureScope", d + "/readings", d + "/verifierStatus"]);
        add("Session.PublicKey", dim.publicKey, [d + "/publicKey", s + "/errorCodes", d + "/verifierStatus"]);
        add("Session.Completeness", dim.completeness, [d + "/completeness", s + "/measurements"]);
        add("Session.TimestampOrder", dim.timestampOrder, [d + "/timestampOrder", s + "/measurements"]);

        const checks = dim.proofChecks;
        checks?.forEach((check, j) => {
            const path = d + "/proofChecks/" + String(j);
            add("MeterKey.InclusionProof", check.status, [path, "/policy/meterKeyTrustSha256"], check.reason ?? code(check.status));
            check.publications.forEach((publication, k) => {
                add("MeterKey.Publication", publication.publication, [path + "/publications/" + String(k), path + "/commitIds"]);
            });
        });
        const keys = dim.keyEvidence;
        keys?.documents.forEach((document, j) => {
            const path = d + "/keyEvidence/documents/" + String(j);
            add(keys.association === "historical-attestation" ? "OCMF.MeterKey.HistoricalBinding" : "OCMF.MeterKey.CurrentBinding",
                document.status, [path, d + "/keyEvidence/minimumOperators", d + "/keyEvidence/evaluatedAt", "/policy/meterKeyTrustSha256"]);
        });
        add("MeterKey.Trust", dim.keyTrust, [d + "/keyTrust", ...(keys ? [d + "/keyEvidence"] : []),
            ...(checks ? [d + "/proofChecks"] : [])]);

        const rule = report.policy.totalEnergy;
        const eligible = dim.verifierStatus === SessionVerificationResult.ValidSignature;
        let stopped = false;
        let imports = 0;
        session.measurements.forEach((measurement, j) => {
            const m = s + "/measurements/" + String(j);
            measurement.readings.forEach((reading, k) => {
                const r = m + "/readings/" + String(k);
                add("Reading.Verification", reading.status ?? "not-evaluated", [r, m + "/meterId", d + "/signatureScope"]);
                reading.errorCodes.forEach((finding, l) => {
                    add("Reading.Finding", "reported", [r + "/errorCodes/" + String(l), r], finding || "UNSPECIFIED");
                });
            });
            if (measurement.direction !== "charge") return;
            imports++;
            const evidence = [m + "/direction", m + "/energyDelta", m + "/readings", "/policy/totalEnergy", d + "/verifierStatus"];
            if (!eligible || stopped || measurement.energyDelta === null) {
                add("Energy.ImportLimit", "not-evaluated", evidence, !eligible ? "VERIFIER_NOT_VALID" :
                    stopped ? "PRIOR_IMPORT_IMPLAUSIBLE" : "ENERGY_DELTA_UNAVAILABLE");
                return;
            }
            const delta = new Decimal(measurement.energyDelta.slice(0, -2));
            const checked = assessImportLimit(delta, rule ? [rule.operator, rule.threshold, rule.unit] : undefined);
            stopped = checked.result === "implausible";
            add("Energy.ImportLimit", checked.result, evidence, checked.reason, {
                delta: measurement.energyDelta, operator: rule?.operator ?? null,
                threshold: checked.threshold === null ? null : checked.threshold.toFixed() + " J"
            });
        });
        add("Energy.TotalPlausibility", dim.totalEnergyPlausibility,
            [d + "/totalEnergyPlausibility", d + "/verifierStatus", "/policy/totalEnergy", s + "/measurements", s + "/errorCodes"],
            !eligible ? "VERIFIER_NOT_VALID" : imports === 0 ? "NO_IMPORT_REGISTER" : code(dim.totalEnergyPlausibility));
        add("EV.Verification", dim.ev, [d + "/ev", s + "/evFindingCodes", "/policy/evPublicKeysSha256"]);
        session.evFindingCodes.forEach((finding, j) => {
            add("EV.Finding", "reported", [s + "/evFindingCodes/" + String(j), d + "/ev"], finding || "UNSPECIFIED");
        });
        add("EV.Reconciliation.Charge", dim.evReconciliation.charge, [d + "/evReconciliation/charge", s + "/evFindingCodes"]);
        add("EV.Reconciliation.Discharge", dim.evReconciliation.discharge, [d + "/evReconciliation/discharge", s + "/evFindingCodes"]);
        add("Session.Status", session.status, [s + "/status", d + "/verifierStatus", d + "/totalEnergyPlausibility", s + "/errorCodes"],
            session.status === dim.verifierStatus ? "VERIFIER_STATUS" :
                dim.totalEnergyPlausibility === "implausible" && session.status === SessionVerificationResult.InplausibleMeasurement
                    ? "PLAUSIBILITY_OVERRIDE" : "STATUS_DIFFERS");
    });
    return Object.freeze({
        "@context": audit ? verificationDecisionLogContextV3 : isV6 ? verificationDecisionLogContextV2 : verificationDecisionLogContext,
        reportSha256: bytesToHex(sha256(new TextEncoder().encode(json))),
        policySha256: report.policySha256, decisions: Object.freeze(decisions)
    });
}

export function serializeVerificationDecisionLog(log: IVerificationDecisionLog): string {
    return canonicalJSONStringify(log);
}

/** Exact canonical comparison rejects duplicate fields, missing entries, reordered decisions and stale reports. */
export function verifyVerificationDecisionLog(json: string, report: IVerificationReport): boolean {
    return json === serializeVerificationDecisionLog(createVerificationDecisionLog(report));
}
