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

import { receiptScope } from "./ReplayFacts";
import { asJSONObject, type JSONObject } from './interfaces/chargyLib';
import { sourceDocument } from './CTRSource';
import type { IChargingSession } from './interfaces/IChargeTransparencyRecord';
import type { IClockComparisonSeries, IEVMeasurement, IEVFinding } from './interfaces/IChargeTransparencyRecordEV';
import {
    collectDocumentPublicKeys, computeCanonicalObjectHash, documentKeyFingerprint, matchesDocumentKey,
    documentKeyIdGeneration, verifyDocumentSignature, type IDocumentPublicKey, type IDocumentSignaturesResult
} from './DocumentSignatures';

type Receipt = "measurement" | "clockComparison" | "confirmation" | "scheduledReading" | "controlPilot";
type Party = "electricVehicle" | "chargingStation" | "unknown";

export interface IEVSignatureContext {
    version: 1;
    receipt: Receipt;
    sessionId: string;
    electricVehicleId?: string;
    chargingStationId?: string;
    seriesHash?: string;
}

export type EVSessionIdentity = Pick<IChargingSession, "@id" | "electricVehicleId" | "chargingStationId">;

/** Place the result on the receipt before signing its JCS representation. */
export function createEVSignatureContext(receipt: Receipt, session: EVSessionIdentity,
                                         series?: IEVMeasurement | IClockComparisonSeries): IEVSignatureContext {
    return {
        version: 1, receipt, sessionId: session["@id"],
        ...(session.electricVehicleId !== undefined ? { electricVehicleId: session.electricVehicleId } : {}),
        ...(session.chargingStationId !== undefined ? { chargingStationId: session.chargingStationId } : {}),
        ...(series ? { seriesHash: computeCanonicalObjectHash(series as unknown as JSONObject,
            ["values", "verificationResult", "evVerificationResult"]) } : {})
    };
}

export interface IEVSignatureAssessment {
    index: number;
    coveredProperties: string[];
    contextBound: boolean;
    issuerBound: boolean;
    authorization: "authorized" | "unproven" | "rejected";
    findings: IEVFinding[];
}

export interface IEVSignaturesResult extends IDocumentSignaturesResult {
    assessments: IEVSignatureAssessment[];
}

const usages: Record<Receipt, string> = {
    measurement: "signEVMeasurements", clockComparison: "signClockComparisons", confirmation: "signEVConfirmations",
    scheduledReading: "scheduleReadings", controlPilot: "signCPEvents"
};

const required: Record<Receipt, readonly string[]> = {
    measurement: ["timestamp", "value"],
    clockComparison: ["timestamp", "offset", "phase"],
    confirmation: ["@id", "timestamp", "decision", "stationReadingRef"],
    scheduledReading: ["@id", "issuedAt", "issuerRole", "targetRole", "reason", "targetTimestamp", "clockReference", "maxTimeDeviation"],
    controlPilot: ["timestamp", "code", "data"]
};

const vehicleRoles = new Set(["iso15118-20-vehicle", "iso15118-2-contract", "iso15118-20-contract",
                             "oem-measurement", "ephemeral-delegated"]);

interface EVReceiptPolicy {
    receipt: Receipt;
    issuer: Party;
    context: IEVSignatureContext | undefined;
    meterId?: string | undefined;
    meterKeyIds?: readonly string[] | undefined;
    referencesValid?: boolean;
}

function partyLocations(document: JSONObject, party: Party, id: string | undefined): string[] {
    if (id === undefined || party === "unknown") return [];
    const paths: string[] = [];
    if (asJSONObject(document[party])?.["@id"] === id) paths.push(party);
    const collection = party === "electricVehicle" ? "electricVehicles" : "chargingStations";
    const entities = document[collection];
    if (Array.isArray(entities)) {
        entities.forEach((entity: unknown, index: number) => {
            if (asJSONObject(entity)?.["@id"] === id) paths.push(collection + "[" + String(index) + "]");
        });
    }
    return paths;
}

/** Applies CTR-EV authorization only. The underlying signature status always reports the mathematics. */
export function verifyEVSignatures(object: JSONObject, document: JSONObject,
                                   property: "signatures" | "stationCountersignatures",
                                   pins: readonly IDocumentPublicKey[] | undefined,
                                   policy: EVReceiptPolicy,
                                   primary?: IEVSignaturesResult): IEVSignaturesResult {
    const entries = object[property];
    if (!Array.isArray(entries) || entries.length === 0)
        return { status: "unsigned", validCount: 0, signatures: [], assessments: [] };

    const counter = property === "stationCountersignatures";
    const party = counter ? "chargingStation" : policy.issuer;
    const usage = counter ? "countersignEV" : usages[policy.receipt];
    const expectedSubject = party === "chargingStation" ? policy.context?.chargingStationId : policy.context?.electricVehicleId;
    const allowed = new Set([property, "result", "verificationResult"]);
    if (!counter) allowed.add("stationCountersignatures");
    if (policy.receipt === "scheduledReading") {
        allowed.add("acknowledgement");
        allowed.add("fulfillment");
    }

    const assessments: IEVSignatureAssessment[] = [];
    const signatures = entries.map((entry: unknown, index: number) => {
        const signature = asJSONObject(entry);
        const source = sourceDocument(document, signature ?? object);
        const embedded = collectDocumentPublicKeys(source);
        const generation = documentKeyIdGeneration(source);
        const issuerLocations = partyLocations(source, party, expectedSubject);
        const id = signature?.["keyId"];
        const pinned = pins?.filter(k => k.id === undefined ? matchesDocumentKey(k, id, generation) : k.id === id) ?? [];
        const listed = embedded.filter(k => matchesDocumentKey(k, id, generation));
        const keys = pins === undefined ? listed : pinned;
        const math = verifyDocumentSignature(object, entry, index, keys, generation, property);
        const excluded = math.excludedProperties ?? [];
        const coveredProperties = Object.keys(object).filter(k => !excluded.includes(k));
        const findings: IEVFinding[] = [];
        const report = (code: string, severity: "warning" | "error", details: string): void => {
            findings.push({ code, severity, details });
        };

        if (excluded.some(k => !allowed.has(k)) ||
            required[policy.receipt].some(k => object[k] == null) ||
            (counter && (!Array.isArray(object["signatures"]) || !object["signatures"].length)))
            report("EV_SIGNATURE_INCOMPLETE_COVERAGE", "error", "The receipt lacks required signed evidence or excludes a payload field.");

        if (counter && primary?.status !== "allValid")
            report("EV_COUNTERSIGNATURE_PRIMARY_INVALID", "error", "The underlying EV signatures could not be verified.");
        else if (counter && primary?.assessments.some(a => a.authorization !== "authorized") === true)
            report("EV_COUNTERSIGNATURE_PRIMARY_UNAUTHORIZED", "warning", "EV signing authority for the countersigned receipt is unproven.");

        const scope = asJSONObject(object["signatureContext"]);
        const contextBound = math.status === "validSignature" &&
            typeof policy.context?.sessionId === "string" && policy.context.sessionId.length > 0 &&
            !!scope && coveredProperties.includes("signatureContext") &&
            computeCanonicalObjectHash(scope, []) === computeCanonicalObjectHash({ ...policy.context }, []);
        if (!contextBound)
            report("EV_SIGNATURE_CONTEXT_UNBOUND", Object.hasOwn(object, "signatureContext") && policy.context ? "error" : "warning",
                   "The signed receipt context is absent, unavailable or inconsistent with the session or series.");

        if (policy.referencesValid === false)
            report("EV_SIGNATURE_REFERENCE_CONFLICT", "error", "The receipt's entity references do not resolve uniquely in this session.");
        if (issuerLocations.length > 1)
            report("EV_SIGNATURE_AMBIGUOUS_ISSUER", "error", "Duplicate issuer at " + issuerLocations.join(", "));

        const candidates = [...pinned, ...listed];
        const fingerprints = new Set(candidates.map(k => documentKeyFingerprint(k)));
        const subjects = new Set(candidates.flatMap(k => k.subject !== undefined ? [k.subject] : []));
        const roles = new Set(candidates.flatMap(k => k.certificateRole !== undefined ? [k.certificateRole] : []));
        const ambiguous = math.status === "ambiguousPublicKey" || pinned.length > 1 ||
            fingerprints.size > 1 || subjects.size > 1 || roles.size > 1;
        if (ambiguous)
            report("EV_SIGNATURE_AMBIGUOUS_KEY", "error", "Conflicting key claims: " +
                [...pinned.map(k => "caller[" + String(pins?.indexOf(k)) + "]"), ...listed.map(k => k.source)].join(", "));

        const key = pinned[0];
        const issuerBound = math.status === "validSignature" && !ambiguous && issuerLocations.length <= 1 &&
            expectedSubject !== undefined && expectedSubject.length > 0 && key?.subject === expectedSubject;
        if (!issuerBound)
            report("EV_SIGNATURE_ISSUER_UNBOUND", key?.subject !== undefined && expectedSubject !== undefined && key.subject !== expectedSubject ? "error" : "warning",
                   "No unique trusted key binds this signature to the expected issuer.");

        if (key) {
            const roleOK = party === "chargingStation" ? key.certificateRole === "station" :
                party === "electricVehicle" && vehicleRoles.has(key.certificateRole ?? "");
            const signerRole = signature?.["signerRole"];
            const roleClaimOK = signerRole === undefined || signerRole === party || (party === "electricVehicle" && signerRole === "vehicle");
            const algorithm = math.algorithm?.replace(/-SHA(256|384|512)$/, "");
            if (!roleOK || !key.keyUsage.includes(usage) || !roleClaimOK || algorithm !== key.algorithm ||
                (signature?.["certificateRole"] !== undefined && signature["certificateRole"] !== key.certificateRole) ||
                (!counter && policy.meterId !== undefined && key.energyMeterIds !== undefined && !key.energyMeterIds.includes(policy.meterId)) ||
                (!counter && policy.meterKeyIds !== undefined && !policy.meterKeyIds.includes(math.keyId ?? "")))
                report("EV_SIGNATURE_KEY_NOT_AUTHORIZED", "error", "The trusted key does not permit this algorithm, role, meter or receipt usage.");
        }

        const authorization = math.status !== "validSignature" || findings.some(f => f.severity === "error")
            ? "rejected" : findings.length ? "unproven" : "authorized";
        assessments.push({ index, coveredProperties, contextBound, issuerBound, authorization, findings });
        receiptScope.set(math, { profile: policy.receipt, subject: expectedSubject ?? null,
            role: counter ? "stationCountersignature" : party,
            timestamp: object[policy.receipt === "scheduledReading" ? "issuedAt" : "timestamp"] });
        return math;
    });
    const validCount = signatures.filter(s => s.status === "validSignature").length;
    return { signatures, validCount, assessments,
        status: validCount === signatures.length ? "allValid" : validCount ? "someValid" : "noneValid" };
}

export function recordEVSignatureFindings(findings: IEVFinding[], ...results: (IEVSignaturesResult | undefined)[]): void {
    for (const result of results)
        for (const assessment of result?.assessments ?? [])
            findings.push(...assessment.findings);
}
