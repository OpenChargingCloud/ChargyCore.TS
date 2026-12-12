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

import { bindSource } from './CTRSource';
import { computeCanonicalObjectHash, verifyDocumentSignatures, verifyDocumentSignaturesWithKeys, type IDocumentPublicKey } from './DocumentSignatures';
import type { JSONObject } from './interfaces/chargyLib';
import type {
    IChargeTransparencyRecord,
    IChargingSession
} from './interfaces/IChargeTransparencyRecord';
import type {
    EVVerificationStatus,
    IDualCTRMergeResult,
    IDualCTRSessionComparison,
    IEVFinding
} from './interfaces/IChargeTransparencyRecordEV';
import { CloneCTR } from './interfaces/IChargeTransparencyRecord';
import { verifySessionEVData } from './EVMeasurementVerification';
import { verifyEVConfirmations } from './EVConfirmationVerification';


import { worstStatus } from './EVReconciliation';

function findMatchingSessions(
    vehicleSession:  IChargingSession,
    stationSessions: readonly IChargingSession[]
): IChargingSession[] {

    // 1. Exact @id match
    const byId = stationSessions.filter(s => vehicleSession["@id"] !== "" && s["@id"] === vehicleSession["@id"]);
    if (byId.length)
        return byId;

    // 2. Fallback: matching EVSEId + overlapping begin/end interval
    if (vehicleSession.EVSEId === undefined)
        return [];

    const vBegin = vehicleSession.begin !== undefined ? Date.parse(vehicleSession.begin) : NaN;
    const vEnd   = vehicleSession.end   !== undefined ? Date.parse(vehicleSession.end)   : NaN;

    return stationSessions.filter(s => {
        if (s.EVSEId !== vehicleSession.EVSEId)
            return false;
        const sBegin = s.begin !== undefined ? Date.parse(s.begin) : NaN;
        const sEnd   = s.end   !== undefined ? Date.parse(s.end)   : NaN;
        return [vBegin, sBegin, vEnd, sEnd].every(Number.isFinite) &&
               sBegin <= sEnd && vBegin <= vEnd && sBegin <= vEnd && vBegin <= sEnd;
    });

}

/**
 * Reconciles an operator/invoice CTR (`stationCTR`) against a vehicle-exported
 * CTR (`vehicleCTR`):
 * - Detects `evConfirmations` present in the vehicle CTR that were omitted from
 *   the station CTR — specifically flagging omitted `rejected` confirmations as
 *   an error (`DUAL_CTR_OMITTED_REJECTION`)
 * - Detects discrepancies between station readings in `stationCTR` and the
 *   `stationReadingRef` values signed by the vehicle
 * - Produces a non-mutating merged CTR combining both evidence sets and runs
 *   `verifySessionEVData()` on each merged session
 */
export function reconcileDualCTRs(
    stationCTR: IChargeTransparencyRecord,
    vehicleCTR: IChargeTransparencyRecord,
    options: { publicKeys?: readonly IDocumentPublicKey[] | undefined } = {}
): IDualCTRMergeResult {

    function inspect(original: IChargeTransparencyRecord): NonNullable<IDualCTRMergeResult["originals"]>["vehicle"] {
        const document = options.publicKeys === undefined ? verifyDocumentSignatures(original) :
                         verifyDocumentSignaturesWithKeys(original, options.publicKeys);
        const copy = CloneCTR(original);
        const sessions = (copy.chargingSessions ?? []).map(session => ({
            sessionId: session["@id"], verification: verifySessionEVData(session, copy, options)
        }));
        return { document, sessions };
    }
    const originals = { station: inspect(stationCTR), vehicle: inspect(vehicleCTR) };
    const merged = CloneCTR(stationCTR);
    // The derived view has different canonical bytes from either signed original.
    delete merged["signatures"];
    for (const [index, session] of (merged.chargingSessions ?? []).entries())
        bindSource(merged, session, stationCTR, stationCTR.chargingSessions?.[index]);
    const fromVehicleDocument = <T extends object>(item: T): T =>
        bindSource(merged, structuredClone(item), vehicleCTR, item);
    if (JSON.stringify(stationCTR.keyIdGeneration) !== JSON.stringify(vehicleCTR.keyIdGeneration))
        delete merged.keyIdGeneration;
    const topFindings        = new Array<IEVFinding>();
    const sessionComparisons = new Array<IDualCTRSessionComparison>();

    // Merge electricVehicles & publicKeys from vehicleCTR without duplicates
    if (vehicleCTR.electricVehicles !== undefined) {
        merged.electricVehicles ??= [];
        for (const ev of vehicleCTR.electricVehicles) {
            if (!merged.electricVehicles.some(existing => existing["@id"] === ev["@id"]))
                merged.electricVehicles.push(JSON.parse(JSON.stringify(ev)) as typeof ev);
        }
    }

    if (vehicleCTR.publicKeys !== undefined) {
        merged.publicKeys ??= [];
        for (const pk of vehicleCTR.publicKeys) {
            const pkId = pk["@id"];
            if (pkId === undefined || !merged.publicKeys.some(existing => existing["@id"] === pkId))
                merged.publicKeys.push(JSON.parse(JSON.stringify(pk)) as typeof pk);
        }
    }

    merged.chargingSessions ??= [];
    function documentStatus(source: typeof originals.station): EVVerificationStatus {
        if (source.document.status === "unsigned") return "unsigned";
        if (source.document.status !== "allValid") return "invalid";
        if (source.document.signatures.some(s => s.excludedProperties?.includes("chargingSessions") === true))
            return "warning";
        return options.publicKeys === undefined ? "warning" : "valid";
    }
    const documentEvidence = worstStatus(documentStatus(originals.station), documentStatus(originals.vehicle));
    let overallStatus = documentEvidence;
    for (const source of Object.values(originals)) {
        for (const item of source.sessions) overallStatus = worstStatus(overallStatus, item.verification?.status ?? "unsigned");
    }
    const vehicles = vehicleCTR.chargingSessions ?? [];
    const candidates = vehicles.map(session => findMatchingSessions(session, merged.chargingSessions ?? []));
    const assigned = new Set<IChargingSession>();

    for (const [index, vehicleSession] of vehicles.entries()) {

        const sessionFindings            = new Array<IEVFinding>();
        const omittedConfirmationIds     = new Array<string>();
        const omittedRejectionIds        = new Array<string>();
        const conflictingStationReadings = new Array<string>();

        const matches = candidates[index] ?? [];
        const matchedStationSession = matches.length === 1 ? matches[0] : undefined;
        const ambiguous = matches.length > 1 || (matchedStationSession !== undefined && candidates.filter(list => list.includes(matchedStationSession)).length > 1);
        const inconsistent = matchedStationSession !== undefined && !ambiguous &&
            (["EVSEId", "chargingStationId", "electricVehicleId"] as const).some(field =>
                vehicleSession[field] !== undefined && matchedStationSession[field] !== undefined &&
                vehicleSession[field] !== matchedStationSession[field]);
        const vehicleStatus = originals.vehicle.sessions[index]?.verification?.status ?? "unsigned";
        if (!matchedStationSession || ambiguous || inconsistent) {
            const status = worstStatus(documentEvidence, vehicleStatus, inconsistent ? "invalid" : "warning");
            overallStatus = worstStatus(overallStatus, status);
            sessionFindings.push(inconsistent
                ? { code: "DUAL_CTR_SESSION_IDENTITY_CONFLICT", severity: "error", details: "Station, EVSE or vehicle identities disagree." }
                : { code: ambiguous ? "DUAL_CTR_SESSION_AMBIGUOUS" : "DUAL_CTR_SESSION_MISSING_IN_STATION_CTR",
                    severity: "warning", details: `Vehicle session '${vehicleSession["@id"]}' has no unique station counterpart.` });
            sessionComparisons.push({
                sessionId: vehicleSession["@id"],
                matchedInBoth: false, status,
                omittedConfirmationIds,
                omittedRejectionIds,
                conflictingStationReadings,
                findings: sessionFindings
            });
            continue;
        }

        assigned.add(matchedStationSession);
        const confirmationConflicts: NonNullable<IDualCTRSessionComparison["confirmationConflicts"]> = [];
        const stationIndex = merged.chargingSessions.indexOf(matchedStationSession);
        let status = worstStatus(documentEvidence, vehicleStatus,
                           originals.station.sessions[stationIndex]?.verification?.status ?? "unsigned");
        const stationOriginal = stationCTR.chargingSessions?.[stationIndex];
        const vehicleResults = originals.vehicle.sessions[index]?.verification?.evConfirmationResults;
        // Check for omitted confirmations (especially omitted rejections!)
        const stationConfirmIds = new Set(
            (matchedStationSession.evConfirmations ?? []).map(c => c["@id"])
        );

        for (const [receiptIndex, evConfirm] of (vehicleSession.evConfirmations ?? []).entries()) {
            if (!stationConfirmIds.has(evConfirm["@id"])) {
                omittedConfirmationIds.push(evConfirm["@id"]);
                if (evConfirm.decision === "rejected") {
                    omittedRejectionIds.push(evConfirm["@id"]);
                    const signed = vehicleResults?.[receiptIndex]?.signatureVerification;
                    const authorized = signed?.status === "allValid" && signed.assessments.some(a => a.authorization === "authorized");
                    sessionFindings.push({
                        code:     authorized ? "DUAL_CTR_OMITTED_REJECTION" : "DUAL_CTR_OMITTED_REJECTION_UNPROVEN",
                        severity: authorized ? "error" : "warning",
                        details:  `Vehicle CTR contains a 'rejected' confirmation ('${evConfirm["@id"]}', errorCode='${evConfirm.errorCode ?? ""}') that is absent from the station CTR.`
                    });
                } else {
                    if (overallStatus !== "invalid")
                        overallStatus = "warning";
                    sessionFindings.push({
                        code:     "DUAL_CTR_OMITTED_CONFIRMATION",
                        severity: "warning",
                        details:  `Vehicle confirmation '${evConfirm["@id"]}' (${evConfirm.decision}) is absent from the station CTR.`
                    });
                }
            }

            if (stationOriginal && (stationOriginal.measurements?.length ?? 0) > 0) {
                const reference = verifyEVConfirmations([evConfirm], stationOriginal, stationCTR, options)[0];
                if (reference?.stationReadingMatched === false) {
                    conflictingStationReadings.push(evConfirm.stationReadingRef.energyMeterId);
                    sessionFindings.push({ code: "DUAL_CTR_STATION_READING_CONFLICT", severity: "error",
                        details: `Station evidence contradicts confirmation '${evConfirm["@id"]}'.` });
                }
            }
        }

        // Merge EV evidence into the matched session (preserving station evidence untouched)
        if (matchedStationSession.electricVehicleId === undefined && vehicleSession.electricVehicleId !== undefined)
            matchedStationSession.electricVehicleId = vehicleSession.electricVehicleId;

        if (vehicleSession.clockComparisons !== undefined && vehicleSession.clockComparisons.length > 0) {
            matchedStationSession.clockComparisons ??= [];
            for (const series of vehicleSession.clockComparisons) {
                if (!matchedStationSession.clockComparisons.some(s => s["@id"] === series["@id"]))
                    matchedStationSession.clockComparisons.push(fromVehicleDocument(series));
            }
        }

        if (vehicleSession.evMeasurements !== undefined && vehicleSession.evMeasurements.length > 0) {
            matchedStationSession.evMeasurements ??= [];
            for (const series of vehicleSession.evMeasurements) {
                const exists = matchedStationSession.evMeasurements.some(
                    s => s.energyMeterId === series.energyMeterId && s.name === series.name
                );
                if (!exists)
                    matchedStationSession.evMeasurements.push(fromVehicleDocument(series));
            }
        }

        if (vehicleSession.evConfirmations !== undefined && vehicleSession.evConfirmations.length > 0) {
            matchedStationSession.evConfirmations ??= [];
            for (const id of new Set(vehicleSession.evConfirmations.map(c => c["@id"]))) {
                const fromVehicle = vehicleSession.evConfirmations.filter(c => c["@id"] === id);
                const fromStation = matchedStationSession.evConfirmations.filter(c => c["@id"] === id);
                const v = fromVehicle[0];
                const st = fromStation[0];
                if (!v) continue;
                const digest = (obj: object): string => computeCanonicalObjectHash(obj as JSONObject, ["stationCountersignatures", "verificationResult"]);
                if (fromVehicle.length > 1 || fromStation.length > 1 || (st && digest(v) !== digest(st))) {
                    confirmationConflicts.push({ confirmationId: id, station: structuredClone(fromStation), vehicle: structuredClone(fromVehicle) });
                    sessionFindings.push({ code: "DUAL_CTR_CONFIRMATION_CONFLICT", severity: "error", details: `Conflicting or duplicated confirmation '${id}'.` });
                } else if (!st) {
                    matchedStationSession.evConfirmations.push(fromVehicleDocument(v));
                } else if (v.stationCountersignatures !== undefined && v.stationCountersignatures.length > 0) {
                    st.stationCountersignatures ??= [];
                    for (const signature of v.stationCountersignatures) {
                        const hash = computeCanonicalObjectHash(signature as unknown as JSONObject, []);
                        if (!st.stationCountersignatures.some(other => computeCanonicalObjectHash(other as unknown as JSONObject, []) === hash))
                            st.stationCountersignatures.push(fromVehicleDocument(signature));
                    }
                }
            }
        }

        if (vehicleSession.scheduledReadingRequests !== undefined && vehicleSession.scheduledReadingRequests.length > 0) {
            matchedStationSession.scheduledReadingRequests ??= [];
            for (const req of vehicleSession.scheduledReadingRequests) {
                if (!matchedStationSession.scheduledReadingRequests.some(r => r["@id"] === req["@id"]))
                    matchedStationSession.scheduledReadingRequests.push(fromVehicleDocument(req));
            }
        }

        if (vehicleSession.legallyRelevantLogMessages !== undefined && vehicleSession.legallyRelevantLogMessages.length > 0) {
            matchedStationSession.legallyRelevantLogMessages ??= [];
            for (const msg of vehicleSession.legallyRelevantLogMessages) {
                const msgId = (msg as unknown as Record<string, unknown>)["@id"];
                const exists = typeof msgId === "string" &&
                               matchedStationSession.legallyRelevantLogMessages.some(
                                   existing => (existing as unknown as Record<string, unknown>)["@id"] === msgId
                               );
                if (!exists)
                    matchedStationSession.legallyRelevantLogMessages.push(fromVehicleDocument(msg));
            }
        }

        if (matchedStationSession.evReconciliation === undefined && vehicleSession.evReconciliation !== undefined)
            matchedStationSession.evReconciliation = JSON.parse(JSON.stringify(vehicleSession.evReconciliation)) as typeof vehicleSession.evReconciliation;

        const verifiedEV = verifySessionEVData(matchedStationSession, merged, options);
        if (verifiedEV !== undefined) {
            matchedStationSession.evVerificationResult = verifiedEV;
            status = worstStatus(status, verifiedEV.status);
        }
        for (const finding of sessionFindings) status = worstStatus(status, finding.severity === "error" ? "invalid" : "warning");
        overallStatus = worstStatus(overallStatus, status);

        sessionComparisons.push({
            sessionId: matchedStationSession["@id"],
            matchedInBoth: true, status, confirmationConflicts,
            omittedConfirmationIds,
            omittedRejectionIds,
            conflictingStationReadings,
            findings: sessionFindings
        });

    }

    for (const session of merged.chargingSessions) {
        if (assigned.has(session) || candidates.some(list => list.includes(session))) continue;
        topFindings.push({ code: "DUAL_CTR_SESSION_MISSING_IN_VEHICLE_CTR", severity: "warning",
            details: `Station session '${session["@id"]}' has no unique vehicle counterpart.` });
        overallStatus = worstStatus(overallStatus, "warning");
    }
    if (!vehicles.length && !merged.chargingSessions.length) overallStatus = worstStatus(overallStatus, "warning");

    return {
        status: overallStatus,
        mergedCTR: merged, originals,
        sessionComparisons,
        findings: topFindings
    };

}
