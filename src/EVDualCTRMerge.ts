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

import Decimal from 'decimal.js';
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
import { parseMetrologicalEnergyToKWh } from './EVMetrologicalCBOR';


function findMatchingSession(
    vehicleSession:  IChargingSession,
    stationSessions: readonly IChargingSession[]
): IChargingSession | undefined {

    // 1. Exact @id match
    const byId = stationSessions.find(s => s["@id"] === vehicleSession["@id"]);
    if (byId !== undefined)
        return byId;

    // 2. Fallback: matching EVSEId + overlapping begin/end interval
    if (vehicleSession.EVSEId === undefined)
        return undefined;

    const vBegin = vehicleSession.begin !== undefined ? Date.parse(vehicleSession.begin) : NaN;
    const vEnd   = vehicleSession.end   !== undefined ? Date.parse(vehicleSession.end)   : NaN;

    return stationSessions.find(s => {
        if (s.EVSEId !== vehicleSession.EVSEId)
            return false;
        const sBegin = s.begin !== undefined ? Date.parse(s.begin) : NaN;
        const sEnd   = s.end   !== undefined ? Date.parse(s.end)   : NaN;
        if (!Number.isFinite(vBegin) || !Number.isFinite(sBegin))
            return true;
        if (Number.isFinite(vEnd) && Number.isFinite(sEnd))
            return sBegin <= vEnd && vBegin <= sEnd;
        return Math.abs(sBegin - vBegin) <= 300_000;
    });

}

function readingEqualsMeasurement(
    refReading: string,
    val:        Decimal | string | number,
    unit:       string | undefined
): boolean {
    const refKWh = parseMetrologicalEnergyToKWh(refReading);
    if (refKWh === null)
        return false;
    try {
        const dVal = val instanceof Decimal ? val : new Decimal(val);
        if (!dVal.isFinite())
            return false;
        const valKWh = unit === "Wh" ? dVal.div(1000) : unit === "MWh" ? dVal.mul(1000) : dVal;
        return refKWh.eq(valKWh);
    } catch {
        return false;
    }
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
    vehicleCTR: IChargeTransparencyRecord
): IDualCTRMergeResult {

    const merged = CloneCTR(stationCTR);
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
    let overallStatus: EVVerificationStatus = "valid";

    for (const vehicleSession of vehicleCTR.chargingSessions ?? []) {

        const sessionFindings            = new Array<IEVFinding>();
        const omittedConfirmationIds     = new Array<string>();
        const omittedRejectionIds        = new Array<string>();
        const conflictingStationReadings = new Array<string>();

        const matchedStationSession = findMatchingSession(vehicleSession, merged.chargingSessions);

        if (matchedStationSession === undefined) {
            overallStatus = overallStatus === "invalid" ? "invalid" : "warning";
            sessionFindings.push({
                code:     "DUAL_CTR_SESSION_MISSING_IN_STATION_CTR",
                severity: "warning",
                details:  `Vehicle session '${vehicleSession["@id"]}' was not found in the station CTR.`
            });
            sessionComparisons.push({
                sessionId: vehicleSession["@id"],
                matchedInBoth: false,
                omittedConfirmationIds,
                omittedRejectionIds,
                conflictingStationReadings,
                findings: sessionFindings
            });
            continue;
        }

        // Check for omitted confirmations (especially omitted rejections!)
        const stationConfirmIds = new Set(
            (matchedStationSession.evConfirmations ?? []).map(c => c["@id"])
        );

        for (const evConfirm of vehicleSession.evConfirmations ?? []) {
            if (!stationConfirmIds.has(evConfirm["@id"])) {
                omittedConfirmationIds.push(evConfirm["@id"]);
                if (evConfirm.decision === "rejected") {
                    omittedRejectionIds.push(evConfirm["@id"]);
                    overallStatus = "invalid";
                    sessionFindings.push({
                        code:     "DUAL_CTR_OMITTED_REJECTION",
                        severity: "error",
                        details:  `Vehicle signed a 'rejected' confirmation ('${evConfirm["@id"]}', errorCode='${evConfirm.errorCode ?? ""}') that is absent from the station CTR.`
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

            // Cross-check stationReadingRef against stationCTR measurements
            const ref = evConfirm.stationReadingRef;
            for (const m of matchedStationSession.measurements ?? []) {
                if (m.energyMeterId !== ref.energyMeterId)
                    continue;
                for (const val of m.values) {
                    const samePagination = ref.paginationId !== undefined &&
                                           val.paginationId !== undefined &&
                                           String(val.paginationId) === String(ref.paginationId);
                    if (samePagination && !readingEqualsMeasurement(ref.reading, val.value, m.unit)) {
                        overallStatus = "invalid";
                        const label = `${ref.energyMeterId}#${String(ref.paginationId)}`;
                        conflictingStationReadings.push(label);
                        sessionFindings.push({
                            code:     "DUAL_CTR_STATION_READING_CONFLICT",
                            severity: "error",
                            details:  `Station CTR reading ${label} (${val.value.toString()} ${m.unit ?? ""}) disagrees with value signed by vehicle (${ref.reading}).`
                        });
                    }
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
                    matchedStationSession.clockComparisons.push(JSON.parse(JSON.stringify(series)) as typeof series);
            }
        }

        if (vehicleSession.evMeasurements !== undefined && vehicleSession.evMeasurements.length > 0) {
            matchedStationSession.evMeasurements ??= [];
            for (const series of vehicleSession.evMeasurements) {
                const exists = matchedStationSession.evMeasurements.some(
                    s => s.energyMeterId === series.energyMeterId && s.name === series.name
                );
                if (!exists)
                    matchedStationSession.evMeasurements.push(JSON.parse(JSON.stringify(series)) as typeof series);
            }
        }

        if (vehicleSession.evConfirmations !== undefined && vehicleSession.evConfirmations.length > 0) {
            matchedStationSession.evConfirmations ??= [];
            for (const confirm of vehicleSession.evConfirmations) {
                if (!matchedStationSession.evConfirmations.some(c => c["@id"] === confirm["@id"]))
                    matchedStationSession.evConfirmations.push(JSON.parse(JSON.stringify(confirm)) as typeof confirm);
            }
        }

        if (vehicleSession.scheduledReadingRequests !== undefined && vehicleSession.scheduledReadingRequests.length > 0) {
            matchedStationSession.scheduledReadingRequests ??= [];
            for (const req of vehicleSession.scheduledReadingRequests) {
                if (!matchedStationSession.scheduledReadingRequests.some(r => r["@id"] === req["@id"]))
                    matchedStationSession.scheduledReadingRequests.push(JSON.parse(JSON.stringify(req)) as typeof req);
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
                    matchedStationSession.legallyRelevantLogMessages.push(JSON.parse(JSON.stringify(msg)) as typeof msg);
            }
        }

        if (matchedStationSession.evReconciliation === undefined && vehicleSession.evReconciliation !== undefined)
            matchedStationSession.evReconciliation = JSON.parse(JSON.stringify(vehicleSession.evReconciliation)) as typeof vehicleSession.evReconciliation;

        const verifiedEV = verifySessionEVData(matchedStationSession, merged);
        if (verifiedEV !== undefined) {
            matchedStationSession.evVerificationResult = verifiedEV;
            if (verifiedEV.status === "invalid")
                overallStatus = "invalid";
            else if (verifiedEV.status === "warning" && overallStatus !== "invalid")
                overallStatus = "warning";
        }

        sessionComparisons.push({
            sessionId: matchedStationSession["@id"],
            matchedInBoth: true,
            omittedConfirmationIds,
            omittedRejectionIds,
            conflictingStationReadings,
            findings: sessionFindings
        });

    }

    return {
        status: overallStatus,
        mergedCTR: merged,
        sessionComparisons,
        findings: topFindings
    };

}
