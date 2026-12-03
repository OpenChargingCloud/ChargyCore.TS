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

import { createEVSignatureContext, verifyEVSignatures, recordEVSignatureFindings } from './EVSignaturePolicy';
import Decimal from 'decimal.js';
import type * as chargyLib from './interfaces/chargyLib';
import type { IChargingSession } from './interfaces/IChargeTransparencyRecord';
import type {
    EVVerificationStatus,
    IClockComparisonSeries,
    IEVFinding,
    IScheduledReadingRequest,
    IScheduledReadingVerificationResult
} from './interfaces/IChargeTransparencyRecordEV';
import type { IDocumentPublicKey } from './DocumentSignatures';
import { interpolateClockOffset } from './EVClockAlignment';
import {
    formatMsAsMetrologicalText,
    parseMetrologicalDurationToMs
} from './EVMetrologicalCBOR';


export interface IScheduledReadingVerificationOptions {
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?: readonly IDocumentPublicKey[] | undefined;
}

function findClockSeries(session: IChargingSession, seriesId: string | undefined): IClockComparisonSeries | undefined {

    if (seriesId !== undefined) {
        const direct = session.clockComparisons?.find(s => s["@id"] === seriesId);
        if (direct !== undefined)
            return direct;
    }

    return session.clockComparisons?.find(s => s.peerRole === "energyMeter") ??
           session.clockComparisons?.find(s => s.peerRole === "stationController");

}

function findMissedLogEvent(requestId: string, session: IChargingSession): boolean {

    for (const msg of session.legallyRelevantLogMessages ?? []) {
        if (msg.code !== "SCHEDULED_READING_MISSED")
            continue;
        if (msg.data?.["requestId"] === undefined || msg.data["requestId"] === requestId)
            return true;
    }

    return false;

}

/**
 * Verifies bidirectional scheduled signed meter reading requests
 * (`session.scheduledReadingRequests[]`) for tariff changes, Smart Charging,
 * grid power constraints, and settlement boundaries:
 * - Verifies JCS signatures on each request
 * - Checks whether matching station (`measurements[]`) and EV (`evMeasurements[]`)
 *   readings exist within `maxTimeDeviation` (applying clock-offset alignment
 *   for EV readings when `clockComparisons[]` is present)
 * - Checks for explicit `SCHEDULED_READING_MISSED` log messages when unfulfilled
 */
export function verifyScheduledReadingRequests(
    requests:          readonly IScheduledReadingRequest[],
    session:           IChargingSession,
    enclosingDocument: chargyLib.JSONObject,
    options:           IScheduledReadingVerificationOptions = {}
): Array<IScheduledReadingVerificationResult> {

    const results = new Array<IScheduledReadingVerificationResult>();

    for (let index = 0; index < requests.length; index++) {

        const req = requests[index];
        if (req === undefined)
            continue;

        const findings = new Array<IEVFinding>();
        let hasError   = false;
        let hasWarning = false;

        const targetMs = Date.parse(req.targetTimestamp);
        if (!Number.isFinite(targetMs)) {
            hasError = true;
            findings.push({
                code:     "SCHEDULED_READING_INVALID_TARGET_TIMESTAMP",
                severity: "error",
                details:  `Scheduled reading request '${req["@id"]}' has invalid targetTimestamp '${req.targetTimestamp}'.`
            });
        }

        const maxDeviationMs = parseMetrologicalDurationToMs(req.maxTimeDeviation);
        if (maxDeviationMs === null || maxDeviationMs.lt(0)) {
            hasError = true;
            findings.push({
                code:     "SCHEDULED_READING_INVALID_TOLERANCE",
                severity: "error",
                details:  `Scheduled reading request '${req["@id"]}' has invalid maxTimeDeviation '${req.maxTimeDeviation}'.`
            });
        }

        const clockSeries = findClockSeries(session, req.clockComparisonSeriesId);

        // Check station fulfillment
        let stationFulfilled = false;
        let stationObservedDeviationMs: Decimal | undefined = undefined;

        if (Number.isFinite(targetMs) && maxDeviationMs !== null) {
            for (const measurement of session.measurements ?? []) {
                for (const value of measurement.values) {
                    const paginationMatches = req.fulfillment?.stationMeasurementPaginationId !== undefined &&
                                              value.paginationId !== undefined &&
                                              String(value.paginationId) === String(req.fulfillment.stationMeasurementPaginationId);
                    const valMs = Date.parse(value.timestamp);
                    if (!Number.isFinite(valMs))
                        continue;

                    const diffMs = new Decimal(Math.abs(valMs - targetMs));
                    if (paginationMatches || diffMs.lte(maxDeviationMs)) {
                        if (stationObservedDeviationMs === undefined || diffMs.lt(stationObservedDeviationMs))
                            stationObservedDeviationMs = diffMs;
                        if (diffMs.lte(maxDeviationMs))
                            stationFulfilled = true;
                    }
                }
            }
        }

        // Check EV fulfillment (with clock-offset alignment when available)
        let evFulfilled = false;
        let evObservedDeviationMs: Decimal | undefined = undefined;

        if (Number.isFinite(targetMs) && maxDeviationMs !== null) {
            for (const evMeasurement of session.evMeasurements ?? []) {
                for (const value of evMeasurement.values) {
                    const idMatches = value.scheduledRequestId === req["@id"] ||
                                      (req.fulfillment?.evMeasurementPaginationId !== undefined &&
                                       value.paginationId !== undefined &&
                                       String(value.paginationId) === String(req.fulfillment.evMeasurementPaginationId));
                    const rawEvMs = Date.parse(value.timestamp);
                    if (!Number.isFinite(rawEvMs))
                        continue;

                    const interp = clockSeries !== undefined
                                       ? interpolateClockOffset(clockSeries, value.timestamp)
                                       : null;
                    const alignedEvMs = interp !== null ? rawEvMs + interp.offsetMs.toNumber() : rawEvMs;
                    const diffMs = new Decimal(Math.abs(alignedEvMs - targetMs));

                    if (idMatches || diffMs.lte(maxDeviationMs)) {
                        if (evObservedDeviationMs === undefined || diffMs.lt(evObservedDeviationMs))
                            evObservedDeviationMs = diffMs;
                        if (diffMs.lte(maxDeviationMs))
                            evFulfilled = true;
                    }
                }
            }
        }

        const missedLogEventFound = findMissedLogEvent(req["@id"], session);

        const wasScheduled = req.acknowledgement === undefined ||
                             req.acknowledgement.status === "Scheduled" ||
                             req.acknowledgement.status === "Accepted";

        if (wasScheduled && (!stationFulfilled || !evFulfilled)) {
            if (missedLogEventFound) {
                hasWarning = true;
                findings.push({
                    code:     "SCHEDULED_READING_MISSED_DOCUMENTED",
                    severity: "warning",
                    details:  `Scheduled reading '${req["@id"]}' was not captured on both sides within ±${maxDeviationMs?.toString() ?? "?"} ms, documented by SCHEDULED_READING_MISSED.`
                });
            } else {
                hasWarning = true;
                findings.push({
                    code:     "SCHEDULED_READING_UNFULFILLED",
                    severity: "warning",
                    details:  `Scheduled reading '${req["@id"]}' missing timely capture (stationFulfilled=${String(stationFulfilled)}, evFulfilled=${String(evFulfilled)}) without SCHEDULED_READING_MISSED log event.`
                });
            }
        }

        const policy = {
            receipt: "scheduledReading", issuer: req.issuerRole,
            context: createEVSignatureContext("scheduledReading", session)
        } as const;
        const signatureVerification = verifyEVSignatures(
            req as unknown as chargyLib.JSONObject,
            enclosingDocument,
            "signatures",
            options.publicKeys, policy
        );

        if (signatureVerification.status === "noneValid" || signatureVerification.status === "someValid") {
            hasError = true;
            findings.push({
                code:     "SCHEDULED_READING_SIGNATURE_INVALID",
                severity: "error",
                details:  `Scheduled reading request '${req["@id"]}' signature verification returned '${signatureVerification.status}'.`
            });
        }

        recordEVSignatureFindings(findings, signatureVerification);
        hasError   ||= findings.some(f => f.severity === "error");
        hasWarning ||= findings.some(f => f.severity === "warning");

        const status: EVVerificationStatus =
            hasError
                ? "invalid"
                : hasWarning
                    ? "warning"
                    : signatureVerification.status === "allValid"
                        ? "valid"
                        : "unsigned";

        results.push({
            requestId:       req["@id"],
            index,
            reason:          req.reason,
            ...(req.triggerCode !== undefined ? { triggerCode: req.triggerCode } : {}),
            targetTimestamp: req.targetTimestamp,
            ...(maxDeviationMs !== null ? { maxTimeDeviation: formatMsAsMetrologicalText(maxDeviationMs) } : {}),
            status,
            stationFulfilled,
            evFulfilled,
            ...(stationObservedDeviationMs !== undefined ? { stationObservedDeviation: formatMsAsMetrologicalText(stationObservedDeviationMs) } : {}),
            ...(evObservedDeviationMs      !== undefined ? { evObservedDeviation: formatMsAsMetrologicalText(evObservedDeviationMs) }           : {}),
            missedLogEventFound,
            signatureVerification,
            findings
        });

    }

    return results;

}
