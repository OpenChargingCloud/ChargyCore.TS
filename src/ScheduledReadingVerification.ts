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
import { interpolateClockOffset, verifyClockComparisonSeries } from './EVClockAlignment';
import {
    formatMsAsMetrologicalText,
    parseMetrologicalDurationToMs
} from './EVMetrologicalCBOR';


export interface IScheduledReadingVerificationOptions {
    clockStepThreshold?: string | undefined;
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?: readonly IDocumentPublicKey[] | undefined;
}

type Side = "station" | "ev";
interface Reading {
    timestamp: string;
    scheduledRequestId?: string | undefined;
    paginationId?: number | string | undefined;
}
interface Candidate { reading: Reading; deviation: Decimal; within: boolean; }

function timing(req: IScheduledReadingRequest, side: Side, reading: Reading, clockId: string | undefined,
                series: readonly IClockComparisonSeries[], stepThreshold: Decimal, invalid: ReadonlySet<IClockComparisonSeries>): { deviation: Decimal; bound: Decimal } | null {
    const target = Date.parse(req.targetTimestamp);
    const sample = Date.parse(reading.timestamp);
    if (!Number.isFinite(target) || !Number.isFinite(sample) || !["utc", "ev", "evse", "meter"].includes(req.clockReference)) return null;
    const subMillisecond = (time: string): Decimal => new Decimal("0." + ((/\.(\d+)/.exec(time)?.[1] ?? "").slice(3) || "0"));
    const raw = new Decimal(sample - target).plus(subMillisecond(reading.timestamp)).minus(subMillisecond(req.targetTimestamp));
    const peerRole = req.clockReference === "evse" ? "stationController" : "energyMeter";
    const clocks = series.filter(s =>
        (req.clockComparisonSeriesId === undefined || s["@id"] === req.clockComparisonSeriesId) &&
        (req.clockReference === "ev" || req.clockReference === "utc" || s.peerRole === peerRole) &&
        (clockId === undefined || (side === "ev" ? s.evClock.clockId : s.peerClockId) === clockId));
    const clock = clocks.length === 1 ? clocks[0] : undefined;
    if (req.clockComparisonSeriesId !== undefined &&
        (series.filter(s => s["@id"] === req.clockComparisonSeriesId).length !== 1 || !clock)) return null;
    if (clocks.length > 1 || (clock && invalid.has(clock))) return null;
    const sameAxis = (req.clockReference === "utc" && clockId === "utc") ||
                     (req.clockReference === "ev" && side === "ev") ||
                     (req.clockReference === "meter" && side === "station") ||
                     (req.clockReference === "evse" && side === "station" && clock !== undefined && clockId === clock.peerClockId);
    if (sameAxis && (clockId === undefined || (req.clockReference === "utc" && clockId === "utc") || clock !== undefined))
        return { deviation: raw.abs(), bound: new Decimal(0) };
    if (!clock || clockId === undefined) return null;
    const utc = req.clockReference === "utc";
    if (utc && clock.evClock.synchronized !== true) return null;
    const utcBound = utc ? parseMetrologicalDurationToMs(clock.evClock.estimatedUncertainty ?? "") : new Decimal(0);
    if (!utcBound || utcBound.lt(0)) return null;
    if (utc && side === "ev") {
        if (!interpolateClockOffset(clock, reading.timestamp, stepThreshold) ||
            !interpolateClockOffset(clock, req.targetTimestamp, stepThreshold)) return null;
        return { deviation: raw.abs(), bound: utcBound };
    }
    // Offset is peer minus EV. Evaluate it at the timestamp on the EV axis.
    const evTime = side === "ev" ? reading.timestamp : req.targetTimestamp;
    const estimate = interpolateClockOffset(clock, evTime, stepThreshold, side === "ev" ? req.targetTimestamp : reading.timestamp);
    if (!estimate) return null;
    return { deviation: (side === "ev" ? raw.plus(estimate.offsetMs) : raw.minus(estimate.offsetMs)).abs(),
             bound: estimate.uncertaintyMs.plus(utcBound) };
}

interface SideResult { fulfilled: boolean; ambiguous: boolean; unresolved: boolean; deviation: Decimal | undefined; }

function resolveSide(requests: readonly IScheduledReadingRequest[], session: IChargingSession, side: Side, stepThreshold: Decimal, invalid: ReadonlySet<IClockComparisonSeries>): SideResult[] {
    const series = side === "ev" ? session.evMeasurements : session.measurements;
    const claims = new Map<Reading, number>();
    const reserved = new Map<string, Set<IScheduledReadingRequest>>();
    for (const request of requests) {
        const id = side === "ev" ? request.fulfillment?.evMeasurementPaginationId : request.fulfillment?.stationMeasurementPaginationId;
        if (id === undefined) continue;
        const owners = reserved.get(String(id)) ?? new Set<IScheduledReadingRequest>();
        owners.add(request);
        reserved.set(String(id), owners);
    }
    const matches = requests.map(req => {
        const tolerance = parseMetrologicalDurationToMs(req.maxTimeDeviation);
        const pagination = side === "ev" ? req.fulfillment?.evMeasurementPaginationId : req.fulfillment?.stationMeasurementPaginationId;
        const candidates: Candidate[] = [];
        const linked = series?.some(s => s.values.some(v => v.scheduledRequestId === req["@id"])) === true;
        let unresolved = false;
        for (const group of series ?? []) {
            for (const reading of group.values) {
                if ((linked || reading.scheduledRequestId !== undefined) && reading.scheduledRequestId !== req["@id"]) continue;
                if (pagination !== undefined && (reading.paginationId === undefined || String(reading.paginationId) !== String(pagination))) continue;
                const owners = reading.paginationId === undefined ? undefined : reserved.get(String(reading.paginationId));
                if (owners && !owners.has(req)) continue;
                if (req.triggerCode !== undefined && reading.trigger !== undefined && req.triggerCode !== reading.trigger) continue;
                const observation = timing(req, side, reading, group.clockId, session.clockComparisons ?? [], stepThreshold, invalid);
                if (!observation || !tolerance) { unresolved = true; continue; }
                const within = observation.deviation.plus(observation.bound).lte(tolerance);
                if (!within && observation.deviation.minus(observation.bound).lte(tolerance)) unresolved = true;
                if (within || linked || pagination !== undefined) {
                    candidates.push({ reading, deviation: observation.deviation, within });
                    claims.set(reading, (claims.get(reading) ?? 0) + 1);
                }
            }
        }
        return { candidates, unresolved };
    });
    return matches.map(({ candidates, unresolved }) => {
        const candidate = candidates[0];
        const ambiguous = candidates.length > 1 || (candidate !== undefined && claims.get(candidate.reading) !== 1);
        return { fulfilled: candidate?.within === true && !ambiguous && !unresolved, ambiguous, unresolved, deviation: ambiguous ? undefined : candidate?.deviation };
    });
}

function findMissedLogEvent(requestId: string, session: IChargingSession): boolean {

    for (const msg of session.legallyRelevantLogMessages ?? []) {
        if (msg.code !== "SCHEDULED_READING_MISSED")
            continue;
        if (msg.data?.["requestId"] === requestId)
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

    const threshold = parseMetrologicalDurationToMs(options.clockStepThreshold ?? "500 ms") ?? new Decimal(500);
    const invalid = new Set((session.clockComparisons ?? []).filter(series =>
        verifyClockComparisonSeries(series, enclosingDocument, { publicKeys: options.publicKeys, session, clockStepThreshold: options.clockStepThreshold }).status === "invalid"));
    const station = resolveSide(requests, session, "station", threshold, invalid);
    const ev = resolveSide(requests, session, "ev", threshold, invalid);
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

        const stationMatch = station[index];
        const evMatch = ev[index];
        const uniqueId = typeof req["@id"] === "string" && req["@id"].length > 0 && requests.filter(other => other["@id"] === req["@id"]).length === 1;
        if (!uniqueId)
            findings.push({ code: "SCHEDULED_READING_REQUEST_ID_AMBIGUOUS", severity: "error", details: "Request ID is missing or duplicated." });
        const stationFulfilled = uniqueId && stationMatch?.fulfilled === true;
        const evFulfilled = uniqueId && evMatch?.fulfilled === true;
        const stationObservedDeviationMs = stationMatch?.deviation;
        const evObservedDeviationMs = evMatch?.deviation;
        if (stationMatch?.unresolved === true || evMatch?.unresolved === true)
            findings.push({ code: "SCHEDULED_READING_TIME_UNRESOLVED", severity: "warning", details: "Clock identity, coverage or uncertainty prevents a timing verdict." });
        if (stationMatch?.ambiguous === true || evMatch?.ambiguous === true)
            findings.push({ code: "SCHEDULED_READING_AMBIGUOUS", severity: "warning", details: "More than one reading or request qualifies for the same assignment." });

        const missedLogEventFound = uniqueId && findMissedLogEvent(req["@id"], session);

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
