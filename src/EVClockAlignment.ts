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

import { createEVSignatureContext, verifyEVSignatures, recordEVSignatureFindings, type EVSessionIdentity } from './EVSignaturePolicy';
import { Decimal } from 'decimal.js';
import type * as chargyInterfaces from './interfaces/chargyInterfaces';
import type * as chargyLib from './interfaces/chargyLib';
import type {
    EVVerificationStatus,
    IClockComparisonSeries, IClockComparisonValue,
    IClockComparisonSeriesVerificationResult,
    IClockComparisonValueVerificationResult,
    IClockStepDetection,
    IEVFinding
} from './interfaces/IChargeTransparencyRecordEV';
import {
    computeCanonicalObjectHash,
    type IDocumentPublicKey
} from './DocumentSignatures';
import {
    formatMsAsMetrologicalText, offsetUncertaintyMs,
    parseMetrologicalDurationToMs
} from './EVMetrologicalCBOR';


export interface IClockComparisonVerificationOptions {
    session?: EVSessionIdentity | undefined;
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?:            readonly IDocumentPublicKey[] | undefined;
    /** Allowed arithmetic discrepancy as Metrological Text (default: `"2 ms"`). */
    arithmeticTolerance?:   chargyInterfaces.Second | undefined;
    /** Minimum discrepancy between wall-clock offset jump and uptime delta to flag a clock step (default: `"500 ms"`). */
    clockStepThreshold?:    chargyInterfaces.Second | undefined;
}

function parseTimestampMs(timestamp: string): number | null {

    if (typeof timestamp !== "string" || timestamp.trim() === "")
        return null;

    const parsed = Date.parse(timestamp);
    return Number.isFinite(parsed) ? parsed : null;

}

function worstStatus(current: EVVerificationStatus, next: EVVerificationStatus): EVVerificationStatus {

    const rank: Readonly<Record<EVVerificationStatus, number>> = {
        "valid":    0,
        "unsigned": 1,
        "warning":  2,
        "invalid":  3
    };

    return rank[next] > rank[current] ? next : current;

}

function computeSampleValueStatus(hasError: boolean, hasWarning: boolean, sigStatus: string): EVVerificationStatus {

    if (hasError || sigStatus === "noneValid" || sigStatus === "someValid")
        return "invalid";

    if (hasWarning)
        return "warning";

    if (sigStatus === "allValid")
        return "valid";

    return "unsigned";

}

/**
 * Verifies a CTR-EV clock-offset time series using Metrological Text quantities
 * (e.g. `"120 ms"`, `"(120 ±25) ms"`, `"-0.310 s"`):
 * - RFC 8785 JCS signatures & optional station counter-signatures
 * - `previousValueHash` chain integrity (when `verifyChain` is true)
 * - arithmetic consistency against `t1..t4` (four-timestamp exchange) or `peerTimestamp`
 * - tolerance checks
 * - drift calculation and mid-session clock-step detection via monotonic uptimes
 */
export function verifyClockComparisonSeries(
    series:            IClockComparisonSeries,
    enclosingDocument: chargyLib.JSONObject,
    options:           IClockComparisonVerificationOptions = {}
): IClockComparisonSeriesVerificationResult {

    const arithmeticToleranceMs = parseMetrologicalDurationToMs(options.arithmeticTolerance ?? "2 ms") ?? new Decimal(2);
    const clockStepThresholdMs  = parseMetrologicalDurationToMs(options.clockStepThreshold  ?? "500 ms") ?? new Decimal(500);
    const seriesFindings        = new Array<IEVFinding>();
    const valueResults          = new Array<IClockComparisonValueVerificationResult>();
    const clockStepsDetected    = new Array<IClockStepDetection>();

    const toleranceMs = series.tolerance !== undefined ? parseMetrologicalDurationToMs(series.tolerance) : null;

    if (series.tolerance !== undefined && (toleranceMs === null || toleranceMs.lt(0))) {
        seriesFindings.push({
            code:     "CLOCK_SERIES_INVALID_TOLERANCE",
            severity: "warning",
            details:  `Could not parse metrological tolerance '${series.tolerance}'.`
        });
    }

    let chainValid: boolean | undefined = series.verifyChain === true ? true : undefined;
    let previousEntryHash: string | null = null;
    let previousTimestampMs: number | null = null;
    let previousOffsetMs: Decimal | null = null;
    let previousEvUptimeMs: Decimal | null = null;
    let previousPeerUptimeMs: Decimal | null = null;

    let firstTimestampMs: number | null = null;
    let lastTimestampMs: number | null = null;
    let initialOffsetMs: Decimal | undefined = undefined;
    let finalOffsetMs: Decimal | undefined = undefined;

    const policy = {
        receipt: "clockComparison", issuer: "electricVehicle",
        context: options.session ? createEVSignatureContext("clockComparison", options.session, series) : undefined
    } as const;

    for (let index = 0; index < series.values.length; index++) {

        const sample = series.values[index];
        if (sample === undefined)
            continue;

        const findings = new Array<IEVFinding>();
        let hasError   = false;
        let hasWarning = false;

        const tsMs = parseTimestampMs(sample.timestamp);
        if (tsMs === null) {
            hasError = true;
            findings.push({
                code:     "CLOCK_SAMPLE_INVALID_TIMESTAMP",
                severity: "error",
                details:  `Sample ${index} has invalid RFC 3339 timestamp '${sample.timestamp}'.`
            });
        } else {
            if (previousTimestampMs !== null && tsMs < previousTimestampMs) {
                hasWarning = true;
                findings.push({
                    code:     "CLOCK_SAMPLE_NON_MONOTONIC_TIMESTAMP",
                    severity: "warning",
                    details:  `Sample ${index} timestamp '${sample.timestamp}' precedes the previous sample.`
                });
            }
            firstTimestampMs ??= tsMs;
            lastTimestampMs = tsMs;
        }

        const offsetMs = parseMetrologicalDurationToMs(sample.offset) ?? undefined;
        if (offsetMs === undefined) {
            hasError = true;
            findings.push({
                code:     "CLOCK_SAMPLE_INVALID_OFFSET",
                severity: "error",
                details:  `Sample ${index} has invalid Metrological Text offset '${sample.offset}'.`
            });
        } else {
            initialOffsetMs ??= offsetMs;
            finalOffsetMs = offsetMs;
        }

        // Verify arithmetic consistency when raw timestamps are present.
        let computedOffsetMs: Decimal | undefined = undefined;
        let computedRoundTripDelayMs: Decimal | undefined = undefined;

        if (sample.timestamps !== undefined) {
            const t1 = sample.timestamps.t1_evRequestSentAt !== undefined ? parseTimestampMs(sample.timestamps.t1_evRequestSentAt) : null;
            const t2 = sample.timestamps.t2_stationRequestReceivedAt !== undefined ? parseTimestampMs(sample.timestamps.t2_stationRequestReceivedAt) : null;
            const t3 = sample.timestamps.t3_stationResponseSentAt !== undefined ? parseTimestampMs(sample.timestamps.t3_stationResponseSentAt) : null;
            const t4 = sample.timestamps.t4_evResponseReceivedAt !== undefined ? parseTimestampMs(sample.timestamps.t4_evResponseReceivedAt) : null;

            if (t1 !== null && t2 !== null && t3 !== null && t4 !== null) {
                computedOffsetMs = new Decimal(t2 - t1).plus(new Decimal(t3 - t4)).div(2);
                computedRoundTripDelayMs = new Decimal(t4 - t1).minus(new Decimal(t3 - t2));

                if (offsetMs?.minus(computedOffsetMs).abs().gt(arithmeticToleranceMs) === true) {
                    hasError = true;
                    findings.push({
                        code:     "CLOCK_OFFSET_ARITHMETIC_MISMATCH",
                        severity: "error",
                        details:  `Declared offset (${formatMsAsMetrologicalText(offsetMs)}) disagrees with t1..t4 computed offset (${formatMsAsMetrologicalText(computedOffsetMs)}).`
                    });
                }

                if (sample.roundTripDelay !== undefined) {
                    const declaredRttMs = parseMetrologicalDurationToMs(sample.roundTripDelay);
                    if (declaredRttMs?.minus(computedRoundTripDelayMs).abs().gt(arithmeticToleranceMs) === true) {
                        hasError = true;
                        findings.push({
                            code:     "CLOCK_RTT_ARITHMETIC_MISMATCH",
                            severity: "error",
                            details:  `Declared RTT (${sample.roundTripDelay}) disagrees with t1..t4 computed RTT (${formatMsAsMetrologicalText(computedRoundTripDelayMs)}).`
                        });
                    }
                }
            }
        } else if (sample.peerTimestamp !== undefined && tsMs !== null) {
            const peerMs = parseTimestampMs(sample.peerTimestamp);
            if (peerMs !== null) {
                computedOffsetMs = new Decimal(peerMs - tsMs);
                if (offsetMs?.minus(computedOffsetMs).abs().gt(arithmeticToleranceMs) === true) {
                    hasError = true;
                    findings.push({
                        code:     "CLOCK_OFFSET_ARITHMETIC_MISMATCH",
                        severity: "error",
                        details:  `Declared offset (${formatMsAsMetrologicalText(offsetMs)}) disagrees with peerTimestamp - timestamp (${formatMsAsMetrologicalText(computedOffsetMs)}).`
                    });
                }
            }
        }

        // Tolerance check
        let withinTolerance: boolean | undefined;
        if (offsetMs !== undefined && toleranceMs?.gte(0) === true) {
            const explicit = parseMetrologicalDurationToMs(sample.measurementUncertainty ?? "0 ms");
            const inline = offsetUncertaintyMs(sample.offset);
            const bound = inline && explicit && !explicit.isNegative() ? Decimal.max(inline, explicit) : null;
            const computedWithin = bound === null ? undefined : offsetMs.abs().plus(bound).lte(toleranceMs) ? true :
                                   offsetMs.abs().minus(bound).gt(toleranceMs) ? false : undefined;
            if (computedWithin === undefined) {
                hasWarning = true;
                findings.push({ code: "CLOCK_TOLERANCE_UNRESOLVED", severity: "warning", details: "Clock uncertainty prevents a tolerance verdict." });
            }
            withinTolerance = computedWithin;
            if (computedWithin === false) {
                hasWarning = true;
                findings.push({
                    code:     "CLOCK_OFFSET_EXCEEDED",
                    severity: "warning",
                    details:  `Clock offset (${formatMsAsMetrologicalText(offsetMs)}) exceeds tolerance (±${formatMsAsMetrologicalText(toleranceMs)}).`
                });
            }
            if (computedWithin !== undefined && sample.withinTolerance !== undefined && sample.withinTolerance !== computedWithin) {
                hasError = true;
                findings.push({
                    code:     "CLOCK_TOLERANCE_CLAIM_MISMATCH",
                    severity: "error",
                    details:  `Sample claims withinTolerance=${String(sample.withinTolerance)}, but offset ${formatMsAsMetrologicalText(offsetMs)} vs tolerance ${formatMsAsMetrologicalText(toleranceMs)} yields ${String(computedWithin)}.`
                });
            }
        }

        // Hash chain verification
        let sampleChainValid: boolean | undefined = undefined;
        const sampleAsJSON = sample as unknown as chargyLib.JSONObject;

        if (series.verifyChain === true) {
            if (index === 0) {
                sampleChainValid = sample.previousValueHash === null || sample.previousValueHash === undefined;
                if (!sampleChainValid) {
                    hasError = true;
                    chainValid = false;
                    findings.push({
                        code:     "CLOCK_CHAIN_INVALID_GENESIS",
                        severity: "error",
                        details:  "First clock comparison sample must have previousValueHash = null or omitted."
                    });
                }
            } else {
                const expectedHash = previousEntryHash;
                const actualHash   = typeof sample.previousValueHash === "string" ? sample.previousValueHash.toLowerCase() : null;
                sampleChainValid   = expectedHash !== null && actualHash === expectedHash;
                if (!sampleChainValid) {
                    hasError = true;
                    chainValid = false;
                    findings.push({
                        code:     "CLOCK_CHAIN_BROKEN",
                        severity: "error",
                        details:  `Sample ${index} previousValueHash '${String(sample.previousValueHash)}' does not match previous sample hash '${String(expectedHash)}'.`
                    });
                }
            }
            previousEntryHash = computeCanonicalObjectHash(sampleAsJSON);
        }

        // Mid-session clock step detection via monotonic uptimes
        const evUptimeMs   = sample.evSystemUptime   !== undefined ? parseMetrologicalDurationToMs(sample.evSystemUptime)   : null;
        const peerUptimeMs = sample.peerSystemUptime !== undefined ? parseMetrologicalDurationToMs(sample.peerSystemUptime) : null;

        if (index > 0 &&
            offsetMs !== undefined &&
            previousOffsetMs !== null &&
            tsMs !== null &&
            previousTimestampMs !== null) {

            const offsetDeltaMs = offsetMs.minus(previousOffsetMs);

            if (evUptimeMs !== null && previousEvUptimeMs !== null &&
                peerUptimeMs !== null && previousPeerUptimeMs !== null) {

                const evUptimeDelta       = evUptimeMs.minus(previousEvUptimeMs);
                const peerUptimeDelta     = peerUptimeMs.minus(previousPeerUptimeMs);
                const expectedOffsetDelta = peerUptimeDelta.minus(evUptimeDelta);
                const discrepancyMs       = offsetDeltaMs.minus(expectedOffsetDelta);

                if (discrepancyMs.abs().gte(clockStepThresholdMs)) {
                    const prevSample = series.values[index - 1];
                    hasWarning = true;
                    clockStepsDetected.push({
                        fromIndex:         index - 1,
                        toIndex:           index,
                        fromTimestamp:     prevSample?.timestamp ?? "",
                        toTimestamp:       sample.timestamp,
                        offsetDelta:       formatMsAsMetrologicalText(offsetDeltaMs),
                        uptimeDiscrepancy: formatMsAsMetrologicalText(discrepancyMs)
                    });
                    findings.push({
                        code:     "CLOCK_STEP_DETECTED",
                        severity: "warning",
                        details:  `Discontinuous clock step of ${formatMsAsMetrologicalText(discrepancyMs)} detected between samples ${index - 1} and ${index}.`
                    });
                }
            }
        }

        previousTimestampMs  = tsMs;
        previousOffsetMs     = offsetMs ?? null;
        previousEvUptimeMs   = evUptimeMs;
        previousPeerUptimeMs = peerUptimeMs;

        // Signatures & optional station countersignatures
        const signatureVerification = verifyEVSignatures(
            sampleAsJSON,
            enclosingDocument,
            "signatures",
            options.publicKeys, policy
        );

        if (signatureVerification.status === "noneValid" || signatureVerification.status === "someValid") {
            hasError = true;
            findings.push({
                code:     "CLOCK_SIGNATURE_INVALID",
                severity: "error",
                details:  `Clock comparison sample ${index} signature verification returned '${signatureVerification.status}'.`
            });
        }

        const countersignatureVerification = sample.stationCountersignatures !== undefined && sample.stationCountersignatures.length > 0
            ? verifyEVSignatures(
                  sampleAsJSON,
                  enclosingDocument,
                  "stationCountersignatures",
                  options.publicKeys, policy, signatureVerification
              )
            : undefined;

        if (countersignatureVerification !== undefined &&
            (countersignatureVerification.status === "noneValid" || countersignatureVerification.status === "someValid")) {
            hasWarning = true;
            findings.push({
                code:     "CLOCK_COUNTERSIGNATURE_INVALID",
                severity: "warning",
                details:  `Clock comparison sample ${index} station countersignature returned '${countersignatureVerification.status}'.`
            });
        }

        recordEVSignatureFindings(findings, signatureVerification, countersignatureVerification);
        hasError   ||= findings.some(f => f.severity === "error");
        hasWarning ||= findings.some(f => f.severity === "warning");

        const valueStatus = computeSampleValueStatus(hasError, hasWarning, signatureVerification.status);

        valueResults.push({
            index,
            status: valueStatus,
            ...(offsetMs                 !== undefined ? { offset: formatMsAsMetrologicalText(offsetMs) }                                 : {}),
            ...(computedOffsetMs         !== undefined ? { computedOffset: formatMsAsMetrologicalText(computedOffsetMs) }                 : {}),
            ...(computedRoundTripDelayMs !== undefined ? { computedRoundTripDelay: formatMsAsMetrologicalText(computedRoundTripDelayMs) } : {}),
            ...(withinTolerance          !== undefined ? { withinTolerance }                                                              : {}),
            ...(sampleChainValid         !== undefined ? { chainValid: sampleChainValid }                                                 : {}),
            signatureVerification,
            ...(countersignatureVerification !== undefined ? { countersignatureVerification } : {}),
            findings
        });

    }

    // Drift calculation across the series
    let observedDrift: chargyInterfaces.Second | undefined = undefined;
    let driftRate: chargyInterfaces.MetrologicalText | undefined = undefined;

    if (initialOffsetMs !== undefined && finalOffsetMs !== undefined && series.values.length >= 2) {
        const driftMs = finalOffsetMs.minus(initialOffsetMs);
        observedDrift = formatMsAsMetrologicalText(driftMs);
        if (firstTimestampMs !== null && lastTimestampMs !== null && lastTimestampMs > firstTimestampMs) {
            const elapsedMs = new Decimal(lastTimestampMs - firstTimestampMs);
            const ppm = driftMs.div(elapsedMs).mul(1_000_000).toDecimalPlaces(3);
            driftRate = `${ppm.toString()} ppm`;
        }
    }

    let overallStatus: EVVerificationStatus = valueResults.length === 0 ? "unsigned" : "valid";
    for (const vr of valueResults) {
        overallStatus = worstStatus(overallStatus, vr.status);
    }
    if (seriesFindings.some(f => f.severity === "error"))
        overallStatus = "invalid";
    else if (seriesFindings.some(f => f.severity === "warning"))
        overallStatus = worstStatus(overallStatus, "warning");

    return {
        seriesId:    series["@id"],
        peerRole:    series.peerRole,
        peerClockId: series.peerClockId,
        evClockId:   series.evClock.clockId,
        status:      overallStatus,
        sampleCount: series.values.length,
        ...(initialOffsetMs !== undefined ? { initialOffset: formatMsAsMetrologicalText(initialOffsetMs) } : {}),
        ...(finalOffsetMs   !== undefined ? { finalOffset:   formatMsAsMetrologicalText(finalOffsetMs) }   : {}),
        ...(observedDrift   !== undefined ? { observedDrift }                                              : {}),
        ...(driftRate       !== undefined ? { driftRate }                                                  : {}),
        clockStepsDetected,
        ...(chainValid !== undefined ? { chainValid } : {}),
        valueResults,
        findings:    seriesFindings
    };

}

/**
 * Computes the clock offset (t_peer - t_ev) at an arbitrary EV timestamp
 * using piecewise linear interpolation over a clock-offset time series.
 */
export function interpolateClockOffset(
    series: IClockComparisonSeries, targetTimestamp: string, clockStepThresholdMs: Decimal = new Decimal(500),
    peerTimestamp?: string
): { offset: string; offsetMs: Decimal; uncertaintyMs: Decimal; interpolated: boolean } | null {
    const target = Date.parse(targetTimestamp);
    const peerTarget = peerTimestamp === undefined ? undefined : Date.parse(peerTimestamp);
    let previous: { time: number; offset: Decimal; uncertainty: Decimal; sample: IClockComparisonValue } | undefined;
    let segment = 0;
    let evSegment: number | undefined;
    const peerSegments = new Set<number>();
    let result: ReturnType<typeof interpolateClockOffset> = null;
    for (const sample of series.values) {
        const time = Date.parse(sample.timestamp);
        const offset = parseMetrologicalDurationToMs(sample.offset);
        const inline = offsetUncertaintyMs(sample.offset);
        const explicit = parseMetrologicalDurationToMs(sample.measurementUncertainty ?? "0 ms");
        if (!Number.isFinite(time) || (previous !== undefined && time <= previous.time) || offset === null ||
            inline === null || explicit === null || explicit.lt(0)) return null;
        const uncertainty = Decimal.max(inline, explicit);
        const peerTime = offset.plus(time);
        if (previous !== undefined) {
            const ev0 = parseMetrologicalDurationToMs(previous.sample.evSystemUptime ?? "");
            const ev1 = parseMetrologicalDurationToMs(sample.evSystemUptime ?? "");
            const peer0 = parseMetrologicalDurationToMs(previous.sample.peerSystemUptime ?? "");
            const peer1 = parseMetrologicalDurationToMs(sample.peerSystemUptime ?? "");
            const change = offset.minus(previous.offset);
            const previousPeer = previous.offset.plus(previous.time);
            if (peerTime.lte(previousPeer) || (ev0 && ev1 && peer0 && peer1 && (ev1.lt(ev0) || peer1.lt(peer0) ||
                change.minus(peer1.minus(peer0)).plus(ev1.minus(ev0)).abs().gte(clockStepThresholdMs)))) {
                segment++;
            } else {
                if (peerTarget !== undefined && previousPeer.lt(peerTarget) && peerTime.gt(peerTarget)) peerSegments.add(segment);
                if (previous.time < target && target < time) {
                    const aligned = previous.offset.plus(change.times(target - previous.time).div(time - previous.time));
                    evSegment = segment;
                    result = { offset: formatMsAsMetrologicalText(aligned), offsetMs: aligned,
                               uncertaintyMs: Decimal.max(previous.uncertainty, uncertainty), interpolated: true };
                }
            }
        }
        if (time === target) {
            evSegment = segment;
            result = { offset: formatMsAsMetrologicalText(offset), offsetMs: offset, uncertaintyMs: uncertainty, interpolated: false };
        }
        if (peerTarget !== undefined && peerTime.eq(peerTarget)) peerSegments.add(segment);
        previous = { time, offset, uncertainty, sample };
    }
    if (peerTarget !== undefined && (evSegment === undefined || peerSegments.size !== 1 || !peerSegments.has(evSegment))) return null;
    return result;
}

/**
 * Aligns an EV timestamp onto the peer clock's time axis:
 * t_aligned = t_ev + offset(t_ev), returning an RFC 3339 UTC string.
 */
export function alignEVTimestampToPeer(
    evTimestamp: string,
    series:      IClockComparisonSeries
): string | null {

    const evMs = parseTimestampMs(evTimestamp);
    if (evMs === null)
        return null;

    const interp = interpolateClockOffset(series, evTimestamp);
    if (interp === null)
        return null;

    const alignedMs = new Date(Math.round(evMs + interp.offsetMs.toNumber()));
    return Number.isFinite(alignedMs.getTime()) ? alignedMs.toISOString() : null;

}

/**
 * Computes the internal offset between the charging station controller clock
 * and its energy meter clock (`offset_controller - offset_meter`) as
 * Metrological Text (e.g. `"430 ms"`).
 */
export function computeStationToMeterOffset(
    controllerSeries: IClockComparisonSeries,
    meterSeries:      IClockComparisonSeries,
    atTimestamp?:     string
): chargyInterfaces.Second | null {

    if (controllerSeries.evClock.clockId !== meterSeries.evClock.clockId || controllerSeries.peerRole !== "stationController" || meterSeries.peerRole !== "energyMeter") return null;
    const refTs = atTimestamp ?? controllerSeries.values[0]?.timestamp ?? meterSeries.values[0]?.timestamp;
    if (refTs === undefined)
        return null;

    const ctrl  = interpolateClockOffset(controllerSeries, refTs);
    const meter = interpolateClockOffset(meterSeries, refTs);

    if (ctrl === null || meter === null)
        return null;

    return formatMsAsMetrologicalText(ctrl.offsetMs.minus(meter.offsetMs));

}
