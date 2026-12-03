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

import type Decimal from 'decimal.js';
import type * as chargyLib from './interfaces/chargyLib';
import type {
    IChargeTransparencyRecord,
    IChargingSession
} from './interfaces/IChargeTransparencyRecord';
import type {
    EVMeasurementDirection,
    EVVerificationStatus,
    IElectricVehicle,
    IEVEnergyMeter,
    IEVFinding,
    IEVMeasurement,
    IEVMeasurementSeriesVerificationResult,
    IEVMeasurementValueVerificationResult,
    IEVSessionVerificationResult
} from './interfaces/IChargeTransparencyRecordEV';
import {
    computeCanonicalObjectHash,
    verifyEmbeddedSignaturesWithProperty,
    type IDocumentPublicKey
} from './DocumentSignatures';
import {
    computeStationToMeterOffset,
    verifyClockComparisonSeries,
    type IClockComparisonVerificationOptions
} from './EVClockAlignment';
import { verifyEVConfirmations }          from './EVConfirmationVerification';
import { verifyScheduledReadingRequests } from './ScheduledReadingVerification';
import {
    verifyControlPilotEvents,
    verifyEVReconciliation
} from './EVReconciliation';
import {
    formatKWhAsMetrologicalText,
    parseMetrologicalMeasurement
} from './EVMetrologicalCBOR';
import type { IEVSessionDetailSummary } from './MeasurementDetails';


export interface IEVMeasurementVerificationOptions {
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?:            readonly IDocumentPublicKey[] | undefined;
    /** Optional clock verification options when verifying a full session. */
    clockOptions?:          IClockComparisonVerificationOptions | undefined;
}

const cumulativeCounterDirections: ReadonlySet<EVMeasurementDirection> = new Set([
    "charge",
    "discharge",
    "auxiliary",
    "reactiveCapacitive",
    "reactiveInductive"
]);

function worstStatus(current: EVVerificationStatus, next: EVVerificationStatus): EVVerificationStatus {

    const rank: Readonly<Record<EVVerificationStatus, number>> = {
        "valid":    0,
        "unsigned": 1,
        "warning":  2,
        "invalid":  3
    };

    return rank[next] > rank[current] ? next : current;

}

function findVehicle(ctr: chargyLib.JSONObject, electricVehicleId: string | undefined): IElectricVehicle | undefined {

    if (electricVehicleId === undefined)
        return undefined;

    const vehicles = ctr["electricVehicles"];
    if (Array.isArray(vehicles)) {
        for (const candidate of vehicles) {
            if (typeof candidate === "object" && candidate !== null && (candidate as Record<string, unknown>)["@id"] === electricVehicleId)
                return candidate as IElectricVehicle;
        }
    }

    const single = ctr["electricVehicle"];
    if (typeof single === "object" && single !== null && (single as Record<string, unknown>)["@id"] === electricVehicleId)
        return single as IElectricVehicle;

    return undefined;

}

function findEVMeter(ctr: chargyLib.JSONObject, energyMeterId: string, electricVehicleId?: string): IEVEnergyMeter | undefined {

    const vehicle = findVehicle(ctr, electricVehicleId);
    if (vehicle?.energyMeters !== undefined) {
        const match = vehicle.energyMeters.find(meter => meter["@id"] === energyMeterId);
        if (match !== undefined)
            return match;
    }

    const vehicles = ctr["electricVehicles"];
    if (Array.isArray(vehicles)) {
        for (const candidate of vehicles) {
            const ev = candidate as IElectricVehicle;
            const match = ev.energyMeters?.find(meter => meter["@id"] === energyMeterId);
            if (match !== undefined)
                return match;
        }
    }

    const single = ctr["electricVehicle"] as IElectricVehicle | undefined;
    return single?.energyMeters?.find(meter => meter["@id"] === energyMeterId);

}

function isCumulativeCounterSeries(series: IEVMeasurement): boolean {

    if (series.valueType === "counter")
        return true;

    if (series.valueType === "gauge" || series.direction === "bidirectional")
        return false;

    return cumulativeCounterDirections.has(series.direction);

}

/**
 * Verifies a single EV measurement series (`session.evMeasurements[]`):
 * - Resolves `energyMeterId` against `electricVehicles[].energyMeters[]`
 * - Enforces ISO 15118-20 V2G sign & monotonicity rules (cumulative registers
 *   must be non-negative and monotonically non-decreasing; bidirectional power
 *   follows `+` charge / `-` discharge)
 * - Verifies RFC 8785 JCS signatures & optional station counter-signatures
 * - Verifies `previousValueHash` chains when `verifyChain === true`
 * - Surfaces `independentOfEVSE === false` as an explicit warning
 */
export function verifyEVMeasurementSeries(
    series:            IEVMeasurement,
    enclosingDocument: chargyLib.JSONObject,
    options:           IEVMeasurementVerificationOptions = {}
): IEVMeasurementSeriesVerificationResult {

    const seriesFindings = new Array<IEVFinding>();
    const valueResults   = new Array<IEVMeasurementValueVerificationResult>();

    const resolvedMeter = findEVMeter(enclosingDocument, series.energyMeterId, series.electricVehicleId);
    const meterResolved = resolvedMeter !== undefined;

    if (!meterResolved) {
        seriesFindings.push({
            code:     "EV_METER_NOT_RESOLVED",
            severity: "warning",
            details:  `EV energyMeterId '${series.energyMeterId}' could not be resolved in electricVehicles[].energyMeters[].`
        });
    }

    if (!series.independentOfEVSE) {
        seriesFindings.push({
            code:     "EV_MEASUREMENT_NOT_INDEPENDENT",
            severity: "warning",
            details:  `EV measurement series '${series.name}' is not fully independent of the charging station (independentOfEVSE=false).`
        });
    }

    const cumulative = isCumulativeCounterSeries(series);
    let chainValid: boolean | undefined     = series.verifyChain === true ? true : undefined;
    let monotonicValid: boolean | undefined = cumulative ? true : undefined;

    let previousEntryHash: string | null   = null;
    let previousComparable: Decimal | null = null;
    let previousTimestampMs: number | null = null;
    let firstComparable: Decimal | null    = null;
    let lastComparable: Decimal | null     = null;
    let seriesIsEnergy: boolean | null     = null;
    let seriesUnitSymbol: string | null    = null;

    for (let index = 0; index < series.values.length; index++) {

        const entry = series.values[index];
        if (entry === undefined)
            continue;

        const findings = new Array<IEVFinding>();
        let hasError   = false;
        let hasWarning = false;

        const tsMs = Date.parse(entry.timestamp);
        if (!Number.isFinite(tsMs)) {
            hasError = true;
            findings.push({
                code:     "EV_VALUE_INVALID_TIMESTAMP",
                severity: "error",
                details:  `EV measurement value ${index} has invalid timestamp '${entry.timestamp}'.`
            });
        } else {
            if (previousTimestampMs !== null && tsMs < previousTimestampMs) {
                hasWarning = true;
                findings.push({
                    code:     "EV_VALUE_NON_MONOTONIC_TIMESTAMP",
                    severity: "warning",
                    details:  `EV measurement value ${index} timestamp '${entry.timestamp}' precedes the previous sample.`
                });
            }
            previousTimestampMs = tsMs;
        }

        const parsed = parseMetrologicalMeasurement(entry.value);
        let entryMonotonicValid: boolean | undefined = cumulative ? true : undefined;

        if (parsed === null) {
            hasError = true;
            if (cumulative) {
                entryMonotonicValid = false;
                monotonicValid = false;
            }
            findings.push({
                code:     "EV_VALUE_INVALID_METROLOGICAL_TEXT",
                severity: "error",
                details:  `EV measurement value ${index} ('${entry.value}') is not valid Metrological Text.`
            });
        } else {
            const comparable = parsed.energyKWh ?? parsed.magnitudeBase;
            seriesIsEnergy ??= parsed.energyKWh !== null;
            seriesUnitSymbol ??= parsed.unitSymbol;

            if (cumulative) {
                if (comparable.lt(0)) {
                    hasError = true;
                    entryMonotonicValid = false;
                    monotonicValid = false;
                    findings.push({
                        code:     "EV_COUNTER_NEGATIVE",
                        severity: "error",
                        details:  `Cumulative EV counter '${series.name}' at index ${index} has negative value '${entry.value}'.`
                    });
                }
                if (previousComparable !== null && comparable.lt(previousComparable)) {
                    hasError = true;
                    entryMonotonicValid = false;
                    monotonicValid = false;
                    findings.push({
                        code:     "EV_COUNTER_NON_MONOTONIC",
                        severity: "error",
                        details:  `Cumulative EV counter '${series.name}' decreased at index ${index} ('${entry.value}').`
                    });
                }
            }

            firstComparable ??= comparable;
            lastComparable = comparable;
            previousComparable = comparable;
        }

        const entryAsJSON = entry as unknown as chargyLib.JSONObject;

        // Hash-chain verification
        let entryChainValid: boolean | undefined = undefined;
        if (series.verifyChain === true) {
            if (index === 0) {
                entryChainValid = entry.previousValueHash === null || entry.previousValueHash === undefined;
                if (!entryChainValid) {
                    hasError = true;
                    chainValid = false;
                    findings.push({
                        code:     "EV_CHAIN_INVALID_GENESIS",
                        severity: "error",
                        details:  "First EV measurement value must have previousValueHash = null or omitted."
                    });
                }
            } else {
                const actualHash = typeof entry.previousValueHash === "string" ? entry.previousValueHash.toLowerCase() : null;
                entryChainValid = previousEntryHash !== null && actualHash === previousEntryHash;
                if (!entryChainValid) {
                    hasError = true;
                    chainValid = false;
                    findings.push({
                        code:     "EV_CHAIN_BROKEN",
                        severity: "error",
                        details:  `EV measurement value ${index} previousValueHash '${String(entry.previousValueHash)}' does not match previous value hash '${String(previousEntryHash)}'.`
                    });
                }
            }
            previousEntryHash = computeCanonicalObjectHash(entryAsJSON);
        }

        // JCS signature verification
        const signatureVerification = verifyEmbeddedSignaturesWithProperty(
            entryAsJSON,
            enclosingDocument,
            "signatures",
            options.publicKeys
        );

        if (signatureVerification.status === "noneValid" || signatureVerification.status === "someValid") {
            hasError = true;
            findings.push({
                code:     "EV_VALUE_SIGNATURE_INVALID",
                severity: "error",
                details:  `EV measurement value ${index} signature verification returned '${signatureVerification.status}'.`
            });
        }

        const countersignatureVerification = entry.stationCountersignatures !== undefined && entry.stationCountersignatures.length > 0
            ? verifyEmbeddedSignaturesWithProperty(
                  entryAsJSON,
                  enclosingDocument,
                  "stationCountersignatures",
                  options.publicKeys
              )
            : undefined;

        if (countersignatureVerification !== undefined &&
            (countersignatureVerification.status === "noneValid" || countersignatureVerification.status === "someValid")) {
            hasWarning = true;
            findings.push({
                code:     "EV_VALUE_COUNTERSIGNATURE_INVALID",
                severity: "warning",
                details:  `EV measurement value ${index} station countersignature returned '${countersignatureVerification.status}'.`
            });
        }

        const valueStatus: EVVerificationStatus =
            hasError
                ? "invalid"
                : hasWarning
                    ? "warning"
                    : signatureVerification.status === "allValid"
                        ? "valid"
                        : "unsigned";

        valueResults.push({
            index,
            status: valueStatus,
            ...(parsed !== null ? { reading: entry.value } : {}),
            ...(entryChainValid !== undefined ? { chainValid: entryChainValid } : {}),
            ...(entryMonotonicValid !== undefined ? { monotonicValid: entryMonotonicValid } : {}),
            signatureVerification,
            ...(countersignatureVerification !== undefined ? { countersignatureVerification } : {}),
            findings
        });

    }

    let deltaText: string | undefined = undefined;
    if (cumulative && firstComparable !== null && lastComparable !== null && series.values.length >= 2) {
        const delta = lastComparable.minus(firstComparable);
        if (seriesIsEnergy === true)
            deltaText = formatKWhAsMetrologicalText(delta);
        else if (seriesUnitSymbol !== null)
            deltaText = `${delta.toString()} ${seriesUnitSymbol}`;
        else
            deltaText = delta.toString();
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
        energyMeterId:     series.energyMeterId,
        name:              series.name,
        measuringPoint:    series.measuringPoint,
        direction:         series.direction,
        independentOfEVSE: series.independentOfEVSE,
        meterResolved,
        ...(resolvedMeter?.calibrated !== undefined ? { calibrated: resolvedMeter.calibrated } : {}),
        status:            overallStatus,
        sampleCount:       series.values.length,
        ...(deltaText !== undefined ? { delta: deltaText } : {}),
        ...(chainValid !== undefined ? { chainValid } : {}),
        ...(monotonicValid !== undefined ? { monotonicValid } : {}),
        valueResults,
        findings:          seriesFindings
    };

}

/**
 * Verifies all M1 EV extension data attached to a charging session:
 * - `clockComparisons[]` time series (and `stationToMeterOffsetMs` when both controller & meter series exist)
 * - `evMeasurements[]` series (including V2G charge/discharge and auxiliary loads)
 *
 * Returns undefined when the session carries no EV extension data so base CTRs
 * remain completely untouched.
 */
export function verifySessionEVData(
    session:           IChargingSession,
    enclosingDocument: IChargeTransparencyRecord | chargyLib.JSONObject,
    options:           IEVMeasurementVerificationOptions = {}
): IEVSessionVerificationResult | undefined {

    const hasClock     = Array.isArray(session.clockComparisons)         && session.clockComparisons.length > 0;
    const hasEV        = Array.isArray(session.evMeasurements)           && session.evMeasurements.length > 0;
    const hasConfirm   = Array.isArray(session.evConfirmations)          && session.evConfirmations.length > 0;
    const hasScheduled = Array.isArray(session.scheduledReadingRequests) && session.scheduledReadingRequests.length > 0;
    const hasCP        = (session.legallyRelevantLogMessages ?? []).some(m => m.code === "CP_STATE_CHANGED");
    const hasRecon     = session.evReconciliation !== undefined;

    if (!hasClock && !hasEV && !hasConfirm && !hasScheduled && !hasCP && !hasRecon)
        return undefined;

    const docAsJSON = enclosingDocument as chargyLib.JSONObject;
    const findings  = new Array<IEVFinding>();

    let vehicleResolved: boolean | undefined = undefined;
    if (session.electricVehicleId !== undefined) {
        vehicleResolved = findVehicle(docAsJSON, session.electricVehicleId) !== undefined;
        if (!vehicleResolved) {
            findings.push({
                code:     "EV_VEHICLE_NOT_RESOLVED",
                severity: "warning",
                details:  `electricVehicleId '${session.electricVehicleId}' could not be resolved in electricVehicles[].`
            });
        }
    }

    const clockOptions: IClockComparisonVerificationOptions = {
        ...(options.publicKeys !== undefined ? { publicKeys: options.publicKeys } : {}),
        ...(options.clockOptions ?? {})
    };

    const clockComparisonResults = (session.clockComparisons ?? []).map(series => {
        const result = verifyClockComparisonSeries(series, docAsJSON, clockOptions);
        series.verificationResult = result;
        return result;
    });

    const controllerSeries = session.clockComparisons?.find(s => s.peerRole === "stationController");
    const meterSeries      = session.clockComparisons?.find(s => s.peerRole === "energyMeter");
    const stationToMeterOffset = controllerSeries !== undefined && meterSeries !== undefined
        ? computeStationToMeterOffset(controllerSeries, meterSeries) ?? undefined
        : undefined;

    const evMeasurementResults = (session.evMeasurements ?? []).map(series => {
        const result = verifyEVMeasurementSeries(series, docAsJSON, options);
        series.evVerificationResult = result;
        return result;
    });

    const evConfirmationResults = hasConfirm
        ? verifyEVConfirmations(
              session.evConfirmations ?? [],
              session,
              docAsJSON,
              options.publicKeys !== undefined ? { publicKeys: options.publicKeys } : {}
          )
        : undefined;

    const scheduledReadingResults = hasScheduled
        ? verifyScheduledReadingRequests(
              session.scheduledReadingRequests ?? [],
              session,
              docAsJSON,
              options.publicKeys !== undefined ? { publicKeys: options.publicKeys } : {}
          )
        : undefined;

    const controlPilotResult = hasCP
        ? verifyControlPilotEvents(
              session,
              docAsJSON,
              options.publicKeys !== undefined ? { publicKeys: options.publicKeys } : {}
          )
        : undefined;

    const reconciliationResult = verifyEVReconciliation(session, evMeasurementResults);

    let overallStatus: EVVerificationStatus = "valid";
    for (const cr of clockComparisonResults) {
        overallStatus = worstStatus(overallStatus, cr.status);
    }
    for (const mr of evMeasurementResults) {
        overallStatus = worstStatus(overallStatus, mr.status);
    }
    for (const conf of evConfirmationResults ?? []) {
        overallStatus = worstStatus(overallStatus, conf.status);
    }
    for (const sched of scheduledReadingResults ?? []) {
        overallStatus = worstStatus(overallStatus, sched.status);
    }
    if (controlPilotResult !== undefined)
        overallStatus = worstStatus(overallStatus, controlPilotResult.status);
    if (reconciliationResult !== undefined)
        overallStatus = worstStatus(overallStatus, reconciliationResult.status);

    if (findings.some(f => f.severity === "error"))
        overallStatus = "invalid";
    else if (findings.some(f => f.severity === "warning"))
        overallStatus = worstStatus(overallStatus, "warning");

    return {
        status: overallStatus,
        ...(session.electricVehicleId !== undefined ? { electricVehicleId: session.electricVehicleId } : {}),
        ...(vehicleResolved !== undefined ? { vehicleResolved } : {}),
        clockComparisonResults,
        ...(stationToMeterOffset    !== undefined ? { stationToMeterOffset }    : {}),
        evMeasurementResults,
        ...(evConfirmationResults   !== undefined ? { evConfirmationResults }   : {}),
        ...(scheduledReadingResults !== undefined ? { scheduledReadingResults } : {}),
        ...(controlPilotResult      !== undefined ? { controlPilotResult }      : {}),
        ...(reconciliationResult    !== undefined ? { reconciliationResult }    : {}),
        findings
    };

}

/** Builds a DOM-free presentation summary from a session's EV verification result. */
export function buildEVSessionDetailSummary(result: IEVSessionVerificationResult): IEVSessionDetailSummary {

    const confirmations = result.evConfirmationResults ?? [];
    const findingCodes  = new Set<string>();

    for (const f of result.findings)
        findingCodes.add(f.code);
    for (const cr of result.clockComparisonResults) {
        for (const f of cr.findings) findingCodes.add(f.code);
        for (const vr of cr.valueResults) for (const f of vr.findings) findingCodes.add(f.code);
    }
    for (const mr of result.evMeasurementResults) {
        for (const f of mr.findings) findingCodes.add(f.code);
        for (const vr of mr.valueResults) for (const f of vr.findings) findingCodes.add(f.code);
    }
    for (const c of confirmations) {
        for (const f of c.findings) findingCodes.add(f.code);
    }
    for (const sr of result.scheduledReadingResults ?? []) {
        for (const f of sr.findings) findingCodes.add(f.code);
    }
    for (const f of result.controlPilotResult?.findings ?? [])
        findingCodes.add(f.code);
    for (const f of result.reconciliationResult?.findings ?? [])
        findingCodes.add(f.code);
    for (const f of result.reconciliationResult?.charge?.findings ?? [])
        findingCodes.add(f.code);
    for (const f of result.reconciliationResult?.discharge?.findings ?? [])
        findingCodes.add(f.code);

    return {
        status:                    result.status,
        ...(result.electricVehicleId      !== undefined ? { electricVehicleId: result.electricVehicleId } : {}),
        clockSeriesCount:          result.clockComparisonResults.length,
        ...(result.stationToMeterOffset !== undefined ? { stationToMeterOffset: result.stationToMeterOffset } : {}),
        evSeriesCount:             result.evMeasurementResults.length,
        confirmationsCount:        confirmations.length,
        acceptedConfirmations:     confirmations.filter(c => c.decision === "accepted").length,
        rejectedConfirmations:     confirmations.filter(c => c.decision === "rejected").length,
        acknowledgedConfirmations: confirmations.filter(c => c.decision === "acknowledged").length,
        scheduledReadingsCount:    result.scheduledReadingResults?.length ?? 0,
        controlPilotEventsCount:   result.controlPilotResult?.events.length ?? 0,
        findingCodes:              [ ...findingCodes ]
    };

}
