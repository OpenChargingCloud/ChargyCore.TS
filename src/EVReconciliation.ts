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
import type * as chargyLib from './interfaces/chargyLib';
import type { IChargingSession, IMeasurement } from './interfaces/IChargeTransparencyRecord';
import type {
    ControlPilotMilestone,
    EVVerificationStatus,
    IClockComparisonSeries,
    ICPMilestoneComparison,
    ICPSessionEventsVerificationResult,
    ICPStateEventRecord,
    IEVDirectionReconciliationVerification,
    IEVFinding,
    IEVMeasurementSeriesVerificationResult,
    IEVReconciliationVerificationResult
} from './interfaces/IChargeTransparencyRecordEV';
import {
    verifyEmbeddedSignaturesWithProperty,
    type IDocumentPublicKey
} from './DocumentSignatures';
import { alignEVTimestampToPeer } from './EVClockAlignment';
import {
    formatKWhAsMetrologicalText,
    formatMsAsMetrologicalText,
    parseMetrologicalEnergyToKWh
} from './EVMetrologicalCBOR';


export interface IControlPilotVerificationOptions {
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?: readonly IDocumentPublicKey[] | undefined;
}

const knownMilestones: ReadonlySet<string> = new Set([
    "plugIn",
    "chargingStart",
    "chargingPaused",
    "chargingEnd",
    "unplug",
    "fault"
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

function convertToKWh(value: Decimal, unit: string | undefined): Decimal | null {

    if (unit === undefined || unit === "kWh")
        return value;

    if (unit === "Wh")
        return value.div(1000);

    if (unit === "MWh")
        return value.mul(1000);

    return null;

}

function computeStationSeriesDeltaKWh(measurement: IMeasurement): Decimal | null {

    if (measurement.values.length < 2)
        return null;

    const first = measurement.values[0];
    const last  = measurement.values[measurement.values.length - 1];
    if (first === undefined || last === undefined)
        return null;

    try {
        const dFirst = first.value instanceof Decimal ? first.value : new Decimal(first.value);
        const dLast  = last.value  instanceof Decimal ? last.value  : new Decimal(last.value);
        const rawDelta = dLast.minus(dFirst);
        const scale    = measurement.alreadyScaled === true ? 0 : measurement.scale;
        const scaled   = scale === 0 ? rawDelta : rawDelta.mul(new Decimal(10).pow(scale));
        return convertToKWh(scaled, measurement.unit);
    } catch {
        return null;
    }

}

function findStationEnergyDeltaKWh(session: IChargingSession, direction: "charge" | "discharge"): Decimal | undefined {

    for (const m of session.measurements ?? []) {
        const isCharge    = direction === "charge" &&
                            (m.obis.includes("1.8.0") || m.name === "ENERGY_TOTAL" || m.name === "ENERGY_CHARGED");
        const isDischarge = direction === "discharge" &&
                            (m.obis.includes("2.8.0") || m.name === "ENERGY_DISCHARGED" || m.name === "BPT_ENERGY_DISCHARGED");

        if (isCharge || isDischarge) {
            const delta = computeStationSeriesDeltaKWh(m);
            if (delta !== null)
                return delta;
        }
    }

    return undefined;

}

function pickPrimaryEVResult(
    evResults: readonly IEVMeasurementSeriesVerificationResult[],
    direction: "charge" | "discharge"
): IEVMeasurementSeriesVerificationResult | undefined {

    const matching = evResults.filter(r => r.direction === direction);
    if (matching.length === 0)
        return undefined;

    // Prefer closest measuring point to the transfer point: referenceMeter > inlet > obcInput > bms
    const priority: ReadonlyArray<string> = [ "referenceMeter", "inlet", "obcInput", "bms" ];
    for (const point of priority) {
        const found = matching.find(r => r.measuringPoint === point);
        if (found !== undefined)
            return found;
    }

    return matching[0];

}

/**
 * Reconciles station energy registers against EV measurement series separately
 * per direction (`charge` and `discharge` for V2G) and tracks `EV_ENERGY_AUXILIARY`.
 * Non-calibrated consumer EV sensors are reported honestly without overriding
 * legally verified station meters.
 */
export function verifyEVReconciliation(
    session:              IChargingSession,
    evMeasurementResults: readonly IEVMeasurementSeriesVerificationResult[]
): IEVReconciliationVerificationResult | undefined {

    if (evMeasurementResults.length === 0 && session.evReconciliation === undefined)
        return undefined;

    const findings = new Array<IEVFinding>();

    const auxResult = evMeasurementResults.find(r => r.direction === "auxiliary");
    const auxiliaryEnergyKWh = auxResult?.delta !== undefined
                                   ? parseMetrologicalEnergyToKWh(auxResult.delta) ?? undefined
                                   : undefined;

    const buildDirection = (direction: "charge" | "discharge"): IEVDirectionReconciliationVerification | undefined => {

        const evRes       = pickPrimaryEVResult(evMeasurementResults, direction);
        const stationKWh  = findStationEnergyDeltaKWh(session, direction);
        const declaredDir = session.evReconciliation?.directions[direction];

        if (evRes === undefined && declaredDir === undefined)
            return undefined;

        const dirFindings = new Array<IEVFinding>();
        const evEnergyKWh = evRes?.delta !== undefined
                                ? parseMetrologicalEnergyToKWh(evRes.delta) ?? undefined
                                : undefined;

        const differenceKWh = stationKWh !== undefined && evEnergyKWh !== undefined
                                  ? stationKWh.minus(evEnergyKWh)
                                  : undefined;

        const independentOfEVSE = evRes?.independentOfEVSE ?? false;
        const calibrated        = evRes?.calibrated === true;

        let status: EVVerificationStatus = evRes?.status ?? "unsigned";

        if (!independentOfEVSE) {
            status = worstStatus(status, "warning");
            dirFindings.push({
                code:     "RECONCILIATION_NOT_INDEPENDENT",
                severity: "warning",
                details:  `EV ${direction} measurement is not fully independent of the station (independentOfEVSE=false).`
            });
        }

        if (!calibrated) {
            dirFindings.push({
                code:     "RECONCILIATION_EV_UNCALIBRATED",
                severity: "informational",
                details:  `EV ${direction} sensor is not a legally verified measuring instrument; comparison is corroborating evidence only.`
            });
        }

        let declaredResidual: string | undefined = undefined;
        if (declaredDir?.residual !== undefined) {
            const parsedRes = parseMetrologicalEnergyToKWh(declaredDir.residual);
            if (parsedRes !== null) {
                declaredResidual = formatKWhAsMetrologicalText(parsedRes);
            } else {
                dirFindings.push({
                    code:     "RECONCILIATION_INVALID_RESIDUAL",
                    severity: "warning",
                    details:  `Could not parse declared residual '${declaredDir.residual}'.`
                });
            }
        }

        if (declaredDir?.verdict === "deviation") {
            status = worstStatus(status, "warning");
            dirFindings.push({
                code:     "RECONCILIATION_DEVIATION_REPORTED",
                severity: "warning",
                details:  `Vehicle reconciliation reported a '${direction}' deviation beyond the uncertainty band.`
            });
        }

        return {
            direction,
            ...(stationKWh         !== undefined ? { stationEnergy: formatKWhAsMetrologicalText(stationKWh) }              : {}),
            ...(evEnergyKWh        !== undefined ? { evEnergy: formatKWhAsMetrologicalText(evEnergyKWh) }                  : {}),
            ...(auxiliaryEnergyKWh !== undefined ? { evAuxiliaryEnergy: formatKWhAsMetrologicalText(auxiliaryEnergyKWh) }  : {}),
            ...(differenceKWh      !== undefined ? { difference: formatKWhAsMetrologicalText(differenceKWh) }              : {}),
            ...(declaredResidual   !== undefined ? { declaredResidual }                                                    : {}),
            independentOfEVSE,
            calibrated,
            status,
            findings: dirFindings
        };

    };

    const charge    = buildDirection("charge");
    const discharge = buildDirection("discharge");

    if (charge === undefined && discharge === undefined && auxiliaryEnergyKWh === undefined)
        return undefined;

    let status: EVVerificationStatus = "valid";
    if (charge !== undefined)
        status = worstStatus(status, charge.status);
    if (discharge !== undefined)
        status = worstStatus(status, discharge.status);

    return {
        status,
        ...(charge             !== undefined ? { charge }                                                             : {}),
        ...(discharge          !== undefined ? { discharge }                                                          : {}),
        ...(auxiliaryEnergyKWh !== undefined ? { auxiliaryEnergy: formatKWhAsMetrologicalText(auxiliaryEnergyKWh) }   : {}),
        findings
    };

}

/**
 * Extracts and verifies `CP_STATE_CHANGED` Control Pilot lifecycle events
 * from `session.legallyRelevantLogMessages[]` (EV and EVSE), aligns EV
 * timestamps onto the station clock when `clockComparisons[]` is present,
 * and compares matching milestones (`plugIn`, `chargingStart`, `chargingEnd`, `unplug`).
 */
export function verifyControlPilotEvents(
    session:           IChargingSession,
    enclosingDocument: chargyLib.JSONObject,
    options:           IControlPilotVerificationOptions = {}
): ICPSessionEventsVerificationResult | undefined {

    const logMessages = session.legallyRelevantLogMessages ?? [];
    const cpMessages  = logMessages.filter(msg => msg.code === "CP_STATE_CHANGED");

    if (cpMessages.length === 0)
        return undefined;

    const clockSeries: IClockComparisonSeries | undefined =
        session.clockComparisons?.find(s => s.peerRole === "stationController") ??
        session.clockComparisons?.find(s => s.peerRole === "energyMeter");

    const events   = new Array<ICPStateEventRecord>();
    const findings = new Array<IEVFinding>();
    let overallStatus: EVVerificationStatus = "valid";

    for (const msg of cpMessages) {

        const msgAsJSON = msg as unknown as chargyLib.JSONObject;
        const data      = msg.data ?? {};

        const rawRole   = typeof data["issuerRole"] === "string" ? data["issuerRole"] : "unknown";
        const issuerRole: "electricVehicle" | "chargingStation" | "unknown" =
            rawRole === "electricVehicle" || rawRole === "chargingStation"
                ? rawRole
                : "unknown";

        const rawMilestone = typeof data["milestone"] === "string" ? data["milestone"] : undefined;
        const milestone: ControlPilotMilestone | undefined =
            rawMilestone !== undefined && knownMilestones.has(rawMilestone)
                ? rawMilestone as ControlPilotMilestone
                : undefined;

        const signatureVerification = verifyEmbeddedSignaturesWithProperty(
            msgAsJSON,
            enclosingDocument,
            "signatures",
            options.publicKeys
        );

        if (signatureVerification.status === "noneValid" || signatureVerification.status === "someValid") {
            overallStatus = "invalid";
            findings.push({
                code:     "CP_EVENT_SIGNATURE_INVALID",
                severity: "error",
                details:  `CP_STATE_CHANGED event at '${msg.timestamp}' failed signature verification ('${signatureVerification.status}').`
            });
        } else if (signatureVerification.status === "unsigned") {
            overallStatus = worstStatus(overallStatus, "unsigned");
        }

        const alignedTimestamp = issuerRole === "electricVehicle" && clockSeries !== undefined
                                     ? alignEVTimestampToPeer(msg.timestamp, clockSeries) ?? undefined
                                     : undefined;

        const eventId       = typeof msgAsJSON["@id"] === "string" ? msgAsJSON["@id"] : undefined;
        const previousState = typeof data["previousState"] === "string" ? data["previousState"] : undefined;
        const currentState  = typeof data["currentState"]  === "string" ? data["currentState"]  : undefined;
        const clockId       = typeof data["clockId"]       === "string" ? data["clockId"]       : undefined;

        events.push({
            ...(eventId          !== undefined ? { eventId }          : {}),
            issuerRole,
            timestamp:           msg.timestamp,
            ...(alignedTimestamp !== undefined ? { alignedTimestamp } : {}),
            ...(previousState    !== undefined ? { previousState }    : {}),
            ...(currentState     !== undefined ? { currentState }     : {}),
            ...(milestone        !== undefined ? { milestone }        : {}),
            ...(clockId          !== undefined ? { clockId }          : {}),
            signatureVerification
        });

    }

    // Pair EVSE vs EV milestones
    const milestones: ReadonlyArray<ControlPilotMilestone> = [
        "plugIn",
        "chargingStart",
        "chargingPaused",
        "chargingEnd",
        "unplug",
        "fault"
    ];

    const milestoneComparisons = new Array<ICPMilestoneComparison>();

    for (const milestone of milestones) {
        const stationEvent = events.find(e => e.milestone === milestone && e.issuerRole === "chargingStation");
        const evEvent      = events.find(e => e.milestone === milestone && e.issuerRole === "electricVehicle");

        if (stationEvent === undefined && evEvent === undefined)
            continue;

        let differenceMs: Decimal | undefined = undefined;
        if (stationEvent !== undefined && evEvent !== undefined) {
            const stMs = Date.parse(stationEvent.timestamp);
            const evMs = Date.parse(evEvent.alignedTimestamp ?? evEvent.timestamp);
            if (Number.isFinite(stMs) && Number.isFinite(evMs))
                differenceMs = new Decimal(stMs - evMs);
        }

        milestoneComparisons.push({
            milestone,
            ...(stationEvent !== undefined ? { stationTimestamp: stationEvent.timestamp } : {}),
            ...(evEvent      !== undefined ? { evTimestamp: evEvent.timestamp }           : {}),
            ...(evEvent?.alignedTimestamp !== undefined ? { evAlignedTimestamp: evEvent.alignedTimestamp } : {}),
            ...(differenceMs !== undefined ? { difference: formatMsAsMetrologicalText(differenceMs) } : {})
        });
    }

    return {
        status: overallStatus,
        events,
        milestoneComparisons,
        findings
    };

}
