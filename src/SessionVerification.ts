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

import { SessionVerificationResult as Session, VerificationResult as Reading } from "./interfaces/chargyInterfaces";
import type { ISessionVerificationDimensions, TotalEnergyPlausibility } from "./interfaces/chargyInterfaces";
import type { IChargingSession, IMeasurementValue } from "./interfaces/IChargeTransparencyRecord";
import type { IEVSessionVerificationResult } from "./interfaces/IChargeTransparencyRecordEV";
import type { IOCMFMeasurementValue } from "./OCMF";

export const ocmfSessionContext: string = "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json";
export const chargePointSessionContext: string = "https://open.charging.cloud/contexts/SessionSignatureFormats/ChargePointCrypt01+json";

// Only compare instants with explicit offsets and at most millisecond precision.
// Date.parse alone accepts local times and normalizes dates such as February 30.
function instant(timestamp: string): number | undefined {
    if (typeof timestamp !== "string" ||
        !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:[.,]\d{1,3})?(?:Z|[+-]\d\d:?\d\d)$/.test(timestamp))
        return undefined;
    const time = Date.parse(timestamp.replace(",", "."));
    const day = timestamp.slice(0, 10);
    if (!Number.isFinite(time) || new Date(day).toISOString().slice(0, 10) !== day)
        return undefined;
    return time;
}

function timestampOrder(values: readonly IMeasurementValue[]): ISessionVerificationDimensions["timestampOrder"] {
    let previous: number | undefined;
    let comparable = values.length >= 2;
    for (const value of values) {
        const time = instant(value.timestamp);
        if (time === undefined) comparable = false;
        else {
            if (previous !== undefined && time <= previous) return "non-increasing";
            previous = time;
        }
    }
    return comparable ? "increasing" : "not-evaluated";
}

// OCMF TX has four specific termination reasons in addition to E.
const stopCodes = new Set(["E", "L", "R", "A", "P"]);
function ocmfBoundaries(values: readonly IMeasurementValue[]): ISessionVerificationDimensions["completeness"] {
    if (values.length < 2) return "incomplete";
    const readings = values as readonly IOCMFMeasurementValue[];
    if (readings.every(value => value.transaction === undefined)) return "not-evaluated";
    if (readings[0]?.transaction !== "B" || !stopCodes.has(readings.at(-1)?.transaction ?? ""))
        return "incomplete";
    let unknown = false;
    for (let i = 1; i < readings.length - 1; i++) {
        const tx = readings[i]?.transaction;
        if (tx === undefined) unknown = true;
        else if (tx === "B" || stopCodes.has(tx)) return "incomplete";
    }
    return unknown ? "not-evaluated" : "complete";
}

function publicKeyStatus(status: Session, statuses: ReadonlySet<Reading>, conflict: boolean,
                         validReadings: number): ISessionVerificationDimensions["publicKey"] {
    if (conflict) return "conflict";
    if (statuses.has(Reading.InvalidPublicKey) || status === Session.InvalidPublicKey) return "invalid";
    if (statuses.has(Reading.UnknownPublicKeyFormat) || status === Session.UnknownPublicKeyFormat) return "unsupported";
    if (statuses.has(Reading.PublicKeyNotFound) || status === Session.PublicKeyNotFound) return "missing";
    return validReadings > 0 || status === Session.ValidSignature ? "used" : "not-evaluated";
}

function signatureStatus(status: Session, scope: ISessionVerificationDimensions["signatureScope"],
                         readings: ISessionVerificationDimensions["readings"]): ISessionVerificationDimensions["signature"] {
    // ChargePoint signs the session. Its readings deliberately carry NoOperation or position markers.
    if (scope === "session") {
        if (status === Session.ValidSignature) return "valid";
        if (status === Session.InvalidSignature) return "invalid";
        return "not-evaluated";
    }
    // Several format verifiers collapse missing keys or rejected measurements into
    // InvalidSignature. Use the actual reading outcomes for reading-based formats.
    if (scope === "unknown") return "not-evaluated";
    if (readings.invalid > 0) return "invalid";
    if (readings.valid === 0) return "not-evaluated";
    return readings.notEvaluated > 0 || status === Session.InvalidSignature ? "partial" : "valid";
}

/** Shared by the session verifier and the report reader's consistency check. */
export function readingOutcome(status: Reading | null): keyof ISessionVerificationDimensions["readings"] {
    switch (status) {
        case Reading.ValidSignature:
        case Reading.ValidStartValue:
        case Reading.ValidIntermediateValue:
        case Reading.ValidStopValue:
            return "valid";
        case Reading.InvalidSignature:
        case Reading.InvalidStartValue:
        case Reading.InvalidIntermediateValue:
        case Reading.InvalidStopValue:
            return "invalid";
        default:
            return "notEvaluated";
    }
}

/** Internal projection. Only call after clearing imported results and running both verifiers. */
export function sessionVerificationDimensions(
    session:             IChargingSession,
    verifierStatus:      Session,
    energy:              TotalEnergyPlausibility,
    conflictingMeterIds: ReadonlySet<string>,
    ev:                  IEVSessionVerificationResult | undefined
): ISessionVerificationDimensions {
    const measurements = session.measurements ?? [];
    const ocmf = session["@context"] === ocmfSessionContext;
    const format = verifierStatus === Session.UnknownSessionFormat ? "unknown" :
                   verifierStatus === Session.InvalidSessionFormat ? "invalid" : "recognized";
    const signatureScope = session["@context"] === chargePointSessionContext ? "session" :
                           format === "unknown" ? "unknown" : "readings";
    const readings = { valid: 0, invalid: 0, notEvaluated: 0 };
    const statuses = new Set<Reading>();
    let conflict = false;
    let completeness: ISessionVerificationDimensions["completeness"] =
        verifierStatus === Session.AtLeastTwoMeasurementsRequired ? "incomplete" :
        ocmf && measurements.length > 0 ? "complete" : "not-evaluated";
    let order: ISessionVerificationDimensions["timestampOrder"] =
        measurements.length === 0 ? "not-evaluated" : "increasing";

    for (const measurement of measurements) {
        if (conflictingMeterIds.has(measurement.energyMeterId)) conflict = true;
        if (ocmf && completeness !== "incomplete") {
            const series = ocmfBoundaries(measurement.values);
            if (series !== "complete") completeness = series;
        }
        const sequence = timestampOrder(measurement.values);
        if (sequence === "non-increasing" || order === "increasing") order = sequence;

        for (const value of measurement.values) {
            const status = value.result?.status ?? Reading.Unvalidated;
            statuses.add(status);
            readings[readingOutcome(status)]++;
        }
    }

    const hasOnlyUnevaluatedDcc = ev?.dccVerification?.status === "not-evaluated" &&
        ev.clockComparisonResults.length === 0 &&
        ev.evMeasurementResults.length === 0 &&
        (ev.evConfirmationResults?.length ?? 0) === 0 &&
        (ev.scheduledReadingResults?.length ?? 0) === 0 &&
        ev.controlPilotResult === undefined &&
        ev.reconciliationResult === undefined;

    return {
        verifierStatus, format, signatureScope,
        signature: signatureStatus(verifierStatus, signatureScope, readings),
        readings,
        publicKey: publicKeyStatus(verifierStatus, statuses, conflict, readings.valid),
        keyTrust: "not-evaluated",
        completeness,
        timestampOrder: order,
        totalEnergyPlausibility: energy,
        ev: hasOnlyUnevaluatedDcc ? "not-evaluated" : (ev?.status ?? "not-evaluated"),
        evReconciliation: {
            charge: ev?.reconciliationResult?.charge?.verdict ?? "not-evaluated",
            discharge: ev?.reconciliationResult?.discharge?.verdict ?? "not-evaluated"
        }
    };
}
