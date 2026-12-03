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
import type { IChargingSession } from './interfaces/IChargeTransparencyRecord';
import type {
    EVVerificationStatus,
    IEVConfirmation,
    IEVConfirmationVerificationResult,
    IEVFinding
} from './interfaces/IChargeTransparencyRecordEV';
import {
    computeCanonicalObjectHash,
    verifyEmbeddedSignaturesWithProperty,
    type IDocumentPublicKey
} from './DocumentSignatures';
import { parseMetrologicalEnergyToKWh } from './EVMetrologicalCBOR';


export interface IEVConfirmationVerificationOptions {
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?: readonly IDocumentPublicKey[] | undefined;
}

const confirmationHashExcludedProperties: ReadonlyArray<string> = [
    "stationCountersignatures",
    "verificationResult",
    "result",
    "errors",
    "warnings"
];

function readingMatchesMeasurementValue(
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

function matchStationReading(confirmation: IEVConfirmation, session: IChargingSession): boolean | undefined {

    const measurements = session.measurements;
    if (!Array.isArray(measurements) || measurements.length === 0)
        return undefined;

    const ref = confirmation.stationReadingRef;
    for (const measurement of measurements) {
        if (measurement.energyMeterId !== ref.energyMeterId)
            continue;

        for (const value of measurement.values) {
            const paginationMatches = ref.paginationId !== undefined &&
                                      value.paginationId !== undefined &&
                                      String(value.paginationId) === String(ref.paginationId);
            const valueMatches      = readingMatchesMeasurementValue(ref.reading, value.value, measurement.unit);

            if (paginationMatches && valueMatches)
                return true;

            if (ref.paginationId === undefined && value.timestamp === ref.timestamp && valueMatches)
                return true;
        }
    }

    return false;

}

function matchEVReading(confirmation: IEVConfirmation, session: IChargingSession): boolean | undefined {

    const ref = confirmation.evReadingRef;
    if (ref === undefined)
        return undefined;

    const evMeasurements = session.evMeasurements;
    if (!Array.isArray(evMeasurements) || evMeasurements.length === 0)
        return false;

    for (const measurement of evMeasurements) {
        if (measurement.energyMeterId !== ref.energyMeterId)
            continue;

        for (const value of measurement.values) {
            const paginationMatches = ref.paginationId !== undefined &&
                                      value.paginationId !== undefined &&
                                      String(value.paginationId) === String(ref.paginationId);
            const refKWh            = parseMetrologicalEnergyToKWh(ref.reading);
            const valKWh            = parseMetrologicalEnergyToKWh(value.value);
            const valueMatches      = refKWh !== null && valKWh !== null && refKWh.eq(valKWh);

            if (paginationMatches && valueMatches)
                return true;

            if (ref.paginationId === undefined && value.timestamp === ref.timestamp && valueMatches)
                return true;
        }
    }

    return false;

}

/**
 * Verifies all digitally signed EV confirmations (`session.evConfirmations[]`):
 * - Distinguishes `"accepted"`, `"rejected"`, and receipt-only `"acknowledged"`
 * - Enforces mandatory `errorCode` when `decision === "rejected"`
 * - Verifies `previousConfirmationHash` chain and monotonic `sequenceNumber`
 *   to detect omitted rejections
 * - Cross-checks `stationReadingRef` against `session.measurements[]` and
 *   `evReadingRef` against `session.evMeasurements[]`
 * - Verifies RFC 8785 JCS `signatures` and optional `stationCountersignatures`
 */
export function verifyEVConfirmations(
    confirmations:     readonly IEVConfirmation[],
    session:           IChargingSession,
    enclosingDocument: chargyLib.JSONObject,
    options:           IEVConfirmationVerificationOptions = {}
): Array<IEVConfirmationVerificationResult> {

    const results = new Array<IEVConfirmationVerificationResult>();
    let previousHash: string | null = null;
    let previousSeq: number | undefined = undefined;

    for (let index = 0; index < confirmations.length; index++) {

        const confirmation = confirmations[index];
        if (confirmation === undefined)
            continue;

        const findings = new Array<IEVFinding>();
        let hasError   = false;
        let hasWarning = false;

        // Decision semantics
        if (confirmation.decision === "rejected") {
            if (confirmation.errorCode === undefined || confirmation.errorCode.trim() === "") {
                hasError = true;
                findings.push({
                    code:     "EV_CONFIRMATION_MISSING_ERROR_CODE",
                    severity: "error",
                    details:  `Rejected EV confirmation '${confirmation["@id"]}' must carry a non-empty errorCode.`
                });
            }
        } else if (confirmation.decision === "acknowledged") {
            findings.push({
                code:     "EV_CONFIRMATION_RECEIPT_ONLY",
                severity: "informational",
                details:  `EV confirmation '${confirmation["@id"]}' is receipt-only ('acknowledged') and does not confirm measurement correctness.`
            });
        }

        // Sequence number monotonicity (detects dropped confirmations)
        if (confirmation.sequenceNumber !== undefined) {
            if (previousSeq !== undefined && confirmation.sequenceNumber !== previousSeq + 1) {
                hasError = true;
                findings.push({
                    code:     "EV_CONFIRMATION_SEQUENCE_GAP",
                    severity: "error",
                    details:  `Confirmation sequence jumped from ${previousSeq} to ${confirmation.sequenceNumber} at '${confirmation["@id"]}'.`
                });
            }
            previousSeq = confirmation.sequenceNumber;
        }

        const entryAsJSON = confirmation as unknown as chargyLib.JSONObject;

        // Hash-chain verification (when previousConfirmationHash is used)
        let chainValid: boolean | undefined = undefined;
        if (index === 0) {
            if (confirmation.previousConfirmationHash === null) {
                chainValid = true;
            } else if (typeof confirmation.previousConfirmationHash === "string" && confirmation.previousConfirmationHash !== "") {
                // Non-null hash on first confirmation in array indicates an earlier confirmation is missing!
                chainValid = false;
                hasWarning = true;
                findings.push({
                    code:     "EV_CONFIRMATION_CHAIN_TRUNCATED_HEAD",
                    severity: "warning",
                    details:  `First EV confirmation '${confirmation["@id"]}' references an earlier confirmation hash '${confirmation.previousConfirmationHash}' that is not present in this CTR.`
                });
            }
        } else if (confirmation.previousConfirmationHash !== undefined) {
            const actualHash = typeof confirmation.previousConfirmationHash === "string"
                                   ? confirmation.previousConfirmationHash.toLowerCase()
                                   : null;
            chainValid = previousHash !== null && actualHash === previousHash;
            if (!chainValid) {
                hasError = true;
                findings.push({
                    code:     "EV_CONFIRMATION_CHAIN_BROKEN",
                    severity: "error",
                    details:  `Confirmation '${confirmation["@id"]}' previousConfirmationHash '${String(confirmation.previousConfirmationHash)}' does not match preceding hash '${String(previousHash)}'.`
                });
            }
        }

        previousHash = computeCanonicalObjectHash(entryAsJSON, confirmationHashExcludedProperties);

        // Reading reference checks
        const stationReadingMatched = matchStationReading(confirmation, session);
        if (stationReadingMatched === false) {
            hasError = true;
            findings.push({
                code:     "EV_CONFIRMATION_STATION_READING_NOT_FOUND",
                severity: "error",
                details:  `stationReadingRef (meter '${confirmation.stationReadingRef.energyMeterId}', reading '${confirmation.stationReadingRef.reading}') was not found in session.measurements[].`
            });
        }

        const evReadingMatched = matchEVReading(confirmation, session);
        if (evReadingMatched === false) {
            hasWarning = true;
            findings.push({
                code:     "EV_CONFIRMATION_EV_READING_NOT_FOUND",
                severity: "warning",
                details:  `evReadingRef (meter '${confirmation.evReadingRef?.energyMeterId ?? ""}') was not found in session.evMeasurements[].`
            });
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
                code:     "EV_CONFIRMATION_SIGNATURE_INVALID",
                severity: "error",
                details:  `EV confirmation '${confirmation["@id"]}' signature verification returned '${signatureVerification.status}'.`
            });
        }

        // Optional station countersignatures (cover EV's `signatures` too!)
        const countersignatureVerification =
            confirmation.stationCountersignatures !== undefined && confirmation.stationCountersignatures.length > 0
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
                code:     "EV_CONFIRMATION_COUNTERSIGNATURE_INVALID",
                severity: "warning",
                details:  `Station countersignature on '${confirmation["@id"]}' returned '${countersignatureVerification.status}'.`
            });
        }

        if (confirmation.countersignatureStatus === "refused" || confirmation.countersignatureStatus === "timeout") {
            hasWarning = true;
            findings.push({
                code:     "EV_CONFIRMATION_COUNTERSIGNATURE_MISSING",
                severity: "warning",
                details:  `Station countersignature status is '${confirmation.countersignatureStatus}' on '${confirmation["@id"]}'.`
            });
        }

        const status: EVVerificationStatus =
            hasError
                ? "invalid"
                : hasWarning
                    ? "warning"
                    : signatureVerification.status === "allValid"
                        ? "valid"
                        : "unsigned";

        results.push({
            confirmationId: confirmation["@id"],
            index,
            ...(confirmation.sequenceNumber !== undefined ? { sequenceNumber: confirmation.sequenceNumber } : {}),
            decision:       confirmation.decision,
            ...(confirmation.errorCode   !== undefined ? { errorCode:   confirmation.errorCode }   : {}),
            ...(confirmation.errorUrn    !== undefined ? { errorUrn:    confirmation.errorUrn }    : {}),
            ...(confirmation.description !== undefined ? { description: confirmation.description } : {}),
            status,
            ...(stationReadingMatched !== undefined ? { stationReadingMatched } : {}),
            ...(evReadingMatched      !== undefined ? { evReadingMatched }      : {}),
            ...(chainValid            !== undefined ? { chainValid }            : {}),
            signatureVerification,
            ...(countersignatureVerification !== undefined ? { countersignatureVerification } : {}),
            findings
        });

    }

    return results;

}
