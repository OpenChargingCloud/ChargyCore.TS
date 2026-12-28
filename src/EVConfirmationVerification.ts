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
import { stationEnergyJoules, stationReadingEnergy } from './EnergyQuantities';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { EDL40_OBIS, parseEDL40, type IEDL40MeasurementValue } from './EDL40';
import { PCDF_PREFIX, parsePCDFDocument, validatePCDFFields, type IPCDFMeasurementValue } from './PCDF';
import type { IOCMFMeasurementValue } from './OCMFTypes';
import * as chargyLib from './interfaces/chargyLib';
import type { IChargingSession } from './interfaces/IChargeTransparencyRecord';
import type {
    EVVerificationStatus,
    IEVConfirmation,
    IEVConfirmationVerificationResult,
    IEVFinding
} from './interfaces/IChargeTransparencyRecordEV';
import {
    computeCanonicalObjectHash,
    type IDocumentPublicKey
} from './DocumentSignatures';
import { parseMetrologicalEnergyToJoules } from './EVMetrologicalCBOR';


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

function sameTime(left: string, right: string): boolean {
    const tz = /(Z|[+-]\d{2}:?\d{2})$/i;
    if (!tz.test(left) || !tz.test(right))
        return false;
    const fraction = (value: string): string => (/\.(\d+)/.exec(value)?.[1] ?? "").slice(3).replace(/0+$/, "");
    return Date.parse(left) === Date.parse(right) && fraction(left) === fraction(right);
}

function matchStationReading(confirmation: IEVConfirmation, session: IChargingSession, findings: IEVFinding[]): boolean | undefined {
    if (session.measurements === undefined || session.measurements.length === 0) {
        findings.push({ code: "EV_CONFIRMATION_ORIGINAL_UNAVAILABLE", severity: "warning", details: "This original contains no station readings." });
        return undefined;
    }
    const ref = confirmation.stationReadingRef;
    const expected = parseMetrologicalEnergyToJoules(ref.reading);
    const matches = [];
    for (const measurement of session.measurements ?? []) {
        if (measurement.energyMeterId !== ref.energyMeterId || (ref.obis !== undefined && measurement.obis !== ref.obis))
            continue;
        for (const value of measurement.values) {
            const original = value as Partial<IOCMFMeasurementValue & IEDL40MeasurementValue & IPCDFMeasurementValue>;
            const pagination = value.paginationId ?? chargyLib.asString(chargyLib.asJSONObject(original.ocmfDocument?.payload)?.["PG"]) ?? original.pagination;
            if (!sameTime(ref.timestamp, value.timestamp)) continue;
            const actual = stationReadingEnergy(session, measurement, value);
            if (actual.issue)
                findings.push({ code: actual.issue, severity: "error", details: "Cannot interpret the referenced station register." });
            if (expected !== null && actual.joules !== null && expected.eq(actual.joules) &&
                (ref.paginationId === undefined || String(ref.paginationId) === String(pagination)) &&
                (ref.trigger === undefined || ref.trigger === (value.trigger ?? original.transaction)))
                matches.push({ original, measurement });
        }
    }

    const match = matches[0];
    if (!match || matches.length !== 1) return false;
    const [algorithm, digest] = (typeof ref.rawPayloadHash === "string" ? ref.rawPayloadHash : "").toLowerCase().split(":");
    const hash = algorithm === "sha256" ? sha256 : algorithm === "sha384" ? sha384 : algorithm === "sha512" ? sha512 : undefined;
    if (hash === undefined) {
        findings.push({ code: "EV_CONFIRMATION_HASH_UNSUPPORTED", severity: "warning", details: "Unsupported original-payload hash algorithm." });
        return undefined;
    }
    const documents = match.original;
    const formats = [documents.ocmfDocument && "OCMF", documents.edl40Document && "EDL40", documents.pcdfDocument && "PCDF"].filter(Boolean);
    const format = ref.rawPayloadFormat?.toUpperCase() ?? (formats.length === 1 ? formats[0] : undefined);
    const checkHash = (bytes: Uint8Array): boolean => {
        if (ref.rawPayloadHash.split(":").length === 2 && bytesToHex(hash(bytes)) === digest) return true;
        findings.push({ code: "EV_CONFIRMATION_HASH_MISMATCH", severity: "error", details: "The original bytes disagree with rawPayloadHash." });
        return false;
    };
    if (format !== undefined && !["OCMF", "OCMF-PAYLOAD", "PCDF", "EDL40"].includes(format)) {
        findings.push({ code: "EV_CONFIRMATION_FORMAT_UNSUPPORTED", severity: "warning", details: `Unsupported original-payload format '${format}'.` });
        return undefined;
    }
    try {
        if (format === "EDL40" && documents.edl40Document?.raw !== undefined) {
            const decoded = parseEDL40(documents.edl40Document.raw);
            if (!checkHash(decoded.signedData) || bytesToHex(decoded.serverId) !== ref.energyMeterId ||
                match.measurement.obis !== EDL40_OBIS || ref.trigger !== undefined ||
                (ref.paginationId !== undefined && String(decoded.pagination) !== String(ref.paginationId))) return false;
            const readings: [Date, bigint, number][] = decoded.variant === "ISA_EDL_40_P"
                ? [[decoded.startEcDate, decoded.startEcValue, decoded.startEcScaler], [decoded.actualEcDate, decoded.actualEcValue, decoded.actualEcScaler]]
                : [[decoded.meterDate, decoded.meterValue, decoded.scaler]];
            return readings.filter(([date, value, scale]) => {
                const energy = stationEnergyJoules(value.toString(), "Wh", scale);
                return sameTime(date.toISOString(), ref.timestamp) && energy !== null && expected?.eq(energy) === true;
            }).length === 1;
        }
        if (format === "PCDF" && documents.pcdfDocument?.raw !== undefined) {
            const decoded = parsePCDFDocument(documents.pcdfDocument.raw);
            if (!checkHash(new TextEncoder().encode(decoded.signedPayload))) return false;
            const data = validatePCDFFields(decoded.fields);
            const energy = stationEnergyJoules(data.readingValue, data.readingUnit, 0);
            return data.hardwareSerial === ref.energyMeterId && match.measurement.obis === PCDF_PREFIX &&
                   sameTime(data.stopTime, ref.timestamp) && ref.trigger === undefined && ref.paginationId === undefined &&
                   energy !== null && expected?.eq(energy) === true;
        }
        const doc = documents.ocmfDocument;
        const raw = doc?.raw;
        const payload = doc?.rawPayload;
        if ((format !== "OCMF" && format !== "OCMF-PAYLOAD") || raw === undefined || payload === undefined || !raw.startsWith(`OCMF|${payload}|`)) {
            findings.push({ code: "EV_CONFIRMATION_ORIGINAL_UNAVAILABLE", severity: "warning", details: "Original bytes for the referenced format are unavailable." });
            return undefined;
        }
        if (!checkHash(new TextEncoder().encode(format === "OCMF-PAYLOAD" ? payload : raw))) return false;
        chargyLib.parseJSONWithoutDuplicateKeys(payload);
        // Keep the numeric token from the hashed bytes, including values beyond binary64 precision.
        const original = chargyLib.asJSONObject(JSON.parse(payload, (key: string, value: unknown, context?: { source?: string }) =>
            key === "RV" && typeof value === "number" ? context?.source : value));
        if (!original || (original["MS"] ?? original["GS"]) !== ref.energyMeterId ||
            (ref.paginationId !== undefined && String(original["PG"]) !== String(ref.paginationId)) ||
            !Array.isArray(original["RD"])) return false;
        let reading: chargyLib.JSONObject = {};
        let count = 0;
        for (const item of original["RD"]) {
            reading = { ...reading, ...chargyLib.asJSONObject(item) };
            const time = String(reading["TM"]).split(" ")[0]?.replace(",", ".").replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
            const magnitude = reading["RV"];
            const unit = reading["RU"];
            if (time === undefined || !sameTime(time, ref.timestamp) || (reading["RI"] ?? "?") !== match.measurement.obis ||
                (ref.trigger !== undefined && reading["TX"] !== ref.trigger) || typeof unit !== "string" ||
                (typeof magnitude !== "string" && typeof magnitude !== "number")) continue;
            const energy = stationEnergyJoules(magnitude, unit, 0);
            if (energy !== null && expected?.eq(energy) === true) count++;
        }
        return count === 1;
    } catch {
        return false;
    }
}

function matchEVReading(confirmation: IEVConfirmation, session: IChargingSession): boolean | undefined {
    const ref = confirmation.evReadingRef;
    if (ref === undefined) return undefined;
    const expected = parseMetrologicalEnergyToJoules(ref.reading);
    let count = 0;
    for (const series of session.evMeasurements ?? []) {
        if (series.energyMeterId !== ref.energyMeterId || (series.electricVehicleId !== undefined &&
            confirmation.electricVehicleId !== undefined && series.electricVehicleId !== confirmation.electricVehicleId)) continue;
        for (const value of series.values) {
            const actual = parseMetrologicalEnergyToJoules(value.value);
            if (sameTime(ref.timestamp, value.timestamp) && (ref.paginationId === undefined || String(ref.paginationId) === String(value.paginationId)) &&
                actual !== null && expected?.eq(actual) === true) count++;
        }
    }
    return count === 1;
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

        if (confirmation.clockComparisonSeriesId !== undefined) {
            const clocks = session.clockComparisons?.filter(s => s["@id"] === confirmation.clockComparisonSeriesId &&
                (confirmation.clockId === undefined || s.evClock.clockId === confirmation.clockId));
            if (clocks?.length !== 1)
                findings.push({ code: "EV_CONFIRMATION_CLOCK_UNRESOLVED", severity: "warning", details: "Referenced clock comparison does not uniquely identify the confirmation clock." });
        }
        // Reading reference checks
        const stationReadingMatched = matchStationReading(confirmation, session, findings);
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
        const policy = {
            receipt: "confirmation", issuer: "electricVehicle",
            referencesValid: confirmation.electricVehicleId === undefined || session.electricVehicleId === undefined || confirmation.electricVehicleId === session.electricVehicleId,
            context: createEVSignatureContext("confirmation", session)
        } as const;
        const signatureVerification = verifyEVSignatures(
            entryAsJSON,
            enclosingDocument,
            "signatures",
            options.publicKeys, policy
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
                ? verifyEVSignatures(
                      entryAsJSON,
                      enclosingDocument,
                      "stationCountersignatures",
                      options.publicKeys, policy, signatureVerification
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

        if (confirmation.countersignatureStatus === "countersigned" && countersignatureVerification === undefined) {
            hasError = true;
            findings.push({
                code: "EV_CONFIRMATION_COUNTERSIGNATURE_ABSENT", severity: "error",
                details: "The confirmation claims a station countersignature but contains none."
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

        recordEVSignatureFindings(findings, signatureVerification, countersignatureVerification);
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
