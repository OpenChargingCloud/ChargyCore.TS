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

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Decimal } from "decimal.js";
import packageInfo from "../package.json";
import { Chargy } from "./chargy";
import type { IDocumentPublicKey } from "./DocumentSignatures";
import { stationDeltaEnergy, stationEnergyDirection, stationReadingEnergy } from "./EnergyQuantities";
import { buildEVSessionDetailSummary } from "./EVMeasurementVerification";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import { IsAChargeTransparencyRecord, type IChargingSession, type IMeasurement } from "./interfaces/IChargeTransparencyRecord";
import { isISessionCryptoResult1, SessionVerificationResult, VerificationResult, type IError, type IFileInfo, type IValidationRules } from "./interfaces/chargyInterfaces";
import type { IOCMFMeasurementValue } from "./OCMF";
import { ocmfSessionContext } from "./SessionVerification";
import { snapshotKeyPolicy, type MeterKeyPolicy } from "./EmbeddedEvidence";
import { normalizeBalancePolicy } from "./MeasurementUncertainty";
import {
    parseVerificationReport, serializeVerificationReport, verificationReportContext, verificationReportContextV2, verificationReportContextV3, verificationReportContextV4,
    type IVerificationReport, type IVerificationReportMeasurement, type IVerificationReportReading, type IVerificationReportSession
} from "./VerificationReportSchema";

/** Name and version of this chargy-core build as recorded in every report. */
export const verificationSoftware: { readonly name: string; readonly version: string } =
    Object.freeze({ name: packageInfo.name, version: packageInfo.version });

export interface IVerificationReportOptions {
    readonly validationRules?: IValidationRules;
    readonly evPublicKeys?: readonly IDocumentPublicKey[];
    readonly meterKeyTrust?: MeterKeyPolicy;
    /** Supply an explicit instant for a dated report. Omit for reproducible exports. */
    readonly createdAt?: Date;
}

function digest(bytes: Uint8Array): string {
    return bytesToHex(sha256(bytes));
}

function stringOrNull(value: unknown): string | null {
    return typeof value === "string" ? value : null;
}

function errorCodes(errors: readonly IError[] | undefined): string[] {
    return (errors ?? []).flatMap(error => typeof error.code === "string" ? [error.code] : []);
}

function energyText(joules: Decimal | null): string | null {
    return joules === null ? null : `${joules.toFixed()} J`;
}

function ocmfEvidence(value: IOCMFMeasurementValue, hashes: Map<string, string>): IVerificationReportReading["ocmf"] {
    const document = value.ocmfDocument;
    if (document?.raw === undefined || value.result?.status !== VerificationResult.ValidSignature) return null;
    // A single signed document may supply many readings. Hash each byte string once.
    function textDigest(text: string): string {
        const existing = hashes.get(text);
        if (existing !== undefined) return existing;
        const hash = digest(new TextEncoder().encode(text));
        hashes.set(text, hash);
        return hash;
    }
    const key: unknown = document.publicKey;
    const ecKey = key !== null && typeof key === "object" ? key as { x?: unknown; y?: unknown } : null;
    const point = typeof ecKey?.x === "string" && typeof ecKey.y === "string" ? "04" + ecKey.x + ecKey.y : null;
    return {
        documentSha256: textDigest(document.raw),
        payloadSha256: document.rawPayload === undefined ? null : textDigest(document.rawPayload),
        signatureAlgorithm: document.signature.SA ?? "ECDSA-secp256r1-SHA256",
        ecPointSha256: point !== null && /^(?:[0-9a-fA-F]{2})+$/.test(point) ? digest(hexToBytes(point)) : null
    };
}

function describeMeasurement(session: IChargingSession, measurement: IMeasurement, hashes: Map<string, string>): IVerificationReportMeasurement {
    const direction = stationEnergyDirection(measurement) ?? null;
    return {
        meterId: stringOrNull(measurement.energyMeterId),
        obis: stringOrNull(measurement.obis),
        direction,
        energyDelta: direction === null ? null : energyText(stationDeltaEnergy(session, measurement).joules),
        readings: measurement.values.map(value => {
            const status = value.result?.status ?? null;
            const energy = direction === null ? undefined : stationReadingEnergy(session, measurement, value);
            const codes = errorCodes(value.result?.errors);
            if (energy?.issue) codes.push(energy.issue);
            return {
                timestamp: stringOrNull(value.timestamp),
                status,
                errorCodes: codes,
                energy: energyText(energy?.joules ?? null),
                ocmf: session["@context"] === ocmfSessionContext ? ocmfEvidence(value as IOCMFMeasurementValue, hashes) : null
            };
        })
    };
}

function describeSession(session: IChargingSession, withBalance: boolean): IVerificationReportSession {
    const result = session.verificationResult;
    if (!result?.dimensions) throw new Error("Session has no fresh verification dimensions");
    const hashes = new Map<string, string>();
    const reconciliation = session.evVerificationResult?.reconciliationResult;
    return {
        ...(withBalance ? { energyBalances: {
            charge: reconciliation?.charge?.metrology ?? null, discharge: reconciliation?.discharge?.metrology ?? null
        } } : {}),
        id: session["@id"],
        context: stringOrNull(session["@context"]),
        evseId: stringOrNull(session.EVSEId),
        status: result.status,
        dimensions: result.dimensions,
        errorCodes: [...errorCodes(result.errors), ...(result.energyIssues ?? [])],
        evFindingCodes: session.evVerificationResult === undefined
            ? [] : buildEVSessionDetailSummary(session.evVerificationResult).findingCodes,
        measurements: (session.measurements ?? []).map(measurement => describeMeasurement(session, measurement, hashes))
    };
}

// A stored report may be inspected or compared, but must never become a freshly
// executed check just because it has the right shape.
const freshReports = new WeakSet<IVerificationReport>();
export function isFreshReport(report: IVerificationReport): boolean {
    return freshReports.has(report);
}

/** Run a new offline verification on owned copies of exactly the bytes being hashed. */
export async function createVerificationReport(
    files: readonly IFileInfo[], options: IVerificationReportOptions = {}
): Promise<IVerificationReport> {
    return runVerification(files, options);
}

async function runVerification(
    files: readonly IFileInfo[], options: IVerificationReportOptions,
    observe?: (sessions: readonly IChargingSession[]) => void
): Promise<IVerificationReport> {
    const createdAt = options.createdAt?.toISOString() ?? null;
    const copies = files.map(file => {
        if (file.data === undefined) throw new Error("Report inputs require file bytes");
        const data = file.data instanceof ArrayBuffer ? new Uint8Array(file.data.slice(0)) : Uint8Array.from(file.data);
        return { name: file.name.split(/[\\/]/).at(-1) ?? "", type: file.type, data };
    });
    const inputs = copies.map(file => ({
        name: file.name, mediaType: file.type ?? null, bytes: file.data.byteLength, sha256: digest(file.data)
    }));
    const keys = options.evPublicKeys === undefined
        ? undefined
        : JSON.parse(JSON.stringify(options.evPublicKeys)) as IDocumentPublicKey[];
    const verifier = new Chargy({}, ["en"], structuredClone(options.validationRules), false, undefined, keys);
    const limit = verifier.validationRules.chargingSession?.totalEnergy;
    const balance = verifier.validationRules.chargingSession?.energyBalance;
    const keyPolicy = options.meterKeyTrust === undefined ? undefined : snapshotKeyPolicy(options.meterKeyTrust);
    const policy = {
        ...(balance ? { energyBalance: normalizeBalancePolicy(balance) } : {}),
        totalEnergy: limit === undefined ? null : {
            operator: limit.rule[0], threshold: limit.rule[1], unit: limit.rule[2], level: limit.level
        },
        evPublicKeysSha256: keys === undefined ? null : digest(canonicalJSONBytes(keys)),
        ...(keyPolicy === undefined ? {} : { meterKeyTrustSha256: digest(canonicalJSONBytes(JSON.parse(JSON.stringify(keyPolicy)))) })
    };
    const result = await verifier.DetectAndConvertContentFormat(copies, keyPolicy);
    const record = result === verifier.internalCTR && IsAChargeTransparencyRecord(result) ? result : undefined;
    const report: IVerificationReport = {
        "@context": balance ? verificationReportContextV4 : keyPolicy === undefined ? verificationReportContext :
            "verifiers" in keyPolicy ? verificationReportContextV3 : verificationReportContextV2,
        software: { name: verificationSoftware.name, version: verificationSoftware.version },
        createdAt, inputs, policy,
        policySha256: digest(canonicalJSONBytes(policy)),
        recordId: stringOrNull(record?.["@id"]),
        importStatus: record ? "record" :
            isISessionCryptoResult1(result) && !("@context" in result) && result.status !== SessionVerificationResult.ValidSignature
                ? result.status : "unsupported",
        invalidDataSetCount: record?.invalidDataSets?.length ?? 0,
        recordWarningCount: record?.warnings?.length ?? 0,
        recordErrorCount: record?.errors?.length ?? 0,
        sessions: (record?.chargingSessions ?? []).map(s => describeSession(s, !!balance))
    };
    const snapshot = parseVerificationReport(serializeVerificationReport(report));
    observe?.(record?.chargingSessions ?? []);
    freshReports.add(snapshot);
    return snapshot;
}

/** Preserve even an absent timestamp when JS callers pass the original options object. */
export async function rerunVerification(
    report: IVerificationReport, files: readonly IFileInfo[], options: Omit<IVerificationReportOptions, "createdAt">,
    observe?: (sessions: readonly IChargingSession[]) => void
): Promise<IVerificationReport> {
    const local: Omit<IVerificationReportOptions, "createdAt"> & { createdAt?: Date } = { ...options };
    delete local.createdAt;
    if (report.createdAt !== null) local.createdAt = new Date(report.createdAt);
    return runVerification(files, local, observe);
}

/** Re-run with caller-selected policy and keys. Never obtain trust inputs from the report. */
export async function reproduceVerificationReport(
    report: IVerificationReport, files: readonly IFileInfo[], options: Omit<IVerificationReportOptions, "createdAt"> = {}
): Promise<boolean> {
    const expected = serializeVerificationReport(report);
    const actual = await rerunVerification(report, files, options);
    return serializeVerificationReport(actual) === expected;
}
