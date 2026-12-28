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
import { describeComponents, describeCosts, describeTrust } from "./VerificationProvenance";
import { Chargy } from "./chargy";
import type { IDocumentPublicKey } from "./DocumentSignatures";
import { stationDeltaEnergy, stationEnergyDirection, stationReadingEnergy } from "./EnergyQuantities";
import { buildEVSessionDetailSummary } from "./EVMeasurementVerification";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import { IsAChargeTransparencyRecord, type IChargingSession, type IMeasurement } from "./interfaces/IChargeTransparencyRecord";
import { isISessionCryptoResult1, SessionVerificationResult, VerificationResult, type IError, type IFileInfo, type IValidationRules } from "./interfaces/chargyInterfaces";
import type { IOCMFMeasurementValue } from "./OCMFTypes";
import { ocmfSessionContext } from "./SessionVerification";
import { snapshotKeyPolicy, type MeterKeyPolicy } from "./EmbeddedEvidence";
import { normalizeBalancePolicy } from "./MeasurementUncertainty";
import { snapshotDCCTrustPolicy } from "./DCCDocuments";
import type {
    IDCCBackedEnergyBalanceResult,
    IDCCDirectionalUncertainty,
    IDCCTrustPolicy,
    IDCCVerificationResult,
    ISessionDCCVerificationResult
} from "./DCCTypes";
import {
    parseVerificationReport, serializeVerificationReport, verificationReportContext, verificationReportContextV2,
    verificationReportContextV3, verificationReportContextV4, verificationReportContextV5, verificationReportContextV6, verificationReportContextV7,
    type IVerificationReport, type IVerificationReportDCC, type IVerificationReportDCCBalance,
    type IVerificationReportDCCDirection, type IVerificationReportDCCMeter,
    type IVerificationReportMeasurement, type IVerificationReportReading, type IVerificationReportSession
} from "./VerificationReportSchema";

export { snapshotDCCTrustPolicy };

/** Name and version of this chargy-core build as recorded in every report. */
export const verificationSoftware: { readonly name: string; readonly version: string } =
    Object.freeze({ name: packageInfo.name, version: packageInfo.version });

export interface IVerificationReportOptions {
    /** Explicit audit profile. Omit for automatic v1–v6 selection. */
    readonly reportVersion?: 7;
    readonly validationRules?: IValidationRules;
    readonly evPublicKeys?: readonly IDocumentPublicKey[];
    readonly meterKeyTrust?: MeterKeyPolicy;
    readonly dccTrust?: IDCCTrustPolicy;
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

function describeDCCDirection(cal: IDCCDirectionalUncertainty | undefined): IVerificationReportDCCDirection | null {
    if (cal === undefined) return null;
    return {
        relativePercent: cal.relativePercent ?? null,
        absoluteEnergyJoules: cal.absoluteEnergyJoules ?? null,
        coverageFactor: cal.coverageFactor,
        systematicBiasPercent: cal.systematicBiasPercent ?? null
    };
}

function describeDCCMeter(meterId: string, role: "station" | "vehicle", res: IDCCVerificationResult, isV6: boolean): IVerificationReportDCCMeter {
    return {
        meterId,
        role,
        status: res.status,
        ...(isV6 ? {
            binding: res.binding,
            schema: res.schema,
            signature: res.signature,
            signer: res.signer,
            contentBasis: res.contentBasis
        } : {}),
        trusted: res.trusted,
        sha256: res.sha256,
        certificateId: res.certificateId,
        schemaVersion: res.schemaVersion,
        laboratoryName: res.laboratoryName,
        laboratoryCode: res.laboratoryCode,
        beginPerformanceDate: res.beginPerformanceDate,
        endPerformanceDate: res.endPerformanceDate,
        validUntilDate: res.validUntilDate,
        signatureAlgorithms: [...res.signatureAlgorithms],
        isHybridProtected: res.isHybridProtected,
        isQuantumResistant: res.isQuantumResistant,
        matchedItemIdentifications: [...res.matchedItemIdentifications],
        matchedModel: res.matchedModel,
        matchedFirmwareVersions: [...res.matchedFirmwareVersions],
        uncertaintyConsistent: res.uncertaintyConsistent,
        chargeCalibration: describeDCCDirection(res.chargeCalibration),
        dischargeCalibration: describeDCCDirection(res.dischargeCalibration),
        v2gRoundTripBiasPercent: res.v2gRoundTripBiasPercent ?? null,
        cableResistance: res.cableResistance ?? null,
        rangeViolations: res.rangeViolations.map(v => ({ ...v })),
        findingCodes: [...new Set(res.findings.map(f => f.code))]
    };
}

function describeDCCBalance(
    bal: IDCCBackedEnergyBalanceResult | undefined,
    stationMeterId: string | null,
    vehicleMeterId: string | null
): IVerificationReportDCCBalance | null {
    if (bal === undefined) return null;
    return {
        direction: bal.direction,
        stationMeterId,
        vehicleMeterId,
        stationDCCTrusted: bal.stationDCC?.trusted === true,
        vehicleDCCTrusted: bal.vehicleDCC?.trusted === true,
        budget: bal.budget,
        estimatedStationSystematicBiasKWh: bal.estimatedStationSystematicBiasKWh ?? null,
        biasCorrectedResidualKWh: bal.biasCorrectedResidualKWh ?? null,
        findingCodes: [...new Set(bal.findings.map(f => f.code))]
    };
}

function describeDCCVerification(session: IChargingSession, dcc: ISessionDCCVerificationResult | undefined, isV6: boolean): IVerificationReportDCC {
    if (dcc === undefined) {
        return {
            status: "not-evaluated",
            ...(isV6 ? { declaredMeters: [] } : {}),
            meters: [],
            balances: { charge: null, discharge: null },
            connectorCheck: null,
            findingCodes: []
        };
    }
    const stationEntries = Object.entries(dcc.stationMeters)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([id, res]) => describeDCCMeter(id, "station", res, isV6));
    const evEntries = Object.entries(dcc.evMeters)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([id, res]) => describeDCCMeter(id, "vehicle", res, isV6));
    const recon = session.evVerificationResult?.reconciliationResult;
    const chargeStationId = recon?.charge?.metrology?.stationMeterId ?? session.evReconciliation?.stationEnergyMeterId ?? stationEntries[0]?.meterId ?? null;
    const chargeVehicleId = recon?.charge?.metrology?.vehicleMeterId ?? session.evReconciliation?.evPrimaryEnergyMeterId ?? evEntries[0]?.meterId ?? null;
    const dischargeStationId = recon?.discharge?.metrology?.stationMeterId ?? session.evReconciliation?.stationEnergyMeterId ?? stationEntries[0]?.meterId ?? null;
    const dischargeVehicleId = recon?.discharge?.metrology?.vehicleMeterId ?? session.evReconciliation?.evPrimaryEnergyMeterId ?? evEntries[0]?.meterId ?? null;
    return {
        status: dcc.status,
        ...(isV6 ? { declaredMeters: dcc.declaredMeters.map(ref => ({ ...ref })) } : {}),
        meters: [...stationEntries, ...evEntries],
        balances: {
            charge: describeDCCBalance(dcc.chargeBalance, chargeStationId, chargeVehicleId),
            discharge: describeDCCBalance(dcc.dischargeBalance, dischargeStationId, dischargeVehicleId)
        },
        connectorCheck: dcc.connectorCheck === undefined ? null : {
            status: dcc.connectorCheck.status,
            calibratedResistance: dcc.connectorCheck.calibratedResistance,
            observedResistance: dcc.connectorCheck.observedResistance,
            excessResistanceOhm: dcc.connectorCheck.excessResistanceOhm,
            peakExcessHeatPowerWatts: dcc.connectorCheck.peakExcessHeatPowerWatts ?? null,
            estimatedUncompensatedLossKWh: dcc.connectorCheck.estimatedUncompensatedLossKWh ?? null
        },
        findingCodes: [...new Set(dcc.findings.map(f => f.code))]
    };
}

function describeSession(session: IChargingSession, withBalance: boolean, dccMode: "none" | "v5" | "v6", audit: boolean): IVerificationReportSession {
    const result = session.verificationResult;
    if (!result?.dimensions) throw new Error("Session has no fresh verification dimensions");
    const hashes = new Map<string, string>();
    const reconciliation = session.evVerificationResult?.reconciliationResult;
    return {
        ...(audit ? { costEvidence: describeCosts(session) } : {}),
        ...(withBalance ? { energyBalances: {
            charge: reconciliation?.charge?.metrology ?? null, discharge: reconciliation?.discharge?.metrology ?? null
        } } : {}),
        ...(dccMode !== "none" ? { dccVerification: describeDCCVerification(session, session.evVerificationResult?.dccVerification, dccMode === "v6") } : {}),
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

function sessionHasDCCEvidence(session: IChargingSession): boolean {
    const dcc = session.evVerificationResult?.dccVerification;
    return dcc !== undefined && (
        dcc.declaredMeters.length > 0 ||
        Object.keys(dcc.stationMeters).length > 0 ||
        Object.keys(dcc.evMeters).length > 0
    );
}

async function runVerification(
    files: readonly IFileInfo[], options: IVerificationReportOptions,
    observe?: (sessions: readonly IChargingSession[]) => void,
    targetContext?: IVerificationReport["@context"]
): Promise<IVerificationReport> {
    const profile: unknown = options.reportVersion;
    if (profile !== undefined && profile !== 7) throw new Error("Unsupported report profile");
    const audit = targetContext === undefined ? options.reportVersion === 7 : targetContext === verificationReportContextV7;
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
    const dccPolicy = options.dccTrust === undefined ? undefined : snapshotDCCTrustPolicy(options.dccTrust);
    const replayLegacyNoDCC =
        targetContext !== undefined &&
        targetContext !== verificationReportContextV5 &&
        targetContext !== verificationReportContextV6 && !audit &&
        dccPolicy === undefined;
    const verifier = new Chargy(
        {}, ["en"], structuredClone(options.validationRules), false, undefined, keys,
        replayLegacyNoDCC ? null : dccPolicy
    );
    const limit = verifier.validationRules.chargingSession?.totalEnergy;
    const balance = verifier.validationRules.chargingSession?.energyBalance;
    const keyPolicy = options.meterKeyTrust === undefined ? undefined : snapshotKeyPolicy(options.meterKeyTrust);
    const trust = audit ? describeTrust(options, verifier.validationRules) : undefined;
    const result = await verifier.DetectAndConvertContentFormat(copies, keyPolicy);
    const record = result === verifier.internalCTR && IsAChargeTransparencyRecord(result) ? result : undefined;
    const hasSessionDCC = (record?.chargingSessions ?? []).some(sessionHasDCCEvidence);

    const dccMode: "none" | "v5" | "v6" =
        targetContext === verificationReportContextV5 && dccPolicy !== undefined ? "v5"
        : audit || dccPolicy !== undefined || (!replayLegacyNoDCC && hasSessionDCC) ? "v6"
        : "none";
    const effectiveDccPolicy = dccMode === "none" ? undefined : (dccPolicy ?? snapshotDCCTrustPolicy({ trustedKeys: [] }));
    const policy = {
        ...(trust ? { trust } : {}),
        ...(balance ? { energyBalance: normalizeBalancePolicy(balance) } : {}),
        totalEnergy: limit === undefined ? null : {
            operator: limit.rule[0], threshold: limit.rule[1], unit: limit.rule[2], level: limit.level
        },
        evPublicKeysSha256: keys === undefined ? null : digest(canonicalJSONBytes(keys)),
        ...(keyPolicy === undefined ? {} : { meterKeyTrustSha256: digest(canonicalJSONBytes(JSON.parse(JSON.stringify(keyPolicy)))) }),
        ...(effectiveDccPolicy === undefined ? {} : { dccTrustSha256: digest(canonicalJSONBytes(effectiveDccPolicy)) })
    };
    const report: IVerificationReport = {
        "@context": audit ? verificationReportContextV7 : dccMode === "v6" ? verificationReportContextV6
            : dccMode === "v5" ? verificationReportContextV5
            : balance ? verificationReportContextV4
            : keyPolicy === undefined ? verificationReportContext
            : "verifiers" in keyPolicy ? verificationReportContextV3 : verificationReportContextV2,
        software: {
            ...verificationSoftware,
            ...(audit ? { components: describeComponents(record?.chargingSessions ?? []) } : {})
        },
        createdAt, inputs, policy,
        policySha256: digest(canonicalJSONBytes(policy)),
        recordId: stringOrNull(record?.["@id"]),
        importStatus: record ? "record" :
            isISessionCryptoResult1(result) && !("@context" in result) && result.status !== SessionVerificationResult.ValidSignature
                ? result.status : "unsupported",
        invalidDataSetCount: record?.invalidDataSets?.length ?? 0,
        recordWarningCount: record?.warnings?.length ?? 0,
        recordErrorCount: record?.errors?.length ?? 0,
        sessions: (record?.chargingSessions ?? []).map(s => describeSession(s, !!balance, dccMode, audit))
    };
    const snapshot = parseVerificationReport(serializeVerificationReport(report));
    observe?.(record?.chargingSessions ?? []);
    freshReports.add(snapshot);
    return snapshot;
}

/** Preserve even an absent timestamp and archived report version when replaying v1–v7 reports. */
export async function rerunVerification(
    report: IVerificationReport, files: readonly IFileInfo[], options: Omit<IVerificationReportOptions, "createdAt">,
    observe?: (sessions: readonly IChargingSession[]) => void
): Promise<IVerificationReport> {
    const local: Omit<IVerificationReportOptions, "createdAt"> & { createdAt?: Date } = { ...options };
    delete local.createdAt;
    if (report.createdAt !== null) local.createdAt = new Date(report.createdAt);
    return runVerification(files, local, observe, report["@context"]);
}

/** Re-run with caller-selected policy and keys. Never obtain trust inputs from the report. */
export async function reproduceVerificationReport(
    report: IVerificationReport, files: readonly IFileInfo[], options: Omit<IVerificationReportOptions, "createdAt"> = {}
): Promise<boolean> {
    const expected = serializeVerificationReport(report);
    const actual = await rerunVerification(report, files, options);
    return serializeVerificationReport(actual) === expected;
}
