/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import type { ICostEvidence, IVerificationTrustProfile, IVerificationComponents } from "./VerificationProvenance";
import { SessionVerificationResult, VerificationResult, WarningLevel } from "./interfaces/chargyInterfaces";
import type { ISessionVerificationDimensions, ValidationRuleOperator } from "./interfaces/chargyInterfaces";
import { canonicalJSONBytes, canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { parseJSONWithoutDuplicateKeys } from "./interfaces/chargyLib";
import { calculateEnergyBalance, type IEnergyBudget, type IMetrologicalBalance, type normalizeBalancePolicy } from "./MeasurementUncertainty";
import type {
    DCCBindingStatus,
    DCCContentBasis,
    DCCSchemaStatus,
    DCCSignatureIntegrity,
    DCCSignerTrust,
    DCCVerificationOutcome,
    IDCCCableResistanceProfile,
    IDCCDeclaredMeterReference,
    IDCCRangeViolation
} from "./DCCTypes";
import { energyCoverageFactor, energyUncertaintyJoules, parseMetrologicalEnergyToJoules } from "./EVMetrologicalCBOR";
import { ocmfSessionContext, readingOutcome } from "./SessionVerification";
import { evidenceFailure, type IProofCheck } from "./EmbeddedEvidence";
import type { IEvidencePublication } from "./PublicKeyEvidence";
import {
    associationFailure, meterKeyTrustStatuses, summarizeMeterKeyTrust,
    type IMeterKeyDocumentCheck, type IMeterKeyEvidence, type IMeterKeySource
} from "./MeterKeyTrust";

export const verificationReportContext = "https://open.charging.cloud/contexts/ChargyVerificationReport/v1";
export const verificationReportContextV2 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v2";
export const verificationReportContextV3 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v3";
export const verificationReportContextV4 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v4";
export const verificationReportContextV5 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v5";
export const verificationReportContextV7 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v7";
export const verificationReportContextV6 = "https://open.charging.cloud/contexts/ChargyVerificationReport/v6";

/**
 * Implementations that may name themselves in `software.name` of a report: ChargyCore.TS by its
 * npm package name, and the independent ports to .NET and Rust. A report from one compares with
 * those of the others by `findingsMatch`, which ignores `software`.
 */
export const verificationImplementations = ["@open-charging-cloud/chargy-core", "ChargyCore.NET", "ChargyCore.RS"] as const;
export type VerificationImplementation = typeof verificationImplementations[number];

export interface IVerificationReportInput {
    readonly name: string;
    readonly mediaType: string | null;
    readonly bytes: number;
    readonly sha256: string;
}

export interface IVerificationReportReading {
    readonly timestamp: string | null;
    readonly status: VerificationResult | null;
    readonly errorCodes: readonly string[];
    /** Exact normalized energy in J, when the station register can be interpreted. */
    readonly energy: string | null;
    /** Available only when the reading was verified against its OCMF document. */
    readonly ocmf: {
        readonly documentSha256: string;
        readonly payloadSha256: string | null;
        readonly signatureAlgorithm: string;
        readonly ecPointSha256: string | null;
    } | null;
}

export interface IVerificationReportMeasurement {
    readonly meterId: string | null;
    readonly obis: string | null;
    readonly direction: "charge" | "discharge" | null;
    readonly energyDelta: string | null;
    readonly readings: readonly IVerificationReportReading[];
}

export interface IVerificationReportDCCDirection {
    readonly relativePercent: string | null;
    readonly absoluteEnergyJoules: string | null;
    readonly coverageFactor: string;
    readonly systematicBiasPercent: string | null;
}

export interface IVerificationReportDCCMeter {
    readonly meterId: string;
    readonly role: "station" | "vehicle";
    readonly status: DCCVerificationOutcome;
    readonly binding?: DCCBindingStatus;
    readonly schema?: DCCSchemaStatus;
    readonly signature?: DCCSignatureIntegrity;
    readonly signer?: DCCSignerTrust;
    readonly contentBasis?: DCCContentBasis;
    readonly trusted: boolean;
    readonly sha256: string | null;
    readonly certificateId: string | null;
    readonly schemaVersion: string | null;
    readonly laboratoryName: string | null;
    readonly laboratoryCode: string | null;
    readonly beginPerformanceDate: string | null;
    readonly endPerformanceDate: string | null;
    readonly validUntilDate: string | null;
    readonly signatureAlgorithms: readonly string[];
    readonly isHybridProtected: boolean;
    readonly isQuantumResistant: boolean;
    readonly matchedItemIdentifications: readonly string[];
    readonly matchedModel: string | null;
    readonly matchedFirmwareVersions: readonly string[];
    readonly uncertaintyConsistent: boolean;
    readonly chargeCalibration: IVerificationReportDCCDirection | null;
    readonly dischargeCalibration: IVerificationReportDCCDirection | null;
    readonly v2gRoundTripBiasPercent: string | null;
    readonly cableResistance: IDCCCableResistanceProfile | null;
    readonly rangeViolations: readonly IDCCRangeViolation[];
    readonly findingCodes: readonly string[];
}

export interface IVerificationReportDCCBalance {
    readonly direction: "charge" | "discharge";
    readonly stationMeterId: string | null;
    readonly vehicleMeterId: string | null;
    readonly stationDCCTrusted: boolean;
    readonly vehicleDCCTrusted: boolean;
    readonly budget: IEnergyBudget;
    readonly estimatedStationSystematicBiasKWh: string | null;
    readonly biasCorrectedResidualKWh: string | null;
    readonly findingCodes: readonly string[];
}

export interface IVerificationReportConnectorCheck {
    readonly status: "withinCalibratedBounds" | "degraded";
    readonly calibratedResistance: string;
    readonly observedResistance: string;
    readonly excessResistanceOhm: string;
    readonly peakExcessHeatPowerWatts: string | null;
    readonly estimatedUncompensatedLossKWh: string | null;
}

export interface IVerificationReportDCC {
    readonly status: "verified" | "warning" | "invalid" | "not-evaluated";
    readonly declaredMeters?: readonly IDCCDeclaredMeterReference[];
    readonly meters: readonly IVerificationReportDCCMeter[];
    readonly balances: {
        readonly charge: IVerificationReportDCCBalance | null;
        readonly discharge: IVerificationReportDCCBalance | null;
    };
    readonly connectorCheck: IVerificationReportConnectorCheck | null;
    readonly findingCodes: readonly string[];
}

export interface IVerificationReportSession {
    readonly costEvidence?: readonly ICostEvidence[];
    readonly energyBalances?: { charge: IMetrologicalBalance | null; discharge: IMetrologicalBalance | null };
    readonly dccVerification?: IVerificationReportDCC;
    readonly id: string;
    readonly context: string | null;
    readonly evseId: string | null;
    readonly status: SessionVerificationResult;
    readonly dimensions: ISessionVerificationDimensions;
    readonly errorCodes: readonly string[];
    readonly evFindingCodes: readonly string[];
    readonly measurements: readonly IVerificationReportMeasurement[];
}

export interface IVerificationReportPolicy {
    readonly trust?: IVerificationTrustProfile;
    readonly energyBalance?: ReturnType<typeof normalizeBalancePolicy>;
    readonly totalEnergy: {
        readonly operator: ValidationRuleOperator;
        readonly threshold: string;
        readonly unit: string;
        readonly level: WarningLevel;
    } | null;
    readonly evPublicKeysSha256: string | null;
    readonly meterKeyTrustSha256?: string;
    readonly dccTrustSha256?: string;
}

export interface IVerificationReport {
    readonly "@context": typeof verificationReportContext | typeof verificationReportContextV2 | typeof verificationReportContextV3 | typeof verificationReportContextV4 | typeof verificationReportContextV5 | typeof verificationReportContextV6 | typeof verificationReportContextV7;
    readonly software: { readonly components?: IVerificationComponents; readonly name: string; readonly version: string };
    /** Optional caller-supplied UTC instant. No wall clock is read by the report writer. */
    readonly createdAt: string | null;
    readonly inputs: readonly IVerificationReportInput[];
    readonly policy: IVerificationReportPolicy;
    readonly policySha256: string;
    readonly recordId: string | null;
    readonly importStatus: "record" | "unsupported" | Exclude<SessionVerificationResult, SessionVerificationResult.ValidSignature>;
    readonly invalidDataSetCount: number;
    readonly recordWarningCount: number;
    readonly recordErrorCount: number;
    readonly sessions: readonly IVerificationReportSession[];
}

// The closed schemas are shared by the wire-format readers and external JSON
// Schema consumers. Only the fixed nodes below are interpreted, never a caller's schema.
type Field =
    | { type: "object"; properties: Record<string, Field>; required: string[]; additionalProperties: false }
    | { type: "array"; items: Field }
    | { type: "integer"; minimum: number; maximum: number }
    | { type: "boolean" }
    | { type: "string"; pattern?: string; enum?: readonly string[] }
    | { oneOf: Field[] }
    | { anyOf: [Field, { type: "null" }] };

function object<T>(properties: Record<keyof T, Field>): Field {
    return { type: "object", properties, required: Object.keys(properties), additionalProperties: false };
}
function list(items: Field): Field { return { type: "array", items }; }
function nullable(field: Field): Field { return { anyOf: [field, { type: "null" }] }; }
function choice(...values: string[]): Field { return { type: "string", enum: values }; }

const text: Field = { type: "string" };
const count: Field = { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
const hash: Field = { type: "string", pattern: "^[0-9a-f]{64}$" };
const energy = nullable({ type: "string", pattern: "^-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)? J$" });
const sessionStatus = choice(...Object.values(SessionVerificationResult));
const verdict = choice("withinTolerance", "deviation", "unknown", "not-evaluated");
const source = object<IMeterKeySource>({
    roamingNetworkId: text, roamingNetworkOperatorId: text, commitId: text, revision: count,
    treeRoot: text, keyStatementDigest: text, historicalStatementDigest: nullable(text),
    attestationValidUntil: nullable(count), verifiedAt: count, validUntil: count, meterId: text,
    chargingStationId: text, keyId: text, spkiSha256: nullable(hash), revokedFrom: nullable(count),
    measurementTimes: list(count)
});
const trustStatus = choice(...meterKeyTrustStatuses);
const keyEvidence = object<IMeterKeyEvidence>({
    association: choice("historical-attestation", "current-snapshot"), evaluatedAt: count,
    minimumOperators: { ...count, minimum: 1 }, evseId: nullable(text), meterSerialNumber: nullable(text),
    documents: list(object<IMeterKeyDocumentCheck>({
        documentSha256: hash, measurementTimes: list(count), status: trustStatus, signaturesValid: nullable({ type: "boolean" }), sources: list(source)
    }))
});
const commonDimensions: Record<Exclude<keyof ISessionVerificationDimensions, "keyEvidence" | "proofChecks">, Field> = {
    verifierStatus: sessionStatus,
    format: choice("recognized", "unknown", "invalid"),
    signatureScope: choice("session", "readings", "unknown"),
    signature: choice("valid", "invalid", "partial", "not-evaluated"),
    readings: object<ISessionVerificationDimensions["readings"]>({ valid: count, invalid: count, notEvaluated: count }),
    publicKey: choice("used", "missing", "invalid", "unsupported", "conflict", "not-evaluated"),
    keyTrust: choice("not-evaluated"),
    completeness: choice("complete", "incomplete", "not-evaluated"),
    timestampOrder: choice("increasing", "non-increasing", "not-evaluated"),
    totalEnergyPlausibility: choice("plausible", "implausible", "not-evaluated"),
    ev: choice("valid", "invalid", "warning", "unsigned", "not-evaluated"),
    evReconciliation: object<ISessionVerificationDimensions["evReconciliation"]>({ charge: verdict, discharge: verdict })
};
const dimensionsV1 = object<Omit<ISessionVerificationDimensions, "keyEvidence" | "proofChecks">>(commonDimensions);
const dimensionsV2 = object<Omit<ISessionVerificationDimensions, "proofChecks">>({ ...commonDimensions, keyTrust: trustStatus, keyEvidence });
const dimensionsV3 = object<ISessionVerificationDimensions>({
    ...commonDimensions, keyTrust: choice(...meterKeyTrustStatuses, "invalid-evidence"), keyEvidence,
    proofChecks: list(object<IProofCheck>({
        location: choice("record", "session"), context: nullable(text), evidenceSha256: nullable(hash),
        verifierPolicySha256: nullable(hash), status: choice("verified", "invalid", "unsupported"),
        reason: nullable(text), commitIds: list(text),
        publications: list(object<IEvidencePublication>({
            commitId: text, publication: choice("missing", "rno-checkpoint", "witnessed-checkpoint"),
            checkpointId: nullable(text), witnessedBy: list(text)
        }))
    }))
});
const measurement = object<IVerificationReportMeasurement>({
    meterId: nullable(text), obis: nullable(text), direction: nullable(choice("charge", "discharge")),
    energyDelta: energy,
    readings: list(object<IVerificationReportReading>({
        timestamp: nullable(text), status: nullable(choice(...Object.values(VerificationResult))),
        errorCodes: list(text), energy,
        ocmf: nullable(object<NonNullable<IVerificationReportReading["ocmf"]>>({
            documentSha256: hash, payloadSha256: nullable(hash), signatureAlgorithm: text, ecPointSha256: nullable(hash)
        }))
    }))
});
const balancePolicy = object<ReturnType<typeof normalizeBalancePolicy>>({
    tolerance: text, coverageFactor: text, unlistedCorrelations: choice("unknown", "independent"),
    alignmentUncertainty: nullable(text),
    correlations: list(object({ a: text, b: text, rho: text })),
    quantization: list(object({ id: text, step: text, included: { type: "boolean" } }))
});
const budgetField = object<IEnergyBudget>({
    terms: list(object<IEnergyBudget["terms"][number]>({
        id: text, sign: choice("+", "-"), source: nullable(text), energy: text,
        uncertainty: nullable(text), coverageFactor: text, standardUncertainty: energy
    })),
    residual: energy, varianceJoulesSquared: nullable(text), combinedStandardUncertainty: energy,
    expandedUncertainty: energy, decision: choice("conforming", "nonConforming", "indeterminate", "notEvaluated"), reason: text
});
const balance = nullable(object<IMetrologicalBalance>({
    interval: nullable(object({ begin: text, end: text })),
    stationMeterId: nullable(text), vehicleMeterId: nullable(text), auxiliaryMeterId: nullable(text),
    calibration: object<IMetrologicalBalance["calibration"]>({
        declared: nullable({ type: "boolean" }), dccHash: nullable(text), dccUrl: nullable(text), verification: choice("notEvaluated")
    }),
    budget: budgetField
}));
const dccOutcomes = [
    "verified", "missing-certificate", "hash-mismatch", "schema-invalid", "unsigned",
    "signature-invalid", "untrusted-signer", "device-mismatch", "firmware-mismatch",
    "not-yet-valid", "expired", "out-of-range", "uncertainty-understated"
] as const;
const dccDirectionField = nullable(object<IVerificationReportDCCDirection>({
    relativePercent: nullable(text),
    absoluteEnergyJoules: nullable(text),
    coverageFactor: text,
    systematicBiasPercent: nullable(text)
}));
const dccCableResistanceField = nullable(object<IDCCCableResistanceProfile>({
    resistanceOhm: text,
    standardUncertaintyOhm: text,
    coverageFactor: text,
    displayText: text
}));
const dccRangeViolationField = object<IDCCRangeViolation>({
    quantity: choice("current", "voltage", "power", "temperature"),
    observed: text,
    calibratedMin: text,
    calibratedMax: text
});
const dccMeterField = object<Omit<IVerificationReportDCCMeter, "binding" | "schema" | "signature" | "signer" | "contentBasis">>({
    meterId: text,
    role: choice("station", "vehicle"),
    status: choice(...dccOutcomes),
    trusted: { type: "boolean" },
    sha256: nullable(hash),
    certificateId: nullable(text),
    schemaVersion: nullable(text),
    laboratoryName: nullable(text),
    laboratoryCode: nullable(text),
    beginPerformanceDate: nullable(text),
    endPerformanceDate: nullable(text),
    validUntilDate: nullable(text),
    signatureAlgorithms: list(text),
    isHybridProtected: { type: "boolean" },
    isQuantumResistant: { type: "boolean" },
    matchedItemIdentifications: list(text),
    matchedModel: nullable(text),
    matchedFirmwareVersions: list(text),
    uncertaintyConsistent: { type: "boolean" },
    chargeCalibration: dccDirectionField,
    dischargeCalibration: dccDirectionField,
    v2gRoundTripBiasPercent: nullable(text),
    cableResistance: dccCableResistanceField,
    rangeViolations: list(dccRangeViolationField),
    findingCodes: list(text)
});
const dccBalanceField = nullable(object<IVerificationReportDCCBalance>({
    direction: choice("charge", "discharge"),
    stationMeterId: nullable(text),
    vehicleMeterId: nullable(text),
    stationDCCTrusted: { type: "boolean" },
    vehicleDCCTrusted: { type: "boolean" },
    budget: budgetField,
    estimatedStationSystematicBiasKWh: nullable(text),
    biasCorrectedResidualKWh: nullable(text),
    findingCodes: list(text)
}));
const dccConnectorCheckField = nullable(object<IVerificationReportConnectorCheck>({
    status: choice("withinCalibratedBounds", "degraded"),
    calibratedResistance: text,
    observedResistance: text,
    excessResistanceOhm: text,
    peakExcessHeatPowerWatts: nullable(text),
    estimatedUncompensatedLossKWh: nullable(text)
}));
const dccDeclaredMeterField = object<IDCCDeclaredMeterReference>({
    role: choice("station", "vehicle"),
    meterId: text,
    dccHash: nullable(text),
    dccUrl: nullable(text),
    hasInlineXml: { type: "boolean" }
});
const dccMeterFieldV6 = object<Required<Pick<IVerificationReportDCCMeter, "binding" | "schema" | "signature" | "signer" | "contentBasis">> & IVerificationReportDCCMeter>({
    meterId: text,
    role: choice("station", "vehicle"),
    status: choice(
        "verified", "missing-certificate", "hash-mismatch", "schema-invalid", "unsigned",
        "signature-invalid", "untrusted-signer", "device-mismatch", "firmware-mismatch",
        "not-yet-valid", "expired", "out-of-range", "uncertainty-understated"
    ),
    binding: choice("match", "mismatch", "undeclared"),
    schema: choice("valid", "invalid"),
    signature: choice("intact", "invalid", "unsigned", "notCheckable"),
    signer: choice("trusted", "unknown", "noTrustAnchors"),
    contentBasis: choice("authenticated", "unauthenticated"),
    trusted: { type: "boolean" },
    sha256: nullable(hash),
    certificateId: nullable(text),
    schemaVersion: nullable(text),
    laboratoryName: nullable(text),
    laboratoryCode: nullable(text),
    beginPerformanceDate: nullable(text),
    endPerformanceDate: nullable(text),
    validUntilDate: nullable(text),
    signatureAlgorithms: list(text),
    isHybridProtected: { type: "boolean" },
    isQuantumResistant: { type: "boolean" },
    matchedItemIdentifications: list(text),
    matchedModel: nullable(text),
    matchedFirmwareVersions: list(text),
    uncertaintyConsistent: { type: "boolean" },
    chargeCalibration: dccDirectionField,
    dischargeCalibration: dccDirectionField,
    v2gRoundTripBiasPercent: nullable(text),
    cableResistance: dccCableResistanceField,
    rangeViolations: list(dccRangeViolationField),
    findingCodes: list(text)
});
const dccVerificationField = object<Omit<IVerificationReportDCC, "declaredMeters">>({
    status: choice("verified", "warning", "invalid", "not-evaluated"),
    meters: list(dccMeterField),
    balances: object({ charge: dccBalanceField, discharge: dccBalanceField }),
    connectorCheck: dccConnectorCheckField,
    findingCodes: list(text)
});
const dccVerificationFieldV6 = object<Required<Pick<IVerificationReportDCC, "declaredMeters">> & IVerificationReportDCC>({
    status: choice("verified", "warning", "invalid", "not-evaluated"),
    declaredMeters: list(dccDeclaredMeterField),
    meters: list(dccMeterFieldV6),
    balances: object({ charge: dccBalanceField, discharge: dccBalanceField }),
    connectorCheck: dccConnectorCheckField,
    findingCodes: list(text)
});
const costEvidence: Field = { oneOf: ["alfen-container", "session"].map(source => object<ICostEvidence>({
    field: choice("chargingTariffs", "chargingPeriods", "totalCosts"), source: choice(source),
    meterSignature: choice(source === "alfen-container" ? "not-covered" : "not-evaluated"),
    verification: choice("not-evaluated"), sourceSha256: hash, valueSha256: hash
})) };
const sha512Integrity = "^sha512-[A-Za-z0-9+/]{86}==$";
function components(path: string, purl: string, integrity: string): Field {
    const modulePath: Field = {type: "string", pattern: path};
    return object<IVerificationComponents>({
        sha256: hash, sourceTreeSha256: hash, packageLockSha256: hash,
        modules: list(object({ path: modulePath, sha256: hash })), bySession: list(list(modulePath)),
        dependencies: list(object({
            purl: {type: "string", pattern: purl},
            integrity: {type: "string", pattern: integrity}
        }))
    });
}
// Each implementation states its own sources and packages and cannot claim those of another one.
// ChargyCore.NET is compiled from several repositories, so its paths begin with the repository.
// Cargo locks a package with a SHA-256, or with the commit when it comes from a Git repository.
const auditedSoftware: Field = { oneOf: ([
    ["@open-charging-cloud/chargy-core", components(
        "^src/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+[.]ts$", "^pkg:npm/[A-Za-z0-9%._/-]+@[A-Za-z0-9.+-]+$", sha512Integrity)],
    ["ChargyCore.NET", components(
        "^(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)+[A-Za-z0-9_][A-Za-z0-9_.-]*[.]cs$", "^pkg:nuget/[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$", sha512Integrity)],
    ["ChargyCore.RS", components(
        "^src/(?:[a-z0-9_]+/)*[a-z0-9_]+[.]rs$", "^pkg:cargo/[A-Za-z0-9_-]+@[A-Za-z0-9.+-]+$",
        "^(?:sha256-[A-Za-z0-9+/]{43}=|git-[0-9a-f]{40})$")]
] satisfies [VerificationImplementation, Field][]).map(([name, inventory]) => object<IVerificationReport["software"]>({
    name: choice(name), version: text, components: inventory
})) };
const trustProfile = object<IVerificationTrustProfile>({
    profile: choice("evqi-trust/v1"), configurationSha256: hash,
    association: nullable(choice("current-snapshot", "historical-attestation")), evaluatedAt: nullable(count),
    anchors: list(object({
        kind: choice("ev-key", "meter-key", "wwcp-root", "wwcp-identity", "wwcp-certificate", "dcc-key"), sha256: hash
    }))
});

function reportSchema(context: IVerificationReport["@context"], dimensions: Field, withBalance = context === verificationReportContextV4): Field {
    const withTrust = dimensions !== dimensionsV1;
    const audit = context === verificationReportContextV7;
    const withDCC = audit || context === verificationReportContextV5 || context === verificationReportContextV6;
    const dccField = audit || context === verificationReportContextV6 ? dccVerificationFieldV6 : dccVerificationField;
    return object<IVerificationReport>({
        "@context": choice(context),
        software: audit ? auditedSoftware : object<Omit<IVerificationReport["software"], "components">>({
            name: choice(...verificationImplementations), version: text
        }),
        createdAt: nullable({ type: "string", pattern: "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$" }),
        inputs: list(object<IVerificationReportInput>({ name: text, mediaType: nullable(text), bytes: count, sha256: hash })),
        policy: object<Omit<IVerificationReportPolicy, "meterKeyTrustSha256" | "energyBalance" | "dccTrustSha256" | "trust">>({
            ...(audit ? { trust: trustProfile } : {}),
            ...(withBalance ? { energyBalance: balancePolicy } : {}),
            totalEnergy: nullable(object<NonNullable<IVerificationReportPolicy["totalEnergy"]>>({
                operator: choice(">", ">=", "<", "<=", "=", "=="), threshold: text, unit: text, level: choice(...Object.values(WarningLevel))
            })),
            evPublicKeysSha256: nullable(hash),
            ...(withTrust ? { meterKeyTrustSha256: hash } : {}),
            ...(withDCC ? { dccTrustSha256: hash } : {})
        }),
        policySha256: hash, recordId: nullable(text),
        importStatus: choice("record", "unsupported", ...Object.values(SessionVerificationResult).filter(s => s !== SessionVerificationResult.ValidSignature)),
        invalidDataSetCount: count, recordWarningCount: count, recordErrorCount: count,
        sessions: list(object<Omit<IVerificationReportSession, "energyBalances" | "dccVerification" | "costEvidence">>({
            ...(audit ? { costEvidence: list(costEvidence) } : {}),
            ...(withBalance ? { energyBalances: object({ charge: balance, discharge: balance }) } : {}),
            ...(withDCC ? { dccVerification: dccField } : {}),
            id: text, context: nullable(text), evseId: nullable(text), status: sessionStatus, dimensions,
            errorCodes: list(text), evFindingCodes: list(text), measurements: list(measurement)
        }))
    });
}
const schema = reportSchema(verificationReportContext, dimensionsV1);
const schemaV2 = reportSchema(verificationReportContextV2, dimensionsV2);
const schemaV3 = reportSchema(verificationReportContextV3, dimensionsV3);
const schemasV4 = [dimensionsV1, dimensionsV2, dimensionsV3].map(d => reportSchema(verificationReportContextV4, d, true));
const schemasV5 = [dimensionsV1, dimensionsV2, dimensionsV3].flatMap(d => [
    reportSchema(verificationReportContextV5, d, false),
    reportSchema(verificationReportContextV5, d, true)
]);
const schemasV6 = [dimensionsV1, dimensionsV2, dimensionsV3].flatMap(d => [
    reportSchema(verificationReportContextV6, d, false),
    reportSchema(verificationReportContextV6, d, true)
]);

const schemasV7 = [dimensionsV1, dimensionsV2, dimensionsV3].flatMap(d => [
    reportSchema(verificationReportContextV7, d, false),
    reportSchema(verificationReportContextV7, d, true)
]);

function freeze<T>(value: T): T {
    if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
        for (const child of Object.values(value) as unknown[]) freeze(child);
        Object.freeze(value);
    }
    return value;
}

export const verificationReportSchema: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v1",
    ...schema
});

export const verificationReportSchemaV2: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v2 with meter-key evidence",
    ...schemaV2
});

export const verificationReportSchemaV3: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v3 with public key evidence checks",
    ...schemaV3
});

export const verificationReportSchemaV4: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v4 with metrological energy balances",
    anyOf: schemasV4
});

export const verificationReportSchemaV5: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v5 with offline PTB DCC v3.4.0 verification",
    anyOf: schemasV5
});

export const verificationReportSchemaV6: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v6 with orthogonal PTB DCC verification and unauthenticated content basis",
    anyOf: schemasV6
});

export const verificationReportSchemaV7: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v7 with billing, verifier and trust provenance",
    anyOf: schemasV7
});

function conforms(field: Field, value: unknown): boolean {
    if ("oneOf" in field) return field.oneOf.filter(item => conforms(item, value)).length === 1;
    if ("anyOf" in field) return value === null || conforms(field.anyOf[0], value);
    switch (field.type) {
        case "boolean": return typeof value === "boolean";
        case "integer": return typeof value === "number" && Number.isSafeInteger(value) && value >= field.minimum && value <= field.maximum;
        case "string": return typeof value === "string" && !/[\uD800-\uDFFF]/u.test(value) &&
            (field.enum === undefined || field.enum.includes(value)) &&
            (field.pattern === undefined || new RegExp(field.pattern).test(value));
        case "array": return Array.isArray(value) && value.every((item: unknown) => conforms(field.items, item));
        case "object": {
            if (value === null || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== field.required.length)
                return false;
            return Object.entries(field.properties).every(([name, child]) =>
                Object.hasOwn(value, name) && conforms(child, (value as Record<string, unknown>)[name]));
        }
    }
}

function checkKeyEvidence(session: IVerificationReportSession, evidence: IMeterKeyEvidence): void {
    const proofs = session.dimensions.proofChecks;
    const failure = evidenceFailure(proofs ?? []);
    const summary = failure ?? summarizeMeterKeyTrust(evidence);
    if (proofs) {
        const commits = new Set<string>();
        for (const proof of proofs) {
            if (proof.status !== "verified") {
                if (proof.reason === null || proof.reason === "" || proof.commitIds.length || proof.publications.length)
                    throw new Error("Unexpected proof result");
                continue;
            }
            if (proof.context === null || proof.context === "" || proof.evidenceSha256 === null || proof.verifierPolicySha256 === null || proof.reason !== null || !proof.commitIds.length)
                throw new Error("Incomplete proof result");
            for (const id of proof.commitIds) commits.add(id);
            for (const p of proof.publications) {
                if (!proof.commitIds.includes(p.commitId) || (p.publication === "missing") !== (p.checkpointId === null) ||
                    (p.publication === "witnessed-checkpoint") !== (p.witnessedBy.length > 0))
                    throw new Error("Unexpected proof publication");
            }
        }
        for (const doc of evidence.documents)
            if (doc.sources.some(s => failure !== undefined || !commits.has(s.commitId)))
                throw new Error("Meter-key source without verified proof");
    }
    if (session.dimensions.keyTrust !== summary || session.evseId !== evidence.evseId)
        throw new Error("Inconsistent meter-key evidence");
    const success = evidence.association === "current-snapshot" ? "current-only" : "verified";
    const byHash = new Map<string, IMeterKeyDocumentCheck>();
    for (const doc of evidence.documents) {
        if (byHash.has(doc.documentSha256) || session.context !== ocmfSessionContext)
            throw new Error("Unexpected meter-key document");
        byHash.set(doc.documentSha256, doc);
        if (doc.status === "verified" || doc.status === "current-only") {
            if (doc.status !== success || doc.signaturesValid !== true || session.dimensions.publicKey === "conflict" ||
                associationFailure(evidence, doc.measurementTimes, doc.sources) !== undefined)
                throw new Error("Incomplete meter-key authorization");
        }
    }
    if (summary !== success) return;
    const covered = new Set<number>();
    for (const doc of evidence.documents)
        for (const time of doc.measurementTimes) covered.add(time);
    if ((session.evseId ?? "").trim() === "" || (evidence.meterSerialNumber ?? "").trim() === "" || session.dimensions.readings.invalid > 0 ||
        session.measurements.length === 0 || !session.measurements.some(s => s.readings.length > 0))
        throw new Error("Missing authorized measurement");
    for (const series of session.measurements) {
        if (series.meterId !== evidence.meterSerialNumber) throw new Error("Meter identity mismatch");
        for (const reading of series.readings) {
            const time = Date.parse(reading.timestamp ?? "");
            if (!covered.has(time) || (reading.ocmf && byHash.get(reading.ocmf.documentSha256)?.measurementTimes.includes(time) !== true))
                throw new Error("Missing meter-key coverage");
        }
    }
}

/** Cross-check reported signs and source text before replaying the arithmetic. */
function checkBalance(item: IMetrologicalBalance, direction: "charge" | "discharge",
                      policy: ReturnType<typeof normalizeBalancePolicy>): void {
    const terms = item.budget.terms;
    if (terms.length) {
        const charge = direction === "charge";
        const expected = new Map([
            ["station.begin", charge ? "-" : "+"], ["station.end", charge ? "+" : "-"],
            ["vehicle.begin", charge ? "+" : "-"], ["vehicle.end", charge ? "-" : "+"]
        ]);
        if (terms.some(t => t.id === "alignment")) expected.set("alignment", "+");
        // Loss estimates are unsigned and never enter a budget. A BMS balance always
        // needs an OBC loss, so it has no terms at all.
        if (item.auxiliaryMeterId !== null || !item.interval || !(Date.parse(item.interval.begin) < Date.parse(item.interval.end)) ||
            expected.size !== terms.length) throw new Error("Invalid balance interval or register count");
        const ids = [...expected.keys()];
        for (const [i, term] of terms.entries()) {
            if (term.id !== ids[i] || expected.get(term.id) !== term.sign) throw new Error("Invalid balance term");
            if (term.id === "alignment") {
                if (term.energy !== "0 J" || term.source !== null || term.coverageFactor !== "1" ||
                    term.uncertainty !== policy.alignmentUncertainty) throw new Error("Invalid alignment contribution");
            } else if (term.id.startsWith("station.")) {
                // No station meter signature covers an uncertainty, so a report may not claim one.
                if (term.coverageFactor !== "1" || term.source !== null || term.uncertainty !== null)
                    throw new Error("Invalid station uncertainty");
            } else {
                const source = term.source ?? "";
                const u = energyUncertaintyJoules(source);
                const reading = parseMetrologicalEnergyToJoules(source);
                if (!reading || term.energy !== reading.toFixed() + " J" ||
                    term.coverageFactor !== energyCoverageFactor(source) || term.uncertainty !== (u ? u.toFixed() + " J" : null))
                    throw new Error("Invalid metrological source");
            }
        }
    }
    const computed = calculateEnergyBalance(terms, policy);
    if (canonicalJSONStringify(computed) !== canonicalJSONStringify(item.budget))
        throw new Error("Inconsistent energy uncertainty budget");
}

/** Cross-check DCC verification claims and replay DCC-backed GUM energy budgets. */
function checkDCCVerification(dcc: IVerificationReportDCC, policy: ReturnType<typeof normalizeBalancePolicy> | undefined, isV6: boolean): void {
    const seen = new Set<string>();
    const trustedStations = new Set<string>();
    const trustedVehicles = new Set<string>();
    if (isV6) {
        const seenDeclared = new Set<string>();
        for (const ref of dcc.declaredMeters ?? []) {
            const key = `${ref.role}:${ref.meterId}`;
            if (seenDeclared.has(key)) throw new Error("Duplicate declared DCC meter entry");
            seenDeclared.add(key);
        }
    }
    for (const meter of dcc.meters) {
        const key = `${meter.role}:${meter.meterId}`;
        if (seen.has(key)) throw new Error("Duplicate DCC meter entry");
        seen.add(key);
        if (isV6) {
            const canAuthenticate =
                meter.binding !== "mismatch" &&
                meter.schema === "valid" &&
                meter.signature === "intact" &&
                meter.signer === "trusted";
            if (meter.contentBasis === "authenticated" && !canAuthenticate)
                throw new Error("Authenticated DCC contentBasis requires valid schema, intact signature, trusted signer, and non-mismatched binding");
            if (meter.trusted !== (meter.contentBasis === "authenticated" && meter.status === "verified"))
                throw new Error("Inconsistent DCC meter trust flag");
            if (meter.status === "missing-certificate" && (meter.schema !== "invalid" || meter.contentBasis !== "unauthenticated"))
                throw new Error("Missing DCC certificate cannot be schema-valid or authenticated");
        } else if (meter.trusted !== (meter.status === "verified")) {
            throw new Error("Inconsistent DCC meter trust flag");
        }
        if (meter.status === "missing-certificate" ? meter.sha256 !== null : meter.sha256 === null)
            throw new Error("Inconsistent DCC certificate digest");
        if (meter.trusted && (!meter.uncertaintyConsistent || meter.rangeViolations.length > 0 || meter.signatureAlgorithms.length === 0))
            throw new Error("Trusted DCC meter carries unresolved violations");
        if (meter.trusted) {
            if (meter.role === "station") trustedStations.add(meter.meterId);
            else trustedVehicles.add(meter.meterId);
        }
    }
    if (dcc.meters.length === 0 && (dcc.status !== "not-evaluated" || dcc.balances.charge !== null || dcc.balances.discharge !== null))
        throw new Error("Unexpected DCC status or balance without evaluated meters");
    for (const direction of ["charge", "discharge"] as const) {
        const item = dcc.balances[direction];
        if (item === null) continue;
        if (policy === undefined) throw new Error("DCC energy balance requires energyBalance policy");
        if (item.direction !== direction) throw new Error("Mismatched DCC balance direction");
        if (item.stationDCCTrusted && (item.stationMeterId === null || !trustedStations.has(item.stationMeterId)))
            throw new Error("Unproven trusted station DCC in balance");
        if (item.vehicleDCCTrusted && (item.vehicleMeterId === null || !trustedVehicles.has(item.vehicleMeterId)))
            throw new Error("Unproven trusted vehicle DCC in balance");
        for (const term of item.budget.terms) {
            if (term.id === "station.delta" && term.uncertainty !== null && !item.stationDCCTrusted)
                throw new Error("Station DCC balance term carries uncertainty without trusted DCC");
            if (term.id === "vehicle.delta" && term.uncertainty !== null && !item.vehicleDCCTrusted)
                throw new Error("Vehicle DCC balance term carries uncertainty without trusted DCC");
        }
        const computed = calculateEnergyBalance(item.budget.terms, policy);
        if (canonicalJSONStringify(computed) !== canonicalJSONStringify(item.budget))
            throw new Error("Inconsistent DCC energy uncertainty budget");
    }
}

/** Structural validation never authenticates the report or its measurements. */
export function parseVerificationReport(json: string): IVerificationReport {
    const value = parseJSONWithoutDuplicateKeys(json);
    if (!conforms(schema, value) && !conforms(schemaV2, value) && !conforms(schemaV3, value) &&
        !schemasV4.some(candidate => conforms(candidate, value)) &&
        !schemasV5.some(candidate => conforms(candidate, value)) &&
        !schemasV6.some(candidate => conforms(candidate, value)) &&
        !schemasV7.some(candidate => conforms(candidate, value))) throw new Error("Invalid Chargy verification report");
    const report = value as IVerificationReport;
    if (report.createdAt !== null && new Date(report.createdAt).toISOString() !== report.createdAt)
        throw new Error("Invalid report timestamp");
    if (report.importStatus !== "record" && report.sessions.length !== 0)
        throw new Error("Unexpected sessions without a record");
    if (report.policySha256 !== bytesToHex(sha256(canonicalJSONBytes(report.policy))))
        throw new Error("Verification policy digest mismatch");
    if (report.software.components) {
        const { sha256: expected, ...inventory } = report.software.components;
        const sorted = (keys: readonly string[]): boolean => keys.every((key, i) => i === 0 || (keys[i - 1] ?? "") < key);
        const referenced = new Set(inventory.bySession.flat());
        if (inventory.bySession.length !== report.sessions.length ||
            inventory.bySession.some(paths => !paths.length || !sorted(paths)) ||
            referenced.size !== inventory.modules.length || inventory.modules.some(m => !referenced.has(m.path)))
            throw new Error("Inconsistent session component references");
        if (!sorted(inventory.modules.map(m => m.path)) || !sorted(inventory.dependencies.map(d => d.purl)) ||
            inventory.dependencies.length === 0 || (report.sessions.length > 0) !== (inventory.modules.length > 0) ||
            expected !== bytesToHex(sha256(canonicalJSONBytes(inventory))))
            throw new Error("Invalid component inventory");
    }
    const trust = report.policy.trust;
    if (trust && ((trust.association !== null) !== (report.policy.meterKeyTrustSha256 !== undefined) ||
        (trust.evaluatedAt === null) !== (trust.association === null) ||
        trust.anchors.some(a => a.kind === "ev-key" ? report.policy.evPublicKeysSha256 === null :
            a.kind !== "dcc-key" && trust.association === null)))
        throw new Error("Inconsistent trust profile");
    for (const session of report.sessions) {
        if (session.costEvidence) {
            const order = ["chargingTariffs", "chargingPeriods", "totalCosts"];
            let previous = -1;
            for (const item of session.costEvidence) {
                const index = order.indexOf(item.field);
                if (index <= previous || item.sourceSha256 !== session.costEvidence[0]?.sourceSha256)
                    throw new Error("Inconsistent billing evidence");
                previous = index;
            }
        }
        if (session.energyBalances && report.policy.energyBalance) {
            for (const direction of ["charge", "discharge"] as const) {
                const item = session.energyBalances[direction];
                if ((item === null) !== (session.dimensions.evReconciliation[direction] === "not-evaluated"))
                    throw new Error("Missing or unexpected energy balance");
                if (item) checkBalance(item, direction, report.policy.energyBalance);
            }
        }
        if (session.dccVerification) checkDCCVerification(session.dccVerification, report.policy.energyBalance, report["@context"] === verificationReportContextV6 || report["@context"] === verificationReportContextV7);
        if (session.dimensions.keyEvidence) checkKeyEvidence(session, session.dimensions.keyEvidence);
        const counts = session.dimensions.readings;
        const actual = { valid: 0, invalid: 0, notEvaluated: 0 };
        for (const series of session.measurements) {
            for (const reading of series.readings) {
                actual[readingOutcome(reading.status)]++;
                if (reading.ocmf !== null && (session.context !== ocmfSessionContext || reading.status !== VerificationResult.ValidSignature))
                    throw new Error("Unexpected OCMF evidence");
            }
        }
        if (counts.valid !== actual.valid || counts.invalid !== actual.invalid || counts.notEvaluated !== actual.notEvaluated)
            throw new Error("Inconsistent report reading counts");
    }
    return freeze(report);
}

/** RFC 8785 JSON, identical for reports that differ only in object key order. */
export function serializeVerificationReport(report: IVerificationReport): string {
    return canonicalJSONStringify(report);
}
