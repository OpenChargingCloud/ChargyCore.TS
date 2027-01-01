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

// What a caller states about digital calibration certificates and what a verification finds.

import type { DCCSignaturePolicy} from "@vanaheimr/dcc";
import type { DCCSignatureAlgorithm, DCCVerificationKey } from "@vanaheimr/dcc";
import type { Decimal } from "decimal.js";
import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import type { IEVEnergyMeter, IEVFinding } from "./interfaces/IChargeTransparencyRecordEV";
import type { IEnergyBalancePolicy, IEnergyBudget } from "./MeasurementUncertainty";

export type DCCFindingCode =
    | "DCC_CERTIFICATE_MISSING"
    | "DCC_HASH_MISMATCH"
    | "DCC_SCHEMA_INVALID"
    | "DCC_TRUST_KEY_INVALID"
    | "DCC_NO_TRUST_ANCHORS"
    | "DCC_UNSIGNED"
    | "DCC_UNTRUSTED_SIGNER"
    | "DCC_SIGNATURE_POLICY_UNSATISFIED"
    | "DCC_SIGNATURE_INVALID"
    | "DCC_DEVICE_MISMATCH"
    | "DCC_MANUFACTURER_MISMATCH"
    | "DCC_MODEL_MISMATCH"
    | "DCC_FIRMWARE_MISMATCH"
    | "DCC_STATEMENT_INVALID"
    | "DCC_NOT_YET_VALID"
    | "DCC_EXPIRED"
    | "DCC_OPERATING_RANGE_EXCEEDED"
    | "DCC_UNCERTAINTY_UNDERSTATED"
    | "DCC_V2G_ASYMMETRIC_BIAS"
    | "DCC_CONNECTOR_RESISTANCE_EXCEEDED"
    | "DCC_SYSTEMATIC_BIAS_PRESENT"
    | "DCC_BALANCE_NON_CONFORMING";

/** Stable, language-neutral diagnostic finding codes emitted by PTB DCC verification (mapped in `i18n.json`). */
export const dccFindingCodes: readonly DCCFindingCode[] = [
    "DCC_CERTIFICATE_MISSING",
    "DCC_HASH_MISMATCH",
    "DCC_SCHEMA_INVALID",
    "DCC_TRUST_KEY_INVALID",
    "DCC_NO_TRUST_ANCHORS",
    "DCC_UNSIGNED",
    "DCC_UNTRUSTED_SIGNER",
    "DCC_SIGNATURE_POLICY_UNSATISFIED",
    "DCC_SIGNATURE_INVALID",
    "DCC_DEVICE_MISMATCH",
    "DCC_MANUFACTURER_MISMATCH",
    "DCC_MODEL_MISMATCH",
    "DCC_FIRMWARE_MISMATCH",
    "DCC_STATEMENT_INVALID",
    "DCC_NOT_YET_VALID",
    "DCC_EXPIRED",
    "DCC_OPERATING_RANGE_EXCEEDED",
    "DCC_UNCERTAINTY_UNDERSTATED",
    "DCC_V2G_ASYMMETRIC_BIAS",
    "DCC_CONNECTOR_RESISTANCE_EXCEEDED",
    "DCC_SYSTEMATIC_BIAS_PRESENT",
    "DCC_BALANCE_NON_CONFORMING"
];

export type DCCVerificationOutcome =
    | "verified"
    | "missing-certificate"
    | "hash-mismatch"
    | "schema-invalid"
    | "unsigned"
    | "signature-invalid"
    | "untrusted-signer"
    | "device-mismatch"
    | "firmware-mismatch"
    | "not-yet-valid"
    | "expired"
    | "out-of-range"
    | "uncertainty-understated";

export interface IDCCTrustedKeyDescriptor {
    readonly keyId?: string | undefined;
    readonly laboratoryCode?: string | undefined;
    readonly algorithm: DCCSignatureAlgorithm;
    /** Hex-encoded DER SubjectPublicKeyInfo (`exportSubjectPublicKeyInfo()`). */
    readonly spkiHex?: string | undefined;
    /** PEM-encoded SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`). */
    readonly publicKeyPem?: string | undefined;
    /** Hex-encoded raw public key bytes. */
    readonly rawPublicKeyHex?: string | undefined;
}

export type DCCTrustedKeyInput = DCCVerificationKey | IDCCTrustedKeyDescriptor;

export interface IDCCDocumentInput {
    readonly name?: string | undefined;
    readonly xml: string | Uint8Array;
}

export interface IDCCTrustPolicy {
    readonly trustedKeys: readonly DCCTrustedKeyInput[];
    readonly signaturePolicy?: DCCSignaturePolicy | undefined;
    readonly allowFinalReleaseVersion?: boolean | undefined;
    readonly maxCalibrationAgeDays?: number | undefined;
    readonly requireFirmwareMatch?: boolean | undefined;
    readonly certificates?: readonly IDCCDocumentInput[] | undefined;
}

export interface IDCCTrustPolicySnapshot {
    readonly trustedKeys: readonly IDCCTrustedKeyDescriptor[];
    readonly signaturePolicy?: DCCSignaturePolicy | undefined;
    readonly allowFinalReleaseVersion?: boolean | undefined;
    readonly maxCalibrationAgeDays?: number | undefined;
    readonly requireFirmwareMatch?: boolean | undefined;
    readonly certificates?: readonly { readonly name?: string | undefined; readonly xml: string }[] | undefined;
}

export type DCCOperatingQuantityKind = "current" | "voltage" | "power" | "temperature";

export interface IDCCRangeInterval {
    readonly quantity: DCCOperatingQuantityKind;
    readonly min: string;
    readonly max: string;
    readonly unit: "A" | "V" | "W" | "K";
}

export interface IDCCRangeViolation {
    readonly quantity: DCCOperatingQuantityKind;
    readonly observed: string;
    readonly calibratedMin: string;
    readonly calibratedMax: string;
}

export interface IDCCDirectionalUncertainty {
    /** Expanded relative uncertainty in percent, e.g. `"0.18 %"`. */
    readonly relativePercent?: string | undefined;
    /** Expanded absolute energy uncertainty in Joules, e.g. `"36000 J"`. */
    readonly absoluteEnergyJoules?: string | undefined;
    /** Coverage factor `k` corresponding to the expanded uncertainty (e.g. `"2"`). */
    readonly coverageFactor: string;
    /** Mean systematic relative error `(indicated - reference) / reference` in percent, e.g. `"1.4 %"` or `"-1.4 %"`. */
    readonly systematicBiasPercent?: string | undefined;
}

export interface IDCCCableResistanceProfile {
    /** Calibrated 4-wire loop / connector resistance in Ohms (exact decimal string, e.g. `"0.0011"`). */
    readonly resistanceOhm: string;
    /** Standard (`k=1`) uncertainty of the calibrated resistance in Ohms (e.g. `"0.000025"`). */
    readonly standardUncertaintyOhm: string;
    /** Coverage factor `k` (e.g. `"2"`). */
    readonly coverageFactor: string;
    /** Human-readable Metrological Text representation, e.g. `"(1.1 ±0.05) mΩ, k=2"`. */
    readonly displayText: string;
}

export interface IDCCConnectorResistanceCheck {
    readonly status: "withinCalibratedBounds" | "degraded";
    readonly calibratedResistance: string;
    readonly observedResistance: string;
    readonly excessResistanceOhm: string;
    /** Peak uncompensated contact heating power `I_max^2 * max(0, R_obs - R_cal)` in Metrological Text (`W`). */
    readonly peakExcessHeatPowerWatts?: string | undefined;
    /** Estimated uncompensated energy loss over the session duration in Metrological Text (`kWh`). */
    readonly estimatedUncompensatedLossKWh?: string | undefined;
}

export interface IDCCObservedTelemetry {
    readonly currentsAmpere?: readonly Decimal[] | undefined;
    readonly voltagesVolt?: readonly Decimal[] | undefined;
    readonly powersWatt?: readonly Decimal[] | undefined;
    readonly temperaturesKelvin?: readonly Decimal[] | undefined;
    readonly observedLoopResistanceOhm?: Decimal | undefined;
    readonly observedLoopResistanceStandardUncertaintyOhm?: Decimal | undefined;
}

export interface IDCCDeclaredSeriesUncertainty {
    readonly deltaJoules: Decimal;
    readonly endpointStandardUncertaintyJoules: Decimal;
}

export interface IDCCMeterVerificationOptions {
    readonly expectedDccHash?: string | undefined;
    readonly meter?: chargyInterfaces.IEnergyMeter | IEVEnergyMeter | undefined;
    readonly meterId?: string | undefined;
    readonly sessionInterval?: { readonly begin: string; readonly end: string } | undefined;
    readonly observedTelemetry?: IDCCObservedTelemetry | undefined;
    readonly declaredRelativeUncertaintyText?: string | undefined;
    readonly declaredSeriesUncertainties?: readonly IDCCDeclaredSeriesUncertainty[] | undefined;
}

export type DCCBindingStatus = "match" | "mismatch" | "undeclared";
export type DCCSchemaStatus = "valid" | "invalid";
export type DCCSignatureIntegrity = "intact" | "invalid" | "unsigned" | "notCheckable";
export type DCCSignerTrust = "trusted" | "unknown" | "noTrustAnchors";
export type DCCContentBasis = "authenticated" | "unauthenticated";

/** Declared DCC reference on a station or vehicle energy meter (exposed even without a trust policy). */
export interface IDCCDeclaredMeterReference {
    readonly role: "station" | "vehicle";
    readonly meterId: string;
    readonly dccHash: string | null;
    readonly dccUrl: string | null;
    readonly hasInlineXml: boolean;
}

/**
 * The outcome for one meter. With `status: "missing-certificate"` there was no document to
 * check: `sha256` is `null`, and `binding`, `schema`, `signature`, `signatureAlgorithms` and
 * `uncertaintyConsistent` carry fixed placeholders that state nothing about a certificate. In
 * particular `binding: "undeclared"` does not mean that no digest was declared; what the record
 * declares is in `ISessionDCCVerificationResult.declaredMeters`.
 */
export interface IDCCVerificationResult {
    readonly status: DCCVerificationOutcome;
    readonly binding: DCCBindingStatus;
    readonly schema: DCCSchemaStatus;
    readonly signature: DCCSignatureIntegrity;
    readonly signer: DCCSignerTrust;
    readonly contentBasis: DCCContentBasis;
    readonly trusted: boolean;
    readonly sha256: string | null;
    readonly certificateId: string | null;
    readonly schemaVersion: string | null;
    readonly laboratoryName: string | null;
    readonly laboratoryCode: string | null;
    readonly beginPerformanceDate: string | null;
    readonly endPerformanceDate: string | null;
    readonly validUntilDate: string | null;
    readonly signatureAlgorithms: readonly DCCSignatureAlgorithm[];
    readonly isHybridProtected: boolean;
    readonly isQuantumResistant: boolean;
    readonly matchedItemIdentifications: readonly string[];
    readonly matchedModel: string | null;
    readonly matchedFirmwareVersions: readonly string[];
    readonly calibratedRanges: readonly IDCCRangeInterval[];
    readonly rangeViolations: readonly IDCCRangeViolation[];
    readonly uncertaintyConsistent: boolean;
    readonly chargeCalibration?: IDCCDirectionalUncertainty | undefined;
    readonly dischargeCalibration?: IDCCDirectionalUncertainty | undefined;
    readonly v2gRoundTripBiasPercent?: string | undefined;
    readonly cableResistance?: IDCCCableResistanceProfile | undefined;
    readonly connectorCheck?: IDCCConnectorResistanceCheck | undefined;
    readonly findings: readonly IEVFinding[];
}

export interface IDCCBackedEnergyBalanceResult {
    readonly direction: "charge" | "discharge";
    readonly stationDCC?: IDCCVerificationResult | undefined;
    readonly vehicleDCC?: IDCCVerificationResult | undefined;
    readonly budget: IEnergyBudget;
    /** Systematic bias implied by the verified station DCC over the billed delta, e.g. `"0.84 kWh"` (`indicated - true`). */
    readonly estimatedStationSystematicBiasKWh?: string | undefined;
    /** Bias-corrected energy residual (`residual - stationBias`) in Metrological Text (`kWh`). */
    readonly biasCorrectedResidualKWh?: string | undefined;
    readonly connectorCheck?: IDCCConnectorResistanceCheck | undefined;
    readonly findings: readonly IEVFinding[];
}

export interface ISessionDCCVerificationResult {
    readonly status: "verified" | "warning" | "invalid" | "not-evaluated";
    readonly declaredMeters: readonly IDCCDeclaredMeterReference[];
    readonly stationMeters: Readonly<Record<string, IDCCVerificationResult>>;
    readonly evMeters: Readonly<Record<string, IDCCVerificationResult>>;
    readonly chargeBalance?: IDCCBackedEnergyBalanceResult | undefined;
    readonly dischargeBalance?: IDCCBackedEnergyBalanceResult | undefined;
    readonly connectorCheck?: IDCCConnectorResistanceCheck | undefined;
    readonly findings: readonly IEVFinding[];
}

export interface ISessionDCCVerificationOptions {
    readonly energyBalance?: IEnergyBalancePolicy | undefined;
}
