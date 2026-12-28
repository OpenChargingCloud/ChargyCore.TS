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
import {
    DCCList,
    DCCMcborSignature,
    DCCQuantity,
    DCCSchema,
    DCCSignaturePolicy,
    DCCXmlSignature,
    DSIReal,
    DigitalCalibrationCertificate,
    parseXml,
    tryParseDSIRealToMetrologicalValue,
    tryToMetrologicalValues,
    type AnyDSIQuantity,
    type DCCData,
    type DCCInfluenceCondition,
    type DCCItem,
    type DCCItemList,
    type DCCMeasurementResult,
    type DCCRelativeUncertainty,
    type DCCResult,
    type DCCSignatureAlgorithm,
    type DCCSignatureResult,
    type DCCText,
    type DCCUncertainty,
    type DCCVerificationKey
} from "@vanaheimr/dcc";
import { DCCKey } from "@vanaheimr/dcc/crypto";
import {
    exponentOf,
    mantissaOf,
    Units,
    type DecimalNumber
} from "@vanaheimr/metrological-cbor";
import { Decimal } from "decimal.js";
import {
    energyCoverageFactor,
    energyUncertaintyJoules,
    formatKWhAsMetrologicalText,
    parseMetrologicalEnergyToJoules,
    parseMetrologicalEnergyToKWh,
    parseMetrologicalMeasurement
} from "./EVMetrologicalCBOR";
import {
    joulesToKWh,
    stationDeltaEnergy,
    stationEnergyDirection,
    subtractQuantities,
    wattHoursToJoules
} from "./EnergyQuantities";
import {
    calculateEnergyBalance,
    type IEnergyBalancePolicy,
    type IEnergyBalanceTerm,
    type IEnergyBudget
} from "./MeasurementUncertainty";
import type { IChargeTransparencyRecord, IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import type {
    IElectricVehicle,
    IEVEnergyMeter,
    IEVFinding
} from "./interfaces/IChargeTransparencyRecordEV";
import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import type {
    IDCCConnectorCheckDetailSummary,
    IDCCEnergyBalanceDetailSummary,
    IDCCMeterDetailSummary,
    IDCCSessionDetailSummary
} from "./MeasurementDetails";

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

const Calc = Decimal.clone({ precision: 50, rounding: Decimal.ROUND_HALF_EVEN });
const KELVIN_OFFSET = new Calc("273.15");
const HUNDRED = new Calc(100);

function decimalFromNumber(dn: DecimalNumber): Decimal {
    return new Calc(`${mantissaOf(dn).toString()}e${exponentOf(dn)}`);
}

// Use the DCC adapter's own value type. Its mCBOR minor may differ from
// the core codec. Only the decimal fields and unit identifiers cross here.
type MetrologicalValue = NonNullable<ReturnType<typeof tryParseDSIRealToMetrologicalValue>>;

function mvBaseMagnitude(mv: MetrologicalValue): Decimal {
    return new Calc(`${mantissaOf(mv.value).toString()}e${exponentOf(mv.value) + mv.prefix}`);
}

function mvUncertaintyBase(mv: Pick<MetrologicalValue, "uncertainty" | "prefix">): { expanded: Decimal; standard: Decimal; k: Decimal } | null {
    const u = mv.uncertainty;
    if (u === undefined) return null;
    const expanded = new Calc(`${mantissaOf(u.magnitude).toString()}e${exponentOf(u.magnitude) + mv.prefix}`);
    if (expanded.isNegative()) return null;
    const k = u.coverageFactor !== undefined ? decimalFromNumber(u.coverageFactor) : new Calc(1);
    if (k.lte(0)) return null;
    return { expanded, standard: expanded.div(k), k };
}

function cleanDecimalString(value: Decimal, maxFractionDigits = 9): string {
    const rounded = value.toDecimalPlaces(maxFractionDigits, Decimal.ROUND_HALF_EVEN);
    return rounded.toFixed();
}

const MCBOR_HEX_PREFIX = "mcbor-hex:";

function isMcborHexText(input: string): boolean {
    if (!input.startsWith(MCBOR_HEX_PREFIX)) return false;
    const hex = input.slice(MCBOR_HEX_PREFIX.length).trim();
    return hex.length >= 4 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex);
}

function hasMcborDccTagPrefix(bytes: Uint8Array): boolean {
    return (bytes.length >= 2 && bytes[0] === 0xd8 && bytes[1] === 0x62) ||
           (bytes.length >= 3 && bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7);
}

function isCoseSignMcborDcc(bytes: Uint8Array): boolean {
    return (bytes.length >= 2 && bytes[0] === 0xd8 && bytes[1] === 0x62) ||
           (bytes.length >= 5 && bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7 && bytes[3] === 0xd8 && bytes[4] === 0x62);
}

function rawBytesOf(input: string | Uint8Array): Uint8Array {
    if (typeof input === "string") {
        return isMcborHexText(input)
            ? hexToBytes(input.slice(MCBOR_HEX_PREFIX.length).trim())
            : new TextEncoder().encode(input);
    }
    return input;
}

function rawXmlTextOf(input: string | Uint8Array): string {
    const text = typeof input === "string" ? input : new TextDecoder("utf-8").decode(input);
    return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
}

/** Computes the exact lowercase hex SHA-256 digest of a raw DCC XML or binary `mCBOR-DCC` payload. */
export function computeDCCSha256(input: string | Uint8Array): string {
    return bytesToHex(sha256(rawBytesOf(input)));
}

/** Normalizes a `dccHash` (`"sha256:<64-hex>"` or `"<64-hex>"`) to 64 lowercase hex digits, or `null` if malformed. */
export function normalizeExpectedDccHash(expected: string): string | null {
    const match = /^(?:sha256:)?([0-9a-fA-F]{64})$/.exec(expected.trim());
    return match?.[1] !== undefined ? match[1].toLowerCase() : null;
}

/**
 * Pure, DOM-free check whether an XML string or byte buffer is a PTB Digital
 * Calibration Certificate (`<dcc:digitalCalibrationCertificate>` in `https://ptb.de/dcc`).
 */
export function isDigitalCalibrationCertificateXml(input: string | Uint8Array): boolean {
    if (typeof input === "string" && isMcborHexText(input)) return false;
    if (typeof input !== "string" && hasMcborDccTagPrefix(input)) return false;
    const text = rawXmlTextOf(input).trim();
    if (!text.startsWith("<") || !text.includes("digitalCalibrationCertificate"))
        return false;
    try {
        const doc = parseXml(text);
        return doc.root.name.localName === "digitalCalibrationCertificate" &&
               doc.root.name.namespaceUri === DCCSchema.NAMESPACE_URI;
    } catch {
        return false;
    }
}

/**
 * Pure, DOM-free check whether a binary byte buffer is a deterministic `mCBOR-DCC (v1)`
 * certificate (CBOR Tag `55799` `#6.55799(DccRootMap)` or RFC 9052 `COSE_Sign` CBOR Tag `98`).
 */
export function isDigitalCalibrationCertificateMcbor(input: Uint8Array): boolean {
    if (!hasMcborDccTagPrefix(input))
        return false;
    try {
        DigitalCalibrationCertificate.parseAuto(input);
        return true;
    } catch {
        return false;
    }
}

/**
 * Pure, DOM-free check whether an input payload is either a PTB DCC v3.4.0 XML
 * document or a binary `mCBOR-DCC (v1)` certificate.
 */
export function isDigitalCalibrationCertificate(input: string | Uint8Array): boolean {
    if (typeof input === "string") {
        return isMcborHexText(input)
            ? isDigitalCalibrationCertificateMcbor(rawBytesOf(input))
            : isDigitalCalibrationCertificateXml(input);
    }
    return isDigitalCalibrationCertificateMcbor(input) || isDigitalCalibrationCertificateXml(input);
}

function tryParseAnyDCC(input: string | Uint8Array): DigitalCalibrationCertificate | undefined {
    const mcborBytes = typeof input !== "string"
        ? (hasMcborDccTagPrefix(input) ? input : null)
        : (isMcborHexText(input) ? rawBytesOf(input) : null);
    if (mcborBytes !== null) {
        try {
            return DigitalCalibrationCertificate.parseAuto(mcborBytes);
        } catch {
            return undefined;
        }
    }
    return DigitalCalibrationCertificate.tryParse(rawXmlTextOf(input));
}

function isLiveVerificationKey(entry: DCCTrustedKeyInput): entry is DCCVerificationKey {
    return typeof (entry as { verify?: unknown }).verify === "function" &&
           typeof (entry as { exportSubjectPublicKeyInfo?: unknown }).exportSubjectPublicKeyInfo === "function";
}

/**
 * Produces a deterministic, JSON-serializable snapshot of a caller's DCC trust
 * policy suitable for canonical hashing (`policy.dccTrustSha256`) and VEP archiving.
 */
export function snapshotDCCTrustPolicy(policy: IDCCTrustPolicy): IDCCTrustPolicySnapshot {
    const trustedKeys: IDCCTrustedKeyDescriptor[] = policy.trustedKeys.map(entry => {
        if (isLiveVerificationKey(entry)) {
            return {
                algorithm: entry.algorithm,
                spkiHex: bytesToHex(entry.exportSubjectPublicKeyInfo())
            };
        }
        return {
            ...(entry.keyId !== undefined ? { keyId: entry.keyId } : {}),
            ...(entry.laboratoryCode !== undefined ? { laboratoryCode: entry.laboratoryCode } : {}),
            algorithm: entry.algorithm,
            ...(entry.spkiHex !== undefined ? { spkiHex: entry.spkiHex.trim().toLowerCase() } : {}),
            ...(entry.publicKeyPem !== undefined ? { publicKeyPem: entry.publicKeyPem } : {}),
            ...(entry.rawPublicKeyHex !== undefined ? { rawPublicKeyHex: entry.rawPublicKeyHex.trim().toLowerCase() } : {})
        };
    });
    const certificates = policy.certificates?.map(c => ({
        ...(c.name !== undefined ? { name: c.name } : {}),
        xml: typeof c.xml === "string"
            ? (isMcborHexText(c.xml) ? MCBOR_HEX_PREFIX + c.xml.slice(MCBOR_HEX_PREFIX.length).trim().toLowerCase() : rawXmlTextOf(c.xml))
            : (hasMcborDccTagPrefix(c.xml) ? MCBOR_HEX_PREFIX + bytesToHex(c.xml) : rawXmlTextOf(c.xml))
    }));
    return {
        trustedKeys,
        ...(policy.signaturePolicy !== undefined ? { signaturePolicy: policy.signaturePolicy } : {}),
        ...(policy.allowFinalReleaseVersion !== undefined ? { allowFinalReleaseVersion: policy.allowFinalReleaseVersion } : {}),
        ...(policy.maxCalibrationAgeDays !== undefined ? { maxCalibrationAgeDays: policy.maxCalibrationAgeDays } : {}),
        ...(policy.requireFirmwareMatch !== undefined ? { requireFirmwareMatch: policy.requireFirmwareMatch } : {}),
        ...(certificates !== undefined && certificates.length > 0 ? { certificates } : {})
    };
}

async function resolveTrustedKeys(policy: IDCCTrustPolicy): Promise<{ keys: DCCVerificationKey[]; errors: string[] }> {
    const keys: DCCVerificationKey[] = [];
    const errors: string[] = [];
    for (const entry of policy.trustedKeys) {
        if (isLiveVerificationKey(entry)) {
            keys.push(entry);
            continue;
        }
        try {
            if (entry.spkiHex !== undefined) {
                keys.push(await DCCKey.importSubjectPublicKeyInfo(entry.algorithm, hexToBytes(entry.spkiHex.trim())));
            } else if (entry.publicKeyPem !== undefined) {
                keys.push(await DCCKey.importFromPem(entry.algorithm, entry.publicKeyPem));
            } else if (entry.rawPublicKeyHex !== undefined) {
                keys.push(await DCCKey.importRawPublicKey(entry.algorithm, hexToBytes(entry.rawPublicKeyHex.trim())));
            } else {
                errors.push(`Trusted key descriptor '${entry.keyId ?? entry.algorithm}' specifies neither spkiHex, publicKeyPem, nor rawPublicKeyHex.`);
            }
        } catch (error) {
            errors.push(`Failed to import trusted DCC key '${entry.keyId ?? entry.algorithm}': ${error instanceof Error ? error.message : String(error)}`);
        }
    }
    return { keys, errors };
}

function flattenItems(list: DCCItemList): DCCItem[] {
    const result: DCCItem[] = [];
    function visit(item: DCCItem): void {
        result.push(item);
        if (item.subItems !== undefined) {
            for (const sub of item.subItems.items) visit(sub);
        }
    }
    for (const item of list.items) visit(item);
    return result;
}

function textValues(text: DCCText | undefined): string[] {
    if (text === undefined) return [];
    return text.contents.map(c => c.value.trim()).filter(v => v.length > 0);
}

function parseUtcDate(xsdDate: string): { year: number; month: number; day: number } | null {
    const match = /^(\d{4})-(\d{2})-(\d{2})(?:Z|[+-]\d{2}:\d{2})?$/.exec(xsdDate.trim());
    if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined)
        return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const probe = new Date(Date.UTC(year, month - 1, day));
    if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day)
        return null;
    return { year, month, day };
}

function formatUtcDate(year: number, month: number, day: number): string {
    return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

function addIsoDatePeriod(baseDate: string, isoPeriod: string): { dateText: string; endOfDayMs: number } | null {
    const base = parseUtcDate(baseDate);
    const match = /^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?$/.exec(isoPeriod.trim());
    if (base === null || match === null || (match[1] === undefined && match[2] === undefined && match[3] === undefined))
        return null;
    const years = match[1] !== undefined ? Number(match[1]) : 0;
    const months = match[2] !== undefined ? Number(match[2]) : 0;
    const days = match[3] !== undefined ? Number(match[3]) : 0;

    const totalMonths = (base.year + years) * 12 + (base.month - 1) + months;
    const targetYear = Math.floor(totalMonths / 12);
    const targetMonth = (totalMonths % 12) + 1;
    const maxDayInMonth = new Date(Date.UTC(targetYear, targetMonth, 0)).getUTCDate();
    const clampedDay = Math.min(base.day, maxDayInMonth);
    const finalDate = new Date(Date.UTC(targetYear, targetMonth - 1, clampedDay + days, 23, 59, 59, 999));
    return {
        dateText: formatUtcDate(finalDate.getUTCFullYear(), finalDate.getUTCMonth() + 1, finalDate.getUTCDate()),
        endOfDayMs: finalDate.getTime()
    };
}

type DirectionScope = "charge" | "discharge" | "both";

function classifyDirectionScope(tokens: readonly string[]): DirectionScope {
    const joined = tokens.join(" ").toLowerCase();
    const isDischarge = /\b(chargy_discharge|eichrecht_export|iec_export|discharge|discharging|export|2\.8\.0|entladung|rueckspeisung|rückspeisung)\b/.test(joined);
    const isCharge = /\b(chargy_charge|eichrecht_import|iec_import|charge|charging|import|1\.8\.0|ladung|bezug)\b/.test(joined);
    if (isDischarge && !isCharge) return "discharge";
    if (isCharge && !isDischarge) return "charge";
    return "both";
}

function mergeDirectionScope(parent: DirectionScope, childTokens: readonly string[]): DirectionScope {
    const child = classifyDirectionScope(childTokens);
    return child === "both" ? parent : child;
}

function scopeAppliesTo(scope: DirectionScope, target: "charge" | "discharge"): boolean {
    return scope === "both" || scope === target;
}

function scopeTokensOf(
    node: { readonly refType?: readonly string[] | undefined; readonly id?: string | undefined },
    name?: DCCText
): string[] {
    return [...(node.refType ?? []), node.id ?? "", ...textValues(name)];
}

function dsiQuantityToMetrologicalValues(dsi: AnyDSIQuantity | undefined): MetrologicalValue[] {
    if (dsi === undefined) return [];
    if (dsi.kind === "realInterval") {
        const lower = new DSIReal({ value: dsi.lowerBound, unit: dsi.unit }).tryToMetrologicalValue({ allowStandardUncertaintyFallback: true });
        const upper = new DSIReal({ value: dsi.upperBound, unit: dsi.unit }).tryToMetrologicalValue({ allowStandardUncertaintyFallback: true });
        return [lower, upper].filter((v): v is MetrologicalValue => v !== undefined);
    }
    if (dsi.kind === "realListXMLList" || dsi.kind === "realList") {
        const list = tryToMetrologicalValues(dsi, { allowStandardUncertaintyFallback: true });
        return list !== undefined ? [...list] : [];
    }
    if (dsi.kind === "list") {
        return dsi.children.flatMap(item => dsiQuantityToMetrologicalValues(item));
    }
    if (dsi.kind === "real" || dsi.kind === "hybrid" || dsi.kind === "constant") {
        const single = tryParseDSIRealToMetrologicalValue(dsi, { allowStandardUncertaintyFallback: true });
        return single !== undefined ? [single] : [];
    }
    return [];
}

function relativeUnitToPercentFactor(unitText: string): Decimal | null {
    const trimmed = unitText.trim();
    if (trimmed === "\\percent" || trimmed === "%") return new Calc(1);
    if (trimmed === "\\one" || trimmed === "1") return HUNDRED;
    if (trimmed === "\\ppm" || trimmed === "ppm") return new Calc("0.0001");
    return null;
}

interface RangeAccumulator {
    min: Decimal;
    max: Decimal;
    unit: "A" | "V" | "W" | "K";
}

interface DirectionAccumulator {
    maxStdPercent: Decimal | null;
    expandedPercent: Decimal | null;
    percentK: Decimal;
    maxStdJoules: Decimal | null;
    expandedJoules: Decimal | null;
    joulesK: Decimal;
    biasSamplesPercent: Decimal[];
}

function emptyDirectionAccumulator(): DirectionAccumulator {
    return {
        maxStdPercent: null,
        expandedPercent: null,
        percentK: new Calc(2),
        maxStdJoules: null,
        expandedJoules: null,
        joulesK: new Calc(2),
        biasSamplesPercent: []
    };
}

function recordRelativeCandidate(acc: DirectionAccumulator, expandedPercent: Decimal, k: Decimal): void {
    if (expandedPercent.isNegative() || k.lte(0)) return;
    const std = expandedPercent.div(k);
    if (acc.maxStdPercent === null || std.gt(acc.maxStdPercent)) {
        acc.maxStdPercent = std;
        acc.expandedPercent = expandedPercent;
        acc.percentK = k;
    }
}

function recordAbsoluteJoulesCandidate(acc: DirectionAccumulator, expandedJoules: Decimal, k: Decimal): void {
    if (expandedJoules.isNegative() || k.lte(0)) return;
    const std = expandedJoules.div(k);
    if (acc.maxStdJoules === null || std.gt(acc.maxStdJoules)) {
        acc.maxStdJoules = std;
        acc.expandedJoules = expandedJoules;
        acc.joulesK = k;
    }
}

function extractRelativeUncertaintyBlock(rel: DCCRelativeUncertainty, targets: readonly DirectionAccumulator[]): void {
    for (let i = 0; i < rel.values.length; i++) {
        const rawVal = rel.values[i];
        const unitToken = rel.units[i] ?? rel.units[0];
        if (rawVal === undefined || unitToken === undefined) continue;
        const factor = relativeUnitToPercentFactor(unitToken);
        if (factor === null) continue;
        const expandedPercent = decimalFromNumber(rawVal).abs().times(factor);
        const rawK = rel.coverageFactors?.[i] ?? rel.coverageFactors?.[0];
        const k = rawK !== undefined ? decimalFromNumber(rawK) : new Calc(2);
        for (const acc of targets) recordRelativeCandidate(acc, expandedPercent, k);
    }
}

function extractUncertaintiesList(uncertainties: readonly DCCUncertainty[] | undefined, targets: readonly DirectionAccumulator[]): void {
    if (uncertainties === undefined) return;
    for (const entry of uncertainties) {
        if (entry.content.kind === "relativeUncertainty") {
            extractRelativeUncertaintyBlock(entry.content.relativeUncertainty, targets);
        }
    }
}

function recordOperatingRangeFromMv(ranges: Map<DCCOperatingQuantityKind, RangeAccumulator>, mv: MetrologicalValue): void {
    if (mv.unit.kind !== "named") return;
    const base = mvBaseMagnitude(mv);
    let kind: DCCOperatingQuantityKind;
    let unit: "A" | "V" | "W" | "K";
    let normalized = base;

    switch (mv.unit.unit.id) {
        case Units.Ampere:
            kind = "current";
            unit = "A";
            break;
        case Units.Volt:
            kind = "voltage";
            unit = "V";
            break;
        case Units.Watt:
            kind = "power";
            unit = "W";
            break;
        case Units.Kelvin:
            kind = "temperature";
            unit = "K";
            break;
        case Units.DegreeCelsius:
            kind = "temperature";
            unit = "K";
            normalized = base.plus(KELVIN_OFFSET);
            break;
        default:
            return;
    }

    const existing = ranges.get(kind);
    if (existing === undefined) {
        ranges.set(kind, { min: normalized, max: normalized, unit });
    } else {
        if (normalized.lt(existing.min)) existing.min = normalized;
        if (normalized.gt(existing.max)) existing.max = normalized;
    }
}

function collectInfluenceConditions(
    conditions: readonly DCCInfluenceCondition[] | undefined,
    ranges: Map<DCCOperatingQuantityKind, RangeAccumulator>
): void {
    if (conditions === undefined) return;
    for (const cond of conditions) {
        for (const qty of cond.data?.allQuantities() ?? []) {
            for (const mv of dsiQuantityToMetrologicalValues(qty.dsiQuantity)) {
                recordOperatingRangeFromMv(ranges, mv);
            }
        }
    }
}

function extractDsiDimensionlessPercentValues(dsi: AnyDSIQuantity | undefined): { valuesPercent: Decimal[]; uncertaintiesPercent: { expanded: Decimal; k: Decimal }[] } {
    const valuesPercent: Decimal[] = [];
    const uncertaintiesPercent: { expanded: Decimal; k: Decimal }[] = [];
    if (dsi === undefined) return { valuesPercent, uncertaintiesPercent };

    if (dsi.kind === "real") {
        const factor = relativeUnitToPercentFactor(dsi.unit.toString());
        if (factor !== null) {
            valuesPercent.push(decimalFromNumber(dsi.value).times(factor));
            if (dsi.uncertainty?.kind === "expandedMU") {
                uncertaintiesPercent.push({
                    expanded: decimalFromNumber(dsi.uncertainty.valueExpandedMU).abs().times(factor),
                    k: decimalFromNumber(dsi.uncertainty.coverageFactor)
                });
            } else if (dsi.uncertainty?.kind === "standardMU") {
                uncertaintiesPercent.push({
                    expanded: decimalFromNumber(dsi.uncertainty.valueStandardMU).abs().times(factor),
                    k: new Calc(1)
                });
            }
        }
    } else if (dsi.kind === "realListXMLList" || dsi.kind === "realList") {
        const reals = dsi.kind === "realList" ? dsi.items : dsi.expandToReals();
        for (const entry of reals) {
            const sub = extractDsiDimensionlessPercentValues(entry);
            valuesPercent.push(...sub.valuesPercent);
            uncertaintiesPercent.push(...sub.uncertaintiesPercent);
        }
    }
    return { valuesPercent, uncertaintiesPercent };
}

function toComparableEnergyOrPowerBase(mv: MetrologicalValue): { kind: "energy" | "power"; value: Decimal; uncertainty: { expanded: Decimal; standard: Decimal; k: Decimal } | null } | null {
    if (mv.unit.kind !== "named") return null;
    const mag = mvBaseMagnitude(mv);
    const unc = mvUncertaintyBase(mv);
    // The exact conversion returns a type with tens of thousands of digits. Every
    // division and square root of the profile would inherit that precision, so a
    // certificate of a few kilobytes could keep the verifier busy for minutes.
    const joules = (wattHours: Decimal): Decimal => new Calc(wattHoursToJoules(wattHours));
    if (mv.unit.unit.id === Units.WattHour) {
        return {
            kind: "energy",
            value: joules(mag),
            uncertainty: unc !== null
                ? { expanded: joules(unc.expanded), standard: joules(unc.standard), k: unc.k }
                : null
        };
    }
    if (mv.unit.unit.id === Units.Joule) {
        return { kind: "energy", value: mag, uncertainty: unc };
    }
    if (mv.unit.unit.id === Units.Watt) {
        return { kind: "power", value: mag, uncertainty: unc };
    }
    return null;
}

function formatResistanceDisplay(ohm: Decimal, expandedOhm: Decimal, k: Decimal): string {
    if (ohm.abs().lt(1)) {
        const mOhm = cleanDecimalString(ohm.times(1000), 6);
        const uMOhm = cleanDecimalString(expandedOhm.times(1000), 6);
        return `(${mOhm} ±${uMOhm}) mΩ, k=${cleanDecimalString(k, 3)}`;
    }
    return `(${cleanDecimalString(ohm, 6)} ±${cleanDecimalString(expandedOhm, 6)}) Ω, k=${cleanDecimalString(k, 3)}`;
}

interface ExtractedMetrologicalProfile {
    readonly calibratedRanges: readonly IDCCRangeInterval[];
    readonly chargeCalibration?: IDCCDirectionalUncertainty | undefined;
    readonly dischargeCalibration?: IDCCDirectionalUncertainty | undefined;
    readonly v2gRoundTripBiasPercent?: string | undefined;
    readonly cableResistance?: IDCCCableResistanceProfile | undefined;
    readonly chargeAccumulator: DirectionAccumulator;
    readonly dischargeAccumulator: DirectionAccumulator;
}

function buildDirectionalSummary(acc: DirectionAccumulator): IDCCDirectionalUncertainty | undefined {
    const hasRel = acc.expandedPercent !== null;
    const hasAbs = acc.expandedJoules !== null;
    const hasBias = acc.biasSamplesPercent.length > 0;
    if (!hasRel && !hasAbs && !hasBias) return undefined;

    const k = hasRel ? acc.percentK : hasAbs ? acc.joulesK : new Calc(2);
    let meanBias: string | undefined;
    if (hasBias) {
        let sum = new Calc(0);
        for (const s of acc.biasSamplesPercent) sum = sum.plus(s);
        meanBias = `${cleanDecimalString(sum.div(acc.biasSamplesPercent.length), 6)} %`;
    }
    return {
        ...(acc.expandedPercent !== null ? { relativePercent: `${cleanDecimalString(acc.expandedPercent, 6)} %` } : {}),
        ...(acc.expandedJoules !== null ? { absoluteEnergyJoules: `${cleanDecimalString(acc.expandedJoules, 6)} J` } : {}),
        coverageFactor: cleanDecimalString(k, 4),
        ...(meanBias !== undefined ? { systematicBiasPercent: meanBias } : {})
    };
}

function extractMetrologicalProfile(cert: DigitalCalibrationCertificate): ExtractedMetrologicalProfile {
    const ranges = new Map<DCCOperatingQuantityKind, RangeAccumulator>();
    const chargeAcc = emptyDirectionAccumulator();
    const dischargeAcc = emptyDirectionAccumulator();
    let cableResistance: IDCCCableResistanceProfile | undefined;

    const targetsFor = (scope: DirectionScope): DirectionAccumulator[] => {
        const out: DirectionAccumulator[] = [];
        if (scopeAppliesTo(scope, "charge")) out.push(chargeAcc);
        if (scopeAppliesTo(scope, "discharge")) out.push(dischargeAcc);
        return out;
    };

    const inspectQuantityGroup = (quantities: readonly DCCQuantity[], groupScope: DirectionScope): void => {
        const refValues: { kind: "energy" | "power"; value: Decimal; uncertainty: { expanded: Decimal; standard: Decimal; k: Decimal } | null }[] = [];
        const measValues: { kind: "energy" | "power"; value: Decimal; uncertainty: { expanded: Decimal; standard: Decimal; k: Decimal } | null }[] = [];

        for (const qty of quantities) {
            collectInfluenceConditions(qty.influenceConditions, ranges);
            const scope = mergeDirectionScope(groupScope, scopeTokensOf(qty, qty.name));
            const targets = targetsFor(scope);
            const refTypes = new Set(qty.refType ?? []);

            extractUncertaintiesList(qty.uncertainties?.items, targets);
            if (qty.relativeUncertainty !== undefined) {
                const depDsi = qty.relativeUncertainty.kind === "single" ? qty.relativeUncertainty.real : qty.relativeUncertainty.list;
                const parsedDep = extractDsiDimensionlessPercentValues(depDsi);
                for (const val of parsedDep.valuesPercent) {
                    for (const acc of targets) recordRelativeCandidate(acc, val.abs(), new Calc(2));
                }
            }

            const dsi = qty.dsiQuantity;
            const mvs = dsiQuantityToMetrologicalValues(dsi);

            const isOperatingRangeQty =
                refTypes.has("chargy_operatingRange") ||
                refTypes.has("basic_nominalValue") ||
                refTypes.has("basic_referenceValue");
            if (isOperatingRangeQty || dsi?.kind === "realInterval") {
                for (const mv of mvs) recordOperatingRangeFromMv(ranges, mv);
            }

            // Resistance (4-wire DC cable & HPC connector calibration)
            for (const mv of mvs) {
                if (mv.unit.kind === "named" && mv.unit.unit.id === Units.Ohm) {
                    const rOhm = mvBaseMagnitude(mv);
                    const rUnc = mvUncertaintyBase(mv);
                    const stdOhm = rUnc !== null ? rUnc.standard : new Calc(0);
                    const expOhm = rUnc !== null ? rUnc.expanded : new Calc(0);
                    const k = rUnc !== null ? rUnc.k : new Calc(1);
                    if (cableResistance === undefined && rOhm.gte(0)) {
                        cableResistance = {
                            resistanceOhm: cleanDecimalString(rOhm, 9),
                            standardUncertaintyOhm: cleanDecimalString(stdOhm, 9),
                            coverageFactor: cleanDecimalString(k, 4),
                            displayText: formatResistanceDisplay(rOhm, expOhm, k)
                        };
                    }
                }
            }

            // Explicit relative measurement uncertainty quantity
            if (refTypes.has("basic_relativeMeasurementUncertainty") || refTypes.has("chargy_relativeUncertainty")) {
                const relParsed = extractDsiDimensionlessPercentValues(dsi);
                for (const val of relParsed.valuesPercent) {
                    for (const acc of targets) recordRelativeCandidate(acc, val.abs(), new Calc(2));
                }
            }

            // Explicit relative measurement error (systematic bias + optional uncertainty in %)
            if (refTypes.has("basic_measurementErrorRelative") ||
                refTypes.has("basic_relativeMeasurementError") ||
                refTypes.has("chargy_systematicBias")) {
                const errParsed = extractDsiDimensionlessPercentValues(dsi);
                for (const val of errParsed.valuesPercent) {
                    for (const acc of targets) acc.biasSamplesPercent.push(val);
                }
                for (const u of errParsed.uncertaintiesPercent) {
                    for (const acc of targets) recordRelativeCandidate(acc, u.expanded, u.k);
                }
            }

            // Explicit absolute energy uncertainty quantity
            if (refTypes.has("chargy_absoluteEnergyUncertainty")) {
                for (const mv of mvs) {
                    const conv = toComparableEnergyOrPowerBase(mv);
                    if (conv?.kind === "energy") {
                        if (conv.uncertainty !== null) {
                            for (const acc of targets) recordAbsoluteJoulesCandidate(acc, conv.uncertainty.expanded, conv.uncertainty.k);
                        } else {
                            for (const acc of targets) recordAbsoluteJoulesCandidate(acc, conv.value.abs(), new Calc(2));
                        }
                    }
                }
            }

            // Energy / power quantities with embedded D-SI uncertainty & reference/measured pairing
            for (const mv of mvs) {
                const conv = toComparableEnergyOrPowerBase(mv);
                if (conv === null) continue;
                if (refTypes.has("basic_referenceValue")) refValues.push(conv);
                if (refTypes.has("basic_measuredValue")) measValues.push(conv);
                if (!refTypes.has("chargy_absoluteEnergyUncertainty") && conv.uncertainty !== null && !conv.value.isZero()) {
                    const relExpanded = conv.uncertainty.expanded.div(conv.value.abs()).times(HUNDRED);
                    for (const acc of targets) recordRelativeCandidate(acc, relExpanded, conv.uncertainty.k);
                }
            }
        }

        const pairCount = Math.min(refValues.length, measValues.length);
        const groupTargets = targetsFor(groupScope);
        for (let i = 0; i < pairCount; i++) {
            const ref = refValues[i];
            const meas = measValues[i];
            if (ref === undefined || meas?.kind !== ref.kind || ref.value.lte(0))
                continue;
            const biasPct = meas.value.minus(ref.value).div(ref.value).times(HUNDRED);
            for (const acc of groupTargets) acc.biasSamplesPercent.push(biasPct);
            if (ref.uncertainty !== null && meas.uncertainty !== null) {
                const combinedStd = ref.uncertainty.standard.pow(2).plus(meas.uncertainty.standard.pow(2)).sqrt();
                const relExpandedK2 = combinedStd.times(2).div(ref.value).times(HUNDRED);
                for (const acc of groupTargets) recordRelativeCandidate(acc, relExpandedK2, new Calc(2));
            }
        }
    };

    const visitList = (list: DCCList, parentScope: DirectionScope): void => {
        collectInfluenceConditions(list.influenceConditions, ranges);
        const listScope = mergeDirectionScope(parentScope, scopeTokensOf(list, list.name));
        extractUncertaintiesList(list.uncertainties?.items, targetsFor(listScope));
        const directQuantities: DCCQuantity[] = [];
        for (const item of list.items) {
            if (item instanceof DCCQuantity) {
                directQuantities.push(item);
            } else if (item instanceof DCCList) {
                visitList(item, listScope);
            }
        }
        if (directQuantities.length > 0) inspectQuantityGroup(directQuantities, listScope);
    };

    const visitData = (data: DCCData, parentScope: DirectionScope): void => {
        const dataScope = mergeDirectionScope(parentScope, scopeTokensOf(data));
        extractUncertaintiesList(data.uncertainties?.items, targetsFor(dataScope));
        const directQuantities: DCCQuantity[] = [];
        for (const entry of data.items) {
            if (entry.kind === "quantity") {
                directQuantities.push(entry.quantity);
            } else if (entry.kind === "list") {
                visitList(entry.list, dataScope);
            }
        }
        if (directQuantities.length > 0) inspectQuantityGroup(directQuantities, dataScope);
    };

    const visitResult = (res: DCCResult, parentScope: DirectionScope): void => {
        const resScope = mergeDirectionScope(parentScope, scopeTokensOf(res, res.name));
        visitData(res.data, resScope);
    };

    const visitMeasurementResult = (mr: DCCMeasurementResult): void => {
        collectInfluenceConditions(mr.influenceConditions, ranges);
        const mrScope = classifyDirectionScope(scopeTokensOf(mr, mr.name));
        for (const res of mr.results) visitResult(res, mrScope);
    };

    collectInfluenceConditions(cert.measurementResults.influenceConditions, ranges);
    for (const mr of cert.measurementResults.measurementResults) visitMeasurementResult(mr);

    const orderedKinds: readonly DCCOperatingQuantityKind[] = ["current", "voltage", "power", "temperature"];
    const calibratedRanges: IDCCRangeInterval[] = [];
    for (const kind of orderedKinds) {
        const r = ranges.get(kind);
        if (r !== undefined) {
            calibratedRanges.push({
                quantity: kind,
                min: cleanDecimalString(r.min, 6),
                max: cleanDecimalString(r.max, 6),
                unit: r.unit
            });
        }
    }

    const chargeCalibration = buildDirectionalSummary(chargeAcc);
    const dischargeCalibration = buildDirectionalSummary(dischargeAcc);

    let v2gRoundTripBiasPercent: string | undefined;
    if (chargeCalibration?.systematicBiasPercent !== undefined &&
        dischargeCalibration?.systematicBiasPercent !== undefined &&
        (chargeAcc.biasSamplesPercent.length > 0 || dischargeAcc.biasSamplesPercent.length > 0)) {
        const chargeBias = new Calc(chargeCalibration.systematicBiasPercent.slice(0, -2));
        const dischargeBias = new Calc(dischargeCalibration.systematicBiasPercent.slice(0, -2));
        const roundTrip = chargeBias.minus(dischargeBias);
        if (!roundTrip.isZero()) {
            v2gRoundTripBiasPercent = `${cleanDecimalString(roundTrip, 6)} %`;
        }
    }

    return {
        calibratedRanges,
        ...(chargeCalibration !== undefined ? { chargeCalibration } : {}),
        ...(dischargeCalibration !== undefined ? { dischargeCalibration } : {}),
        ...(v2gRoundTripBiasPercent !== undefined ? { v2gRoundTripBiasPercent } : {}),
        ...(cableResistance !== undefined ? { cableResistance } : {}),
        chargeAccumulator: chargeAcc,
        dischargeAccumulator: dischargeAcc
    };
}

function parseRelativeUncertaintyTextToStdPercent(text: string): Decimal | null {
    const trimmed = text.trim();
    const simpleMatch = /^(\d+(?:\.\d+)?)\s*%$/.exec(trimmed);
    if (simpleMatch?.[1] !== undefined) {
        // Bare "0.4 %" without explicit k defaults to k=2 expanded or k=1? Use parseMetrologicalMeasurement first;
        // if bare "X %", treat as k=1 standard unless k is specified, or parse via MetrologicalValue.
        const parsed = parseMetrologicalMeasurement(trimmed);
        if (parsed !== null) {
            const unc = mvUncertaintyBase(parsed.metrologicalValue);
            if (unc !== null) return unc.standard;
        }
        return new Calc(simpleMatch[1]);
    }
    const parsed = parseMetrologicalMeasurement(trimmed);
    if (parsed === null) return null;
    const unc = mvUncertaintyBase(parsed.metrologicalValue);
    if (unc !== null) {
        return parsed.unitSymbol === "%" ? unc.standard : null;
    }
    return parsed.unitSymbol === "%" ? parsed.magnitudeBase.abs() : null;
}

function evaluateConnectorDegradation(
    cable: IDCCCableResistanceProfile,
    telemetry: IDCCObservedTelemetry | undefined,
    sessionInterval: { readonly begin: string; readonly end: string } | undefined
): IDCCConnectorResistanceCheck | undefined {
    const obsOhm = telemetry?.observedLoopResistanceOhm;
    if (obsOhm === undefined || obsOhm.isNegative()) return undefined;

    const calOhm = new Calc(cable.resistanceOhm);
    const calStd = new Calc(cable.standardUncertaintyOhm);
    const obsStd = telemetry?.observedLoopResistanceStandardUncertaintyOhm ?? new Calc(0);
    const k = new Calc(cable.coverageFactor);

    const diff = obsOhm.minus(calOhm);
    const combinedVariance = calStd.pow(2).plus(obsStd.pow(2));
    // Division- and sqrt-free guard-band decision: diff > 0 && diff^2 > k^2 * (u_cal^2 + u_obs^2)
    const degraded = diff.gt(0) && diff.pow(2).gt(k.pow(2).times(combinedVariance));
    const excessOhm = diff.gt(0) ? diff : new Calc(0);

    let peakExcessHeatPowerWatts: string | undefined;
    let estimatedUncompensatedLossKWh: string | undefined;
    const currents = (telemetry?.currentsAmpere ?? []).filter(c => c.abs().gt(0));
    if (degraded && currents.length > 0) {
        let maxCurrent = new Calc(0);
        let sumCurrentSquared = new Calc(0);
        for (const c of currents) {
            const absC = c.abs();
            if (absC.gt(maxCurrent)) maxCurrent = absC;
            sumCurrentSquared = sumCurrentSquared.plus(absC.pow(2));
        }
        const peakWatts = maxCurrent.pow(2).times(excessOhm);
        peakExcessHeatPowerWatts = `${cleanDecimalString(peakWatts, 3)} W`;

        if (sessionInterval !== undefined) {
            const beginMs = Date.parse(sessionInterval.begin);
            const endMs = Date.parse(sessionInterval.end);
            if (Number.isFinite(beginMs) && Number.isFinite(endMs) && endMs > beginMs) {
                const meanISquared = sumCurrentSquared.div(currents.length);
                const durationSeconds = new Calc(endMs - beginMs).div(1000);
                const lossJoules = meanISquared.times(excessOhm).times(durationSeconds);
                estimatedUncompensatedLossKWh = formatKWhAsMetrologicalText(
                    new Decimal(cleanDecimalString(joulesToKWh(new Decimal(lossJoules.toFixed())), 6))
                );
            }
        }
    }

    const obsFormatted = obsOhm.lt(1)
        ? `${cleanDecimalString(obsOhm.times(1000), 6)} mΩ`
        : `${cleanDecimalString(obsOhm, 6)} Ω`;

    return {
        status: degraded ? "degraded" : "withinCalibratedBounds",
        calibratedResistance: cable.displayText,
        observedResistance: obsFormatted,
        excessResistanceOhm: cleanDecimalString(excessOhm, 9),
        ...(peakExcessHeatPowerWatts !== undefined ? { peakExcessHeatPowerWatts } : {}),
        ...(estimatedUncompensatedLossKWh !== undefined ? { estimatedUncompensatedLossKWh } : {})
    };
}

// DCC 0.4.0 reports "Missing embedded SPKI/x5chain key material in COSE_Signature unprotected header.",
// DCC 0.5.0 "Missing SPKI/x5chain key material in COSE signer headers.".
function isMissingEmbeddedKeyError(reason: string): boolean {
    return reason.includes("Expected exactly one KeyInfo") ||
           reason.includes("Expected exactly one DEREncodedKeyValue") ||
           (reason.startsWith("Missing ") && reason.includes("SPKI/x5chain key material"));
}

interface SignatureLayerOutcome {
    readonly signature: DCCSignatureIntegrity;
    readonly signer: DCCSignerTrust;
    readonly policySatisfied: boolean;
    readonly algorithms: readonly DCCSignatureAlgorithm[];
    readonly isHybridProtected: boolean;
    readonly isQuantumResistant: boolean;
}

async function verifyDCCSignatureLayer(
    kind: "xml" | "mcbor-cose" | "mcbor-preserved-xml" | "mcbor-unsigned",
    payload: string | Uint8Array,
    resolvedKeys: readonly DCCVerificationKey[],
    signaturePolicy: DCCSignaturePolicy,
    findings: IEVFinding[]
): Promise<SignatureLayerOutcome> {
    const hasKeys = resolvedKeys.length > 0;
    const empty = (signature: DCCSignatureIntegrity, signer: DCCSignerTrust): SignatureLayerOutcome => ({
        signature,
        signer,
        policySatisfied: false,
        algorithms: [],
        isHybridProtected: false,
        isQuantumResistant: false
    });

    if (kind === "mcbor-unsigned") {
        findings.push({
            code: "DCC_UNSIGNED",
            severity: "error",
            details: "Binary mCBOR-DCC carries neither an RFC 9052 COSE_Sign signature nor preserved W3C XMLDSig signatures."
        });
        return empty("unsigned", hasKeys ? "unknown" : "noTrustAnchors");
    }

    const verifyWith = async (opts: {
        readonly trustedKeys?: readonly DCCVerificationKey[];
        readonly policy?: DCCSignaturePolicy;
        readonly importEmbeddedKey?: (alg: DCCSignatureAlgorithm, spki: Uint8Array) => Promise<DCCVerificationKey>;
    }): Promise<DCCSignatureResult> => {
        if (kind === "mcbor-cose") {
            return DCCMcborSignature.verify(payload as Uint8Array, { ...opts, validateSchema: false });
        }
        return DCCXmlSignature.verify(payload as string, { ...opts, validateSchema: false });
    };

    const probeEmbedded = async (): Promise<DCCSignatureResult> =>
        verifyWith({
            importEmbeddedKey: async (alg, spki) => DCCKey.importSubjectPublicKeyInfo(alg, spki)
        });

    const formatLabel = kind === "mcbor-cose" ? "mCBOR-DCC COSE_Sign"
        : kind === "mcbor-preserved-xml" ? "mCBOR-DCC preserved XMLDSig"
        : "DCC XMLDSig";

    if (!hasKeys) {
        const probe = await probeEmbedded();
        const probeReason = probe.errors[0] ?? "Signature verification failed";
        if (probeReason === "Unsigned DCC") {
            findings.push({
                code: "DCC_UNSIGNED",
                severity: "error",
                details: "Digital Calibration Certificate carries no W3C XMLDSig signature."
            });
            return empty("unsigned", "noTrustAnchors");
        }
        if (probe.allValid) {
            findings.push({
                code: "DCC_NO_TRUST_ANCHORS",
                severity: "informational",
                details: `${formatLabel} signature is mathematically intact, but no trusted laboratory public keys are configured (no TOFU).`
            });
            return {
                signature: "intact",
                signer: "noTrustAnchors",
                policySatisfied: false,
                algorithms: probe.signatures,
                isHybridProtected: probe.isHybridProtected,
                isQuantumResistant: probe.isQuantumResistant
            };
        }
        if (isMissingEmbeddedKeyError(probeReason)) {
            findings.push({
                code: "DCC_NO_TRUST_ANCHORS",
                severity: "informational",
                details: `${formatLabel} signature could not be checked because neither trusted laboratory keys nor an embedded public key are present.`
            });
            return empty("notCheckable", "noTrustAnchors");
        }
        findings.push({
            code: "DCC_SIGNATURE_INVALID",
            severity: "error",
            details: `${formatLabel} verification failed: ${probeReason}`
        });
        findings.push({
            code: "DCC_NO_TRUST_ANCHORS",
            severity: "informational",
            details: "No trusted laboratory public keys are configured (no TOFU)."
        });
        return empty("invalid", "noTrustAnchors");
    }

    const sigResult = await verifyWith({
        trustedKeys: resolvedKeys,
        policy: signaturePolicy
    });

    if (sigResult.allValid) {
        return {
            signature: "intact",
            signer: "trusted",
            policySatisfied: true,
            algorithms: sigResult.signatures,
            isHybridProtected: sigResult.isHybridProtected,
            isQuantumResistant: sigResult.isQuantumResistant
        };
    }

    const reason = sigResult.errors[0] ?? "Signature verification failed";
    if (reason === "Unsigned DCC") {
        findings.push({
            code: "DCC_UNSIGNED",
            severity: "error",
            details: "Digital Calibration Certificate carries no W3C XMLDSig signature."
        });
        return empty("unsigned", "unknown");
    }
    if (reason.startsWith("Signature policy not satisfied")) {
        findings.push({
            code: "DCC_SIGNATURE_POLICY_UNSATISFIED",
            severity: "error",
            details: `${formatLabel} verification failed: ${reason}`
        });
        return {
            signature: "intact",
            signer: "trusted",
            policySatisfied: false,
            algorithms: sigResult.signatures,
            isHybridProtected: sigResult.isHybridProtected,
            isQuantumResistant: sigResult.isQuantumResistant
        };
    }
    if (reason.startsWith("No matching verification key or invalid signature")) {
        const probe = await probeEmbedded();
        const probeReason = probe.errors[0] ?? "";
        if (probe.allValid) {
            findings.push({
                code: "DCC_UNTRUSTED_SIGNER",
                severity: "warning",
                details: `${formatLabel} signature is intact, but the signing key is not in the caller's trusted laboratory key set.`
            });
            return {
                signature: "intact",
                signer: "unknown",
                policySatisfied: false,
                algorithms: probe.signatures,
                isHybridProtected: probe.isHybridProtected,
                isQuantumResistant: probe.isQuantumResistant
            };
        }
        if (isMissingEmbeddedKeyError(probeReason)) {
            findings.push({
                code: "DCC_UNTRUSTED_SIGNER",
                severity: "warning",
                details: `${formatLabel} signature did not match any configured laboratory key and carries no embedded public key.`
            });
            return empty("notCheckable", "unknown");
        }
    }

    findings.push({
        code: "DCC_SIGNATURE_INVALID",
        severity: "error",
        details: `${formatLabel} verification failed: ${reason}`
    });
    return empty("invalid", "unknown");
}

/**
 * Verifies a single PTB Digital Calibration Certificate (DCC v3.4.0 / D-SI v2.3.0
 * XML or binary `mCBOR-DCC`) strictly offline against caller-pinned laboratory keys
 * (`policy.trustedKeys`). Answers binding, schema, signature integrity, and signer
 * trust separately, populates schema-valid descriptive fields even without trust
 * anchors (marked `contentBasis: "unauthenticated"`), and sets `trusted: true` only
 * when all cryptographic and metrological checks pass.
 */
export async function verifyDigitalCalibrationCertificate(
    xmlInput: string | Uint8Array | undefined,
    policy: IDCCTrustPolicy,
    options: IDCCMeterVerificationOptions = {}
): Promise<IDCCVerificationResult> {
    const findings: IEVFinding[] = [];
    const expectedRawHash = options.expectedDccHash ?? options.meter?.dccHash;
    const baseFailure = (
        status: DCCVerificationOutcome,
        sha256Digest: string | null,
        binding: DCCBindingStatus,
        schema: DCCSchemaStatus,
        signature: DCCSignatureIntegrity,
        signer: DCCSignerTrust
    ): IDCCVerificationResult => ({
        status,
        binding,
        schema,
        signature,
        signer,
        contentBasis: "unauthenticated",
        trusted: false,
        sha256: sha256Digest,
        certificateId: null,
        schemaVersion: null,
        laboratoryName: null,
        laboratoryCode: null,
        beginPerformanceDate: null,
        endPerformanceDate: null,
        validUntilDate: null,
        signatureAlgorithms: [],
        isHybridProtected: false,
        isQuantumResistant: false,
        matchedItemIdentifications: [],
        matchedModel: null,
        matchedFirmwareVersions: [],
        calibratedRanges: [],
        rangeViolations: [],
        uncertaintyConsistent: true,
        findings
    });

    const resolvedKeys = await resolveTrustedKeys(policy);
    for (const err of resolvedKeys.errors) {
        findings.push({ code: "DCC_TRUST_KEY_INVALID", severity: "error", details: err });
    }
    const defaultSigner: DCCSignerTrust = resolvedKeys.keys.length > 0 ? "unknown" : "noTrustAnchors";

    if (xmlInput === undefined) {
        findings.push({
            code: "DCC_CERTIFICATE_MISSING",
            severity: "warning",
            details: `No Digital Calibration Certificate document available for meter '${options.meterId ?? options.meter?.["@id"] ?? "unknown"}'.`
        });
        // Placeholders, see IDCCVerificationResult: reports v6 and v7 have no value for "not
        // available", and their parsers require schema "invalid" here.
        return baseFailure("missing-certificate", null, "undeclared", "invalid", "notCheckable", defaultSigner);
    }

    const digest = computeDCCSha256(xmlInput);
    let binding: DCCBindingStatus = "undeclared";
    if (expectedRawHash !== undefined) {
        const expectedHex = normalizeExpectedDccHash(expectedRawHash);
        if (expectedHex === null || expectedHex !== digest) {
            binding = "mismatch";
            findings.push({
                code: "DCC_HASH_MISMATCH",
                severity: "error",
                details: `DCC SHA-256 '${digest}' does not match declared dccHash '${expectedRawHash}'.`
            });
        } else {
            binding = "match";
        }
    }

    const allowFinal = policy.allowFinalReleaseVersion ?? true;
    const mcborBytes = typeof xmlInput !== "string"
        ? (hasMcborDccTagPrefix(xmlInput) ? xmlInput : null)
        : (isMcborHexText(xmlInput) ? rawBytesOf(xmlInput) : null);

    let cert: DigitalCalibrationCertificate;
    let sigKind: "xml" | "mcbor-cose" | "mcbor-preserved-xml" | "mcbor-unsigned";
    let sigPayload: string | Uint8Array;

    if (mcborBytes !== null) {
        let parsedMcbor: DigitalCalibrationCertificate;
        try {
            parsedMcbor = DigitalCalibrationCertificate.parseAuto(mcborBytes);
        } catch (error) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `mCBOR-DCC decoding failed: ${error instanceof Error ? error.message : String(error)}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        const schemaValidation = parsedMcbor.validate({ allowFinalReleaseVersion: allowFinal });
        if (!schemaValidation.isValid) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `mCBOR-DCC failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: ${schemaValidation.errors[0] ?? "invalid schema"}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        cert = parsedMcbor;
        if (isCoseSignMcborDcc(mcborBytes)) {
            sigKind = "mcbor-cose";
            sigPayload = mcborBytes;
        } else if ((parsedMcbor.xmlSignatures?.length ?? 0) > 0) {
            sigKind = "mcbor-preserved-xml";
            sigPayload = parsedMcbor.toCanonicalXmlString();
        } else {
            sigKind = "mcbor-unsigned";
            sigPayload = mcborBytes;
        }
    } else {
        const rawXml = rawXmlTextOf(xmlInput);
        let schemaValidation: { isValid: boolean; errors: readonly string[] };
        try {
            schemaValidation = DCCSchema.validate(rawXml, { allowFinalReleaseVersion: allowFinal });
        } catch (error) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `DCC XML parsing failed: ${error instanceof Error ? error.message : String(error)}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        if (!schemaValidation.isValid) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `DCC failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: ${schemaValidation.errors[0] ?? "invalid schema"}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        const parsedXml = DigitalCalibrationCertificate.tryParse(rawXml);
        if (parsedXml === undefined) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: "DCC XML could not be parsed into a DigitalCalibrationCertificate domain model."
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }
        cert = parsedXml;
        sigKind = "xml";
        sigPayload = rawXml;
    }

    const signaturePolicy = policy.signaturePolicy ?? DCCSignaturePolicy.RequireAllPresentValid;
    const sigLayer = await verifyDCCSignatureLayer(sigKind, sigPayload, resolvedKeys.keys, signaturePolicy, findings);

    const isAuthenticated =
        binding !== "mismatch" &&
        sigLayer.signature === "intact" &&
        sigLayer.signer === "trusted" &&
        sigLayer.policySatisfied;
    const contentBasis: DCCContentBasis = isAuthenticated ? "authenticated" : "unauthenticated";
    const contentErrorSeverity: IEVFinding["severity"] = isAuthenticated
        ? "error"
        : sigLayer.signer === "noTrustAnchors" ? "informational" : "warning";
    const contentWarnSeverity: IEVFinding["severity"] = isAuthenticated
        ? "warning"
        : sigLayer.signer === "noTrustAnchors" ? "informational" : "warning";

    const core = cert.administrativeData.coreData;
    const lab = cert.administrativeData.calibrationLaboratory;
    const labName = textValues(lab.contact.name)[0] ?? null;
    const labCode = lab.calibrationLaboratoryCode?.trim() ?? null;

    const outcomeBox: { current: DCCVerificationOutcome } = { current: "verified" };
    const promoteOutcome = (next: DCCVerificationOutcome): void => {
        if (outcomeBox.current === "verified") outcomeBox.current = next;
    };

    if (binding === "mismatch") promoteOutcome("hash-mismatch");
    else if (sigLayer.signature === "unsigned") promoteOutcome("unsigned");
    else if (sigLayer.signature === "invalid") promoteOutcome("signature-invalid");
    else if (sigLayer.signer !== "trusted") promoteOutcome("untrusted-signer");
    else if (!sigLayer.policySatisfied) promoteOutcome("signature-invalid");

    // 1. Device, manufacturer, model & firmware binding
    const allItems = flattenItems(cert.administrativeData.items);
    const rootIds = (cert.administrativeData.items.identifications ?? []).map(id => id.value.trim()).filter(v => v.length > 0);
    const expectedIds = [...new Set(
        [options.meterId, options.meter?.["@id"], options.meter?.hardware?.serialNumber]
            .map(v => v?.trim() ?? "")
            .filter(v => v.length > 0)
    )];

    const matchingItems = expectedIds.length === 0
        ? allItems
        : allItems.filter(item =>
            item.identifications.some(id => expectedIds.includes(id.value.trim())) ||
            rootIds.some(rid => expectedIds.includes(rid))
        );

    const matchedItemIdentifications = [...new Set([
        ...rootIds.filter(rid => expectedIds.length === 0 || expectedIds.includes(rid)),
        ...matchingItems.flatMap(item => item.identifications.map(id => id.value.trim()).filter(v => v.length > 0))
    ])];

    if (expectedIds.length > 0 && matchingItems.length === 0) {
        findings.push({
            code: "DCC_DEVICE_MISMATCH",
            severity: contentErrorSeverity,
            details: `DCC calibrated items [${allItems.flatMap(i => i.identifications.map(x => x.value)).join(", ")}] do not match meter [${expectedIds.join(", ")}].`
        });
        promoteOutcome("device-mismatch");
    }

    const inspectItems = matchingItems.length > 0 ? matchingItems : allItems;
    const matchedModels = inspectItems.map(i => i.model?.trim() ?? "").filter(m => m.length > 0);
    const matchedModel = matchedModels[0] ?? null;

    const expectedManufacturer = options.meter?.manufacturer?.name?.trim();
    if (expectedManufacturer !== undefined && expectedManufacturer.length > 0) {
        const dccManufacturers = [
            ...textValues(cert.administrativeData.items.manufacturer?.name),
            ...inspectItems.flatMap(i => textValues(i.manufacturer?.name))
        ];
        if (dccManufacturers.length > 0) {
            const needle = expectedManufacturer.toLowerCase();
            const matchesMfg = dccManufacturers.some(m => {
                const hay = m.toLowerCase();
                return hay === needle || hay.includes(needle) || needle.includes(hay);
            });
            if (!matchesMfg) {
                findings.push({
                    code: "DCC_MANUFACTURER_MISMATCH",
                    severity: contentErrorSeverity,
                    details: `Meter manufacturer '${expectedManufacturer}' disagrees with DCC manufacturer '${dccManufacturers.join(", ")}'.`
                });
                promoteOutcome("device-mismatch");
            }
        }
    }

    const expectedModel = options.meter?.model?.name?.trim();
    if (expectedModel !== undefined && expectedModel.length > 0 && matchedModels.length > 0) {
        if (!matchedModels.some(m => m.toLowerCase() === expectedModel.toLowerCase())) {
            findings.push({
                code: "DCC_MODEL_MISMATCH",
                severity: contentErrorSeverity,
                details: `Meter model '${expectedModel}' disagrees with DCC model '${matchedModels.join(", ")}'.`
            });
            promoteOutcome("device-mismatch");
        }
    }

    const matchedFirmwareVersions = [...new Set(
        inspectItems.flatMap(i => (i.installedSoftwares ?? [])
            .filter(sw => sw.type === "firmware" || sw.type === undefined)
            .map(sw => sw.release.trim())
            .filter(v => v.length > 0))
    )];
    const expectedFirmware = options.meter?.firmware?.version?.trim();
    if (expectedFirmware !== undefined && expectedFirmware.length > 0) {
        if (matchedFirmwareVersions.length > 0 && !matchedFirmwareVersions.some(fw => fw === expectedFirmware)) {
            findings.push({
                code: "DCC_FIRMWARE_MISMATCH",
                severity: contentErrorSeverity,
                details: `Meter firmware '${expectedFirmware}' disagrees with calibrated DCC firmware [${matchedFirmwareVersions.join(", ")}].`
            });
            promoteOutcome("firmware-mismatch");
        } else if (matchedFirmwareVersions.length === 0 && policy.requireFirmwareMatch === true) {
            findings.push({
                code: "DCC_FIRMWARE_MISMATCH",
                severity: contentErrorSeverity,
                details: `Policy requires firmware binding, but DCC lists no firmware version for '${expectedFirmware}'.`
            });
            promoteOutcome("firmware-mismatch");
        }
    } else if (policy.requireFirmwareMatch === true && matchedFirmwareVersions.length === 0) {
        findings.push({
            code: "DCC_FIRMWARE_MISMATCH",
            severity: contentErrorSeverity,
            details: "Policy requires firmware binding, but neither meter nor DCC specifies a firmware version."
        });
        promoteOutcome("firmware-mismatch");
    }

    // 2. Temporal validity window
    const endPerfParts = parseUtcDate(core.endPerformanceDate);
    const endPerfStartMs = endPerfParts !== null
        ? Date.UTC(endPerfParts.year, endPerfParts.month - 1, endPerfParts.day, 0, 0, 0, 0)
        : null;

    let validUntilMs: number | null = null;
    let validUntilDate: string | null = null;

    for (const stmt of cert.administrativeData.statements ?? []) {
        if (stmt.valid === false || stmt.conformity === "fail" || stmt.conformity === "noPass") {
            findings.push({
                code: "DCC_STATEMENT_INVALID",
                severity: contentErrorSeverity,
                details: `DCC administrative statement marks certificate as non-valid or failed conformity ('${stmt.conformity ?? "valid=false"}').`
            });
            promoteOutcome("expired");
        }
        if (stmt.period !== undefined) {
            const anchor = stmt.date ?? core.endPerformanceDate;
            const computed = addIsoDatePeriod(anchor, stmt.period);
            if (computed !== null && (validUntilMs === null || computed.endOfDayMs < validUntilMs)) {
                validUntilMs = computed.endOfDayMs;
                validUntilDate = computed.dateText;
            }
        }
    }

    if (policy.maxCalibrationAgeDays !== undefined && endPerfStartMs !== null) {
        if (!Number.isFinite(policy.maxCalibrationAgeDays) || policy.maxCalibrationAgeDays <= 0) {
            findings.push({
                code: "DCC_EXPIRED",
                severity: contentErrorSeverity,
                details: `Invalid maxCalibrationAgeDays policy value '${String(policy.maxCalibrationAgeDays)}'.`
            });
            promoteOutcome("expired");
        } else {
            const policyEndMs = endPerfStartMs + Math.floor(policy.maxCalibrationAgeDays) * 86_400_000 + 86_399_999;
            if (validUntilMs === null || policyEndMs < validUntilMs) {
                validUntilMs = policyEndMs;
                const dt = new Date(policyEndMs);
                validUntilDate = formatUtcDate(dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate());
            }
        }
    }

    if (options.sessionInterval !== undefined) {
        const beginMs = Date.parse(options.sessionInterval.begin);
        const endMs = Date.parse(options.sessionInterval.end);
        if (Number.isFinite(beginMs) && Number.isFinite(endMs)) {
            if (endPerfStartMs !== null && beginMs < endPerfStartMs) {
                findings.push({
                    code: "DCC_NOT_YET_VALID",
                    severity: contentErrorSeverity,
                    details: `Charging session began at '${options.sessionInterval.begin}', before DCC calibration completion '${core.endPerformanceDate}'.`
                });
                promoteOutcome("not-yet-valid");
            }
            if (validUntilMs !== null && endMs > validUntilMs) {
                findings.push({
                    code: "DCC_EXPIRED",
                    severity: contentErrorSeverity,
                    details: `Charging session ended at '${options.sessionInterval.end}', after DCC validity expiration '${validUntilDate ?? ""}'.`
                });
                promoteOutcome("expired");
            }
        }
    }

    // 3. Metrological profile: operating ranges, uncertainties, systematic bias & cable resistance
    const profile = extractMetrologicalProfile(cert);

    const rangeViolations: IDCCRangeViolation[] = [];
    const checkRange = (kind: DCCOperatingQuantityKind, samples: readonly Decimal[] | undefined): void => {
        if (samples === undefined || samples.length === 0) return;
        const interval = profile.calibratedRanges.find(r => r.quantity === kind);
        if (interval === undefined) return;
        const minVal = new Calc(interval.min);
        const maxVal = new Calc(interval.max);
        for (const sample of samples) {
            if (sample.lt(minVal) || sample.gt(maxVal)) {
                rangeViolations.push({
                    quantity: kind,
                    observed: `${cleanDecimalString(sample, 4)} ${interval.unit}`,
                    calibratedMin: `${interval.min} ${interval.unit}`,
                    calibratedMax: `${interval.max} ${interval.unit}`
                });
                break;
            }
        }
    };

    checkRange("current", options.observedTelemetry?.currentsAmpere);
    checkRange("voltage", options.observedTelemetry?.voltagesVolt);
    checkRange("power", options.observedTelemetry?.powersWatt);
    checkRange("temperature", options.observedTelemetry?.temperaturesKelvin);

    if (rangeViolations.length > 0) {
        for (const violation of rangeViolations) {
            findings.push({
                code: "DCC_OPERATING_RANGE_EXCEEDED",
                severity: contentWarnSeverity,
                details: `Observed ${violation.quantity} (${violation.observed}) lies outside DCC calibrated interval [${violation.calibratedMin}, ${violation.calibratedMax}].`
            });
        }
        promoteOutcome("out-of-range");
    }

    // 4. Anti-understatement of uncertainty
    let uncertaintyConsistent = true;
    const certifiedStdPercents = [
        profile.chargeAccumulator.maxStdPercent,
        profile.dischargeAccumulator.maxStdPercent
    ].filter((v): v is Decimal => v !== null);
    const minCertifiedStdPercent = certifiedStdPercents.reduce<Decimal | null>(
        (acc, cur) => (acc === null || cur.lt(acc) ? cur : acc),
        null
    );

    const declaredRelText = options.declaredRelativeUncertaintyText ??
        (options.meter !== undefined && "estimatedRelativeUncertainty" in options.meter
            ? options.meter.estimatedRelativeUncertainty
            : undefined);
    if (declaredRelText !== undefined && minCertifiedStdPercent !== null) {
        const declaredStdPercent = parseRelativeUncertaintyTextToStdPercent(declaredRelText);
        if (declaredStdPercent?.lt(minCertifiedStdPercent) === true) {
            uncertaintyConsistent = false;
            findings.push({
                code: "DCC_UNCERTAINTY_UNDERSTATED",
                severity: contentErrorSeverity,
                details: `Declared relative standard uncertainty (${cleanDecimalString(declaredStdPercent, 6)} %) understates DCC-certified standard uncertainty (${cleanDecimalString(minCertifiedStdPercent, 6)} %).`
            });
            promoteOutcome("uncertainty-understated");
        }
    }

    for (const seriesDecl of options.declaredSeriesUncertainties ?? []) {
        if (seriesDecl.deltaJoules.lte(0)) continue;
        if (minCertifiedStdPercent !== null) {
            const requiredStdJoules = seriesDecl.deltaJoules.times(minCertifiedStdPercent).div(HUNDRED);
            if (seriesDecl.endpointStandardUncertaintyJoules.lt(requiredStdJoules)) {
                uncertaintyConsistent = false;
                findings.push({
                    code: "DCC_UNCERTAINTY_UNDERSTATED",
                    severity: contentErrorSeverity,
                    details: `Reading standard uncertainty (${cleanDecimalString(seriesDecl.endpointStandardUncertaintyJoules, 3)} J) understates DCC-certified uncertainty (${cleanDecimalString(requiredStdJoules, 3)} J).`
                });
                promoteOutcome("uncertainty-understated");
                break;
            }
        }
    }

    // 5. V2G round-trip asymmetric bias check
    if (profile.v2gRoundTripBiasPercent !== undefined) {
        const roundTripAbs = new Calc(profile.v2gRoundTripBiasPercent.slice(0, -2)).abs();
        const combinedStd = (profile.chargeAccumulator.maxStdPercent ?? new Calc(0)).pow(2)
            .plus((profile.dischargeAccumulator.maxStdPercent ?? new Calc(0)).pow(2))
            .sqrt();
        if (roundTripAbs.gt(combinedStd.times(2))) {
            findings.push({
                code: "DCC_V2G_ASYMMETRIC_BIAS",
                severity: contentWarnSeverity,
                details: `DCC calibration reveals ${profile.v2gRoundTripBiasPercent} round-trip import/export bias (charge ${profile.chargeCalibration?.systematicBiasPercent ?? "0 %"}, discharge ${profile.dischargeCalibration?.systematicBiasPercent ?? "0 %"}).`
            });
        }
    }

    // 6. 4-wire cable & HPC connector resistance degradation check
    const connectorCheck = profile.cableResistance !== undefined
        ? evaluateConnectorDegradation(profile.cableResistance, options.observedTelemetry, options.sessionInterval)
        : undefined;
    if (connectorCheck?.status === "degraded") {
        findings.push({
            code: "DCC_CONNECTOR_RESISTANCE_EXCEEDED",
            severity: contentWarnSeverity,
            details: `Observed loop resistance (${connectorCheck.observedResistance}) exceeds DCC-calibrated resistance (${connectorCheck.calibratedResistance})${connectorCheck.peakExcessHeatPowerWatts !== undefined ? `, peak excess contact heating ${connectorCheck.peakExcessHeatPowerWatts}` : ""}.`
        });
    }

    return {
        status: outcomeBox.current,
        binding,
        schema: "valid",
        signature: sigLayer.signature,
        signer: sigLayer.signer,
        contentBasis,
        trusted: isAuthenticated && outcomeBox.current === "verified",
        sha256: digest,
        certificateId: core.uniqueIdentifier,
        schemaVersion: cert.schemaVersion,
        laboratoryName: labName,
        laboratoryCode: labCode,
        beginPerformanceDate: core.beginPerformanceDate,
        endPerformanceDate: core.endPerformanceDate,
        validUntilDate,
        signatureAlgorithms: sigLayer.algorithms,
        isHybridProtected: sigLayer.isHybridProtected,
        isQuantumResistant: sigLayer.isQuantumResistant,
        matchedItemIdentifications,
        matchedModel,
        matchedFirmwareVersions,
        calibratedRanges: profile.calibratedRanges,
        rangeViolations,
        uncertaintyConsistent,
        ...(profile.chargeCalibration !== undefined ? { chargeCalibration: profile.chargeCalibration } : {}),
        ...(profile.dischargeCalibration !== undefined ? { dischargeCalibration: profile.dischargeCalibration } : {}),
        ...(profile.v2gRoundTripBiasPercent !== undefined ? { v2gRoundTripBiasPercent: profile.v2gRoundTripBiasPercent } : {}),
        ...(profile.cableResistance !== undefined ? { cableResistance: profile.cableResistance } : {}),
        ...(connectorCheck !== undefined ? { connectorCheck } : {}),
        findings
    };
}

function isEnergyMeterObject(value: unknown): value is chargyInterfaces.IEnergyMeter {
    return typeof value === "object" &&
           value !== null &&
           "@id" in value &&
           typeof (value as Record<string, unknown>)["@id"] === "string";
}

function collectStationMeters(ctr: IChargeTransparencyRecord): Map<string, chargyInterfaces.IEnergyMeter> {
    const map = new Map<string, chargyInterfaces.IEnergyMeter>();
    const add = (m: chargyInterfaces.IEnergyMeter | undefined): void => {
        if (m !== undefined && typeof m["@id"] === "string" && !map.has(m["@id"])) {
            map.set(m["@id"], m);
        }
    };
    const pools = [
        ...(ctr.chargingStationOperators ?? []).flatMap(cso => cso.chargingPools ?? []),
        ...(ctr.chargingPools ?? [])
    ];
    const stations = [
        ...pools.flatMap(pool => pool.chargingStations ?? []),
        ...(ctr.chargingStations ?? [])
    ];
    for (const st of stations) {
        for (const m of st.energyMeters ?? []) add(m);
        for (const evse of st.EVSEs ?? []) {
            for (const m of evse.energyMeters ?? []) add(m);
        }
    }
    const topMeters: unknown = ctr["energyMeters"];
    if (Array.isArray(topMeters)) {
        for (const raw of Array.from<unknown>(topMeters)) {
            if (isEnergyMeterObject(raw)) {
                add(raw);
            }
        }
    }
    return map;
}

function collectEVMeters(ctr: IChargeTransparencyRecord, vehicleId?: string): Map<string, IEVEnergyMeter> {
    const map = new Map<string, IEVEnergyMeter>();
    const vehicles: IElectricVehicle[] = [...(ctr.electricVehicles ?? [])];
    for (const v of vehicles) {
        if (vehicleId !== undefined && v["@id"] !== vehicleId) continue;
        for (const m of v.energyMeters ?? []) {
            if (!map.has(m["@id"])) map.set(m["@id"], m);
        }
    }
    return map;
}

function selectCertificateForMeter(
    meter: chargyInterfaces.IEnergyMeter | IEVEnergyMeter | undefined,
    meterId: string,
    certificates: readonly IDCCDocumentInput[]
): string | Uint8Array | undefined {
    if (meter?.dccXml !== undefined && meter.dccXml.trim().length > 0)
        return meter.dccXml;

    if (meter?.dccHash !== undefined) {
        const expectedHex = normalizeExpectedDccHash(meter.dccHash);
        if (expectedHex !== null) {
            const byHash = certificates.find(c => computeDCCSha256(c.xml) === expectedHex);
            if (byHash !== undefined) return byHash.xml;
        }
        // If only a single certificate is attached and fails hash matching, return it so hash-mismatch is reported explicitly.
        if (certificates.length === 1 && certificates[0] !== undefined)
            return certificates[0].xml;
    }

    const candidates = [meterId, meter?.["@id"], meter?.hardware?.serialNumber]
        .map(v => v?.trim() ?? "")
        .filter(v => v.length > 0);
    for (const entry of certificates) {
        const parsed = tryParseAnyDCC(entry.xml);
        if (parsed === undefined) continue;
        const ids = [
            ...(parsed.administrativeData.items.identifications ?? []).map(i => i.value.trim()),
            ...flattenItems(parsed.administrativeData.items).flatMap(item => item.identifications.map(i => i.value.trim()))
        ];
        if (candidates.some(c => ids.includes(c)))
            return entry.xml;
    }
    return undefined;
}

function collectSessionTelemetry(session: IChargingSession): IDCCObservedTelemetry {
    const currents: Decimal[] = [];
    const voltages: Decimal[] = [];
    const powers: Decimal[] = [];
    const temperatures: Decimal[] = [];

    for (const series of session.evMeasurements ?? []) {
        for (const entry of series.values) {
            const ctx = entry.contextTelemetry;
            if (ctx?.current !== undefined) {
                const p = parseMetrologicalMeasurement(ctx.current);
                if (p?.unitId === Units.Ampere) currents.push(p.magnitudeBase.abs());
            }
            if (ctx?.voltage !== undefined) {
                const p = parseMetrologicalMeasurement(ctx.voltage);
                if (p?.unitId === Units.Volt) voltages.push(p.magnitudeBase);
            }
            if (ctx?.batteryTemperature !== undefined) {
                const p = parseMetrologicalMeasurement(ctx.batteryTemperature);
                if (p?.unitId === Units.Kelvin) temperatures.push(p.magnitudeBase);
                else if (p?.unitId === Units.DegreeCelsius) temperatures.push(p.magnitudeBase.plus(KELVIN_OFFSET));
            }
            if (series.name === "EV_POWER_ACTIVE") {
                const p = parseMetrologicalMeasurement(entry.value);
                if (p?.unitId === Units.Watt) powers.push(p.magnitudeBase.abs());
            }
        }
    }

    const diag = session.evReconciliation?.connectorDiagnostics;
    if (diag?.maxCurrentObserved !== undefined) {
        const p = parseMetrologicalMeasurement(diag.maxCurrentObserved);
        if (p?.unitId === Units.Ampere) currents.push(p.magnitudeBase.abs());
    }

    let observedLoopResistanceOhm: Decimal | undefined;
    let observedLoopResistanceStandardUncertaintyOhm: Decimal | undefined;
    if (diag?.estimatedContactAndCableResistance !== undefined) {
        const p = parseMetrologicalMeasurement(diag.estimatedContactAndCableResistance);
        if (p?.unitId === Units.Ohm) {
            observedLoopResistanceOhm = p.magnitudeBase;
            const unc = mvUncertaintyBase(p.metrologicalValue);
            if (unc !== null) observedLoopResistanceStandardUncertaintyOhm = unc.standard;
        }
    }

    return {
        ...(currents.length > 0 ? { currentsAmpere: currents } : {}),
        ...(voltages.length > 0 ? { voltagesVolt: voltages } : {}),
        ...(powers.length > 0 ? { powersWatt: powers } : {}),
        ...(temperatures.length > 0 ? { temperaturesKelvin: temperatures } : {}),
        ...(observedLoopResistanceOhm !== undefined ? { observedLoopResistanceOhm } : {}),
        ...(observedLoopResistanceStandardUncertaintyOhm !== undefined ? { observedLoopResistanceStandardUncertaintyOhm } : {})
    };
}

function sessionTimeInterval(session: IChargingSession): { begin: string; end: string } | undefined {
    const timestamps: number[] = [];
    if (typeof session.begin === "string") {
        const ms = Date.parse(session.begin);
        if (Number.isFinite(ms)) timestamps.push(ms);
    }
    if (typeof session.end === "string") {
        const ms = Date.parse(session.end);
        if (Number.isFinite(ms)) timestamps.push(ms);
    }
    for (const m of session.measurements ?? []) {
        for (const v of m.values) {
            const ms = Date.parse(v.timestamp);
            if (Number.isFinite(ms)) timestamps.push(ms);
        }
    }
    for (const m of session.evMeasurements ?? []) {
        for (const v of m.values) {
            const ms = Date.parse(v.timestamp);
            if (Number.isFinite(ms)) timestamps.push(ms);
        }
    }
    if (timestamps.length === 0) return undefined;
    const minMs = Math.min(...timestamps);
    const maxMs = Math.max(...timestamps);
    return { begin: new Date(minMs).toISOString(), end: new Date(maxMs).toISOString() };
}

function dccTermForDelta(
    id: string,
    sign: "+" | "-",
    deltaJoules: Decimal,
    dcc: IDCCVerificationResult | undefined,
    direction: "charge" | "discharge"
): IEnergyBalanceTerm | null {
    if (dcc?.trusted !== true) return null;
    const cal = direction === "charge" ? dcc.chargeCalibration : dcc.dischargeCalibration;
    if (cal === undefined) return null;
    const uncertainty = cal.relativePercent ?? cal.absoluteEnergyJoules ?? null;
    if (uncertainty === null) return null;
    return {
        id,
        sign,
        energy: `${deltaJoules.toFixed()} J`,
        uncertainty,
        coverageFactor: cal.coverageFactor,
        source: dcc.certificateId !== null ? `DCC:${dcc.certificateId}` : "DCC"
    };
}

/**
 * Evaluates a GUM metrological energy balance (`calculateEnergyBalance`) for one
 * energy flow direction (`"charge"` or `"discharge"`), deriving station and/or EV
 * meter measurement uncertainties from verified Digital Calibration Certificates.
 *
 * Fail-closed: any untrusted, mismatched, expired, out-of-range, or understated
 * DCC contributes `uncertainty: null`, yielding `decision: "notEvaluated"`.
 */
export function evaluateDCCEnergyBalance(params: {
    readonly direction: "charge" | "discharge";
    readonly stationDeltaJoules: Decimal;
    readonly vehicleBeginText?: string | undefined;
    readonly vehicleEndText?: string | undefined;
    readonly vehicleDeltaJoules: Decimal;
    readonly policy: IEnergyBalancePolicy;
    readonly stationDCC?: IDCCVerificationResult | undefined;
    readonly vehicleDCC?: IDCCVerificationResult | undefined;
    readonly includeAlignmentUncertainty?: boolean | undefined;
}): IDCCBackedEnergyBalanceResult {
    const findings: IEVFinding[] = [];
    const stationSign: "+" | "-" = params.direction === "charge" ? "+" : "-";
    const vehicleSign: "+" | "-" = params.direction === "charge" ? "-" : "+";

    const stationTerm: IEnergyBalanceTerm = dccTermForDelta(
        "station.delta",
        stationSign,
        params.stationDeltaJoules,
        params.stationDCC,
        params.direction
    ) ?? {
        id: "station.delta",
        sign: stationSign,
        energy: `${params.stationDeltaJoules.toFixed()} J`,
        uncertainty: null,
        coverageFactor: "1",
        source: null
    };

    let vehicleTerms: IEnergyBalanceTerm[];
    const evDccTerm = dccTermForDelta(
        "vehicle.delta",
        vehicleSign,
        params.vehicleDeltaJoules,
        params.vehicleDCC,
        params.direction
    );
    if (evDccTerm !== null) {
        vehicleTerms = [evDccTerm];
    } else if (params.vehicleDCC !== undefined && !params.vehicleDCC.trusted) {
        // Explicit EV DCC failed verification -> fail closed rather than falling back to self-declared reading uncertainties!
        vehicleTerms = [{
            id: "vehicle.delta",
            sign: vehicleSign,
            energy: `${params.vehicleDeltaJoules.toFixed()} J`,
            uncertainty: null,
            coverageFactor: "1",
            source: null
        }];
    } else if (params.vehicleBeginText !== undefined && params.vehicleEndText !== undefined) {
        const bJoules = parseMetrologicalEnergyToJoules(params.vehicleBeginText);
        const eJoules = parseMetrologicalEnergyToJoules(params.vehicleEndText);
        const bUnc = energyUncertaintyJoules(params.vehicleBeginText);
        const eUnc = energyUncertaintyJoules(params.vehicleEndText);
        if (bJoules !== null && eJoules !== null) {
            const beginSign: "+" | "-" = vehicleSign === "+" ? "-" : "+";
            vehicleTerms = [
                {
                    id: "vehicle.begin",
                    sign: beginSign,
                    energy: `${bJoules.toFixed()} J`,
                    uncertainty: bUnc !== null ? `${bUnc.toFixed()} J` : null,
                    coverageFactor: energyCoverageFactor(params.vehicleBeginText),
                    source: params.vehicleBeginText
                },
                {
                    id: "vehicle.end",
                    sign: vehicleSign,
                    energy: `${eJoules.toFixed()} J`,
                    uncertainty: eUnc !== null ? `${eUnc.toFixed()} J` : null,
                    coverageFactor: energyCoverageFactor(params.vehicleEndText),
                    source: params.vehicleEndText
                }
            ];
        } else {
            vehicleTerms = [{
                id: "vehicle.delta",
                sign: vehicleSign,
                energy: `${params.vehicleDeltaJoules.toFixed()} J`,
                uncertainty: null,
                coverageFactor: "1",
                source: null
            }];
        }
    } else {
        vehicleTerms = [{
            id: "vehicle.delta",
            sign: vehicleSign,
            energy: `${params.vehicleDeltaJoules.toFixed()} J`,
            uncertainty: null,
            coverageFactor: "1",
            source: null
        }];
    }

    const terms: IEnergyBalanceTerm[] = [...[stationTerm], ...vehicleTerms];
    if (params.includeAlignmentUncertainty === true) {
        terms.push({
            id: "alignment",
            sign: "+",
            energy: "0 J",
            uncertainty: params.policy.alignmentUncertainty ?? null
        });
    }

    const budget = calculateEnergyBalance(terms, params.policy);

    let estimatedStationSystematicBiasKWh: string | undefined;
    let biasCorrectedResidualKWh: string | undefined;
    const stationCal = params.stationDCC?.trusted === true
        ? (params.direction === "charge" ? params.stationDCC.chargeCalibration : params.stationDCC.dischargeCalibration)
        : undefined;
    if (stationCal?.systematicBiasPercent !== undefined) {
        const biasPct = new Calc(stationCal.systematicBiasPercent.slice(0, -2));
        // indicated = true * (1 + bias), so systematic error (indicated - true) = indicated * bias / (100 + bias)
        const denom = HUNDRED.plus(biasPct);
        if (denom.gt(0)) {
            const biasJoules = new Calc(params.stationDeltaJoules.toFixed()).times(biasPct).div(denom);
            const biasDecimalJoules = new Decimal(cleanDecimalString(biasJoules, 6));
            estimatedStationSystematicBiasKWh = formatKWhAsMetrologicalText(joulesToKWh(biasDecimalJoules));

            const rawResidualJoules = params.direction === "charge"
                ? subtractQuantities(params.stationDeltaJoules, params.vehicleDeltaJoules)
                : subtractQuantities(params.vehicleDeltaJoules, params.stationDeltaJoules);
            const correctedJoules = params.direction === "charge"
                ? subtractQuantities(rawResidualJoules, biasDecimalJoules)
                : subtractQuantities(rawResidualJoules, biasDecimalJoules.neg());
            biasCorrectedResidualKWh = formatKWhAsMetrologicalText(joulesToKWh(correctedJoules));

            if (!biasPct.isZero()) {
                findings.push({
                    code: "DCC_SYSTEMATIC_BIAS_PRESENT",
                    severity: "informational",
                    details: `Station DCC documents a ${stationCal.systematicBiasPercent} systematic ${params.direction} error (${estimatedStationSystematicBiasKWh} over the session).`
                });
            }
        }
    }

    if (budget.decision === "nonConforming") {
        findings.push({
            code: "DCC_BALANCE_NON_CONFORMING",
            severity: "warning",
            details: `DCC-authenticated GUM energy balance proved non-conformance (${budget.reason}): residual=${budget.residual ?? "n/a"}, U=${budget.expandedUncertainty ?? "n/a"}.`
        });
    }

    const connectorCheck = params.stationDCC?.connectorCheck ?? params.vehicleDCC?.connectorCheck;

    return {
        direction: params.direction,
        ...(params.stationDCC !== undefined ? { stationDCC: params.stationDCC } : {}),
        ...(params.vehicleDCC !== undefined ? { vehicleDCC: params.vehicleDCC } : {}),
        budget,
        ...(estimatedStationSystematicBiasKWh !== undefined ? { estimatedStationSystematicBiasKWh } : {}),
        ...(biasCorrectedResidualKWh !== undefined ? { biasCorrectedResidualKWh } : {}),
        ...(connectorCheck !== undefined ? { connectorCheck } : {}),
        findings
    };
}

/**
 * Collects all declared DCC references (`dccHash`, `dccUrl`, `dccXml`) across both
 * station and vehicle energy meters referenced by a charging session, independently
 * of whether laboratory trust anchors are supplied or verification is run.
 */
export function collectSessionDeclaredDCCs(
    session: IChargingSession,
    enclosingDocument: IChargeTransparencyRecord
): readonly IDCCDeclaredMeterReference[] {
    const stationMeterMap = collectStationMeters(enclosingDocument);
    const evMeterMap = collectEVMeters(enclosingDocument, session.electricVehicleId);

    const stationMeterIds = new Set<string>();
    for (const m of session.measurements ?? []) {
        if (typeof m.energyMeterId === "string" && m.energyMeterId.trim().length > 0)
            stationMeterIds.add(m.energyMeterId);
    }
    if (session.evReconciliation?.stationEnergyMeterId !== undefined)
        stationMeterIds.add(session.evReconciliation.stationEnergyMeterId);

    const evMeterIds = new Set<string>();
    for (const m of session.evMeasurements ?? []) {
        if (m.energyMeterId.trim().length > 0) evMeterIds.add(m.energyMeterId);
    }
    if (session.evReconciliation?.evPrimaryEnergyMeterId !== undefined)
        evMeterIds.add(session.evReconciliation.evPrimaryEnergyMeterId);
    if (session.evReconciliation?.evAuxiliaryEnergyMeterId !== undefined)
        evMeterIds.add(session.evReconciliation.evAuxiliaryEnergyMeterId);

    const refs: IDCCDeclaredMeterReference[] = [];
    for (const meterId of [...stationMeterIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const meter = stationMeterMap.get(meterId);
        if (meter === undefined) continue;
        const hasInlineXml = typeof meter.dccXml === "string" && meter.dccXml.trim().length > 0;
        if (meter.dccHash !== undefined || meter.dccUrl !== undefined || hasInlineXml) {
            refs.push({
                role: "station",
                meterId,
                dccHash: meter.dccHash ?? null,
                dccUrl: meter.dccUrl ?? null,
                hasInlineXml
            });
        }
    }
    for (const meterId of [...evMeterIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const meter = evMeterMap.get(meterId);
        if (meter === undefined) continue;
        const hasInlineXml = typeof meter.dccXml === "string" && meter.dccXml.trim().length > 0;
        if (meter.dccHash !== undefined || meter.dccUrl !== undefined || hasInlineXml) {
            refs.push({
                role: "vehicle",
                meterId,
                dccHash: meter.dccHash ?? null,
                dccUrl: meter.dccUrl ?? null,
                hasInlineXml
            });
        }
    }
    return refs;
}

/**
 * Verifies all Digital Calibration Certificates referenced or attached to a
 * charging session's station and EV meters, checks operating telemetry and
 * connector resistance against calibrated bounds, and evaluates optional
 * DCC-backed GUM energy balances for charging and V2G discharging.
 */
export async function verifySessionDCCs(
    session: IChargingSession,
    enclosingDocument: IChargeTransparencyRecord,
    policy: IDCCTrustPolicy,
    options: ISessionDCCVerificationOptions = {}
): Promise<ISessionDCCVerificationResult> {
    const declaredMeters = collectSessionDeclaredDCCs(session, enclosingDocument);
    const certificates = policy.certificates ?? [];
    const stationMeterMap = collectStationMeters(enclosingDocument);
    const evMeterMap = collectEVMeters(enclosingDocument, session.electricVehicleId);
    const interval = sessionTimeInterval(session);
    const telemetry = collectSessionTelemetry(session);

    const stationMeters: Record<string, IDCCVerificationResult> = {};
    const evMeters: Record<string, IDCCVerificationResult> = {};
    const findings: IEVFinding[] = [];

    if (declaredMeters.length === 0 && certificates.length === 0) {
        return {
            status: "not-evaluated",
            declaredMeters,
            stationMeters,
            evMeters,
            findings
        };
    }

    // 1. Verify station meters referenced by session measurements or evReconciliation
    const stationMeterIds = new Set<string>();
    for (const m of session.measurements ?? []) {
        if (typeof m.energyMeterId === "string" && m.energyMeterId.trim().length > 0)
            stationMeterIds.add(m.energyMeterId);
    }
    if (session.evReconciliation?.stationEnergyMeterId !== undefined)
        stationMeterIds.add(session.evReconciliation.stationEnergyMeterId);

    for (const meterId of stationMeterIds) {
        const meter = stationMeterMap.get(meterId);
        const xml = selectCertificateForMeter(meter, meterId, certificates);
        const hasDccClaim = xml !== undefined || meter?.dccHash !== undefined || meter?.dccUrl !== undefined;
        if (!hasDccClaim) continue;

        const res = await verifyDigitalCalibrationCertificate(xml, policy, {
            meter,
            meterId,
            sessionInterval: interval,
            observedTelemetry: telemetry
        });
        stationMeters[meterId] = res;
        findings.push(...res.findings);
    }

    // 2. Verify EV meters referenced by session evMeasurements or evReconciliation
    const evMeterIds = new Set<string>();
    for (const m of session.evMeasurements ?? []) {
        if (m.energyMeterId.trim().length > 0) evMeterIds.add(m.energyMeterId);
    }
    if (session.evReconciliation?.evPrimaryEnergyMeterId !== undefined)
        evMeterIds.add(session.evReconciliation.evPrimaryEnergyMeterId);
    if (session.evReconciliation?.evAuxiliaryEnergyMeterId !== undefined)
        evMeterIds.add(session.evReconciliation.evAuxiliaryEnergyMeterId);

    for (const meterId of evMeterIds) {
        const meter = evMeterMap.get(meterId);
        const xml = selectCertificateForMeter(meter, meterId, certificates);
        const hasDccClaim = xml !== undefined || meter?.dccHash !== undefined || meter?.dccUrl !== undefined;
        if (!hasDccClaim) continue;

        const declaredSeriesUncertainties: IDCCDeclaredSeriesUncertainty[] = [];
        for (const series of (session.evMeasurements ?? []).filter(s => s.energyMeterId === meterId)) {
            const first = series.values[0];
            const last = series.values.at(-1);
            if (first === undefined || last === undefined || series.values.length < 2) continue;
            const bJ = parseMetrologicalEnergyToJoules(first.value);
            const eJ = parseMetrologicalEnergyToJoules(last.value);
            const eUnc = energyUncertaintyJoules(last.value);
            if (bJ !== null && eJ !== null && eJ.gt(bJ) && eUnc !== null) {
                const k = new Decimal(energyCoverageFactor(last.value));
                if (k.gt(0)) {
                    declaredSeriesUncertainties.push({
                        deltaJoules: subtractQuantities(eJ, bJ),
                        endpointStandardUncertaintyJoules: eUnc.div(k)
                    });
                }
            }
        }

        const res = await verifyDigitalCalibrationCertificate(xml, policy, {
            meter,
            meterId,
            sessionInterval: interval,
            observedTelemetry: telemetry,
            declaredSeriesUncertainties
        });
        evMeters[meterId] = res;
        findings.push(...res.findings);
    }

    const evaluatedCount = Object.keys(stationMeters).length + Object.keys(evMeters).length;
    if (evaluatedCount === 0) {
        return {
            status: "not-evaluated",
            declaredMeters,
            stationMeters,
            evMeters,
            findings
        };
    }

    // 3. Evaluate directional DCC-backed GUM energy balances when an energyBalance policy is supplied
    let chargeBalance: IDCCBackedEnergyBalanceResult | undefined;
    let dischargeBalance: IDCCBackedEnergyBalanceResult | undefined;

    const balancePolicy = options.energyBalance;
    if (balancePolicy !== undefined) {
        const evalDirection = (direction: "charge" | "discharge"): IDCCBackedEnergyBalanceResult | undefined => {
            const model = session.evReconciliation;
            const stSeries = (session.measurements ?? []).filter(m =>
                (model === undefined || m.energyMeterId === model.stationEnergyMeterId) &&
                stationEnergyDirection(m) === direction
            );
            const evSeries = (session.evMeasurements ?? []).filter(m =>
                m.direction === direction &&
                m.valueType !== "gauge" &&
                m.name !== "EV_POWER_ACTIVE" &&
                parseMetrologicalEnergyToJoules(m.values[0]?.value ?? "") !== null &&
                (model === undefined || m.energyMeterId === model.evPrimaryEnergyMeterId)
            );
            if (stSeries.length !== 1 || evSeries.length !== 1) return undefined;
            const st = stSeries[0];
            const ev = evSeries[0];
            if (st === undefined || ev === undefined) return undefined;
            // Loss-free balance requires referenceMeter or inlet with calibrated 4-wire compensation
            if (ev.measuringPoint !== "referenceMeter" && ev.measuringPoint !== "inlet")
                return undefined;

            const stDeltaJoules = stationDeltaEnergy(session, st).joules;
            const evFirst = ev.values[0];
            const evLast = ev.values.at(-1);
            if (stDeltaJoules === null || evFirst === undefined || evLast === undefined || ev.values.length < 2)
                return undefined;
            const evBeginJ = parseMetrologicalEnergyToJoules(evFirst.value);
            const evEndJ = parseMetrologicalEnergyToJoules(evLast.value);
            if (evBeginJ === null || evEndJ === null || evEndJ.lt(evBeginJ))
                return undefined;

            const stationDCC = typeof st.energyMeterId === "string" ? stationMeters[st.energyMeterId] : undefined;
            const vehicleDCC = evMeters[ev.energyMeterId];
            if (stationDCC === undefined && vehicleDCC === undefined)
                return undefined;

            const bal = evaluateDCCEnergyBalance({
                direction,
                stationDeltaJoules: stDeltaJoules,
                vehicleBeginText: evFirst.value,
                vehicleEndText: evLast.value,
                vehicleDeltaJoules: subtractQuantities(evEndJ, evBeginJ),
                policy: balancePolicy,
                stationDCC,
                vehicleDCC
            });
            findings.push(...bal.findings);
            return bal;
        };

        chargeBalance = evalDirection("charge");
        dischargeBalance = evalDirection("discharge");
    }

    const connectorCheck =
        Object.values(stationMeters).find(r => r.trusted && r.connectorCheck !== undefined)?.connectorCheck ??
        Object.values(evMeters).find(r => r.trusted && r.connectorCheck !== undefined)?.connectorCheck;

    const allMeters = [...Object.values(stationMeters), ...Object.values(evMeters)];
    const hasError = findings.some(f => f.severity === "error");
    const hasWarning = findings.some(f => f.severity === "warning");
    const anyVerified = allMeters.some(m => m.trusted && m.status === "verified");
    const status: ISessionDCCVerificationResult["status"] =
        hasError ? "invalid"
        : hasWarning ? "warning"
        : anyVerified ? "verified"
        : "not-evaluated";

    return {
        status,
        declaredMeters,
        stationMeters,
        evMeters,
        ...(chargeBalance !== undefined ? { chargeBalance } : {}),
        ...(dischargeBalance !== undefined ? { dischargeBalance } : {}),
        ...(connectorCheck !== undefined ? { connectorCheck } : {}),
        findings
    };
}

function joulesTextToKWhText(text: string | null): string | null {
    if (text === null)
        return null;
    const kwh = parseMetrologicalEnergyToKWh(text);
    return kwh === null ? null : formatKWhAsMetrologicalText(kwh);
}

function summarizeDCCMeter(
    role: "station" | "vehicle",
    meterId: string,
    meter: IDCCVerificationResult
): IDCCMeterDetailSummary {
    return {
        role,
        meterId,
        status: meter.status,
        binding: meter.binding,
        schema: meter.schema,
        signature: meter.signature,
        signer: meter.signer,
        contentBasis: meter.contentBasis,
        trusted: meter.trusted,
        sha256: meter.sha256,
        certificateId: meter.certificateId,
        schemaVersion: meter.schemaVersion,
        laboratoryName: meter.laboratoryName,
        laboratoryCode: meter.laboratoryCode,
        beginPerformanceDate: meter.beginPerformanceDate,
        endPerformanceDate: meter.endPerformanceDate,
        validUntilDate: meter.validUntilDate,
        signatureAlgorithms: [...meter.signatureAlgorithms],
        isHybridProtected: meter.isHybridProtected,
        isQuantumResistant: meter.isQuantumResistant,
        matchedItemIdentifications: [...meter.matchedItemIdentifications],
        matchedModel: meter.matchedModel,
        matchedFirmwareVersions: [...meter.matchedFirmwareVersions],
        calibratedRangesCount: meter.calibratedRanges.length,
        rangeViolationsCount: meter.rangeViolations.length,
        uncertaintyConsistent: meter.uncertaintyConsistent,
        ...(meter.chargeCalibration?.relativePercent !== undefined
            ? { chargeRelativeUncertainty: meter.chargeCalibration.relativePercent } : {}),
        ...(meter.chargeCalibration?.absoluteEnergyJoules !== undefined
            ? { chargeAbsoluteUncertaintyJoules: meter.chargeCalibration.absoluteEnergyJoules } : {}),
        ...(meter.chargeCalibration !== undefined
            ? { chargeCoverageFactor: meter.chargeCalibration.coverageFactor } : {}),
        ...(meter.chargeCalibration?.systematicBiasPercent !== undefined
            ? { chargeSystematicBiasPercent: meter.chargeCalibration.systematicBiasPercent } : {}),
        ...(meter.dischargeCalibration?.relativePercent !== undefined
            ? { dischargeRelativeUncertainty: meter.dischargeCalibration.relativePercent } : {}),
        ...(meter.dischargeCalibration?.absoluteEnergyJoules !== undefined
            ? { dischargeAbsoluteUncertaintyJoules: meter.dischargeCalibration.absoluteEnergyJoules } : {}),
        ...(meter.dischargeCalibration !== undefined
            ? { dischargeCoverageFactor: meter.dischargeCalibration.coverageFactor } : {}),
        ...(meter.dischargeCalibration?.systematicBiasPercent !== undefined
            ? { dischargeSystematicBiasPercent: meter.dischargeCalibration.systematicBiasPercent } : {}),
        ...(meter.v2gRoundTripBiasPercent !== undefined
            ? { v2gRoundTripBiasPercent: meter.v2gRoundTripBiasPercent } : {}),
        ...(meter.cableResistance !== undefined
            ? { cableResistance: meter.cableResistance.displayText } : {}),
        findingCodes: [...new Set(meter.findings.map(f => f.code))]
    };
}

function summarizeDCCBalance(balance: IDCCBackedEnergyBalanceResult): IDCCEnergyBalanceDetailSummary {
    return {
        direction: balance.direction,
        stationDCCTrusted: balance.stationDCC?.trusted === true,
        vehicleDCCTrusted: balance.vehicleDCC?.trusted === true,
        decision: balance.budget.decision,
        reason: balance.budget.reason,
        residual: balance.budget.residual,
        residualKWh: joulesTextToKWhText(balance.budget.residual),
        combinedStandardUncertainty: balance.budget.combinedStandardUncertainty,
        combinedStandardUncertaintyKWh: joulesTextToKWhText(balance.budget.combinedStandardUncertainty),
        expandedUncertainty: balance.budget.expandedUncertainty,
        expandedUncertaintyKWh: joulesTextToKWhText(balance.budget.expandedUncertainty),
        ...(balance.estimatedStationSystematicBiasKWh !== undefined
            ? { estimatedStationSystematicBiasKWh: balance.estimatedStationSystematicBiasKWh } : {}),
        ...(balance.biasCorrectedResidualKWh !== undefined
            ? { biasCorrectedResidualKWh: balance.biasCorrectedResidualKWh } : {}),
        findingCodes: [...new Set(balance.findings.map(f => f.code))]
    };
}

function summarizeDCCConnectorCheck(check: IDCCConnectorResistanceCheck): IDCCConnectorCheckDetailSummary {
    return {
        status: check.status,
        calibratedResistance: check.calibratedResistance,
        observedResistance: check.observedResistance,
        excessResistanceOhm: check.excessResistanceOhm,
        ...(check.peakExcessHeatPowerWatts !== undefined
            ? { peakExcessHeatPowerWatts: check.peakExcessHeatPowerWatts } : {}),
        ...(check.estimatedUncompensatedLossKWh !== undefined
            ? { estimatedUncompensatedLossKWh: check.estimatedUncompensatedLossKWh } : {})
    };
}

/**
 * Builds a pure, DOM-free, language-neutral summary from a session's PTB DCC
 * verification result for downstream consumption by `ChargyGUI.TS`.
 */
export function buildDCCSessionDetailSummary(result: ISessionDCCVerificationResult): IDCCSessionDetailSummary {
    const stationEntries = Object.entries(result.stationMeters)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([meterId, meter]) => summarizeDCCMeter("station", meterId, meter));
    const evEntries = Object.entries(result.evMeters)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([meterId, meter]) => summarizeDCCMeter("vehicle", meterId, meter));
    const meters = [...stationEntries, ...evEntries];

    const findingCodes = new Set<string>();
    for (const f of result.findings)
        findingCodes.add(f.code);
    for (const m of meters)
        for (const code of m.findingCodes) findingCodes.add(code);
    for (const f of result.chargeBalance?.findings ?? [])
        findingCodes.add(f.code);
    for (const f of result.dischargeBalance?.findings ?? [])
        findingCodes.add(f.code);

    return {
        status: result.status,
        declaredMeters: result.declaredMeters.map(ref => ({ ...ref })),
        totalMetersCount: meters.length,
        verifiedMetersCount: meters.filter(m => m.trusted && m.status === "verified").length,
        quantumResistantMetersCount: meters.filter(m => m.trusted && m.isQuantumResistant).length,
        hybridProtectedMetersCount: meters.filter(m => m.trusted && m.isHybridProtected).length,
        meters,
        ...(result.chargeBalance !== undefined ? { chargeBalance: summarizeDCCBalance(result.chargeBalance) } : {}),
        ...(result.dischargeBalance !== undefined ? { dischargeBalance: summarizeDCCBalance(result.dischargeBalance) } : {}),
        ...(result.connectorCheck !== undefined ? { connectorCheck: summarizeDCCConnectorCheck(result.connectorCheck) } : {}),
        findingCodes: [...findingCodes]
    };
}
