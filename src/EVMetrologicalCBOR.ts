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

import { joulesToKWh, wattHoursToJoules } from './EnergyQuantities';
import { canonicalJSONBytes } from './interfaces/CryptoUtils';
import { Decimal } from 'decimal.js';
import {
    decode as decodeCbor,
    exponentOf,
    jsonToMcbor,
    mantissaOf,
    mcborToJson,
    METROLOGICAL_VALUE_TAG,
    parseMetrologicalValue,
    toJsonPointer,
    Units,
    cbor,
    type CborValue,
    type FromJsonOptions,
    type JsonValue,
    type MetrologicalValue
} from '@vanaheimr/metrological-cbor';
import {
    bytesEqual,
    CoseSign1,
    type CoseKey,
    type CoseSignature,
    type Sign1Options,
    type VerifyOptions
} from '@vanaheimr/cose';
import type * as chargyInterfaces from './interfaces/chargyInterfaces';


/**
 * Schema-selected CTR-EV JSON property names whose string values carry
 * Metrological Text (CBOR tag 44252) and MUST be converted to/from tagged
 * metrological values during JSON <-> mCBOR conversion.
 *
 * Restricting conversion to schema-selected paths prevents free-text fields
 * (such as localized descriptions, identifiers, keys, or signatures) from ever
 * being mistaken for physical readings.
 */
export const CTR_EV_METROLOGICAL_FIELDS: ReadonlySet<string> = new Set([
    "offset",
    "computedOffset",
    "initialOffset",
    "finalOffset",
    "observedDrift",
    "driftRate",
    "stationToMeterOffset",
    "offsetDelta",
    "uptimeDiscrepancy",
    "roundTripDelay",
    "computedRoundTripDelay",
    "measurementUncertainty",
    "estimatedUncertainty",
    "estimatedRelativeUncertainty",
    "tolerance",
    "peerTimestampResolution",
    "maxTimeDeviation",
    "observedDeviation",
    "stationObservedDeviation",
    "evObservedDeviation",
    "sampleInterval",
    "interval",
    "difference",
    "duration",
    "uptime",
    "evSystemUptime",
    "peerSystemUptime",
    "value",
    "reading",
    "energy",
    "stationEnergy",
    "evEnergy",
    "evAuxiliaryEnergy",
    "auxiliaryEnergy",
    "estimatedCableLoss",
    "estimatedObcLoss",
    "residual",
    "declaredResidual",
    "combinedUncertainty",
    "stationDelta",
    "evDelta",
    "expectedLoss",
    "uncertaintyBound",
    "estimatedContactAndCableResistance",
    "maxCurrentObserved",
    "voltage",
    "current",
    "power",
    "socPercent",
    "batteryTemperature"
]);

const isoDurationPattern = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/;

function metrologicalMagnitudeDecimal(mv: MetrologicalValue): Decimal {

    const mantissa = mantissaOf(mv.value);
    const exponent = exponentOf(mv.value);
    const prefix   = mv.prefix;
    const totalExp = exponent + prefix;

    return new Decimal(`${mantissa.toString()}e${totalExp}`);

}

/**
 * Parses a Metrological Text time quantity (e.g. `"120 ms"`, `"(120 ±25) ms"`,
 * `"12.034 s"`, `"500 µs"`, `"15 min"`) or an ISO 8601 duration
 * (e.g. `"P2DT4H11M12.340S"`) into exact milliseconds as a `Decimal`.
 */
export function parseMetrologicalDurationToMs(text: string): Decimal | null {

    if (typeof text !== "string" || text.trim() === "")
        return null;

    // 1. Try ISO 8601 duration (e.g. "P2DT4H11M12.340S" / "PT15M") for uptime compatibility
    if (text.startsWith("P") && text !== "P" && text !== "PT") {
        const match = isoDurationPattern.exec(text);
        if (match !== null) {
            const days    = match[1] !== undefined ? new Decimal(match[1]) : new Decimal(0);
            const hours   = match[2] !== undefined ? new Decimal(match[2]) : new Decimal(0);
            const minutes = match[3] !== undefined ? new Decimal(match[3]) : new Decimal(0);
            const seconds = match[4] !== undefined ? new Decimal(match[4]) : new Decimal(0);
            return days.mul(86400000)
                       .plus(hours.mul(3600000))
                       .plus(minutes.mul(60000))
                       .plus(seconds.mul(1000));
        }
    }

    // 2. Parse as Metrological Text via @vanaheimr/metrological-cbor
    try {
        const mv = parseMetrologicalValue(text);
        if (mv.unit.kind !== "named")
            return null;

        const baseVal = metrologicalMagnitudeDecimal(mv);
        switch (mv.unit.unit.id) {
            case Units.Second:  return baseVal.mul(1000);
            case Units.Minute:  return baseVal.mul(60000);
            case Units.Hour:    return baseVal.mul(3600000);
            case Units.Day:     return baseVal.mul(86400000);
            default:            return null;
        }
    } catch {
        return null;
    }

}

/** Absolute uncertainty in the same time unit and prefix as the offset. */
export function offsetUncertaintyMs(text: string): Decimal | null {
    const parsed = parseMetrologicalMeasurement(text);
    if (!parsed) return null;
    const mv = parsed.metrologicalValue;
    if (!mv.uncertainty) return new Decimal(0);
    const magnitude = mv.uncertainty.magnitude;
    const value = new Decimal(`${mantissaOf(magnitude).toString()}e${exponentOf(magnitude) + mv.prefix}`);
    switch (parsed.unitId) {
        case Units.Second: return value.times(1000);
        case Units.Minute: return value.times(60000);
        case Units.Hour: return value.times(3600000);
        case Units.Day: return value.times(86400000);
        default: return null;
    }
}

/**
 * Parses a Metrological Text energy quantity (e.g. `"68.420 kWh"`, `"48210 Wh"`,
 * `"(68.420 ±0.310) kWh, k=2"`, `"1.2 MWh"`) into kilowatt-hours (recurring results use 34 significant digits, half-even) (`Decimal`).
 */
export function parseMetrologicalEnergyToKWh(text: string): Decimal | null {

    const joules = parseMetrologicalEnergyToJoules(text);
    return joules === null ? null : joulesToKWh(joules);
}

export function parseMetrologicalEnergyToJoules(text: string): Decimal | null {
    return parseMetrologicalMeasurement(text)?.energyJoules ?? null;
}

/** Keep the declared factor separate from the uncertainty magnitude. */
export function energyCoverageFactor(text: string): string {
    const k = parseMetrologicalMeasurement(text)?.metrologicalValue.uncertainty?.coverageFactor;
    return k ? new Decimal(`${mantissaOf(k).toString()}e${exponentOf(k)}`).toFixed() : "1";
}

/** Absolute stated energy uncertainty, preserving the prefix and reported coverage. */
export function energyUncertaintyJoules(text: string): Decimal | null {
    const parsed = parseMetrologicalMeasurement(text);
    const mv = parsed?.metrologicalValue;
    if (!mv?.uncertainty || parsed?.energyJoules == null) return null;
    const u = mv.uncertainty.magnitude;
    const amount = new Decimal(`${mantissaOf(u).toString()}e${exponentOf(u) + mv.prefix}`);
    return parsed.unitId === Units.WattHour ? wattHoursToJoules(amount) : amount;
}

/** Parsed metrological measurement with exact base-unit magnitude and optional kWh conversion. */
export interface IParsedMetrologicalMeasurement {
    /** Original value, unit, prefix, resolution and declared uncertainty (including coverage factor). */
    readonly metrologicalValue: MetrologicalValue;
    /** Exact active energy, in joules, for Wh and J readings. */
    readonly energyJoules: Decimal | null;
    /** Magnitude in the unprefixed unit, e.g. Wh for kWh, W for kW. */
    readonly magnitudeBase: Decimal;
    /** Named unit ID (e.g. `Units.WattHour`, `Units.Watt`), or `null` for compound units. */
    readonly unitId:        number | null;
    /** Unit symbol string (e.g. `"Wh"`, `"W"`, `"V"`, `"A"`), or `null` for compound units. */
    readonly unitSymbol:    string | null;
    /** Display value in kWh when the quantity is an energy unit (`Wh` / `J`), otherwise `null`. */
    readonly energyKWh:     Decimal | null;
}

/**
 * Parses any Metrological Text measurement (e.g. `"(48210.000 ±0.190) kWh, k=2"`,
 * `"-22.4 kW"`, `"800.5 V"`, `"918204 s"`) via `@vanaheimr/metrological-cbor`.
 */
export function parseMetrologicalMeasurement(text: string): IParsedMetrologicalMeasurement | null {

    if (typeof text !== "string" || text.trim() === "")
        return null;

    try {
        const mv = parseMetrologicalValue(text);
        const magnitudeBase = metrologicalMagnitudeDecimal(mv);
        if (mv.unit.kind !== "named") {
            return {
                metrologicalValue: mv,
                energyJoules: null,
                magnitudeBase,
                unitId:     null,
                unitSymbol: null,
                energyKWh:  null
            };
        }

        const unitId     = mv.unit.unit.id;
        const unitSymbol = mv.unit.unit.symbol;
        const energyJoules = unitId === Units.WattHour ? wattHoursToJoules(magnitudeBase)
                           : unitId === Units.Joule ? magnitudeBase : null;
        return {
            metrologicalValue: mv,
            energyJoules,
            magnitudeBase,
            unitId,
            unitSymbol,
            get energyKWh(): Decimal | null { return energyJoules === null ? null : joulesToKWh(energyJoules); }
        };
    } catch {
        return null;
    }

}

/** Formats an exact millisecond Decimal as canonical Metrological Text (e.g. `"120 ms"`). */
export function formatMsAsMetrologicalText(ms: Decimal): chargyInterfaces.Second {
    return `${ms.toString()} ms`;
}

/** Formats an exact kWh Decimal as canonical Metrological Text (e.g. `"68.42 kWh"`). */
export function formatKWhAsMetrologicalText(kwh: Decimal): chargyInterfaces.WattHour {
    return `${kwh.toFixed()} kWh`;
}

/**
 * JSON object subtrees whose descendants are free text, identifiers, cryptographic
 * metadata, or opaque payloads and MUST NEVER be converted to CBOR Tag 44252 even
 * if a nested key happens to share a metrological field name (e.g. `"value"`).
 */
const nonMetrologicalAncestors: ReadonlySet<string | number> = new Set([
    "signatures",
    "stationCountersignatures",
    "publicKeys",
    "description",
    "manufacturer",
    "model",
    "software",
    "triggerEventRef",
    "errors",
    "warnings",
    "phenomena",
    "acknowledgement",
    "signatureContext",
    "signatureInfos"
]);

/**
 * Uptime fields that accept either Metrological Text (encoded as CBOR Tag 44252,
 * e.g. `"918204 s"`) or an ISO 8601 duration string (kept as CBOR UTF-8 text,
 * e.g. `"P2DT4H11M12.340S"`).
 */
const uptimeDurationFields: ReadonlySet<string> = new Set([
    "uptime",
    "evSystemUptime",
    "peerSystemUptime"
]);

/**
 * Checks whether a string is a valid non-empty ISO 8601 duration
 * (e.g. `"P2DT4H11M12.340S"` or `"PT15M"`).
 */
function isValidIso8601Duration(text: string): boolean {
    const trimmed = text.trim();
    return trimmed !== "P" && trimmed !== "PT" && isoDurationPattern.test(trimmed);
}

/**
 * Determines whether a CTR-EV schema path denotes a metrological quantity field
 * that MUST be encoded as CBOR Tag 44252 (with ISO 8601 duration strings allowed
 * as plain UTF-8 text on uptime fields).
 */
export function isCTREVMetrologicalPath(path: readonly (string | number)[]): boolean {

    if (path.length === 0)
        return false;

    const lastKey = path[path.length - 1];
    if (typeof lastKey !== "string")
        return false;

    // Never convert anything inside free-text, key, signature, or metadata subtrees.
    for (let i = 0; i < path.length - 1; i++) {
        const segment = path[i];
        if (segment !== undefined && nonMetrologicalAncestors.has(segment))
            return false;
    }

    const parentKey = path.length >= 2 ? path[path.length - 2] : undefined;

    // `comparisonSummary` is Record<string, MetrologicalText> on IEVConfirmation.
    if (parentKey === "comparisonSummary")
        return true;

    // `interval` is only metrological under `recurrence` (IScheduledReadingRequest.recurrence.interval);
    // `IEVDirectionReconciliationVerification.interval` is `{ begin, end }` (an object, not a reading).
    if (lastKey === "interval")
        return parentKey === "recurrence";

    return CTR_EV_METROLOGICAL_FIELDS.has(lastKey);

}

/** A single schema-path validation issue discovered during mCBOR encoding or decoding. */
export interface IEVMcborFieldIssue {
    readonly path:   string;
    readonly reason: string;
}

/**
 * Structured error thrown when CTR-EV mCBOR encoding, decoding, or JCS round-trip
 * validation fails on a concrete schema path.
 */
export class EVMcborValidationError extends Error {
    public readonly issues: ReadonlyArray<IEVMcborFieldIssue>;

    public constructor(message: string, issues: ReadonlyArray<IEVMcborFieldIssue>) {
        super(message);
        this.name   = "EVMcborValidationError";
        this.issues = issues;
    }
}

/**
 * Policy for handling CTR-EV objects that already carry JCS `signatures` or
 * `stationCountersignatures` when converting JSON -> mCBOR.
 *
 * - `"strict"` (default): Verify that round-tripping through mCBOR back to JSON
 *   preserves the exact RFC 8785 canonical JSON bytes. If mCBOR canonicalization
 *   alters the lexical representation covered by existing JCS signatures, fail
 *   closed with `EVMcborValidationError` instead of silently invalidating them.
 * - `"stripSignatures"`: Remove `signatures` and `stationCountersignatures`
 *   before encoding (e.g. when re-signing the payload with COSE).
 * - `"allowRewrite"`: Encode even if existing JCS signatures would no longer
 *   verify after a JSON round-trip.
 */
export type EVMcborJcsSignaturePolicy = "strict" | "stripSignatures" | "allowRewrite";

export interface IEncodeEVObjectMcborOptions {
    readonly jcsSignaturePolicy?: EVMcborJcsSignaturePolicy | undefined;
}

export interface IDecodeEVObjectMcborOptions {
    /**
     * When `true` (default), verify that every schema-selected metrological field
     * present in the CBOR AST is encoded as CBOR Tag 44252 (except valid ISO 8601
     * duration strings on uptime fields) and reject plain-text-encoded mandatory
     * metrological fields with an `EVMcborValidationError` naming the schema path.
     */
    readonly strictMetrologicalTags?: boolean | undefined;
}

function hasJcsSignatures(value: unknown): boolean {

    if (value === null || typeof value !== "object")
        return false;

    if (Array.isArray(value))
        return value.some(item => hasJcsSignatures(item));

    const record = value as Record<string, unknown>;
    const sigs = record["signatures"];
    const csigs = record["stationCountersignatures"];
    if ((Array.isArray(sigs) && sigs.length > 0) || (Array.isArray(csigs) && csigs.length > 0))
        return true;

    for (const child of Object.values(record)) {
        if (hasJcsSignatures(child))
            return true;
    }

    return false;

}

function stripJcsSignaturesDeep(value: unknown): unknown {

    if (value === null || typeof value !== "object")
        return value;

    if (Array.isArray(value))
        return value.map(item => stripJcsSignaturesDeep(item));

    const record = value as Record<string, unknown>;
    const copy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(record)) {
        if (k === "signatures" || k === "stationCountersignatures")
            continue;
        copy[k] = stripJcsSignaturesDeep(v);
    }
    return copy;

}

function validateJsonMetrologicalFields(
    node:   unknown,
    path:   Array<string | number>,
    issues: Array<IEVMcborFieldIssue>
): void {

    if (node === null || node === undefined)
        return;

    if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) {
            path.push(i);
            validateJsonMetrologicalFields(node[i], path, issues);
            path.pop();
        }
        return;
    }

    if (typeof node === "object") {
        const record = node as Record<string, unknown>;
        for (const [key, child] of Object.entries(record)) {
            if (child === undefined)
                continue;
            path.push(key);
            validateJsonMetrologicalFields(child, path, issues);
            path.pop();
        }
        return;
    }

    if (!isCTREVMetrologicalPath(path))
        return;

    const lastKey = path[path.length - 1];
    const pointer = toJsonPointer(path);

    if (typeof node !== "string") {
        issues.push({
            path:   pointer,
            reason: `Metrological field at "${pointer}" must be a Metrological Text string, got ${typeof node}`
        });
        return;
    }

    if (typeof lastKey === "string" && uptimeDurationFields.has(lastKey) && isValidIso8601Duration(node))
        return;

    try {
        parseMetrologicalValue(node);
    } catch (exception) {
        issues.push({
            path:   pointer,
            reason: `Invalid Metrological Text at "${pointer}": ${exception instanceof Error ? exception.message : String(exception)}`
        });
    }

}

function validateCborMetrologicalTags(
    node:   CborValue,
    path:   Array<string | number>,
    issues: Array<IEVMcborFieldIssue>
): void {

    if (cbor.isArray(node)) {
        for (let i = 0; i < node.items.length; i++) {
            const item = node.items[i];
            if (item === undefined)
                continue;
            path.push(i);
            validateCborMetrologicalTags(item, path, issues);
            path.pop();
        }
        return;
    }

    if (cbor.isMap(node)) {
        for (const [entryKey, entryValue] of node.entries) {
            if (!cbor.isText(entryKey))
                continue;
            path.push(entryKey.value);
            validateCborMetrologicalTags(entryValue, path, issues);
            path.pop();
        }
        return;
    }

    if (!isCTREVMetrologicalPath(path))
        return;

    const lastKey = path[path.length - 1];
    const pointer = toJsonPointer(path);

    if (cbor.isTagged(node, METROLOGICAL_VALUE_TAG))
        return;

    // Uptime fields allow ISO 8601 duration strings as plain CBOR text.
    if (
        typeof lastKey === "string" &&
        uptimeDurationFields.has(lastKey) &&
        cbor.isText(node) &&
        isValidIso8601Duration(node.value)
    ) {
        return;
    }

    // Null/undefined are ignored for optional fields; plain text or numbers are rejected.
    if (node.type === "null" || node.type === "undefined")
        return;

    if (cbor.isText(node)) {
        issues.push({
            path:   pointer,
            reason: `Metrological field at "${pointer}" must be encoded with CBOR Tag 44252, not plain text`
        });
        return;
    }

    issues.push({
        path:   pointer,
        reason: `Metrological field at "${pointer}" must be encoded with CBOR Tag 44252, got CBOR ${node.type}`
    });

}

const ctrEvMcborOptions: FromJsonOptions = {
    readings: (text: string, path: readonly (string | number)[]): boolean => {
        if (!isCTREVMetrologicalPath(path))
            return false;
        const lastKey = path[path.length - 1];
        if (typeof lastKey === "string" && uptimeDurationFields.has(lastKey) && isValidIso8601Duration(text))
            return false;
        parseMetrologicalValue(text);
        return true;
    }
};

/**
 * Encodes a CTR-EV JSON object (e.g. EV measurement value, clock-offset sample,
 * EV confirmation, scheduled reading request, or full CTR) into deterministic
 * Metrological CBOR (CBOR Tag 44252 for all schema-selected quantity fields).
 *
 * - Validates all schema-selected metrological fields and throws
 *   `EVMcborValidationError` naming the concrete JSON Pointer path on invalid values.
 * - Preserves free text, IDs, keys, signatures, and ISO 8601 uptime durations as
 *   plain CBOR text/structures.
 * - Enforces an explicit JCS signature contract: if the input carries JCS
 *   `signatures` or `stationCountersignatures` and `jcsSignaturePolicy` is `"strict"`
 *   (default), verifies that round-tripping through mCBOR preserves exact RFC 8785
 *   canonical JSON bytes, failing closed otherwise.
 */
export function encodeEVObjectToMcbor(
    value:    unknown,
    options?: IEncodeEVObjectMcborOptions
): Uint8Array {

    const policy = options?.jcsSignaturePolicy ?? "strict";
    const target = policy === "stripSignatures" ? stripJcsSignaturesDeep(value) : value;

    const issues: Array<IEVMcborFieldIssue> = [];
    validateJsonMetrologicalFields(target, [], issues);
    if (issues.length > 0) {
        throw new EVMcborValidationError(
            `Invalid CTR-EV metrological field(s): ${issues.map(i => i.reason).join("; ")}`,
            issues
        );
    }

    const encoded = jsonToMcbor(target as JsonValue, ctrEvMcborOptions);

    if (policy === "strict" && hasJcsSignatures(target)) {
        const roundTripped = mcborToJson(encoded);
        const originalJcs  = canonicalJSONBytes(target);
        const roundTripJcs = canonicalJSONBytes(roundTripped);
        if (!bytesEqual(originalJcs, roundTripJcs)) {
            const issue: IEVMcborFieldIssue = {
                path:   "",
                reason: "mCBOR conversion altered the lexical JSON representation covered by existing JCS signatures; re-sign with COSE (jcsSignaturePolicy: 'stripSignatures') or normalize inputs before signing"
            };
            throw new EVMcborValidationError(issue.reason, [issue]);
        }
    }

    return encoded;

}

/**
 * Decodes a Metrological CBOR payload (CBOR Tag 44252) back into its lossless
 * JSON representation with canonical Metrological Text strings.
 *
 * By default (`strictMetrologicalTags: true`), verifies that every schema-selected
 * metrological field in the CBOR AST is encoded using CBOR Tag 44252 (except valid
 * ISO 8601 duration strings on uptime fields).
 */
export function decodeMcborToEVObject(
    bytes:    Uint8Array,
    options?: IDecodeEVObjectMcborOptions
): unknown {

    const strict = options?.strictMetrologicalTags ?? true;
    if (strict) {
        const ast = decodeCbor(bytes);
        const issues: Array<IEVMcborFieldIssue> = [];
        validateCborMetrologicalTags(ast, [], issues);
        if (issues.length > 0) {
            throw new EVMcborValidationError(
                `Invalid CTR-EV mCBOR encoding: ${issues.map(i => i.reason).join("; ")}`,
                issues
            );
        }
    }

    return mcborToJson(bytes);

}

export interface IEVObjectCoseCountersignatureResult {
    readonly index:      number;
    readonly algorithm?: string | undefined;
    readonly verified:   boolean;
    readonly reason?:    string | undefined;
}

export interface IEVObjectCoseVerificationResult<T = unknown> {
    readonly verified:                  boolean;
    readonly primaryVerified:           boolean;
    readonly algorithm?:                string  | undefined;
    readonly payload?:                  T       | undefined;
    readonly failureReason?:            string  | undefined;
    readonly countersignatureCount:     number;
    readonly countersignatureVerified?: boolean | undefined;
    readonly countersignatures:         ReadonlyArray<IEVObjectCoseCountersignatureResult>;
}

/**
 * Encodes a CTR-EV object as deterministic Metrological CBOR (Tag 44252) and
 * signs it as a tagged `COSE_Sign1` (CBOR Tag 18) using `@vanaheimr/cose`.
 */
export function signEVObjectCose(
    value:        unknown,
    evKey:        CoseKey,
    options?:     Sign1Options,
    mcborOptions?: IEncodeEVObjectMcborOptions
): Uint8Array {

    const mcborPayload = encodeEVObjectToMcbor(value, mcborOptions);
    const signed       = CoseSign1.sign(mcborPayload, evKey, options);
    return signed.toBytes();

}

/**
 * Attaches an RFC 9338 `CounterSignatureV2` (header label 11, covering the
 * payload, protected header, and EV's signature) to an existing `COSE_Sign1`
 * CTR-EV message.
 */
export function countersignEVObjectCose(
    coseBytes:  Uint8Array,
    stationKey: CoseKey,
    options?:   Sign1Options & { detachedPayload?: Uint8Array | null }
): Uint8Array {

    const parsed        = CoseSign1.parse(coseBytes);
    const countersigned = parsed.addCountersignature(stationKey, options);
    return countersigned.toBytes();

}

/**
 * Verifies a `COSE_Sign1`-wrapped Metrological CBOR CTR-EV object against the
 * EV's `CoseKey` and (optionally) verifies each attached RFC 9338 station
 * countersignature against `stationPublicKey`.
 *
 * - Never throws on untrusted/malformed COSE envelopes, protected headers,
 *   countersignature headers (label 11), or mCBOR payloads; returns a structured result.
 * - Supports both embedded and detached payloads (`options.detachedPayload`),
 *   decoding the actually verified payload bytes through `decodeMcborToEVObject`
 *   with strict Tag 44252 schema-path validation.
 * - Reports primary signature verification and each countersignature separately.
 */
export function verifyEVObjectCose<T = unknown>(
    coseBytes:         Uint8Array,
    evPublicKey:       CoseKey,
    stationPublicKey?: CoseKey,
    options?:          VerifyOptions,
    decodeOptions?:    IDecodeEVObjectMcborOptions
): IEVObjectCoseVerificationResult<T> {

    let parsed: CoseSign1;
    try {
        parsed = CoseSign1.parse(coseBytes);
    } catch (exception) {
        return {
            verified:              false,
            primaryVerified:       false,
            countersignatureCount: 0,
            countersignatures:     [],
            failureReason:         exception instanceof Error ? exception.message : String(exception)
        };
    }

    let algName: string | undefined;
    try {
        algName = parsed.algorithm?.name;
    } catch (exception) {
        return {
            verified:              false,
            primaryVerified:       false,
            countersignatureCount: 0,
            countersignatures:     [],
            failureReason:         `Malformed COSE header algorithm: ${exception instanceof Error ? exception.message : String(exception)}`
        };
    }

    let primaryVerified: boolean;
    let primaryFailureReason: string | undefined = undefined;
    try {
        const verification = parsed.verify(evPublicKey, options);
        primaryVerified = verification.verified;
        if (!verification.verified)
            primaryFailureReason = verification.reason;
    } catch (exception) {
        primaryVerified      = false;
        primaryFailureReason = `COSE primary signature verification error: ${exception instanceof Error ? exception.message : String(exception)}`;
    }

    let rawCountersigs: readonly CoseSignature[];
    try {
        rawCountersigs = parsed.countersignatures;
    } catch (exception) {
        return {
            verified:              false,
            primaryVerified,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            countersignatureCount: 0,
            countersignatures:     [],
            failureReason:         `Malformed COSE countersignature header: ${exception instanceof Error ? exception.message : String(exception)}`
        };
    }

    const countersignatures: Array<IEVObjectCoseCountersignatureResult> = [];
    for (let i = 0; i < rawCountersigs.length; i++) {
        const cs = rawCountersigs[i];
        if (cs === undefined)
            continue;

        let csAlgName: string | undefined;
        try {
            csAlgName = cs.algorithm?.name;
        } catch (exception) {
            countersignatures.push({
                index:    i,
                verified: false,
                reason:   `Malformed countersignature algorithm header: ${exception instanceof Error ? exception.message : String(exception)}`
            });
            continue;
        }

        if (stationPublicKey === undefined) {
            countersignatures.push({
                index:    i,
                ...(csAlgName !== undefined ? { algorithm: csAlgName } : {}),
                verified: false,
                reason:   "No station public key provided"
            });
            continue;
        }

        try {
            const csResult = parsed.verifyCountersignature(cs, stationPublicKey, options);
            countersignatures.push({
                index:    i,
                ...(csAlgName !== undefined ? { algorithm: csAlgName } : {}),
                verified: csResult.verified,
                ...(!csResult.verified ? { reason: csResult.reason } : {})
            });
        } catch (exception) {
            countersignatures.push({
                index:    i,
                ...(csAlgName !== undefined ? { algorithm: csAlgName } : {}),
                verified: false,
                reason:   `Countersignature verification error: ${exception instanceof Error ? exception.message : String(exception)}`
            });
        }
    }

    const countersignatureVerified: boolean | undefined =
        stationPublicKey !== undefined && rawCountersigs.length > 0
            ? countersignatures.some(entry => entry.verified)
            : undefined;

    if (!primaryVerified) {
        return {
            verified:              false,
            primaryVerified:       false,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            failureReason:         primaryFailureReason ?? "Primary COSE signature verification failed",
            countersignatureCount: rawCountersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {}),
            countersignatures
        };
    }

    const effectivePayload = parsed.payload ?? options?.detachedPayload ?? null;
    if (effectivePayload === null) {
        return {
            verified:              false,
            primaryVerified:       true,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            failureReason:         "COSE message has a detached payload, but no detachedPayload was provided for decoding",
            countersignatureCount: rawCountersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {}),
            countersignatures
        };
    }

    try {
        const decoded = decodeMcborToEVObject(effectivePayload, decodeOptions) as T;
        return {
            verified:              true,
            primaryVerified:       true,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            payload:               decoded,
            countersignatureCount: rawCountersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {}),
            countersignatures
        };
    } catch (exception) {
        return {
            verified:              false,
            primaryVerified:       true,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            failureReason:         exception instanceof Error ? exception.message : String(exception),
            countersignatureCount: rawCountersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {}),
            countersignatures
        };
    }

}
