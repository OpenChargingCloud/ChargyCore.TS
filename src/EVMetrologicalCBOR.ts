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
import { Decimal } from 'decimal.js';
import {
    exponentOf,
    jsonToMcbor,
    mantissaOf,
    mcborToJson,
    parseMetrologicalValue,
    Units,
    type FromJsonOptions,
    type JsonValue,
    type MetrologicalValue
} from '@vanaheimr/metrological-cbor';
import {
    CoseSign1,
    type CoseKey,
    type Sign1Options,
    type VerifyOptions
} from '@vanaheimr/cose';
import type * as chargyInterfaces from './interfaces/chargyInterfaces';


/**
 * Schema-selected CTR-EV JSON property names whose string values carry
 * Metrological Text (CBOR tag 44252) and MUST be converted to/from tagged
 * metrological values during JSON <-> mCBOR conversion.
 *
 * Restricting conversion to schema-selected keys prevents free-text fields
 * (such as localized descriptions or identifiers) from ever being mistaken
 * for physical readings.
 */
export const CTR_EV_METROLOGICAL_FIELDS: ReadonlySet<string> = new Set([
    "offset",
    "computedOffset",
    "initialOffset",
    "finalOffset",
    "observedDrift",
    "stationToMeterOffset",
    "offsetDelta",
    "uptimeDiscrepancy",
    "roundTripDelay",
    "computedRoundTripDelay",
    "measurementUncertainty",
    "estimatedUncertainty",
    "tolerance",
    "peerTimestampResolution",
    "maxTimeDeviation",
    "observedDeviation",
    "stationObservedDeviation",
    "evObservedDeviation",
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

const nonMetrologicalValueAncestors: ReadonlySet<string | number> = new Set([
    "signatures",
    "stationCountersignatures",
    "publicKeys"
]);

const ctrEvMcborOptions: FromJsonOptions = {
    readings: (text: string, path: readonly (string | number)[]): boolean => {
        const lastKey = path[path.length - 1];
        if (typeof lastKey !== "string" || !CTR_EV_METROLOGICAL_FIELDS.has(lastKey))
            return false;
        if (lastKey === "value" && path.some(segment => nonMetrologicalValueAncestors.has(segment)))
            return false;
        try {
            parseMetrologicalValue(text);
            return true;
        } catch {
            return false;
        }
    }
};

/**
 * Encodes a CTR-EV JSON object (e.g. EV measurement value, clock-offset sample,
 * EV confirmation, scheduled reading request, or full CTR) into deterministic
 * Metrological CBOR (CBOR Tag 44252 for all schema-selected quantity fields).
 */
export function encodeEVObjectToMcbor(value: unknown): Uint8Array {
    return jsonToMcbor(value as JsonValue, ctrEvMcborOptions);
}

/**
 * Decodes a Metrological CBOR payload (CBOR Tag 44252) back into its lossless
 * JSON representation with canonical Metrological Text strings.
 */
export function decodeMcborToEVObject(bytes: Uint8Array): unknown {
    return mcborToJson(bytes);
}

export interface IEVObjectCoseVerificationResult<T = unknown> {
    readonly verified:                 boolean;
    readonly algorithm?:               string  | undefined;
    readonly payload?:                 T       | undefined;
    readonly failureReason?:           string  | undefined;
    readonly countersignatureCount:    number;
    readonly countersignatureVerified?: boolean | undefined;
}

/**
 * Encodes a CTR-EV object as deterministic Metrological CBOR (Tag 44252) and
 * signs it as a tagged `COSE_Sign1` (CBOR Tag 18) using `@vanaheimr/cose`.
 */
export function signEVObjectCose(
    value:    unknown,
    evKey:    CoseKey,
    options?: Sign1Options
): Uint8Array {

    const mcborPayload = encodeEVObjectToMcbor(value);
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
    options?:   Sign1Options
): Uint8Array {

    const parsed        = CoseSign1.parse(coseBytes);
    const countersigned = parsed.addCountersignature(stationKey, options);
    return countersigned.toBytes();

}

/**
 * Verifies a `COSE_Sign1`-wrapped Metrological CBOR CTR-EV object against the
 * EV's `CoseKey` and (optionally) verifies any attached RFC 9338 station
 * countersignatures against `stationPublicKey`.
 *
 * Never throws on untrusted/malformed input; returns a structured result.
 */
export function verifyEVObjectCose<T = unknown>(
    coseBytes:         Uint8Array,
    evPublicKey:       CoseKey,
    stationPublicKey?: CoseKey,
    options?:          VerifyOptions
): IEVObjectCoseVerificationResult<T> {

    let parsed: CoseSign1;
    try {
        parsed = CoseSign1.parse(coseBytes);
    } catch (exception) {
        return {
            verified:              false,
            countersignatureCount: 0,
            failureReason:         exception instanceof Error ? exception.message : String(exception)
        };
    }

    const verification = parsed.verify(evPublicKey, options);
    const algName      = parsed.algorithm?.name;
    const countersigs  = parsed.countersignatures;

    let countersignatureVerified: boolean | undefined = undefined;
    if (stationPublicKey !== undefined && countersigs.length > 0) {
        countersignatureVerified = countersigs.some(cs => parsed.verifyCountersignature(cs, stationPublicKey, options).verified);
    }

    if (!verification.verified) {
        return {
            verified:              false,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            failureReason:         verification.reason,
            countersignatureCount: countersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {})
        };
    }

    if (parsed.payload === null) {
        return {
            verified:              true,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            countersignatureCount: countersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {})
        };
    }

    try {
        const decoded = decodeMcborToEVObject(parsed.payload) as T;
        return {
            verified:              true,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            payload:               decoded,
            countersignatureCount: countersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {})
        };
    } catch (exception) {
        return {
            verified:              false,
            ...(algName !== undefined ? { algorithm: algName } : {}),
            failureReason:         exception instanceof Error ? exception.message : String(exception),
            countersignatureCount: countersigs.length,
            ...(countersignatureVerified !== undefined ? { countersignatureVerified } : {})
        };
    }

}
