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

import { Decimal } from 'decimal.js';
import type { EnergyValidationRule, TotalEnergyPlausibility } from './interfaces/chargyInterfaces';
import type { IEMHMeasurementValue } from './EMHCrypt01';
import { MAX_DECIMAL_EXPONENT, MAX_MANTISSA_DIGITS } from '@vanaheimr/metrological-cbor';
import type { IChargingSession, IMeasurement, IMeasurementValue } from './interfaces/IChargeTransparencyRecord';
import { asJSONObject, obisEnergyDirection, type JSONObject } from './interfaces/chargyLib';

// Operands are bounded by the mCBOR decimal limits. Include the full exponent
// span, both mantissas and room for unit conversions and a second subtraction.
const Exact = Decimal.clone({ precision: 4 * MAX_DECIMAL_EXPONENT + 2 * MAX_MANTISSA_DIGITS + 64 });
const Display = Decimal.clone({ precision: 34, rounding: Decimal.ROUND_HALF_EVEN });

export function subtractQuantities(last: Decimal, first: Decimal): Decimal {
    return new Exact(last).minus(first);
}

export function wattHoursToJoules(wh: Decimal): Decimal {
    return new Exact(wh).times(3600);
}

export function joulesToKWh(joules: Decimal): Decimal {
    // Removing powers of ten leaves 9 as the only possible recurring divisor.
    const digits = joules.toExponential().replace(/e.*$/, "").replace(".", "");
    if (BigInt(digits) % 9n !== 0n)
        return new Decimal(new Display(joules).div(3600000));
    return new Decimal(new Exact(joules).div(3600000));
}

const joulesPerUnit = {
    Wh: "3600", kWh: "3600000", MWh: "3600000000", mWh: "3.6",
    J: "1", kJ: "1000", MJ: "1000000", mJ: "0.001"
} as const;
export type EnergyUnit = keyof typeof joulesPerUnit;
export type EnergyIssue = "ENERGY_UNIT_MISSING" | "ENERGY_UNIT_UNKNOWN" | "ENERGY_UNIT_CONFLICT" |
    "ENERGY_UNIT_AMBIGUOUS" | "ENERGY_INVALID_SCALE" | "ENERGY_INVALID_VALUE" |
    "ENERGY_OUT_OF_RANGE" | "ENERGY_INSUFFICIENT_READINGS" | "ENERGY_RULE_UNAVAILABLE";
type Failure = { issue: EnergyIssue; joules: null };
export type EnergyResult = Failure | { joules: Decimal; issue?: never };

function failure(issue: EnergyIssue): Failure {
    return { issue, joules: null };
}

/** DLMS codes identify the base quantity. A displayed prefix can differ
 * from the wire unit (EDL40 reports scaled kWh alongside DLMS code 30). */
export function resolveEnergyUnit(unit: unknown, encoded?: unknown): { symbol: EnergyUnit } | Failure {
    const base = encoded === 30 ? "Wh" : encoded === 22 || encoded === 25 ? "J" : undefined;
    if (encoded !== undefined && !base) return failure("ENERGY_UNIT_UNKNOWN");
    if (unit !== undefined && typeof unit !== "string") return failure("ENERGY_UNIT_UNKNOWN");
    const text = unit?.trim();
    if (text === undefined || text === "") return base ? { symbol: base } : failure("ENERGY_UNIT_MISSING");
    let symbol: EnergyUnit;
    switch (text.toLowerCase()) {
        case "wh": case "watt_hour": symbol = "Wh"; break;
        case "kwh": case "kilowatt_hour": symbol = "kWh"; break;
        case "j": case "joule": symbol = "J"; break;
        case "kj": case "kilojoule": symbol = "kJ"; break;
        case "megawatt_hour": symbol = "MWh"; break;
        case "milliwatt_hour": symbol = "mWh"; break;
        case "megajoule": symbol = "MJ"; break;
        case "millijoule": symbol = "mJ"; break;
        case "mwh": case "mj":
            if (text !== "MWh" && text !== "mWh" && text !== "MJ" && text !== "mJ")
                return failure("ENERGY_UNIT_AMBIGUOUS");
            symbol = text;
            break;
        default: return failure("ENERGY_UNIT_UNKNOWN");
    }
    if (base && !symbol.endsWith(base)) return failure("ENERGY_UNIT_CONFLICT");
    return { symbol };
}

function normalizedEnergy(value: Decimal.Value, unit: unknown, scale: unknown, encoded?: unknown): EnergyResult {
    const resolved = resolveEnergyUnit(unit, encoded);
    if ("issue" in resolved) return resolved;
    if (typeof scale !== "number" || !Number.isSafeInteger(scale) || Math.abs(scale) > MAX_DECIMAL_EXPONENT)
        return failure("ENERGY_INVALID_SCALE");
    try {
        if (typeof value === "number" && Math.abs(value) > Number.MAX_SAFE_INTEGER)
            return failure("ENERGY_INVALID_VALUE");
        const raw = new Exact(value);
        if (!raw.isFinite()) return failure("ENERGY_INVALID_VALUE");
        if (Math.abs(raw.e) > MAX_DECIMAL_EXPONENT || raw.sd() > MAX_MANTISSA_DIGITS)
            return failure("ENERGY_OUT_OF_RANGE");
        return boundedEnergy(raw.times(new Exact(`1e${scale}`)).times(joulesPerUnit[resolved.symbol]));
    } catch {
        return failure("ENERGY_INVALID_VALUE");
    }
}

// Reports use fixed-point joules. Bound the actual encoded mantissa and
// decimal exponent after conversion and subtraction, before CBOR export.
function boundedEnergy(joules: Decimal): EnergyResult {
    const digits = Math.max(joules.sd(), joules.e + 1);
    return digits > MAX_MANTISSA_DIGITS || joules.dp() > MAX_DECIMAL_EXPONENT
        ? failure("ENERGY_OUT_OF_RANGE") : { joules };
}

export function stationEnergyJoules(value: Decimal.Value, unit: string | undefined, scale: number, encoded?: number): Decimal | null {
    return normalizedEnergy(value, unit, scale, encoded).joules;
}

export function importedEnergyPhenomenon(measurement: IMeasurement): JSONObject | undefined {
    return measurement.phenomena?.map(item => asJSONObject(item))
        .find(item => item?.["value"] === "value" || item?.["name"] === "Real Energy Imported");
}

/** Both plausibility and EV reconciliation use the same station register.
 * Explicit OBIS direction takes precedence over legacy CTR names and BSM fields.
 */
export function stationEnergyDirection(measurement: IMeasurement): "charge" | "discharge" | undefined {
    const direction = obisEnergyDirection(measurement.obis);
    if (direction !== undefined) return direction;
    switch (measurement.name) {
        case "ENERGY_TOTAL":
        case "ENERGY_CHARGED":
            return "charge";
        case "ENERGY_DISCHARGED":
        case "BPT_ENERGY_DISCHARGED":
            return "discharge";
        default:
            return importedEnergyPhenomenon(measurement) === undefined ? undefined : "charge";
    }
}

/** A per-reading chargeIT descriptor is never an alternative source for the
 * signed DLMS code and scale: it must equal the displayed measurement. */
export function emhUnitMatchesMeasurement(sample: IMeasurementValue, measurement: IMeasurement): boolean {
    const emhUnit = (sample as IEMHMeasurementValue).emhUnit;
    return emhUnit === undefined ||
           (emhUnit.unitEncoded === measurement.unitEncoded && emhUnit.scale === measurement.scale);
}

export function stationReadingEnergy(session: IChargingSession, measurement: IMeasurement, sample: IMeasurementValue): EnergyResult {
    if (measurement.alreadyScaled !== undefined && typeof measurement.alreadyScaled !== "boolean")
        return failure("ENERGY_INVALID_SCALE");
    if (session["@context"] === "https://open.charging.cloud/contexts/SessionSignatureFormats/EMHCrypt01+json") {
        if (measurement.alreadyScaled === true)
            return failure("ENERGY_INVALID_SCALE");
        if (!emhUnitMatchesMeasurement(sample, measurement))
            return failure("ENERGY_UNIT_CONFLICT");
        // Keep the reading's unit text for conflict diagnostics. Code and
        // scale are those signed by EMHCrypt01.
        const emhUnit = (sample as IEMHMeasurementValue).emhUnit;
        const descriptor = { unit: emhUnit?.unit ?? measurement.unit,
                             unitEncoded: measurement.unitEncoded, scale: measurement.scale };
        const resolved = resolveEnergyUnit(descriptor.unit, descriptor.unitEncoded);
        if ("issue" in resolved) return resolved;
        // The signed DLMS scale already applies to the base unit. A textual
        // prefix must never multiply the signed raw register a second time.
        if (descriptor.unitEncoded !== undefined && resolved.symbol !== "Wh" && resolved.symbol !== "J")
            return failure("ENERGY_UNIT_CONFLICT");
        return normalizedEnergy(sample.value, descriptor.unit, descriptor.scale, descriptor.unitEncoded);
    }
    const phenomenon = importedEnergyPhenomenon(measurement);
    const unit = phenomenon?.["unit"] ?? measurement.unit;
    const encoded = phenomenon?.["unitEncoded"] ?? measurement.unitEncoded;
    const legacy = session["@context"] === "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json" ||
                   session["@context"] === "https://open.charging.cloud/contexts/SessionSignatureFormats/PCDF+json";
    const scale = (measurement.alreadyScaled ?? legacy) ? 0
        : phenomenon ? (sample as IMeasurementValue & { RCR_SF?: number }).RCR_SF ?? phenomenon["scale"] ?? 0
                     : measurement.scale;
    return normalizedEnergy(sample.value, unit, scale, encoded);
}

export function stationReadingJoules(session: IChargingSession, measurement: IMeasurement, sample: IMeasurementValue): Decimal | null {
    return stationReadingEnergy(session, measurement, sample).joules;
}

export function stationDeltaEnergy(session: IChargingSession, measurement: IMeasurement): EnergyResult {
    const first = measurement.values[0];
    const last = measurement.values.at(-1);
    if (!first || !last || measurement.values.length < 2)
        return failure("ENERGY_INSUFFICIENT_READINGS");
    const start = stationReadingEnergy(session, measurement, first);
    if (start.joules === null) return start;
    for (let i = 1; i < measurement.values.length - 1; i++) {
        const sample = measurement.values[i];
        if (!sample) return failure("ENERGY_INVALID_VALUE");
        const intermediate = stationReadingEnergy(session, measurement, sample);
        if (intermediate.joules === null) return intermediate;
    }
    const end = stationReadingEnergy(session, measurement, last);
    if (end.joules === null) return end;
    return boundedEnergy(subtractQuantities(end.joules, start.joules));
}

export function stationDeltaJoules(session: IChargingSession, measurement: IMeasurement): Decimal | null {
    return stationDeltaEnergy(session, measurement).joules;
}

/** Shared by the actual station assessment and its deterministic decision log. */
export function assessImportLimit(delta: Decimal, rule?: EnergyValidationRule): {
    result: TotalEnergyPlausibility;
    reason: "ENERGY_NEGATIVE_IMPORT" | "ENERGY_RULE_UNAVAILABLE" | "ENERGY_RULE_MATCHED" | "ENERGY_RULE_NOT_MATCHED";
    threshold: Decimal | null;
} {
    if (delta.lt(0)) return { result: "implausible", reason: "ENERGY_NEGATIVE_IMPORT", threshold: null };
    const threshold = rule ? stationEnergyJoules(rule[1], rule[2], 0) : null;
    if (threshold === null) return { result: "not-evaluated", reason: "ENERGY_RULE_UNAVAILABLE", threshold };
    let matched: boolean;
    switch (rule?.[0]) {
        case ">":  matched = delta.gt(threshold); break;
        case ">=": matched = delta.gte(threshold); break;
        case "<":  matched = delta.lt(threshold); break;
        case "<=": matched = delta.lte(threshold); break;
        case "=":
        case "==": matched = delta.eq(threshold); break;
        default: return { result: "not-evaluated", reason: "ENERGY_RULE_UNAVAILABLE", threshold };
    }
    return matched ? { result: "implausible", reason: "ENERGY_RULE_MATCHED", threshold }
                   : { result: "plausible", reason: "ENERGY_RULE_NOT_MATCHED", threshold };
}
