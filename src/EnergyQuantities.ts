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

export function stationEnergyJoules(value: Decimal.Value, unit: string | undefined, scale: number, encoded?: number): Decimal | null {
    if (!Number.isSafeInteger(scale) || Math.abs(scale) > MAX_DECIMAL_EXPONENT)
        return null;
    const symbol = unit?.trim();
    let factor: number;
    switch (symbol?.toLowerCase()) {
        case "wh":  factor = 3600; break;
        case "kwh": factor = 3600000; break;
        case "mwh":
            if (symbol === "mWh") factor = 3.6;
            else if (symbol === "MWh") factor = 3600000000;
            else return null;
            break;
        case "j":   factor = 1; break;
        case "kj":  factor = 1000; break;
        case "mj":
            if (symbol === "mJ") factor = 0.001;
            else if (symbol === "MJ") factor = 1000000;
            else return null;
            break;
        case undefined:
        case "":
            if (encoded !== 30) return null;
            factor = 3600;
            break;
        default: return null;
    }
    try {
        const raw = new Exact(value);
        if (!raw.isFinite() || Math.abs(raw.e) > MAX_DECIMAL_EXPONENT || raw.sd() > MAX_MANTISSA_DIGITS)
            return null;
        return raw.times(new Exact(`1e${scale}`)).times(factor);
    } catch {
        return null;
    }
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

export function stationReadingJoules(session: IChargingSession, measurement: IMeasurement, sample: IMeasurementValue): Decimal | null {
    const phenomenon = importedEnergyPhenomenon(measurement);
    const unit = phenomenon?.["unit"] ?? measurement.unit;
    const encoded = phenomenon?.["unitEncoded"] ?? measurement.unitEncoded;
    const legacy = session["@context"] === "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json" ||
                   session["@context"] === "https://open.charging.cloud/contexts/SessionSignatureFormats/PCDF+json";
    const scale = (measurement.alreadyScaled ?? legacy) ? 0
        : phenomenon ? (sample as IMeasurementValue & { RCR_SF?: number }).RCR_SF ?? phenomenon["scale"] ?? 0
                     : measurement.scale;
    if (typeof scale !== "number" || (unit !== undefined && typeof unit !== "string"))
        return null;
    return stationEnergyJoules(sample.value, unit, scale, typeof encoded === "number" ? encoded : undefined);
}

export function stationDeltaJoules(session: IChargingSession, measurement: IMeasurement): Decimal | null {
    const first = measurement.values[0];
    const last = measurement.values.at(-1);
    if (!first || !last || measurement.values.length < 2)
        return null;
    const start = stationReadingJoules(session, measurement, first);
    const end = stationReadingJoules(session, measurement, last);
    return start === null || end === null ? null : subtractQuantities(end, start);
}
