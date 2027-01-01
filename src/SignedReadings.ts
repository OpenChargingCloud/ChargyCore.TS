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

// A valid signature covers bytes, not the fields of the record that are shown.
// A record read as CTR JSON can state both and let them differ: a unit text
// beside the signed unit code, or a number that only fits its signed field
// after the upper bits are cut off. The verifiers of the formats that rebuild
// their signed bytes from the record use these checks once the signature holds.

import { resolveEnergyUnit } from "./EnergyQuantities";
import * as chargyLib from "./interfaces/chargyLib";
import type { IMeasurement } from "./interfaces/IChargeTransparencyRecord";

/** Whether an unsigned field of this width holds the value unchanged. */
export function fitsUnsigned(value: unknown, bits: 8 | 16 | 32): boolean {
    const number = typeof value === "string" && /^\d+$/u.test(value) ? Number(value) : value;
    return typeof number === "number" && Number.isInteger(number) && number >= 0 && number < 2 ** bits;
}

/** Whether a two's complement field of this width holds the value unchanged. */
export function fitsSigned(value: unknown, bits: 8 | 32): boolean {
    return typeof value === "number" && Number.isInteger(value) &&
           value >= -(2 ** (bits - 1)) && value < 2 ** (bits - 1);
}

/** Whether the text is the complete hexadecimal form of a field of this width. */
export function fitsHex(value: unknown, bytes: number): boolean {
    return typeof value === "string" && value.length === 2 * bytes && /^[0-9a-f]+$/iu.test(value);
}

/** Whether the text ends within its field instead of running into the next one. */
export function fitsText(value: unknown, bytes: number): boolean {
    return typeof value === "string" && new TextEncoder().encode(value).length <= bytes;
}

/** Whether a 32 bit field holds the time unchanged. Some meters sign their
 * local time, so a clock that was never set can lie a day before 1970. */
export function fitsTime32(timestamp: unknown): boolean {
    if (typeof timestamp !== "string") return false;
    const seconds = chargyLib.parseUTC(timestamp).getTime() / 1000;
    return seconds >= -86400 && seconds < 2 ** 32 + 86400;
}

/** Whether OBIS2Hex encodes the complete text, without an ignored remainder. */
export function isWholeOBIS(obis: unknown): boolean {
    if (typeof obis !== "string") return false;
    const match = chargyLib.OBIS_RegExpr.exec(obis);
    return match?.[0] === obis &&
           [2, 4, 6, 7, 9, 11].every(group => Number(match[group] ?? "0") <= 255);
}

/** Whether the unit shown is the one of the signed DLMS unit code. The scale is
 * signed for the base unit, so a prefix like kWh would multiply it once more.
 * Codes 0 and 255 state no unit. */
export function isUnitOfCode(unit: unknown, unitEncoded: unknown): boolean {
    // The signed byte is the same for a code given as text.
    const code = Number(unitEncoded);
    if (unit === undefined || unit === null || code === 0 || code === 255) return true;
    if (typeof unit !== "string") return false;
    const text = unit.trim();
    if (text === "") return true;
    if (code === 27) return /^w(?:att)?$/iu.test(text);
    const energy = resolveEnergyUnit(text);
    const symbol = "symbol" in energy ? energy.symbol : undefined;
    return code === 30 ? symbol === "Wh"
         : code === 22 || code === 25 ? symbol === "J"
         : symbol === undefined;
}

/** Whether the measurement lists phenomena. The applications show the first one
 * instead of the measurement. Only the BSM import creates them. */
export function statesPhenomena(measurement: IMeasurement): boolean {
    const phenomena: unknown = measurement.phenomena ?? [];
    return !Array.isArray(phenomena) || phenomena.length > 0;
}

/** Whether a field replaces the signed unit and scale: `alreadyScaled` drops the scale. */
export function replacesSignedUnit(measurement: IMeasurement): boolean {
    const alreadyScaled: unknown = measurement.alreadyScaled ?? false;
    return statesPhenomena(measurement) || alreadyScaled !== false;
}

/** Whether unit and scale shown are those of the signed unit code and scale. */
export function showsSignedUnit(measurement: IMeasurement): boolean {
    const code = measurement.unitEncoded ?? 0;
    return fitsUnsigned(code, 8) && fitsSigned(measurement.scale, 8) &&
           isUnitOfCode(measurement.unit, code) && !replacesSignedUnit(measurement);
}

/** Whether a session names no other meter than the one of its signed readings. */
export function isSignedMeter(measurement: IMeasurement | undefined, signedId: string): boolean {
    const same = (id: unknown): boolean =>
        (id ?? null) === null || typeof id === "string" && chargyLib.cleanHex(id).toLowerCase() === chargyLib.cleanHex(signedId).toLowerCase();
    return measurement !== undefined && same(measurement.energyMeterId) && same(measurement.chargingSession?.meterId);
}
