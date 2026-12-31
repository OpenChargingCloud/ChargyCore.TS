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

// The calibrated ranges, uncertainties and resistances that a certificate states.

import type {
    DigitalCalibrationCertificate} from "@vanaheimr/dcc";
import {
    type AnyDSIQuantity,
    type DCCData,
    type DCCInfluenceCondition,
    type DCCItem,
    type DCCItemList,
    DCCList,
    type DCCMeasurementResult,
    DCCQuantity,
    type DCCRelativeUncertainty,
    type DCCResult,
    type DCCText,
    type DCCUncertainty,
    DSIReal,
    absDecimal,
    isDSINegativeZero
} from "@vanaheimr/dcc";
import { type DecimalNumber, exponentOf, mantissaOf, Units } from "@vanaheimr/metrological-cbor";
import { Decimal } from "decimal.js";
import type {
    DCCOperatingQuantityKind,
    IDCCCableResistanceProfile,
    IDCCConnectorResistanceCheck,
    IDCCDirectionalUncertainty,
    IDCCObservedTelemetry,
    IDCCRangeInterval
} from "./DCCTypes";
import { joulesToKWh, wattHoursToJoules } from "./EnergyQuantities";
import { formatKWhAsMetrologicalText, parseMetrologicalMeasurement } from "./EVMetrologicalCBOR";

export const Calc: typeof Decimal = Decimal.clone({ precision: 50, rounding: Decimal.ROUND_HALF_EVEN });
export const KELVIN_OFFSET: Decimal = new Calc("273.15");
export const HUNDRED: Decimal = new Calc(100);

function decimalFromNumber(dn: DecimalNumber): Decimal {
    return new Calc(`${mantissaOf(dn).toString()}e${exponentOf(dn)}`);
}

// Use the DCC adapter's own value type. Its mCBOR minor may differ from
// the core codec. Only the decimal fields and unit identifiers cross here.
type MetrologicalValue = NonNullable<ReturnType<DSIReal["tryToMetrologicalValue"]>>;

function mvBaseMagnitude(mv: MetrologicalValue): Decimal {
    return new Calc(`${mantissaOf(mv.value).toString()}e${exponentOf(mv.value) + mv.prefix}`);
}

export function mvUncertaintyBase(mv: Pick<MetrologicalValue, "uncertainty" | "prefix">): { expanded: Decimal; standard: Decimal; k: Decimal } | null {
    const u = mv.uncertainty;
    if (u === undefined) return null;
    const expanded = new Calc(`${mantissaOf(u.magnitude).toString()}e${exponentOf(u.magnitude) + mv.prefix}`);
    if (expanded.isNegative()) return null;
    const k = u.coverageFactor !== undefined ? decimalFromNumber(u.coverageFactor) : new Calc(1);
    if (k.lte(0)) return null;
    return { expanded, standard: expanded.div(k), k };
}

export function cleanDecimalString(value: Decimal, maxFractionDigits = 9): string {
    const rounded = value.toDecimalPlaces(maxFractionDigits, Decimal.ROUND_HALF_EVEN);
    return rounded.toFixed();
}


export function flattenItems(list: DCCItemList): DCCItem[] {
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

export function textValues(text: DCCText | undefined): string[] {
    if (text === undefined) return [];
    return text.contents.map(c => c.value.trim()).filter(v => v.length > 0);
}

export function parseUtcDate(xsdDate: string): { year: number; month: number; day: number } | null {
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

export function formatUtcDate(year: number, month: number, day: number): string {
    return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

export function addIsoDatePeriod(baseDate: string, isoPeriod: string): { dateText: string; endOfDayMs: number } | null {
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

// A laboratory may state a reading as "-0.00". CBOR tag 44252 has no negative
// zero, so @vanaheimr/dcc converts neither such a reading nor the list it is in.
// Without them the certificate would seem to state a smaller uncertainty, no bias
// or a narrower range. Here only the amount counts, not the sign of a zero.
function realToMetrologicalValue(real: DSIReal): MetrologicalValue | undefined {
    const reading = isDSINegativeZero(real.value) ? real.with({ value: absDecimal(real.value) }) : real;
    return reading.tryToMetrologicalValue({ allowStandardUncertaintyFallback: true });
}

function isConverted(value: MetrologicalValue | undefined): value is MetrologicalValue {
    return value !== undefined;
}

function dsiQuantityToMetrologicalValues(dsi: AnyDSIQuantity | undefined): MetrologicalValue[] {
    if (dsi === undefined) return [];
    if (dsi.kind === "realInterval") {
        return [dsi.lowerBound, dsi.upperBound]
            .map(value => realToMetrologicalValue(new DSIReal({ value, unit: dsi.unit })))
            .filter(isConverted);
    }
    if (dsi.kind === "realListXMLList" || dsi.kind === "realList") {
        // All or none, as the positions pair the reference with the measured values.
        const values = (dsi.kind === "realList" ? dsi.items : dsi.expandToReals()).map(realToMetrologicalValue);
        return values.every(isConverted) ? values : [];
    }
    if (dsi.kind === "list") {
        return dsi.children.flatMap(item => dsiQuantityToMetrologicalValues(item));
    }
    if (dsi.kind === "hybrid") {
        // The same quantity in several units: the first that can be converted.
        for (const representation of dsi.representations) {
            const value = representation instanceof DSIReal ? realToMetrologicalValue(representation) : undefined;
            if (value !== undefined) return [value];
        }
        return [];
    }
    if (dsi.kind === "real") {
        return [realToMetrologicalValue(dsi)].filter(isConverted);
    }
    if (dsi.kind === "constant") {
        return [dsi.tryToMetrologicalValue()].filter(isConverted);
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

export function extractMetrologicalProfile(cert: DigitalCalibrationCertificate): ExtractedMetrologicalProfile {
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

export function parseRelativeUncertaintyTextToStdPercent(text: string): Decimal | null {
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

export function evaluateConnectorDegradation(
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
