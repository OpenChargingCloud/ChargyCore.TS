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

import { Decimal } from "decimal.js";
import { parseMetrologicalMeasurement } from "./EVMetrologicalCBOR";
import { subtractQuantities } from "./EnergyQuantities";

export interface IEnergyBalanceTerm {
    readonly id: string;
    readonly sign: "+" | "-";
    readonly energy: string;
    /** Absolute energy or percentage of the absolute reading. Missing never implies zero. */
    readonly uncertainty: string | null;
    readonly coverageFactor?: string;
    /** Original metrological text, retaining any distribution and coverage probability. */
    readonly source?: string | null;
}

export interface IEnergyBalancePolicy {
    readonly tolerance: string;
    readonly coverageFactor: string;
    readonly unlistedCorrelations: "unknown" | "independent";
    readonly correlations?: readonly { a: string; b: string; rho: string }[];
    /** Independent uniform rounding errors. Explicitly record whether already accounted for. */
    readonly quantization?: readonly { id: string; step: string; included: boolean }[];
    /** Standard energy uncertainty due to the alignment of the whole interval. */
    readonly alignmentUncertainty?: string | null;
}

export function normalizeBalancePolicy(policy: IEnergyBalancePolicy): Required<IEnergyBalancePolicy> {
    return {
        tolerance: policy.tolerance, coverageFactor: policy.coverageFactor,
        unlistedCorrelations: policy.unlistedCorrelations,
        correlations: policy.correlations ?? [], quantization: policy.quantization ?? [],
        alignmentUncertainty: policy.alignmentUncertainty ?? null
    };
}

export interface IEnergyBudget {
    readonly terms: readonly (Required<IEnergyBalanceTerm> & { standardUncertainty: string | null })[];
    readonly residual: string | null;
    readonly varianceJoulesSquared: string | null;
    readonly combinedStandardUncertainty: string | null;
    readonly expandedUncertainty: string | null;
    readonly decision: "conforming" | "nonConforming" | "indeterminate" | "notEvaluated";
    readonly reason: string;
}

export interface IMetrologicalBalance {
    readonly interval: { begin: string; end: string } | null;
    readonly stationMeterId: string | null;
    readonly vehicleMeterId: string | null;
    readonly auxiliaryMeterId: string | null;
    readonly calibration: {
        declared: boolean | null; dccHash: string | null; dccUrl: string | null; verification: "notEvaluated";
    };
    readonly budget: IEnergyBudget;
}

// Decimal input is exact. Keep divisions by k and 12 rational through the
// guard-band comparison. Square roots and display rounding never feed a decision.
const Display = Decimal.clone({ precision: 50, rounding: Decimal.ROUND_HALF_EVEN });
function display(joules: Decimal): string {
    return joules.toSignificantDigits(34, Decimal.ROUND_HALF_EVEN).toFixed() + " J";
}

class Fraction {
    readonly n: bigint;
    readonly d: bigint;

    constructor(n: bigint, d = 1n) {
        if (d <= 0n) throw new RangeError("Non-positive denominator");
        let a = n < 0n ? -n : n, b = d;
        while (b !== 0n) [a, b] = [b, a % b];
        this.n = n / a;
        this.d = d / a;
    }

    static from(value: Decimal): Fraction {
        const digits = value.toFixed();
        return new Fraction(BigInt(digits.replace(".", "")), 10n ** BigInt(value.decimalPlaces()));
    }

    add(b: Fraction): Fraction { return new Fraction(this.n * b.d + this.d * b.n, this.d * b.d); }
    times(b: Fraction): Fraction { return new Fraction(this.n * b.n, this.d * b.d); }
    square(): Fraction { return this.times(this); }
    negate(): Fraction { return new Fraction(-this.n, this.d); }
    inverse(): Fraction { return new Fraction(this.d, this.n); }
    decimal(): Decimal { return new Display(this.n.toString()).div(this.d.toString()); }
    toString(): string { return this.n.toString() + (this.d === 1n ? "" : "/" + this.d.toString()); }
}

const zero = new Fraction(0n);
const one = new Fraction(1n);
function scalar(text: string): Fraction | null {
    if (typeof text !== "string" || !/^-?\d{1,64}(?:\.\d{1,64})?$/.test(text)) return null;
    return Fraction.from(new Decimal(text));
}

function energy(text: string): Decimal | null {
    const parsed = parseMetrologicalMeasurement(text);
    return parsed?.metrologicalValue.uncertainty ? null : parsed?.energyJoules ?? null;
}

function standard(term: IEnergyBalanceTerm, value: Decimal): Fraction | null {
    const k = scalar(term.coverageFactor ?? "1");
    if (!k || k.n <= 0n || typeof term.uncertainty !== "string") return null;
    if (term.uncertainty.endsWith(" %")) {
        const relative = scalar(term.uncertainty.slice(0, -2));
        return relative && relative.n >= 0n
            ? Fraction.from(value.abs()).times(relative).times(new Fraction(1n, 100n)).times(k.inverse()) : null;
    }
    const absolute = energy(term.uncertainty);
    return absolute && !absolute.isNegative() ? Fraction.from(absolute).times(k.inverse()) : null;
}

// Exact symmetric elimination also accepts singular PSD matrices, e.g. a
// common offset shared by both endpoints. A zero pivot requires a zero row.
function positiveSemidefinite(matrix: Fraction[][]): boolean {
    const work = matrix.map(row => [...row]);
    for (const [i, row] of work.entries()) {
        const pivot = row[i];
        if (!pivot || pivot.n < 0n) return false;
        if (pivot.n === 0n) {
            if (row.slice(i + 1).some(x => x.n !== 0n)) return false;
            continue;
        }
        for (const [j, lower] of work.entries()) {
            if (j <= i) continue;
            const ratio = (lower[i] ?? zero).times(pivot.inverse()).negate();
            for (const [k, x] of row.entries()) {
                if (k > i) lower[k] = (lower[k] ?? zero).add(x.times(ratio));
            }
        }
    }
    return true;
}

/** Linear propagation for a signed energy sum. The caller supplies the tolerance independently. */
export function calculateEnergyBalance(input: readonly IEnergyBalanceTerm[], policy: IEnergyBalancePolicy): IEnergyBudget {
    const terms = input.map(t => ({
        id: t.id, sign: t.sign, energy: t.energy, uncertainty: t.uncertainty, source: t.source ?? null,
        coverageFactor: t.coverageFactor ?? "1", standardUncertainty: null as string | null
    }));
    let residual: string | null = null;
    const unavailable = (reason: string): IEnergyBudget => ({
        terms, residual, decision: "notEvaluated", reason,
        varianceJoulesSquared: null, combinedStandardUncertainty: null, expandedUncertainty: null
    });
    if (!terms.length) return unavailable("BALANCE_UNAVAILABLE");
    const { correlations, quantization, unlistedCorrelations } = normalizeBalancePolicy(policy);
    if (terms.length > 16 || correlations.length > 120 || quantization.length > 16)
        return unavailable("BUDGET_LIMIT_EXCEEDED");
    const tolerance = energy(policy.tolerance);
    const k = scalar(policy.coverageFactor);
    if (!tolerance || tolerance.lt(0) || !k || k.n <= 0n ||
        !["independent", "unknown"].includes(unlistedCorrelations))
        return unavailable("INVALID_BALANCE_POLICY");

    const ids = new Map<string, number>();
    let sum = new Decimal(0);
    const signed: Fraction[] = [];
    for (const [i, term] of terms.entries()) {
        if (!term.id || ids.has(term.id) || !["+", "-"].includes(term.sign)) return unavailable("INVALID_TERM");
        ids.set(term.id, i);
        const value = energy(term.energy);
        if (!value) return unavailable("INVALID_ENERGY");
        sum = subtractQuantities(sum, term.sign === "-" ? value : value.neg());
        const u = standard(term, value);
        if (u) {
            term.standardUncertainty = display(u.decimal());
            signed.push(term.sign === "-" ? u.negate() : u);
        }
    }
    residual = sum.toFixed() + " J";
    if (signed.length !== terms.length) return unavailable(
        terms.some(t => t.id === "alignment" && t.standardUncertainty === null)
            ? "ALIGNMENT_UNCERTAINTY_UNAVAILABLE" : "UNCERTAINTY_UNAVAILABLE");

    const matrix = terms.map((_, i) => terms.map((__, j) => i === j ? one : zero));
    const pairs = new Set<string>();
    for (const { a, b, rho } of correlations) {
        const i = ids.get(a), j = ids.get(b), r = scalar(rho);
        if (i === undefined || j === undefined || i === j || !r || r.n < -r.d || r.n > r.d)
            return unavailable("INVALID_CORRELATION");
        const pair = [i, j].sort((x, y) => x - y).join("/");
        const first = matrix[i], second = matrix[j];
        if (!first || !second || pairs.has(pair)) return unavailable("INVALID_CORRELATION");
        pairs.add(pair);
        first[j] = second[i] = r;
    }
    if (unlistedCorrelations === "unknown" && pairs.size !== terms.length * (terms.length - 1) / 2)
        return unavailable("CORRELATION_UNKNOWN");
    if (!positiveSemidefinite(matrix)) return unavailable("INVALID_CORRELATION_MATRIX");

    let variance = zero;
    for (const [i, row] of matrix.entries()) {
        for (const [j, rho] of row.entries()) {
            if (rho.n !== 0n) variance = variance.add((signed[i] ?? zero).times(signed[j] ?? zero).times(rho));
        }
    }
    const rounded = new Set<string>();
    for (const { id, step, included } of quantization) {
        const q = energy(step);
        if (!ids.has(id) || rounded.has(id) || !q || q.lte(0) || typeof included !== "boolean")
            return unavailable("INVALID_QUANTIZATION");
        rounded.add(id);
        if (!included) variance = variance.add(Fraction.from(q).square().times(new Fraction(1n, 12n)));
    }

    const margin = Fraction.from(subtractQuantities(tolerance, sum.abs()));
    const comparison = margin.square().add(variance.times(k.square()).negate()).n;
    const decision = margin.n >= 0n && comparison >= 0n ? "conforming" :
                     margin.n < 0n && comparison > 0n ? "nonConforming" : "indeterminate";
    const combined = variance.decimal().sqrt();
    return {
        terms, residual, varianceJoulesSquared: variance.toString(),
        combinedStandardUncertainty: display(combined), expandedUncertainty: display(combined.times(k.decimal())),
        decision, reason: decision === "conforming" ? "WITHIN_GUARD_BAND" :
            decision === "nonConforming" ? "OUTSIDE_TOLERANCE" : "UNCERTAINTY_OVERLAPS_TOLERANCE"
    };
}
