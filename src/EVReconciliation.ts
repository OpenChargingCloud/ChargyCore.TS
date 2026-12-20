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

import { createEVSignatureContext, verifyEVSignatures, recordEVSignatureFindings } from './EVSignaturePolicy';
import { joulesToKWh, stationDeltaEnergy, stationEnergyDirection, stationReadingJoules, subtractQuantities } from './EnergyQuantities';
import Decimal from 'decimal.js';
import { calculateEnergyBalance, type IEnergyBalancePolicy, type IEnergyBalanceTerm } from "./MeasurementUncertainty";
import type { ISessionDCCVerificationResult } from "./DCCVerification";
import type * as chargyLib from './interfaces/chargyLib';
import type { IChargingSession } from './interfaces/IChargeTransparencyRecord';
import type {
    ControlPilotMilestone,
    EVVerificationStatus,
    ICPMilestoneComparison,
    ICPSessionEventsVerificationResult,
    ICPStateEventRecord,
    IEVDirectionReconciliationVerification,
    IEVFinding,
    IEVMeasurementSeriesVerificationResult,
    IEVReconciliationVerificationResult
} from './interfaces/IChargeTransparencyRecordEV';
import type { IDocumentPublicKey } from './DocumentSignatures';
import { type IClockComparisonVerificationOptions, alignEVTimestampToPeer, interpolateClockOffset, verifyClockComparisonSeries } from './EVClockAlignment';
import {
    formatKWhAsMetrologicalText,
    formatMsAsMetrologicalText, parseMetrologicalDurationToMs,
    energyCoverageFactor, energyUncertaintyJoules, parseMetrologicalEnergyToJoules, parseMetrologicalEnergyToKWh
} from './EVMetrologicalCBOR';


export interface IControlPilotVerificationOptions {
    /** Caller-supplied public keys (overrides document key discovery when provided). */
    publicKeys?: readonly IDocumentPublicKey[] | undefined;
}

const knownMilestones: ReadonlySet<string> = new Set([
    "plugIn",
    "chargingStart",
    "chargingPaused",
    "chargingEnd",
    "unplug",
    "fault"
]);

export function worstStatus(...statuses: EVVerificationStatus[]): EVVerificationStatus {
    for (const status of ["invalid", "warning", "unsigned"] as const)
        if (statuses.includes(status)) return status;
    return "valid";
}

interface EnergyPoint {
    time: string;
    energy: Decimal | null;
    uncertainty: Decimal | null;
    source: string | null;
    uncertainAlignment?: boolean;
}

function balanceTerm(id: string, sign: "+" | "-", value: Decimal, u: Decimal | null, source: string | null): IEnergyBalanceTerm {
    return {
        id, sign, energy: value.toFixed() + " J",
        uncertainty: u ? u.toFixed() + " J" : null,
        coverageFactor: source !== null ? energyCoverageFactor(source) : "1", source
    };
}

function endpointTerms(direction: "charge" | "discharge", begin: number, end: number,
                       registers: ReadonlyMap<string, Map<number, EnergyPoint>>, policy: IEnergyBalancePolicy): IEnergyBalanceTerm[] {
    const terms: IEnergyBalanceTerm[] = [];
    let uncertain = false;
    for (const [id, points] of registers) {
        const positive = id === "station" ? direction === "charge" : id === "vehicle" && direction === "discharge";
        for (const time of [begin, end]) {
            const point = points.get(time);
            if (!point?.energy) return [];
            uncertain ||= point.uncertainAlignment === true;
            terms.push(balanceTerm(id + (time === begin ? ".begin" : ".end"),
                (time === end) === positive ? "+" : "-", point.energy, point.uncertainty, point.source));
        }
    }
    if (uncertain) terms.push({ id: "alignment", sign: "+", energy: "0 J", uncertainty: policy.alignmentUncertainty ?? null });
    return terms;
}

function orderedPoints(points: EnergyPoint[]): Map<number, EnergyPoint> {
    const indexed = new Map<number, EnergyPoint>();
    let lastTime = -Infinity;
    let lastValue: Decimal | undefined;
    for (const point of points) {
        const time = Date.parse(point.time);
        // Millisecond alignment must not collapse distinct sub-millisecond instants.
        if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(point.time) || /\.\d{3}\d*[1-9]\d*/.test(point.time) ||
            !Number.isFinite(time) || time <= lastTime || point.energy === null || point.energy.lt(0) ||
            (lastValue !== undefined && point.energy.lt(lastValue))) return new Map();
        indexed.set(time, point);
        lastTime = time;
        lastValue = point.energy;
    }
    return indexed;
}

function unique<T>(items: readonly T[]): T | undefined { return items.length === 1 ? items[0] : undefined; }

function difference(points: Map<number, EnergyPoint>, begin: number, end: number): { energy: Decimal; uncertainty: Decimal | null } | undefined {
    const a = points.get(begin), b = points.get(end);
    if (!a?.energy || !b?.energy) return undefined;
    return { energy: subtractQuantities(b.energy, a.energy),
             uncertainty: a.uncertainty && b.uncertainty && !a.uncertainty.lt(0) && !b.uncertainty.lt(0)
                ? subtractQuantities(a.uncertainty, b.uncertainty.neg()) : null };
}

function energyText(value: Decimal): string { return formatKWhAsMetrologicalText(joulesToKWh(value)); }

/**
 * Reconciles cumulative station, EV primary, and optional EV auxiliary energy
 * registers over their shared observed endpoint interval `[begin, end]`.
 *
 * The physical balance is `(E_station - E_ev) - E_aux (BMS only) - E_cableLoss
 * (unless referenceMeter) - E_obcLoss (BMS only)` for charging, with the first
 * two terms swapped for discharge / V2G. The loss estimates exist only in the
 * unsigned `evReconciliation` summary and never enter it, so a residual is
 * computed only for a reference meter, where no loss term applies:
 * `residual = E_station - E_ev` (charge) or `E_ev - E_station` (discharge),
 * in exact Joules before display rounding. Every other measuring point reports
 * the signed difference and the open loss terms.
 *
 * A verdict of `"withinTolerance"` requires `|residual| <= uncertaintyBound`
 * where `uncertaintyBound` is the conservative sum of endpoint uncertainties;
 * `"deviation"` is reported when `|residual| > uncertaintyBound`, and
 * `"unknown"` whenever a required register, common interval, loss term or
 * uncertainty is missing. No station meter signature covers the reading's
 * `measurementUncertainty`, so the station endpoints never contribute an
 * uncertainty and the verdict stays `"unknown"` until a signed source exists.
 */
export function verifyEVReconciliation(
    session: IChargingSession,
    evResults: readonly IEVMeasurementSeriesVerificationResult[],
    options: IClockComparisonVerificationOptions & {
        document?: chargyLib.JSONObject;
        energyBalance?: IEnergyBalancePolicy | undefined;
        dccVerification?: ISessionDCCVerificationResult | undefined;
    } = {}
): IEVReconciliationVerificationResult | undefined {
    const model = session.evReconciliation;
    if (!model && (evResults.length === 0 || (session.measurements?.length ?? 0) === 0)) return undefined;
    const series = session.evMeasurements ?? [];
    const stepThreshold = parseMetrologicalDurationToMs(options.clockStepThreshold ?? "500 ms") ?? new Decimal(500);
    const checkedClocks = new Map<NonNullable<IChargingSession["clockComparisons"]>[number], EVVerificationStatus>();
    const select = (direction: string, id?: string): IEVMeasurementSeriesVerificationResult | undefined =>
        unique(evResults.filter(r => r.direction === direction && (id === undefined || r.energyMeterId === id)));
    const aux = select("auxiliary", model?.evAuxiliaryEnergyMeterId);
    const auxTotal = aux?.delta !== undefined ? parseMetrologicalEnergyToKWh(aux.delta) : null;

    function build(direction: "charge" | "discharge"): IEVDirectionReconciliationVerification | undefined {
        const declared = model?.directions[direction];
        if (!declared && !evResults.some(r => r.direction === direction)) return undefined;
        const ev = select(direction, model?.evPrimaryEnergyMeterId);
        const station = unique((session.measurements ?? []).filter(m =>
            (!model || m.energyMeterId === model.stationEnergyMeterId) && stationEnergyDirection(m) === direction
        ));
        const findings: IEVFinding[] = [];
        const unresolved = (details: string): void => { findings.push({ code: "RECONCILIATION_UNRESOLVED", severity: "warning", details }); };
        const independent = ev?.independentOfEVSE === true;
        const evDcc = ev !== undefined ? options.dccVerification?.evMeters[ev.energyMeterId] : undefined;
        const evCalibrated = evDcc !== undefined ? evDcc.trusted : ev?.calibrated === true;
        const result: IEVDirectionReconciliationVerification = {
            direction, status: worstStatus("unsigned", ev?.status ?? "warning"), independentOfEVSE: independent,
            calibrated: evCalibrated, verdict: "unknown", findings
        };
        if (declared?.verdict) result.declaredVerdict = declared.verdict;
        if (declared?.residual !== undefined) result.declaredResidual = declared.residual;
        if (!independent) unresolved("EV measurement independence is unproven.");
        if (!result.calibrated) findings.push({ code: "RECONCILIATION_EV_UNCALIBRATED", severity: "informational", details: "EV calibration is unproven." });
        if (!station) unresolved("Station register missing or ambiguous: " + (model?.stationEnergyMeterId ?? direction));
        if (!ev) unresolved("EV primary register missing or ambiguous: " + (model?.evPrimaryEnergyMeterId ?? direction));
        const fullStation = station ? stationDeltaEnergy(session, station) : undefined;
        if (fullStation?.issue)
            findings.push({ code: fullStation.issue, severity: "warning", details: "Cannot evaluate the station register delta." });
        if (fullStation?.joules) result.stationEnergy = energyText(fullStation.joules);
        if (ev?.delta !== undefined) result.evEnergy = ev.delta;

        // Station meter signatures cover the register value, never measurementUncertainty.
        // An unsigned uncertainty could widen or narrow the tolerance at will, so it
        // never enters a verdict or an energy budget.
        if (station?.values.some(v => v.measurementUncertainty !== undefined) === true)
            findings.push({ code: "RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED", severity: "informational",
                details: "The station reading uncertainty is not covered by the meter signature and is ignored." });
        const stationPoints = orderedPoints((station?.values ?? []).map(v => ({ time: v.timestamp, source: null,
            energy: station ? stationReadingJoules(session, station, v) : null, uncertainty: null })));
        const vehiclePoints = (r?: IEVMeasurementSeriesVerificationResult): Map<number, EnergyPoint> => {
            const m = unique(series.filter(v => v.direction === r?.direction && v.energyMeterId === r.energyMeterId && v.name === r.name));
            if (!m || r?.status === "invalid" || r?.monotonicValid !== true) return new Map();
            const clockIds = model?.clockComparisonSeriesIds;
            const clocks = session.clockComparisons?.filter(c => c.peerRole === "energyMeter" && c.evClock.clockId === m.clockId &&
                c.peerClockId === station?.clockId && (clockIds === undefined || clockIds.includes(c["@id"]))) ?? [];
            const clock = unique(clocks);
            const needsAlignment = m.clockId !== station?.clockId || (clockIds?.length ?? 0) > 0;
            if (clock && needsAlignment) {
                const status = checkedClocks.get(clock) ?? verifyClockComparisonSeries(clock, options.document ?? {}, { ...options, session }).status;
                checkedClocks.set(clock, status);
                result.status = worstStatus(result.status, status);
                if (status === "invalid") {
                    findings.push({ code: "RECONCILIATION_CLOCK_INVALID", severity: "error",
                        details: `Clock comparison '${clock["@id"]}' failed verification.` });
                    return new Map();
                }
            }
            return orderedPoints(m.values.map(v => {
                let time = v.timestamp;
                let uncertainAlignment = false;
                if (needsAlignment) {
                    const offset = clock ? interpolateClockOffset(clock, time, stepThreshold) : null;
                    const aligned = offset?.offsetMs.plus(Date.parse(time));
                    if (offset !== null && aligned !== undefined && Math.abs(aligned.toNumber()) <= 8.64e15) {
                        if (offset.uncertaintyMs.isZero() && aligned.isInteger()) {
                            time = new Date(aligned.toNumber()).toISOString();
                        } else {
                            // With non-zero clock uncertainty, snap to a unique station endpoint inside ±uncertaintyMs.
                            uncertainAlignment = true;
                            const matchingStationTimes = [...stationPoints.keys()].filter(stMs =>
                                aligned.minus(stMs).abs().lte(offset.uncertaintyMs)
                            );
                            time = matchingStationTimes.length === 1 && matchingStationTimes[0] !== undefined
                                ? new Date(matchingStationTimes[0]).toISOString()
                                : "";
                        }
                    } else {
                        time = "";
                    }
                }
                return { time, energy: parseMetrologicalEnergyToJoules(v.value), uncertainty: energyUncertaintyJoules(v.value),
                         source: v.value, uncertainAlignment };
            }));
        };
        const primary = vehiclePoints(ev);
        const needsAux = ev?.measuringPoint === "bms";
        const auxiliary = needsAux ? vehiclePoints(aux) : undefined;
        const common = [...stationPoints.keys()].filter(time => primary.has(time) && (!auxiliary || auxiliary.has(time)));
        const begin = common[0], end = common.at(-1);
        if (begin === undefined || end === undefined || end <= begin) {
            unresolved(needsAux && !aux ? "BMS balance requires a unique auxiliary register." : "No common pair of observed, clock-aligned register endpoints.");
        } else {
            const st = difference(stationPoints, begin, end), car = difference(primary, begin, end);
            const load = auxiliary ? difference(auxiliary, begin, end) : undefined;
            if (st && car) {
                result.interval = { begin: new Date(begin).toISOString(), end: new Date(end).toISOString() };
                result.stationEnergy = energyText(st.energy);
                result.evEnergy = energyText(car.energy);
                const diff = subtractQuantities(st.energy, car.energy);
                result.difference = energyText(diff);
                const residual = direction === "charge" ? diff : diff.neg();
                const bound = st.uncertainty && car.uncertainty ? subtractQuantities(st.uncertainty, car.uncertainty.neg()) : null;
                if (load) {
                    result.evAuxiliaryEnergy = energyText(load.energy);
                    result.status = worstStatus(result.status, aux?.status ?? "warning");
                }
                // Loss estimates exist only in the unsigned evReconciliation summary. A declared
                // loss could absorb any overbilling, so a balance that needs one stays open.
                const losses = [
                    ...(ev?.measuringPoint === "referenceMeter" ? [] : ["estimatedCableLoss" as const]),
                    ...(needsAux ? ["estimatedObcLoss" as const] : [])
                ];
                for (const term of losses)
                    unresolved((declared?.[term] === undefined ? "Missing" : "Unsigned") + " interval estimate: " + term);
                if (losses.length === 0) {
                    result.residual = energyText(residual);
                    if (bound) {
                        result.uncertaintyBound = energyText(bound);
                        result.verdict = residual.abs().lte(bound) ? "withinTolerance" : "deviation";
                        if (result.verdict === "deviation") findings.push({ code: "RECONCILIATION_DEVIATION", severity: "warning", details: "Residual exceeds the sum of stated endpoint uncertainties." });
                    } else unresolved("Absolute uncertainty missing for an interval endpoint.");
                }
            }
        }
        // A separate decision under an external policy, independent of the legacy compatibility check.
        if (options.energyBalance) {
            const registers = new Map([["station", stationPoints], ["vehicle", primary]]);
            const inputs = result.residual !== undefined && begin !== undefined && end !== undefined
                ? endpointTerms(direction, begin, end, registers, options.energyBalance) : [];
            result.metrology = {
                interval: result.interval ?? null,
                stationMeterId: station?.energyMeterId ?? null, vehicleMeterId: ev?.energyMeterId ?? null,
                auxiliaryMeterId: needsAux ? aux?.energyMeterId ?? null : null,
                calibration: {
                    declared: typeof ev?.calibrated === "boolean" ? ev.calibrated : null,
                    dccHash: ev?.dccHash ?? null, dccUrl: ev?.dccUrl ?? null, verification: "notEvaluated"
                },
                budget: calculateEnergyBalance(inputs, options.energyBalance)
            };
        }
        const dccBalance = direction === "charge"
            ? options.dccVerification?.chargeBalance
            : options.dccVerification?.dischargeBalance;
        if (dccBalance !== undefined) {
            result.dccBalance = dccBalance;
            for (const f of dccBalance.findings) {
                if (!findings.some(existing => existing.code === f.code && existing.details === f.details))
                    findings.push(f);
            }
        }
        if (declared?.verdict !== undefined && declared.verdict !== result.verdict) {
            const directContradiction =
                (declared.verdict === "withinTolerance" && result.verdict === "deviation") ||
                (declared.verdict === "deviation" && result.verdict === "withinTolerance");
            findings.push({
                code:     "RECONCILIATION_VERDICT_MISMATCH",
                severity: directContradiction ? "error" : "warning",
                details:  `Declared ${declared.verdict}, calculated ${result.verdict ?? "unknown"}.`
            });
        }
        if (findings.some(f => f.severity === "error")) result.status = worstStatus(result.status, "invalid");
        else if (findings.some(f => f.severity === "warning")) result.status = worstStatus(result.status, "warning");
        return result;
    }

    const charge = build("charge"), discharge = build("discharge");
    if (!charge && !discharge && !aux && !model) return undefined;
    return { status: worstStatus(charge?.status ?? "valid", discharge?.status ?? "valid", aux?.status ?? "valid",
                           !charge && !discharge && !aux ? "warning" : "valid"),
             charge, discharge, ...(auxTotal ? { auxiliaryEnergy: formatKWhAsMetrologicalText(auxTotal) } : {}), findings: [] };
}

/**
 * Extracts and verifies `CP_STATE_CHANGED` Control Pilot lifecycle events
 * from `session.legallyRelevantLogMessages[]` (EV and EVSE), aligns EV
 * timestamps onto the station clock when `clockComparisons[]` is present,
 * and compares matching milestones (`plugIn`, `chargingStart`, `chargingEnd`, `unplug`).
 */
export function verifyControlPilotEvents(
    session:           IChargingSession,
    enclosingDocument: chargyLib.JSONObject,
    options:           IControlPilotVerificationOptions = {}
): ICPSessionEventsVerificationResult | undefined {

    const logMessages = session.legallyRelevantLogMessages ?? [];
    const cpMessages  = logMessages.filter(msg => msg.code === "CP_STATE_CHANGED");

    if (cpMessages.length === 0)
        return undefined;

    const invalidClocks = new Set((session.clockComparisons ?? []).filter(series =>
        verifyClockComparisonSeries(series, enclosingDocument, { publicKeys: options.publicKeys, session }).status === "invalid"));
    const events   = new Array<ICPStateEventRecord>();
    const findings = new Array<IEVFinding>();
    let overallStatus: EVVerificationStatus = "valid";

    for (const msg of cpMessages) {

        const msgAsJSON = msg as unknown as chargyLib.JSONObject;
        const data      = msg.data ?? {};

        const rawRole   = typeof data["issuerRole"] === "string" ? data["issuerRole"] : "unknown";
        const issuerRole: "electricVehicle" | "chargingStation" | "unknown" =
            rawRole === "electricVehicle" || rawRole === "chargingStation"
                ? rawRole
                : "unknown";

        const rawMilestone = typeof data["milestone"] === "string" ? data["milestone"] : undefined;
        const milestone: ControlPilotMilestone | undefined =
            rawMilestone !== undefined && knownMilestones.has(rawMilestone)
                ? rawMilestone as ControlPilotMilestone
                : undefined;

        const policy = {
            receipt: "controlPilot", issuer: issuerRole,
            context: createEVSignatureContext("controlPilot", session)
        } as const;
        const signatureVerification = verifyEVSignatures(
            msgAsJSON,
            enclosingDocument,
            "signatures",
            options.publicKeys, policy
        );

        if (signatureVerification.status === "noneValid" || signatureVerification.status === "someValid") {
            overallStatus = "invalid";
            findings.push({
                code:     "CP_EVENT_SIGNATURE_INVALID",
                severity: "error",
                details:  `CP_STATE_CHANGED event at '${msg.timestamp}' failed signature verification ('${signatureVerification.status}').`
            });
        } else if (signatureVerification.status === "unsigned") {
            overallStatus = worstStatus(overallStatus, "unsigned");
        }

        recordEVSignatureFindings(findings, signatureVerification);
        for (const assessment of signatureVerification.assessments) {
            if (assessment.authorization === "rejected") overallStatus = "invalid";
            if (assessment.authorization === "unproven") overallStatus = worstStatus(overallStatus, "warning");
        }

        const clocks = session.clockComparisons?.filter(s => s.peerRole === "stationController" &&
            (data["clockComparisonSeriesId"] === undefined || s["@id"] === data["clockComparisonSeriesId"]) &&
            (data["clockId"] === undefined || s.evClock.clockId === data["clockId"])) ?? [];
        const clockSeries = clocks.length === 1 ? clocks[0] : undefined;
        const alignedTimestamp = issuerRole === "electricVehicle" && clockSeries !== undefined && !invalidClocks.has(clockSeries)
                                     ? alignEVTimestampToPeer(msg.timestamp, clockSeries) ?? undefined
                                     : undefined;

        if (issuerRole === "electricVehicle" && alignedTimestamp === undefined) {
            findings.push({ code: "CP_CLOCK_UNRESOLVED", severity: "warning", details: "No unambiguous clock comparison covers the EV event." });
            overallStatus = worstStatus(overallStatus, "warning");
        }
        const eventId       = typeof msgAsJSON["@id"] === "string" ? msgAsJSON["@id"] : undefined;
        const previousState = typeof data["previousState"] === "string" ? data["previousState"] : undefined;
        const currentState  = typeof data["currentState"]  === "string" ? data["currentState"]  : undefined;
        const clockId       = typeof data["clockId"]       === "string" ? data["clockId"]       : undefined;

        events.push({
            ...(eventId          !== undefined ? { eventId }          : {}),
            issuerRole,
            timestamp:           msg.timestamp,
            ...(alignedTimestamp !== undefined ? { alignedTimestamp, peerClockId: clockSeries?.peerClockId } : {}),
            ...(previousState    !== undefined ? { previousState }    : {}),
            ...(currentState     !== undefined ? { currentState }     : {}),
            ...(milestone        !== undefined ? { milestone }        : {}),
            ...(clockId          !== undefined ? { clockId }          : {}),
            signatureVerification
        });

    }

    // Pair EVSE vs EV milestones
    const milestones: ReadonlyArray<ControlPilotMilestone> = [
        "plugIn",
        "chargingStart",
        "chargingPaused",
        "chargingEnd",
        "unplug",
        "fault"
    ];

    const milestoneComparisons = new Array<ICPMilestoneComparison>();

    for (const milestone of milestones) {
        const stationEvent = events.find(e => e.milestone === milestone && e.issuerRole === "chargingStation");
        const evEvent      = events.find(e => e.milestone === milestone && e.issuerRole === "electricVehicle");

        if (stationEvent === undefined && evEvent === undefined)
            continue;

        let differenceMs: Decimal | undefined = undefined;
        if (stationEvent !== undefined && evEvent?.alignedTimestamp !== undefined &&
            (stationEvent.clockId === undefined || stationEvent.clockId === evEvent.peerClockId)) {
            const stMs = Date.parse(stationEvent.timestamp);
            const evMs = Date.parse(evEvent.alignedTimestamp);
            if (Number.isFinite(stMs) && Number.isFinite(evMs))
                differenceMs = new Decimal(stMs - evMs);
        } else if (stationEvent && evEvent?.alignedTimestamp !== undefined) {
            overallStatus = worstStatus(overallStatus, "warning");
            findings.push({ code: "CP_CLOCK_UNRESOLVED", severity: "warning", details: "The station event uses a different peer clock." });
        }

        milestoneComparisons.push({
            milestone,
            ...(stationEvent !== undefined ? { stationTimestamp: stationEvent.timestamp } : {}),
            ...(evEvent      !== undefined ? { evTimestamp: evEvent.timestamp }           : {}),
            ...(evEvent?.alignedTimestamp !== undefined ? { evAlignedTimestamp: evEvent.alignedTimestamp } : {}),
            ...(differenceMs !== undefined ? { difference: formatMsAsMetrologicalText(differenceMs) } : {})
        });
    }

    return {
        status: overallStatus,
        events,
        milestoneComparisons,
        findings
    };

}
