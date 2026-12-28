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

// Verifies the certificates of all meters of a charging session.

import { Units } from "@vanaheimr/metrological-cbor";
import { Decimal } from "decimal.js";
import {
    Calc,
    cleanDecimalString,
    flattenItems,
    HUNDRED,
    KELVIN_OFFSET,
    mvUncertaintyBase
} from "./DCCCalibration";
import { computeDCCSha256, normalizeExpectedDccHash, tryParseAnyDCC } from "./DCCDocuments";
import type {
    IDCCBackedEnergyBalanceResult,
    IDCCDeclaredMeterReference,
    IDCCDeclaredSeriesUncertainty,
    IDCCDocumentInput,
    IDCCObservedTelemetry,
    IDCCTrustPolicy,
    IDCCVerificationResult,
    ISessionDCCVerificationOptions,
    ISessionDCCVerificationResult
} from "./DCCTypes";
import { verifyDigitalCalibrationCertificate } from "./DCCVerification";
import {
    joulesToKWh,
    stationDeltaEnergy,
    stationEnergyDirection,
    subtractQuantities
} from "./EnergyQuantities";
import {
    energyCoverageFactor,
    energyUncertaintyJoules,
    formatKWhAsMetrologicalText,
    parseMetrologicalEnergyToJoules,
    parseMetrologicalMeasurement
} from "./EVMetrologicalCBOR";
import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import type { IChargeTransparencyRecord, IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import type { IElectricVehicle, IEVEnergyMeter, IEVFinding } from "./interfaces/IChargeTransparencyRecordEV";
import {
    calculateEnergyBalance,
    type IEnergyBalancePolicy,
    type IEnergyBalanceTerm
} from "./MeasurementUncertainty";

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
