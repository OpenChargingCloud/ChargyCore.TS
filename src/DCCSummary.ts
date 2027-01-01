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

// A summary of the certificates of a session for the applications.

import type {
    IDCCBackedEnergyBalanceResult,
    IDCCConnectorResistanceCheck,
    IDCCVerificationResult,
    ISessionDCCVerificationResult
} from "./DCCTypes";
import { formatKWhAsMetrologicalText, parseMetrologicalEnergyToKWh } from "./EVMetrologicalCBOR";
import type {
    IDCCConnectorCheckDetailSummary,
    IDCCEnergyBalanceDetailSummary,
    IDCCMeterDetailSummary,
    IDCCSessionDetailSummary
} from "./MeasurementDetails";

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
