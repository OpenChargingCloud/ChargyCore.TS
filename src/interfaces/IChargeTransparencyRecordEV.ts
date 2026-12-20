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

import type * as chargyInterfaces          from './chargyInterfaces';
import type * as chargyLib                 from './chargyLib';
import type * as publicKeyInfo             from './IPublicKeyInfo';
import type { IDocumentSignaturesResult }  from '../DocumentSignatures';
import type { IEVSignaturesResult, IEVSignatureContext } from '../EVSignaturePolicy';
import type { IMetrologicalBalance } from "../MeasurementUncertainty";
import type { IDCCBackedEnergyBalanceResult, ISessionDCCVerificationResult } from "../DCCVerification";


export const CTREVExtensionContext: string = "https://open.charging.cloud/contexts/CTR-EV/v1+json";

export type EVMeasuringPoint =
    | "inlet"
    | "obcInput"
    | "bms"
    | "auxiliary"
    | "referenceMeter";

export type EVMeasurementDirection =
    | "charge"
    | "discharge"
    | "auxiliary"
    | "reactiveCapacitive"
    | "reactiveInductive"
    | "bidirectional";

export type EVMeasurementTrigger =
    | "B"
    | "C"
    | "T"
    | "S"
    | "D"
    | "Q"
    | "A"
    | "E";

export type EVConfirmationDecision =
    | "accepted"
    | "rejected"
    | "acknowledged";

export type EVCertificateRole =
    | "iso15118-2-contract"
    | "iso15118-20-contract"
    | "iso15118-20-vehicle"
    | "oem-measurement"
    | "ephemeral-delegated";

export type ElectricVehicleRole =
    | "consumerVehicle"
    | "referenceVehicle"
    | "fleetAnchorVehicle";

export type ClockComparisonPhase =
    | "sessionStart"
    | "periodic"
    | "tariffBoundary"
    | "clockStep"
    | "sessionEnd"
    | "onDemand";

export type ClockComparisonMethod =
    | "iso15118-header-rtt"
    | "four-timestamp-exchange"
    | "ocmf-meter-only";

export type ClockComparisonPeerRole =
    | "stationController"
    | "energyMeter";

export type ScheduledReadingReason =
    | "TariffChange"
    | "SmartChargingBoundary"
    | "GridPowerConstraint"
    | "DirectionChange"
    | "MarketSettlementInterval"
    | "DeviationAudit"
    | "SessionPause"
    | "Custom";

export type ControlPilotMilestone =
    | "plugIn"
    | "chargingStart"
    | "chargingPaused"
    | "chargingEnd"
    | "unplug"
    | "fault";

export interface IEVSoftwareInfo {
    name:              string;
    version:           string;
    sha256?:           string | undefined;
}

export interface IEVEnergyMeter extends chargyInterfaces.IEnergyMeter {
    measuringPoint:                 EVMeasuringPoint;
    calibrated?:                    boolean                           | undefined;
    sensorType?:                    string                            | undefined;
    /** Metrological relative uncertainty, e.g. `"0.4 %"` or `"(0.0 ±0.4) %, k=2"`. */
    estimatedRelativeUncertainty?:  chargyInterfaces.MetrologicalText | undefined;
    dccHash?:                       string                            | undefined;
    dccUrl?:                        string                            | undefined;
    publicKeyIds?:                  Array<string>                     | undefined;
}

export interface IElectricVehicle {
    "@id":             string;
    "@context"?:       chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    pseudonymous?:     boolean                       | undefined;
    role?:             ElectricVehicleRole           | undefined;
    manufacturer?:     chargyInterfaces.IManufacturer | undefined;
    model?:            chargyInterfaces.IDeviceModel  | undefined;
    software?:         IEVSoftwareInfo               | undefined;
    clockId?:          string                        | undefined;
    energyMeters?:     Array<IEVEnergyMeter>         | undefined;
    publicKeys?:       Array<publicKeyInfo.IPublicKey> | undefined;
}

export interface ISampleMerkleRoot {
    hashAlgorithm:     string;
    leafCount:         number;
    sampleInterval?:   chargyInterfaces.Second | undefined;
    root:              string;
}

export interface IEVMeasurementContextTelemetry {
    voltage?:             chargyInterfaces.Volt             | undefined;
    current?:             chargyInterfaces.Ampere           | undefined;
    socPercent?:          chargyInterfaces.MetrologicalText | undefined;
    batteryTemperature?:  chargyInterfaces.Kelvin           | undefined;
}

export interface IEVMeasurementValue {
    signatureContext?: IEVSignatureContext | undefined;
    timestamp:                   chargyInterfaces.Timestamp;
    /** Self-contained Metrological Text reading (CBOR Tag 44252), e.g. `"(48244.812 ±0.193) kWh, k=2"` or `"48210.000 kWh"`. */
    value:                       chargyInterfaces.MetrologicalText;
    /** Monotonic EV meter uptime as Metrological Text, e.g. `"918204 s"`. */
    uptime?:                     chargyInterfaces.Second                       | undefined;
    statusMeter?:                string                                        | undefined;
    paginationId?:               number | string                               | undefined;
    logBookIndex?:               string                                        | undefined;
    statusAdapter?:              string                                        | undefined;
    trigger?:                    EVMeasurementTrigger                          | undefined;
    scheduledRequestId?:         string                                        | undefined;
    pairedStationPaginationId?:  number | string                               | undefined;
    previousValueHash?:          string | null                                 | undefined;
    contextTelemetry?:           IEVMeasurementContextTelemetry                | undefined;
    errors?:                     Array<chargyInterfaces.IError>                | undefined;
    warnings?:                   Array<chargyInterfaces.IWarning>              | undefined;
    signatures?:                 Array<chargyInterfaces.IDocumentSignature>    | undefined;
    stationCountersignatures?:   Array<chargyInterfaces.IDocumentSignature>    | undefined;
    result?:                     chargyInterfaces.ICryptoResult                | undefined;
}

export interface IEVMeasurement {
    "@context"?:           chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    energyMeterId:         string;
    electricVehicleId?:    string                                   | undefined;
    phenomena?:            unknown[]                                | undefined;
    name:                  string;
    obis:                  string;
    valueType?:            "counter" | "gauge"                      | undefined;
    measuringPoint:        EVMeasuringPoint;
    direction:             EVMeasurementDirection;
    signConvention?:       "iso15118-20"                            | undefined;
    clockId?:              string                                   | undefined;
    independentOfEVSE:     boolean;
    verifyChain?:          boolean                                  | undefined;
    sampleMerkleRoot?:     ISampleMerkleRoot                        | undefined;
    signatureInfos?:       chargyInterfaces.ISignatureInfos         | undefined;
    values:                Array<IEVMeasurementValue>;
    verificationResult?:   chargyInterfaces.ICryptoResult           | undefined;
    evVerificationResult?: IEVMeasurementSeriesVerificationResult   | undefined;
}

export interface IClockComparisonEVClock {
    clockId:                string;
    referenceSource?:       string                  | undefined;
    synchronized?:          boolean                 | undefined;
    /** Metrological time uncertainty, e.g. `"15 ms"`. */
    estimatedUncertainty?:  chargyInterfaces.Second | undefined;
}

export interface IClockComparisonTimestamps {
    t1_evRequestSentAt?:           chargyInterfaces.Timestamp | undefined;
    t2_stationRequestReceivedAt?:  chargyInterfaces.Timestamp | undefined;
    t3_stationResponseSentAt?:     chargyInterfaces.Timestamp | undefined;
    t4_evResponseReceivedAt?:      chargyInterfaces.Timestamp | undefined;
}

export interface IClockComparisonValue {
    signatureContext?: IEVSignatureContext | undefined;
    timestamp:                 chargyInterfaces.Timestamp;
    /** Signed Metrological Text clock offset (t_peer - t_ev), e.g. `"120 ms"` or `"(120 ±25) ms"`. */
    offset:                    chargyInterfaces.Second;
    phase:                     ClockComparisonPhase;
    trigger?:                  "B" | "C" | "T" | "S" | "E" | "A"        | undefined;
    paginationId?:             number | string                           | undefined;
    /** Monotonic uptime as Metrological Text (e.g. `"187872.340 s"`) or ISO 8601 duration (`"P2DT4H11M12.340S"`). */
    evSystemUptime?:           chargyInterfaces.Second                   | undefined;
    peerSystemUptime?:         chargyInterfaces.Second                   | undefined;
    timestamps?:               IClockComparisonTimestamps                | undefined;
    peerTimestamp?:            chargyInterfaces.Timestamp                | undefined;
    meterSyncFlag?:            string                                    | undefined;
    /** Metrological round-trip delay, e.g. `"50 ms"`. */
    roundTripDelay?:           chargyInterfaces.Second                   | undefined;
    /** Metrological measurement uncertainty, e.g. `"25 ms"` (optional if encoded inside `offset`). */
    measurementUncertainty?:   chargyInterfaces.Second                   | undefined;
    withinTolerance?:          boolean                                   | undefined;
    previousValueHash?:        string | null                             | undefined;
    signatures?:               Array<chargyInterfaces.IDocumentSignature> | undefined;
    stationCountersignatures?: Array<chargyInterfaces.IDocumentSignature> | undefined;
    result?:                   IClockComparisonValueVerificationResult   | undefined;
}

export interface IClockComparisonSeries {
    "@id":                      string;
    "@context"?:                chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    name:                       string;
    protocol?:                  "ISO15118-2" | "ISO15118-20" | "other"   | undefined;
    method:                     ClockComparisonMethod;
    valueType?:                 "gauge"                                  | undefined;
    /** Metrological tolerance bound, e.g. `"2000 ms"` or `"2 s"`. */
    tolerance?:                 chargyInterfaces.Second                  | undefined;
    verifyChain?:               boolean                                  | undefined;
    evClock:                    IClockComparisonEVClock;
    peerRole:                   ClockComparisonPeerRole;
    peerClockId:                string;
    /** Metrological peer timestamp resolution, e.g. `"1 s"` or `"1000 ms"`. */
    peerTimestampResolution?:   chargyInterfaces.Second                  | undefined;
    signatureInfos?:            chargyInterfaces.ISignatureInfos         | undefined;
    values:                     Array<IClockComparisonValue>;
    verificationResult?:        IClockComparisonSeriesVerificationResult | undefined;
}

export interface IEVConfirmation {
    signatureContext?: IEVSignatureContext | undefined;
    "@id":                       string;
    "@context"?:                 chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    sequenceNumber?:             number                                       | undefined;
    previousConfirmationHash?:   string | null                                | undefined;
    timestamp:                   chargyInterfaces.Timestamp;
    clockId?:                    string                                       | undefined;
    electricVehicleId?:          string                                       | undefined;
    protocol?:                   "ISO15118-2" | "ISO15118-20" | "other"       | undefined;
    decision:                    EVConfirmationDecision;
    errorCode?:                  string                                       | undefined;
    errorUrn?:                   string                                       | undefined;
    severity?:                   "informational" | "warning" | "error"        | undefined;
    description?:                chargyLib.I18NString                         | undefined;
    actionTaken?:                "continued" | "warningDisplayed" | "sessionTerminated" | undefined;
    evTerminationCode?:          string                                       | undefined;
    countersignatureStatus?:     "countersigned" | "refused" | "timeout" | "notRequested" | undefined;
    stationReadingRef: {
        energyMeterId:           string;
        paginationId?:           number | string | undefined;
        trigger?:                string          | undefined;
        timestamp:               chargyInterfaces.Timestamp;
        /** Metrological Text reading, e.g. `"1268.920 kWh"`. */
        reading:                 chargyInterfaces.WattHour;
        obis?:                   string          | undefined;
        rawPayloadFormat?:       string          | undefined;
        rawPayloadHash:          string;
    };
    evReadingRef?: {
        energyMeterId:           string;
        paginationId?:           number | string | undefined;
        timestamp:               chargyInterfaces.Timestamp;
        /** Metrological Text reading, e.g. `"48244.812 kWh"`. */
        reading:                 chargyInterfaces.WattHour;
    } | undefined;
    clockComparisonSeriesId?:    string                                       | undefined;
    comparisonSummary?:          Record<string, chargyInterfaces.MetrologicalText> | undefined;
    original?:                   string                                       | undefined;
    signatures?:                 Array<chargyInterfaces.IDocumentSignature>   | undefined;
    stationCountersignatures?:   Array<chargyInterfaces.IDocumentSignature>   | undefined;
    verificationResult?:         chargyInterfaces.ICryptoResult               | undefined;
}

export interface IScheduledReadingRequest {
    signatureContext?: IEVSignatureContext | undefined;
    "@id":                       string;
    "@context"?:                 chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    issuedAt:                    chargyInterfaces.Timestamp;
    issuerRole:                  "chargingStation" | "electricVehicle";
    targetRole:                  "chargingStation" | "electricVehicle";
    reason:                      ScheduledReadingReason;
    triggerCode?:                "T" | "S" | "D" | "Q" | "A" | "C"            | undefined;
    targetTimestamp:             chargyInterfaces.Timestamp;
    clockReference:              "utc" | "evse" | "ev" | "meter";
    clockComparisonSeriesId?:    string                                       | undefined;
    /** Metrological permitted sampling window, e.g. `"1000 ms"` or `"1 s"`. */
    maxTimeDeviation:            chargyInterfaces.Second;
    recurrence?: {
        interval:                chargyInterfaces.Second;
        alignToClockBoundary?:   boolean                      | undefined;
        until?:                  chargyInterfaces.Timestamp   | undefined;
        maxCount?:               number                       | undefined;
    } | null | undefined;
    triggerEventRef?: {
        type:                    string;
        id:                      string;
        hash?:                   string | undefined;
    } | undefined;
    description?:                chargyLib.I18NString                         | undefined;
    acknowledgement?: {
        status:                  "Scheduled" | "Accepted" | "Rejected" | "UnsupportedTime" | "QueueFull";
        acknowledgedAt:          chargyInterfaces.Timestamp;
        errorCode?:              string               | undefined;
        description?:            chargyLib.I18NString | undefined;
    } | undefined;
    fulfillment?: {
        status:                          "Fulfilled" | "Missed" | "Delayed" | "Cancelled";
        evMeasurementPaginationId?:      number | string            | undefined;
        stationMeasurementPaginationId?: number | string            | undefined;
        actualTimestamp?:                chargyInterfaces.Timestamp | undefined;
        /** Metrological observed deviation, e.g. `"12 ms"`. */
        observedDeviation?:              chargyInterfaces.Second    | undefined;
    } | undefined;
    signatures?:                 Array<chargyInterfaces.IDocumentSignature>   | undefined;
}

export interface IEVReconciliationDirectionSummary {
    stationEnergy:          chargyInterfaces.WattHour;
    evEnergy:               chargyInterfaces.WattHour;
    evAuxiliaryEnergy?:     chargyInterfaces.WattHour | undefined;
    estimatedCableLoss?:    chargyInterfaces.WattHour | undefined;
    estimatedObcLoss?:      chargyInterfaces.WattHour | undefined;
    residual?:              chargyInterfaces.WattHour | undefined;
    combinedUncertainty?:   chargyInterfaces.WattHour | undefined;
    kScore?:                string                    | undefined;
    verdict?:               "withinTolerance" | "conspicuous" | "deviation" | "unknown" | undefined;
}

export interface IEVReconciliation {
    "@context"?:                chargyInterfaces.LinkedDataContext | Array<chargyInterfaces.LinkedDataContext> | undefined;
    stationEnergyMeterId:       string;
    evPrimaryEnergyMeterId:     string;
    evAuxiliaryEnergyMeterId?:  string        | undefined;
    clockComparisonSeriesIds?:  Array<string> | undefined;
    directions: {
        charge?:                IEVReconciliationDirectionSummary | undefined;
        discharge?:             IEVReconciliationDirectionSummary | undefined;
    };
    connectorDiagnostics?: {
        estimatedContactAndCableResistance?: chargyInterfaces.Ohm    | undefined;
        maxCurrentObserved?:                 chargyInterfaces.Ampere | undefined;
    } | undefined;
}

//#region Derived Verification Result Models (100% DOM-free, Metrological Text quantities)

export type EVVerificationStatus =
    | "valid"
    | "unsigned"
    | "warning"
    | "invalid";

export interface IEVFinding {
    code:      string;
    severity:  "informational" | "warning" | "error";
    details:   string;
}

export interface IClockStepDetection {
    fromIndex:          number;
    toIndex:            number;
    fromTimestamp:      chargyInterfaces.Timestamp;
    toTimestamp:        chargyInterfaces.Timestamp;
    offsetDelta:        chargyInterfaces.Second;
    uptimeDiscrepancy:  chargyInterfaces.Second;
}

export interface IClockComparisonValueVerificationResult {
    index:                         number;
    status:                        EVVerificationStatus;
    offset?:                       chargyInterfaces.Second   | undefined;
    computedOffset?:               chargyInterfaces.Second   | undefined;
    computedRoundTripDelay?:       chargyInterfaces.Second   | undefined;
    withinTolerance?:              boolean                   | undefined;
    chainValid?:                   boolean                   | undefined;
    signatureVerification:         IEVSignaturesResult;
    countersignatureVerification?: IEVSignaturesResult | undefined;
    findings:                      Array<IEVFinding>;
}

export interface IClockComparisonSeriesVerificationResult {
    seriesId:                   string;
    peerRole:                   ClockComparisonPeerRole;
    peerClockId:                string;
    evClockId:                  string;
    status:                     EVVerificationStatus;
    sampleCount:                number;
    initialOffset?:             chargyInterfaces.Second           | undefined;
    finalOffset?:               chargyInterfaces.Second           | undefined;
    observedDrift?:             chargyInterfaces.Second           | undefined;
    driftRate?:                 chargyInterfaces.MetrologicalText | undefined;
    clockStepsDetected:         Array<IClockStepDetection>;
    chainValid?:                boolean | undefined;
    valueResults:               Array<IClockComparisonValueVerificationResult>;
    findings:                   Array<IEVFinding>;
}

export interface IEVMeasurementValueVerificationResult {
    index:                         number;
    status:                        EVVerificationStatus;
    reading?:                      chargyInterfaces.MetrologicalText | undefined;
    chainValid?:                   boolean                           | undefined;
    monotonicValid?:               boolean                           | undefined;
    signatureVerification:         IEVSignaturesResult;
    countersignatureVerification?: IEVSignaturesResult         | undefined;
    findings:                      Array<IEVFinding>;
}

export interface IEVMeasurementSeriesVerificationResult {
    energyMeterId:              string;
    name:                       string;
    measuringPoint:             EVMeasuringPoint;
    direction:                  EVMeasurementDirection;
    independentOfEVSE:          boolean;
    meterResolved:              boolean;
    calibrated?:                boolean                           | undefined;
    dccHash?: string;
    dccUrl?: string;
    status:                     EVVerificationStatus;
    sampleCount:                number;
    delta?:                     chargyInterfaces.MetrologicalText | undefined;
    /** Exact energy delta in joules, before display rounding. */
    deltaJoules?:                string | undefined;
    chainValid?:                boolean                           | undefined;
    monotonicValid?:            boolean                           | undefined;
    valueResults:               Array<IEVMeasurementValueVerificationResult>;
    findings:                   Array<IEVFinding>;
}

export interface IEVConfirmationVerificationResult {
    confirmationId:                 string;
    index:                          number;
    sequenceNumber?:                number                    | undefined;
    decision:                       EVConfirmationDecision;
    errorCode?:                     string                    | undefined;
    errorUrn?:                      string                    | undefined;
    description?:                   chargyLib.I18NString      | undefined;
    status:                         EVVerificationStatus;
    stationReadingMatched?:         boolean                   | undefined;
    evReadingMatched?:              boolean                   | undefined;
    chainValid?:                    boolean                   | undefined;
    signatureVerification:          IEVSignaturesResult;
    countersignatureVerification?:  IEVSignaturesResult | undefined;
    findings:                       Array<IEVFinding>;
}

export interface IScheduledReadingVerificationResult {
    requestId:                      string;
    index:                          number;
    reason:                         ScheduledReadingReason;
    triggerCode?:                   string                    | undefined;
    targetTimestamp:                chargyInterfaces.Timestamp;
    maxTimeDeviation?:              chargyInterfaces.Second   | undefined;
    status:                         EVVerificationStatus;
    stationFulfilled:               boolean;
    evFulfilled:                    boolean;
    stationObservedDeviation?:      chargyInterfaces.Second   | undefined;
    evObservedDeviation?:           chargyInterfaces.Second   | undefined;
    missedLogEventFound:            boolean;
    signatureVerification:          IEVSignaturesResult;
    findings:                       Array<IEVFinding>;
}

export interface ICPStateEventRecord {
    eventId?:                       string                    | undefined;
    issuerRole:                     "electricVehicle" | "chargingStation" | "unknown";
    timestamp:                      chargyInterfaces.Timestamp;
    peerClockId?:                   string | undefined;
    alignedTimestamp?:              chargyInterfaces.Timestamp | undefined;
    previousState?:                 string                    | undefined;
    currentState?:                  string                    | undefined;
    milestone?:                     ControlPilotMilestone     | undefined;
    clockId?:                       string                    | undefined;
    signatureVerification:          IEVSignaturesResult;
}

export interface ICPMilestoneComparison {
    milestone:                      ControlPilotMilestone;
    stationTimestamp?:              chargyInterfaces.Timestamp | undefined;
    evTimestamp?:                   chargyInterfaces.Timestamp | undefined;
    evAlignedTimestamp?:            chargyInterfaces.Timestamp | undefined;
    difference?:                    chargyInterfaces.Second    | undefined;
}

export interface ICPSessionEventsVerificationResult {
    status:                         EVVerificationStatus;
    events:                         Array<ICPStateEventRecord>;
    milestoneComparisons:           Array<ICPMilestoneComparison>;
    findings:                       Array<IEVFinding>;
}

export interface IEVDirectionReconciliationVerification {
    direction:                      "charge" | "discharge";
    stationEnergy?:                 chargyInterfaces.WattHour | undefined;
    evEnergy?:                      chargyInterfaces.WattHour | undefined;
    evAuxiliaryEnergy?:             chargyInterfaces.WattHour | undefined;
    difference?:                    chargyInterfaces.WattHour | undefined;
    interval?: { begin: string; end: string } | undefined;
    residual?: chargyInterfaces.WattHour | undefined;
    uncertaintyBound?: chargyInterfaces.WattHour | undefined;
    metrology?: IMetrologicalBalance;
    dccBalance?: IDCCBackedEnergyBalanceResult | undefined;
    verdict?: "withinTolerance" | "deviation" | "unknown" | undefined;
    declaredVerdict?: IEVReconciliationDirectionSummary["verdict"];
    declaredResidual?:              chargyInterfaces.WattHour | undefined;
    independentOfEVSE:              boolean;
    calibrated:                     boolean;
    status:                         EVVerificationStatus;
    findings:                       Array<IEVFinding>;
}

export interface IEVReconciliationVerificationResult {
    status:                         EVVerificationStatus;
    charge?:                        IEVDirectionReconciliationVerification | undefined;
    discharge?:                     IEVDirectionReconciliationVerification | undefined;
    auxiliaryEnergy?:               chargyInterfaces.WattHour              | undefined;
    findings:                       Array<IEVFinding>;
}

export interface IDualCTRSessionComparison {
    sessionId:                      string;
    status?: EVVerificationStatus;
    confirmationConflicts?: Array<{ confirmationId: string; station: IEVConfirmation[]; vehicle: IEVConfirmation[] }>;
    matchedInBoth:                  boolean;
    omittedConfirmationIds:         Array<string>;
    omittedRejectionIds:            Array<string>;
    conflictingStationReadings:     Array<string>;
    findings:                       Array<IEVFinding>;
}

export interface IDualCTRMergeResult {
    status:                         EVVerificationStatus;
    originals?: Record<"station" | "vehicle", {
        document: IDocumentSignaturesResult;
        sessions: Array<{ sessionId: string; verification?: IEVSessionVerificationResult | undefined }>;
    }>;
    mergedCTR:                      unknown;
    sessionComparisons:             Array<IDualCTRSessionComparison>;
    findings:                       Array<IEVFinding>;
}

export interface IEVSessionVerificationResult {
    status:                         EVVerificationStatus;
    electricVehicleId?:             string | undefined;
    vehicleResolved?:               boolean | undefined;
    clockComparisonResults:         Array<IClockComparisonSeriesVerificationResult>;
    stationToMeterOffset?:          chargyInterfaces.Second                        | undefined;
    evMeasurementResults:           Array<IEVMeasurementSeriesVerificationResult>;
    evConfirmationResults?:         Array<IEVConfirmationVerificationResult>       | undefined;
    scheduledReadingResults?:       Array<IScheduledReadingVerificationResult>     | undefined;
    controlPilotResult?:            ICPSessionEventsVerificationResult             | undefined;
    reconciliationResult?:          IEVReconciliationVerificationResult            | undefined;
    dccVerification?:               ISessionDCCVerificationResult                  | undefined;
    findings:                       Array<IEVFinding>;
}

//#endregion
