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

import type {
    DCCBindingStatus,
    DCCContentBasis,
    DCCSchemaStatus,
    DCCSignatureIntegrity,
    DCCSignerTrust,
    DCCVerificationOutcome,
    IDCCDeclaredMeterReference
} from "./DCCVerification";

export interface IMeasurementDetailField {
    readonly label:        string;
    readonly value?:       string;
    readonly statusItems?: readonly string[];
    readonly lines?:       readonly string[];
    readonly hexSlice:     string;
}

export type MeasurementPlainTextModel =
    | {
        readonly kind:    "fields";
        readonly header?: string;
        readonly rows:    readonly IMeasurementDetailField[];
      }
    | {
        readonly kind:                   "ocmf";
        readonly header:                 string;
        readonly raw:                    string;
        readonly payload:                unknown;
        readonly signature:              unknown;
        readonly payloadLabelResolver:   (path: string, key: string) => string;
        readonly signatureLabelResolver: (path: string, key: string) => string;
      }
    | {
        readonly kind:    "preformatted";
        readonly header?: string;
        readonly text:    string;
      }
    | {
        readonly kind:    "text";
        readonly header?: string;
        readonly text:    string;
      };

export interface IMeasurementPublicKeySignature {
    readonly valid:      boolean;
    readonly signer:     string;
    readonly clickable?: boolean;
}

export interface IMeasurementPublicKeyModel {
    readonly header?:     string;
    readonly kind:        "plain" | "leadingFour" | "derXY";
    readonly value:       string;
    readonly fallback?:   string;
    readonly x?:          string;
    readonly y?:          string;
    readonly signatures?: readonly IMeasurementPublicKeySignature[];
}

export interface IMeasurementExpectedSignatureModel {
    readonly header?:     string;
    readonly kind:        "plain" | "rs" | "derRS";
    readonly value?:      string;
    readonly valueLabel?: string;
    readonly r?:          string;
    readonly s?:          string;
    readonly prefixR?:    string;
    readonly prefixS?:    string;
}

export interface IMeasurementVerificationBadge {
    readonly valid: boolean;
    readonly text:  string;
}

export interface IMeasurementDetailModel {
    readonly intro: {
        readonly methodName:      string;
        readonly cryptoAlgorithm: string;
        readonly template:        string;
    };
    readonly plainText:          MeasurementPlainTextModel;
    readonly hashedPlainText: {
        readonly header?: string;
        readonly value:   string;
    };
    readonly publicKey?:         IMeasurementPublicKeyModel;
    readonly expectedSignature?: IMeasurementExpectedSignatureModel;
    readonly signatureCheck?:    IMeasurementVerificationBadge;
}

/** DOM-free, language-neutral summary of a single verified or rejected meter DCC (consumed by ChargyGUI.TS). */
export interface IDCCMeterDetailSummary {
    readonly role:                           "station" | "vehicle";
    readonly meterId:                        string;
    readonly status:                         DCCVerificationOutcome;
    readonly binding:                        DCCBindingStatus;
    readonly schema:                         DCCSchemaStatus;
    readonly signature:                      DCCSignatureIntegrity;
    readonly signer:                         DCCSignerTrust;
    readonly contentBasis:                   DCCContentBasis;
    readonly trusted:                        boolean;
    readonly sha256:                         string | null;
    readonly certificateId:                  string | null;
    readonly schemaVersion:                  string | null;
    readonly laboratoryName:                 string | null;
    readonly laboratoryCode:                 string | null;
    readonly beginPerformanceDate:           string | null;
    readonly endPerformanceDate:             string | null;
    readonly validUntilDate:                 string | null;
    readonly signatureAlgorithms:            readonly string[];
    readonly isHybridProtected:              boolean;
    readonly isQuantumResistant:             boolean;
    readonly matchedItemIdentifications:     readonly string[];
    readonly matchedModel:                   string | null;
    readonly matchedFirmwareVersions:        readonly string[];
    readonly calibratedRangesCount:          number;
    readonly rangeViolationsCount:           number;
    readonly uncertaintyConsistent:          boolean;
    readonly chargeRelativeUncertainty?:     string;
    readonly chargeAbsoluteUncertaintyJoules?: string;
    readonly chargeCoverageFactor?:          string;
    readonly chargeSystematicBiasPercent?:   string;
    readonly dischargeRelativeUncertainty?:  string;
    readonly dischargeAbsoluteUncertaintyJoules?: string;
    readonly dischargeCoverageFactor?:       string;
    readonly dischargeSystematicBiasPercent?: string;
    readonly v2gRoundTripBiasPercent?:       string;
    readonly cableResistance?:               string;
    readonly findingCodes:                   readonly string[];
}

/** DOM-free, language-neutral summary of a per-direction DCC-backed GUM energy balance (consumed by ChargyGUI.TS). */
export interface IDCCEnergyBalanceDetailSummary {
    readonly direction:                      "charge" | "discharge";
    readonly stationDCCTrusted:              boolean;
    readonly vehicleDCCTrusted:              boolean;
    readonly decision:                       "conforming" | "nonConforming" | "indeterminate" | "notEvaluated";
    readonly reason:                         string;
    readonly residual:                       string | null;
    readonly residualKWh:                    string | null;
    readonly combinedStandardUncertainty:    string | null;
    readonly combinedStandardUncertaintyKWh: string | null;
    readonly expandedUncertainty:            string | null;
    readonly expandedUncertaintyKWh:         string | null;
    readonly estimatedStationSystematicBiasKWh?: string;
    readonly biasCorrectedResidualKWh?:      string;
    readonly findingCodes:                   readonly string[];
}

/** DOM-free, language-neutral summary of a 4-wire DC cable / HPC connector resistance check (consumed by ChargyGUI.TS). */
export interface IDCCConnectorCheckDetailSummary {
    readonly status:                         "withinCalibratedBounds" | "degraded";
    readonly calibratedResistance:           string;
    readonly observedResistance:             string;
    readonly excessResistanceOhm:            string;
    readonly peakExcessHeatPowerWatts?:      string;
    readonly estimatedUncompensatedLossKWh?: string;
}

/** DOM-free, language-neutral presentation model for PTB DCC v3.4.0 session verification results (consumed by ChargyGUI.TS). */
export interface IDCCSessionDetailSummary {
    readonly status:                         "verified" | "warning" | "invalid" | "not-evaluated";
    readonly declaredMeters:                 readonly IDCCDeclaredMeterReference[];
    readonly totalMetersCount:               number;
    readonly verifiedMetersCount:            number;
    readonly quantumResistantMetersCount:    number;
    readonly hybridProtectedMetersCount:     number;
    readonly meters:                         readonly IDCCMeterDetailSummary[];
    readonly chargeBalance?:                 IDCCEnergyBalanceDetailSummary;
    readonly dischargeBalance?:              IDCCEnergyBalanceDetailSummary;
    readonly connectorCheck?:                IDCCConnectorCheckDetailSummary;
    readonly findingCodes:                   readonly string[];
}

/** DOM-free presentation model for CTR-EV session verification results (consumed by ChargyGUI.TS). */
export interface IEVSessionDetailSummary {
    readonly status:                    "valid" | "unsigned" | "warning" | "invalid";
    readonly electricVehicleId?:        string;
    readonly clockSeriesCount:          number;
    readonly stationToMeterOffset?:     string;
    readonly evSeriesCount:             number;
    readonly confirmationsCount:        number;
    readonly acceptedConfirmations:     number;
    readonly rejectedConfirmations:     number;
    readonly acknowledgedConfirmations: number;
    readonly scheduledReadingsCount:    number;
    readonly controlPilotEventsCount:   number;
    readonly dcc?:                      IDCCSessionDetailSummary;
    readonly findingCodes:              readonly string[];
}
