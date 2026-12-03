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
    readonly findingCodes:              readonly string[];
}
