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

// Turns the OCMF documents of a charging session into a charge transparency record.

import { sha256 as sha256Sync } from '@noble/hashes/sha2.js';
import { Decimal } from 'decimal.js';
import type { Chargy } from './chargy';
import * as chargyInterfaces from './interfaces/chargyInterfaces';
import * as chargyLib from './interfaces/chargyLib';
import { canonicalJSONStringify } from './interfaces/CryptoUtils';
import { ocmfBonnTariffToChargingTariff, tryParseOCMFBonnTariffText } from './OCMF_BET_TariffTextExtension';
import {
    type IOCMFChargeTransparencyRecord,
    type IOCMFCTRExtensions,
    type IOCMFJSONDocument,
    type IOCMFMeasurement,
    type IOCMFReading,
    OCMFTransactionTypes,
    TimeStatusTypes
} from './OCMFTypes';

export function tryToParseOCMFv1_0(chargy: Chargy,
                                   OCMFJSONDocuments:  IOCMFJSONDocument[],
                                   ContainerInfos?:    chargyInterfaces.IContainerInfos)

    : IOCMFChargeTransparencyRecord |
      chargyInterfaces.ISessionCryptoResult

{

    try
    {

        //#region Container infos, e.g. from a surrounding SAFE XML container

        // The container infos are optional and provided by the surrounding
        // container parsers (SAFE XML, OCPI, chargeIT, ...). They describe
        // the charging station, EVSE and connector of the charging session
        // and will be merged into the resulting charge transparency record.
    //    const containerInfos       = chargyLib.asJSONObject(ContainerInfos) ?? {};
    //    const chargingStationInfo  = chargyLib.asJSONObject(containerInfos["chargingStation"]) as chargyInterfaces.IChargingStation | undefined;
    //    const evseInfo             = chargyLib.asJSONObject(containerInfos["EVSE"]);
        // const connectorInfo        = chargyLib.asJSONObject(containerInfos["connector"]);
        // const energyMeterInfo      = chargyLib.asJSONObject(containerInfos["energyMeter"]);

        // const chargingStationId    = chargyLib.asString(containerInfos["ChargingStationId"])
        //                                  ?? chargyLib.asString(chargingStationInfo?.["@id"])
        //                                  ?? "DE*GEF*STATION*CHARGY*1";

    //    const evseId               = chargyLib.asString(containerInfos["EVSEId"])
    //                                     ?? chargyLib.asString(evseInfo?.["@id"])
    //                                     ?? "DE*GEF*EVSE*CHARGY*1";

        // const stationDescription   = chargyLib.asJSONObject(chargingStationInfo?.["description"]) as chargyInterfaces.I18NString | undefined;
        // const evseDescription      = chargyLib.asJSONObject(evseInfo?.["description"])            as chargyInterfaces.I18NString | undefined;

        const containerChargingStation = ContainerInfos?.chargingStations?.[0];
        const containerEVSE            = containerChargingStation?.EVSEs?.[0] ?? ContainerInfos?.EVSEs?.[0];
        const containerConnector       = containerEVSE?.connectors?.[0]       ?? ContainerInfos?.connectors?.[0];

        //#endregion

        const firstOCMDJSONDocument = chargyLib.getFirstArrayElement(OCMFJSONDocuments, "Missing first OCMF JSON document");

        // if (firstOCMDJSONDocument != undefined)
        // {

            //#region General Information

            const formatVersion                 = firstOCMDJSONDocument.payload.FV;
            const gatewayInformation            = firstOCMDJSONDocument.payload.GI ?? firstOCMDJSONDocument.payload.VI;
            const gatewaySerial                 = firstOCMDJSONDocument.payload.GS;
            const gatewayVersion                = firstOCMDJSONDocument.payload.GV ?? firstOCMDJSONDocument.payload.VV;

            //#endregion

            //#region Pagination

            const paging                        = firstOCMDJSONDocument.payload.PG;

            //#endregion

            //#region Meter Identification

            const meterVendor                   = firstOCMDJSONDocument.payload.MV;
            const meterModel                    = firstOCMDJSONDocument.payload.MM;
            const meterSerial                   = firstOCMDJSONDocument.payload.MS;
            const effectiveMeterSerial          = meterSerial ?? gatewaySerial;
            const meterFirmware                 = firstOCMDJSONDocument.payload.MF;

            //#endregion

            //#region User Assignment

            const identificationStatus          = firstOCMDJSONDocument.payload.IS;
            const identificationLevel           = firstOCMDJSONDocument.payload.IL;
            const identificationFlags           = firstOCMDJSONDocument.payload.IF;
            const identificationType            = firstOCMDJSONDocument.payload.IT;
            const identificationData            = firstOCMDJSONDocument.payload.ID;
            const tariffText                    = firstOCMDJSONDocument.payload.TT;
            const tariffTextInterpretation      = typeof tariffText === "string"
                                                      ? tryParseOCMFBonnTariffText(tariffText)
                                                      : undefined;
            const chargingTariff: chargyInterfaces.IChargingTariff | undefined = typeof tariffText === "string" && tariffText.length > 0
                                                                                      ? tariffTextInterpretation !== undefined
                                                                                            ? ocmfBonnTariffToChargingTariff(tariffTextInterpretation)
                                                                                            : { "@id": tariffText }
                                                                                      : undefined;

            //#endregion

            //#region EVSE Metrologic parameters

            const controllerFirmwareVersion     = firstOCMDJSONDocument.payload.CF;
            const lossCompensation              = firstOCMDJSONDocument.payload.LC;
            const signedCable: chargyInterfaces.ICable | undefined = lossCompensation !== undefined &&
                                                                        typeof lossCompensation.LR === "number" &&
                                                                        Number.isFinite(lossCompensation.LR) &&
                                                                        typeof lossCompensation.LU === "string" &&
                                                                        lossCompensation.LU.length > 0
                                                                            ? {
                                                                                  ...(typeof lossCompensation.LN === "string"
                                                                                          ? { lossCompensation: lossCompensation.LN }
                                                                                          : {}),
                                                                                  ...(typeof lossCompensation.LI === "number"
                                                                                          ? { lossCompensationId: lossCompensation.LI.toString() }
                                                                                          : {}),
                                                                                  resistance:     lossCompensation.LR,
                                                                                  resistanceUnit: lossCompensation.LU
                                                                              }
                                                                            : undefined;

            //#endregion

            //#region Assignment of the Charge Point

            const chargePointIdType             = firstOCMDJSONDocument.payload.CT;
            const chargePointId                 = firstOCMDJSONDocument.payload.CI;

            let signedChargingStationId: string | undefined;
            let signedEVSEId:            string | undefined;
            let signedConnectorId:       string | undefined;

            if (typeof chargePointId === "string" && chargePointId.trim().length > 0)
            {
                const normalizedChargePointId = chargePointId.trim();

                switch (chargePointIdType?.toUpperCase())
                {

                    case undefined:
                        break;

                    case "EVSEID":
                        signedEVSEId = normalizedChargePointId;
                        break;

                    case "CBIDC": {
                        const cbidcMatch = /^(\S+)\s+(\S+)$/.exec(normalizedChargePointId);
                        if (cbidcMatch?.[1] !== undefined && cbidcMatch[2] !== undefined)
                        {
                            signedChargingStationId = cbidcMatch[1];
                            signedConnectorId       = cbidcMatch[2];
                        }
                        break;
                    }

                }
            }

            //#endregion

            if (chargyLib.isOptionalString          (formatVersion)            &&
                chargyLib.isOptionalString          (gatewayInformation)       &&
                chargyLib.isOptionalString          (gatewaySerial)            &&
                chargyLib.isOptionalString          (gatewayVersion)           &&

                chargyLib.isMandatoryString         (paging)                   &&

                chargyLib.isOptionalString          (meterVendor)              &&
                chargyLib.isOptionalString          (meterModel)               &&
                // OCMF 1.0 table 3 lists MS as 1..1, but the later "Relation of Serial Numbers,
                // Charge Point and Public Key" section makes the serial-number fields conditionally
                // mandatory. KEBA KCP30 records identify the signing gateway via GS and omit MS.
                // Therefore we keep meterSerial and gatewaySerial separate, but require at least one
                // usable serial number for the CTR meter identity.
                chargyLib.isMandatoryString         (effectiveMeterSerial)     &&
                chargyLib.isOptionalString          (meterFirmware)            &&

                // OCMF 1.x uses boolean IS values. OCMF 0.1 SAFE reference data used status strings
                // such as "VERIFIED", so accept both forms and preserve the original value in the CTR.
                (chargyLib.isMandatoryBoolean       (identificationStatus) ||
                 chargyLib.isMandatoryString        (identificationStatus))    &&
                chargyLib.isOptionalString          (identificationLevel)      &&
                //chargyLib.isMandatoryArrayOfStrings (identificationFlags)      &&
                chargyLib.isOptionalArrayOfStrings  (identificationFlags)      &&  // Note: Some vendors do not use this MANDATORY field!
                // IT is 1..1 in the user-assignment table for transaction records. Some OCMF 1.0
                // implementations omit it when no user is assigned (IS=false, ID empty). We tolerate
                // this vendor compatibility case instead of rejecting otherwise valid signatures.
                chargyLib.isOptionalString          (identificationType)       &&
                chargyLib.isOptionalString          (identificationData)       &&
                chargyLib.isOptionalString          (tariffText)               &&

                chargyLib.isOptionalString          (controllerFirmwareVersion) &&
                chargyLib.isOptionalJSONObject      (lossCompensation)         &&

                chargyLib.isOptionalString          (chargePointIdType)        &&
                chargyLib.isOptionalString          (chargePointId))
            {

                //#region Validate pagination and transaction type

                const paginationPrefix              = paging.length > 0
                                                          ? paging.charAt(0).toLowerCase()
                                                          : null;
                const transactionType               = paginationPrefix === 't'
                                                          ? OCMFTransactionTypes.transaction
                                                          : paginationPrefix === 'f'
                                                                ? OCMFTransactionTypes.fiscal
                                                                : OCMFTransactionTypes.undefined;
                const pagination                    = paging.length > 1
                                                          ? chargyLib.parseNumber(paging.substring(1))
                                                          : null;

                if (transactionType === OCMFTransactionTypes.undefined) return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:   chargy.GetMultilanguageText("The given OCMF data does not have a valid transaction type!"),
                    certainty: 0
                }

                if (!chargyLib.isMandatoryNumber(pagination)) return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:   chargy.GetMultilanguageText("The given OCMF data does not have a valid pagination counter!"),
                    certainty: 0
                }

                //#endregion

                if (firstOCMDJSONDocument.payload.RD.length == 0) return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:   chargy.GetMultilanguageText("Each OCMF data set must have at least one meter reading!"),
                    certainty: 0
                }

                // OCMF carries no session identifier of its own, so one is derived from
                // the documents themselves: reproducible, because verifying the same
                // record twice has to produce the same report, and still distinct for
                // two different records.
                //
                // Deliberately not IOCMFJSONDocument.hashValue, which looks like the
                // obvious candidate but follows the signature algorithm: it is SHA-384
                // or SHA-512 for some, and an empty string for Ed25519, Ed448 and
                // ML-DSA, which sign the message directly instead of a digest.
                //
                // Hashed over the canonical form of the parsed payload and signature,
                // not over the document text. That text carries formatting the record
                // does not: DZG data arrives as pretty-printed JSON spanning dozens of
                // lines, so a checkout that rewrites line endings, which is the default
                // on Windows, gave an otherwise identical record a different identifier.
                // Signature verification never noticed, because it canonicalizes the
                // payload before checking.
                //
                // Deliberately not IOCMFJSONDocument.hashValue, which looks like the
                // obvious candidate but follows the signature algorithm: it is SHA-384
                // or SHA-512 for some, and an empty string for Ed25519, Ed448 and
                // ML-DSA, which sign the message directly instead of a digest.
                //
                // @noble/hashes is used rather than chargyLib.sha256 because this
                // method is synchronous while the latter returns a promise.
                const sessionId = "OCMF-" + chargyLib.bytesToHex(
                                                sha256Sync(
                                                    new TextEncoder().encode(
                                                        OCMFJSONDocuments.map(
                                                            ocmfJSONDocument => canonicalJSONStringify({
                                                                payload:    ocmfJSONDocument.payload,
                                                                signature:  ocmfJSONDocument.signature
                                                            })
                                                        ).join("\n")
                                                    )
                                                )
                                            );

                const CTR:IOCMFChargeTransparencyRecord = {

                    "@id":       sessionId,
                    "@context":  "https://open.charging.cloud/contexts/CTR+json",
                    //"@context":  [ "https://open.charging.cloud/contexts/CTR+json", "https://open.charging.cloud/contexts/CTR_OCMF+json" ],
                    "begin":     "?",
                    "end":       "?",
                    "description": {
                        "de":        "Alle OCMF-Ladevorgänge"
                    },

                    "contract": {
                        "@id":          identificationData ?? "?",
                        "type":         identificationType ?? "?"
                    },

                    "chargingTariffs": chargingTariff !== undefined
                                            ? [ chargingTariff ]
                                            : undefined,

                    "ocmf": {
                        "formatVersion":                  formatVersion,
                        "gatewayInformation":             gatewayInformation,
                        "gatewaySerial":                  gatewaySerial,
                        "gatewayVersion":                 gatewayVersion,
                        "meterVendor":                    meterVendor,
                        "meterModel":                     meterModel,
                        "meterSerial":                    meterSerial,
                        "meterFirmware":                  meterFirmware,
                        "tariffText":                     tariffText,
                        "tariffTextInterpretation":       tariffTextInterpretation,
                        "controllerFirmwareVersion":      controllerFirmwareVersion,
                        "lossCompensation":               lossCompensation,
                        "chargePointIdentificationType":  chargePointIdType,
                        "chargePointIdentification":      chargePointId
                    },

                //    "chargingStationOperators": [{

                    // "chargingPools":  [{
                    //     "@id":                      "DE*GEF*POOL*CHARGY*1",
                    //     "description":              { "en": "GraphDefined CHARGY Virtual Charging Pool 1" },

                    //     "chargingStations": [{
                    //         "@id":                      chargingStationId,
                    //         "description":              stationDescription && Object.keys(stationDescription).length > 0
                    //                                         ? stationDescription
                    //                                         : { "en": "GraphDefined CHARGY Virtual Charging Station 1" },
                    //         // "firmware": {
                    //         //     "version":              chargyLib.asString(chargingStationInfo?.["softwareVersion"])
                    //         //                                 ?? chargyLib.asString(chargingStationInfo?.["firmwareVersion"])
                    //         // },
                    //         "geoLocation":              chargyLib.asJSONObject(chargingStationInfo?.["geoLocation"]) as chargyInterfaces.IGeoLocation | undefined,
                    //         "address":                  chargyLib.asJSONObject(chargingStationInfo?.["address"])     as chargyInterfaces.IAddress     | undefined,

                    //         "EVSEs": [{
                    //             "@id":                      evseId,
                    //             "description":              evseDescription && Object.keys(evseDescription).length > 0
                    //                                             ? evseDescription
                    //                                             : { "en": "GraphDefined CHARGY Virtual EVSE 1" },
                    //             "connectors":               connectorInfo
                    //                                             ? [{
                    //                                                   "type":    chargyLib.asString(connectorInfo["type"])   ?? "",
                    //                                                   "cable": {
                    //                                                       "length":  chargyLib.asNumber(connectorInfo["length"]) ?? 0,
                    //                                                       "looses":  chargyLib.asNumber(connectorInfo["looses"]) ?? 0
                    //                                                   }
                    //                                               }]
                    //                                             : [],
                    //             "energyMeters": [{
                    //                 "@id":                          effectiveMeterSerial,
                    //                 // The signed OCMF payload values always win,
                    //                 // the container infos only fill the gaps!
                    //                 "manufacturer": {
                    //                         "name":   meterVendor   ?? chargyLib.asString(energyMeterInfo?.["manufacturer"]),
                    //                         "contact":  {
                    //                             "web":    chargyLib.asString(energyMeterInfo?.["manufacturerURL"])
                    //                         }
                    //                 },
                    //                 "model": {
                    //                     "name":                     meterModel    ?? chargyLib.asString(energyMeterInfo?.["model"]),
                    //                     "url":                                       chargyLib.asString(energyMeterInfo?.["modelURL"])
                    //                 },
                    //                 "hardware": {
                    //                     "revision":                 chargyLib.asString(energyMeterInfo?.["hardwareVersion"])
                    //                 },
                    //                 "firmware": {
                    //                     "version":                  meterFirmware ?? chargyLib.asString(energyMeterInfo?.["firmwareVersion"])
                    //                 },
                    //                 "signatureFormat":              "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/OCMFv1.0+json",
                    //                 "publicKeys": [{
                    //                     "algorithm":                    "?",
                    //                     "encoding":                     "?",
                    //                     "format":                       "?",
                    //                     "value":                        "?",
                    //                 }]
                    //             }]

                    //         }],

                    //     }]

                    // }],

                    "chargingSessions": [{

                        "@id":                  sessionId,
                        "@context":             "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json",
                        "begin":                "?",
                        "end":                  "?",
                        "chargingStationId":    signedChargingStationId,
                        "EVSEId":               signedEVSEId,
                        "ConnectorId":          signedConnectorId,
                        "tariffId":             chargingTariff?.["@id"],
                        "chargingTariffs":      chargingTariff !== undefined
                                                    ? [ chargingTariff ]
                                                    : undefined,

                        "authorizationStart": {
                            "@id":                     identificationData ?? "?",
                            "type":                    identificationType ?? "?",
                            "identificationStatus":    identificationStatus,
                            "identificationLevel":     identificationLevel,
                            "identificationFlags":     identificationFlags ?? []   // Note: The OCMF documentation expects an empty array!
                        },

                        "measurements": [ ]

                    }],

                    "certainty":        1

                };

                const resolvedChargingStationId = signedChargingStationId ?? containerChargingStation?.["@id"];

                if (resolvedChargingStationId !== undefined)
                {
                    const matchingContainerStation = containerChargingStation?.["@id"] === resolvedChargingStationId
                                                         ? containerChargingStation
                                                         : undefined;
                    const resolvedChargingStation: chargyInterfaces.IChargingStation = {
                        ...(matchingContainerStation ?? { "@id": resolvedChargingStationId }),
                        ...(controllerFirmwareVersion !== undefined
                                ? {
                                      firmware: {
                                          ...matchingContainerStation?.firmware,
                                          version: controllerFirmwareVersion
                                      }
                                  }
                                : {})
                    };

                    CTR.chargingStations = [
                        resolvedChargingStation,
                        ...(ContainerInfos?.chargingStations?.filter(station => station["@id"] !== resolvedChargingStationId) ?? [])
                    ];

                    if (CTR.chargingSessions?.[0] !== undefined)
                    {
                        CTR.chargingSessions[0].chargingStationId ??= resolvedChargingStationId;
                        CTR.chargingSessions[0].chargingStation    = resolvedChargingStation;
                    }
                }
                else if (ContainerInfos?.chargingStations !== undefined)
                    CTR.chargingStations = ContainerInfos.chargingStations;

                if (containerEVSE              !== undefined &&
                    CTR.chargingSessions?.[0]  !== undefined)
                {

                    const chargingSession = CTR.chargingSessions[0];
                    chargingSession.EVSEId ??= containerEVSE["@id"];

                    if (chargingSession.EVSEId === containerEVSE["@id"])
                    {

                        // What the signed payload states about the meter wins; the
                        // container only fills what the payload leaves open, such as
                        // the manufacturer URL or the hardware revision, which OCMF
                        // has no field for.
                        const containerEnergyMeter = containerEVSE.energyMeters?.[0];

                        const resolvedEnergyMeter: chargyInterfaces.IEnergyMeter | undefined =
                            containerEnergyMeter !== undefined || meterSerial !== undefined
                                ? {
                                      ...containerEnergyMeter,
                                      "@id":         meterSerial ?? containerEnergyMeter?.["@id"] ?? "",
                                      manufacturer:  {
                                                         ...containerEnergyMeter?.manufacturer,
                                                         name: meterVendor ?? containerEnergyMeter?.manufacturer?.name
                                                     },
                                      model:         {
                                                         ...containerEnergyMeter?.model,
                                                         name: meterModel ?? containerEnergyMeter?.model?.name
                                                     },
                                      firmware:      {
                                                         ...containerEnergyMeter?.firmware,
                                                         version: meterFirmware ?? containerEnergyMeter?.firmware?.version
                                                     }
                                  }
                                : undefined;

                        chargingSession.EVSE = resolvedEnergyMeter !== undefined
                                                   ? { ...containerEVSE, energyMeters: [ resolvedEnergyMeter ] }
                                                   : containerEVSE;

                    }

                }

                const resolvedConnectorId = signedConnectorId ?? containerConnector?.["@id"];

                if ((resolvedConnectorId !== undefined || signedCable !== undefined) &&
                    CTR.chargingSessions?.[0] !== undefined)
                {
                    const matchingContainerConnector = containerConnector?.["@id"] === resolvedConnectorId
                                                           ? containerConnector
                                                           : undefined;
                    const resolvedConnector: chargyInterfaces.IConnector = {
                        ...matchingContainerConnector,
                        ...(resolvedConnectorId !== undefined
                                ? { "@id": resolvedConnectorId }
                                : {}),
                        ...(signedCable !== undefined
                                ? {
                                      cable: {
                                          ...matchingContainerConnector?.cable,
                                          ...signedCable
                                      }
                                  }
                                : {})
                    };
                    const chargingSession = CTR.chargingSessions[0];
                    chargingSession.ConnectorId ??= resolvedConnectorId;
                    chargingSession.Connector    = resolvedConnector;
                }

                const measurementsByKey = new Map<string, IOCMFMeasurement>();

                for (const ocmfJSONDocument of OCMFJSONDocuments)
                {

                    // Every document carries its own pagination counter (PG). The
                    // readings of a document are shown with that document's counter,
                    // not with the counter of the first document of the session.
                    const documentPaging          = typeof ocmfJSONDocument.payload.PG === "string"
                                                        ? ocmfJSONDocument.payload.PG
                                                        : "";
                    const documentPagingPrefix    = documentPaging.length > 0
                                                        ? documentPaging.charAt(0).toLowerCase()
                                                        : null;
                    const documentTransactionType = documentPagingPrefix === 't'
                                                        ? OCMFTransactionTypes.transaction
                                                        : documentPagingPrefix === 'f'
                                                              ? OCMFTransactionTypes.fiscal
                                                              : OCMFTransactionTypes.undefined;
                    const documentPagination      = documentPaging.length > 1
                                                        ? chargyLib.parseNumber(documentPaging.substring(1))
                                                        : null;

                    if (documentTransactionType === OCMFTransactionTypes.undefined) return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   chargy.GetMultilanguageText("The given OCMF data does not have a valid transaction type!"),
                        certainty: 0
                    }

                    if (!chargyLib.isMandatoryNumber(documentPagination)) return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   chargy.GetMultilanguageText("The given OCMF data does not have a valid pagination counter!"),
                        certainty: 0
                    }

                    let inheritedReading: Partial<IOCMFReading> = {};

                    for (const reading of ocmfJSONDocument.payload.RD)
                    {

                        //#region Data

                        // OCMF allows fields with the same value as the previous reading to be omitted,
                        // but only within the same signed OCMF record. KEBA KCP30 OCMF 1.0 data uses this
                        // for the third reading in a record: it contains a different OBIS value, but omits
                        // TM/TX/EF/ST. Treating such readings as invalid or skipping them would lose a
                        // signed value even though the standard describes this carry-forward rule.
                        const effectiveReading       = { ...inheritedReading, ...reading };

                        const time                   = effectiveReading.TM;
                        const transaction            = effectiveReading.TX;
                        const readingValue           = effectiveReading.RV;
                        const readingIdentification  = effectiveReading.RI;
                        const readingUnit            = effectiveReading.RU;
                        const readingCurrentType     = effectiveReading.RT;
                        const cumulatedLoss          = effectiveReading.CL;
                        const errorIndex             = effectiveReading.EI;
                        const errorFlags             = effectiveReading.EF;
                        const status                 = effectiveReading.ST;

                        inheritedReading = effectiveReading;

                        //#endregion

                        if (chargyLib.isMandatoryString  (time)                  &&
                            chargyLib.isOptionalString   (transaction)           &&
                            chargyLib.isMandatoryDecimal (readingValue)          &&   // Note: Some vendors use a JSON string here!
                            chargyLib.isOptionalString   (readingIdentification) &&
                            chargyLib.isMandatoryString  (readingUnit)           &&
                            chargyLib.isOptionalString   (readingCurrentType)    &&
                         //   chargyLib.isOptionalDecimal  (cumulatedLoss)         &&
                            chargyLib.isOptionalNumber   (errorIndex)             &&
                            chargyLib.isOptionalString   (errorFlags)            &&
                            chargyLib.isMandatoryString  (status))
                        {

                            //#region Meter Reading Validation

                            const timeSplit           = time.split(" ");

                            if (timeSplit.length != 2) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time format!"),
                                certainty: 0
                            }

                            const timeRegEx           = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2},\d{3}[+-]\d{4}$/;
                            const timeStamp           = timeSplit[0];

                            if (!chargyLib.isMandatoryString (timeStamp) || !timeRegEx.test(timeStamp)) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
                                certainty: 0
                            }

                            const timeStampISO8601    = convertToISO8601(timeStamp);
                            const timeSyncText        = timeSplit[1];
                            let   timeSync            = TimeStatusTypes.unknown;

                            if (!chargyLib.isMandatoryString (timeSyncText) || !["U", "I", "S", "R"].includes(timeSyncText)) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
                                certainty: 0
                            }

                            switch (timeSyncText) {

                                case "U":
                                    timeSync = TimeStatusTypes.unknown;
                                    break;

                                case "I":
                                    timeSync = TimeStatusTypes.informative;
                                    break;

                                case "S":
                                    timeSync = TimeStatusTypes.syncronized;
                                    break;

                                case "R":
                                    timeSync = TimeStatusTypes.relative;
                                    break;

                                default:
                                    return {
                                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                        message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
                                        certainty: 0
                                    }

                            }

                            if (transaction != null && transaction.length > 0 && !["B", "C", "X", "E", "L", "R", "A", "P", "S", "T"].includes(transaction)) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid transaction type!"),
                                certainty: 0
                            }

                            if (!["kWh", "Wh", "mOhm", "uOhm"].includes(readingUnit)) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid current type!"),
                                certainty: 0
                            }

                            if (readingCurrentType != null && readingCurrentType.length > 0 && !["AC", "DC"].includes(readingCurrentType)) return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   chargy.GetMultilanguageText("The given OCMF meter value does not have a valid current type!"),
                                certainty: 0
                            }

                            //#endregion

                            if (CTR.chargingSessions?.[0]?.begin === "?")
                                CTR.chargingSessions[0].begin = timeStampISO8601;

                            if (CTR.chargingSessions?.[0] !== undefined)
                                CTR.chargingSessions[0].end = timeStampISO8601;

                            const measurementKey = [
                                readingIdentification ?? "?",
                                readingUnit,
                                readingCurrentType ?? ""
                            ].join("|");

                            let measurement = measurementsByKey.get(measurementKey);

                            if (measurement == null)
                            {

                                measurement = {
                                    "name":            chargyLib.OBIS2MeasurementName(readingIdentification ?? ""),
                                    "scale":           0,
                                    "energyMeterId":   effectiveMeterSerial,
                                    "@context":        "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/OCMFv1.0+json",
                                    "obis":            readingIdentification ?? "?",   // OBIS: "1-b:1.8.0"
                                    "unit":            readingUnit,                    // "kWh"
                                    "currentType":     readingCurrentType,             // "AC"
                                    "values":          []
                                };

                                measurementsByKey.set(measurementKey, measurement);

                                const firstChargingSession = CTR.chargingSessions?.[0];
                                if (firstChargingSession !== undefined)
                                    firstChargingSession.measurements.push(measurement);

                            }

                            measurement.values.push({
                                "timestamp":           timeStampISO8601,            // "2019-06-26T08:57:44,337+0000"
                                "timeSync":            timeSync,                    // "U"|"I"|"S"|"R"
                                "transaction":         transaction,                 // "B"|"C"|"X"|"E"|"L"|"R"|"A"|"P"|"S"|"T"|null
                                "value":               new Decimal(readingValue),   // 2935.6
                                "transactionType":     documentTransactionType,     // "T"     ToDo: Serialize this to a string!
                                "pagination":          documentPagination,          // "9289"
                                "errorIndex":          errorIndex,
                                "errorFlags":          errorFlags,                  // ""
                                "cumulatedLoss":       cumulatedLoss != null && cumulatedLoss !== 0                // 0.0
                                                           ? new Decimal(cumulatedLoss)
                                                           : undefined,
                                "status":              status,                      // "G"
                                // "signatures":          [{
                                //                            "value":  ocmfJSONDocument.signature["SD"]
                                //                        }],
                                "result":              {
                                                           "status": ocmfJSONDocument.validationStatus ?? chargyInterfaces.VerificationResult.Unvalidated,
                                                           // Surface the per-document verification diagnostics on the measurement value.
                                                           ...(ocmfJSONDocument.validationErrors && ocmfJSONDocument.validationErrors.length > 0
                                                                   ? { errors: ocmfJSONDocument.validationErrors }
                                                                   : {})
                                                       },
                                "ocmfDocument":        ocmfJSONDocument
                            });

                        }

                    }
                }

                if (ContainerInfos?.warnings !== undefined)
                    CTR.warnings = (CTR.warnings ?? []).concat(ContainerInfos.warnings);


                CTR.status = (OCMFJSONDocuments.every(ocmfJSONDocument => ocmfJSONDocument.validationStatus === chargyInterfaces.VerificationResult.ValidSignature)
                                 ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                 : chargyInterfaces.SessionVerificationResult.InvalidSignature);


                if (CTR.chargingSessions        != null &&
                    CTR.chargingSessions.length  > 0    &&
                    CTR.chargingSessions[0])
                {

                    const firstChargingSession = CTR.chargingSessions[0];

                    // OCMF states no session start and end of its own, so both are taken
                    // from the readings: the earliest and the latest measured value.
                    // Ordered by instant rather than lexically, because the timestamps
                    // keep the offset the meter reported and would otherwise be sorted by
                    // their local reading, which is not the same order.
                    const measurementTimestamps = firstChargingSession.measurements.
                                                      flatMap(measurement => measurement.values).
                                                      map    (value       => value.timestamp).
                                                      filter (timestamp   => chargyLib.isMandatoryString(timestamp) &&
                                                                             !Number.isNaN(Date.parse(timestamp))).
                                                      sort   ((left, right) => Date.parse(left) - Date.parse(right));

                    const firstTimestamp = measurementTimestamps[0];
                    const lastTimestamp  = measurementTimestamps[measurementTimestamps.length - 1];

                    if (firstTimestamp !== undefined &&
                        lastTimestamp  !== undefined)
                    {
                        firstChargingSession.begin = firstTimestamp;
                        firstChargingSession.end   = lastTimestamp;
                    }

                    CTR.begin = firstChargingSession.begin;
                    CTR.end   = firstChargingSession.end;

                    return CTR;

                }

            }

        //}

    }
    catch (exception)
    {
        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   chargy.GetMultilanguageText("Invalid OCMF data: " + (exception instanceof Error ? exception.message : String(exception))),
            certainty: 0
        }
    }

    return {
        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
        certainty:  0
    }

}

/**
 * One record for all charging sessions of a file. A statement about the whole
 * record is kept only when it holds for each session: the contract and the
 * OCMF fields of one session must not appear to describe another one.
 */
export function combineOCMFRecords(Records: readonly IOCMFChargeTransparencyRecord[]): IOCMFChargeTransparencyRecord
{

    // All records come from the same parser, so equal content has the same key order.
    const distinct = <T>(values: readonly T[]): T[] =>
        [...new Map(values.map(value => [JSON.stringify({ value }), value])).values()];
    const collect  = <T>(select: (record: IOCMFChargeTransparencyRecord) => readonly T[] | undefined): T[] | undefined => {
        const values = distinct(Records.flatMap(record => select(record) ?? []));
        return values.length > 0 ? values : undefined;
    };

    const first     = chargyLib.getFirstArrayElement(Records, "Missing first OCMF record");
    const sessions  = Records.flatMap(record => record.chargingSessions ?? []);
    const contracts = distinct(Records.flatMap(record => (record["contract"] as chargyInterfaces.IContract | undefined) ?? []));
    const begins    = sessions.flatMap(session => session.begin ?? []).
                               sort((left, right) => Date.parse(left) - Date.parse(right));
    const ends      = sessions.flatMap(session => session.end ?? []).
                               sort((left, right) => Date.parse(left) - Date.parse(right));

    const extensions = Object.fromEntries(
                           Object.entries(first.ocmf ?? {}).
                                  filter(([ key, value ]) => distinct([ value, ...Records.map(
                                      record => (record.ocmf as Record<string, unknown> | undefined)?.[key])
                                  ]).length === 1)
                       ) as IOCMFCTRExtensions;

    const combined: IOCMFChargeTransparencyRecord = {
        ...first,
        "@id":               "OCMF-" + chargyLib.bytesToHex(
                                           sha256Sync(
                                               new TextEncoder().encode(
                                                   sessions.map(session => session["@id"]).join("\n")
                                               )
                                           )
                                       ),
        begin:               begins[0],
        end:                 ends.at(-1),
        chargingTariffs:     collect(({ chargingTariffs })  => chargingTariffs),
        chargingStations:    collect(({ chargingStations }) => chargingStations),
        warnings:            collect(({ warnings })         => warnings),
        ocmf:                extensions,
        chargingSessions:    sessions,
        status:              Records.every(({ status }) => status === chargyInterfaces.SessionVerificationResult.ValidSignature)
                                 ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                 : chargyInterfaces.SessionVerificationResult.InvalidSignature
    };

    if (contracts.length > 1)
    {
        delete combined["contract"];
        combined.contracts = contracts;
    }

    return combined;

}

/** Whether an entry holds something that was not read as an OCMF document. */
export function hasUnreadOCMFData(OCMFDocuments:  readonly string[],
                                  Documents:      readonly IOCMFJSONDocument[]): boolean
{

    const read = new Set(Documents.flatMap(document => document.raw ?? []));

    return OCMFDocuments.some(entry => {

        const text = entry.trim();

        if (text === "" || read.has(text))
            return false;

        let rest = text;
        for (const raw of read)
        {
            // One document can be spread over several entries.
            if (raw.includes(text))
                return false;
            rest = rest.replaceAll(raw, "");
        }

        // Text around readable documents is no document of its own.
        return rest === text || /OCMF\s*\|/.test(rest);

    });

}

export function convertToISO8601(timestamp: string): string {
    return timestamp.replace(',', '.').replace(/([+-])(\d{2})(\d{2})$/, '$1$2:$3');
}
