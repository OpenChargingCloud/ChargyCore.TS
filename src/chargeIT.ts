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

import type { Chargy }                from './chargy'
import { Alfen }                      from './Alfen'
import { BSMCrypt01 }                 from './BSMCrypt01'
import type { IEMHMeasurementValue }  from './EMHCrypt01'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import * as chargyLib                 from './interfaces/chargyLib'
import * as chargyInterfaces          from './interfaces/chargyInterfaces'
import Decimal                        from 'decimal.js'


// A local time stamp of the old chargeIT meter value format.
interface IChargeITTimestampLocal {
    timestamp:     number;
    localOffset:   number;
    seasonOffset:  number;
}

// A single, fully validated meter value of the old chargeIT format.
interface IChargeITMeterValue {
    timestamp:      number;
    meterInfo: {
        firmwareVersion:      string;
        publicKey:            string;
        publicKeySignatures:  Array<unknown> | undefined;
        meterId:              string;
        type:                 string;
        manufacturer:         string;
    };
    transactionId:  string;
    contract: {
        type:            string;
        timestampLocal:  IChargeITTimestampLocal;
        timestamp:       number;
        id:              string;
    };
    measurementId:  string;
    measuredValue: {
        timestampLocal:  IChargeITTimestampLocal;
        value:           string;
        unit:            string;
        scale:           number;
        valueType:       string;
        unitEncoded:     number;
    };
    measurand: {
        id:    string;
        name:  string;
    };
    additionalInfo: {
        indexes: {
            timer:    number;
            logBook:  string;
        };
        status:  string;
    };
    chargePoint: {
        softwareVersion:  string | undefined;
    };
    signature:  string;
}


export class ChargeIT {

    private readonly chargy: Chargy;

    constructor(chargy:  Chargy) {
        this.chargy  = chargy;
    }

    //#region TryToParseOldChargeITMeterValuesFormat(CTR, evseId, address, geoLocation, signedMeterValues)

    public TryToParseOldChargeITMeterValuesFormat(CTR:                chargeTransparencyRecord.IChargeTransparencyRecord,
                                                  evseId:             string,
                                                  address:            chargyLib.JSONObject,
                                                  geoLocation:        chargyLib.JSONObject,
                                                  signedMeterValues:  Array<unknown>)

        : chargeTransparencyRecord.IChargeTransparencyRecord |
          chargyInterfaces.        ISessionCryptoResult

    {

        const CTRArray = new Array<IChargeITMeterValue>();

        //#region Parse Signed Meter Values

        for (const signedMeterValue of signedMeterValues)
        {

            //#region Data

            const smv = chargyLib.asJSONObject(signedMeterValue);
            if (smv === undefined)
                continue;

            const measurementId                              = smv["measurementId"];
            const timestamp                                  = smv["timestamp"];
            const transactionId                              = smv["transactionId"];
            const signature                                  = smv["signature"];

            const meterInfo                                  = chargyLib.asJSONObject(smv["meterInfo"]);
            const meterInfo_meterId                          = meterInfo?.["meterId"];
            const meterInfo_type                             = meterInfo?.["type"];
            const meterInfo_firmwareVersion                  = meterInfo?.["firmwareVersion"];
            const meterInfo_publicKey                        = meterInfo?.["publicKey"];
            const meterInfo_manufacturer                     = meterInfo?.["manufacturer"];

            const meterInfo_publicKeySignatures              = meterInfo?.["publicKeySignatures"];

            const contract                                   = chargyLib.asJSONObject(smv["contract"]);
            const contract_id                                = contract?.["id"];
            const contract_type                              = contract?.["type"];
            const contract_timestamp                         = contract?.["timestamp"];

            const contract_timestampLocal                    = chargyLib.asJSONObject(contract?.["timestampLocal"]);
            const contract_timestampLocal_timestamp          = contract_timestampLocal?.["timestamp"];
            const contract_timestampLocal_localOffset        = contract_timestampLocal?.["localOffset"];
            const contract_timestampLocal_seasonOffset       = contract_timestampLocal?.["seasonOffset"];

            const measuredValue                              = chargyLib.asJSONObject(smv["measuredValue"]);
            const measuredValue_value                        = measuredValue?.["value"];
            const measuredValue_unit                         = measuredValue?.["unit"];
            const measuredValue_scale                        = measuredValue?.["scale"];
            const measuredValue_valueType                    = measuredValue?.["valueType"];
            const measuredValue_unitEncoded                  = measuredValue?.["unitEncoded"];

            const measuredValue_timestampLocal               = chargyLib.asJSONObject(measuredValue?.["timestampLocal"]);
            const measuredValue_timestampLocal_timestamp     = measuredValue_timestampLocal?.["timestamp"];
            const measuredValue_timestampLocal_localOffset   = measuredValue_timestampLocal?.["localOffset"];
            const measuredValue_timestampLocal_seasonOffset  = measuredValue_timestampLocal?.["seasonOffset"];

            const measurand                                  = chargyLib.asJSONObject(smv["measurand"]);
            const measurand_id                               = measurand?.["id"];
            const measurand_name                             = measurand?.["name"];

            const additionalInfo                             = chargyLib.asJSONObject(smv["additionalInfo"]);
            const additionalInfo_status                      = additionalInfo?.["status"];

            const additionalInfo_indexes                     = chargyLib.asJSONObject(additionalInfo?.["indexes"]);
            const additionalInfo_indexes_timer               = additionalInfo_indexes?.["timer"];
            const additionalInfo_indexes_logBook             = additionalInfo_indexes?.["logBook"];

            const chargePoint                                = smv["chargePoint"];
            const chargePoint_softwareVersion                = chargyLib.asString(chargyLib.asJSONObject(chargePoint)?.["softwareVersion"]);

            //#endregion

            if (chargyLib.isMandatoryString     (measurementId)                             &&
                chargyLib.isMandatoryNumber     (timestamp)                                 &&
                chargyLib.isMandatoryString     (transactionId)                             &&
                chargyLib.isMandatoryString     (signature)                                 &&

                chargyLib.isMandatoryJSONObject (meterInfo)                                 &&
                chargyLib.isMandatoryString     (meterInfo_meterId)                         &&
                chargyLib.isMandatoryString     (meterInfo_type)                            &&
                chargyLib.isMandatoryString     (meterInfo_firmwareVersion)                 &&
                chargyLib.isMandatoryString     (meterInfo_publicKey)                       &&
                chargyLib.isMandatoryString     (meterInfo_manufacturer)                    &&

                chargyLib.isOptionalJSONArrayOk (meterInfo_publicKeySignatures)             &&

                chargyLib.isMandatoryJSONObject (contract)                                  &&
                chargyLib.isMandatoryString     (contract_id)                               &&
                chargyLib.isMandatoryString     (contract_type)                             &&
                chargyLib.isMandatoryNumber     (contract_timestamp)                        &&

                chargyLib.isMandatoryJSONObject (contract_timestampLocal)                   &&
                chargyLib.isMandatoryNumber     (contract_timestampLocal_timestamp)         &&
                chargyLib.isMandatoryNumber     (contract_timestampLocal_localOffset)       &&
                chargyLib.isMandatoryNumber     (contract_timestampLocal_seasonOffset)      &&

                chargyLib.isMandatoryJSONObject (measuredValue)                             &&
                chargyLib.isMandatoryString     (measuredValue_value)                       &&
                chargyLib.isMandatoryString     (measuredValue_unit)                        &&
                chargyLib.isMandatoryNumber     (measuredValue_scale)                       &&
                chargyLib.isMandatoryString     (measuredValue_valueType)                   &&
                chargyLib.isMandatoryNumber     (measuredValue_unitEncoded)                 &&

                chargyLib.isMandatoryJSONObject (measuredValue_timestampLocal)              &&
                chargyLib.isMandatoryNumber     (measuredValue_timestampLocal_timestamp)    &&
                chargyLib.isMandatoryNumber     (measuredValue_timestampLocal_localOffset)  &&
                chargyLib.isMandatoryNumber     (measuredValue_timestampLocal_seasonOffset) &&

                chargyLib.isMandatoryJSONObject (measurand)                                 &&
                chargyLib.isMandatoryString     (measurand_id)                              &&
                chargyLib.isMandatoryString     (measurand_name)                            &&

                chargyLib.isMandatoryJSONObject (additionalInfo)                            &&
                chargyLib.isMandatoryString     (additionalInfo_status)                     &&

                chargyLib.isMandatoryJSONObject (additionalInfo_indexes)                    &&
                chargyLib.isMandatoryNumber     (additionalInfo_indexes_timer)              &&
                chargyLib.isMandatoryString     (additionalInfo_indexes_logBook)            &&

                (chargePoint === undefined || (
                    chargyLib.isMandatoryJSONObject (chargePoint)                           &&
                    chargyLib.isMandatoryString     (chargePoint_softwareVersion)
                ))) {

                    CTRArray.push({
                        "timestamp":            timestamp,
                        "meterInfo": {
                            "firmwareVersion":      meterInfo_firmwareVersion,
                            "publicKey":            meterInfo_publicKey,
                            "publicKeySignatures":  chargyLib.asJSONArray(meterInfo_publicKeySignatures),
                            "meterId":              meterInfo_meterId,
                            "type":                 meterInfo_type,
                            "manufacturer":         meterInfo_manufacturer
                        },
                        "transactionId":        transactionId,
                        "contract": {
                            "type":                 contract_type,
                            "timestampLocal": {
                                "timestamp":            contract_timestampLocal_timestamp,
                                "localOffset":          contract_timestampLocal_localOffset,
                                "seasonOffset":         contract_timestampLocal_seasonOffset
                            },
                            "timestamp":            contract_timestamp,
                            "id":                   contract_id
                        },
                        "measurementId":        measurementId,
                        "measuredValue": {
                            "timestampLocal": {
                                "timestamp":            measuredValue_timestampLocal_timestamp,
                                "localOffset":          measuredValue_timestampLocal_localOffset,
                                "seasonOffset":         measuredValue_timestampLocal_seasonOffset
                            },
                            "value":                measuredValue_value,
                            "unit":                 measuredValue_unit,
                            "scale":                measuredValue_scale,
                            "valueType":            measuredValue_valueType,
                            "unitEncoded":          measuredValue_unitEncoded
                        },
                        "measurand": {
                            "id":                   measurand_id,
                            "name":                 measurand_name
                        },
                        "additionalInfo": {
                            "indexes": {
                                "timer":                additionalInfo_indexes_timer,
                                "logBook":              additionalInfo_indexes_logBook
                            },
                            "status":               additionalInfo_status
                        },
                        "chargePoint": {
                            "softwareVersion":      chargePoint_softwareVersion
                        },
                        "signature":            signature
                    });

            }

        }

        //#endregion

        const firstMeterValue  = chargyLib.getFirstArrayElement(CTRArray, "Missing first chargeIT meter value");
        const lastMeterValue   = chargyLib.getLastArrayElement (CTRArray, "Missing last chargeIT meter value");

        // Applications display every reading with the measurement's unit code
        // and scale, so each signed reading must carry exactly those.
        if (CTRArray.some(meterValue => meterValue.measuredValue.unitEncoded !== firstMeterValue.measuredValue.unitEncoded ||
                                        meterValue.measuredValue.scale       !== firstMeterValue.measuredValue.scale))
            return {
                status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                errors:     [ chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("InconsistentSignedMeterValueUnits"),
                                                           chargyInterfaces.ErrorLevel.high,
                                                           "InconsistentSignedMeterValueUnits") ],
                certainty:  0
            };

        CTR["@id"]  = lastMeterValue["transactionId"];
        CTR.begin   = chargyLib.formatUnixTimestamp(firstMeterValue["measuredValue"]["timestampLocal"]["timestamp"]);
        CTR.end     = chargyLib.formatUnixTimestamp(lastMeterValue["measuredValue"]["timestampLocal"]["timestamp"]);

        CTR.contracts = [{
            "@id":       firstMeterValue["contract"]["id"],
            "@context":  firstMeterValue["contract"]["type"]
        }];

        CTR.chargingStationOperators = [{

            "@id":              "chargeITmobilityCSO",
            "description":      { "de": "chargeIT mobility GmbH - Charging Station Operator Services" },

            "contact": {
                "email":    "info@chargeit-mobility.com",
                "web":      "https://www.chargeit-mobility.com",
                "logoUrl":  "http://www.chargeit-mobility.com/fileadmin/BELECTRIC_Drive/templates/pics/chargeit_logo_408x70.png",
                "publicKeys": [{
                    "algorithm":  "secp192r1",
                    "format":     "DER",
                    "encoding":   "hex",
                    "value":      "042313b9e469612b4ca06981bfdecb226e234632b01d84b6a814f63a114b7762c34ddce2e6853395b7a0f87275f63ffe3c",
                    //"signatures":   [ ]
                },
                {
                    "algorithm":    "secp256k1",
                    "format":       "DER",
                    "encoding":     "hex",
                    "value":        "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                    //"signatures":   [ ]
                }
            ]},

            "support": {
                "hotline":                  "+49 9321 / 2680 - 700",
                "email":                    "service@chargeit-mobility.com",
                "web":                      "https://cso.chargeit.charging.cloud/issues"
                // "mediationServices":        [ "GraphDefined Mediation" ],
                // "publicKeys": [
                //     {
                //         "algorithm":        "secp256k1",
                //         "format":           "DER",
                //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                //         "signatures":       [ ]
                //     }
                // ]
            },

            "privacy": {
                "contact":                  "Dr. iur. Christian Borchers, datenschutz süd GmbH",
                "email":                    "datenschutz@chargeit-mobility.com",
                "web":                      "http://www.chargeit-mobility.com/de/datenschutz/"
                // "publicKeys": [
                //     {
                //         "algorithm":        "secp256k1",
                //         "format":           "DER",
                //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                //         "signatures":       [ ]
                //     }
                // ]
            },

            "chargingStations": [
                {
                    "@id":                      evseId.substring(0, evseId.lastIndexOf("*")),
                    // "description": {
                    //     "de":                   "GraphDefined Charging Station - CI-Tests Pool 3 / Station A"
                    // },
                    "firmware": {
                        "version":              firstMeterValue["chargePoint"]["softwareVersion"]
                    },
                    "geoLocation":              { "lat": chargyLib.asNumber(geoLocation["lat"]) ?? 0, "lng": chargyLib.asNumber(geoLocation["lon"]) ?? 0 },
                    "address": {
                        "street":               chargyLib.asString(address["street"]),
                        "postalCode":           chargyLib.asString(address["zipCode"]) ?? "",
                        "city":                 chargyLib.asString(address["town"]) ?? "",
                        "country":              chargyLib.asString(address["country"]) ?? ""
                    },
                    "EVSEs": [
                        {
                            "@id":                      evseId,
                            // "description": {
                            //     "de":                   "GraphDefined EVSE - CI-Tests Pool 3 / Station A / EVSE 1"
                            // },
                            // "connectors": [{ }],
                            "energyMeters": [
                                {
                                    "@id":                      firstMeterValue["meterInfo"]["meterId"],
                                    "manufacturer": {
                                        "name":                 firstMeterValue["meterInfo"]["manufacturer"],
                                        "contact": {
                                            "web":              "https://www.emh-metering.de"
                                        }
                                    },
                                    "model": {
                                        "name":                 firstMeterValue["meterInfo"]["type"]
                                    },
                                    "hardware": {
                                        "revision":             "1.0"
                                    },
                                    "firmware": {
                                        "version":              firstMeterValue["meterInfo"]["firmwareVersion"]
                                    },
                                    "signatureFormat":          "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01",
                                    "publicKeys": [
                                        {
                                            "algorithm":        "secp192r1",
                                            "format":           "DER",
                                            "encoding":         "hex",
                                            "value":            firstMeterValue["meterInfo"]["publicKey"].startsWith("04")
                                                                    ?        firstMeterValue["meterInfo"]["publicKey"]
                                                                    : "04" + firstMeterValue["meterInfo"]["publicKey"]
                                            //"signatures":       firstMeterValue["meterInfo"]["publicKeySignatures"]
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            ]

        }];

        const measurementValues = new Array<IEMHMeasurementValue>();

        for (const measurement of CTRArray)
        {
            measurementValues.push({
                "timestamp":     chargyLib.formatUnixTimestamp(
                                     measurement["measuredValue"]["timestampLocal"]["timestamp"],
                                     measurement["measuredValue"]["timestampLocal"]["localOffset"] +
                                     measurement["measuredValue"]["timestampLocal"]["seasonOffset"]
                                 ),
                "value":         new Decimal(measurement["measuredValue"]["value"]),
                "emhUnit":       {
                    unit: measurement.measuredValue.unit,
                    unitEncoded: measurement.measuredValue.unitEncoded,
                    scale: measurement.measuredValue.scale
                },
                "infoStatus":    measurement["additionalInfo"]["status"],
                "secondsIndex":  measurement["additionalInfo"]["indexes"]["timer"],
                "paginationId":  measurement["measurementId"],
                "logBookIndex":  measurement["additionalInfo"]["indexes"]["logBook"],
                "signatures": [
                    {
                        "r":  measurement["signature"].substring(0, 48),
                        "s":  measurement["signature"].substring(48)
                    }
                ]
            });
        }

        CTR.chargingSessions = [{

            "@id":                          lastMeterValue["transactionId"],
            "@context":                     "https://open.charging.cloud/contexts/SessionSignatureFormats/EMHCrypt01+json",
            "begin":                        chargyLib.formatUnixTimestamp(firstMeterValue["measuredValue"]["timestampLocal"]["timestamp"]),
            "end":                          chargyLib.formatUnixTimestamp(lastMeterValue["measuredValue"]["timestampLocal"]["timestamp"]),
            "EVSEId":                       evseId,

            "authorizationStart": {
                "@id":                      firstMeterValue["contract"]["id"],
                "type":                     firstMeterValue["contract"]["type"],
                "timestamp":                chargyLib.formatUnixTimestamp(
                                                firstMeterValue["contract"]["timestampLocal"]["timestamp"],
                                                firstMeterValue["contract"]["timestampLocal"]["localOffset"] +
                                                firstMeterValue["contract"]["timestampLocal"]["seasonOffset"]
                                            ),
            },

            "measurements": [{

                "energyMeterId":        firstMeterValue["meterInfo"]["meterId"],
                "@context":             "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01+json",
                "name":                 firstMeterValue["measurand"]["name"],
                "obis":                 chargyLib.parseOBIS(firstMeterValue["measurand"]["id"]),
                "unit":                 firstMeterValue["measuredValue"]["unit"],
                "unitEncoded":          firstMeterValue["measuredValue"]["unitEncoded"],
                "valueType":            firstMeterValue["measuredValue"]["valueType"],
                "scale":                firstMeterValue["measuredValue"]["scale"],

                "signatureInfos": {
                    "hash":                 chargyInterfaces.CryptoHashAlgorithms.SHA256,
                    "hashTruncation":       24,
                    "algorithm":            chargyInterfaces.CryptoAlgorithms.ECC,
                    "curve":                "secp192r1",
                    "format":               chargyInterfaces.SignatureFormats.RS
                },

                "values": measurementValues

            }]

        }];

        CTR["status"] = chargyInterfaces.SessionVerificationResult.Unvalidated;

        return CTR;

    }

    //#endregion


    //#region TryToParseChargeITContainerFormat(SomeJSON)

    // The chargeIT mobility data format does not always provide context information or format identifiers!
    public TryToParseChargeITContainerFormat(SomeJSON: unknown)

        : chargeTransparencyRecord.IChargeTransparencyRecord |
          chargyInterfaces.        ISessionCryptoResult

    {

        const errors    = new Array<chargyInterfaces.IError>();
        const warnings  = new Array<chargyInterfaces.IWarning>();

        if (!chargyLib.isMandatoryJSONObject(SomeJSON))
        {
            return {
                status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                errors:     errors,
                warnings:   warnings,
                certainty:  0
            }
        }

        const oldChargeITContainerFormat   = "oldChargeITContainerFormat";
        const oldChargeITMeterValueFormat  = "oldChargeITMeterValueFormat";

        const containerFormat              = chargyLib.asString(SomeJSON["@context"])?.trim()
                                                 ?? oldChargeITContainerFormat;


        //#region Old chargeIT container format

        if (containerFormat === oldChargeITContainerFormat)
        {

            // How sure we are, that this is really a chargeIT transparency format
            let numberOfFormatChecks  = 14 + 2*39; // At least two signed meter values!
            let secondaryErrors       = 0;

            try
            {

                //#region Validate the container format
                {

                    //#region Validate 'placeInfo'

                    const placeInfo = chargyLib.asJSONObject(SomeJSON["placeInfo"]);
                    if (placeInfo === undefined)
                    {
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidPlaceInfo")));
                        secondaryErrors += 13;
                    }
                    else
                    {

                        const evseId = placeInfo["evseId"];
                        if (!chargyLib.isMandatoryString(evseId))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidEVSEId")));

                        //#region placeInfo.address

                        const address = chargyLib.asJSONObject(placeInfo["address"]);
                        if (address === undefined)
                        {
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddress")));
                            secondaryErrors += 3;
                        }
                        else
                        {

                            if (!chargyLib.isMandatoryString(address["street"]))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressStreetName")));

                            if (!chargyLib.isMandatoryString(address["zipCode"]))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressZIPCode")));

                            if (!chargyLib.isMandatoryString(address["town"]))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressCityName")));

                            //if (!chargyLib.isMandatoryString(address["country"]))
                            //    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressCountryName")));

                        }

                        //#endregion

                        //#region placeInfo.geoLocation

                        const geoLocation = chargyLib.asJSONObject(placeInfo["geoLocation"]);
                        if (geoLocation === undefined)
                        {
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocation")));
                            secondaryErrors += 2;
                        }
                        else
                        {

                            if (!chargyLib.isMandatoryNumber(geoLocation["lat"]))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocationLatitude")));

                            if (!chargyLib.isMandatoryNumber(geoLocation["lon"]))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocationLongitude")));

                        }

                        //#endregion

                    }

                    //#endregion

                    //#region Validate 'signedMeterValues'

                    const signedMeterValues = SomeJSON["signedMeterValues"];
                    if (!chargyLib.isMandatoryJSONArray(signedMeterValues) || signedMeterValues.length < 2) {
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidSignedMeterValues")));
                        secondaryErrors += 2*39;
                    }
                    else
                    {

                        // Additional format checks per measurement
                        // when there are more than 2 signed meter values
                        numberOfFormatChecks += 39 * (signedMeterValues.length - 2);

                        //#region Get and validate consistency of the signedMeterValue context

                        const signedMeterValueContext  = chargyLib.asString(chargyLib.asJSONObject(signedMeterValues[0])?.["@context"])?.trim()
                                                             ?? oldChargeITMeterValueFormat;


                        let consistent = true;

                        for (const signedMeterValue of signedMeterValues.map(smv => chargyLib.asJSONObject(smv))) {
                            if ((signedMeterValue?.["@context"] ?? oldChargeITMeterValueFormat) !== signedMeterValueContext) {

                                if (consistent)
                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("InconsistentJSONContextInformation")));

                                consistent = false;

                            }
                        }

                        //#endregion

                        if (consistent) {

                            if (signedMeterValueContext === "https://www.lichtblick.de/contexts/bsm-ws36a-json-v0"         ||
                                signedMeterValueContext === "https://www.lichtblick.de/contexts/bsm-ws36a-json-v1"         ||
                                signedMeterValueContext === "https://www.eneco.com/contexts/bsm-ws36a-json-v0"             ||
                                signedMeterValueContext === "https://www.eneco.com/contexts/bsm-ws36a-json-v1"             ||
                                signedMeterValueContext === "https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v0" ||
                                signedMeterValueContext === "https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v1") {

                                //return await new BSMCrypt01(this.chargy).tryToParseBSM_WS36aMeasurements(CTR, evseId, null, signedMeterValues);

                            }

                            else if (signedMeterValueContext.startsWith("ALFEN")) {
                            //     return await new Alfen01(this.chargy).tryToParseALFENFormat(signedMeterValues.map(value => value.payload));
                            }

                            // else if (containerFormat === oldChargeITContainerFormat) {

                            // //     let preCTR = null;

                            // //     if (signedMeterValues[0].format == "ALFEN")
                            // //         preCTR = await new Alfen01(this.chargy).tryToParseALFENFormat(signedMeterValues.map(value => value.payload));

                            // //     //if (preCTR != null)
                            // //     //    return preCTR;

                            // }

                            else if (signedMeterValueContext === oldChargeITMeterValueFormat)
                            {

                                let measurementCounter = 0;

                                for (const signedMeterValue of signedMeterValues)
                                {

                                    measurementCounter++;

                                    if (!chargyLib.isMandatoryJSONObject(signedMeterValue)) {
                                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalidSignedMeterValueP",                     measurementCounter)));
                                        secondaryErrors += 38;
                                    }
                                    else
                                    {

                                        if (!chargyLib.isMandatoryString(signedMeterValue["measurementId"]))
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasurementIdP",  measurementCounter)));

                                        if (!chargyLib.isMandatoryNumber(signedMeterValue["timestamp"]))
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_TimestampP",      measurementCounter)));

                                        if (!chargyLib.isMandatoryString(signedMeterValue["transactionId"]))
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_TransactionIdP",  measurementCounter)));

                                        if (!chargyLib.isMandatoryString(signedMeterValue["signature"]))
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_SignatureP",      measurementCounter)));

                                        //#region Meter information

                                        const meterInfo = signedMeterValue["meterInfo"];
                                        if (!chargyLib.isMandatoryJSONObject(meterInfo))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfoP",                 measurementCounter)));
                                            secondaryErrors += 5;
                                        }
                                        else
                                        {

                                            if (!chargyLib.isMandatoryString(meterInfo["meterId"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP",         measurementCounter)));

                                            if (!chargyLib.isMandatoryString(meterInfo["type"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_TypeP",            measurementCounter)));

                                            if (!chargyLib.isMandatoryString(meterInfo["firmwareVersion"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP", measurementCounter)));

                                            if (!chargyLib.isMandatoryString(meterInfo["publicKey"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       measurementCounter)));

                                            if (!chargyLib.isMandatoryString(meterInfo["manufacturer"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP",    measurementCounter)));

                                            //#region Meter information - PublicKey signatures (optional)

                                            if (chargyLib.isOptionalJSONArrayError(meterInfo["publicKeySignatures"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("Invalid_SignedMeterValue_MeterInfo_PublicKeySignaturesP", measurementCounter)));

                                            //#endregion

                                        }

                                        //#endregion

                                        //#region Contract information

                                        const contract = signedMeterValue["contract"];
                                        if (!chargyLib.isMandatoryJSONObject(contract))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_ContractP",           measurementCounter)));
                                            secondaryErrors += 7;
                                        }
                                        else
                                        {

                                            if (!chargyLib.isMandatoryString(contract["id"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_IdP",        measurementCounter)));

                                            if (!chargyLib.isMandatoryString(contract["type"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TypeP",      measurementCounter)));

                                            if (!chargyLib.isMandatoryNumber(contract["timestamp"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TimestampP", measurementCounter)));

                                            //#region Contract information - Timestamp local

                                            const timestampLocal = contract["timestampLocal"];
                                            if (!chargyLib.isMandatoryJSONObject(timestampLocal))
                                            {
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TimestampLocalP",              measurementCounter)));
                                                secondaryErrors += 3;
                                            }
                                            else
                                            {

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["timestamp"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_TimestampP",    measurementCounter)));

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["localOffset"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_LocalOffsetP",  measurementCounter)));

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["seasonOffset"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_SeasonOffsetP", measurementCounter)));

                                            }

                                            //#endregion

                                        }

                                        //#endregion

                                        //#region Measured value

                                        const measuredValue = signedMeterValue["measuredValue"];
                                        if (!chargyLib.isMandatoryJSONObject(measuredValue))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValueP",                  measurementCounter)));
                                            secondaryErrors += 9;
                                        }
                                        else
                                        {

                                            if (!chargyLib.isMandatoryString(measuredValue["value"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueP",        measurementCounter)));

                                            if (!chargyLib.isMandatoryString(measuredValue["unit"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitP",         measurementCounter)));

                                            if (!chargyLib.isMandatoryNumber(measuredValue["scale"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValue_ScaleP",        measurementCounter)));

                                            if (!chargyLib.isMandatoryString(measuredValue["valueType"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueTypeP",    measurementCounter)));

                                            if (!chargyLib.isMandatoryNumber(measuredValue["unitEncoded"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitEncodedP",  measurementCounter)));

                                            //#region Measured Value - Local timestamp

                                            const timestampLocal = measuredValue["timestampLocal"];
                                            if (!chargyLib.isMandatoryJSONObject(timestampLocal))
                                            {
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalidMeasuredValueTimestampLocalP",                  measurementCounter)));
                                                secondaryErrors += 3;
                                            }
                                            else
                                            {

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["timestamp"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalidMeasuredValueTimestampLocalTimestampP",     measurementCounter)));

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["localOffset"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalidMeasuredValueTimestampLocalOffsetP",        measurementCounter)));

                                                if (!chargyLib.isMandatoryNumber(timestampLocal["seasonOffset"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalidMeasuredValueTimestampSeasonOffsetP",       measurementCounter)));

                                            }

                                            //#endregion

                                        }

                                        //#endregion

                                        //#region Measurand

                                        const measurand = signedMeterValue["measurand"];
                                        if (!chargyLib.isMandatoryJSONObject(measurand))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeasurandP",           measurementCounter)));
                                            secondaryErrors += 2;
                                        }
                                        else
                                        {

                                            if (!chargyLib.isMandatoryString(measurand["id"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Measurand_IdP",    measurementCounter)));

                                            if (!chargyLib.isMandatoryString(measurand["name"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_Measurand_NameP",  measurementCounter)));

                                        }

                                        //#endregion

                                        //#region Additional info

                                        const additionalInfo = signedMeterValue["additionalInfo"];
                                        if (!chargyLib.isMandatoryJSONObject(additionalInfo))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_AdditionalInformationP",         measurementCounter)));
                                            secondaryErrors += 4;
                                        }
                                        else
                                        {

                                            if (!chargyLib.isMandatoryString(additionalInfo["status"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_AdditionalInformation_StatusP",  measurementCounter)));

                                            //#region Additional info - Indexes

                                            const indexes = additionalInfo["indexes"];
                                            if (!chargyLib.isMandatoryJSONObject(indexes))
                                            {
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_AdditionalInformation_IndexesP",         measurementCounter)));
                                                secondaryErrors += 2;
                                            }
                                            else
                                            {

                                                if (!chargyLib.isMandatoryNumber(indexes["timer"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_TimerP",   measurementCounter)));

                                                if (!chargyLib.isMandatoryString(indexes["logBook"]))
                                                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_LogBookP", measurementCounter)));

                                            }

                                            //#endregion

                                        }

                                        //#endregion

                                        //#region ChargePoint information

                                        const chargePoint = signedMeterValue["chargePoint"];
                                        if (chargePoint !== undefined &&
                                            !chargyLib.isMandatoryJSONObject(chargePoint))
                                        {
                                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_ChargePointInformationP",                 measurementCounter)));
                                            secondaryErrors += 1;
                                        }
                                        else if (chargyLib.isMandatoryJSONObject(chargePoint))
                                        {

                                            if (!chargyLib.isMandatoryString(chargePoint["softwareVersion"]))
                                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_ChargePointInformation_SoftwareVersionP", measurementCounter)));

                                        }

                                        //#endregion

                                    }

                                }

                            }

                        }

                    }

                    //#endregion

                    if (errors.length > 0) return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        errors:     errors,
                        warnings:   warnings,
                        certainty: (numberOfFormatChecks - errors.length - secondaryErrors)/numberOfFormatChecks
                    }

                }
                //#endregion

                //#region Parse the container format
                {

                    const signedMeterValues  = SomeJSON["signedMeterValues"];
                    const placeInfo          = chargyLib.asJSONObject(SomeJSON["placeInfo"]);
                    const evseId             = placeInfo?.["evseId"];
                    const address            = chargyLib.asJSONObject(placeInfo?.["address"]);
                    const address_street     = address?.["street"];
                    const address_zipCode    = address?.["zipCode"];
                    const address_town       = address?.["town"];
                    const address_country    = address?.["country"] ?? "Deutschland"; //ToDo: i18n!
                    const geoLocation        = chargyLib.asJSONObject(placeInfo?.["geoLocation"]);
                    const geoLocation_lat    = geoLocation?.["lat"];
                    const geoLocation_lon    = geoLocation?.["lon"];


                    if (chargyLib.isMandatoryJSONArray (signedMeterValues) &&

                        chargyLib.isMandatoryJSONObject(placeInfo)         &&

                        chargyLib.isMandatoryString    (evseId)            &&

                        chargyLib.isMandatoryJSONObject(address)           &&
                        chargyLib.isMandatoryString    (address_street)    &&
                        chargyLib.isMandatoryString    (address_zipCode)   &&
                        chargyLib.isMandatoryString    (address_town)      &&
                        chargyLib.isMandatoryString    (address_country)   &&

                        chargyLib.isMandatoryJSONObject(geoLocation)       &&
                        chargyLib.isMandatoryNumber    (geoLocation_lat)   &&
                        chargyLib.isMandatoryNumber    (geoLocation_lon))
                    {

                        address["country"] = address_country;

                        //#region Generate default charge transparency record

                        const CTR: chargeTransparencyRecord.IChargeTransparencyRecord = {

                            "@id":              "",
                            "@context":         "https://open.charging.cloud/contexts/CTR+json",

                            "description": {
                                "de":           "Alle Ladevorgänge"
                            },

                            "chargingStationOperators": [
                                {

                                    "@id":                      "chargeITmobilityCSO",
                                    "@context":                 "",
                                    //"eMobilityIds":             [ "DE*BDO", "DE*LVF", "+49*822" ],
                                    "description": {
                                        "de":                   "chargeIT mobility GmbH - Charging Station Operator Services"
                                    },

                                    "contact": {
                                        "email":                    "info@chargeit-mobility.com",
                                        "web":                      "https://www.chargeit-mobility.com",
                                        "logoUrl":                  "http://www.chargeit-mobility.com/fileadmin/BELECTRIC_Drive/templates/pics/chargeit_logo_408x70.png",
                                        "publicKeys": [
                                            {
                                                "algorithm":        "secp192r1",
                                                "format":           "DER",
                                                "encoding":         "hex",
                                                "value":            "042313b9e469612b4ca06981bfdecb226e234632b01d84b6a814f63a114b7762c34ddce2e6853395b7a0f87275f63ffe3c",
                                                "signatures": [
                                                    {
                                                        "@id":        "...",
                                                        "algorithm":  "secp192r1",
                                                        "format":     "DER",
                                                        "value":      "..."
                                                    }
                                                ]
                                            },
                                            {
                                                "algorithm":        "secp256k1",
                                                "format":           "DER",
                                                "encoding":         "hex",
                                                "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                                "signatures":       [ ]
                                            }
                                        ]
                                    },

                                    "support": {
                                        "hotline":                  "+49 9321 / 2680 - 700",
                                        "email":                    "service@chargeit-mobility.com",
                                        "web":                      "https://cso.chargeit.charging.cloud/issues"
                                        // "mediationServices":        [ "GraphDefined Mediation" ],
                                        // "publicKeys": [
                                        //     {
                                        //         "algorithm":        "secp256k1",
                                        //         "format":           "DER",
                                        //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                        //         "signatures":       [ ]
                                        //     }
                                        // ]
                                    },

                                    "privacy": {
                                        "contact":                  "Dr. iur. Christian Borchers, datenschutz süd GmbH",
                                        "email":                    "datenschutz@chargeit-mobility.com",
                                        "web":                      "http://www.chargeit-mobility.com/de/datenschutz/"
                                        // "publicKeys": [
                                        //     {
                                        //         "algorithm":        "secp256k1",
                                        //         "format":           "DER",
                                        //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                        //         "signatures":       [ ]
                                        //     }
                                        // ]
                                    },

                                    "chargingStations": [
                                        {
                                            "@id":                      evseId.substring(0, evseId.lastIndexOf("*")),
                                            //"description":              { },
                                            //"firmwareVersion":          "", //CTRArray[0]["chargePoint"]["softwareVersion"],
                                            "geoLocation":              { "lat": geoLocation_lat, "lng": geoLocation_lon },
                                            "address": {
                                                "street":               address_street,
                                                "postalCode":           address_zipCode,
                                                "city":                 chargyLib.asString(address_town) ?? "",
                                                "country":              "Germany"
                                            },
                                            "EVSEs": [
                                                {
                                                    "@id":                      evseId,
                                                    // "description": {
                                                    //     "de":                   "GraphDefined EVSE - CI-Tests Pool 3 / Station A / EVSE 1"
                                                    // },
                                                    //"connectors":               [  ],
                                                    "energyMeters":                   [ ]
                                                }
                                            ]
                                        }
                                    ]

                                }
                            ],

                            certainty: 0

                        };

                        //#endregion

                        //#region Parse the signedMeterValues

                        const signedMeterValueContext = chargyLib.asString(chargyLib.asJSONObject(signedMeterValues[0])?.["@context"])?.trim()
                                                            ?? oldChargeITMeterValueFormat;

                        if (signedMeterValueContext === "https://www.lichtblick.de/contexts/bsm-ws36a-json-v0"         ||
                            signedMeterValueContext === "https://www.lichtblick.de/contexts/bsm-ws36a-json-v1"         ||
                            signedMeterValueContext === "https://www.eneco.com/contexts/bsm-ws36a-json-v0"             ||
                            signedMeterValueContext === "https://www.eneco.com/contexts/bsm-ws36a-json-v1"             ||
                            signedMeterValueContext === "https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v0" ||
                            signedMeterValueContext === "https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v1") {

                            return new BSMCrypt01(this.chargy).tryToParseBSM_WS36aMeasurements(
                                       CTR,
                                       evseId,
                                       null,
                                       signedMeterValues
                                   );

                        }

                        if (signedMeterValueContext.startsWith("ALFEN")) {
                            return new Alfen(this.chargy).TryToParseALFENFormat(
                                       signedMeterValues.map(value => chargyLib.asString(chargyLib.asJSONObject(value)?.["payload"]) ?? ""),
                                       {
                                            chargingStations: [{
                                                "@id":        "?",
                                                geoLocation:  { "lat":    geoLocation_lat, "lng":        geoLocation_lon },
                                                address:      { "street": address_street,  "postalCode": address_zipCode, "city": address_town, "country": address_country },
                                                EVSEs: [{
                                                    "@id":         evseId,
                                                    energyMeters:  []
                                                }]
                                            }]
                                       }
                                   );
                        }

                        //if (containerFormat === oldChargeITContainerFormat) {

                            if (chargyLib.asJSONObject(signedMeterValues[0])?.["format"] == "ALFEN")
                                return new Alfen(this.chargy).TryToParseALFENFormat(
                                           signedMeterValues.map(value => chargyLib.asString(chargyLib.asJSONObject(value)?.["payload"]) ?? ""),
                                           {
                                                chargingStations: [{
                                                    "@id":        "?",
                                                    geoLocation:  { "lat":    geoLocation_lat, "lng":        geoLocation_lon },
                                                    address:      { "street": address_street,  "postalCode": address_zipCode, "city": address_town, "country": address_country },
                                                    EVSEs: [{
                                                        "@id":         evseId,
                                                        energyMeters:  []
                                                    }]
                                                }]
                                           }
                                       );

                        //}

                        if (signedMeterValueContext === oldChargeITMeterValueFormat)
                            return this.TryToParseOldChargeITMeterValuesFormat(
                                       CTR,
                                       evseId,
                                       address,
                                       geoLocation,
                                       signedMeterValues
                                   );

                        //#endregion

                        return {
                            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                            errors:     errors,
                            warnings:   warnings,
                            certainty: (numberOfFormatChecks - errors.length - secondaryErrors)/numberOfFormatChecks
                        }

                    }

                }

                //#endregion

            }
            catch (exception)
            {
                return {
                    status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:    this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                    errors:     errors,
                    warnings:   warnings,
                    certainty: (numberOfFormatChecks - errors.length - secondaryErrors)/numberOfFormatChecks
                }
            }

        }

        //#endregion

        //#region New chargeIT container format

        if (containerFormat == "https://www.lichtblick.de/contexts/charging-station-json-v0"         ||
            containerFormat == "https://www.lichtblick.de/contexts/charging-station-json-v1"         ||
            containerFormat == "https://www.eneco.com/contexts/charging-station-json-v0"             ||
            containerFormat == "https://www.eneco.com/contexts/charging-station-json-v1"             ||
            containerFormat == "https://www.chargeit-mobility.com/contexts/charging-station-json-v0" ||
            containerFormat == "https://www.chargeit-mobility.com/contexts/charging-station-json-v1")
        {

            const numberOfFormatChecks  = 81;
            let secondaryErrors       = 0;

            try
            {

                const chargingSessionId                          = SomeJSON["@id"];

                const chargePointInfo                            = chargyLib.asJSONObject(SomeJSON["chargePointInfo"]);
                const evseId                                     = chargePointInfo?.["evseId"];

                const placeInfo                                  = chargyLib.asJSONObject(chargePointInfo?.["placeInfo"]);
                const geoLocation                                = chargyLib.asJSONObject(placeInfo?.["geoLocation"]);
                const geoLocation_lat                            = geoLocation?.["lat"];
                const geoLocation_lon                            = geoLocation?.["lon"];

                const address                                    = chargyLib.asJSONObject(placeInfo?.["address"]);
                const address_street                             = address?.["street"];
                const address_zipCode                            = address?.["zipCode"];
                const address_town                               = address?.["town"];
                const address_country                            = address?.["country"] ?? "";

                const chargingStationInfo                        = chargyLib.asJSONObject(SomeJSON["chargingStationInfo"]);
                const chargingStation_manufacturer               = chargingStationInfo?.["manufacturer"];
                const chargingStation_type                       = chargingStationInfo?.["type"];
                const chargingStation_serialNumber               = chargingStationInfo?.["serialNumber"];
                const chargingStation_controllerSoftwareVersion  = chargingStationInfo?.["controllerSoftwareVersion"];
                const chargingStation_compliance                 = chargingStationInfo?.["compliance"];
                const chargingStation_complianceURL              = chargingStationInfo?.["complianceURL"];
                const chargingStation_conformity                 = chargingStationInfo?.["conformity"];
                const chargingStation_conformity_URL             = chargingStationInfo?.["conformityURL"];
                const chargingStation_conformity_certificateId   = chargingStationInfo?.["conformityCertificateId"];
                const chargingStation_calibration                = chargingStationInfo?.["calibration"];
                const chargingStation_calibration_URL            = chargingStationInfo?.["calibrationURL"];
                const chargingStation_calibration_certificateId  = chargingStationInfo?.["calibrationCertificateId"];

                // meterInfo can also be under the signedMeterValues!
                const meterInfo                                  = chargyLib.asJSONObject(SomeJSON["meterInfo"]);
                const meterInfo_meterId                          = meterInfo?.["meterId"];
                const meterInfo_manufacturer                     = meterInfo?.["manufacturer"];
                const meterInfo_manufacturerURL                  = meterInfo?.["manufacturerURL"];
                const meterInfo_model                            = meterInfo?.["model"];
                const meterInfo_modelURL                         = meterInfo?.["modelURL"];
                const meterInfo_hardwareVersion                  = meterInfo?.["hardwareVersion"];
                const meterInfo_firmwareVersion                  = meterInfo?.["firmwareVersion"];
                const meterInfo_publicKey                        = meterInfo?.["publicKey"];
                const meterInfo_publicKeyFormat                  = meterInfo?.["publicKeyFormat"];
                const meterInfo_publicKeyEncoding                = meterInfo?.["publicKeyEncoding"];
                const meterInfo_signatureFormat                  = meterInfo?.["signatureFormat"];
                const meterInfo_signatureEncoding                = meterInfo?.["signatureEncoding"];

                const connectorInfo                              = chargyLib.asJSONObject(SomeJSON["connectorInfo"]);
                const connectorInfo_type                         = connectorInfo?.["type"];
                const connectorInfo_losses                       = connectorInfo?.["losses"];

                const chargingTariffs                            = SomeJSON["chargingTariffs"];

                //const chargingPeriods                            = SomeJSON["chargingPeriods"];

                const totalCosts                                 = chargyLib.asJSONObject(SomeJSON["totalCosts"]);
                const totalCosts_total                           = totalCosts?.["total"];
                const totalCosts_currency                        = totalCosts?.["currency"];
                const totalCosts_reservation                     = chargyLib.asJSONObject(totalCosts?.["reservation"]);
                const totalCosts_reservation_cost                = totalCosts_reservation?.["cost"];
                const totalCosts_reservation_unit                = totalCosts_reservation?.["unit"];
                const totalCosts_energy                          = chargyLib.asJSONObject(totalCosts?.["energy"]);
                const totalCosts_energy_cost                     = totalCosts_energy?.["cost"];
                const totalCosts_energy_unit                     = totalCosts_energy?.["unit"];
                const totalCosts_time                            = chargyLib.asJSONObject(totalCosts?.["time"]);
                const totalCosts_time_cost                       = totalCosts_time?.["cost"];
                const totalCosts_time_unit                       = totalCosts_time?.["unit"];
                const totalCosts_idle                            = chargyLib.asJSONObject(totalCosts?.["idle"]);
                const totalCosts_idle_cost                       = totalCosts_idle?.["cost"];
                const totalCosts_idle_unit                       = totalCosts_idle?.["unit"];
                const totalCosts_flat                            = chargyLib.asJSONObject(totalCosts?.["flat"]);
                const totalCosts_flat_cost                       = totalCosts_flat?.["cost"];

                const signedMeterValues                          = SomeJSON["signedMeterValues"];


                if (!chargyLib.isMandatoryString(chargingSessionId))
                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid charge transparency record identification!")));

                //#region chargePointInfo

                if (!chargyLib.isMandatoryJSONObject(chargePointInfo))
                {
                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidChargePointInfo")));
                    secondaryErrors += 19;
                }
                else
                {

                    if (!chargyLib.isMandatoryString(evseId))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidEVSEIdentification")));

                    //#region placeInfo

                    if (!chargyLib.isMandatoryJSONObject(placeInfo))
                    {
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidPlaceInfo")));
                        secondaryErrors += 8;
                    }
                    else
                    {

                        //#region geoLocation

                        if (!chargyLib.isMandatoryJSONObject(geoLocation))
                        {
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocation")));
                            secondaryErrors += 2;
                        }
                        else
                        {

                            if (!chargyLib.isMandatoryNumber(geoLocation_lat))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocationLatitude")));

                            if (!chargyLib.isMandatoryNumber(geoLocation_lon))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidGeoLocationLongitude")));

                        }

                        //#endregion

                        //#region address

                        if (!chargyLib.isMandatoryJSONObject(address))
                        {
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddress")));
                            secondaryErrors += 4;
                        }
                        else
                        {

                            if (!chargyLib.isMandatoryString(address_street))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressStreetName")));

                            if (!chargyLib.isMandatoryString(address_zipCode))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressZIPCode")));

                            if (!chargyLib.isMandatoryString(address_town))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressCityName")));

                            if (!chargyLib.isMandatoryString(address_country))
                                errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidAddressCountryName")));

                        }

                        //#endregion

                    }

                    //#endregion

                }

                //#endregion

                //#region chargingStationInfo

                if (!chargyLib.isMandatoryJSONObject(chargingStationInfo))
                {
                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidChargingStationInfo")));
                    secondaryErrors += 5;
                }
                else
                {

                    if (!chargyLib.isOptionalString(chargingStation_manufacturer))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station manufacturer!")));

                    if (!chargyLib.isOptionalString(chargingStation_type))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station type!")));

                    if (!chargyLib.isOptionalString(chargingStation_serialNumber))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station serial number!")));

                    if (!chargyLib.isOptionalString(chargingStation_controllerSoftwareVersion))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station controller software version!")));


                    if (!chargyLib.isOptionalString(chargingStation_compliance))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station compliance!")));

                    if (!chargyLib.isOptionalURL   (chargingStation_complianceURL))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station compliance URL!")));


                    if (!chargyLib.isOptionalString(chargingStation_conformity))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station conformity!")));

                    if (!chargyLib.isOptionalURL   (chargingStation_conformity_URL))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station conformity URL!")));

                    if (!chargyLib.isOptionalURL   (chargingStation_conformity_certificateId))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station conformity certificate identification!")));


                    if (!chargyLib.isOptionalString(chargingStation_calibration))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station calibration!")));

                    if (!chargyLib.isOptionalURL   (chargingStation_calibration_URL))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station calibration URL!")));

                    if (!chargyLib.isOptionalURL   (chargingStation_calibration_certificateId))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Invalid charging station calibration certificate identification!")));

                }

                //#endregion

                //#region meterInfo

                if (meterInfo) {

                    if (!chargyLib.isOptionalString(meterInfo_meterId))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP",         1)));

                    if (!chargyLib.isOptionalString(meterInfo_manufacturer))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP",    1)));

                    if (!chargyLib.isOptionalString(meterInfo_manufacturerURL))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP",    1)));

                    if (!chargyLib.isOptionalString(meterInfo_model))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP",    1)));

                    if (!chargyLib.isOptionalString(meterInfo_modelURL))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP",    1)));

                    if (!chargyLib.isOptionalString(meterInfo_firmwareVersion))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP", 1)));

                    if (!chargyLib.isOptionalString(meterInfo_hardwareVersion))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP", 1)));


                    if (!chargyLib.isOptionalString(meterInfo_publicKey))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       1)));

                    if (!chargyLib.isOptionalString(meterInfo_publicKeyFormat))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       1)));

                    if (!chargyLib.isOptionalString(meterInfo_publicKeyEncoding))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       1)));


                    if (!chargyLib.isOptionalString(meterInfo_signatureFormat))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       1)));

                    if (!chargyLib.isOptionalString(meterInfo_signatureEncoding))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP",       1)));

                }

                //#endregion

                //#region connectorInfo

                if (connectorInfo) {

                    if (!chargyLib.isOptionalString(connectorInfo_type))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP",         1)));

                    if (!chargyLib.isOptionalString(connectorInfo_losses))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageTextWithParameter("MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP",         1)));

                }

                //#endregion

                //#region chargingTariffs

                if (chargyLib.isMandatoryJSONArray(chargingTariffs))
                {
                    // ToDo: Validate and import the charging tariffs!

                }

                //#endregion

                //#region totalCosts

                if (totalCosts)
                {

                    if (!chargyLib.isMandatoryNumber(totalCosts_total))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid total costs within the charging costs!")));

                    if (!chargyLib.isMandatoryString(totalCosts_currency))
                        errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid currency within the charging costs!")));

                    if (totalCosts_reservation)
                    {

                        if (!chargyLib.isMandatoryNumber(totalCosts_reservation_cost))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid reservation cost within the charging costs!")));

                        // ToDo: Check for valid reservation unit
                        if (!chargyLib.isMandatoryString(totalCosts_reservation_unit))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid reservation unit within the charging costs!")));

                    }

                    if (totalCosts_energy)
                    {

                        if (!chargyLib.isMandatoryNumber(totalCosts_energy_cost))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid energy cost within the charging costs!")));

                        // ToDo: Check for valid energy unit
                        if (!chargyLib.isMandatoryString(totalCosts_energy_unit))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid energy unit within the charging costs!")));

                    }

                    if (totalCosts_time)
                    {

                        if (!chargyLib.isMandatoryNumber(totalCosts_time_cost))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid time cost within the charging costs!")));

                        // ToDo: Check for valid time unit
                        if (!chargyLib.isMandatoryString(totalCosts_time_unit))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid time unit within the charging costs!")));

                    }

                    if (totalCosts_idle)
                    {

                        if (!chargyLib.isMandatoryNumber(totalCosts_idle_cost))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid idle cost within the charging costs!")));

                        // ToDo: Check for valid idle unit
                        if (!chargyLib.isMandatoryString(totalCosts_idle_unit))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid idle unit within the charging costs!")));

                    }

                    if (totalCosts_flat)
                    {

                        if (!chargyLib.isMandatoryNumber(totalCosts_flat_cost))
                            errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Missing or invalid flat cost within the charging costs!")));

                    }

                }

                //#endregion

                if (!chargyLib.isMandatoryJSONArray(signedMeterValues) || signedMeterValues.length < 2) {
                    errors.push(chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("MissingOrInvalidSignedMeterValues")));
                    secondaryErrors += 2*39;
                }
                else
                {

                    const firstSMV   = chargyLib.asJSONObject(signedMeterValues[0]);
                    const smvContext = chargyLib.asString(firstSMV?.["@context"])?.trim()
                                           ?? chargyLib.asString(firstSMV?.["format"])?.trim()
                                           ?? null;

                    for (let i = 1; i < signedMeterValues.length; i++)
                    {

                        const currentSMV = chargyLib.asJSONObject(signedMeterValues[i]);
                        const   context    = chargyLib.asString(currentSMV?.["@context"])?.trim()
                                               ?? chargyLib.asString(currentSMV?.["format"])?.trim()
                                               ?? null;

                        if (smvContext !== context) return {
                            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                            message:    this.chargy.GetMultilanguageText("Inconsistent signed meter value format!"),
                            certainty:  1
                        }

                    }


                    //#region Generate default-transparency record

                    const evseIdStr = chargyLib.asString(evseId) ?? "";

                    const CTR: chargeTransparencyRecord.IChargeTransparencyRecord = {

                        "@id":              "",
                        "@context":         "https://open.charging.cloud/contexts/CTR+json",

                        "description": {
                            "de":           "Alle Ladevorgänge",
                            "en":           "All charging sessions"
                        },

                        "chargingStationOperators": [
                            {

                                "@id":                      "chargeITmobilityCSO",
                                "description": {
                                    "de":                   "chargeIT mobility GmbH - Charging Station Operator Services"
                                },

                                "contact": {
                                    "email":                    "info@chargeit-mobility.com",
                                    "web":                      "https://www.chargeit-mobility.com",
                                    "logoUrl":                  "http://www.chargeit-mobility.com/fileadmin/BELECTRIC_Drive/templates/pics/chargeit_logo_408x70.png",
                                    "publicKeys": [
                                        {
                                            "algorithm":        "secp192r1",
                                            "format":           "DER",
                                            "encoding":         "hex",
                                            "value":            "042313b9e469612b4ca06981bfdecb226e234632b01d84b6a814f63a114b7762c34ddce2e6853395b7a0f87275f63ffe3c",
                                            "signatures": [
                                                {
                                                    "@id":        "...",
                                                    "algorithm":  "secp192r1",
                                                    "format":     "DER",
                                                    "value":      "..."
                                                }
                                            ]
                                        },
                                        {
                                            "algorithm":        "secp256k1",
                                            "format":           "DER",
                                            "encoding":         "hex",
                                            "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                            "signatures":       [ ]
                                        }
                                    ]
                                },

                                "support": {
                                    "hotline":                  "+49 9321 / 2680 - 700",
                                    "email":                    "service@chargeit-mobility.com",
                                    "web":                      "https://cso.chargeit.charging.cloud/issues"
                                    // "mediationServices":        [ "GraphDefined Mediation" ],
                                    // "publicKeys": [
                                    //     {
                                    //         "algorithm":        "secp256k1",
                                    //         "format":           "DER",
                                    //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                    //         "signatures":       [ ]
                                    //     }
                                    // ]
                                },

                                "privacy": {
                                    "contact":                  "Dr. iur. Christian Borchers, datenschutz süd GmbH",
                                    "email":                    "datenschutz@chargeit-mobility.com",
                                    "web":                      "http://www.chargeit-mobility.com/de/datenschutz/"
                                    // "publicKeys": [
                                    //     {
                                    //         "algorithm":        "secp256k1",
                                    //         "format":           "DER",
                                    //         "value":            "04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe",
                                    //         "signatures":       [ ]
                                    //     }
                                    // ]
                                },

                                "chargingStations": [
                                    {
                                        "@id":                      evseIdStr.substring(0, evseIdStr.lastIndexOf("*")),
                                        //"@context":                 "",
                                        //"description":              { },
                                        //"firmwareVersion":          "", //CTRArray[0]["chargePoint"]["softwareVersion"],
                                        "geoLocation":              { "lat": chargyLib.asNumber(geoLocation_lat) ?? 0, "lng": chargyLib.asNumber(geoLocation_lon) ?? 0 },
                                        "address": {
                                            //"@context":             "",
                                            "street":               chargyLib.asString(address_street),
                                            "postalCode":           chargyLib.asString(address_zipCode) ?? "",
                                            "city":                 chargyLib.asString(address_town) ?? "",
                                            "country":              chargyLib.asString(address_country) ?? ""
                                        },
                                        "EVSEs": [
                                            {
                                                "@id":                      evseIdStr,
                                                //"@context":                 "",
                                                // "description": {
                                                //     "de":                   "GraphDefined EVSE - CI-Tests Pool 3 / Station A / EVSE 1"
                                                // },
                                                //"connectors":               [  ],
                                                "energyMeters":                   [ ]
                                            }
                                        ]
                                    }
                                ],

                                // ToDo: The charging tariffs are not validated yet!
                                "chargingTariffs":          chargyLib.asJSONArray(chargingTariffs) as chargyInterfaces.IChargingTariff[] | undefined

                            }
                        ],

                        certainty: 0

                    };

                    //#endregion

                    if      (smvContext?.startsWith("https://www.chargeit-mobility.com/contexts/bsm-ws36a-json") === true)
                        return new BSMCrypt01(this.chargy).tryToParseBSM_WS36aMeasurements(CTR, evseIdStr, chargyLib.asString(chargingStation_controllerSoftwareVersion) ?? null, signedMeterValues);

                    if (smvContext?.startsWith("ALFEN") === true)
                        return new Alfen(this.chargy).TryToParseALFENFormat(
                                         signedMeterValues.map(value => chargyLib.asString(chargyLib.asJSONObject(value)?.["payload"]) ?? ""),
                                         {
                                            //  chargingSession: {
                                            //     "@id":            chargingSessionId
                                            //  },
                                            //  EVSEId:              evseId,
                                            //  chargingStation: {
                                            //     manufacturer:     chargingStation_manufacturer,
                                            //     type:             chargingStation_type,
                                            //     serialNumber:     chargingStation_serialNumber,
                                            //     firmwareVersion:  chargingStation_controllerSoftwareVersion,
                                            //     legalCompliance:  {
                                            //         conformity: [{
                                            //             freeText:  chargingStation_compliance
                                            //         }],
                                            //         calibration: [{
                                            //             freeText:  chargingStation_calibration
                                            //         }]
                                            //     },
                                            //     geoLocation:      { "lat":    geoLocation_lat, "lng":        geoLocation_lon },
                                            //     address:          { "street": address_street,  "postalCode": address_zipCode, "city": address_town, "country": address_country }
                                            //  },
                                            // energyMeter:          meterInfo,
                                            // connector:            connectorInfo,
                                            // chargingTariffs:      chargingTariffs,
                                            // chargingPeriods:      chargingPeriods,
                                            // totalCosts:           totalCosts
                                         });

                }

                return {
                    status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    errors:     errors,
                    warnings:   warnings,
                    certainty: (numberOfFormatChecks - errors.length - secondaryErrors)/numberOfFormatChecks
                }

            }
            catch (exception)
            {
                return {
                    status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:    this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                    errors:     errors,
                    warnings:   warnings,
                    certainty: (numberOfFormatChecks - errors.length - secondaryErrors)/numberOfFormatChecks
                }
            }

        }

        //#endregion

        return {
            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:    this.chargy.GetMultilanguageText("No chargeIT charge transparency record"),
            errors:     errors,
            warnings:   warnings,
            certainty:  0
        }

    }

    //#endregion

}
