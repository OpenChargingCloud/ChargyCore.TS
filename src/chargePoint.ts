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

import { rememberSignature, ecdsaProfile, signatureMaterial } from "./ReplayFacts";
import { Buffer } from 'buffer';
import type { Chargy }                     from './chargy'
import { decodeDERECDSASignature }           from './ASN1'
import { ACrypt }                     from './ACrypt'
import type { IMeasurementDetailModel,
              IMeasurementExpectedSignatureModel,
              IMeasurementPublicKeyModel,
              IMeasurementPublicKeySignature,
              IMeasurementVerificationBadge } from './MeasurementDetails'
import * as chargyInterfaces          from './interfaces/chargyInterfaces'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import type * as publicKeyInfo        from './interfaces/IPublicKeyInfo'
import * as chargyLib                 from './interfaces/chargyLib'
import { IsAChargeTransparencyRecord } from './interfaces/IChargeTransparencyRecord'
import { isSignedMeter, replacesSignedUnit } from './SignedReadings'
import Decimal                        from 'decimal.js'


// ToDo: Add a chargepoint-specific chargingSessions type, when needed:
//       chargingSessions?: Array<IChargepointChargingSession>;
export type IChargepointChargeTransparencyRecord = chargeTransparencyRecord.IChargeTransparencyRecord;

export class ChargePoint {

    private readonly chargy: Chargy;

    constructor(chargy:  Chargy) {
        this.chargy  = chargy;
    }

    //#region TryToParseChargepointFormat(SomeJSON)

    public TryToParseChargepointFormat(SomeJSON: unknown)

        : chargeTransparencyRecord.IChargeTransparencyRecord |
          chargyInterfaces.        ISessionCryptoResult

    {

        try
        {

            if (!chargyLib.isMandatoryJSONObject(SomeJSON))
                return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:   this.chargy.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat"),
                    certainty: 0
                }

            //#region First CTR format

            if (SomeJSON["company_name"]    !== undefined &&
                SomeJSON["display_unit"]    !== undefined &&
                //SomeJSON["energy"]          !== undefined &&
                //SomeJSON["flat"]            !== undefined &&
                SomeJSON["minMaxAdj"]       !== undefined &&
                //SomeJSON["parking"]         !== undefined &&
                SomeJSON["subtotal"]        !== undefined &&
                SomeJSON["totalAmount"]     !== undefined &&
                SomeJSON["additional_info"] !== undefined)
            {

                //#region Documentation

                // {
                //     "company_name":            "ChargePoint&#32;EU&#32;QA&#32;EUR",
                //     "display_unit":            3600,
                //     "energy": [
                //         {
                //             "active_charging":     0,
                //             "duration":            421,
                //             "end_time":            1543841929,
                //             "end_time_utc":        1543838329,
                //             "line_item_cost":      0,
                //             "seq_num":             1,
                //             "start_time":          1543841508,
                //             "start_time_utc":      1543837908,
                //             "type":                "ENERGY",
                //             "unit_price":          "0.05000",
                //             "units":               0.058999999999999997
                //         },
                //         {
                //             "duration":            421,
                //             "energy_subtotal":     0,
                //             "seq_num":             "SUBTOTAL",
                //             "type":                "ENERGY",
                //             "units":               0.058999999999999997
                //         }
                //     ],
                //     "flat": [
                //         {
                //             "flat_fee":                0,
                //             "flat_fee_subtotal":       0,
                //             "numSubSessions":          1,
                //             "type":                    "FLAT"
                //         }
                //     ],
                //     "minMaxAdj": [
                //         {
                //             "session_length":          0,
                //             "session_min":             0.070000000000000007,
                //             "session_min_adjustment":  0.059999999999999998,
                //             "session_total":           0.01,
                //             "type":                    "SESS_MIN_ADJ"
                //         }
                //     ],
                //     "parking": [
                //         {
                //             "duration":            421,
                //             "end_time":            1543841929,
                //             "end_time_utc":        1543838329,
                //             "line_item_cost":      0.01,
                //             "overstay":            0,
                //             "seq_num":             1,
                //             "start_time":          1543841508,
                //             "start_time_utc":      1543837908,
                //             "type":                "PARKING",
                //             "unit_price":          "0.10",
                //             "units":               421
                //         },
                //         {
                //             "duration":            421,
                //             "parking_subtotal":    0.01,
                //             "seq_num":             "SUBTOTAL",
                //             "type":                "PARKING",
                //             "units":               421
                //         }
                //     ],
                //     "subtotal":                    0.070000000000000007,
                //     "subtotal_before_adjustment":  0.01,
                //     "tax": [
                //         {
                //             "tax":                 0.01,
                //             "taxPercent":          "19.0000",
                //             "taxRuleName":         "MwSt.",
                //             "type":                "TAX"
                //         },
                //         {
                //             "seq_num":             "SUBTOTAL",
                //             "total_tax":           0.01,
                //             "type":                "TAX"
                //         }
                //     ],
                //     "totalAmount":                 0.080000000000000002,
                //     "additional_info": {
                //         "outlet":                  2,
                //         "session_id":              2,
                //         "station_mac":             "0024:b100:0002:e300",
                //         "driver_info":             "urn:nema:5evse:dn:v1:chargepoint.com:cdid:cncp000009afd2",
                //         "meter_serial":            "240008S",
                //         "currency_code":           "EUR",
                //         "meter_startreading":      3078,
                //         "meter_endreading":        3137,
                //         "energy_units":            "Wh"
                //     }
                // }

                //#endregion

                const additionalInfo = chargyLib.asJSONObject(SomeJSON["additional_info"]);
                if (additionalInfo === undefined)
                    throw new Error("Missing or invalid additional information!");

                const energy   = chargyLib.asJSONArray(SomeJSON["energy"]);
                const parking  = chargyLib.asJSONArray(SomeJSON["parking"]);

                let chargingStart: number | undefined;
                let chargingEnd:   number | undefined;

                for (const energyItem of energy ?? [])
                {

                    const energyObj      = chargyLib.asJSONObject(energyItem);
                    const startTimeUTC   = chargyLib.asNumber(energyObj?.["start_time_utc"]);
                    const endTimeUTC     = chargyLib.asNumber(energyObj?.["end_time_utc"]);

                    if (startTimeUTC !== undefined && (chargingStart === undefined || startTimeUTC < chargingStart))
                        chargingStart = startTimeUTC;

                    if (startTimeUTC !== undefined && (chargingEnd   === undefined || startTimeUTC > chargingEnd))
                        chargingEnd   = endTimeUTC;

                }

                let parkingStart: number | undefined;
                let parkingEnd:   number | undefined;

                for (const parkingItem of parking ?? [])
                {

                    const parkingObj     = chargyLib.asJSONObject(parkingItem);
                    const startTimeUTC   = chargyLib.asNumber(parkingObj?.["start_time_utc"]);
                    const endTimeUTC     = chargyLib.asNumber(parkingObj?.["end_time_utc"]);

                    if (startTimeUTC !== undefined && (parkingStart === undefined || startTimeUTC < parkingStart))
                        parkingStart = startTimeUTC;

                    if (startTimeUTC !== undefined && (parkingEnd   === undefined || startTimeUTC > parkingEnd))
                        parkingEnd   = endTimeUTC;

                }

                // Sometimes there is "parking" but no "energy"...
                chargingStart ??= parkingStart;

                chargingEnd   ??= parkingEnd;


                let sessionStart = (parkingStart !== undefined && (chargingStart === undefined || parkingStart < chargingStart))
                                       ? parkingStart
                                       : chargingStart;

                if (sessionStart === undefined && parkingStart !== undefined)
                    sessionStart = parkingStart;


                let sessionEnd   = (parkingEnd   !== undefined && (chargingEnd   === undefined || parkingEnd   < chargingEnd))
                                       ? parkingEnd
                                       : chargingEnd;

                if (sessionEnd   === undefined && parkingEnd !== undefined)
                    sessionEnd   = parkingEnd;


                const stationMac    = chargyLib.asString(additionalInfo["station_mac"])   ?? "";
                const outlet        = chargyLib.asNumber(additionalInfo["outlet"])        ?? NaN;
                const sessionId     = chargyLib.asNumber(additionalInfo["session_id"])    ?? NaN;
                const driverInfo    = chargyLib.asString(additionalInfo["driver_info"])   ?? "";
                const meterSerial   = chargyLib.asString(additionalInfo["meter_serial"])  ?? "";
                const currencyCode  = chargyLib.asString(additionalInfo["currency_code"]) ?? "";
                const energyUnits   = chargyLib.asString(additionalInfo["energy_units"])  ?? "";
                const evseId        = chargyLib.asString(SomeJSON["EVSEId"]) ?? stationMac + "-" + String(outlet);
                const original      = chargyLib.asString(SomeJSON["original"]);

                // The signature is usually a DER encoded string, but might
                // already be in the rs-format...
                const signature     = chargyLib.asString(SomeJSON["signature"])
                                          ?? chargyLib.asJSONObject(SomeJSON["signature"]) as chargyInterfaces.ISignatureRS | undefined;

                const CTR: IChargepointChargeTransparencyRecord = {

                    "@id":              "chargepoint-" + stationMac     + "-" +
                                                         String(outlet) + "-" +
                                                         String(sessionId),
                    "@context":         "https://open.charging.cloud/contexts/CTR+json",

                    "begin":            chargyLib.formatUnixTimestamp(sessionStart ?? NaN),
                    "end":              chargyLib.formatUnixTimestamp(sessionEnd   ?? NaN),

                    // "description": {
                    //     "de":           "Alle Ladevorgänge"
                    // },

                    "contract": {
                        "@id":          driverInfo,
                        "type":         "userId"
                    },

                    "chargingStationOperators": [{

                        "@id":                      chargyLib.asString(SomeJSON["company_name"]) ?? "",
                        "description": {
                            "de":                   "chargepoint - Charging Station Operator Services"
                        },

                        "contact": {
                            "email":                    "sales@chargepoint.com",
                            "web":                      "https://www.chargepoint.com",
                            "logoUrl":                  "https://www.chargepoint.com/themes/chargepoint/logo.svg",
                        },

                        "support": {
                            "hotline":                  "+49(69) 95307383",
                            "email":                    "support.eu@chargepoint.com",
                            "web":                      "https://chargepoint.charging.cloud/issues"
                        },

                        "privacy": {
                            "contact":                  "ChargePoint, Attn: Data Protection Officer, ChargePoint Network (Netherlands) B.V., Hoogoorddreef 56E, 1101BE Amsterdam",
                            "email":                    "privacy.eu@chargepoint.com ",
                            "web":                      "https://de.chargepoint.com/privacy_policy"
                        },

                        "chargingStations": [{
                            "@id":                      stationMac,
                            // ToDo: The geo location and address are not validated yet!
                            "geoLocation":              chargyLib.asJSONObject(SomeJSON["geoLocation"]) as chargyInterfaces.IGeoLocation | undefined,
                            "address":                  chargyLib.asJSONObject(SomeJSON["address"])     as chargyInterfaces.IAddress     | undefined,
                            "EVSEs": [{
                                "@id":                      evseId,
                                "energyMeters": [{
                                    "@id":                 meterSerial,
                                    "manufacturer": {
                                        "name":           "Carlo Gavazzi",
                                        "contact": {
                                            "web":        "https://www.gavazziautomation.com"
                                        }
                                    },
                                    "model": {
                                        "name":           "EM340-DIN.AV2.3.X.S1.X",
                                        "url":            "https://www.gavazziautomation.com/fileadmin/images/PIM/DATASHEET/ENG/EM340_DS_ENG.pdf"
                                    },
                                    // "signatureFormat":          "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01",
                                    // "publicKeys": [
                                    //     {
                                    //         "algorithm":        "secp224k1",
                                    //         "format":           "DER",
                                    //         "value":            null
                                    //     }
                                    // ]
                                }]
                            }]
                        }],

                        "chargingTariffs": [{
                            "@id":                  "default",
                            "currency":             currencyCode,
                            "taxes": [{
                                "@id":          "MwSt",
                                "percentage":   19.0,
                            }]
                        }],

                        "parkingTariffs": [{
                            "@id":                  "default",
                            "currency":             currencyCode,
                            "taxes": [{
                                "@id":          "MwSt",
                                "percentage":   19.0,
                            }]
                        }]

                    }],

                    "chargingSessions": [{

                        "original":                     original,
                        "signature":                    signature,

                        "@id":                          stationMac     + "-" +
                                                        String(outlet) + "-" +
                                                        String(sessionId),
                        "@context":                     "https://open.charging.cloud/contexts/SessionSignatureFormats/ChargePointCrypt01+json",
                        "begin":                        chargyLib.formatUnixTimestamp(sessionStart ?? NaN),
                        "end":                          chargyLib.formatUnixTimestamp(sessionEnd   ?? NaN),
                        "EVSEId":                       evseId,

                        "authorizationStart": {
                            "@id":                      driverInfo,
                            "type":                     "userId"
                        },

                        "chargingProductRelevance": {
                            "time":                     chargyInterfaces.InformationRelevance.Informative,
                            "energy":                   chargyInterfaces.InformationRelevance.Important,
                            "parking":                  chargyInterfaces.InformationRelevance.Informative,
                            "sessionFee":               chargyInterfaces.InformationRelevance.Informative,
                        },

                        // "signatureInfos": {
                        //     "hash":                     "SHA512",
                        //     "hashTruncation":           "24",
                        //     "algorithm":                "ECC",
                        //     "curve":                    "secp192r1",
                        //     "format":                   "rs"
                        // },

                        "measurements": [{

                            "energyMeterId":        meterSerial,
                            "@context":             "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/ChargePointCrypt01+json",
                            "name":                 "Bezogene Energiemenge",
                            "obis":                 "1-0:1.8.0",
                            "unit":                 energyUnits,
                    //        "unitEncoded":          CTRArray[0]["measuredValue"]["unitEncoded"],
                    //        "valueType":            CTRArray[0]["measuredValue"]["valueType"],
                            "scale":                0,

                            // "signatureInfos": {
                            //     "hash":                 "SHA256",
                            // // "hashTruncation":       "24",
                            //     "algorithm":            "ECDSA",
                            //     "curve":                "secp224k1",
                            //     "format":               "rs"
                            // },

                            "values": [
                                {
                                    "timestamp":        chargyLib.formatUnixTimestamp(chargingStart ?? NaN),
                                    "value":            new Decimal(chargyLib.asNumber(additionalInfo["meter_startreading"]) ?? NaN),
                                    signatures:         []
                                },
                                {
                                    "timestamp":        chargyLib.formatUnixTimestamp(chargingEnd ?? NaN),
                                    "value":            new Decimal(chargyLib.asNumber(additionalInfo["meter_endreading"]) ?? NaN),
                                    signatures:         []
                                }
                            ]

                        }]

                    }],

                    "certainty":        1,
                    "status":           chargyInterfaces.SessionVerificationResult.Unvalidated

                };


                if (parking && parking.length > 0 && CTR.chargingSessions && CTR.chargingSessions.length > 0)
                {

                    const chargingSession = chargyLib.getFirstArrayElement(CTR.chargingSessions, "Missing ChargePoint charging session");

                    chargingSession.parking = [];

                    for (const parkingItem of parking)
                    {

                        const parkingObj = chargyLib.asJSONObject(parkingItem);

                        if (chargyLib.asString(parkingObj?.["seq_num"]) !== "SUBTOTAL")
                        {
                            chargingSession.parking.push({
                                "@id":     "-",
                                begin:     chargyLib.formatUnixTimestamp(chargyLib.asNumber(parkingObj?.["start_time_utc"]) ?? NaN),
                                end:       chargyLib.formatUnixTimestamp(chargyLib.asNumber(parkingObj?.["end_time_utc"])   ?? NaN),
                                overstay:  chargyLib.asNumber(parkingObj?.["overstay"]) === 1,
                            });
                        }

                    }

                }

                return CTR;

            }

            //#endregion

            //#region Second CTR format

            if (SomeJSON["outlet"]              !== undefined &&
                SomeJSON["session_id"]          !== undefined &&
                SomeJSON["station_mac"]         !== undefined &&
                SomeJSON["driver_info"]         !== undefined &&
                SomeJSON["meter_serial"]        !== undefined &&
                SomeJSON["meter_startreading"]  !== undefined &&
                SomeJSON["meter_endreading"]    !== undefined &&
                SomeJSON["total_energy"]        !== undefined &&
                SomeJSON["energy_units"]        !== undefined &&
                SomeJSON["start_time"]          !== undefined &&
                SomeJSON["end_time"]            !== undefined) {

                //#region Documentation

                // {
                //     "outlet":              2,
                //     "session_id":          55,
                //     "station_mac":        "0024b1000002e300",
                //     "driver_info":        "b2dd852e99433cab70ccd45dad5aff55",
                //     "meter_serial":       "240008S",
                //     "meter_startreading":  74.6,
                //     "meter_endreading":    86.6,
                //     "total_energy":        12.0,
                //     "energy_units":       "kWh",
                //     "start_time":          1581763758,  // Is this UTC?
                //     "end_time":            1581772802   // Is this UTC?
                // }


                // PEM Public Key: https://report-uri.com/home/pem_decoder

                // Array
                // (
                //     [bits] => 225
                //     [key]  => -----BEGIN PUBLIC KEY-----
                //               ME4wEAYHKoZIzj0CAQYFK4EEACADOgAEQwudsru6AlnW9u2AG88FPIKkO5yUwC8N
                //               hKM53UhVJ6faX1c+EdhUdi6qj0quGVs9emjJ1N95S6Y=
                //               -----END PUBLIC KEY-----
                //     [ec]   => Array (
                //                   [curve_name] => secp224k1
                //                   [curve_oid]  => 1.3.132.0.32
                //                   [x]          => 430b9db2bbba0259d6f6ed801bcf053c82a43b9c94c02f0d84a339dd
                //                   [y]          => 485527a7da5f573e11d854762eaa8f4aae195b3d7a68c9d4df794ba6
                //               )
                //     [type] => 3
                // )

                //#endregion

                const stationMac    = chargyLib.asString(SomeJSON["station_mac"])  ?? "";
                const outlet        = chargyLib.asNumber(SomeJSON["outlet"])       ?? NaN;
                const sessionId     = chargyLib.asNumber(SomeJSON["session_id"])   ?? NaN;
                const driverInfo    = chargyLib.asString(SomeJSON["driver_info"])  ?? "";
                const meterSerial   = chargyLib.asString(SomeJSON["meter_serial"]) ?? "";
                const energyUnits   = chargyLib.asString(SomeJSON["energy_units"]) ?? "";
                const startTime     = chargyLib.asNumber(SomeJSON["start_time"])   ?? NaN;
                const endTime       = chargyLib.asNumber(SomeJSON["end_time"])     ?? NaN;
                const evseId        = chargyLib.asString(SomeJSON["EVSEId"]) ?? (stationMac + "-" + String(outlet));
                const original      = chargyLib.asString(SomeJSON["original"]);

                // The signature is usually a DER encoded string, but might
                // already be in the rs-format...
                const signature     = chargyLib.asString(SomeJSON["signature"])
                                          ?? chargyLib.asJSONObject(SomeJSON["signature"]) as chargyInterfaces.ISignatureRS | undefined;

                const CTR: IChargepointChargeTransparencyRecord = {

                    "@id":              "chargepoint-" + stationMac     + "-" +
                                                         String(outlet) + "-" +
                                                         String(sessionId),
                    "@context":         "https://open.charging.cloud/contexts/CTR+json",

                    "begin":            chargyLib.formatUnixTimestamp(startTime),
                    "end":              chargyLib.formatUnixTimestamp(endTime),

                    // "description": {
                    //     "de":           "Alle Ladevorgänge"
                    // },

                    "contract": {
                        "@id":          driverInfo,
                        "type":         "userId"
                    },

                    "chargingStationOperators": [{

                        "@id":                      "chargepoint",
                        "description": {
                            "de":                   "chargepoint - Charging Station Operator Services"
                        },

                        "contact": {
                            "email":                    "sales@chargepoint.com",
                            "web":                      "https://www.chargepoint.com",
                            "logoUrl":                  "https://www.chargepoint.com/themes/chargepoint/logo.svg",
                        },

                        "support": {
                            "hotline":                  "+49(69) 95307383",
                            "email":                    "support.eu@chargepoint.com",
                            "web":                      "https://chargepoint.charging.cloud/issues"
                        },

                        "privacy": {
                            "contact":                  "chargepoint, Attn: Data Protection Officer, ChargePoint Network (Netherlands) B.V., Hoogoorddreef 56E, 1101BE Amsterdam",
                            "email":                    "privacy.eu@chargepoint.com ",
                            "web":                      "https://de.chargepoint.com/privacy_policy"
                        },

                        "chargingStations": [{
                            "@id":                      stationMac,
                            // ToDo: The geo location and address are not validated yet!
                            "geoLocation":              chargyLib.asJSONObject(SomeJSON["geoLocation"]) as chargyInterfaces.IGeoLocation | undefined,
                            "address":                  chargyLib.asJSONObject(SomeJSON["address"])     as chargyInterfaces.IAddress     | undefined,
                            "EVSEs": [{
                                "@id":                  evseId,
                                "energyMeters": [{
                                    "@id":                meterSerial,
                                    "manufacturer": {
                                        "name":           "Carlo Gavazzi",
                                        "contact": {
                                            "web":        "https://www.gavazziautomation.com"
                                        }
                                    },
                                    "model": {
                                        "name":           "EM340-DIN.AV2.3.X.S1.X",
                                        "url":            "https://www.gavazziautomation.com/fileadmin/images/PIM/DATASHEET/ENG/EM340_DS_ENG.pdf"
                                    },
                                    "signatureFormat":    "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01",
                                    "signatureInfos": {
                                        "hash":             "SHA256",
                                        "hashTruncation":    24,
                                        "algorithm":        "ECDSA",
                                        "curve":            "secp224k1",
                                        "format":           "rs"
                                    },
                                    "publicKeys": [{
                                        "algorithm":        "secp224k1",
                                        "format":           "DER",
                                        "encoding":         "hex",
                                        "value":            "..."
                                    }]
                                }]
                            }]
                        }]

                    }],

                    "chargingSessions": [{

                        "original":               original,
                        "signature":              signature,

                        "@id":                    stationMac     + "-" +
                                                  String(outlet) + "-" +
                                                  String(sessionId),
                        "@context":               "https://open.charging.cloud/contexts/SessionSignatureFormats/ChargePointCrypt01+json",
                        "begin":                  chargyLib.formatUnixTimestamp(startTime),
                        "end":                    chargyLib.formatUnixTimestamp(endTime),
                        "EVSEId":                 evseId,

                        "authorizationStart": {
                            "@id":                driverInfo,
                            "type":               "userId"
                        },

                        "chargingProductRelevance": {
                            "time":               chargyInterfaces.InformationRelevance.Informative,
                            "energy":             chargyInterfaces.InformationRelevance.Important,
                            "parking":            chargyInterfaces.InformationRelevance.Informative,
                            "sessionFee":         chargyInterfaces.InformationRelevance.Informative,
                        },

                        "measurements": [{

                            "energyMeterId":  meterSerial,
                            "@context":       "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/ChargePointCrypt01+json",
                            "name":           "Bezogene Energiemenge",
                            "obis":           "1-0:1.8.0",
                            "unit":           energyUnits,
                            "scale":          0,

                            "values": [
                                {
                                    "timestamp":        chargyLib.formatUnixTimestamp(startTime),
                                    "value":            new Decimal(chargyLib.asNumber(SomeJSON["meter_startreading"]) ?? NaN),
                                    "signatures":       []
                                },
                                {
                                    "timestamp":        chargyLib.formatUnixTimestamp(endTime),
                                    "value":            new Decimal(chargyLib.asNumber(SomeJSON["meter_endreading"]) ?? NaN),
                                    "signatures":       []
                                }
                            ]

                        }]

                    }],

                    "certainty":  1,
                    "status":     chargyInterfaces.SessionVerificationResult.Unvalidated

                };

                return CTR;

            }

            //#endregion

        }
        catch (exception)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty: 0
            }
        }

        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   this.chargy.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat"),
            certainty: 0
        }

    }

    //#endregion

}


export interface IChargepointMeasurementValue extends chargeTransparencyRecord.IMeasurementValue
{
    statusMeter:                   string,
    secondsIndex:                  number,
    paginationId:                  string,
    logBookIndex:                  string
}

export interface IChargePointCrypt01Result extends chargyInterfaces.ICryptoResult
{
    sha256value?:                  string,
    meterId?:                      string,
    meter?:                        chargyInterfaces.IEnergyMeter,
    timestamp?:                    string,
    infoStatus?:                   string,
    secondsIndex?:                 string,
    paginationId?:                 string,
    obis?:                         string,
    unitEncoded?:                  string,
    scale?:                        string,
    value?:                        string,
    logBookIndex?:                 string,
    authorizationStart?:           string,
    authorizationStop?:            string,
    authorizationStartTimestamp?:  string,
    publicKey?:                    string,
    publicKeyFormat?:              string,
    publicKeySignatures?:          Array<unknown>,
    signature?:                    chargyInterfaces.ISignatureRS
}


// A session without a time states "Invalid date" in both.
function sameInstant(left: string, right: string): boolean {
    return left === right || chargyLib.parseUTC(left).getTime() === chargyLib.parseUTC(right).getTime();
}


const sessionAlgorithms: ReadonlySet<string> = new Set(["secp224k1", "secp256r1", "secp384r1", "secp521r1"]);

function algorithmOf(publicKey: publicKeyInfo.IPublicKey): string {
    return typeof publicKey.algorithm === "object" ? publicKey.algorithm.name : publicKey.algorithm;
}

export class ChargePointCrypt01 extends ACrypt {

    // For older chargepoint charging station firmwares
    // Koblitz 224-bit curve: secp224k1
    // https://www.secg.org/sec2-v2.pdf

    // For newer chargepoint charging station firmwares
    // NIST/ANSI X9.62 named 256-bit elliptic curve: secp256r1
    // https://www.secg.org/sec2-v2.pdf

    constructor(chargy:  Chargy) {
        super("ECC secp224k1/secp256r1",
              chargy);
    }


    /** Whether the key can be read, which says nothing about a signature yet. */
    private isUsable(publicKey: publicKeyInfo.IPublicKey): boolean
    {
        try
        {
            switch (algorithmOf(publicKey))
            {
                case "secp224k1": return /^04[0-9a-f]{112}$/iu.test(publicKey.value);
                case "secp256r1": this.curve256r1.keyFromPublic(publicKey.value, 'hex'); return true;
                case "secp384r1": this.curve384r1.keyFromPublic(publicKey.value, 'hex'); return true;
                case "secp521r1": this.curve521r1.keyFromPublic(publicKey.value, 'hex'); return true;
                default:          return false;
            }
        }
        catch
        {
            return false;
        }
    }


    async VerifyChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession,
                                detachedKeys: chargeTransparencyRecord.IChargeTransparencyRecord["publicKeys"] = [],
                                tryAllKeys = true): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        if (chargingSession.ctr === undefined)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSignature,
                message:   this.chargy.GetMultilanguageText("InvalidSignature"),
                certainty: 0
            }
        }

        try
        {

            let   sessionResult  = chargyInterfaces.SessionVerificationResult.UnknownSessionFormat;
            const plainText      = chargingSession.original != null ? chargyLib.signedTextFromBase64(chargingSession.original) : "";

            //#region Convert signature into rs-format...

            if (chargingSession.signature         !=  null &&
                chargingSession.signature         !== ""   &&
                typeof(chargingSession.signature) === 'string')
            {

                const decodedSignature      = decodeDERECDSASignature(Buffer.from(chargingSession.signature, 'hex'));

                chargingSession.signature   = { r: decodedSignature.rHex,
                                                s: decodedSignature.sHex };

            }

            //#endregion

            //#region Find public key, or use all available public keys

            const publicKeyId  = chargingSession.EVSEId?.replace(/:/g, "").replace(/-/g, "_");
            const embedded = chargingSession.ctr.publicKeys ?? [];
            const statedEVSE = (key: publicKeyInfo.IPublicKey): unknown => chargyLib.asJSONObject(key.subject)?.["EVSEId"];
            const isForEVSE  = (key: publicKeyInfo.IPublicKey): boolean => publicKeyId !== undefined && (statedEVSE(key) ?? key["@id"]) === publicKeyId;
            const matches    = embedded.filter(isForEVSE);

            // Separate key files are tried, the signature decides. Those for this
            // EVSE come first. A key that states another EVSE itself is not used.
            const separate   = detachedKeys.filter(key => sessionAlgorithms.has(algorithmOf(key)) && (isForEVSE(key) || (tryAllKeys && statedEVSE(key) === undefined))).
                                            sort((a, b) => Number(isForEVSE(b)) - Number(isForEVSE(a)));
            const candidates = [...(matches.length > 0 || separate.some(isForEVSE) ? matches : embedded), ...separate];
            // A broken key must not prevent the next one from being tried.
            const usable     = candidates.filter(key => this.isUsable(key));
            const publicKeys = usable.length > 0 ? usable : candidates;
            // A record must not contradict itself.
            if (new Set(matches.map(key => key.value.toLowerCase())).size > 1)
                return {
                    status: chargyInterfaces.SessionVerificationResult.InvalidPublicKey,
                    errors: [chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Conflicting ChargePoint keys"),
                        chargyInterfaces.ErrorLevel.high, "AMBIGUOUS_EXTERNAL_KEY")],
                    certainty: 0
                };

            if (publicKeys.length == 0)
                return {
                    status:    chargyInterfaces.SessionVerificationResult.PublicKeyNotFound,
                    message:   this.chargy.GetMultilanguageText("Public key notFound"),
                    certainty: 0
                }

            //#endregion

            //#region Validate session

            if (plainText                 !== ""   &&
                chargingSession.signature !=  null &&
                chargingSession.signature !== "")
            {

                let sha225Value: string|null = null;
                let sha256Value: string|null = null;
                let sha384Value: string|null = null;
                let sha512Value: string|null = null;

                for (const publicKey of publicKeys)
                {

                    const algorithm = algorithmOf(publicKey);

                    switch (algorithm)
                    {

                        case "secp224k1":

                            sha225Value          = sha225Value ?? (BigInt("0x" + (await chargyLib.sha256(plainText))) >> BigInt(31)).toString(16);
                            sessionResult        = this.curve224k1.validate(BigInt("0x" + sha225Value),
                                                                            BigInt("0x" + (chargingSession.signature.r)),
                                                                            BigInt("0x" + (chargingSession.signature.s)),
                                                                          [ BigInt("0x" + publicKey.value.slice( 2,  58)),
                                                                            BigInt("0x" + publicKey.value.slice(58, 114)) ])
                                                       ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                                       : chargyInterfaces.SessionVerificationResult.InvalidSignature;
                            break;

                        case "secp256r1":
                            sha256Value          = sha256Value ?? await chargyLib.sha256(plainText);
                            sessionResult        = this.curve256r1.keyFromPublic(publicKey.value, 'hex').
                                                                   verify       (sha256Value,
                                                                                 chargingSession.signature)
                                                       ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                                       : chargyInterfaces.SessionVerificationResult.InvalidSignature;
                            break;

                        case "secp384r1":
                            sha384Value          = sha384Value ?? await chargyLib.sha384(plainText);
                            sessionResult        = this.curve384r1.keyFromPublic(publicKey.value, 'hex').
                                                                   verify       (sha384Value,
                                                                                 chargingSession.signature)
                                                       ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                                       : chargyInterfaces.SessionVerificationResult.InvalidSignature;
                            break;

                        case "secp521r1":
                            sha512Value          = sha512Value ?? await chargyLib.sha512(plainText);
                            sessionResult        = this.curve521r1.keyFromPublic(publicKey.value, 'hex').
                                                                   verify       (sha512Value,
                                                                                 chargingSession.signature)
                                                       ? chargyInterfaces.SessionVerificationResult.ValidSignature
                                                       : chargyInterfaces.SessionVerificationResult.InvalidSignature;
                            break;

                    }

                    if (sessionResult == chargyInterfaces.SessionVerificationResult.ValidSignature)
                    {

                        chargingSession.publicKey = publicKey;
                        rememberSignature(chargingSession, "ChargePoint", ecdsaProfile(algorithm), publicKey.value, plainText);

                        switch (algorithm)
                        {

                            case "secp224k1":
                                chargingSession.hashValue = sha225Value ?? "";
                                break;

                            case "secp256r1":
                                chargingSession.hashValue = sha256Value ?? "";
                                break;

                            case "secp384r1":
                                chargingSession.hashValue = sha384Value ?? "";
                                break;

                            case "secp521r1":
                                chargingSession.hashValue = sha512Value ?? "";
                                break;

                        }

                        // Stop at the first matching public key: when no key matched the
                        // EVSE Id above, all available keys are tried as a fallback and a
                        // later, non-matching key would otherwise overwrite this result.
                        break;

                    }

                }

            }

            //#endregion

            // With separate key files nobody can tell a missing key from changed data.
            const noKeyFits = separate.length > 0 && sessionResult === chargyInterfaces.SessionVerificationResult.InvalidSignature
                                  ? { errors: [chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Verification_NoSuppliedKeyFits"),
                                          chargyInterfaces.ErrorLevel.high, "Verification_NoSuppliedKeyFits", String(publicKeys.length))] }
                                  : {};

            //#region Validate measurements

            for (const measurement of chargingSession.measurements ?? [])
            {

                chargyLib.setInternalReference(measurement, "chargingSession", chargingSession);

                // Must include at least two measurements (start & stop)
                if (measurement.values.length > 1)
                {

                    //#region Validate measurements...

                    for (const measurementValue of measurement.values)
                    {
                        chargyLib.setInternalReference(measurementValue, "measurement", measurement);
                        await this.VerifyMeasurement(measurementValue as IChargepointMeasurementValue);
                    }

                    //#endregion

                    //#region Find an overall result...

                    for (const measurementValue of measurement.values)
                    {
                        if (measurementValue.result?.status !== chargyInterfaces.VerificationResult.ValidSignature &&
                            measurementValue.result?.status !== chargyInterfaces.VerificationResult.NoOperation)
                        {
                            return {
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSignature,
                                message:   this.chargy.GetMultilanguageText("InvalidSignature"),
                                ...noKeyFits,
                                certainty: 0
                            }
                        }
                    }

                    //#endregion

                    for (let i = 0; i < measurement.values.length; i++)
                    {

                        const currentResult = measurement.values[i]?.result;

                        if (currentResult !== undefined) {

                            //#region Adapt start value

                            if (i == 0)
                            {
                                switch (currentResult.status)
                                {

                                    case chargyInterfaces.VerificationResult.ValidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.ValidStartValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.NoOperation:
                                        currentResult.status = chargyInterfaces.VerificationResult.StartValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.InvalidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.InvalidStartValue;
                                        break;

                                    default:
                                        break;

                                }
                            }

                            //#endregion

                            //#region Adapt stop value

                            else if (i == measurement.values.length-1)
                            {
                                switch (currentResult.status)
                                {

                                    case chargyInterfaces.VerificationResult.ValidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.ValidStopValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.NoOperation:
                                        currentResult.status = chargyInterfaces.VerificationResult.StopValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.InvalidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.InvalidStopValue;
                                        break;

                                    default:
                                        break;

                                }
                            }

                            //#endregion

                            //#region Adapt intermediate values

                            else
                            {
                                switch (currentResult.status)
                                {

                                    case chargyInterfaces.VerificationResult.ValidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.ValidIntermediateValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.NoOperation:
                                        currentResult.status = chargyInterfaces.VerificationResult.IntermediateValue;
                                        break;

                                    case chargyInterfaces.VerificationResult.InvalidSignature:
                                        currentResult.status = chargyInterfaces.VerificationResult.InvalidStopValue;
                                        break;

                                    default:
                                        break;

                                }

                            }

                            //#endregion

                        }

                    }

                }
                else if (sessionResult === chargyInterfaces.SessionVerificationResult.ValidSignature ||
                         sessionResult === chargyInterfaces.SessionVerificationResult.UnknownSessionFormat)
                    sessionResult = chargyInterfaces.SessionVerificationResult.AtLeastTwoMeasurementsRequired;

            }

            //#endregion

            //#region Compare the readings with the signed text

            // The signature covers the original text of the session only. The readings
            // beside it are what is shown, so they must be the ones this text states.
            if (sessionResult === chargyInterfaces.SessionVerificationResult.ValidSignature &&
                !this.markUnsignedReadings(chargingSession, plainText))
            {
                signatureMaterial.delete(chargingSession);
                return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidMeasurement,
                    errors:    [chargyInterfaces.CreateError(this.chargy.GetMultilanguageText("Verification_SignatureMismatch"),
                                    chargyInterfaces.ErrorLevel.high, "Verification_SignatureMismatch")],
                    certainty: 0
                };
            }

            //#endregion

            return {
                status:    sessionResult,
                ...noKeyFits,
                certainty: .5
            }

        }
        catch (exception)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSignature,
                message:   this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty: 0
            }
        }

    }

    /** Compare all readings of a session with those of its signed text and mark
     * the others as InvalidMeasurement. */
    private markUnsignedReadings(chargingSession: chargeTransparencyRecord.IChargingSession,
                                 plainText:       string): boolean
    {

        let signed: chargeTransparencyRecord.IMeasurement | undefined;

        try
        {
            const record = new ChargePoint(this.chargy).TryToParseChargepointFormat(JSON.parse(plainText.replace(/^\ufeff/u, "")));
            if (IsAChargeTransparencyRecord(record))
                signed = record.chargingSessions?.[0]?.measurements?.[0];
        }
        catch
        {
            // A signed text that is no ChargePoint session states no reading.
        }

        let allSigned = true;

        for (const measurement of chargingSession.measurements ?? [])
        {

            const sameSeries = measurement.obis          === signed?.obis            &&
                               measurement.unit          === signed.unit             &&
                               measurement.scale         === signed.scale            &&
                               measurement.values.length === signed.values.length    &&
                               isSignedMeter(measurement, signed.energyMeterId)      &&
                               !replacesSignedUnit(measurement);

            for (const [index, measurementValue] of measurement.values.entries())
            {

                const signedValue = sameSeries ? signed?.values[index] : undefined;

                if (signedValue === undefined ||
                    !chargyLib.sameDecimalValue(measurementValue.value, signedValue.value) ||
                    !sameInstant(measurementValue.timestamp, signedValue.timestamp))
                {
                    measurementValue.result = { status: chargyInterfaces.VerificationResult.InvalidMeasurement };
                    this.AddVerificationError(measurementValue.result, "Verification_SignatureMismatch");
                    allSigned = false;
                }

            }

        }

        return allSigned;

    }

    async VerifyMeasurement(measurementValue: IChargepointMeasurementValue): Promise<IChargePointCrypt01Result>
    {

        // Note: chargepoint does not sign individual measurements!

        function setResult(verificationResult: chargyInterfaces.VerificationResult): IChargePointCrypt01Result
        {
            cryptoResult.status     = verificationResult;
            measurementValue.result = cryptoResult;
            return cryptoResult;
        }

        chargyLib.setInternalReference(measurementValue, "method", this);

        const cryptoResult:IChargePointCrypt01Result = {
            status: chargyInterfaces.VerificationResult.NoOperation,
        };

        return Promise.resolve(setResult(chargyInterfaces.VerificationResult.NoOperation));

    }

    async BuildMeasurementDetails(measurementValue: IChargepointMeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        if (measurementValue.measurement?.chargingSession === undefined)
            return new Error("Invalid measurement!");

        const chargingSession = measurementValue.measurement.chargingSession;
        const result          = measurementValue.result as IChargePointCrypt01Result;
        const algorithmName   = (typeof chargingSession.publicKey?.algorithm === "object")
                                    ? chargingSession.publicKey.algorithm.name
                                    : chargingSession.publicKey?.algorithm ?? "";
        const algorithmType   = (typeof chargingSession.publicKey?.type === "object")
                                    ? chargingSession.publicKey.type.name
                                    : chargingSession.publicKey?.type;

        let hashInfo = "";
        switch (algorithmName)
        {
            case "secp224k1": hashInfo = "(SHA256, 225 Bits, hex)"; break;
            case "secp256r1": hashInfo = "(SHA256, 256 Bits, hex)"; break;
            case "secp384r1": hashInfo = "(SHA384, 384 Bits, hex)"; break;
            case "secp521r1": hashInfo = "(SHA512, 512 Bits, hex)"; break;
        }

        let publicKeyModel: IMeasurementPublicKeyModel | undefined;
        if (chargingSession.publicKey != null)
        {
            const signatures: IMeasurementPublicKeySignature[] = [];
            if (result.publicKeySignatures)
            {
                for (const signature of result.publicKeySignatures)
                {
                    try
                    {
                        const signatureCheck = await this.chargy.CheckMeterPublicKeySignatureResult(
                            measurementValue.measurement.chargingSession.chargingStation,
                            measurementValue.measurement.chargingSession.EVSE,
                            measurementValue.measurement.chargingSession.EVSE?.energyMeters?.[0],
                            measurementValue.measurement.chargingSession.EVSE?.energyMeters?.[0]?.publicKeys?.[0],
                            signature
                        );
                        if (signatureCheck !== null)
                            signatures.push(signatureCheck);
                    }
                    catch
                    {
                        // Optional public key signature metadata is displayed only when available.
                    }
                }
            }

            publicKeyModel = {
                header: "Public Key (" +
                        (algorithmType != null && algorithmType.length > 0 ? algorithmType + ", " : "") +
                        (algorithmName.length > 0 ? algorithmName + ", " : "") +
                        "hex)",
                kind:     "leadingFour",
                value:    chargingSession.publicKey.value,
                fallback: "",
                ...(signatures.length > 0 ? { signatures } : {})
            };
        }

        let expectedSignature: IMeasurementExpectedSignatureModel | undefined;
        if (chargingSession.signature != null)
        {
            const header = "Erwartete Signatur (secrrct.sign, rs, hex)";
            if (typeof chargingSession.signature !== 'string')
            {
                expectedSignature = {
                    header,
                    kind: "rs",
                    r:    chargingSession.signature.r.toLowerCase().padStart(56, '0').match(/.{1,8}/g)?.join(" ") ?? "",
                    s:    chargingSession.signature.s.toLowerCase().padStart(56, '0').match(/.{1,8}/g)?.join(" ") ?? ""
                };
            }
            else if (chargingSession.signature)
            {
                expectedSignature = {
                    header,
                    kind:  "plain",
                    value: chargingSession.signature.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "-"
                };
            }
            else
            {
                expectedSignature = { header, kind: "plain", value: "" };
            }
        }

        let signatureCheck: IMeasurementVerificationBadge | undefined;
        if (chargingSession.verificationResult != null)
        {
            switch (chargingSession.verificationResult.status)
            {
                case chargyInterfaces.SessionVerificationResult.PublicKeyNotFound:
                case chargyInterfaces.SessionVerificationResult.InvalidPublicKey:
                    signatureCheck = this.BuildVerificationBadge(false, "Ungültiger Public Key");
                    break;
                case chargyInterfaces.SessionVerificationResult.ValidSignature:
                    signatureCheck = this.BuildVerificationBadge(true,  "Gültige Signatur");
                    break;
                default:
                    signatureCheck = this.BuildVerificationBadge(false, "Ungültige Signatur");
                    break;
            }
        }

        return {
            intro: this.BuildIntro("ChargePointCrypt01", algorithmName),
            plainText: {
                kind:   "preformatted",
                header: "Plain text (secrrct)",
                text:   chargyLib.signedTextFromBase64(chargingSession.original ?? "")
            },
            hashedPlainText: {
                header: "Hashed plain text " + hashInfo,
                value:  chargingSession.hashValue?.match(/.{1,8}/g)?.join(" ") ?? "0x00000000000000000000000000000000000"
            },
            ...(publicKeyModel    !== undefined ? { publicKey:         publicKeyModel    } : {}),
            ...(expectedSignature !== undefined ? { expectedSignature: expectedSignature } : {}),
            ...(signatureCheck    !== undefined ? { signatureCheck:    signatureCheck    } : {})
        };

    }

}
