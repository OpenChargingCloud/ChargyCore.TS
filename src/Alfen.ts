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

import { rememberSignature, ecdsaProfile } from "./ReplayFacts";
import { rememberAlfenCosts }              from "./CTRSource";
import type { Chargy }                     from './chargy'
import { ACrypt }                          from './ACrypt'
import type { IMeasurementDetailModel,
              IMeasurementExpectedSignatureModel,
              IMeasurementPublicKeyModel,
              IMeasurementPublicKeySignature,
              IMeasurementVerificationBadge } from './MeasurementDetails'
import * as chargyInterfaces               from './interfaces/chargyInterfaces'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import * as chargyLib                      from './interfaces/chargyLib'
import { fitsHex, fitsText, fitsTime32, fitsUnsigned, isSignedMeter, isWholeOBIS, showsSignedUnit } from './SignedReadings'
import base32Decode                        from 'base32-decode';
import Decimal                             from 'decimal.js';


// A single decoded 82-byte Alfen adapter data set.
interface IAlfenDataSet
{
    StatusMeter:    string;
    StatusAdapter:  string;
    SecondIndex:    number;
    Timestamp:      string;
    Value:          Decimal;
    Paging:         number;
    Signature:      string;
}

export class Alfen  {

    private readonly chargy: Chargy;

    constructor(chargy:  Chargy) {
        this.chargy  = chargy;
    }

    private bufferToHex(buffer: ArrayBuffer, Reverse?: boolean) : string {
        return (Reverse === true
                    ? Array.from(new Uint8Array(buffer)).reverse()
                    : Array.from(new Uint8Array(buffer))
               ).map (b => b.toString(16).padStart(2, "0")).join("");
    }

    private bufferToNumber(buffer: ArrayBuffer) : number {
        return parseInt(Array
            .from(new Uint8Array(buffer))
            .map (b => b.toString(16).padStart(2, "0"))
            .join(""), 16);
    }

    //#region TryToParseALFENFormat(Content)

    public TryToParseALFENFormat(Content:         string|string[],
                                 ContainerInfos:  chargyInterfaces.IContainerInfos)

        : chargeTransparencyRecord.IChargeTransparencyRecord |
          chargyInterfaces.        ISessionCryptoResult

    {

        // AP;
        // 0;
        // 3;
        // AJ2J7LYMGCIWT4AHUJPPFIIVB3FGRV2JQ2HVZG2I;
        // BIHEIWSHAAA2WZUZOYYDCNWTWAFACRC2I4ADGAEDQ4AAAABASMBFSAHY2JWF2AIAAEEAB7Y6ABUVEAAAAAAAAABQGQ2EMNCFIVATANRVII4DAAAAAAAAAAADAAAAABIAAAAA====;
        // S27J5BHL22ZBNFYTHTK433G7VU7Z6NN4JKO5DNPE7FNMT3SM3ZJGVWJ6ZKUOKE2LK4W63JYP4E6CY===;

        // AP;
        // 1;
        // 3;
        // AJ2J7LYMGCIWT4AHUJPPFIIVB3FGRV2JQ2HVZG2I;
        // BIHEIWSHAAA2WZUZOYYDCNWTWAFACRC2I4ADGAEDQ4AAAAAQEMWVSAASAAAAAAIAAEEAB7Y6ABXFEAAAAAAAAABQGQ2EMNCFIVATANRVII4DAAAAAAAAAAADAAAAABQAAAAA====;
        // MVYFHY24SFHI35DSXBSXRFMQP4OLYVO77TIQ6REROGCPWHY36AXIU4FD4W4Q2AHBZSNJXWCIRXAGS===;

        try
        {
            // The container infos are optional and provided by the
            // surrounding container parsers (OCPI, chargeIT, ...).
            const containerInfos   = chargyLib.asJSONObject(ContainerInfos) ?? {};
            const chargingSession  = chargyLib.asJSONObject(containerInfos["chargingSession"]);
            const chargingStation  = chargyLib.asJSONObject(containerInfos["chargingStation"]);
            const evse             = chargyLib.asJSONObject(containerInfos["EVSE"]);
            const connector        = chargyLib.asJSONObject(containerInfos["connector"]);
            const energyMeter      = chargyLib.asJSONObject(containerInfos["energyMeter"]);

            const common = {
                    PublicKey:           "",
                    PublicKeyFormat:     "",
                    AdapterId:           "",
                    AdapterFWVersion:    "",
                    AdapterFWChecksum:   "",
                    MeterId:             "",
                    ObisId:              "",
                    UnitEncoded:         0,
                    Scalar:              0,
                    UID:                 "",
                    InternalSessionId:   0,
                    dataSets:            new Array<IAlfenDataSet>()
            };

            let signedValues:string[] = [];
            if (typeof (Content) === 'string')
                signedValues = Content.split(/\r\n|\r|\n/g);
            else
                signedValues = Content;

            let previousTimestamp = "";

            for (let i=0; i<signedValues.length; i++)
            {

                const elements = chargyLib.getArrayElement(signedValues, i, "Missing Alfen signed value").split(';');

                if (elements.length != 6 && elements.length != 7)
                    return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText("Invalid number of signed meter values!"),
                        certainty: 0
                    };

                const FormatId               = chargyLib.getArrayElement(elements, 0, "Missing Alfen format id");       //  2 bytes
                const Type                   = chargyLib.getArrayElement(elements, 1, "Missing Alfen type");            //  1 byte; "0": start meter value | "1": stop meter value | "2": intermediate value
                const BlobVersion            = chargyLib.getArrayElement(elements, 2, "Missing Alfen blob version");    //  1 byte; "3" (current version)
                const publicKeyValue         = chargyLib.getArrayElement(elements, 3, "Missing Alfen public key");
                const PublicKey              = base32Decode(publicKeyValue, 'RFC4648');                     // 25 bytes; base32 encoded; secp192r1
                const DataSet:  ArrayBuffer  = base32Decode(chargyLib.getArrayElement(elements, 4, "Missing Alfen data set"), 'RFC4648');    // 82 bytes; base32 encoded
                const Signature:ArrayBuffer  = base32Decode(chargyLib.getArrayElement(elements, 5, "Missing Alfen signature"), 'RFC4648');  // 48 bytes; base32 encoded; secp192r1

                // Verify common public key
                if (common.PublicKey === "")
                    common.PublicKey = publicKeyValue;
                else if (publicKeyValue !== common.PublicKey)
                    return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText("Inconsistent public keys!"),
                        certainty: 0
                    };

                if (FormatId              !== "AP" ||
                    Type.length           !==  1   ||
                    BlobVersion.length    !==  1   ||
                    BlobVersion           !== "3"  ||
                    PublicKey.byteLength  !== 25   ||
                    DataSet.byteLength    !== 82   ||
                    Signature.byteLength  !== 48)
                {
                    return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText("Invalid charging session format!"),
                        certainty: 0
                    };
                }

                // The public key byte length is guaranteed to be 25 by the check above.
                common.PublicKeyFormat = "secp192r1";

                // Everything is Little Endian
                const AdapterId            = this.bufferToHex(DataSet.slice( 0, 10));                                                              // 0a 54 65 73 74 44 65 76 00 09
                const AdapterFWVersion     = String.fromCharCode(...new Uint8Array(DataSet.slice(10, 14)));                                        // ASCII: 76 30 31 34 (v014)
                const AdapterFWChecksum    = this.bufferToHex(DataSet.slice(14, 16));                                                              // B9 79
                const MeterId              = this.bufferToHex(DataSet.slice(16, 26));                                                              // 0A 01 44 5A 47 00 33 00 25 02
                const MeterStatus          = this.bufferToHex(DataSet.slice(26, 28), true);                                                        // 00 00
                const AdapterStatus        = this.bufferToHex(DataSet.slice(28, 30), true);                                                        // 00 10
                const SecondIndex          = new DataView(DataSet.slice(30, 34), 0).getInt32(0, true);                                             // 28 71 9A 02 => 43675944 dec
                const Timestamp            = new Date(new DataView(DataSet.slice(34, 38), 0).getInt32(0, true) * 1000).toISOString();              // UNIX timestamp: 91 91 3D 5C => 1547538833 => 2019-01-15T07:53:53Z
                const ObisId               = this.bufferToHex(DataSet.slice(38, 44));                                                              // 01 00 01 08 00 ff
                const UnitEncoded          = this.bufferToNumber(DataSet.slice(44, 45));                                                           // 1e => 30 => Wh
                const Scalar               = new DataView(DataSet).getInt8(45);                                                              // 00
                const Value                = new DataView(DataSet.slice(46, 54), 0).getBigInt64(0, true);                                          // 73 29 00 00 00 00 00 00 => 10611 Wh so 10,611 KWh
                const UID                  = String.fromCharCode(...new Uint8Array(DataSet.slice(54, 74))).replace(/\0.*$/g, '');                  // ASCII: 30 35 38 39 38 41 42 42 00 00 00 00 00 00 00 00 00 00 00 00 => UID: 05 89 8A BB
                const InternalSessionId    = new DataView(DataSet.slice(74, 78), 0).getInt32(0, true)                                              // 81 01 00 00 => 385(dec)
                const Paging               = new DataView(DataSet.slice(78, 82), 0).getInt32(0, true);                                             // 47 02 00 00 => 583(dec)


                if (common.AdapterId === "")
                    common.AdapterId = AdapterId;
                else if (AdapterId !== common.AdapterId)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent Alfen adapter identification!"),
                        certainty:  0
                    };

                if (common.AdapterFWVersion === "")
                    common.AdapterFWVersion = AdapterFWVersion;
                else if (AdapterFWVersion !== common.AdapterFWVersion)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent Alfen adapter firmware version!"),
                        certainty:  0
                    };

                if (common.AdapterFWChecksum === "")
                    common.AdapterFWChecksum = AdapterFWChecksum;
                else if (AdapterFWChecksum !== common.AdapterFWChecksum)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent Alfen adapter firmware checksum!"),
                        certainty:  0
                    };

                if (common.MeterId === "")
                    common.MeterId = MeterId;
                else if (MeterId !== common.MeterId)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent meter identification!"),
                        certainty:  0
                    };

                if (common.ObisId === "")
                    common.ObisId = ObisId;
                else if (ObisId !== common.ObisId)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent OBIS code!"),
                        certainty:  0
                    };

                if (common.UnitEncoded === 0)
                    common.UnitEncoded = UnitEncoded;
                else if (UnitEncoded !== common.UnitEncoded)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent unit (encoded) value!"),
                        certainty:  0
                    };

                if (i === 0)
                    common.Scalar = Scalar;
                else if (Scalar !== common.Scalar)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent measurement scalar!"),
                        certainty:  0
                    };

                if (common.UID === "")
                    common.UID = UID;
                else if (UID !== common.UID)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent user identification!"),
                        certainty:  0
                    };

                if (common.InternalSessionId === 0)
                    common.InternalSessionId = InternalSessionId;
                else if (InternalSessionId !== common.InternalSessionId)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.chargy.GetMultilanguageText("Inconsistent internal charging session identification!"),
                        certainty:  0
                    };

                if (previousTimestamp !== "" && previousTimestamp > Timestamp)
                    return {
                        status:     chargyInterfaces.SessionVerificationResult.InconsistentTimestamps,
                        message:    this.chargy.GetMultilanguageText("Inconsistent timestamps!"),
                        certainty:  0
                    };
                else
                    previousTimestamp = Timestamp;


                common.dataSets.push({
                    "StatusMeter":        MeterStatus,
                    "StatusAdapter":      AdapterStatus,
                    "SecondIndex":        SecondIndex,
                    "Timestamp":          Timestamp,
                    "Value":              new Decimal(Value.toString()),  // Workaround for Decimal.js, as it does not support BigInt!
                    "Paging":             Paging,
                    "Signature":          this.bufferToHex(Signature)
                });

            }

            const evseId             = ContainerInfos.chargingStations?.[0]?.EVSEs?.[0]?.["@id"] ?? "DE*GEF*EVSE*CHARGY*1";
            const chargingStationId  = ContainerInfos.chargingStations?.[0]?.["@id"]             ?? "DE*GEF*STATION*CHARGY*1";
            const chargingSessionId  = chargyLib.asString(chargingSession?.["@id"]);

            const firstDataSet       = chargyLib.getFirstArrayElement(common.dataSets, "Missing first Alfen data set");
            const lastDataSet        = chargyLib.getLastArrayElement (common.dataSets, "Missing last Alfen data set");

            const _CTR: IAlfenChargeTransparencyRecord = {

                 "@id":              chargingSessionId ?? common.InternalSessionId.toString(),
                 "@context":         "https://open.charging.cloud/contexts/CTR+json",

                 "begin":            firstDataSet.Timestamp,
                 "end":              lastDataSet.Timestamp,

                 "description": {
                     "de":           "Alle Ladevorgänge",
                     "en":           "All charging sessions"
                 },

                 "contract": {
                     "@id":          common.UID,
                 },

                 "chargingPools": [
                     {
                         "@id":                      "DE*GEF*POOL*CHARGY*1",
                         "description":              { "en": "GraphDefined CHARGY Virtual Charging Pool 1" },

                         "chargingStations": [
                             {
                                 "@id":                      chargingStationId,
                                 // ToDo: The container infos are not validated yet!
                                 "description":              chargyLib.asJSONObject(chargingStation?.["description"])     as chargyLib.I18NString | undefined,
                                 "manufacturer": {
                                     "name":                 chargyLib.asString    (chargingStation?.["manufacturer"])
                                 },
                                 "model": {
                                     "name":                 chargyLib.asString    (chargingStation?.["type"])
                                 },
                                 "hardware": {
                                     "serialNumber":         chargyLib.asString    (chargingStation?.["serialNumber"])
                                 },
                                 "firmware": {
                                    "version":               chargyLib.asString    (chargingStation?.["softwareVersion"])
                                 },
                                 "legalCompliance":          chargyLib.asJSONObject(chargingStation?.["legalCompliance"]) as chargyInterfaces.ILegalCompliance   | undefined,
                                 "geoLocation":              chargyLib.asJSONObject(chargingStation?.["geoLocation"])     as chargyInterfaces.IGeoLocation       | undefined,
                                 "address":                  chargyLib.asJSONObject(chargingStation?.["address"])         as chargyInterfaces.IAddress           | undefined,
                                 "EVSEs": [
                                     {
                                         "@id":                      evseId,
                                         "description":              chargyLib.asJSONObject(evse?.["description"])        as chargyLib.I18NString | undefined,
                                         "connectors": [ {
                                             "type":                     chargyLib.asString(connector?.["type"])   ?? "",
                                             "cable": {
                                                "length":                   chargyLib.asNumber(connector?.["cableLength"]) ?? 0
                                             }
                                          } ],
                                         "energyMeters": [
                                             {
                                                 "@id":                      common.MeterId,
                                                 "manufacturer": {
                                                    "name":                  chargyLib.asString(energyMeter?.["manufacturer"]),
                                                    "contact":               { "web": chargyLib.asString(energyMeter?.["manufacturerURL"]) }
                                                 },
                                                 "model": {
                                                    "name":                  chargyLib.asString(energyMeter?.["model"]),
                                                    "url":                   chargyLib.asString(energyMeter?.["modelURL"])
                                                 },
                                                 "hardware": {
                                                    "revision":              chargyLib.asString(energyMeter?.["hardwareVersion"])
                                                 },
                                                 "firmware": {
                                                    "version":               common.AdapterFWVersion,
                                                    "checksum":              common.AdapterFWChecksum
                                                 },
                                                 "signatureFormat":          "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/AlfenCrypt01",
                                                 "publicKeys": [
                                                     {
                                                         "value":                    common.PublicKey,
                                                         "algorithm":                common.PublicKeyFormat,
                                                         "format":                   "DER",
                                                         "encoding":                 "base32"
                                                     }
                                                 ]
                                             }
                                         ]
                                     }
                                 ]
                             }
                         ],
                     }
                 ],

                 // Wrapper metadata remains outside the signed AP dataset.
                 "chargingTariffs":  chargyLib.asJSONArray(containerInfos["chargingTariffs"]) as chargyInterfaces.IChargingTariff[] | undefined,

                 "chargingSessions": [

                     {

                         "@id":                          chargingSessionId ?? common.InternalSessionId.toString(),
                         "@context":                     "https://open.charging.cloud/contexts/SessionSignatureFormats/AlfenCrypt01+json",
                         "begin":                        firstDataSet.Timestamp,
                         "end":                          lastDataSet.Timestamp,
                         "internalSessionId":            common.InternalSessionId.toString(),
                         "EVSEId":                       evseId,

                         "authorizationStart": {
                             "@id":                      common.UID,
                         },

                         // getSessionCostEvidence exposes the scope of these unverified fields.
                         "chargingTariffs":              chargyLib.asJSONArray (containerInfos["chargingTariffs"]) as chargyInterfaces.IChargingTariff[]  | undefined,
                         "chargingPeriods":              chargyLib.asJSONArray (containerInfos["chargingPeriods"]) as chargyInterfaces.IChargingPeriod[]  | undefined,
                         "totalCosts":                   chargyLib.asJSONObject(containerInfos["totalCosts"])      as chargyInterfaces.IChargingCosts     | undefined,

                         "measurements": [
                             {

                                 "energyMeterId":        common.MeterId,
                                 "@context":             "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/AlfenCrypt03+json",
                                 "name":                 chargyLib.OBIS2MeasurementName(chargyLib.parseOBIS(common.ObisId)),
                                 "obis":                 chargyLib.parseOBIS(common.ObisId),
                                 "unitEncoded":          common.UnitEncoded,
                                 "scale":                common.Scalar,

                                 "adapterId":            common.AdapterId,   // ToDo: Add adapterId to the measurement?!!??
                                 "adapterFWVersion":     common.AdapterFWVersion,
                                 "adapterFWChecksum":    common.AdapterFWChecksum,

                                 "signatureInfos": {
                                     "hash":                 chargyInterfaces.CryptoHashAlgorithms.SHA256,
                                     "algorithm":            chargyInterfaces.CryptoAlgorithms.ECC,
                                     "curve":                common.PublicKeyFormat,
                                     "format":               chargyInterfaces.SignatureFormats.RS,
                                     "encoding":             "base32"
                                 },

                                 "values": [ ]

                             }
                         ]

                     }

                 ],

                 "certainty":        1

            };

            for (const dataSet of common.dataSets)
            {
                _CTR.chargingSessions?.[0]?.measurements[0]?.values.push(
                    {
                        "timestamp":      dataSet.Timestamp,
                        "value":          dataSet.Value,
                        "statusMeter":    dataSet.StatusMeter,
                        "statusAdapter":  dataSet.StatusAdapter,
                        "secondsIndex":   dataSet.SecondIndex,
                        "paginationId":   dataSet.Paging,
                        "signatures": [
                            {
                                "r":  dataSet.Signature.substring(0, 48),
                                "s":  dataSet.Signature.substring(48)
                            }
                        ]
                    }
                );
            }


            _CTR["status"] = chargyInterfaces.SessionVerificationResult.Unvalidated;

            if (ContainerInfos.warnings !== undefined)
                _CTR.warnings = [ ...(_CTR.warnings ?? []), ...ContainerInfos.warnings ];

            const session = _CTR.chargingSessions?.[0];
            if (session) rememberAlfenCosts(session);
            return _CTR;

        }
        catch (exception)
        {
            return {
                status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:    this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty:  0
            }
        }

    }

    //#endregion


}

export interface IAlfenMeasurement extends chargeTransparencyRecord.IMeasurement
{
    adapterId:                     string,
    adapterFWVersion:              string,
    adapterFWChecksum:             string
}

export interface IAlfenMeasurementValue extends chargeTransparencyRecord.IMeasurementValue
{
    statusMeter:                   string,
    statusAdapter:                 string,
    secondsIndex:                  number,
    sessionId:                     string,
    paginationId:                  number,
    measurement?:                  IAlfenMeasurement | undefined
}

export interface IAlfenCrypt01Result extends chargyInterfaces.ICryptoResult
{
    adapterId?:                    string
    adapterFWVersion?:             string
    adapterFWChecksum?:            string
    meterId?:                      string,
    meter?:                        chargyInterfaces.IEnergyMeter,
    statusMeter?:                  string,
    statusAdapter?:                string,
    secondsIndex?:                 string,
    timestamp?:                    string,
    obisId?:                       string,
    unitEncoded?:                  string,
    scalar?:                       string,
    value?:                        string,
    uid?:                          string,
    sessionId?:                    string,
    paging?:                       string,

    hashValue?:                    string                        | bigint,
    publicKey?:                    string                        | undefined,
    publicKeyFormat?:              string                        | undefined,
    publicKeySignatures?:          Array<unknown>                | undefined,
    signature?:                    chargyInterfaces.ISignatureRS | undefined
}


export interface IAlfenChargingSession extends chargeTransparencyRecord.IChargingSession
{
    internalSessionId?:         string;
    meter?:                     chargyInterfaces.IEnergyMeter;
    measurements:               Array<IAlfenMeasurement>;
}

export interface IAlfenChargeTransparencyRecord extends chargeTransparencyRecord.IChargeTransparencyRecord
{
    chargingSessions?:          Array<IAlfenChargingSession>;
}




/** Whether the signed fields hold the reading shown unchanged and completely. */
function showsSignedFields(measurementValue: IAlfenMeasurementValue): boolean {
    const measurement = measurementValue.measurement;
    const session     = measurement?.chargingSession;
    return measurement !== undefined &&
           fitsHex     (measurement.adapterId,                  10) &&
           fitsText    (measurement.adapterFWVersion,            4) &&
           fitsHex     (measurement.adapterFWChecksum,           2) &&
           fitsHex     (measurement.energyMeterId,              10) &&
           isSignedMeter(measurement, measurement.energyMeterId)    &&
           fitsHex     (measurementValue.statusMeter,            2) &&
           fitsHex     (measurementValue.statusAdapter,          2) &&
           fitsUnsigned(measurementValue.secondsIndex,          32) &&
           fitsTime32  (measurementValue.timestamp)                 &&
           isWholeOBIS (measurement.obis)                           &&
           fitsText    (session?.authorizationStart?.["@id"] ?? "", 20) &&
           fitsUnsigned(session?.internalSessionId,             32) &&
           fitsUnsigned(measurementValue.paginationId,          32);
}

export class AlfenCrypt01 extends ACrypt {

    constructor(chargy: Chargy, getMeter?: chargyInterfaces.GetMeterFunc) {
        super("Alfen", chargy, getMeter);
    }


    async VerifyChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        let sessionResult: chargyInterfaces.SessionVerificationResult | undefined = undefined;

        for (const measurement of chargingSession.measurements ?? [])
        {

            chargyLib.setInternalReference(measurement, "chargingSession", chargingSession);

            // Must include at least two measurements (start & stop)
            if (measurement.values.length > 1)
            {

                // Validate...
                for (const measurementValue of measurement.values)
                {
                    chargyLib.setInternalReference(measurementValue, "measurement", measurement);
                    await this.VerifyMeasurement(measurementValue as IAlfenMeasurementValue);
                }


                // Find an overall result for this measurement...
                let measurementStatus = chargyInterfaces.SessionVerificationResult.ValidSignature;

                for (const measurementValue of measurement.values)
                {
                    if (measurementStatus               == chargyInterfaces.SessionVerificationResult.ValidSignature &&
                        measurementValue.result?.status != chargyInterfaces.VerificationResult.ValidSignature)
                    {
                        measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidSignature;
                    }
                }

                sessionResult = ACrypt.CombineSessionStatus(sessionResult, measurementStatus);

            }

            else
                sessionResult = ACrypt.CombineSessionStatus(
                                    sessionResult,
                                    chargyInterfaces.SessionVerificationResult.AtLeastTwoMeasurementsRequired
                                );

        }

        return {
            status:    sessionResult ?? chargyInterfaces.SessionVerificationResult.UnknownSessionFormat,
            certainty: .5
        }

    }

    async VerifyMeasurement(measurementValue: IAlfenMeasurementValue): Promise<IAlfenCrypt01Result>
    {

        chargyLib.setInternalReference(measurementValue, "method", this);

        if (measurementValue.measurement === undefined)
        {
            const invalidResult: IAlfenCrypt01Result = {
                status: chargyInterfaces.VerificationResult.InvalidMeasurement
            };
            measurementValue.result = invalidResult;
            return invalidResult;
        }

        const measurement   = measurementValue.measurement;

        function setResult(verificationResult: chargyInterfaces.VerificationResult): IAlfenCrypt01Result
        {
            cryptoResult.status     = verificationResult;
            measurementValue.result = cryptoResult;
            return cryptoResult;
        }

        const buffer        = new ArrayBuffer(82);
        const cryptoBuffer  = new DataView(buffer);

        let cryptoResult: IAlfenCrypt01Result;
        try
        {
            cryptoResult = {
                status:             chargyInterfaces.VerificationResult.InvalidSignature,
                adapterId:          chargyLib.SetHex         (cryptoBuffer, measurement.adapterId,                                             0),
                adapterFWVersion:   chargyLib.SetText        (cryptoBuffer, measurement.adapterFWVersion,                                      10),
                adapterFWChecksum:  chargyLib.SetHex         (cryptoBuffer, measurement.adapterFWChecksum,                                     14),
                meterId:            chargyLib.SetHex         (cryptoBuffer, measurement.energyMeterId,                                         16),
                statusMeter:        chargyLib.SetHex         (cryptoBuffer, measurementValue.statusMeter,                                      26,  true),
                statusAdapter:      chargyLib.SetHex         (cryptoBuffer, measurementValue.statusAdapter,                                    28,  true),
                secondsIndex:       chargyLib.SetUInt32      (cryptoBuffer, measurementValue.secondsIndex,                                     30,  true),
                timestamp:          chargyLib.SetTimestamp32 (cryptoBuffer, measurementValue.timestamp,                                        34, false),
                obisId:             chargyLib.SetHex         (cryptoBuffer, chargyLib.OBIS2Hex(measurement.obis),                              38, false),
                unitEncoded:        chargyLib.SetInt8        (cryptoBuffer, measurement.unitEncoded ?? 0,                                      44),
                scalar:             chargyLib.SetInt8        (cryptoBuffer, measurement.scale,                                                 45),
                value:              chargyLib.SetInt64D      (cryptoBuffer, measurementValue.value,                                            46,  true),
                uid:                chargyLib.SetText        (cryptoBuffer, (measurement.chargingSession?.authorizationStart?.["@id"] ?? ""),  54),
                sessionId:          chargyLib.SetUInt32      (cryptoBuffer, parseInt(measurement.chargingSession?.internalSessionId ?? ""),    74,  true),
                paging:             chargyLib.SetUInt32      (cryptoBuffer, measurementValue.paginationId,                                     78,  true)
            };
        }
        catch (exception)
        {
            const invalidResult: IAlfenCrypt01Result = {
                status: chargyInterfaces.VerificationResult.InvalidMeasurement
            };
            this.AddVerificationError(invalidResult, "Verification_UnexpectedError", exception);
            measurementValue.result = invalidResult;
            return invalidResult;
        }


        const firstSignature = measurementValue.signatures?.[0];
        if (firstSignature)
        {

            const signatureExpected = firstSignature as chargyInterfaces.ISignatureRS;

            try
            {

                cryptoResult.signature = {
                    algorithm:  measurement.signatureInfos?.algorithm,
                    format:     measurement.signatureInfos?.format,
                    r:          signatureExpected.r,
                    s:          signatureExpected.s
                };

                const meter = this.getMeter(measurement.energyMeterId);
                if (meter)
                {

                    cryptoResult.meter = meter;

                    if (meter.publicKeys && meter.publicKeys.length > 0)
                    {

                        try
                        {

                            cryptoResult.publicKey            = meter.publicKeys[0]?.value;
                            cryptoResult.publicKeyFormat      = meter.publicKeys[0]?.format;
                            cryptoResult.publicKeySignatures  = meter.publicKeys[0]?.signatures;

                            // Step 1: decode the meter's public key.
                            let publicKey: string;
                            try
                            {
                                publicKey = chargyLib.buf2hex(base32Decode(cryptoResult.publicKey ?? "", 'RFC4648'));
                            }
                            catch (exception)
                            {
                                this.AddVerificationError(cryptoResult, "Verification_PublicKeyDecodingFailed", exception);
                                return setResult(chargyInterfaces.VerificationResult.InvalidPublicKey);
                            }

                            // Step 2: verify the signature over the hashed plain text.
                            let result = false;
                            try
                            {
                                switch (meter.publicKeys[0]?.algorithm ?? "")
                                {

                                    case "secp192r1":
                                        cryptoResult.hashValue  = (await chargyLib.sha256(cryptoBuffer));
                                        result                  = this.curve192r1.keyFromPublic(publicKey, 'hex').
                                                                                  verify       (cryptoResult.hashValue.toUpperCase(),
                                                                                                cryptoResult.signature);
                                        break;

                                    case "curve224k1":
                                    {
                                        const hashValue224k1    = BigInt("0x" + (await chargyLib.sha256(cryptoBuffer))) >> BigInt(31);
                                        cryptoResult.hashValue  = hashValue224k1;
                                        result                  = this.curve224k1.validate(
                                                                      hashValue224k1,
                                                                      BigInt("0x" + signatureExpected.r),
                                                                      BigInt("0x" + signatureExpected.s),
                                                                      [ BigInt("0x" + publicKey.substring(2, 58)),
                                                                        BigInt("0x" + publicKey.substring(58)) ]
                                                                  )
                                         break;
                                    }

                                    case "curve256r1":
                                        cryptoResult.hashValue  = (await chargyLib.sha256(cryptoBuffer));
                                        result                  = this.curve256r1.keyFromPublic(publicKey, 'hex').
                                                                                  verify       (cryptoResult.hashValue.toUpperCase(),
                                                                                                cryptoResult.signature);
                                        break;

                                    case "curve384r1":
                                        cryptoResult.hashValue  = (await chargyLib.sha384(cryptoBuffer));
                                        result                  = this.curve384r1.keyFromPublic(publicKey, 'hex').
                                                                                  verify       (cryptoResult.hashValue.toUpperCase(),
                                                                                                cryptoResult.signature);
                                        break;

                                    case "curve521r1":
                                        cryptoResult.hashValue  = (await chargyLib.sha512(cryptoBuffer));
                                        result                  = this.curve521r1.keyFromPublic(publicKey, 'hex').
                                                                                  verify       (cryptoResult.hashValue.toUpperCase(),
                                                                                                cryptoResult.signature);
                                        break;

                                }

                            }
                            catch (exception)
                            {
                                this.AddVerificationError(cryptoResult, "Verification_SignatureMalformed", exception);
                                return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
                            }

                            // The signature covers bytes. The reading shown must be the one
                            // these bytes state, also in a record read again as CTR JSON.
                            if (result && !showsSignedUnit(measurement))
                            {
                                this.AddVerificationError(cryptoResult, "Verification_UnitDescriptorMismatch");
                                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
                            }

                            if (result && !showsSignedFields(measurementValue))
                            {
                                this.AddVerificationError(cryptoResult, "Verification_SignatureMismatch");
                                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
                            }

                            if (result) {
                                rememberSignature(cryptoResult, "Alfen", ecdsaProfile(meter.publicKeys[0]?.algorithm as string),
                                                  publicKey, new Uint8Array(buffer));
                                return setResult(chargyInterfaces.VerificationResult.ValidSignature);
                            }

                            // Structurally valid, but the signature does not match the signed data.
                            this.AddVerificationError(cryptoResult, "Verification_SignatureMismatch");
                            return setResult(chargyInterfaces.VerificationResult.InvalidSignature);

                        }
                        catch (exception)
                        {
                            this.AddVerificationError(cryptoResult, "Verification_PublicKeyDecodingFailed", exception);
                            return setResult(chargyInterfaces.VerificationResult.InvalidPublicKey);
                        }

                    }

                    else
                        return setResult(chargyInterfaces.VerificationResult.PublicKeyNotFound);

                }

                else
                    return setResult(chargyInterfaces.VerificationResult.EnergyMeterNotFound);

            }
            catch (exception)
            {
                this.AddVerificationError(cryptoResult, "Verification_UnexpectedError", exception);
                return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
            }

        }

        // No signature present: the measurement cannot be cryptographically verified.
        this.AddVerificationError(cryptoResult, "Verification_SignatureMissing");
        return setResult(chargyInterfaces.VerificationResult.InvalidSignature);

    }

    async BuildMeasurementDetails(measurementValue: IAlfenMeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        if (measurementValue.measurement === undefined || measurementValue.result === undefined)
            return new Error("Invalid measurement!");

        const measurement = measurementValue.measurement;
        const result      = measurementValue.result as IAlfenCrypt01Result;

        const rows = [
            this.CreateLocalizedField("Adapter Id",                measurement.adapterId,                                                    result.adapterId         ?? ""),
            this.CreateLocalizedField("Adapter Firmware Version",  measurement.adapterFWVersion,                                             result.adapterFWVersion  ?? ""),
            this.CreateLocalizedField("Adapter Firmware Checksum", measurement.adapterFWChecksum,                                            result.adapterFWChecksum ?? ""),
            this.CreateLocalizedField("Meter number",              measurement.energyMeterId,                                                result.meterId           ?? ""),
            this.CreateStatusField   ("Meter status",              true,
                                                                   chargyLib.hex2bin(measurementValue.statusMeter, true) + " (" + measurementValue.statusMeter + " hex)",
                                                                   this.DecodeMeterStatus(measurementValue.statusMeter),
                                                                   result.statusMeter        ?? ""),
            this.CreateStatusField   ("Adapter status",            true,
                                                                   chargyLib.hex2bin(measurementValue.statusAdapter, true) + " (" + measurementValue.statusAdapter + " hex)",
                                                                   this.DecodeAdapterStatus(measurementValue.statusAdapter),
                                                                   result.statusAdapter      ?? ""),
            this.CreateLocalizedField("Seconds index",             measurementValue.secondsIndex,                                            result.secondsIndex      ?? ""),
            this.CreateLocalizedField("Timestamp",                 chargyLib.UTC2human(measurementValue.timestamp),                          result.timestamp         ?? ""),
            this.CreateLocalizedField("OBIS code",                 measurement.obis,                                                         result.obisId            ?? ""),
            this.CreateLocalizedField("Unit (encoded)",            measurement.unitEncoded ?? 0,                                             result.unitEncoded       ?? ""),
            this.CreateLocalizedField("Scaling",                   measurement.scale,                                                        result.scalar            ?? ""),
            this.CreateLocalizedField("Measurement Value",         measurementValue.value.toString() + " Wh",                                result.value             ?? ""),
            this.CreateLocalizedField("Authorization",             (measurement.chargingSession?.authorizationStart?.["@id"] ?? "") + " hex", chargyLib.pad(result.uid, 20)),
            this.CreateLocalizedField("SessionId",                 (measurement.chargingSession?.["@id"] ?? ""),                             result.sessionId         ?? ""),
            this.CreateLocalizedField("Pagination counter",        measurementValue.paginationId,                                            result.paging            ?? "")
        ];

        const hashValueText = typeof result.hashValue === 'string' ? result.hashValue : result.hashValue?.toString(16) ?? "";

        const publicKeySignatures: IMeasurementPublicKeySignature[] = [];
        if (result.publicKeySignatures)
        {
            for (const signature of result.publicKeySignatures)
            {
                try
                {
                    const signatureCheck = await this.chargy.CheckMeterPublicKeySignatureResult(
                        measurementValue.measurement.chargingSession?.chargingStation,
                        measurementValue.measurement.chargingSession?.EVSE,
                        measurementValue.measurement.chargingSession?.EVSE?.energyMeters?.[0],
                        measurementValue.measurement.chargingSession?.EVSE?.energyMeters?.[0]?.publicKeys?.[0],
                        signature
                    );
                    if (signatureCheck !== null)
                        publicKeySignatures.push(signatureCheck);
                }
                catch
                {
                    // Optional public key signature metadata is displayed only when available.
                }
            }
        }

        let publicKeyModel: IMeasurementPublicKeyModel | undefined;
        if (result.publicKey != null && result.publicKey.length > 0)
        {
            publicKeyModel = {
                header: this.chargy.GetLocalizedMessage("Public Key") + " (" +
                        (result.publicKeyFormat != null && result.publicKeyFormat.length > 0
                            ? result.publicKeyFormat + ", "
                            : "") +
                        "base32)",
                kind:   "plain",
                value:  result.publicKey.match(/.{1,4}/g)?.join(" ") ?? "",
                ...(publicKeySignatures.length > 0 ? { signatures: publicKeySignatures } : {})
            };
        }
        else if (publicKeySignatures.length > 0)
        {
            publicKeyModel = {
                kind:       "plain",
                value:      "",
                signatures: publicKeySignatures
            };
        }

        let expectedSignature: IMeasurementExpectedSignatureModel | undefined;
        if (result.signature != null)
        {
            const header = this.chargy.GetLocalizedMessage("Expected signature") + " (" + (result.signature.format ?? "") + ", hex)";
            if (result.signature.r.length > 0 && result.signature.s.length > 0)
            {
                expectedSignature = {
                    header,
                    kind: "rs",
                    r:    result.signature.r.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "-",
                    s:    result.signature.s.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "-"
                };
            }
            else if (result.signature.value != null && result.signature.value.length > 0)
            {
                expectedSignature = {
                    header,
                    kind:  "plain",
                    value: result.signature.value.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "-"
                };
            }
            else
            {
                expectedSignature = { header, kind: "plain", value: "" };
            }
        }

        let signatureCheck: IMeasurementVerificationBadge;
        switch (result.status)
        {
            case chargyInterfaces.VerificationResult.UnknownCTRFormat:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Unknown charge transparency data format!"));
                break;
            case chargyInterfaces.VerificationResult.EnergyMeterNotFound:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid energy meter"));
                break;
            case chargyInterfaces.VerificationResult.PublicKeyNotFound:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Public key not found"));
                break;
            case chargyInterfaces.VerificationResult.InvalidPublicKey:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid public key"));
                break;
            case chargyInterfaces.VerificationResult.InvalidSignature:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid signature"));
                break;
            case chargyInterfaces.VerificationResult.ValidSignature:
                signatureCheck = this.BuildVerificationBadge(true,  this.chargy.GetLocalizedMessage("Valid signature"));
                break;
            default:
                signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid signature"));
                break;
        }

        return {
            intro: this.BuildIntro("AlfenCrypt01", this.description),
            plainText: {
                kind:   "fields",
                header: this.chargy.GetLocalizedMessage("Plain text") + " (320 Bytes, hex)",
                rows
            },
            hashedPlainText: {
                header: this.chargy.GetLocalizedMessage("Hashed plain text") + " (SHA256, hex)",
                value:  hashValueText.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            ...(publicKeyModel    !== undefined ? { publicKey:         publicKeyModel    } : {}),
            ...(expectedSignature !== undefined ? { expectedSignature: expectedSignature } : {}),
            signatureCheck
        };

    }


    // Helper methods

    //#region Status flags MID meter

    private DecodeMeterStatus(statusValueHex: string) : Array<string>
    {

        const statusArray:string[] = [];

        try
        {

            const status = parseInt(statusValueHex, 16);

            //#region Status flags MID meter   (Bit  0-15)

            // see also: DZG DVH4013 paragraph 13.2.1

            if ((status &    1) ==    1)
                statusArray.push(this.chargy.GetLocalizedMessage("RTC error"));          // Non-fatal error

            if ((status &    2) ==    2)
                statusArray.push(this.chargy.GetLocalizedMessage("EEPROM error"));       // Fatal error!

            if ((status &    4) ==    4)
                statusArray.push(this.chargy.GetLocalizedMessage("Dataflash error"));    // Fatal error!

            // reserved     8
            // reserved    16
            // reserved    32
            // reserved    64
            // reserved   128

            if ((status &  256) ==  256)
                statusArray.push(this.chargy.GetLocalizedMessage("Phase L1 failure"));

            if ((status &  512) ==  512)
                statusArray.push(this.chargy.GetLocalizedMessage("Phase L2 failure"));

            if ((status & 1024) == 1024)
                statusArray.push(this.chargy.GetLocalizedMessage("Phase L3 failure"));

            if ((status & 2048) == 2048)
                statusArray.push(this.chargy.GetLocalizedMessage("Phase sequence wrong"));

            // reserved  4096
            // reserved  8192
            // reserved 16384
            // reserved 32768

            //#endregion

        }
        catch
        {
            statusArray.push(this.chargy.GetLocalizedMessage("Invalid meter status!"));
        }

        return statusArray;

    }

    //#endregion

    //#region Status flags LMN adapter

    private DecodeAdapterStatus(statusValueHex: string) : Array<string>
    {

        const statusArray:string[] = [];

        try
        {

            const status = parseInt(statusValueHex, 16);

            //#region Status flags LMN adapter (Bit 16-31)

            if ((status & 1) == 1)
                statusArray.push(this.chargy.GetLocalizedMessage("Adapter fatal error"));

            // reserved     2
            // reserved     4
            // reserved     8
            // reserved    16
            // reserved    32
            // reserved    64
            // reserved   128
            // reserved   256
            // reserved   512

            // Ensures, that no energy has been consumed between charging sessions!
            if ((status &  1024) ==  1024)
                statusArray.push(this.chargy.GetLocalizedMessage("Stop and Start Meter reading mismatch"));

            if ((status &  2048) ==  2048)
                statusArray.push(this.chargy.GetLocalizedMessage("Intermediate command"));

            if ((status &  4096) ==  4096)
                statusArray.push(this.chargy.GetLocalizedMessage("Stop charge command"))

            if ((status &  8192) ==  8192)
                statusArray.push(this.chargy.GetLocalizedMessage("Start charge command"));

            if ((status & 16384) == 16384)
                statusArray.push(this.chargy.GetLocalizedMessage("Adapter memory error"));

            if ((status & 32768) == 32768)
                statusArray.push(this.chargy.GetLocalizedMessage("Meter communication error"));

            //#endregion

        }
        catch
        {
            statusArray.push(this.chargy.GetLocalizedMessage("Invalid status!"));
        }

        return statusArray;

    }

    //#endregion

}
