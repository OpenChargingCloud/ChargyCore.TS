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

import { rememberSignature } from "./ReplayFacts";
import type { Chargy }                     from './chargy'
import type { CompatiblePublicKey }        from './SignatureCrypto'
import { ACrypt }                          from './ACrypt'
import type { IMeasurementDetailModel,
              IMeasurementExpectedSignatureModel } from './MeasurementDetails'
import * as chargyInterfaces               from './interfaces/chargyInterfaces'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import * as publicKeyInfo                  from './interfaces/IPublicKeyInfo'
import * as chargyLib                      from './interfaces/chargyLib'
import { fitsHex, fitsSigned, fitsTime32, fitsUnsigned, isSignedMeter, replacesSignedUnit } from './SignedReadings'
import Decimal                             from 'decimal.js';


export const MENNEKES_EDL40_XMLNS = "http://www.mennekes.de/Mennekes.EdlVerification.xsd";
export const MENNEKES_EDL40_OBIS  = "1-0:1.17.0*255";

export interface IMennekesMeasurement {
    timestampCustomerIdent?:  string | undefined;
    timestamp:                string;
    signature:                string;
    eventCounter:             number;
    meterStatus:              number;
    value:                    number;
    scaler:                   number;
    pagination:               number;
    secondIndex:              number;
}

export interface IMennekesChargingProcess {
    serverId:                 string;
    publicKey:                string;
    meteringPoint?:           string | undefined;
    siteAddress?:             chargyInterfaces.IAddress | undefined;
    customerIdent:            string;
    timestampCustomerIdent:   string;
    measurementStart:         IMennekesMeasurement;
    measurementEnd:           IMennekesMeasurement;
}

export interface IMennekesBilling {
    chargingProcesses:        IMennekesChargingProcess[];
}

export interface IMennekesMeasurementValue extends chargeTransparencyRecord.IMeasurementValue {
    eventCounter:             number;
    meterStatusNumber:        number;
    originalSignature:        string;
    timestampCustomerIdent?:  string | undefined;
    measurement:              IMennekesChargyMeasurement;
}

export interface IMennekesChargyMeasurement extends chargeTransparencyRecord.IMeasurement {
    serverId:                 string;
    publicKey:                string;
    customerIdent:            string;
    timestampCustomerIdent:   string;
    values:                   IMennekesMeasurementValue[];
}

export interface IMennekesCrypt01Result extends chargyInterfaces.ICryptoResult {
    hashValue?:               string | undefined;
    signedData?:              string | undefined;
    publicKey?:               string | undefined;
    publicKeyFormat?:         string | undefined;
    signature?:               chargyInterfaces.ISignatureRS | undefined;
    serverId?:                string | undefined;
    timestamp?:               string | undefined;
    meterStatus?:             string | undefined;
    secondsIndex?:            string | undefined;
    pagination?:              string | undefined;
    obis?:                    string | undefined;
    unitEncoded?:             string | undefined;
    scaler?:                  string | undefined;
    value?:                   string | undefined;
    logBytes?:                string | undefined;
    customerIdent?:           string | undefined;
    timestampCustomerIdent?:  string | undefined;
}

export class Mennekes {

    private readonly chargy: Chargy;

    constructor(chargy: Chargy) {
        this.chargy = chargy;
    }

    //#region tryToParseMennekesXML(XMLDocument)

    public async tryToParseMennekesXML(XMLDocument: Document) : Promise<chargeTransparencyRecord.IChargeTransparencyRecord|chargyInterfaces.ISessionCryptoResult>
    {

        try
        {

            const chargingProcesses = extractMennekesChargingProcesses(XMLDocument);

            if (chargingProcesses.length === 0)
                return {
                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message:   this.chargy.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat"),
                    certainty: 0
                };

            return await Promise.resolve(this.toChargeTransparencyRecord(chargingProcesses));

        }
        catch (exception)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty: 0
            }
        }

    }

    //#endregion

    private toChargeTransparencyRecord(chargingProcesses: IMennekesChargingProcess[]): chargeTransparencyRecord.IChargeTransparencyRecord {

        const sessions = chargingProcesses.map((chargingProcess, index) => this.toChargingSession(chargingProcess, index));

        const ctr: chargeTransparencyRecord.IChargeTransparencyRecord = {
            "@id":              sessions[0]?.["@id"] ?? "",
            "@context":         "https://open.charging.cloud/contexts/CTR+json",
            "begin":            sessions[0]?.begin,
            "end":              sessions[sessions.length - 1]?.end,
            "description": {
                "de":           "Alle Ladevorgaenge",
                "en":           "All charging sessions"
            },
            "contract": {
                "@id":          chargingProcesses[0]?.customerIdent ?? ""
            },
            "chargingPools": [
                {
                    "@id":                 "DE*GEF*POOL*MENNEKES*1",
                    "description":         { "en": "Mennekes EDL40 charging pool" },
                    "chargingStations":    chargingProcesses.map((chargingProcess, index) => this.toChargingStation(chargingProcess, index))
                }
            ],
            "chargingSessions": sessions,
            "certainty":        1,
            "status":           chargyInterfaces.SessionVerificationResult.Unvalidated
        };

        return ctr;

    }

    private toChargingStation(chargingProcess: IMennekesChargingProcess,
                              index:           number): chargyInterfaces.IChargingStation {

        const chargingStationId = "DE*GEF*STATION*MENNEKES*" + String(index + 1);
        const evseId            = this.evseId(chargingProcess, index);
        const meterId           = this.meterId(chargingProcess);

        return {
            "@id":          chargingStationId,
            "description":  { "en":   "Mennekes EDL40 charging station" },
            "manufacturer": { "name": "MENNEKES" }, 
            "address":      chargingProcess.siteAddress,
            "EVSEs": [
                {
                    "@id":        evseId,
                    "energyMeters": [
                        {
                            "@id":             meterId,
                            "manufacturer":    { "name": "MENNEKES" },
                            "signatureFormat": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/MennekesCrypt01",
                            "publicKeys": [
                                {
                                    "value":     chargingProcess.publicKey,
                                    "algorithm": chargyInterfaces.IECCurves.secp192r1,
                                    "format":    publicKeyInfo.   PublicKeyFormats.XY,
                                    "encoding":  chargyInterfaces.IEncoding.hex
                                }
                            ]
                        }
                    ]
                }
            ]
        };

    }

    private toChargingSession(chargingProcess: IMennekesChargingProcess,
                              index:           number): chargeTransparencyRecord.IChargingSession {

        const startMeasurement = chargingProcess.measurementStart;
        const endMeasurement   = chargingProcess.measurementEnd;
        const meterId          = this.meterId(chargingProcess);
        const sessionId        = chargingProcess.serverId + "-" + String(startMeasurement.pagination) + "-" + String(endMeasurement.pagination);

        return {
            "@id":                 sessionId,
            "@context":            "https://open.charging.cloud/contexts/SessionSignatureFormats/MennekesCrypt01+json",
            "begin":               startMeasurement.timestamp,
            "end":                 endMeasurement.timestamp,
            "internalSessionId":   sessionId,
            "EVSEId":              this.evseId(chargingProcess, index),
            "meterId":             meterId,

            "authorizationStart": {
                "@id":             chargingProcess.customerIdent,
                "timestamp":       chargingProcess.timestampCustomerIdent
            },

            "measurements": [
                {
                    "energyMeterId":              meterId,
                    "@context":                   "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/MennekesCrypt01+json",
                    "name":                       chargyLib.OBIS2MeasurementName(MENNEKES_EDL40_OBIS),
                    "obis":                       MENNEKES_EDL40_OBIS,
                    "unit":                       "Wh",
                    "unitEncoded":                30,
                    "scale":                      startMeasurement.scaler,
                    "serverId":                   chargingProcess.serverId,
                    "publicKey":                  chargingProcess.publicKey,
                    "customerIdent":              chargingProcess.customerIdent,
                    "timestampCustomerIdent":     chargingProcess.timestampCustomerIdent,
                    "signatureInfos": {
                        "hash":                   chargyInterfaces.CryptoHashAlgorithms.SHA256,
                        "hashTruncation":         24,
                        "algorithm":              chargyInterfaces.CryptoAlgorithms.ECC,
                        "curve":                  chargyInterfaces.IECCurves.secp192r1,
                        "format":                 chargyInterfaces.SignatureFormats.RS,
                        "encoding":               chargyInterfaces.IEncoding.hex
                    },
                    "values": [
                        toMennekesMeasurementValue(startMeasurement),
                        toMennekesMeasurementValue(endMeasurement)
                    ]
                } as IMennekesChargyMeasurement
            ]
        };

    }

    private evseId(chargingProcess: IMennekesChargingProcess,
                   index:           number): string {

        return chargingProcess.meteringPoint ?? "DE*GEF*EVSE*MENNEKES*" + String(index + 1);

    }

    private meterId(chargingProcess: IMennekesChargingProcess): string {
        return chargingProcess.serverId;
    }

}

/** Whether unit, scale and OBIS code shown are the signed ones. The format fixes
 * the OBIS code and the unit, so the record states them without any effect on the
 * signed bytes. */
function showsSignedDescriptor(measurement: IMennekesChargyMeasurement): boolean {
    return measurement.obis                 === MENNEKES_EDL40_OBIS &&
           (measurement.unit        ?? "Wh") === "Wh"               &&
           (measurement.unitEncoded ?? 30)   === 30                 &&
           fitsSigned(measurement.scale, 8)                         &&
           !replacesSignedUnit(measurement);
}

/** Whether the signed fields hold the reading shown unchanged and completely. */
function showsSignedFields(measurementValue: IMennekesMeasurementValue): boolean {
    const measurement  = measurementValue.measurement;
    const logBytes     = chargyLib.cleanHex(measurementValue.originalSignature).slice(96);
    const same         = (shown: unknown, signed: number): boolean => (shown ?? null) === null || String(shown) === String(signed);
    return isSignedMeter(measurement, measurement.serverId)                                      &&
           fitsHex     (chargyLib.cleanHex(measurement.serverId), 10)                            &&
           fitsTime32  (measurementValue.timestamp)                                              &&
           fitsTime32  (measurementValue.timestampCustomerIdent ?? measurement.timestampCustomerIdent) &&
           fitsUnsigned(measurementValue.secondsIndex ?? 0, 32)                                  &&
           fitsUnsigned(measurementValue.paginationId,      32)                                  &&
           fitsUnsigned(measurementValue.eventCounter,      16)                                  &&
           (logBytes === "" || parseInt(logBytes, 16) === measurementValue.eventCounter)         &&
           measurementValue.value.gte(0) && measurementValue.value.lte(Number.MAX_SAFE_INTEGER)  &&
           // Stations state a meter status of up to 32 bits, but only its lowest
           // byte is signed. The other bits cannot be checked, not even in the
           // original file.
           same(measurementValue.statusMeter,  measurementValue.meterStatusNumber)               &&
           same(measurementValue.logBookIndex, measurementValue.eventCounter);
}

export class MennekesCrypt01 extends ACrypt {

    constructor(chargy: Chargy, getMeter?: chargyInterfaces.GetMeterFunc) {
        super("Mennekes EDL40", chargy, getMeter);
    }

    async VerifyChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        let sessionResult: chargyInterfaces.SessionVerificationResult | undefined = undefined;

        for (const measurement of chargingSession.measurements ?? [])
        {

            chargyLib.setInternalReference(measurement, "chargingSession", chargingSession);

            if (measurement.values.length >= 2)
            {

                let measurementStatus = chargyInterfaces.SessionVerificationResult.ValidSignature;

                for (const measurementValue of measurement.values)
                {
                    chargyLib.setInternalReference(measurementValue, "measurement", measurement);
                    await this.VerifyMeasurement(measurementValue as IMennekesMeasurementValue);

                    if (measurementValue.result?.status !== chargyInterfaces.VerificationResult.ValidSignature)
                        measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidSignature;
                }

                if (measurementStatus === chargyInterfaces.SessionVerificationResult.ValidSignature)
                {
                    const lawErrors = validateMennekesLawConformity(
                                          measurement.values as IMennekesMeasurementValue[],
                                          this.chargy
                                      );

                    if (lawErrors.length > 0)
                    {
                        measurement.verificationResult = {
                            status:  chargyInterfaces.VerificationResult.InvalidMeasurement,
                            errors:  lawErrors
                        };

                        measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidMeasurement;
                    }
                    else
                    {
                        measurement.verificationResult = {
                            status: chargyInterfaces.VerificationResult.ValidSignature
                        };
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

    async VerifyMeasurement(measurementValue: IMennekesMeasurementValue): Promise<IMennekesCrypt01Result>
    {

        function setResult(verificationResult: chargyInterfaces.VerificationResult): IMennekesCrypt01Result
        {
            cryptoResult.status     = verificationResult;
            measurementValue.result = cryptoResult;
            return cryptoResult;
        }

        chargyLib.setInternalReference(measurementValue, "method", this);

        const measurement = measurementValue.measurement;

        const cryptoResult: IMennekesCrypt01Result = {
                  status:                chargyInterfaces.VerificationResult.InvalidSignature,
                  serverId:              measurement.serverId,
                  publicKey:             measurement.publicKey,
                  publicKeyFormat:       publicKeyInfo.PublicKeyFormats.XY,
                  signature:             measurementValue.signatures?.[0] as chargyInterfaces.ISignatureRS | undefined,
                  timestamp:             measurementValue.timestamp,
                  meterStatus:           String(measurementValue.meterStatusNumber),
                  secondsIndex:          String(measurementValue.secondsIndex ?? ""),
                  pagination:            String(measurementValue.paginationId ?? ""),
                  obis:                  MENNEKES_EDL40_OBIS,
                  unitEncoded:           "30",
                  scaler:                String(measurement.scale),
                  value:                 measurementValue.value.toString(),
                  customerIdent:         measurement.customerIdent,
                  timestampCustomerIdent: measurementValue.timestampCustomerIdent ?? measurement.timestampCustomerIdent
              };

        try
        {

            const meter = this.getMeter(measurement.energyMeterId);
            if (meter == null)
                return setResult(chargyInterfaces.VerificationResult.EnergyMeterNotFound);

            if (meter.publicKeys == null || meter.publicKeys.length === 0)
                return setResult(chargyInterfaces.VerificationResult.PublicKeyNotFound);

            const signatureExpected = measurementValue.signatures?.[0] as chargyInterfaces.ISignatureRS;
            // if (signatureExpected.r == null || signatureExpected.s == null)
            //     return setResult(chargyInterfaces.VerificationResult.InvalidSignature);

            const signedData = buildMennekesSignatureData(
                                   {
                                       serverId:                 measurement.serverId,
                                       publicKey:                measurement.publicKey,
                                       customerIdent:            measurement.customerIdent,
                                       timestampCustomerIdent:   measurement.timestampCustomerIdent,
                                       measurementStart:         {} as IMennekesMeasurement,
                                       measurementEnd:           {} as IMennekesMeasurement
                                   },
                                   {
                                       timestampCustomerIdent:   measurementValue.timestampCustomerIdent,
                                       timestamp:                measurementValue.timestamp,
                                       signature:                measurementValue.originalSignature,
                                       eventCounter:             measurementValue.eventCounter,
                                       meterStatus:              measurementValue.meterStatusNumber,
                                       value:                    measurementValue.value.toNumber(),
                                       scaler:                   measurement.scale,
                                       pagination:               Number(measurementValue.paginationId),
                                       secondIndex:              measurementValue.secondsIndex ?? 0
                                   }
                               );

            cryptoResult.signedData = chargyLib.bytesToHex(signedData);
            cryptoResult.logBytes   = cryptoResult.signedData.substring(78, 82);

            const signedDataBuffer = signedData.buffer.slice(
                signedData.byteOffset,
                signedData.byteOffset + signedData.byteLength
            );

            cryptoResult.hashValue = (await chargyLib.sha256(new DataView(signedDataBuffer))).substring(0, 48);

            const publicKey = chargyLib.cleanHex(meter.publicKeys.at(0)?.value ?? measurement.publicKey);

            if (publicKey.length !== 96)
            {
                this.AddVerificationError(cryptoResult, "Verification_PublicKeyDecodingFailed");
                return setResult(chargyInterfaces.VerificationResult.InvalidPublicKey);
            }

            // Step 1: decode the meter's public key.
            let keyPair: CompatiblePublicKey;
            try
            {
                keyPair = this.curve192r1.keyFromPublic("04" + publicKey, "hex");
            }
            catch (exception)
            {
                this.AddVerificationError(cryptoResult, "Verification_PublicKeyDecodingFailed", exception);
                return setResult(chargyInterfaces.VerificationResult.InvalidPublicKey);
            }

            // Step 2: ensure the public key is a valid point on the curve.
            const keyValidation = keyPair.validate();
            if (!keyValidation.result)
            {
                this.AddVerificationError(cryptoResult, "Verification_PublicKeyNotOnCurve", keyValidation.reason ?? undefined);
                return setResult(chargyInterfaces.VerificationResult.InvalidPublicKey);
            }

            // Step 3: verify the signature over the hashed plain text.
            let signatureValid: boolean;
            try
            {
                signatureValid = keyPair.verify(cryptoResult.hashValue.toUpperCase(), {
                                     r: signatureExpected.r,
                                     s: signatureExpected.s
                                 });
            }
            catch (exception)
            {
                this.AddVerificationError(cryptoResult, "Verification_SignatureMalformed", exception);
                return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
            }

            // The signature covers bytes. The reading shown must be the one
            // these bytes state, also in a record read again as CTR JSON.
            if (signatureValid && !showsSignedDescriptor(measurement))
            {
                this.AddVerificationError(cryptoResult, "Verification_UnitDescriptorMismatch");
                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
            }

            if (signatureValid && !showsSignedFields(measurementValue))
            {
                this.AddVerificationError(cryptoResult, "Verification_SignatureMismatch");
                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
            }

            if (signatureValid) {
                rememberSignature(cryptoResult, "Mennekes", "ECDSA-secp192r1-SHA256",
                                  "04" + publicKey, new Uint8Array(signedDataBuffer), { subject: measurement.serverId });
                return setResult(chargyInterfaces.VerificationResult.ValidSignature);
            }

            // Structurally valid, but the signature does not match the signed data.
            this.AddVerificationError(cryptoResult, "Verification_SignatureMismatch");
            return setResult(chargyInterfaces.VerificationResult.InvalidSignature);

        }
        catch (exception)
        {
            this.AddVerificationError(cryptoResult, "Verification_UnexpectedError", exception);
            return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
        }

    }

    async BuildMeasurementDetails(measurementValue: IMennekesMeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        const result = measurementValue.result as IMennekesCrypt01Result;

        const expectedSignature: IMeasurementExpectedSignatureModel =
            result.signature != null && result.signature.r.length > 0 && result.signature.s.length > 0
                ? {
                    header: this.chargy.GetLocalizedMessage("Expected signature") + " (rs, hex)",
                    kind:   "rs",
                    r:      result.signature.r.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "",
                    s:      result.signature.s.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? ""
                  }
                : {
                    header: this.chargy.GetLocalizedMessage("Expected signature") + " (rs, hex)",
                    kind:   "plain",
                    value:  ""
                  };

        return Promise.resolve({
            intro: this.BuildIntro("MennekesCrypt01", this.description),
            plainText: {
                kind:   "text",
                header: this.chargy.GetLocalizedMessage("Plain text") + " (320 Bytes, hex)",
                text:   result.signedData?.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            hashedPlainText: {
                header: this.chargy.GetLocalizedMessage("Hashed plain text") + " (SHA256 cropped to 24 Bytes, hex)",
                value:  result.hashValue?.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            publicKey: {
                header: this.chargy.GetLocalizedMessage("Public Key") + " (secp192r1, xy, hex)",
                kind:   "plain",
                value:  result.publicKey?.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            expectedSignature,
            signatureCheck: result.status === chargyInterfaces.VerificationResult.ValidSignature
                ? this.BuildVerificationBadge(true,  this.chargy.GetLocalizedMessage("Valid signature"))
                : this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid signature"))
        });

    }

}

export function extractMennekesChargingProcesses(XMLDocument: Document): IMennekesChargingProcess[] {

    const root = XMLDocument.documentElement;

    if (isLocalName(root, "ChargingProcess"))
        return [ parseChargingProcessElement(root) ];

    if (isLocalName(root, "Billing"))
        return chargyLib.getElementsByLocalName(root, "ChargingProcess").
                            map(chargingProcessElement => parseChargingProcessElement(chargingProcessElement));

    return [];

}

export function parseMennekesXMLDocument(XMLDocument: Document): IMennekesBilling | IMennekesChargingProcess {

    const chargingProcesses = extractMennekesChargingProcesses(XMLDocument);

    if (chargingProcesses.length === 0)
        throw new Error("No Mennekes ChargingProcess element found!");

    if (isLocalName(XMLDocument.documentElement, "ChargingProcess"))
    {
        if (chargingProcesses.length > 1)
        {

            return chargyLib.getFirstArrayElement(chargingProcesses, "No Mennekes ChargingProcess found!");

        }
    }

    return {
        chargingProcesses
    };

}

export function buildMennekesSignatureData(chargingProcess:  IMennekesChargingProcess,
                                           measurement:      IMennekesMeasurement): Uint8Array {

    const signatureBytes = chargyLib.hexToBytes(measurement.signature);

    if (signatureBytes.length !== 48 && signatureBytes.length !== 50)
        throw new Error("Mennekes signatures must contain 48 or 50 bytes!");

    const signedData = new Uint8Array(320);

    setBytes(signedData, 0,   chargyLib.hexToBytes(chargingProcess.serverId), 10);
    setBytes(signedData, 10,  timestampToMennekesBytes(measurement.timestamp), 4);
    signedData[14] = measurement.meterStatus & 0xFF;
    setBytes(signedData, 15,  numberToReversedBytes(measurement.secondIndex, 4), 4);
    setBytes(signedData, 19,  numberToReversedBytes(measurement.pagination, 4), 4);
    setBytes(signedData, 23,  new Uint8Array([ 0x01, 0x00, 0x01, 0x11, 0x00, 0xFF ]), 6);
    signedData[29] = 30;
    signedData[30] = measurement.scaler & 0xFF;
    setBytes(signedData, 31,  numberToReversedBytes(measurement.value, 8), 8);

    if (signatureBytes.length > 48)
        setBytes(signedData, 39, signatureBytes.subarray(48, 50), 2);
    else
        setBytes(signedData, 39, numberToBytesBE(measurement.eventCounter, 2), 2);

    const customerIdentBytes = chargyLib.hexToBytes(chargingProcess.customerIdent);
    if (customerIdentBytes.length > 128)
        throw new Error("Mennekes CustomerIdent must not exceed 128 bytes!");

    setBytes(signedData, 41,  customerIdentBytes, customerIdentBytes.length);
    setBytes(signedData, 169, timestampToMennekesBytes(measurement.timestampCustomerIdent ?? chargingProcess.timestampCustomerIdent), 4);

    return signedData;

}

export function dateToMennekesLocalEpochSeconds(isoTimestamp: string): number {

    const date = new Date(isoTimestamp);

    if (!Number.isFinite(date.getTime()))
        throw new Error("Invalid Mennekes timestamp: " + isoTimestamp);

    const offsetMatch = isoTimestamp.trim().match(/([+-])(\d{2}):(\d{2})$/);

    if (offsetMatch == null)
        return Math.floor(date.getTime() / 1000);

    const sign          = offsetMatch[1] === "+" ? 1 : -1;
    const offsetSeconds = sign * (Number(offsetMatch[2]) * 3600 + Number(offsetMatch[3]) * 60);

    return Math.floor(date.getTime() / 1000) + offsetSeconds;

}


    
function parseChargingProcessElement(chargingProcessElement: Element): IMennekesChargingProcess {

    const siteAddressElement = child(chargingProcessElement, "SiteAddress");

    return {
        serverId:                chargyLib.cleanHex(requiredText(chargingProcessElement, "ServerId")),
        publicKey:               chargyLib.cleanHex(requiredText(chargingProcessElement, "PublicKey")),
        meteringPoint:           optionalText(chargingProcessElement, "MeteringPoint"),
        siteAddress:             siteAddressElement != null
                                     ? {
                                           "@context":  "https://open.charging.cloud/contexts/address+json",
                                           "country":   "DE",
                                           "postalCode": optionalText(siteAddressElement, "ZipCode") ?? "",
                                           "street":     optionalText(siteAddressElement, "Street"),
                                           "city":       optionalText(siteAddressElement, "Town") ?? ""
                                       }
                                     : undefined,
        customerIdent:           chargyLib.cleanHex(requiredText(chargingProcessElement, "CustomerIdent")),
        timestampCustomerIdent:  requiredText(chargingProcessElement, "TimestampCustomerIdent"),
        measurementStart:        parseMeasurementElement(requiredChild(chargingProcessElement, "MeasurementStart")),
        measurementEnd:          parseMeasurementElement(requiredChild(chargingProcessElement, "MeasurementEnd"))
    };

}

function parseMeasurementElement(measurementElement: Element): IMennekesMeasurement {

    return {
        timestampCustomerIdent:  optionalText(measurementElement, "TimestampCustomerIdent"),
        timestamp:               requiredText(measurementElement, "Timestamp"),
        signature:               chargyLib.cleanHex(requiredText(measurementElement, "Signature")),
        eventCounter:            requiredNumber(measurementElement, "EventCounter"),
        meterStatus:             requiredNumber(measurementElement, "MeterStatus"),
        value:                   requiredNumber(measurementElement, "Value"),
        scaler:                  requiredNumber(measurementElement, "Scaler"),
        pagination:              requiredNumber(measurementElement, "Pagination"),
        secondIndex:             requiredNumber(measurementElement, "SecondIndex")
    };

}

function toMennekesMeasurementValue(measurement: IMennekesMeasurement): IMennekesMeasurementValue {

    const signature = chargyLib.cleanHex(measurement.signature);
    const signatureForVerification = signature.length === 100
                                         ? signature.substring(0, 96)
                                         : signature;

    return {
        "timestamp":              measurement.timestamp,
        "value":                  new Decimal(measurement.value),
        "statusMeter":            String(measurement.meterStatus),
        "secondsIndex":           measurement.secondIndex,
        "paginationId":           measurement.pagination,
        "logBookIndex":           String(measurement.eventCounter),
        "eventCounter":           measurement.eventCounter,
        "meterStatusNumber":      measurement.meterStatus,
        "originalSignature":      signature,
        "timestampCustomerIdent": measurement.timestampCustomerIdent,
        "signatures": [
            {
                "algorithm":       chargyInterfaces.CryptoAlgorithms.ECC,
                "format":          chargyInterfaces.SignatureFormats.RS,
                "value":           signatureForVerification,
                "r":               signatureForVerification.substring(0, 48),
                "s":               signatureForVerification.substring(48, 96)
            }
        ],
        "errors":                 [],
        "warnings":               [],
        "method":                 undefined,
        "measurement":            undefined as unknown as IMennekesChargyMeasurement
    };

}

function validateMennekesLawConformity(measurementValues: IMennekesMeasurementValue[],
                                       chargy:            Chargy): chargyInterfaces.IError[] {

    const errors = new Array<chargyInterfaces.IError>();
    const start  = measurementValues.at(0);
    const end    = measurementValues.at(-1);

    if (start == null || end == null)
        return [
            chargyInterfaces.CreateError(chargy.GetMultilanguageText("Mennekes EDL40 requires at least two measurement values."))
        ];

    if (start.eventCounter !== end.eventCounter)
        errors.push(chargyInterfaces.CreateError(chargy.GetMultilanguageText("Event counter mismatch.")));

    if (Number(start.paginationId) >= Number(end.paginationId))
        errors.push(chargyInterfaces.CreateError(chargy.GetMultilanguageText("Pagination must increase from start to end.")));

    if (start.value.gt(end.value))
        errors.push(chargyInterfaces.CreateError(chargy.GetMultilanguageText("Meter value must not decrease.")));

    return errors;

}

function child(parent: Element, localName: string): Element | undefined {
    return chargyLib.getDirectChildByLocalName(parent, localName);
}

function requiredChild(parent: Element, localName: string): Element {

    const element = child(parent, localName);

    if (element == null)
        throw new Error("Missing Mennekes XML element: " + localName);

    return element;

}

function optionalText(parent: Element, localName: string): string | undefined {
    return chargyLib.getTrimmedTextContent(child(parent, localName));
}

function requiredText(parent: Element, localName: string): string {

    const text = optionalText(parent, localName);

    if (text == null)
        throw new Error("Missing Mennekes XML text: " + localName);

    return text;

}

function requiredNumber(parent: Element, localName: string): number {

    const value = Number(requiredText(parent, localName));

    if (!Number.isFinite(value))
        throw new Error("Invalid Mennekes numeric XML text: " + localName);

    return value;

}

function isLocalName(element: Element | undefined | null, localName: string): boolean {
    return element?.localName === localName || element?.nodeName === localName;
}

function setBytes(target: Uint8Array,
                  offset: number,
                  source: Uint8Array,
                  length: number): void {

    if (source.length < length)
        throw new Error("Not enough bytes for Mennekes signature field!");

    target.set(source.subarray(0, length), offset);

}

function timestampToMennekesBytes(isoTimestamp: string): Uint8Array {
    return numberToReversedBytes(dateToMennekesLocalEpochSeconds(isoTimestamp), 4);
}

function numberToReversedBytes(value: number,
                               length: number): Uint8Array {

    return numberToBytesBE(value, length).reverse();

}

function numberToBytesBE(value: number,
                         length: number): Uint8Array {

    let remaining = BigInt(value);

    if (remaining < 0)
        remaining = BigInt.asUintN(length * 8, remaining);

    const bytes = new Uint8Array(length);

    for (let index = length - 1; index >= 0; index--)
    {
        bytes[index] = Number(remaining & BigInt(255));
        remaining >>= BigInt(8);
    }

    return bytes;

}
