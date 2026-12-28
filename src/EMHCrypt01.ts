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
import type { Chargy }                from './chargy'
import type { CompatibleCurve,
              CompatiblePublicKey }   from './SignatureCrypto'
import { ACrypt }                     from './ACrypt'
import type { IMeasurementDetailModel,
              IMeasurementExpectedSignatureModel,
              IMeasurementPublicKeyModel,
              IMeasurementPublicKeySignature,
              IMeasurementVerificationBadge } from './MeasurementDetails'
import * as chargyInterfaces          from './interfaces/chargyInterfaces'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import * as chargyLib                 from './interfaces/chargyLib'
import { emhUnitMatchesMeasurement }  from './EnergyQuantities'
import { fitsHex, fitsText, fitsTime32, fitsUnsigned, isSignedMeter, isUnitOfCode, isWholeOBIS, showsSignedUnit } from './SignedReadings'


export const edlXMLSessionContext = "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL-XML+json";

export interface IEMHMeasurementValue extends chargeTransparencyRecord.IMeasurementValue
{
    /** Original chargeIT descriptor. Its code and scale must equal those of
     * the measurement, which are signed and displayed. */
    emhUnit?: { unit: string; unitEncoded: number; scale: number };
    infoStatus:                 string,
    secondsIndex:               number,
    paginationId:               string,
    logBookIndex:               string
}

export interface IEMHCrypt01Result extends chargyInterfaces.ICryptoResult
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
    publicKey?:                    string | undefined,
    publicKeyFormat?:              string | undefined,
    publicKeySignatures?:          Array<unknown> | undefined,
    signature?:                    chargyInterfaces.ISignatureRS | undefined
}


/** Whether the signed fields hold the reading shown unchanged and completely. */
function showsSignedFields(measurementValue: IEMHMeasurementValue): boolean {
    const measurement   = measurementValue.measurement;
    const session       = measurement?.chargingSession;
    const authorization = session?.authorizationStart;
    return measurement !== undefined && session !== undefined &&
           fitsHex     (measurement.energyMeterId,     10) &&
           isSignedMeter(measurement, measurement.energyMeterId) &&
           fitsTime32  (measurementValue.timestamp)        &&
           fitsHex     (measurementValue.infoStatus,    1) &&
           fitsUnsigned(measurementValue.secondsIndex, 32) &&
           fitsHex     (measurementValue.paginationId,  4) &&
           isWholeOBIS (measurement.obis)                  &&
           fitsHex     (measurementValue.logBookIndex,  2) &&
           (session["@context"] === edlXMLSessionContext || fitsText(authorization?.["@id"] ?? "", 128)) &&
           (authorization?.timestamp === undefined       || fitsTime32(authorization.timestamp));
}


export class EMHCrypt01 extends ACrypt {

    readonly curve: CompatibleCurve;

    constructor(chargy: Chargy, getMeter?: chargyInterfaces.GetMeterFunc) {
        super("ECC secp192r1", chargy, getMeter);

        this.curve = this.curve192r1;
    }


    async VerifyChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        let sessionResult: chargyInterfaces.SessionVerificationResult | undefined = undefined;

        {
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
                        await this.VerifyMeasurement(measurementValue as IEMHMeasurementValue);
                    }


                    // Find an overall result for this measurement...
                    let measurementStatus = chargyInterfaces.SessionVerificationResult.ValidSignature;

                    for (const measurementValue of measurement.values)
                    {
                        if (measurementStatus               === chargyInterfaces.SessionVerificationResult.ValidSignature &&
                            measurementValue.result?.status !== chargyInterfaces.VerificationResult.ValidSignature)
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
        }

        return {
            status:    sessionResult ?? chargyInterfaces.SessionVerificationResult.UnknownSessionFormat,
            certainty: 1
        }

    }

    async VerifyMeasurement(measurementValue: IEMHMeasurementValue): Promise<IEMHCrypt01Result>
    {

        function setResult(verificationResult: chargyInterfaces.VerificationResult): IEMHCrypt01Result
        {
            cryptoResult.status     = verificationResult;
            measurementValue.result = cryptoResult;
            return cryptoResult;
        }

        if (measurementValue.measurement?.chargingSession === undefined)
        {
            return {
                status: chargyInterfaces.VerificationResult.InvalidMeasurement
            }
        }

        chargyLib.setInternalReference(measurementValue, "method", this);

        const descriptorShown = measurementValue.measurement;
        const buffer          = new ArrayBuffer(320);
        const cryptoBuffer    = new DataView(buffer);

        let cryptoResult: IEMHCrypt01Result;
        try
        {
            // Sign exactly the descriptor that applications display. A
            // per-reading chargeIT descriptor is only a consistency check.
            const descriptor = measurementValue.measurement;
            if (!emhUnitMatchesMeasurement(measurementValue, descriptor)) {
                cryptoResult = { status: chargyInterfaces.VerificationResult.InvalidMeasurement };
                this.AddVerificationError(cryptoResult, "Verification_UnitDescriptorMismatch");
                return setResult(cryptoResult.status);
            }
            const code = descriptor.unitEncoded ?? 0;
            if (!Number.isInteger(code) || code < 0 || code > 255 ||
                !Number.isInteger(descriptor.scale) || descriptor.scale < -128 || descriptor.scale > 127) {
                cryptoResult = { status: chargyInterfaces.VerificationResult.InvalidMeasurement };
                return setResult(cryptoResult.status);
            }
            const session = measurementValue.measurement.chargingSession;
            const authorization = session.authorizationStart?.["@id"] ?? "";
            const binaryAuthorization = session["@context"] === edlXMLSessionContext;
            if (binaryAuthorization && !/^[0-9a-f]{256}$/iu.test(authorization))
                throw new Error("Expected the complete EDL authorization field");
            cryptoResult = {
                status:                       chargyInterfaces.VerificationResult.InvalidSignature,
                meterId:                      chargyLib.SetHex        (cryptoBuffer, measurementValue.measurement.energyMeterId,                                                                  0),
                timestamp:                    chargyLib.SetTimestamp32(cryptoBuffer, measurementValue.timestamp,                                                                                 10),
                infoStatus:                   chargyLib.SetHex        (cryptoBuffer, measurementValue.infoStatus,                                                                                14, false),
                secondsIndex:                 chargyLib.SetUInt32     (cryptoBuffer, measurementValue.secondsIndex,                                                                              15,  true),
                paginationId:                 chargyLib.SetHex        (cryptoBuffer, measurementValue.paginationId,                                                                              19,  true),
                obis:                         chargyLib.SetHex        (cryptoBuffer, chargyLib.OBIS2Hex(measurementValue.measurement.obis),                                                      23, false),
                unitEncoded:                  chargyLib.SetInt8       (cryptoBuffer, code,                                                                                                        29),
                scale:                        chargyLib.SetInt8       (cryptoBuffer, descriptor.scale,                                                                                            30),
                value:                        chargyLib.SetUInt64D    (cryptoBuffer, measurementValue.value,                                                                                     31,  true),
                logBookIndex:                 chargyLib.SetHex        (cryptoBuffer, measurementValue.logBookIndex,                                                                              39, false),
                authorizationStart:           binaryAuthorization ? chargyLib.SetHex(cryptoBuffer, authorization, 41)
                                                                  : chargyLib.SetText(cryptoBuffer, authorization, 41),
                authorizationStartTimestamp:  chargyLib.SetTimestamp32(cryptoBuffer, measurementValue.measurement.chargingSession.authorizationStart?.timestamp ?? measurementValue.timestamp,  169)
            };
        }
        catch (exception)
        {
            const invalidResult: IEMHCrypt01Result = {
                status: chargyInterfaces.VerificationResult.InvalidMeasurement
            };
            this.AddVerificationError(invalidResult, "Verification_UnexpectedError", exception);
            measurementValue.result = invalidResult;
            return invalidResult;
        }

        const firstSignature = measurementValue.signatures?.[0];
        if (firstSignature != null)
        {

            const signatureExpected = firstSignature as chargyInterfaces.ISignatureRS;

            try
            {

                cryptoResult.signature = {
                    algorithm:  measurementValue.measurement.signatureInfos?.algorithm,
                    format:     measurementValue.measurement.signatureInfos?.format,
                    r:          signatureExpected.r,
                    s:          signatureExpected.s
                };

                // Only the first 24 bytes/192 bits are used!
                cryptoResult.sha256value = (await chargyLib.sha256(cryptoBuffer)).substring(0, 48);


                const meter = this.getMeter(measurementValue.measurement.energyMeterId);
                if (meter != null)
                {

                    cryptoResult.meter = meter;

                    if (meter.publicKeys != null && meter.publicKeys.length > 0)
                    {

                        try
                        {

                            const publicKey                   = meter.publicKeys.at(0);
                            cryptoResult.publicKey            = publicKey?.value.toLowerCase();
                            cryptoResult.publicKeyFormat      = publicKey?.format;
                            cryptoResult.publicKeySignatures  = publicKey?.signatures;

                            // Step 1: decode the meter's public key.
                            let keyPair: CompatiblePublicKey;
                            try
                            {
                                keyPair = this.curve.keyFromPublic(cryptoResult.publicKey ?? "", 'hex');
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
                                signatureValid = keyPair.verify(cryptoResult.sha256value, cryptoResult.signature);
                            }
                            catch (exception)
                            {
                                this.AddVerificationError(cryptoResult, "Verification_SignatureMalformed", exception);
                                return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
                            }

                            // The signature covers bytes. The reading shown must be the one
                            // these bytes state, also in a record read again as CTR JSON.
                            if (signatureValid && !(showsSignedUnit(descriptorShown) &&
                                                    isUnitOfCode(measurementValue.emhUnit?.unit, descriptorShown.unitEncoded ?? 0)))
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
                                rememberSignature(cryptoResult, "EMHCrypt01", "ECDSA-secp192r1-SHA256",
                                                  cryptoResult.publicKey ?? "", new Uint8Array(buffer));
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

    async BuildMeasurementDetails(measurementValue: IEMHMeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        if (measurementValue.measurement?.chargingSession?.authorizationStart?.timestamp === undefined)
            return new Error("Invalid measurement!");

        const result = measurementValue.result as IEMHCrypt01Result;

        const rows = [
            this.CreateField      ("Zählernummer",             measurementValue.measurement.energyMeterId,                                                     result.meterId                                         ?? ""),
            this.CreateField      ("Zeitstempel",              chargyLib.UTC2human(measurementValue.timestamp),                                                result.timestamp                                       ?? ""),
            this.CreateStatusField("Status",                   false,
                                                               chargyLib.hex2bin(measurementValue.infoStatus) + " (" + measurementValue.infoStatus + " hex)",
                                                               this.DecodeStatus(measurementValue.infoStatus),
                                                               result.infoStatus                                      ?? ""),
            this.CreateField      ("Sekundenindex",            measurementValue.secondsIndex,                                                                  result.secondsIndex                                    ?? ""),
            this.CreateField      ("Paginierungszähler",       parseInt(measurementValue.paginationId, 16),                                                    result.paginationId                                    ?? ""),
            this.CreateField      ("OBIS-Kennzahl",            measurementValue.measurement.obis,                                                              result.obis                                            ?? ""),
            this.CreateField      ("Einheit (codiert)",        measurementValue.measurement.unitEncoded ?? 0,                                                  result.unitEncoded                                     ?? ""),
            this.CreateField      ("Skalierung",               measurementValue.measurement.scale,                                                             result.scale                                           ?? ""),
            this.CreateField      ("Messwert",                 measurementValue.value.toString() + " Wh",                                                      result.value                                           ?? ""),
            this.CreateField      ("Logbuchindex",             measurementValue.logBookIndex + " hex",                                                         result.logBookIndex                                    ?? ""),
            this.CreateField      ("Autorisierung",            measurementValue.measurement.chargingSession.authorizationStart["@id"] + " hex",                chargyLib.pad(result.authorizationStart,          128)),
            this.CreateField      ("Autorisierungszeitpunkt",  chargyLib.UTC2human(measurementValue.measurement.chargingSession.authorizationStart.timestamp), chargyLib.pad(result.authorizationStartTimestamp, 151))
        ];

        let publicKeyModel: IMeasurementPublicKeyModel | undefined;
        if (result.publicKey != null && result.publicKey != "")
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
                            measurementValue.measurement.chargingSession.EVSE?.energyMeters?.at(0),
                            measurementValue.measurement.chargingSession.EVSE?.energyMeters?.at(0)?.publicKeys?.at(0),
                            signature
                        );
                        if (signatureCheck !== null)
                            signatures.push({ ...signatureCheck, clickable: true });
                    }
                    catch (exception)
                    {
                        console.error("Error while checking public key signature: " + (exception instanceof Error ? exception.message : String(exception)));
                    }
                }
            }

            publicKeyModel = {
                header: "Public Key (" +
                        (result.publicKeyFormat != null && result.publicKeyFormat.length > 0
                            ? result.publicKeyFormat + ", "
                            : "") +
                        "hex)",
                kind:     "leadingFour",
                value:    result.publicKey,
                fallback: "",
                ...(signatures.length > 0 ? { signatures } : {})
            };
        }

        let expectedSignature: IMeasurementExpectedSignatureModel | undefined;
        if (result.signature != null)
        {
            const header = "Erwartete Signatur (" + (result.signature.format ?? "") + ", hex)";
            if (result.signature.r.length > 0 && result.signature.s.length > 0)
            {
                expectedSignature = {
                    header,
                    kind: "rs",
                    r:    result.signature.r.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? "",
                    s:    result.signature.s.toLowerCase().match(/.{1,8}/g)?.join(" ") ?? ""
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
                signatureCheck = this.BuildVerificationBadge(false, "Unbekanntes Transparenzdatenformat");
                break;
            case chargyInterfaces.VerificationResult.EnergyMeterNotFound:
                signatureCheck = this.BuildVerificationBadge(false, "Ungültiger Energiezähler");
                break;
            case chargyInterfaces.VerificationResult.PublicKeyNotFound:
            case chargyInterfaces.VerificationResult.InvalidPublicKey:
                signatureCheck = this.BuildVerificationBadge(false, "Ungültiger Public Key");
                break;
            case chargyInterfaces.VerificationResult.ValidSignature:
                signatureCheck = this.BuildVerificationBadge(true,  "Gültige Signatur");
                break;
            default:
                signatureCheck = this.BuildVerificationBadge(false, "Ungültige Signatur");
                break;
        }

        return {
            intro: this.BuildIntro("EMHCrypt01", this.description),
            plainText: {
                kind:   "fields",
                header: "Plain text (320 Bytes, hex)",
                rows
            },
            hashedPlainText: {
                header: "Hashed plain text (SHA256, 24 bytes, hex)",
                value:  result.sha256value?.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            ...(publicKeyModel    !== undefined ? { publicKey:         publicKeyModel    } : {}),
            ...(expectedSignature !== undefined ? { expectedSignature: expectedSignature } : {}),
            signatureCheck
        };

    }


    //#region Helper methods

    private DecodeStatus(statusValue: string) : Array<string>
    {

        const statusArray:string[] = [];

        try
        {

            // infoStatus is a hexadecimal string, so it must be parsed with radix 16.
            const status = parseInt(statusValue, 16);

            if ((status &  1) ==  1)
                statusArray.push("Fehler erkannt");

            if ((status &  2) ==  2)
                statusArray.push("Synchrone Messwertübermittlung");

            // Bit 3 is reserved!

            if ((status &  8) ==  8)
                statusArray.push("System-Uhr ist synchron");
            else
                statusArray.push("System-Uhr ist nicht synchron");

            if ((status & 16) == 16)
                statusArray.push("Rücklaufsperre aktiv");

            if ((status & 32) == 32)
                statusArray.push("Energierichtung -A");

            if ((status & 64) == 64)
                statusArray.push("Magnetfeld erkannt");

        }
        catch
        {
            statusArray.push("Invalid status!");
        }

        return statusArray;

    }

    //#endregion

}
