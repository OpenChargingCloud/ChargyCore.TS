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
import { fitsTime32, isSignedMeter, showsSignedUnit } from './SignedReadings'


export interface IGDFMeasurementValue extends chargeTransparencyRecord.IMeasurementValue
{
    prevSignature:                 string,
}

export interface IGDFCrypt01Result extends chargyInterfaces.ICryptoResult
{
    sha256value?:                  string,
    meterId?:                      string,
    meter?:                        chargyInterfaces.IEnergyMeter,
    timestamp?:                    string,
    obis?:                         string,
    unitEncoded?:                  string,
    scale?:                        string,
    value?:                        string,
    authorizationStart?:           string,
    authorizationStartTimestamp?:  string,
    publicKey?:                    string | undefined,
    publicKeyFormat?:              string | undefined,
    publicKeySignatures?:          Array<unknown> | undefined,
    signature?:                    chargyInterfaces.ISignatureRS | undefined
}

export class GDFCrypt01 extends ACrypt {

    readonly curve: CompatibleCurve;

    constructor(chargy: Chargy, getMeter?: chargyInterfaces.GetMeterFunc) {
        super("ECC secp256r1", chargy, getMeter);

        this.curve = this.curve256r1;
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
                        await this.VerifyMeasurement(measurementValue as IGDFMeasurementValue);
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
            certainty: .5
        } ;

    }

    async VerifyMeasurement(measurementValue: IGDFMeasurementValue): Promise<IGDFCrypt01Result>
    {

        function setResult(vr: chargyInterfaces.VerificationResult): IGDFCrypt01Result
        {
            cryptoResult.status     = vr;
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

        const measurementShown = measurementValue.measurement;
        const sessionShown     = measurementValue.measurement.chargingSession;
        const buffer           = new ArrayBuffer(320);
        const cryptoBuffer     = new DataView(buffer);

        let cryptoResult: IGDFCrypt01Result;
        try
        {
            // Validate before writing fixed-width fields. DataView truncates
            // integers and the next write could overwrite an oversized ID.
            const { energyMeterId, unitEncoded = 0, scale, obis } = measurementValue.measurement;
            const authorization = measurementValue.measurement.chargingSession.authorizationStart?.["@id"] ?? "";
            if (!energyMeterId || new TextEncoder().encode(energyMeterId).length > 10 || energyMeterId.includes("\0") ||
                !/^[0-9a-f]{12}$/iu.test(obis) || !/^(?:[0-9a-f]{2}){0,128}$/iu.test(authorization) ||
                !Number.isInteger(unitEncoded) || unitEncoded < 0 || unitEncoded > 255 ||
                !Number.isInteger(scale) || scale < -128 || scale > 127)
                throw new RangeError("Invalid GDFCrypt01 field width or encoding");
            cryptoResult = {
                status:                       chargyInterfaces.VerificationResult.InvalidSignature,
                meterId:                      chargyLib.SetText     (cryptoBuffer, measurementValue.measurement.energyMeterId,                                       0),
                timestamp:                    chargyLib.SetTimestamp(cryptoBuffer, measurementValue.timestamp,                                                      10),
                obis:                         chargyLib.SetHex      (cryptoBuffer, measurementValue.measurement.obis,                                               23, false),
                unitEncoded:                  chargyLib.SetInt8     (cryptoBuffer, measurementValue.measurement.unitEncoded ?? 0,                                   29),
                scale:                        chargyLib.SetInt8     (cryptoBuffer, measurementValue.measurement.scale,                                              30),
                value:                        chargyLib.SetUInt64D  (cryptoBuffer, measurementValue.value,                                                          31,  true),
                authorizationStart:           chargyLib.SetHex      (cryptoBuffer, measurementValue.measurement.chargingSession.authorizationStart?.["@id"] ?? "",  41),
                authorizationStartTimestamp:  chargyLib.SetTimestamp(cryptoBuffer, measurementValue.measurement.chargingSession.authorizationStart?.timestamp,     169)
            };
        }
        catch (exception)
        {
            const invalidResult: IGDFCrypt01Result = {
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

                if (typeof signatureExpected.r !== "string" || typeof signatureExpected.s !== "string") {
                    this.AddVerificationError(cryptoResult, "Verification_SignatureMalformed");
                    return setResult(chargyInterfaces.VerificationResult.InvalidSignature);
                }
                cryptoResult.signature = {
                    algorithm:  measurementValue.measurement.signatureInfos?.algorithm,
                    format:     measurementValue.measurement.signatureInfos?.format,
                    r:          signatureExpected.r,
                    s:          signatureExpected.s
                };

                cryptoResult.sha256value = await chargyLib.sha256(cryptoBuffer);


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

                            // The unit text and fields beside the signed ones are no part of
                            // the signed bytes, but they are what is shown.
                            if (signatureValid && !showsSignedUnit(measurementShown))
                            {
                                this.AddVerificationError(cryptoResult, "Verification_UnitDescriptorMismatch");
                                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
                            }

                            if (signatureValid && !(isSignedMeter(measurementShown, measurementShown.energyMeterId) &&
                                                    fitsTime32(measurementValue.timestamp) &&
                                                    fitsTime32(sessionShown.authorizationStart?.timestamp)))
                            {
                                this.AddVerificationError(cryptoResult, "Verification_SignatureMismatch");
                                return setResult(chargyInterfaces.VerificationResult.InvalidMeasurement);
                            }

                            if (signatureValid) {
                                rememberSignature(cryptoResult, "GDFCrypt01", "ECDSA-secp256r1-SHA256",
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

    async BuildMeasurementDetails(measurementValue: IGDFMeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        if (measurementValue.measurement?.chargingSession?.authorizationStart?.timestamp === undefined)
            return new Error("Invalid measurement!");

        const result = measurementValue.result as IGDFCrypt01Result;

        const rows = [
            this.CreateField("Zählernummer",             measurementValue.measurement.energyMeterId,                                                     result.meterId                                         ?? ""),
            this.CreateField("Zeitstempel",              chargyLib.UTC2human(measurementValue.timestamp),                                                result.timestamp                                       ?? ""),
            this.CreateField("OBIS-Kennzahl",            measurementValue.measurement.obis,                                                              result.obis                                            ?? ""),
            this.CreateField("Einheit (codiert)",        measurementValue.measurement.unitEncoded ?? 0,                                                  result.unitEncoded                                     ?? ""),
            this.CreateField("Skalierung",               measurementValue.measurement.scale,                                                             result.scale                                           ?? ""),
            this.CreateField("Messwert",                 measurementValue.value.toString() + " Wh",                                                      result.value                                           ?? ""),
            this.CreateField("Autorisierung",            measurementValue.measurement.chargingSession.authorizationStart["@id"] + " hex",                chargyLib.pad(result.authorizationStart,          128)),
            this.CreateField("Autorisierungszeitpunkt",  chargyLib.UTC2human(measurementValue.measurement.chargingSession.authorizationStart.timestamp), chargyLib.pad(result.authorizationStartTimestamp, 151))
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
                            signatures.push(signatureCheck);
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
            intro: this.BuildIntro("GDFCrypt01", this.description),
            plainText: {
                kind:   "fields",
                header: "Plain text (320 Bytes, hex)",
                rows
            },
            hashedPlainText: {
                header: "Hashed plain text (SHA256, 32 bytes, hex)",
                value:  result.sha256value?.match(/.{1,8}/g)?.join(" ") ?? ""
            },
            ...(publicKeyModel    !== undefined ? { publicKey:         publicKeyModel    } : {}),
            ...(expectedSignature !== undefined ? { expectedSignature: expectedSignature } : {}),
            signatureCheck
        };

    }

}
