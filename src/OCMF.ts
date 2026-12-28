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

// Note: More information about implementation details and limitations
//       can be found within ~/documentation/OCMF/README.md!

import { Buffer } from 'buffer';
import type { Chargy }                     from './chargy'
import { decodeDERECDSASignature,
         decodeDERSubjectPublicKeyInfo }     from './ASN1'
import { ACrypt }                          from './ACrypt'
import type { IMeasurementDetailModel,
              IMeasurementExpectedSignatureModel,
              IMeasurementPublicKeyModel,
              IMeasurementPublicKeySignature,
              IMeasurementVerificationBadge } from './MeasurementDetails'
import { sha256 as sha256Sync }            from '@noble/hashes/sha2.js'
import { createCompatibleCurve,
         getSignatureSuite }               from './SignatureCrypto'
import type { CompatibleCurve,
              CompatiblePublicKey,
              NobleSignatureAlgorithm,
              SignatureSuite }             from './SignatureCrypto'
import base32Decode                        from 'base32-decode';
import { Decimal }                             from 'decimal.js';
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import { IsAChargeTransparencyRecord }   from './interfaces/IChargeTransparencyRecord'
import type * as publicKeyInfoType         from './interfaces/IPublicKeyInfo'
import * as publicKeyInfo                  from './interfaces/IPublicKeyInfo'
import * as chargyLib                      from './interfaces/chargyLib'
import { canonicalJSONStringify }          from './interfaces/CryptoUtils'
import * as chargyInterfaces               from './interfaces/chargyInterfaces'
import {
    ocmfBonnTariffToChargingTariff,
    tryParseOCMFBonnTariffText,
    type IOCMFBonnTariff
} from './OCMF_BET_TariffTextExtension'

import { ocmfSupplementarySeries }          from './SessionVerification'
import { splitOCMFTransactions }           from './OCMFTransactions'
import { isSignedMeter, statesPhenomena }  from './SignedReadings'
import { compositePrehash, compositeVerifier, isOCMFComposite, ocmfCompositeAlgorithms, rawOCMFKey } from "./OCMFKeyProfiles";

const singleAlgorithms = [
    "ECDSA-secp192k1-SHA256",
    "ECDSA-secp192r1-SHA256",
    "ECDSA-secp256k1-SHA256",
    "ECDSA-secp256r1-SHA256",
    "ECDSA-brainpool256r1-SHA256",
    "ECDSA-secp384r1-SHA256",
    "ECDSA-brainpool384r1-SHA256",
    "ECDSA-secp384r1-SHA384",
    "ECDSA-brainpool384r1-SHA384",
    "ECDSA-secp521r1-SHA512",
    "EdDSA-Ed25519",
    "EdDSA-Ed448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
] as const;

export const OCMF_SIGNATURE_ALGORITHMS: readonly [...typeof singleAlgorithms, ...typeof ocmfCompositeAlgorithms] =
    [...singleAlgorithms, ...ocmfCompositeAlgorithms];

export type OCMFSignatureAlgorithm = typeof OCMF_SIGNATURE_ALGORITHMS[number];

function nobleAlgorithmForOCMF(algorithm: OCMFSignatureAlgorithm | undefined): NobleSignatureAlgorithm | null {
    switch (algorithm)
    {
        case "EdDSA-Ed25519":
            return "Ed25519";
        case "EdDSA-Ed448":
            return "Ed448";
        case "ML-DSA-44":
        case "ML-DSA-65":
        case "ML-DSA-87":
            return algorithm;
        default:
            return null;
    }
}

function decodeRawOCMFBytes(value: string, encoding?: string): Uint8Array {
    const normalizedEncoding = encoding?.toLowerCase();
    if (normalizedEncoding === "hex" ||
        (normalizedEncoding == null && /^[0-9a-f]+$/iu.test(value)))
    {
        if (!/^(?:[0-9a-f]{2})+$/iu.test(value))
            throw new TypeError("Raw hexadecimal key data is malformed.");
        return new Uint8Array(Buffer.from(value, "hex"));
    }

    if (normalizedEncoding === "base64" || normalizedEncoding == null)
        return new Uint8Array(Buffer.from(value, "base64"));

    throw new TypeError(`Unsupported raw key encoding '${encoding ?? ""}'.`);
}

export type OCMFSignatureDisplay = {
    format:     "RS, hex" | "raw, hex" | "rs, hex";
    valueLabel: "raw" | "der";
    value:      string;
    r?:         string;
    s?:         string;
};

export function getOCMFSignatureDisplay(signature:       IOCMFSignature,
                                        signatureBytes?: Uint8Array,
                                        signatureRS?:    chargyInterfaces.ISignatureRS): OCMFSignatureDisplay {

    const encodedSignature = signatureBytes !== undefined && signatureBytes.length > 0
                                 ? signatureBytes
                                 : decodeRawOCMFBytes(signature.SD, signature.SE);
    const rawHex           = chargyLib.buf2hex(encodedSignature).toUpperCase();

    if (signature.SA === "EdDSA-Ed25519" || signature.SA === "EdDSA-Ed448")
    {
        const componentHexLength = signature.SA === "EdDSA-Ed25519" ? 64 : 114;

        if (rawHex.length !== componentHexLength * 2)
            return { format: "RS, hex", valueLabel: "raw", value: rawHex };

        return {
            format:     "RS, hex",
            valueLabel: "raw",
            value:      rawHex,
            r:          rawHex.substring(0, componentHexLength),
            s:          rawHex.substring(componentHexLength)
        };
    }

    if (signature.SA === "ML-DSA-44" || signature.SA === "ML-DSA-65" || signature.SA === "ML-DSA-87" || isOCMFComposite(signature.SA))
        return { format: "raw, hex", valueLabel: "raw", value: rawHex };

    return {
        format:     "rs, hex",
        valueLabel: "der",
        value:      rawHex,
        ...(signatureRS === undefined
                ? {}
                : {
                      r: signatureRS.r.toLowerCase().padStart(56, '0'),
                      s: signatureRS.s.toLowerCase().padStart(56, '0')
                  })
    };

}


export interface IOCMFv1_0MeasurementValue extends IOCMFMeasurementValue
{
    statusMeter:                   string,
    secondsIndex:                  number,
    paginationId:                  string,
    logBookIndex:                  string
}

export interface IOCMFv1_0Result extends chargyInterfaces.ICryptoResult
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

// Whether a reading shown is the reading an OCMF document signs: every field
// taken from the signed payload must be the same.
export function sameSignedOCMFReading(shown:   IOCMFMeasurementValue,
                                      signed:  IOCMFMeasurementValue): boolean {

    const same    = (left: unknown, right: unknown): boolean => (left ?? null) === (right ?? null);
    const decimal = chargyLib.sameDecimalValue;

    return same   (shown.timestamp,       signed.timestamp)       &&
           same   (shown.timeSync,        signed.timeSync)        &&
           same   (shown.transaction,     signed.transaction)     &&
           same   (shown.transactionType, signed.transactionType) &&
           same   (shown.pagination,      signed.pagination)      &&
           same   (shown.errorIndex,      signed.errorIndex)      &&
           same   (shown.errorFlags,      signed.errorFlags)      &&
           same   (shown.status,          signed.status)          &&
           decimal(shown.value,           signed.value)           &&
           (shown.cumulatedLoss == null && signed.cumulatedLoss == null ||
            decimal(shown.cumulatedLoss, signed.cumulatedLoss));

}

/** Whether the encoded key (SPKI or a raw point) ends with the coordinates beside it. */
function isPublicKeyOf(publicKey: publicKeyInfoType.IPublicKeyXY): boolean {

    const value: unknown = publicKey.value;

    if ((value ?? "") === "")
        return true;

    if (typeof value !== "string")
        return false;

    const coordinates = (publicKey.x + publicKey.y).toLowerCase();
    const text        = chargyLib.cleanHex(value);
    const decoders    = [
        (): string => /^[0-9a-f]+$/iu.test(text) ? text.toLowerCase() : "",
        (): string => chargyLib.buf2hex(base32Decode(text, 'RFC4648')),
        (): string => Buffer.from(text, 'base64').toString('hex')
    ];

    return decoders.some(decode => {
        try {
            return decode().endsWith(coordinates);
        }
        catch {
            return false;
        }
    });

}

export class OCMFv1_x extends ACrypt {

    readonly curve: CompatibleCurve;

    constructor(chargy:  Chargy) {
        super("OCMF",
              chargy);

        this.curve = this.curve256r1;
    }


    async VerifyChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        let sessionResult: chargyInterfaces.SessionVerificationResult | undefined = undefined;

        {

            const supplementary = ocmfSupplementarySeries(chargingSession.measurements ?? []);

            for (const measurement of chargingSession.measurements ?? [])
            {

                chargyLib.setInternalReference(measurement, "chargingSession", chargingSession);

                // Must include at least two measurements (start & stop)
                if (measurement.values.length > 1 || supplementary.has(measurement))
                {

                    //#region Verify measurements...

                    for (const measurementValue of measurement.values)
                    {
                        chargyLib.setInternalReference(measurementValue, "measurement", measurement);
                        await this.VerifyMeasurement(measurementValue as IOCMFv1_0MeasurementValue);
                    }

                    //#endregion

                    //#region Find an overall result for this measurement...

                    let measurementStatus: chargyInterfaces.SessionVerificationResult = chargyInterfaces.SessionVerificationResult.Unvalidated;

                    for (const measurementValue of measurement.values)
                    {

                        // A reading without a result was not verified. It must not take
                        // over the result of the reading before.
                        measurementStatus = chargyInterfaces.SessionVerificationResult.Unvalidated;

                        if (measurementValue.result)
                        {
                            switch (measurementValue.result.status)
                            {

                                // Unvalidated
                                // UnknownCTRFormat

                                case chargyInterfaces.VerificationResult.EnergyMeterNotFound:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.EnergyMeterNotFound;
                                    break;

                                case chargyInterfaces.VerificationResult.UnknownSignatureFormat:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.UnknownSignatureFormat;
                                    break;
    
                                case chargyInterfaces.VerificationResult.PublicKeyNotFound:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.PublicKeyNotFound;
                                    break;

                                case chargyInterfaces.VerificationResult.UnknownPublicKeyFormat:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.UnknownPublicKeyFormat;
                                    break;

                                case chargyInterfaces.VerificationResult.InvalidPublicKey:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidPublicKey;
                                    break;

                                // InvalidMeasurement
                                // InvalidStartValue
                                // InvalidIntermediateValue
                                // InvalidStopValue

                                case chargyInterfaces.VerificationResult.InvalidSignature:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidSignature;
                                    break;

                                // A signature that verifies, but not for the reading shown.
                                case chargyInterfaces.VerificationResult.InvalidMeasurement:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.InvalidMeasurement;
                                    break;

                                // NoOperation
                                // StartValue
                                // IntermediateValue
                                // StopValue

                                case chargyInterfaces.VerificationResult.ValidSignature:
                                    measurementStatus = chargyInterfaces.SessionVerificationResult.ValidSignature;
                                    break;

                                // ValidStartValue
                                // ValidIntermediateValue
                                // ValidStopValue
                                // ValidationError

                                default:
                                    break;

                            }
                        }

                        if (measurementStatus !== chargyInterfaces.SessionVerificationResult.ValidSignature)
                            break;

                    }

                    // The document read again decides, not the copy a CTR JSON file states.
                    if (measurementStatus === chargyInterfaces.SessionVerificationResult.ValidSignature &&
                        measurement.values.length === 1 &&
                        !ocmfSupplementarySeries(chargingSession.measurements ?? []).has(measurement))
                        measurementStatus = chargyInterfaces.SessionVerificationResult.AtLeastTwoMeasurementsRequired;

                    sessionResult = ACrypt.CombineSessionStatus(sessionResult, measurementStatus);

                    //#endregion

                }

                else
                    sessionResult = ACrypt.CombineSessionStatus(
                                        sessionResult,
                                        chargyInterfaces.SessionVerificationResult.AtLeastTwoMeasurementsRequired
                                    );

            }
        }

        return {
            status:    sessionResult ?? chargyInterfaces.SessionVerificationResult.Unvalidated,
            certainty: .5
        } ;

    }

    async VerifyMeasurement(measurementValue: IOCMFv1_0MeasurementValue): Promise<IOCMFv1_0Result>
    {

        chargyLib.setInternalReference(measurementValue, "method", this);

        // A reading the OCMF parser read in this run carries the result of the
        // signature check it made on the way. A record read as CTR JSON never
        // does: the results a file states are dropped when it is read.
        if (measurementValue.result !== undefined)
            return { status: measurementValue.result.status };

        const result = await this.verifyAgainstOriginalDocument(measurementValue);

        // Without an original document nothing was verified: no result is shown.
        if (result.status !== chargyInterfaces.VerificationResult.Unvalidated)
            measurementValue.result = result;

        return result;

    }

    // One OCMF document can sign several readings; it is verified once.
    private readonly reverifiedDocuments = new Map<string, Promise<chargeTransparencyRecord.IChargeTransparencyRecord | chargyInterfaces.ISessionCryptoResult>>();

    /**
     * Verifies a reading of a record read again as CTR JSON from the original
     * OCMF document it carries, the same way the import does, and checks that
     * the reading shown is the one that document signs. Nothing the record
     * states about a verification is taken over: the document's former status,
     * key and signature fields are replaced by those of the document read again.
     */
    private async verifyAgainstOriginalDocument(measurementValue: IOCMFv1_0MeasurementValue): Promise<IOCMFv1_0Result>
    {

        const document  = measurementValue.ocmfDocument;
        const publicKey = document?.publicKey;

        if (document == null || typeof document.raw !== "string" || document.raw === "" || publicKey == null)
        {
            // Nothing was verified, whatever the record states about its document.
            if (document != null)
                document.validationStatus = chargyInterfaces.VerificationResult.Unvalidated;
            return { status: chargyInterfaces.VerificationResult.Unvalidated };
        }

        const cacheKey = JSON.stringify([ document.raw, publicKey, document.publicKeyEncoding ?? null ]);
        let   reread   = this.reverifiedDocuments.get(cacheKey);

        if (reread === undefined)
        {
            reread = new OCMF(this.chargy).TryToParseOCMFDocument(document.raw, publicKey, document.publicKeyEncoding);
            this.reverifiedDocuments.set(cacheKey, reread);
        }

        const record = await reread;

        if (!IsAChargeTransparencyRecord(record))
        {
            document.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
            return { status: chargyInterfaces.VerificationResult.InvalidSignature };
        }

        const measurement = measurementValue.measurement;
        const candidates  = (record.chargingSessions ?? []).flatMap(session => session.measurements ?? []) as IOCMFMeasurement[];

        for (const signedMeasurement of candidates)
        {

            if (measurement?.obis !== signedMeasurement.obis ||
                measurement.unit  !== signedMeasurement.unit ||
                measurement.currentType !== signedMeasurement.currentType ||
                measurement.energyMeterId !== signedMeasurement.energyMeterId ||
                !isSignedMeter(measurement, signedMeasurement.energyMeterId) ||
                // The value is given in the signed unit.
                (measurement.scale as unknown ?? 0) !== 0 ||
                statesPhenomena(measurement))
                continue;

            for (const signed of signedMeasurement.values)
            {
                if (sameSignedOCMFReading(measurementValue, signed))
                {
                    // Show the document as it was read and verified now.
                    measurementValue.ocmfDocument = signed.ocmfDocument;
                    return signed.result ?? { status: chargyInterfaces.VerificationResult.Unvalidated };
                }
            }

        }

        const verified       = candidates.flatMap(signedMeasurement => signedMeasurement.values).
                                          find(signed => signed.ocmfDocument?.raw === document.raw);
        const documentStatus = verified?.result?.status;

        // Its payload is shown as well, so it must be the one read and verified now.
        if (verified?.ocmfDocument !== undefined)
            measurementValue.ocmfDocument = verified.ocmfDocument;
        else
            document.validationStatus = chargyInterfaces.VerificationResult.Unvalidated;

        // A document that verifies, but does not sign the reading shown.
        return {
            status: documentStatus === undefined || documentStatus === chargyInterfaces.VerificationResult.ValidSignature
                        ? chargyInterfaces.VerificationResult.InvalidMeasurement
                        : documentStatus
        };

    }


    private PayloadDictionary(Path: string, Key: string): string
    {

        if (Path === "RD")
        {
            switch (Key)
            {

                    case "TM":
                        return "Time";

                    case "TX":
                        return "Transaction";

                    case "RV":
                        return "Reading Value";

                    case "RI":
                        return "Reading Identification";

                    case "RU":
                        return "Reading Unit";

                    case "RT":
                        return "Reading Current Type";

                    case "CL":
                        return "Cumulated Loss";

                    case "EI":
                        return "Error Index";

                    case "EF":
                        return "Error Flags";

                    case "ST":
                        return "Status";


                    default:
                        return Key;

            }
        }

        switch (Key)
        {

            case "FV":
                return "Format Version";

            case "GI":
                return "Gateway Identification";

            case "GS":
                return "Gateway Serial";

            case "GV":
                return "Gateway Version";


            case "PG":
                return "Pagination";


            case "MV":
                return "Meter Vendor";

            case "MM":
                return "Meter Model";

            case "MS":
                return "Meter Serial";

            case "MF":
                return "Meter Firmware";


            case "IS":
                return "Identification Status";

            case "IL":
                return "Identification Level";

            case "IF":
                return "Identification Flags";

            case "IT":
                return "Identification Type";

            case "ID":
                return "Identification Data";

            case "TT":
                return "Tariff Text";


            case "LC":
                return "Loss Compensation";


            case "CT":
                return "Charge Point Identification Type";

            case "CI":
                return "Charge Point Identification";


            case "RD":
                return "Reading";


            default:
                return Key;

        }
    }

    private SignatureDictionary(_Path: string, Key: string): string
    {
        switch (Key)
        {

            case "SA":
                return "Signature Algorithm";

            case "SE":
                return "Signature Encoding";

            case "SM":
                return "Signature Mime Type";

            case "SD":
                return "Signature Data";


            default:
                return Key;

        }
    }

    async BuildMeasurementDetails(measurementValue: IOCMFv1_0MeasurementValue): Promise<IMeasurementDetailModel | Error>
    {

        if (!measurementValue.measurement  ||
            !measurementValue.ocmfDocument ||
            !measurementValue.measurement.chargingSession)
        {
            return new Error("Invalid measurement!");
        }

        const doc    = measurementValue.ocmfDocument;
        const result = measurementValue.result as IOCMFv1_0Result | undefined;

        const publicKeySignatures: IMeasurementPublicKeySignature[] = [];
        if (result?.publicKeySignatures)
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
                        publicKeySignatures.push(signatureCheck);
                }
                catch
                {
                    console.error("Error while checking public key signature!");
                }
            }
        }

        let publicKeyModel: IMeasurementPublicKeyModel | undefined;
        if (doc.publicKey != null)
        {
            if (typeof doc.publicKey === 'string')
            {
                publicKeyModel = {
                    header: this.chargy.GetLocalizedMessage("Public Key"),
                    kind:   "plain",
                    value:  doc.publicKey,
                    ...(publicKeySignatures.length > 0 ? { signatures: publicKeySignatures } : {})
                };
            }
            else
            {
                publicKeyModel = {
                    header: this.chargy.GetLocalizedMessage("Public Key") + " (" +
                            chargyInterfaces.OIDInfo(doc.publicKey.algorithm) + ", " +
                            (doc.publicKey.encoding ?? "-") + ")",
                    kind:  "derXY",
                    value: doc.publicKey.value.match(/.{1,8}/g)?.join(" ") ?? "-",
                    x:     doc.publicKey.x.    match(/.{1,8}/g)?.join(" ") ?? "-",
                    y:     doc.publicKey.y.    match(/.{1,8}/g)?.join(" ") ?? "-",
                    ...(publicKeySignatures.length > 0 ? { signatures: publicKeySignatures } : {})
                };
            }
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
        if (doc.signature.SD)
        {
            const signatureDisplay = getOCMFSignatureDisplay(
                doc.signature,
                doc.signatureBytes,
                doc.signatureRS
            );
            const header = this.chargy.GetLocalizedMessage("Expected signature") + " (" + signatureDisplay.format + ")";

            if (signatureDisplay.r === undefined || signatureDisplay.s === undefined)
            {
                expectedSignature = {
                    header,
                    kind:  "plain",
                    value: signatureDisplay.valueLabel + ": " + (signatureDisplay.value.match(/.{1,8}/g)?.join(" ") ?? "-")
                };
            }
            else
            {
                expectedSignature = {
                    header,
                    kind:       "derRS",
                    valueLabel: signatureDisplay.valueLabel,
                    value:      signatureDisplay.value.match(/.{1,8}/g)?.join(" ") ?? "-",
                    r:          signatureDisplay.r.    match(/.{1,8}/g)?.join(" ") ?? "-",
                    s:          signatureDisplay.s.    match(/.{1,8}/g)?.join(" ") ?? "-"
                };
            }
        }

        let signatureCheck: IMeasurementVerificationBadge | undefined;
        if (measurementValue.result)
        {
            switch (measurementValue.result.status)
            {
                case chargyInterfaces.VerificationResult.PublicKeyNotFound:
                    signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Public key not found"));
                    break;
                case chargyInterfaces.VerificationResult.InvalidPublicKey:
                    signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid public key"));
                    break;
                case chargyInterfaces.VerificationResult.ValidSignature:
                    signatureCheck = this.BuildVerificationBadge(true,  this.chargy.GetLocalizedMessage("Valid signature"));
                    break;
                default:
                    signatureCheck = this.BuildVerificationBadge(false, this.chargy.GetLocalizedMessage("Invalid signature"));
                    break;
            }
        }

        return {
            intro: this.BuildIntro(
                "OCMFCrypt01",
                doc.publicKey != null && typeof doc.publicKey !== 'string'
                    ? "(" + chargyInterfaces.OIDInfo(doc.publicKey.algorithm) + ") "
                    : ""
            ),
            plainText: {
                kind:                   "ocmf",
                header:                 this.chargy.GetLocalizedMessage("Plain text") + " (OCMF|<" + this.chargy.GetLocalizedMessage("payload") + ">|<" + this.chargy.GetLocalizedMessage("signature") + ">)",
                raw:                    doc.raw ?? "",
                payload:                doc.payload,
                signature:              doc.signature,
                payloadLabelResolver:   (path: string, key: string): string => this.PayloadDictionary(path, key),
                signatureLabelResolver: (path: string, key: string): string => this.SignatureDictionary(path, key)
            },
            hashedPlainText: {
                header: this.chargy.GetLocalizedMessage("Hashed payload") + " (" + doc.hashAlgorithm + ")",
                value:  doc.hashValue.match(/.{1,8}/g)?.join(" ") ?? "0x00000000000000000000000000000000000"
            },
            ...(publicKeyModel    !== undefined ? { publicKey:         publicKeyModel    } : {}),
            ...(expectedSignature !== undefined ? { expectedSignature: expectedSignature } : {}),
            ...(signatureCheck    !== undefined ? { signatureCheck:    signatureCheck    } : {})
        };

    }

}



//#region OCMF as a well-defined JSON document

export const enum OCMFTransactionTypes
{
    undefined     = "undefined",
    fiscal        = "fiscal",
    transaction   = "transaction"
}

export const enum TimeStatusTypes {
    unknown       = "unknown",
    informative   = "informative",
    syncronized   = "syncronized",
    relative      = "relative"
}

export interface IOCMFLossCompensation {
    LN?:        string,
    LI?:        number,
    LR:         number,
    LU:         string
}

export interface IOCMFReading {

    // "RD": [{
    //     "TM": "2019-06-26T08:57:44,337+0000 U",
    //     "TX": "B",
    //     "RV": 268.978,
    //     "RI": "1-b:1.8.0",
    //     "RU": "kWh",
    //     "RT": "AC",
    //     "EF": "",
    //     "ST": "G"
    // }]

    TM?:        string,                 // Time:                          Specification to the system time of the reading and synchronization state.
                                        //                                The time is described according to ISO 8601 with a resolution of milliseconds. Accordingly, the format is according to the following scheme:
                                        //                                <yyyy>-<MM>-<dd>T<HH>:<mm>:<ss>,<fff><Time Zone> => 2018-07-24T13:22:04,000+0200
                                        //                                The indication of the time zone consists of a sign and a four-digit indication for hours and minutes.
                                        //                                The synchronization state consists of a capital letter as identifier. This is added to the time, separated by a space:
                                        //
                                        //                                    Identifier   Description
                                        //                                    ------------ ------------------------------------------------------------------------------------------------------
                                        //                                    U            unknown, unsynchronized
                                        //                                    I            informative (info clock)
                                        //                                    S            synchronized
                                        //                                    R            relative time accounting with a calibration law accurate time, based on an info clock.
                                        //                                                 That means, at the beginning of the charging process, a time with informative quality was available.
                                        //                                                 During the charging process, the time (duration) was recorded in accordance with the legal metrology
                                        //                                                 requirements.

    TX?:        string,                 // Transaction:                   Meter reading reason, reference of meter reading to transaction, noted as capital letter:
                                        //                                    B – Begin of transaction
                                        //                                    C – Charging = during charging (can be used optionally)
                                        //                                    X – Exception = Error during charging, transaction continues, time and/or energy are no longer usable from this reading (incl.).
                                        //                                    E – End of transaction, alternatively more precise codes:
                                        //                                    L – Charging process was terminated locally
                                        //                                    R – Charging process was terminated remotely
                                        //                                    A – (Abort) Charging process was aborted by error
                                        //                                    P – (Power) Charging process was terminated by power failure
                                        //                                    S – Suspended = Transaction active, but currently not charging (can be used optionally)
                                        //                                    T – Tariff change
                                        //                                This field is missing if there is no transaction reference (Fiscal Metering).

    RV?:        Decimal,                // Reading Value:                 The value of the meter reading.
                                        //                                Here the JSON data format Number is used, this allows among other things an exact marking of the valid decimal places.
                                        //                                However, the representation must not be transformed by further handling methods (e.g. processing by JSON parser)
                                        //                                (rewriting the number with a different exponent, truncation of decimal places, etc.) since this would change the
                                        //                                representation of the physical quantity and thus potentially the number of valid digits. According to the application
                                        //                                rule, it is recommended to represent the measured value with two decimal places of accuracy, if it is kWh.

    RI?:        string,                 // Reading Identification:        Optional identifier, which quantity was read, according to OBIS code.

    RU?:        string,                 // Reading-Unit:                  Unit of reading, e.g. "kWh", "Wh", "mOhm", "uOhm"

    RT?:        string,                 // Reading-Current-Type:          The optional type of current measured by the meter, e.g. "AC", "DC"

    CL?:        number,                 // Cumulated Loss:                This parameter is optional and can be added only when RI is indicating an accumulation register reading. The value
                                        //                                reported here represents cumulated loss withdrawned from measurement when computing loss compensation on RV.
                                        //                                CL must be reset at TX=B. CL is given in the same unit as RV which is specified in RU.

    EI?:        number,                 // Error Index:                   Legacy event/error index used by early OCMF data sets.

    EF?:        string,                 // Error Flags:                   Optional statement about which quantities are no longer usable for billing due to an error. Each character in this
                                        //                                string identifies a quantity. The following characters are defined: "E" – Energy, "t" – Time

    ST?:        string                  // Status:                        State of the meter at the time of reading. Noted as abbreviation according to:
                                        //
                                        //                                    Value   Identifier      Description
                                        //                                    ------- --------------- --------------------------------------------------------------------------------
                                        //                                    N       NOT_PRESENT     The meter is not present or has not been found
                                        //                                    G       OK              Meter is working correctly (Good)
                                        //                                    T       TIMEOUT         Timeout when trying to control the meter
                                        //                                    D       DISCONNECTED    Meter was disconnected from the signature component
                                        //                                    R       NOT_FOUND       Meter no longer found (has already been found at least once before) (Removed)
                                        //                                    M       MANIPULATED     Manipulation detected
                                        //                                    X       EXCHANGED       Meter exchanged (serial number no longer matches the last known one)
                                        //                                    I       INCOMPATIBLE    Meter version or its API not compatible with signature component
                                        //                                    O       OUT_OF_RANGE    Read value outside the value range
                                        //                                    S       SUBSTITUTE      A substitute value was formed
                                        //                                    E       OTHER_ERROR     Other, not further known error
                                        //                                    F       READ_ERROR      Meter register not read correctly; value of the readout is not valid

}

export interface IOCMFSignature {

    // {
    //   "SA": "ECDSA-secp256r1-SHA256",
    //   "SD": "304402201455BF1082C9EB8B1272D7FA838EB44286B03AC96E8BAFC5E79E30C5B3E1B872022006286CA81AEE0FAFCB1D6A137FFB2C0DD014727E2AEC149F30CD5A7E87619139"
    // }

    SA?:        OCMFSignatureAlgorithm, // Signature Algorithm:           Optionally selects the algorithm used to create the signature. This includes the signature algorithm, its parameters, and the hash algorithm
                                        //                                that will be applied to the data to be signed. If it is omitted, the default value is effective.
                                        //                                ECDSA-secp256r1-SHA256 is the default since OCMF Version 0.4.
                                        //
                                        // Identifier                         Signature Algorithm   Curve Name and Synonyms                                       Key Length   Hash Algorithm   Block Length
                                        // ---------------------------------- --------------------- ------------------------------------------------------------- ------------ ---------------- --------------
                                        // ECDSA-secp192k1-SHA256             ECDSA                 secp192k1                                                     192 bit      SHA-256          48
                                        // ECDSA-secp256k1-SHA256             ECDSA                 secp256k1                                                     256 bit      SHA-256          64
                                        // ECDSA-secp192r1-SHA256             ECDSA                 secp192r1                                                     192 bit      SHA-256          48
                                        // ECDSA-secp256r1-SHA256 (default)   ECDSA                 secp256r1, NIST P-256, ANSI X9.62 elliptic curve prime256v1   256 bit      SHA-256          64
                                        // ECDSA-brainpool256r1-SHA256        ECDSA                 brainpool256r1                                                256 bit      SHA-256          64
                                        // ECDSA-secp384r1-SHA256             ECDSA                 secp384r1, NIST P-384, ANSI X9.62 elliptic curve prime384v1   384 bit      SHA-256          96
                                        // ECDSA-brainpool384r1-SHA256        ECDSA                 brainpool384r1                                                384 bit      SHA-256          96
                                        // EdDSA-Ed25519                      EdDSA                 Ed25519                                                        256 bit      internal          64
                                        // EdDSA-Ed448                        EdDSA                 Ed448                                                          456 bit      internal         114
                                        // ML-DSA-44                          ML-DSA                FIPS 204 category 2                                           1312 bytes    internal        2420
                                        // ML-DSA-65                          ML-DSA                FIPS 204 category 3                                           1952 bytes    internal        3309
                                        // ML-DSA-87                          ML-DSA                FIPS 204 category 5                                           2592 bytes    internal        4627

                                        // Note: The hash algorithms for 384++ key lengths should be SHA-384 and SHA-512, not SHA-256 to match the security levels of the official crypto standards!

    SE?:        string,                 // Signature Encoding:            Optionally indicates how the signature data is encoded to be stored in the JSON string.
                                        //                                If it is omitted, the default value is effective.
                                        //                                The following values are possible:
                                        //                                    hex:                 The signature data is represented in the JSON string in hexadecimal encoding (default)
                                        //                                    base64:              The signature data is base64 encoded in the JSON string.

    SM?:        string,                 // Signature Mime Type:           Optionally indicates how the signature data is to be interpreted.
                                        //                                If it is omitted, the default value is effective.
                                        //                                The following values are possible:
                                        //                                    application/x-der:   DER encoded ASN.1 structure (default)
                                        //                                    application/octet-stream: Raw EdDSA or ML-DSA signature bytes (Chargy extension)

    SD:         string                  // Signature Data:                The actual signature data according to the format specification above.


    //#region Components in subsequent processing of data

    A?:         unknown,                    // Any JSON property starting with "A" is reserved for components in subsequent processing of data.
    B?:         unknown,                    // Any JSON property starting with "B" is reserved for components in subsequent processing of data.
    C?:         unknown,                    // Any JSON property starting with "C" is reserved for components in subsequent processing of data.
    D?:         unknown,                    // Any JSON property starting with "D" is reserved for components in subsequent processing of data.
    E?:         unknown,                    // Any JSON property starting with "E" is reserved for components in subsequent processing of data.
    F?:         unknown,                    // Any JSON property starting with "F" is reserved for components in subsequent processing of data.

    //#endregion

    //#region Manufacturer Specific Data

    U?:         unknown,                    // Any JSON property starting with "U" is reserved for manufacturer-specific data.
    V?:         unknown,                    // Any JSON property starting with "V" is reserved for manufacturer-specific data.
    W?:         unknown,                    // Any JSON property starting with "W" is reserved for manufacturer-specific data.
    X?:         unknown,                    // Any JSON property starting with "X" is reserved for manufacturer-specific data.
    Y?:         unknown,                    // Any JSON property starting with "Y" is reserved for manufacturer-specific data.
    Z?:         unknown,                    // Any JSON property starting with "Z" is reserved for manufacturer-specific data.

    //#endregion

}

export interface IOCMFPayload {

    // Source: https://github.com/SAFE-eV/OCMF-Open-Charge-Metering-Format/blob/master/OCMF-en.md

    // {
    //     "FV": "1.0",
    //     "GI": "SEAL AG",
    //     "GS": "1850006a",
    //     "GV": "1.34",
    //
    //     "PG": "T9289",
    //
    //     "MV": "Carlo Gavazzi",
    //     "MM": "EM340-DIN.AV2.3.X.S1.PF",
    //     "MS": "******240084S",
    //     "MF": "B4",
    //
    //     "IS": true,
    //     "IL": "TRUSTED",
    //     "IF": ["OCCP_AUTH"],
    //     "IT": "ISO14443",
    //     "ID": "56213C05",
    //
    //     "RD": [...]
    //
    // }

    //#region General Information

    FV?:        string,                 // Format Version:                Optional version of the data format in the representation.
                                        //                                The version specification is coded according to the version of this document, i.e. 0.4 corresponds to major 0 and minor 4.
                                        //                                The revision (third digit) is not transmitted, since this does not change anything in the format itself.
    GI?:        string,                 // Gateway Identification:        Optional identifier of the manufacturer for the system which has generated the present data (manufacturer, model, variant, etc.).
    VI?:        string,                 // Vendor Identification:         Legacy OCMF 0.1 name for the manufacturer/system identification. Newer OCMF versions use GI.
    GS?:        string,                 // Gateway Serial:                Optional serial number of the above mentioned system. This field is __conditionally mandatory__!
    GV?:        string,                 // Gateway Version:               Optional version designation of the manufacturer for the software of the above mentioned system.
    VV?:        string,                 // Vendor Version:                Legacy OCMF 0.1 name for the software version. Newer OCMF versions use GV.

    //#endregion

    //#region Pagination

    PG:         string,                 // Pagination:                    Pagination of the entire data set, i.e. the data that is combined in one signature. Format: <indicator><number>
                                        //                                The string is composed of an identifying letter for the context and a number without leading zeros.
                                        //                                There is a separate independent pagination counter for each context.
                                        //                                The following indicators are defined:
                                        //                                    T: Transaction       Readings in transaction reference    (mandatory)
                                        //                                    F: Fiscal            Readings independent of transactions (optional)
                                        //                                The respective pagination counter is incremented after each use for a record.

    //#endregion

    //#region Meter Identification

    MV?:        string,                 // Meter Vendor:                  Optional manufacturer identification of the meter, name of the manufacturer.
    MM?:        string,                 // Meter Model:                   Optional model identification of the meter.
    MS?:        string,                 // Meter Serial:                  Serial number of the meter.
                                        //                                The field table marks MS as mandatory, but the OCMF relation-of-serial-numbers section makes the
                                        //                                gateway and meter serial numbers conditionally mandatory depending on the hardware design.
                                        //                                KEBA KCP30 OCMF 1.0 data can contain GS without MS. Keep GS/MS semantically separate and use
                                        //                                GS only as the CTR meter identifier fallback when MS is absent.
    MF?:        string,                 // Meter Firmware:                Optional firmware version of the meter.

    //#endregion

    //#region User Assignment

    IS:         boolean|string,         // Identification Status:         General status for user assignment:
                                        //                                    true:                User successfully assigned
                                        //                                    false:               User not assigned
                                        //                                OCMF 0.1 SAFE samples use status strings such as "VERIFIED". Keep this accepted for
                                        //                                legacy verification while preserving boolean OCMF 1.x values.

    IL?:        string,                 // Identification Level:          Optional encoded overall status of the user assignment, represented by an identifier:
                                        //
                                        //                                  Group                        Status/Error    Description
                                        //                                ------------------------------ --------------- ----------------------------------------------------------------------------------------
                                        //                                  not available                -               The field is not specified.
                                        //                                  status without assignment    NONE            There is no user assignment. The other data for user assignment have no significance.
                                        //                                  status with assignment       HEARSAY         The assignment is unsecured; e.g. by reading an RFID UID.
                                        //                                                               TRUSTED         The mapping can be trusted to some extent, but there is no absolute reliability.
                                        //                                                                               Example: Authorization by backend.
                                        //                                                               VERIFIED        The assignment has been verified by the signature component and special measures.
                                        //                                                               CERTIFIED       The assignment was verified by the signature component using a cryptographic signature
                                        //                                                                               that certifies the assignment.
                                        //                                                               SECURE          The mapping was established by a secure feature
                                        //                                                                               (e.g. secure RFID card, ISO 15118 with plug and charge, etc.).
                                        //                                  Error                        MISMATCH        Error; UIDs do not match.
                                        //                                                               INVALID         Error; certificate not correct (check negative).
                                        //                                                               OUTDATED        Error; referenced trust certificate expired.
                                        //                                                               UNKNOWN         Certificate could not be successfully verified (no matching trust certificate found).

    IF?:        string[],               // Identification Flags:          An optional enumeration of detailed statements about the user assignment, represented by one or more identifiers.
                                        //                                The identifiers are always noted as string elements in an array.
                                        //                                Also one or no element must be noted as an array.
                                        //
                                        //                                Note: Some vendors send a null value in the case of an empty array, others do not sent the field at all.
                                        //
                                        //                                    RFID_NONE        No assignment via RFID
                                        //                                    RFID_PLAIN       Assignment via external RFID card reader
                                        //                                    RFID_RELATED     Assignment via protected RFID card reader
                                        //                                    RFID_PSK         A previously known shared key (pre-shared key) was used, e.g. with a secured RFID card.
                                        //
                                        //                                    OCPP_NONE        No user assignment by OCPP
                                        //                                    OCPP_RS          Assignment by OCPP RemoteStart method
                                        //                                    OCPP_AUTH        Assignment by OCPP Authorize method
                                        //                                    OCPP_RS_TLS      Assignment by OCPP RemoteStart method, obtained via a secured TLS connection.
                                        //                                    OCPP_AUTH_TLS    Assignment by OCPP Authorize method, obtained via a secured TLS connection.
                                        //                                    OCPP_CACHE       Assignment by authorization cache of OCPP
                                        //                                    OCPP_WHITELIST   Assignment by whitelist from OCPP
                                        //                                    OCPP_CERTIFIED   A certificate of the backend was used which certifies the user mapping.
                                        //
                                        //                                    ISO15118_NONE    no user assignment by ISO 15118
                                        //                                    ISO15118_PNC     Plug & Charge was used
                                        //
                                        //                                    PLMN_NONE        no user assignment
                                        //                                    PLMN_RING        call
                                        //                                    PLMN_SMS         short message

    IT?:        string,                 // Identification Type:           Describes the possible types of user mappings, which can be used in the Type field as unsigned integer in the Type field.
                                        //                                The OCMF table lists IT as 1..1 for transaction-related user assignment. Some OCMF 1.0
                                        //                                implementations, including KEBA KCP30 samples, omit IT when IS is false and ID is empty.
                                        //                                We accept this as a compatibility case and map it to an explicit unknown contract type in the CTR.
                                        //                                These mappings are based on the specifications from OCPP. OCPP currently (version 1.5) only provides 20 characters for the
                                        //                                identification feature. In accordance with the maximum length of an IBAN (34 characters) allocations of up to 40 bytes
                                        //                                have been provided for the data area.
                                        //
                                        //                                    Token    Identifier      Description
                                        //                                    -------  --------------- -------------------------------------------------------
                                        //                                     0       NONE            No assignment available
                                        //                                     1       DENIED          Assignment currently not available (due to two-factor a
                                        //                                     2       UNDEFINED       Type not specified
                                        //                                    10       ISO14443        UID of an RFID card according to ISO 14443. Represented
                                        //                                    11       ISO15693        UID of an RFID card according to ISO 15693. Represented
                                        //                                    20       EMAID           Electro-Mobility-Account-ID according to ISO/IEC 15118 
                                        //                                    21       EVCCID          ID of an electric vehicle according to ISO/IEC 15118 (m
                                        //                                    30       EVCOID          EV Contract ID according to DIN 91286.
                                        //                                    40       ISO7812         Identification card format according to ISO/IEC 7812 (c
                                        //                                    50       CARD_TXN_NR     Card transaction number (CardTxNbr) for a payment with 
                                        //                                    60       CENTRAL         Centrally generated ID. No exact format defined, can be
                                        //                                    61       CENTRAL_1       Centrally generated ID, e.g. by start via SMS. No exact
                                        //                                    62       CENTRAL_2       Centrally generated ID, e.g. by operator start. No exac
                                        //                                    70       LOCAL           Locally generated ID. No exact format defined, might be
                                        //                                    71       LOCAL_1         Locally generated ID, e.g. ID generated internally by t
                                        //                                    72       LOCAL_2         Locally generated ID, for other cases. No exact format 
                                        //                                    80       PHONE_NUMBER    International phone number with leading "+".
                                        //                                    90       KEY_CODE        User-related private key code. No exact format defined.

    ID?:        string,                 // Identification Data:           The actual identification data according to the <Identification Type>, e.g. a hex-coded UID according to ISO 14443.

    TT?:        string,                 // Tariff Text:                   An optional textual description used to identify a unique tariff.
                                        //                                This field is intended for the tariff designation in "Direct Payment" use case.
                                        //
                                        //                                A tariff can change during a session - OCMF has a reading reason for it,
                                        //                                TX "T" - which one tariff designation cannot express. Chargy therefore also
                                        //                                reads the extended form: the tariffs that have been in effect so far,
                                        //                                separated by a vertical bar and in the order they took effect. See
                                        //                                parseOCMFBonnTariffTexts() and documentation/OCMF/README.md.
                                        //                                A field naming a single tariff is the special case of a list of one.

    //#endregion

    //#region EVSE Metrologic parameters

    CF?:        string,                 // Controller Firmware:           Firmware version of the charge controller on the EVSE.
                                        //                                This optional value is, e.g., required by (some) notified bodies to ensure traceability of any OCMF data set to the
                                        //                                documentation of the corresponding Schalt-Mess-Koordination ("switch-measure-coordination").

    LC?:        IOCMFLossCompensation,  // Loss Compensation:             Optional characteristics of EVSE's charging cable used for identifying and processing cable loss compensation algorithm.
                                        //                                The cable loss data consists in an object under the key "LC". It shall contain Cable Resistance value and may contain optional traceability
                                        //                                parameters, as explained in following table.
                                        //
                                        //                                    Key  Type            Cardinality     Description
                                        //                                    --   --------------  --------------  ---------------------------------------------------------------------------------------------------------------------------------
                                        //                                    LN   String (0..20)  0..1            Optional Loss compensation Naming
                                        //                                                                             A meter can use this value for adding a traceability text for justifying cable loss characteristics.
                                        //                                    LI   Number          0..1            Optional Loss compensation Identification
                                        //                                                                             A meter can use this value for adding a traceability ID number for justifying cable loss characteristics
                                        //                                                                             from a lookup table specified in meter's documentation.
                                        //                                    LR   Number          1..1            Loss compensation cable Resistance
                                        //                                                                             A meter shall use this value for specifying the cable resistance value used in cable Loss compensation computation.
                                        //                                    LU   Number          1..1            Loss compensation cable resistance Unit
                                        //                                                                             A meter shall use this field for specifying the unit of cable resistance value given by LR field used in cable loss
                                        //                                                                             compensation computation. The unit of this value can be traced in OCMF format in addition to meter's documentation.
                                        //                                                                             Allowed values are milliohm or microohm:
                                        //                                                                             - The LU value for milliohm shall be "mOhm".
                                        //                                                                             - The LU value for microohm shall be "µOhm".

    //#endregion

    //#region Assignment of the Charge Point

    CT?:        string,                 // Charge Point Type:             Optional type of the specification for the identification of the charge point:
                                        //
                                        //                                    Identifier   Description
                                        //                                    ------------ ----------------------------------------------------------------------------------------------------------
                                        //                                    EVSEID       EVSE ID
                                        //                                    CBIDC        Charge box ID and connector ID according to OCPP, a space is used as field separator, e.g. „STEVE_01 1“.

    CI?:        string,                 // Charge Point Identification:   Optional identification information for the charge point.

    //#endregion

    //#region Readings

    RD:         Array<IOCMFReading>,

    //#endregion


    //#region Manufacturer Specific Data

    U?:         unknown,                    // Any JSON property starting with "U" is reserved for manufacturer-specific data.
    V?:         unknown,                    // Any JSON property starting with "V" is reserved for manufacturer-specific data.
    W?:         unknown,                    // Any JSON property starting with "W" is reserved for manufacturer-specific data.
    X?:         unknown,                    // Any JSON property starting with "X" is reserved for manufacturer-specific data.
    Y?:         unknown,                    // Any JSON property starting with "Y" is reserved for manufacturer-specific data.
    Z?:         unknown,                    // Any JSON property starting with "Z" is reserved for manufacturer-specific data.

    //#endregion

}

export interface IOCMFJSONDocument {

    "@context":          string|string[],

    raw?:                string | undefined,        // The raw OCMF document is used for visualization only.
    rawPayload?:         string | undefined,        // The raw OCMF payload can be used for calculating the signature, as OCMF does
                                        // not define a canonical format for calculating the signature which prevents a
                                        // meaningful interoperability of the signature verification process!
                                        // When the payload JSON was canonicalized, the rawPayload field is not needed.
    hashAlgorithm:       string,
    hashValue:           string,

    payload:             IOCMFPayload,
    signature:           IOCMFSignature,
    signatureRS?:        chargyInterfaces.ISignatureRS | undefined,
    signatureBytes?:     Uint8Array | undefined,
    publicKey?:          string|publicKeyInfoType.IPublicKeyXY | undefined,
    publicKeyEncoding?:  string | undefined,

    validationStatus?:   chargyInterfaces.VerificationResult | undefined,

    // Diagnostic detail captured when a verification step fails, so that the
    // reason is not lost when the status is mapped onto a generic VerificationResult.
    validationErrors?:   chargyInterfaces.IError[] | undefined

}

//#endregion

//#region OCMF Charge Transparency Record Extensions

export interface IOCMFMeasurementValue extends chargeTransparencyRecord.IMeasurementValue
{
    measurement?:               IOCMFMeasurement | undefined;
    timeSync:                   string;
    transaction?:               string | undefined;
    transactionType:            OCMFTransactionTypes;
    pagination:                 number;
    errorIndex?:                number | undefined;
    errorFlags?:                string | undefined;
    cumulatedLoss?:             Decimal | undefined;
    status:                     string;
    ocmfDocument?:              IOCMFJSONDocument | undefined;
}

export interface IOCMFMeasurement extends chargeTransparencyRecord.IMeasurement
{
    currentType?:               string | undefined;
    values:                     Array<IOCMFMeasurementValue>;
}

export interface IOCMFAuthorization extends chargyInterfaces.IAuthorization
{
    identificationStatus?:      boolean|string | undefined;
    identificationLevel?:       string | undefined;
    identificationFlags?:       Array<string> | undefined;
}

export interface IOCMFChargingSession extends chargeTransparencyRecord.IChargingSession
{
    internalSessionId?:         string | undefined;
    authorizationStart:         IOCMFAuthorization;
    meter?:                     chargyInterfaces.IEnergyMeter | undefined;
    measurements:               Array<IOCMFMeasurement>;
}

export interface IOCMFCTRExtensions {
    formatVersion?:                 string                    | undefined,
    gatewayInformation?:            string                    | undefined,
    gatewaySerial?:                 string                    | undefined,
    gatewayVersion?:                string                    | undefined,
    meterVendor?:                   string                    | undefined,
    meterModel?:                    string                    | undefined,
    meterSerial?:                   string                    | undefined,
    meterFirmware?:                 string                    | undefined,
    tariffText?:                    string                    | undefined,
    tariffTextInterpretation?:      IOCMFBonnTariff           | undefined,
    controllerFirmwareVersion?:     string                    | undefined,
    lossCompensation?:              IOCMFLossCompensation     | undefined,
    chargePointIdentificationType?: string                    | undefined,
    chargePointIdentification?:     string                    | undefined
}

export interface IOCMFChargeTransparencyRecord extends chargeTransparencyRecord.IChargeTransparencyRecord
{
    ocmf?:                      IOCMFCTRExtensions | undefined;
    chargingSessions?:          Array<IOCMFChargingSession> | undefined;
}

//#endregion

// A charging session can be signed by more than one key: some meters sign
// their start and end values with a different key than the intermediate ones,
// and an operator may hold several keys at once while rotating them.
export type OCMFPublicKeys = string | publicKeyInfoType.IPublicKeyXY |
                             Array<string | publicKeyInfoType.IPublicKeyXY>;

export class OCMF {

    private readonly chargy: Chargy;

    constructor(chargy: Chargy) {
        this.chargy  = chargy;
    }

    //#region (private) tryToParseOCMFv1_0(OCMFDataList, ContainerInfos?)

    private tryToParseOCMFv1_0(OCMFJSONDocuments:  IOCMFJSONDocument[],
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
                        message:   this.chargy.GetMultilanguageText("The given OCMF data does not have a valid transaction type!"),
                        certainty: 0
                    }

                    if (!chargyLib.isMandatoryNumber(pagination)) return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText("The given OCMF data does not have a valid pagination counter!"),
                        certainty: 0
                    }

                    //#endregion

                    if (firstOCMDJSONDocument.payload.RD.length == 0) return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText("Each OCMF data set must have at least one meter reading!"),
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
                            message:   this.chargy.GetMultilanguageText("The given OCMF data does not have a valid transaction type!"),
                            certainty: 0
                        }

                        if (!chargyLib.isMandatoryNumber(documentPagination)) return {
                            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                            message:   this.chargy.GetMultilanguageText("The given OCMF data does not have a valid pagination counter!"),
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
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time format!"),
                                    certainty: 0
                                }

                                const timeRegEx           = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2},\d{3}[+-]\d{4}$/;
                                const timeStamp           = timeSplit[0];

                                if (!chargyLib.isMandatoryString (timeStamp) || !timeRegEx.test(timeStamp)) return {
                                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
                                    certainty: 0
                                }

                                const timeStampISO8601    = this.convertToISO8601(timeStamp);
                                const timeSyncText        = timeSplit[1];
                                let   timeSync            = TimeStatusTypes.unknown;

                                if (!chargyLib.isMandatoryString (timeSyncText) || !["U", "I", "S", "R"].includes(timeSyncText)) return {
                                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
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
                                            message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid time sync format!"),
                                            certainty: 0
                                        }

                                }

                                if (transaction != null && transaction.length > 0 && !["B", "C", "X", "E", "L", "R", "A", "P", "S", "T"].includes(transaction)) return {
                                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid transaction type!"),
                                    certainty: 0
                                }

                                if (!["kWh", "Wh", "mOhm", "uOhm"].includes(readingUnit)) return {
                                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid current type!"),
                                    certainty: 0
                                }

                                if (readingCurrentType != null && readingCurrentType.length > 0 && !["AC", "DC"].includes(readingCurrentType)) return {
                                    status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                    message:   this.chargy.GetMultilanguageText("The given OCMF meter value does not have a valid current type!"),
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
                message:   this.chargy.GetMultilanguageText("Invalid OCMF data: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty: 0
            }
        }

        return {
            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            certainty:  0
        }

    }

    //#endregion

    //#region (private) combineOCMFRecords(Records)

    /**
     * One record for all charging sessions of a file. A statement about the whole
     * record is kept only when it holds for each session: the contract and the
     * OCMF fields of one session must not appear to describe another one.
     */
    private combineOCMFRecords(Records: readonly IOCMFChargeTransparencyRecord[]): IOCMFChargeTransparencyRecord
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
    private hasUnreadOCMFData(OCMFDocuments:  readonly string[],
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

    //#endregion

    //#region (private) mergeChargeTransparencyRecords(CTRs)

    // private mergeChargeTransparencyRecords(CTRs: Array<IOCMFChargeTransparencyRecord>): IOCMFChargeTransparencyRecord
    // {

    //     const mergedCTR:IOCMFChargeTransparencyRecord = {
    //         "@id":       "",
    //         "@context":  "",
    //         certainty:    1
    //     };

    //     for (const ctr of CTRs)
    //     {

    //         if (mergedCTR["@id"] === "")
    //             mergedCTR["@id"] = ctr["@id"];

    //         if (mergedCTR["@context"] === "")
    //             mergedCTR["@context"] = ctr["@context"];

    //         if (!mergedCTR.begin || (mergedCTR.begin && ctr.begin && mergedCTR.begin > ctr.begin))
    //             mergedCTR.begin = ctr.begin;

    //         if (!mergedCTR.end || (mergedCTR.end && ctr.end && mergedCTR.end < ctr.end))
    //             mergedCTR.end = ctr.end;

    //         if (!mergedCTR.description)
    //             mergedCTR.description = ctr.description;

    //         //ToDo: Is this a really good idea? Or should we fail, whenever this information is different?
    //         if (!mergedCTR.contract)
    //             mergedCTR.contract = ctr.contract;


    //         if (!mergedCTR.chargingStationOperators)
    //             mergedCTR.chargingStationOperators = ctr.chargingStationOperators;
    //         else if (ctr.chargingStationOperators)
    //             for (const chargingStationOperator of ctr.chargingStationOperators)
    //                 mergedCTR.chargingStationOperators.push(chargingStationOperator);

    //         if (!mergedCTR.chargingPools)
    //             mergedCTR.chargingPools = ctr.chargingPools;
    //         else if (ctr.chargingPools)
    //             for (const chargingPool of ctr.chargingPools)
    //                 mergedCTR.chargingPools.push(chargingPool);

    //         if (!mergedCTR.chargingStations)
    //             mergedCTR.chargingStations = ctr.chargingStations;
    //         else if (ctr.chargingStations)
    //             for (const chargingStation of ctr.chargingStations)
    //                 mergedCTR.chargingStations.push(chargingStation);

    //         // publicKeys

    //         if (!mergedCTR.chargingSessions)
    //             mergedCTR.chargingSessions = ctr.chargingSessions;
    //         else if (ctr.chargingSessions)
    //             for (const chargingSession of ctr.chargingSessions)
    //                 mergedCTR.chargingSessions.push(chargingSession);

    //         if (!mergedCTR.eMobilityProviders)
    //             mergedCTR.eMobilityProviders = ctr.eMobilityProviders;
    //         else if (ctr.eMobilityProviders)
    //             for (const eMobilityProvider of ctr.eMobilityProviders)
    //                 mergedCTR.eMobilityProviders.push(eMobilityProvider);

    //         if (!mergedCTR.mediationServices)
    //             mergedCTR.mediationServices = ctr.mediationServices;
    //         else if (ctr.mediationServices)
    //             for (const mediationService of ctr.mediationServices)
    //                 mergedCTR.mediationServices.push(mediationService);

    //     }

    //     return mergedCTR;

    // }

    // //#endregion

    // Records why a verification step failed as structured data: a stable reason
    // key (localized via i18n.json and machine-switchable by the GUI) plus an
    // optional, language-neutral technical detail. Presentation is left to the GUI.
    private AddValidationError(OCMFJSONDocument:  IOCMFJSONDocument,
                               reasonKey:         string,
                               detail?:           unknown): void
    {

        const details = detail instanceof Error
                            ? detail.message
                            : typeof detail === "string"
                                ? detail
                                : undefined;

        (OCMFJSONDocument.validationErrors ??= []).push(
            chargyInterfaces.CreateError(
                this.chargy.GetMultilanguageText(reasonKey),
                chargyInterfaces.ErrorLevel.high,
                reasonKey,
                details
            )
        );

    }

    //#region (private) validateOCMFSignatureWithAnyOf(OCMFJSONDocument, PublicKeys, PublicKeyEncoding?)

    // Tries the document against every candidate key and keeps the first
    // signature that verifies. Without this a session whose start and end
    // values are signed by a different key than its intermediate values could
    // never validate as a whole.
    private async validateOCMFSignatureWithAnyOf(OCMFJSONDocument:    IOCMFJSONDocument,
                                                 PublicKeys:          OCMFPublicKeys,
                                                 PublicKeyEncoding?:  string)

        : Promise<chargyInterfaces.VerificationResult>

    {

        const candidates  = Array.isArray(PublicKeys) ? PublicKeys : [ PublicKeys ];

        let   lastResult  = chargyInterfaces.VerificationResult.Unvalidated;

        for (const publicKey of candidates)
        {

            // A failed attempt must not leave its verdict behind for the next one.
            OCMFJSONDocument.validationStatus  = chargyInterfaces.VerificationResult.Unvalidated;
            OCMFJSONDocument.validationErrors  = undefined;
            OCMFJSONDocument.publicKey         = undefined;

            lastResult = await this.validateOCMFSignature(OCMFJSONDocument, publicKey, PublicKeyEncoding);

            if (lastResult === chargyInterfaces.VerificationResult.ValidSignature)
                return lastResult;

        }

        return lastResult;

    }

    //#endregion

    //#region (private) validateOCMFSignature(OCMFJSONDocument, PublicKey, PublicKeyEncoding?)

    private async validateOCMFSignature(OCMFJSONDocument:    IOCMFJSONDocument,
                                        PublicKey:           string | publicKeyInfoType.IPublicKeyXY,
                                        PublicKeyEncoding?:  string)

        : Promise<chargyInterfaces.VerificationResult>

    {

        // Note: We could also get the ECC curve from the DER-encoded public key!

        try
        {

            //#region Setup crypto

            let curve:                   CompatibleCurve     | null = null;
            let expectedCurveOID:        string              | null = null;
            let expectedCoordinateBytes: number              | null = null;
            let publicKey:               CompatiblePublicKey | null = null;
            let signatureSuite: Pick<SignatureSuite, "verify" | "isValidPublicKey"> | null = null;

            try
            {

                switch (OCMFJSONDocument.signature.SA)
                {

                    // Outdated, but in use by stations in the field. The session
                    // verification adds a warning.
                    case "ECDSA-secp192k1-SHA256":
                        curve                   = createCompatibleCurve('secp192k1');
                        expectedCurveOID        = "1.3.132.0.31";
                        expectedCoordinateBytes = 24;
                        break;

                    case "ECDSA-secp192r1-SHA256":
                        curve                   = createCompatibleCurve('secp192r1');
                        expectedCurveOID        = "1.2.840.10045.3.1.1";
                        expectedCoordinateBytes = 24;
                        break;

                    case "ECDSA-brainpool256r1-SHA256":
                    case "ECDSA-brainpool384r1-SHA256":
                    case "ECDSA-brainpool384r1-SHA384":
                        throw new Error(`Unsupported ECC curve '${OCMFJSONDocument.signature.SA}'!`);

                    case "ECDSA-secp256k1-SHA256":
                        curve                   = createCompatibleCurve('secp256k1');
                        expectedCurveOID        = "1.3.132.0.10";
                        expectedCoordinateBytes = 32;
                        break;

                    // Note: Cryptographical wrong hash algorithm!
                    case "ECDSA-secp384r1-SHA256":
                        curve                   = createCompatibleCurve('p384');
                        expectedCurveOID        = "1.3.132.0.34";
                        expectedCoordinateBytes = 48;
                        break;

                    // Not an OCMF standard!
                    case "ECDSA-secp384r1-SHA384":
                        curve                   = createCompatibleCurve('p384');
                        expectedCurveOID        = "1.3.132.0.34";
                        expectedCoordinateBytes = 48;
                        break;

                    // Not an OCMF standard!
                    case "ECDSA-secp521r1-SHA512":
                        curve                   = createCompatibleCurve('p521');
                        expectedCurveOID        = "1.3.132.0.35";
                        expectedCoordinateBytes = 66;
                        break;

                    case "EdDSA-Ed25519":
                    case "EdDSA-Ed448":
                    case "ML-DSA-44":
                    case "ML-DSA-65":
                    case "ML-DSA-87":
                    {
                        const nobleAlgorithm = nobleAlgorithmForOCMF(OCMFJSONDocument.signature.SA);
                        if (nobleAlgorithm === null)
                            throw new Error(`Unsupported signature algorithm '${OCMFJSONDocument.signature.SA}'.`);
                        signatureSuite = getSignatureSuite(nobleAlgorithm);
                        break;
                    }

                    // ECDSA-secp256r1-SHA256
                    case "ECDSA-secp256r1-SHA256":
                    case undefined:
                        curve                   = createCompatibleCurve('p256');
                        expectedCurveOID        = "1.2.840.10045.3.1.7";
                        expectedCoordinateBytes = 32;
                        break;

                    default:
                        if (isOCMFComposite(OCMFJSONDocument.signature.SA)) {
                            signatureSuite = compositeVerifier(OCMFJSONDocument.signature.SA);
                            break;
                        }
                        throw new Error(`Unsupported signature algorithm '${String(OCMFJSONDocument.signature.SA)}'.`);

                }

            }
            catch (exception)
            {
                this.AddValidationError(OCMFJSONDocument, "Verification_UnknownSignatureFormat", exception);
                OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.UnknownSignatureFormat;
                return OCMFJSONDocument.validationStatus;
            }

            //#endregion

            if (signatureSuite !== null)
            {
                try
                {
                    if (typeof PublicKey !== "string")
                        throw new TypeError("EdDSA and ML-DSA public keys must use a raw string encoding.");

                    const encodedKey = decodeRawOCMFBytes(PublicKey, PublicKeyEncoding);
                    if (isOCMFComposite(OCMFJSONDocument.signature.SA) &&
                        (PublicKeyEncoding?.toLowerCase() === "base64" || (PublicKeyEncoding == null && !/^[0-9a-f]+$/iu.test(PublicKey))) &&
                        Buffer.from(encodedKey).toString("base64") !== PublicKey)
                        throw new TypeError("Non-canonical composite public key encoding");
                    const publicKeyBytes = rawOCMFKey(OCMFJSONDocument.signature.SA ?? "", encodedKey);
                    const signatureBytes = OCMFJSONDocument.signatureBytes;
                    const rawPayload     = OCMFJSONDocument.rawPayload;

                    if (!signatureSuite.isValidPublicKey(publicKeyBytes))
                        throw new TypeError("Public key is invalid for the selected signature algorithm.");
                    if (signatureBytes == null)
                        throw new TypeError("Missing raw signature bytes.");
                    if (rawPayload == null)
                        throw new TypeError("Missing raw OCMF payload.");

                    const signatureValid: boolean = signatureSuite.verify(
                        new TextEncoder().encode(rawPayload),
                        signatureBytes,
                        publicKeyBytes
                    );

                    if (!signatureValid)
                        this.AddValidationError(OCMFJSONDocument, "Verification_SignatureMismatch");

                    OCMFJSONDocument.publicKey = PublicKey;
                    OCMFJSONDocument.validationStatus = signatureValid
                                                            ? chargyInterfaces.VerificationResult.ValidSignature
                                                            : chargyInterfaces.VerificationResult.InvalidSignature;
                    return OCMFJSONDocument.validationStatus;
                }
                catch (exception)
                {
                    this.AddValidationError(OCMFJSONDocument, "Verification_SignatureMalformed", exception);
                    OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
                    return OCMFJSONDocument.validationStatus;
                }
            }

            //#region Parse the public key

            try
            {

                // Unsupported ECC curves are detected here, so that the
                // 'catch' below returns an 'InvalidPublicKey' result!
                if (curve === null)
                    throw new Error(`Unsupported ECC curve '${OCMFJSONDocument.signature.SA ?? ""}'!`);

                //#region Public Key from string

                OCMFJSONDocument.publicKey ??= PublicKey;

                let publicKeyBytes:Buffer|null = null;

                if (typeof OCMFJSONDocument.publicKey === 'string')
                {

                    //#region Try to determine the public key encoding format

                    if (PublicKeyEncoding != null &&
                        PublicKeyEncoding.length > 0)
                    {
                        switch (PublicKeyEncoding.toLowerCase())
                        {

                            case 'hex':
                                publicKeyBytes = Buffer.from(OCMFJSONDocument.publicKey, 'hex');
                                break;

                            case "base32":
                                publicKeyBytes = Buffer.from(base32Decode(OCMFJSONDocument.publicKey, 'RFC4648'));
                                break;

                            case 'base64':
                                publicKeyBytes = Buffer.from(OCMFJSONDocument.publicKey, 'base64');
                                break;

                        }
                    }

                    // Try to guess the encoding format
                    if (publicKeyBytes == null)
                    {

                        const hexRegex     = /^[0-9A-Fa-f]+$/;
                        const base32Regex  = /^(?:[A-Z2-7]{8})*(?:[A-Z2-7]{2}={6}|[A-Z2-7]{4}={4}|[A-Z2-7]{5}={3}|[A-Z2-7]{7}=)?$/;
                        const base64Regex  = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

                        if (hexRegex.test(OCMFJSONDocument.publicKey))
                        {
                            PublicKeyEncoding  = 'hex';
                            publicKeyBytes     = Buffer.from(OCMFJSONDocument.publicKey, 'hex');
                        }

                        else if (base32Regex.test(OCMFJSONDocument.publicKey))
                        {
                            PublicKeyEncoding  = 'base32';
                            publicKeyBytes     = Buffer.from(base32Decode(OCMFJSONDocument.publicKey, 'RFC4648'));
                        }

                        else if (base64Regex.test(OCMFJSONDocument.publicKey))
                        {
                            PublicKeyEncoding  = 'base64';
                            publicKeyBytes     = Buffer.from(OCMFJSONDocument.publicKey, 'base64');
                        }

                    }

                    // Or fail...
                    if (publicKeyBytes == null)
                    {
                        OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.UnknownPublicKeyFormat;
                        return OCMFJSONDocument.validationStatus;
                    }

                    //#endregion

                    //#region Parse the DER-encoded public key

                    const publicKeySPKI = decodeDERSubjectPublicKeyInfo(publicKeyBytes);
                    const algorithmOID  = publicKeySPKI.algorithmOID;
                    const curveOID      = publicKeySPKI.parameterOID ?? "";

                    if (algorithmOID !== "1.2.840.10045.2.1")
                        throw new Error(`Unexpected SPKI algorithm OID '${algorithmOID}' (expected id-ecPublicKey 1.2.840.10045.2.1).`);

                    if (expectedCurveOID !== null && curveOID !== expectedCurveOID)
                        throw new Error(`SPKI curve OID '${curveOID}' does not match signature algorithm curve OID '${expectedCurveOID}'.`);

                    const rawPoint = publicKeySPKI.publicKey;
                    if (rawPoint.length < 3 || rawPoint[0] !== 0x04)
                        throw new Error("Expected an uncompressed EC public key point (leading 0x04 byte).");

                    const coordinates = rawPoint.subarray(1); // Remove the leading 0x04 byte
                    if (coordinates.length % 2 !== 0 ||
                        (expectedCoordinateBytes !== null && coordinates.length !== expectedCoordinateBytes * 2))
                    {
                        throw new Error(`Invalid EC public key coordinate length (${String(coordinates.length)} bytes).`);
                    }

                    const halfLength     = coordinates.length / 2;
                    const publicKeyXY    = {
                                               x: Buffer.from(coordinates.subarray(0, halfLength)).toString('hex'),
                                               y: Buffer.from(coordinates.subarray(   halfLength)).toString('hex')
                                           }
                                           // Will fail when the public key does not match the curve!
                    publicKey            = curve.keyFromPublic(publicKeyXY, 'hex');

                    //#endregion

                    OCMFJSONDocument.publicKey = {
                                                      algorithm:   OCMFJSONDocument.signature.SA != null &&
                                                                   OCMFJSONDocument.signature.SA.length > 0
                                                                       ? OCMFJSONDocument.signature.SA.substring(
                                                                             OCMFJSONDocument.signature.SA.indexOf('-') + 1,
                                                                             OCMFJSONDocument.signature.SA.lastIndexOf('-')
                                                                        )
                                                                      : 'secp256r1',
                                                     encoding:    PublicKeyEncoding ?? 'hex',
                                                     format:      'XY',
                                                     value:       OCMFJSONDocument.publicKey,
                                                     x:           publicKeyXY.x,
                                                     y:           publicKeyXY.y
                                                 };

                }

                //#endregion

                //#region Public Key from XY

                else if (publicKeyInfo.IsAPublicKeyXY(OCMFJSONDocument.publicKey))
                {
                    publicKey  = curve.keyFromPublic({
                                     x:   OCMFJSONDocument.publicKey.x,
                                     y:   OCMFJSONDocument.publicKey.y
                                 }, 'hex');

                    // The coordinates verify the signature, but the value is what is shown.
                    if (!isPublicKeyOf(OCMFJSONDocument.publicKey))
                        throw new Error("The public key value differs from its coordinates.");
                }

                //#endregion

                // Not every curve checks this while it reads the key.
                if (publicKey?.validate().result === false)
                    throw new Error("Public key is not a valid point on the selected curve.");

            }
            catch (exception)
            {
                this.AddValidationError(OCMFJSONDocument, "Verification_PublicKeyDecodingFailed", exception);
                OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidPublicKey;
                return OCMFJSONDocument.validationStatus;
            }

            //#endregion

            //#region Verify the signature

            try
            {

                // A missing public key is detected here, so that the
                // 'catch' below returns an 'InvalidSignature' result!
                if (publicKey === null)
                    throw new Error("Missing public key!");

                const signatureValid = publicKey.verify(OCMFJSONDocument.hashValue, OCMFJSONDocument.signatureRS);

                // Structurally valid, but the signature does not match the signed data.
                if (!signatureValid)
                    this.AddValidationError(OCMFJSONDocument, "Verification_SignatureMismatch");

                OCMFJSONDocument.validationStatus = signatureValid
                                                        ? chargyInterfaces.VerificationResult.ValidSignature
                                                        : chargyInterfaces.VerificationResult.InvalidSignature;

                return await Promise.resolve(OCMFJSONDocument.validationStatus);

            }
            catch (exception)
            {
                this.AddValidationError(OCMFJSONDocument, "Verification_SignatureMalformed", exception);
                OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
                return OCMFJSONDocument.validationStatus;
            }

            //#endregion

        }
        catch (exception)
        {
            this.AddValidationError(OCMFJSONDocument, "Verification_UnexpectedError", exception);
            OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
            return OCMFJSONDocument.validationStatus;
        }

    }

    //#endregion

    //#region (private) parseOCMFJSONDocuments(OCMFDocuments, PublicKey?, PublicKeyEncoding?)

    private async parseOCMFJSONDocuments(OCMFDocuments:       string[],
                                         PublicKey?:          OCMFPublicKeys,
                                         PublicKeyEncoding?:  string)

        : Promise<IOCMFJSONDocument[] |
                  string>

    {

        //#region Data

        const combinedOCMF            = OCMFDocuments.join('\n');

        let   ocmfStructure           =  0;
        let   ocmfRAWPayload:string   = "";

        // The casts are backed by the field-by-field validation
        // within tryToParseOCMFv1_0(...)!
        let   ocmfPayload             = {} as IOCMFPayload;
        let   ocmfSignature: IOCMFSignature;

        let   depth                   =  0;
        let   inString                =  false;
        let   escaped                 =  false;
        let   ocmfStartIndex          = -1;
        let   startIndex              = -1;
        //let   endIndex                = -1;
        const   ocmfJSONDocuments: Array<IOCMFJSONDocument> = [];

        //#endregion

        try
        {

            for (let i = 0; i < combinedOCMF.length; i++)
            {

                //#region OCMF header

                if (ocmfStructure   == 0 &&
                    i               >= 3 &&
                    combinedOCMF[i] === 'F' && combinedOCMF[i-1] === 'M' && combinedOCMF[i-2] === 'C' && combinedOCMF[i-3] === 'O')
                {
                    ocmfStructure    = 1;
                    ocmfStartIndex  = i-3;
                    continue;
                }

                //#endregion

                //#region |

                if (ocmfStructure == 1 || ocmfStructure == 3)
                {
                    if (combinedOCMF[i] === '|') {
                        ocmfStructure++;
                        inString = false;
                        escaped  = false;
                        continue;
                    }
                }

                //#endregion

                if (ocmfStructure == 2 || ocmfStructure == 4)
                {

                    const currentChar = combinedOCMF[i];

                    if (inString)
                    {
                        if (escaped)
                            escaped = false;
                        else if (currentChar === '\\')
                            escaped = true;
                        else if (currentChar === '"')
                            inString = false;

                        continue;
                    }

                    if (currentChar === '"')
                    {
                        inString = true;
                        continue;
                    }

                    //#region {

                    if (currentChar === '{')
                    {

                        depth++;

                        if (depth === 1)
                            startIndex = i;

                        continue;

                    }

                    //#endregion

                    if (currentChar === '}')
                    {

                        depth--;

                        if (depth === 0)
                        {

                            const endIndex = i;

                            //#region Copy OCMF

                            if (startIndex !== -1) {

                                //#region Copy payload

                                if (ocmfStructure == 2)
                                {
                                    try
                                    {
                                        ocmfRAWPayload  = combinedOCMF.substring(startIndex, endIndex + 1);
                                        ocmfPayload     = chargyLib.parseJSONWithoutDuplicateKeys(ocmfRAWPayload) as IOCMFPayload;
                                    }
                                    catch
                                    {
                                        return "The " + (ocmfJSONDocuments.length + 1).toString() + ". OCMF payload is not a valid JSON document!";
                                    }
                                }

                                //#endregion

                                //#region Copy signature

                                if (ocmfStructure == 4)
                                {

                                    //#region Copy signature

                                    try
                                    {
                                        ocmfSignature = chargyLib.parseJSONWithoutDuplicateKeys(combinedOCMF.substring(startIndex, endIndex + 1)) as IOCMFSignature;
                                    }
                                    catch
                                    {
                                        return "The " + (ocmfJSONDocuments.length + 1).toString() + ". OCMF signature is not a valid JSON document!";
                                    }

                                    //#endregion

                                    //#region Hash the payload

                                    let hashAlgorithm:     string                                     = "?";
                                    let hashValue:         string                                     = "?";
                                    let validationStatus:  chargyInterfaces.VerificationResult|null   = null;

                                    const plaintext = ocmfRAWPayload;

                                    try
                                    {

                                        switch (ocmfSignature.SA)
                                        {

                                            case "ECDSA-secp192k1-SHA256":
                                                hashAlgorithm  = "SHA256";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            case "ECDSA-secp192r1-SHA256":
                                                hashAlgorithm  = "SHA256, 256 Bits, hex";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            case "ECDSA-secp256k1-SHA256":
                                                hashAlgorithm  = "SHA256, 256 Bits, hex";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            case "ECDSA-brainpool256r1-SHA256":
                                                hashAlgorithm  = "SHA256, 256 Bits, hex";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            // Note: Cryptographical wrong hash algorithm!
                                            case "ECDSA-secp384r1-SHA256":
                                                hashAlgorithm  = "SHA256, 256 Bits, hex";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            // Note: Cryptographical wrong hash algorithm!
                                            case "ECDSA-brainpool384r1-SHA256":
                                                hashAlgorithm  = "SHA256, 256 Bits, hex";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            // Not an OCMF standard!
                                            case "ECDSA-secp384r1-SHA384":
                                                hashAlgorithm  = "SHA384, 384 Bits, hex";
                                                hashValue      = (await chargyLib.sha384(plaintext));
                                                break;

                                            // Not an OCMF standard!
                                            case "ECDSA-brainpool384r1-SHA384":
                                                hashAlgorithm  = "SHA384, 384 Bits, hex";
                                                hashValue      = (await chargyLib.sha384(plaintext));
                                                break;

                                            // Not an OCMF standard!
                                            case "ECDSA-secp521r1-SHA512":
                                                hashAlgorithm  = "SHA512, 512 Bits, hex";
                                                hashValue      = (await chargyLib.sha512(plaintext));
                                                break;

                                            case "EdDSA-Ed25519":
                                            case "EdDSA-Ed448":
                                            case "ML-DSA-44":
                                            case "ML-DSA-65":
                                            case "ML-DSA-87":
                                                hashAlgorithm  = "none; message signed directly";
                                                hashValue      = "";
                                                break;

                                            // ECDSA-secp256r1-SHA256
                                            case "ECDSA-secp256r1-SHA256":
                                            case undefined:
                                                hashAlgorithm  = "SHA256";
                                                hashValue      = (await chargyLib.sha256(plaintext));
                                                break;

                                            default:
                                                if (isOCMFComposite(ocmfSignature.SA)) {
                                                    hashAlgorithm = ocmfSignature.SA.endsWith("SHAKE256") ? "SHAKE256/64" : "SHA-512";
                                                    hashValue = chargyLib.buf2hex(compositePrehash(ocmfSignature.SA, new TextEncoder().encode(plaintext)));
                                                }
                                                else validationStatus = chargyInterfaces.VerificationResult.UnknownSignatureFormat;
                                                break;

                                        }

                                    }
                                    catch
                                    {
                                        validationStatus = chargyInterfaces.VerificationResult.UnknownSignatureFormat;
                                    }

                                    //#endregion

                                    const ocmfJSONDocument:IOCMFJSONDocument = {
                                        "@context":        "OCMF",
                                        raw:                combinedOCMF.substring(ocmfStartIndex, endIndex + 1),
                                        rawPayload:         ocmfRAWPayload,
                                        payload:            ocmfPayload,
                                        signature:          ocmfSignature,
                                        hashAlgorithm:      hashAlgorithm,
                                        hashValue:          hashValue,
                                        // With several candidates the key is only known once one of
                                        // them has verified, so it is left to the validation step.
                                        publicKey:          Array.isArray(PublicKey) ? undefined : PublicKey,
                                        publicKeyEncoding:  PublicKeyEncoding,
                                        validationStatus:   validationStatus ?? (PublicKey != null
                                                                                     ? chargyInterfaces.VerificationResult.Unvalidated
                                                                                     : chargyInterfaces.VerificationResult.PublicKeyNotFound)
                                    }

                                    //#region Parse the signature

                                    try
                                    {

                                        let bufferEncoding: BufferEncoding = 'hex';

                                        switch (ocmfJSONDocument.signature.SE?.toLowerCase() ?? "")
                                        {

                                            case "":
                                                break;

                                            case "hex":
                                                bufferEncoding = 'hex';
                                                break;

                                            case 'base64':
                                                bufferEncoding = 'base64';
                                                break;

                                            default:
                                                if (isOCMFComposite(ocmfJSONDocument.signature.SA))
                                                    throw new TypeError("Unsupported composite signature encoding");
                                                ocmfJSONDocument.validationStatus = chargyInterfaces.VerificationResult.UnknownSignatureFormat;

                                        }

                                        const encodedSignature = Buffer.from(ocmfJSONDocument.signature.SD, bufferEncoding);
                                        if (isOCMFComposite(ocmfJSONDocument.signature.SA)) {
                                            const wire = ocmfJSONDocument.signature.SD;
                                            if (encodedSignature.toString(bufferEncoding) !== (bufferEncoding === "hex" ? wire.toLowerCase() : wire))
                                                throw new Error("Non-canonical composite signature encoding");
                                        }
                                        if (nobleAlgorithmForOCMF(ocmfJSONDocument.signature.SA) !== null || isOCMFComposite(ocmfJSONDocument.signature.SA))
                                        {
                                            ocmfJSONDocument.signatureBytes = new Uint8Array(encodedSignature);
                                        }
                                        else
                                        {
                                            // Parse the DER-encoded ECDSA signature
                                            const signatureObj = decodeDERECDSASignature(encodedSignature);

                                            // Extract the r and s components of the signature
                                            ocmfJSONDocument.signatureRS =  {
                                                value:  ocmfJSONDocument.signature.SD,
                                                r:      signatureObj.rHex,
                                                s:      signatureObj.sHex
                                            };
                                        }

                                    }
                                    catch
                                    {
                                        ocmfJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
                                    }

                                    //#endregion

                                    if (PublicKey != null && ocmfJSONDocument.validationStatus === chargyInterfaces.VerificationResult.Unvalidated)
                                        await this.validateOCMFSignatureWithAnyOf(ocmfJSONDocument,
                                                                                  PublicKey,
                                                                                  PublicKeyEncoding);

                                    ocmfJSONDocuments.push(ocmfJSONDocument);

                                }

                                //#endregion

                            }

                            //#endregion

                            ocmfStructure++;

                            if (ocmfStructure == 5)
                                ocmfStructure = 0;

                            continue;

                        }

                    }

                }

            }

            return ocmfJSONDocuments.length > 0
                      ? ocmfJSONDocuments
                      : "No valid OCMF data found!";

        }
        catch (exception)
        {

            if (exception instanceof Error)
                return exception.message;

            if (typeof exception === 'string')
                return exception;

            return "Unknown error!";

        }

    }

    //#endregion

    //#region TryToParseOCMFDocument (OCMFDocument,  PublicKey?, PublicKeyEncoding?, ContainerInfos?)

    public async TryToParseOCMFDocument(OCMFDocument:        string,
                                        PublicKey?:          OCMFPublicKeys,
                                        PublicKeyEncoding?:  string,
                                        ContainerInfos?:     chargyInterfaces.IContainerInfos)

        : Promise<chargeTransparencyRecord.IChargeTransparencyRecord |
                  chargyInterfaces.        ISessionCryptoResult>

    {

        return this.TryToParseOCMFDocuments(
                   [ OCMFDocument ],
                   PublicKey,
                   PublicKeyEncoding,
                   ContainerInfos
               );

    }

    //#endregion

    //#region TryToParseOCMFDocuments(OCMFDocuments, PublicKey?, PublicKeyEncoding?, ContainerInfos?)

    public async TryToParseOCMFDocuments(OCMFDocuments:       string[],
                                         PublicKey?:          OCMFPublicKeys,
                                         PublicKeyEncoding?:  string,
                                         ContainerInfos?:     chargyInterfaces.IContainerInfos,
                                         exactEnvelope = false)

        : Promise<chargeTransparencyRecord.IChargeTransparencyRecord |
                  chargyInterfaces.        ISessionCryptoResult>

    {

        //#region Data

        if (OCMFDocuments.length == 0) return {
             status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
             message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") + "!"),
             certainty: 0
         }

        const ocmfJSONDocumentGroups  = new Map<string, Array<IOCMFJSONDocument>>();
        const ocmfCTRs                = new Array<IOCMFChargeTransparencyRecord|chargyInterfaces.ISessionCryptoResult>();

        //#endregion

        const ocmfJSONDocuments = await this.parseOCMFJSONDocuments(
                                            OCMFDocuments,
                                            PublicKey,
                                            PublicKeyEncoding
                                        );

        if (typeof ocmfJSONDocuments !== 'string')
        {

            //#region Group OCMF data

            for (const ocmfJSONDocument of ocmfJSONDocuments)
            {
                try
                {

                    // A delimiter can occur in an identifier. Keep field boundaries
                    // unambiguous. TT may change within one session (TX = T).
                    const p = ocmfJSONDocument.payload;
                    const groupingKey = JSON.stringify([
                        p.FV ?? "", p.GI ?? "", p.GS ?? "", p.GV ?? "",
                        p.MV ?? "", p.MM ?? "", p.MS ?? "", p.MF ?? "",
                        p.IS, p.IL ?? "", p.IT ?? "", p.ID ?? "",
                        p.CF ?? "", p.CT ?? "", p.CI ?? ""
                    ]);

                    if (!ocmfJSONDocumentGroups.has(groupingKey))
                        ocmfJSONDocumentGroups.set(groupingKey, new Array<IOCMFJSONDocument>());

                    ocmfJSONDocumentGroups.get(groupingKey)?.push(ocmfJSONDocument);

                }
                catch (exception)
                {
                    return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") + ": " + (exception instanceof Error ? exception.message : String(exception))),
                        certainty: 0
                    }
                }
            }

            //#endregion

            // A file can hold several charging sessions, also of the same user
            // at the same meter. Each becomes a session of its own.
            const order        = new Map(ocmfJSONDocuments.map((document, index) => [document, index]));
            const transactions = [...ocmfJSONDocumentGroups.values()].
                                     flatMap(group => splitOCMFTransactions(group)).
                                     flatMap(documents => documents[0] !== undefined
                                                              ? [{ documents, first: order.get(documents[0]) ?? 0 }]
                                                              : []).
                                     sort((a, b) => a.first - b.first).
                                     map(({ documents }) => documents);

            // In an OCPI envelope every entry must contribute one complete
            // document to the same session. Never silently return a prefix.
            if (exactEnvelope && (transactions.length !== 1 ||
                ocmfJSONDocuments.length !== OCMFDocuments.length ||
                ocmfJSONDocuments.some((document, i) => document.raw !== OCMFDocuments[i]?.trim())))
                return {
                    status: chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message: this.chargy.GetMultilanguageText("MissingOrInvalidSignedValues"),
                    certainty: 0
                };

            for (const ocmfJSONDocumentGroup of transactions)
            {

                if (PublicKey != null)
                    for (const ocmfJSONDocument of ocmfJSONDocumentGroup)
                        if (ocmfJSONDocument.validationStatus === chargyInterfaces.VerificationResult.Unvalidated)
                            await this.validateOCMFSignatureWithAnyOf(ocmfJSONDocument, PublicKey);

                // Switch over the Format Version of the first OCMF document within the group
                if (ocmfJSONDocumentGroup[0])
                {
                    switch (ocmfJSONDocumentGroup[0].payload.FV)
                    {

                        // FV has cardinality 0..1 in OCMF. All supported 1.x
                        // versions use the same parser, so an omitted version
                        // is parsed as generic OCMF without changing the
                        // signed payload or inventing a concrete version.
                        case undefined:
                        case "0.1":
                            // OCMF 0.1 SAFE reference data uses a few legacy field names/forms (VI/VV,
                            // string based IS values), but the compact signed document structure is close
                            // enough to the 1.x parser once those compatibility aliases are normalized.
                            // falls through
                        case "1.0":
                        case "1.1":
                        case "1.2":
                        case "1.3":
                        case "1.4":
                            ocmfCTRs.push(this.tryToParseOCMFv1_0(ocmfJSONDocumentGroup, ContainerInfos));
                            break;

                        default:
                            ocmfCTRs.push({
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   this.chargy.GetMultilanguageText("Unknown OCMF version!"),
                                certainty: 0
                            });
                            break;

                    }
                }

            }

            const records = ocmfCTRs.filter(result => IsAChargeTransparencyRecord(result));

            if (records[0] !== undefined)
            {

                const record = records.length > 1
                                   ? this.combineOCMFRecords(records)
                                   : records[0];

                if (records.length < ocmfCTRs.length ||
                    this.hasUnreadOCMFData(OCMFDocuments, ocmfJSONDocuments))
                    (record.errors ??= []).push(
                        chargyInterfaces.CreateError(
                            this.chargy.GetMultilanguageText("Verification_OCMFRecordsUnreadable"),
                            chargyInterfaces.ErrorLevel.high,
                            "OCMF_RECORDS_UNREADABLE"
                        )
                    );

                return record;

            }

            if (ocmfCTRs[0])
                return ocmfCTRs[0];

        }

        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") +
                           (typeof ocmfJSONDocuments === 'string' ? ": " + ocmfJSONDocuments : "!")),
            certainty: 0
        }

    }

    //#endregion


    //#region Helpers

    private convertToISO8601(timestamp: string): string {
        return timestamp.replace(',', '.').replace(/([+-])(\d{2})(\d{2})$/, '$1$2:$3');
    }

    //#endregion

}
