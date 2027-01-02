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

// Verifies the charging sessions of OCMF, also of a record read again as CTR JSON.

import { ACrypt } from './ACrypt';
import type { Chargy } from './chargy';
import * as chargyInterfaces from './interfaces/chargyInterfaces';
import * as chargyLib from './interfaces/chargyLib';
import type * as chargeTransparencyRecord from './interfaces/IChargeTransparencyRecord';
import { IsAChargeTransparencyRecord } from './interfaces/IChargeTransparencyRecord';
import type {
    IMeasurementDetailModel,
    IMeasurementExpectedSignatureModel,
    IMeasurementPublicKeyModel,
    IMeasurementPublicKeySignature,
    IMeasurementVerificationBadge
} from './MeasurementDetails';
import { OCMF } from './OCMF';
import { getOCMFSignatureDisplay, type OCMFSignatureDisplay } from './OCMFAlgorithms';
import type {
    IOCMFJSONDocument,
    IOCMFMeasurement,
    IOCMFMeasurementValue,
    IOCMFv1_0MeasurementValue,
    IOCMFv1_0Result
} from './OCMFTypes';
import { ocmfSupplementarySeries } from './SessionVerification';
import type { CompatibleCurve } from './SignatureCrypto';
import { isSignedMeter, statesPhenomena } from './SignedReadings';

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
        // The value is given in the signed unit.
        const scaled      = measurement !== undefined && ((measurement.scale as unknown ?? 0) !== 0 || statesPhenomena(measurement));
        const candidates  = (record.chargingSessions ?? []).flatMap(session => session.measurements ?? []) as IOCMFMeasurement[];

        for (const signedMeasurement of candidates)
        {

            if (measurement?.obis !== signedMeasurement.obis ||
                measurement.unit  !== signedMeasurement.unit ||
                measurement.currentType !== signedMeasurement.currentType ||
                measurement.energyMeterId !== signedMeasurement.energyMeterId ||
                !isSignedMeter(measurement, signedMeasurement.energyMeterId) ||
                scaled)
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

        if (documentStatus !== undefined && documentStatus !== chargyInterfaces.VerificationResult.ValidSignature)
            return { status: documentStatus };

        // A document that verifies, but does not sign the reading shown.
        const sameRegister = candidates.filter(signed => signed.obis === measurement?.obis);
        return this.notTheSignedReading(!scaled && (sameRegister.length === 0 || sameRegister.some(signed => signed.unit === measurement?.unit)));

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

    /** A signature that cannot be read is only shown as part of the plain text. */
    private SignatureDisplay(document: IOCMFJSONDocument): OCMFSignatureDisplay | undefined
    {
        try
        {
            return getOCMFSignatureDisplay(document.signature, document.signatureBytes, document.signatureRS);
        }
        catch
        {
            return undefined;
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
        const signatureDisplay = this.SignatureDisplay(doc);
        if (signatureDisplay !== undefined)
        {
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
