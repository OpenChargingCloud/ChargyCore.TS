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

// Checks the signature of an OCMF document with the given public keys.

import base32Decode from 'base32-decode';
import { Buffer } from 'buffer';
import { decodeDERSubjectPublicKeyInfo } from './ASN1';
import type { Chargy } from './chargy';
import * as chargyInterfaces from './interfaces/chargyInterfaces';
import * as chargyLib from './interfaces/chargyLib';
import type * as publicKeyInfoType from './interfaces/IPublicKeyInfo';
import * as publicKeyInfo from './interfaces/IPublicKeyInfo';
import { decodeRawOCMFBytes, nobleAlgorithmForOCMF } from './OCMFAlgorithms';
import { compositeVerifier, isOCMFComposite, rawOCMFKey } from './OCMFKeyProfiles';
import type { IOCMFJSONDocument, OCMFPublicKeys } from './OCMFTypes';
import {
    type CompatibleCurve,
    type CompatiblePublicKey,
    createCompatibleCurve,
    getSignatureSuite,
    type SignatureSuite
} from './SignatureCrypto';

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


// Records why a verification step failed as structured data: a stable reason
// key (localized via i18n.json and machine-switchable by the GUI) plus an
// optional, language-neutral technical detail. Presentation is left to the GUI.
export function addValidationError(chargy: Chargy,
                                   OCMFJSONDocument:  Pick<IOCMFJSONDocument, "validationErrors">,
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
            chargy.GetMultilanguageText(reasonKey),
            chargyInterfaces.ErrorLevel.high,
            reasonKey,
            details
        )
    );

}

// Tries the document against every candidate key and keeps the first
// signature that verifies. Without this a session whose start and end
// values are signed by a different key than its intermediate values could
// never validate as a whole.
export async function validateOCMFSignatureWithAnyOf(chargy: Chargy,
                                                     OCMFJSONDocument:    IOCMFJSONDocument,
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

        lastResult = await validateOCMFSignature(chargy, OCMFJSONDocument, publicKey, PublicKeyEncoding);

        if (lastResult === chargyInterfaces.VerificationResult.ValidSignature)
            return lastResult;

    }

    return lastResult;

}

export async function validateOCMFSignature(chargy: Chargy,
                                            OCMFJSONDocument:    IOCMFJSONDocument,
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
            addValidationError(chargy, OCMFJSONDocument, "Verification_UnknownSignatureFormat", exception);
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
                    addValidationError(chargy, OCMFJSONDocument, "Verification_SignatureMismatch");

                OCMFJSONDocument.publicKey = PublicKey;
                OCMFJSONDocument.validationStatus = signatureValid
                                                        ? chargyInterfaces.VerificationResult.ValidSignature
                                                        : chargyInterfaces.VerificationResult.InvalidSignature;
                return OCMFJSONDocument.validationStatus;
            }
            catch (exception)
            {
                addValidationError(chargy, OCMFJSONDocument, "Verification_SignatureMalformed", exception);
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
            addValidationError(chargy, OCMFJSONDocument, "Verification_PublicKeyDecodingFailed", exception);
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
                addValidationError(chargy, OCMFJSONDocument, "Verification_SignatureMismatch");

            OCMFJSONDocument.validationStatus = signatureValid
                                                    ? chargyInterfaces.VerificationResult.ValidSignature
                                                    : chargyInterfaces.VerificationResult.InvalidSignature;

            return await Promise.resolve(OCMFJSONDocument.validationStatus);

        }
        catch (exception)
        {
            addValidationError(chargy, OCMFJSONDocument, "Verification_SignatureMalformed", exception);
            OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
            return OCMFJSONDocument.validationStatus;
        }

        //#endregion

    }
    catch (exception)
    {
        addValidationError(chargy, OCMFJSONDocument, "Verification_UnexpectedError", exception);
        OCMFJSONDocument.validationStatus = chargyInterfaces.VerificationResult.InvalidSignature;
        return OCMFJSONDocument.validationStatus;
    }

}
