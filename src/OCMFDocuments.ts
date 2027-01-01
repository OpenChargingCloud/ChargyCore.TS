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

// Finds the OCMF documents in a text and checks their signatures.

import { Buffer } from 'buffer';
import { decodeDERECDSASignature } from './ASN1';
import type { Chargy } from './chargy';
import * as chargyInterfaces from './interfaces/chargyInterfaces';
import * as chargyLib from './interfaces/chargyLib';
import { nobleAlgorithmForOCMF } from './OCMFAlgorithms';
import { compositePrehash, isOCMFComposite } from './OCMFKeyProfiles';
import { validateOCMFSignatureWithAnyOf } from './OCMFSignatureValidation';
import type { IOCMFJSONDocument, IOCMFPayload, IOCMFSignature, OCMFPublicKeys } from './OCMFTypes';

export async function parseOCMFJSONDocuments(chargy: Chargy,
                                             OCMFDocuments:       string[],
                                             PublicKey?:          OCMFPublicKeys,
                                             PublicKeyEncoding?:  string)

    : Promise<IOCMFJSONDocument[] |
              string>

{

    //#region Data

    const combinedOCMF            = OCMFDocuments.join('\n');

    let   ocmfStructure           =  0;
    let   ocmfRAWPayload          = "";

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

                                let hashAlgorithm                                                 = "?";
                                let hashValue                                                     = "?";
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
                                    await validateOCMFSignatureWithAnyOf(chargy, ocmfJSONDocument,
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
