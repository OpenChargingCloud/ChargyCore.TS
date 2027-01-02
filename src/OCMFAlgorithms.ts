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

// The signature algorithms of OCMF and how their signatures are shown.

import { Buffer } from 'buffer';
import type * as chargyInterfaces from './interfaces/chargyInterfaces';
import * as chargyLib from './interfaces/chargyLib';
import { isOCMFComposite, ocmfCompositeAlgorithms } from './OCMFKeyProfiles';
import type { IOCMFSignature } from './OCMFTypes';
import type { NobleSignatureAlgorithm } from './SignatureCrypto';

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

export function nobleAlgorithmForOCMF(algorithm: OCMFSignatureAlgorithm | undefined): NobleSignatureAlgorithm | null {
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

export function decodeRawOCMFBytes(value: string, encoding?: string): Uint8Array {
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

/**
 * Reads the signature data `SD` of an OCMF document. Without an encoding it is
 * hexadecimal. White space around it is allowed, in Base64 also between its
 * characters. Anything else that is not part of the encoding is refused, and so
 * is a value that is not a text.
 */
export function decodeOCMFSignatureData(value: unknown, encoding?: string): Uint8Array {

    if (typeof value !== "string")
        throw new TypeError("The signature data is not a text.");

    switch (encoding?.toLowerCase() ?? "")
    {

        case "":
        case "hex": {
            const hex = /^[ \t\r\n]*((?:[0-9a-f]{2})+)[ \t\r\n]*$/iu.exec(value)?.[1];
            if (hex === undefined)
                throw new TypeError("The signature data is not hexadecimal.");
            return new Uint8Array(Buffer.from(hex, "hex"));
        }

        case "base64": {
            const base64 = value.replace(/[ \t\r\n]+/gu, "");
            if (base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(base64))
                throw new TypeError("The signature data is not Base64.");
            return new Uint8Array(Buffer.from(base64, "base64"));
        }

        default:
            throw new TypeError(`Unsupported signature encoding '${encoding ?? ""}'.`);

    }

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
                                 : decodeOCMFSignatureData(signature.SD, signature.SE);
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
