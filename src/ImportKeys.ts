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

import type { IMeterPublicKeySignatureCheckResult } from "./chargy";
import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import { createCompatibleCurve } from "./SignatureCrypto";
import { Buffer } from "buffer";
import { compositeForOID } from "./OCMFKeyProfiles";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import * as chargeTransparencyLiveLink from "./interfaces/IChargeTransparencyLiveLink";
import * as publicKeyInfo from "./interfaces/IPublicKeyInfo";
import * as chargyLib from "./interfaces/chargyLib";
import { decodeDERSubjectPublicKeyInfo } from "./ASN1";

export function publicKeyIdFromFileName(path: string): string {

    const fileName = path.split(/[\\/]/).at(-1) ?? "";
    return (fileName.includes('.')
                ? fileName.substring(0, fileName.indexOf('.'))
                : fileName).replace(/[-_]?public[-_]?key/i, "");

}

function parseDERPublicKey(keyId: string, publicKeyBuffer: Buffer): publicKeyInfo.IPublicKeyLookup & { "@id": string, "@context": string } {

    const publicKeyDER   = decodeDERSubjectPublicKeyInfo(publicKeyBuffer);
    const KeyType_OID    = publicKeyDER.algorithmOID;
    let   KeyType        = "unknown";
    switch (KeyType_OID)
    {
        case "1.2.840.10045.2.1":
            KeyType      = "ecPublicKey";   // ANSI X9.62 public key type
            break;

        case "1.3.101.112":
        case "1.3.101.113":
            KeyType      = "EdDSA";
            break;

        case "2.16.840.1.101.3.4.3.17":
        case "2.16.840.1.101.3.4.3.18":
        case "2.16.840.1.101.3.4.3.19":
            KeyType      = "ML-DSA";
            break;
    }

    const Algorithm_OID  = publicKeyDER.parameterOID ?? KeyType_OID;
    let   Algorithm      = "unknown";
    switch (Algorithm_OID)
    {

        case "1.3.101.112":
            Algorithm    = "Ed25519";
            break;

        case "1.3.101.113":
            Algorithm    = "Ed448";
            break;

        case "2.16.840.1.101.3.4.3.17":
            Algorithm    = "ML-DSA-44";
            break;

        case "2.16.840.1.101.3.4.3.18":
            Algorithm    = "ML-DSA-65";
            break;

        case "2.16.840.1.101.3.4.3.19":
            Algorithm    = "ML-DSA-87";
            break;

        // Koblitz 224-bit curve
        case "1.3.132.0.32":
            Algorithm    = "secp224k1";
            break;

        // NIST/ANSI X9.62 named 256-bit elliptic curve used with SHA256
        case "1.2.840.10045.3.1.7":
            Algorithm    = "secp256r1";    // also: ANSI prime256v1, NIST P-256
            break;

        // NIST/ANSI X9.62 named 384-bit elliptic curve used with SHA384
        case "1.3.132.0.34":
            Algorithm    = "secp384r1";    // also: ANSI prime384v1, NIST P-384
            break;

        // NIST/ANSI X9.62 named 521-bit elliptic curve used with SHA512
        case "1.3.132.0.35":
            Algorithm    = "secp521r1";    // also: ANSI prime521v1, NIST P-521
            break;

    }

    const composite = compositeForOID(KeyType_OID);
    if (composite) {
        KeyType = "Composite-ML-DSA";
        Algorithm = composite;
    }
    const publicKeyData  = publicKeyDER.publicKey;
    const expectedLength = Algorithm === "Ed25519"
                               ? 32
                               : Algorithm === "Ed448"
                                     ? 57
                                     : Algorithm === "ML-DSA-44"
                                           ? 1312
                                           : Algorithm === "ML-DSA-65"
                                                 ? 1952
                                                 : Algorithm === "ML-DSA-87"
                                                       ? 2592
                                                       : undefined;

    if (expectedLength !== undefined && publicKeyData.length !== expectedLength)
        throw new Error(`Invalid ${Algorithm} public key length: expected ${expectedLength} bytes, got ${publicKeyData.length}!`);

    return {
        "@id":       keyId,
        "@context":  "https://open.charging.cloud/contexts/CTR+json",
        publicKeys: [
            {
                "@id":            keyId,
                "@context":       "https://open.charging.cloud/contexts/publicKey+json",
                "subject":        keyId,
                type:       KeyType === "EdDSA" || KeyType === "ML-DSA"
                                ? KeyType
                                : {
                                      oid:  KeyType_OID,
                                      name: KeyType
                                  },
                algorithm: {
                    oid:          Algorithm_OID,
                    name:         Algorithm
                },
                value:      chargyLib.buf2hex(publicKeyData),
                certainty:  0
            }
        ]
    };

}

function isHexEncodedPublicKeyFile(fileName: string, textContent: string): boolean {

    const fileNameLower = fileName.toLowerCase();
    const publicKeyFile = fileNameLower.includes("publickey") ||
                          fileNameLower.includes("public-key") ||
                          fileNameLower.includes("public_key");
    const publicKeyHEX  = textContent.replace(/\s+/g, "");

    return publicKeyFile                    &&
           publicKeyHEX.length >= 80       &&
           publicKeyHEX.length % 2 === 0   &&
           publicKeyHEX.startsWith("30")   &&
           /^[0-9a-fA-F]+$/.test(publicKeyHEX);

}

// Keep the parsed key and the representation required by OCMF/PCDF
// together. A malformed key is still a detected input and gets a diagnostic.
export type KeyInput =
    | { readonly lookup: publicKeyInfo.IPublicKeyLookup; readonly hex: string | undefined }
    | { readonly exception: unknown };

export function parseKeyInput(name: string, text: string): KeyInput | undefined {
    try {
        let der: Buffer;
        if (text.startsWith("-----BEGIN PUBLIC KEY-----") && text.endsWith("-----END PUBLIC KEY-----")) {
            const pem = text.replace("-----BEGIN PUBLIC KEY-----", "")
                            .replace("-----END PUBLIC KEY-----", "")
                            .split("\n")
                            .map(line => line.trim())
                            .filter(line => line !== "" && !line.startsWith("#"))
                            .join("");
            der = Buffer.from(pem, "base64");
        }
        else if (isHexEncodedPublicKeyFile(name, text))
            der = Buffer.from(text.replace(/\s+/g, ""), "hex");
        else
            return undefined;

        const lookup = parseDERPublicKey(publicKeyIdFromFileName(name), der);
        const key = lookup.publicKeys[0];
        const algorithm = typeof key?.algorithm === "string" ? key.algorithm : key?.algorithm.name;
        const raw = algorithm === "Ed25519" || algorithm === "Ed448" || algorithm?.startsWith("ML-DSA-") === true;
        return { lookup, hex: raw ? key?.value : chargyLib.buf2hex(der) };
    }
    catch (exception) {
        return { exception };
    }
}

export function tryToCreatePublicKeyLookup(processedFiles: Array<chargeTransparencyRecord.IExtendedFileInfo>): publicKeyInfo.IPublicKeyLookup|undefined {

    if (processedFiles.length === 0)
        return undefined;

    const publicKeys = new Array<publicKeyInfo.IPublicKey>();

    for (const processedFile of processedFiles)
    {

        if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFile.result) ||
            chargeTransparencyLiveLink.IsAChargeTransparencyLiveLink(processedFile.result))
        {
            return undefined;
        }

        if (publicKeyInfo.IsAPublicKey(processedFile.result))
            publicKeys.push(processedFile.result);

        else if (publicKeyInfo.IsAPublicKeyLookup(processedFile.result))
            publicKeys.push(...processedFile.result.publicKeys);

        else
            return undefined;

    }

    if (processedFiles.length === 1 &&
        publicKeyInfo.IsAPublicKeyLookup(processedFiles[0]?.result))
    {
        return processedFiles[0].result;
    }

    return { publicKeys };

}

// Legacy station assertion. Validity does not establish signer authorization.
export async function checkMeterPublicKeySignature(
    chargingStation: chargyInterfaces.IChargingStation | null | undefined,
    evse: chargyInterfaces.IEVSE | null | undefined,
    meter: chargyInterfaces.IEnergyMeter | null | undefined,
    publicKey: publicKeyInfo.IPublicKey | null | undefined,
    signature: unknown
): Promise<IMeterPublicKeySignatureCheckResult | null> {
    if (chargingStation == null || evse == null || meter == null || publicKey == null || signature == null)
        return null;

    // Some of the signed legacy property names (softwareVersion, sockets,
    // vendor, ...) are not part of the current interfaces, but must be
    // kept, as they are part of the signed data structure!
    const chargingStationView  = chargingStation as unknown as chargyLib.JSONObject;
    const evseView             = evse            as unknown as chargyLib.JSONObject;
    const meterView            = meter           as unknown as chargyLib.JSONObject;
    const signatureView        = chargyLib.asJSONObject(signature) ?? {};
    const signer               = chargyLib.asString(signatureView["signer"]) ?? "";

    try
    {

        const toCheck = {

            "@id":                  chargingStation["@id"],
            "description":          chargingStation.description,
            "geoLocation":          chargingStation.geoLocation,
            "address":              chargingStation.address,
            "softwareVersion":      chargingStationView["softwareVersion"],

            "EVSE": {
                "@id":                      evse["@id"],
                "description":              evse.description,
                "sockets":                  evseView["sockets"],

                "energyMeter": {
                    "@id":                      meter["@id"],
                    "vendor":                   meterView["vendor"],
                    "model":                    meter.model,
                    "firmware": {
                        "version":              meter.firmware?.version
                    },
                    "signatureFormat":          meter.signatureFormat,

                    "publicKey": {
                        "algorithm":                publicKey.algorithm,
                        "format":                   publicKey.format,
                        "value":                    publicKey.value,

                        "signature": {
                            "signer":                   signatureView["signer"],
                            "timestamp":                signatureView["timestamp"],
                            "comment":                  signatureView["comment"],
                            "algorithm":                signatureView["algorithm"],
                            "format":                   signatureView["format"]
                        }

                    }

                }

            }

        };

        const sha256value = await chargyLib.sha256(JSON.stringify(toCheck));

        const result      = createCompatibleCurve('secp256r1').
                                    keyFromPublic(chargyLib.asString(signatureView["publicKey"]) ?? "", 'hex').
                                    verify       (sha256value,
                                                  signatureView["signature"]);

        if (result)
            return { valid: true, signer };

    }
    catch
    {
        console.log("Error verifying public key signature!");
    }

    return { valid: false, signer };

}
