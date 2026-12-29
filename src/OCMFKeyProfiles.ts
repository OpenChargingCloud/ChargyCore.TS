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


import { sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { COMPOSITE_PREFIX } from "@vanaheimr/cose";
import { decodePublicKeyStructure } from "./LiveLinkPublicKeys";
import { getSignatureSuite, type MLDSAAlgorithm, type SignatureSuite } from "./SignatureCrypto";

// Chargy OCMF extension identifiers use the RFC 10073 algorithm names.
// The application context is empty. The ML-DSA context is the exact RFC label.
export const ocmfCompositeAlgorithms = [
    "MLDSA44-Ed25519-SHA512", "MLDSA65-Ed25519-SHA512", "MLDSA87-Ed448-SHAKE256",
    "MLDSA65-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512"
] as const;
export type OCMFCompositeAlgorithm = typeof ocmfCompositeAlgorithms[number];

interface Composite {
    readonly pq: MLDSAAlgorithm;
    readonly traditional: "Ed25519" | "Ed448" | "ECDSA-P384";
    readonly oid: number;
}
const composites: Record<OCMFCompositeAlgorithm, Composite> = {
    "MLDSA44-Ed25519-SHA512":     { pq: "ML-DSA-44", traditional: "Ed25519", oid: 39 },
    "MLDSA65-Ed25519-SHA512":     { pq: "ML-DSA-65", traditional: "Ed25519", oid: 48 },
    "MLDSA87-Ed448-SHAKE256":     { pq: "ML-DSA-87", traditional: "Ed448", oid: 51 },
    "MLDSA65-ECDSA-P384-SHA512":  { pq: "ML-DSA-65", traditional: "ECDSA-P384", oid: 46 },
    "MLDSA87-ECDSA-P384-SHA512":  { pq: "ML-DSA-87", traditional: "ECDSA-P384", oid: 49 }
};
const widths = {
    "ML-DSA-44": { key: 1312, signature: 2420 },
    "ML-DSA-65": { key: 1952, signature: 3309 },
    "ML-DSA-87": { key: 2592, signature: 4627 }
};
const classicalWidths = { Ed25519: 32, Ed448: 57, "ECDSA-P384": 97 };

export function isOCMFComposite(value: unknown): value is OCMFCompositeAlgorithm {
    return typeof value === "string" && Object.hasOwn(composites, value);
}

export function compositeForOID(oid: string): OCMFCompositeAlgorithm | undefined {
    return ocmfCompositeAlgorithms.find(name => oid === "1.3.6.1.5.5.7.6." + String(composites[name].oid));
}

function compositeWidth(profile: Composite): number {
    return widths[profile.pq].key + classicalWidths[profile.traditional];
}

export function compositePrehash(name: OCMFCompositeAlgorithm, message: Uint8Array): Uint8Array {
    return composites[name].traditional === "Ed448" ? shake256(message, { dkLen: 64 }) : sha512(message);
}

export function compositeVerifier(name: OCMFCompositeAlgorithm): Pick<SignatureSuite, "verify" | "isValidPublicKey"> {
    const profile = composites[name];
    const pq = getSignatureSuite(profile.pq);
    const traditional = getSignatureSuite(profile.traditional);
    const width = widths[profile.pq];
    const label = new TextEncoder().encode("COMPSIG-" + name);
    const ecdsa = profile.traditional === "ECDSA-P384";
    return {
        isValidPublicKey(key): boolean {
            return key.length === compositeWidth(profile) && (!ecdsa || key[width.key] === 4) &&
                pq.isValidPublicKey(key.subarray(0, width.key)) && traditional.isValidPublicKey(key.subarray(width.key));
        },
        verify(message, signature, key): boolean {
            if (signature.length <= width.signature || key.length !== compositeWidth(profile)) return false;
            const digest = compositePrehash(name, message);
            const representative = concatBytes(COMPOSITE_PREFIX, label, Uint8Array.of(0), digest);
            return pq.verify(representative, signature.subarray(0, width.signature), key.subarray(0, width.key), { context: label }) &&
                traditional.verify(representative, signature.subarray(width.signature), key.subarray(width.key), ecdsa ? { encoding: "der" } : {});
        }
    };
}

interface KeyProfile {
    readonly prefix: string;
    readonly bytes: number;
    readonly ec: boolean;
    readonly sa: string;
}

// Canonical DER SubjectPublicKeyInfo prefix, with absent algorithm parameters.
// These profiles use only short lengths and two-octet long lengths.
function rawProfile(sa: string, oid: string, bytes: number): KeyProfile {
    const length = (n: number): string => n < 128 ? n.toString(16).padStart(2, "0") : "82" + n.toString(16).padStart(4, "0");
    const alg = "30" + length(oid.length / 2) + oid;
    const body = alg + "03" + length(bytes + 1) + "00";
    return { prefix: "30" + length(body.length / 2 + bytes) + body, bytes, ec: false, sa };
}

function profileFor(algorithm: string): KeyProfile | undefined {
    if (isOCMFComposite(algorithm)) {
        const profile = composites[algorithm];
        return rawProfile(algorithm, "06082b060105050706" + profile.oid.toString(16), compositeWidth(profile));
    }
    switch (algorithm) {
        // Older meters. A session signed with them gets a warning.
        case "ECDSA-secp192k1": return { prefix: "3046301006072a8648ce3d020106052b8104001f033200", bytes: 49, ec: true, sa: algorithm + "-SHA256" };
        case "ECDSA-secp192r1": return { prefix: "3049301306072a8648ce3d020106082a8648ce3d030101033200", bytes: 49, ec: true, sa: algorithm + "-SHA256" };
        case "ECDSA-secp256r1": return { prefix: "3059301306072a8648ce3d020106082a8648ce3d030107034200", bytes: 65, ec: true, sa: algorithm + "-SHA256" };
        case "ECDSA-secp256k1": return { prefix: "3056301006072a8648ce3d020106052b8104000a034200", bytes: 65, ec: true, sa: algorithm + "-SHA256" };
        case "ECDSA-secp384r1": return { prefix: "3076301006072a8648ce3d020106052b81040022036200", bytes: 97, ec: true, sa: algorithm + "-SHA384" };
        case "ECDSA-secp521r1": return { prefix: "30819b301006072a8648ce3d020106052b8104002303818600", bytes: 133, ec: true, sa: algorithm + "-SHA512" };
        case "EdDSA-Ed25519": return rawProfile(algorithm, "06032b6570", 32);
        case "EdDSA-Ed448": return rawProfile(algorithm, "06032b6571", 57);
        case "ML-DSA-44": return rawProfile(algorithm, "0609608648016503040311", 1312);
        case "ML-DSA-65": return rawProfile(algorithm, "0609608648016503040312", 1952);
        case "ML-DSA-87": return rawProfile(algorithm, "0609608648016503040313", 2592);
        default: return undefined;
    }
}

export interface OCMFProfileKey {
    readonly spki: string;
    readonly verificationHex: string;
    readonly sa: string;
}

/** Never drop an SPKI's algorithm identifier before checking the binding's algorithm. */
export function profileKey(value: string, encodings: readonly string[], algorithm: string): OCMFProfileKey | undefined {
    const profile = profileFor(algorithm);
    if (!profile) return undefined;
    try {
        const decoded = encodings.length === 0 ? { bytes: hexToBytes(value), structure: undefined }
            : decodePublicKeyStructure(value, [...encodings], algorithm);
        if (decoded.structure !== undefined && decoded.structure !== "raw" && decoded.structure !== "SubjectPublicKeyInfo") return undefined;
        const hex = bytesToHex(decoded.bytes);
        const wrapped = hex.length === profile.prefix.length + 2 * profile.bytes && hex.startsWith(profile.prefix);
        if (wrapped && decoded.structure === "raw") return undefined;
        if (!wrapped && (profile.ec || decoded.structure === "SubjectPublicKeyInfo" || decoded.bytes.length !== profile.bytes)) return undefined;
        const raw = wrapped ? hex.slice(profile.prefix.length) : hex;
        if (profile.ec && !raw.startsWith("04")) return undefined;
        const spki = profile.prefix + raw;
        return { spki, verificationHex: profile.ec ? spki : raw, sa: profile.sa };
    } catch {
        return undefined;
    }
}

export function rawOCMFKey(algorithm: string, bytes: Uint8Array): Uint8Array {
    const profile = profileFor(algorithm);
    if (!profile || profile.ec || bytes.length === profile.bytes) return bytes;
    const prefix = hexToBytes(profile.prefix);
    if (bytes.length !== profile.bytes + prefix.length || !prefix.every((byte, i) => byte === bytes[i]))
        throw new Error("Invalid OCMF key length or algorithm");
    return bytes.subarray(prefix.length);
}
