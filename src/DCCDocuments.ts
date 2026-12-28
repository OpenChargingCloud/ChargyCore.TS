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

// Recognizes and reads digital calibration certificates, and the keys that a caller trusts.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { DCCSchema, type DCCVerificationKey, DigitalCalibrationCertificate, parseXml } from "@vanaheimr/dcc";
import { DCCKey } from "@vanaheimr/dcc/crypto";
import type {
    DCCTrustedKeyInput,
    IDCCTrustedKeyDescriptor,
    IDCCTrustPolicy,
    IDCCTrustPolicySnapshot
} from "./DCCTypes";

const MCBOR_HEX_PREFIX = "mcbor-hex:";

export function isMcborHexText(input: string): boolean {
    if (!input.startsWith(MCBOR_HEX_PREFIX)) return false;
    const hex = input.slice(MCBOR_HEX_PREFIX.length).trim();
    return hex.length >= 4 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex);
}

export function hasMcborDccTagPrefix(bytes: Uint8Array): boolean {
    return (bytes.length >= 2 && bytes[0] === 0xd8 && bytes[1] === 0x62) ||
           (bytes.length >= 3 && bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7);
}

export function isCoseSignMcborDcc(bytes: Uint8Array): boolean {
    return (bytes.length >= 2 && bytes[0] === 0xd8 && bytes[1] === 0x62) ||
           (bytes.length >= 5 && bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7 && bytes[3] === 0xd8 && bytes[4] === 0x62);
}

export function rawBytesOf(input: string | Uint8Array): Uint8Array {
    if (typeof input === "string") {
        return isMcborHexText(input)
            ? hexToBytes(input.slice(MCBOR_HEX_PREFIX.length).trim())
            : new TextEncoder().encode(input);
    }
    return input;
}

export function rawXmlTextOf(input: string | Uint8Array): string {
    const text = typeof input === "string" ? input : new TextDecoder("utf-8").decode(input);
    return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
}

/** Computes the exact lowercase hex SHA-256 digest of a raw DCC XML or binary `mCBOR-DCC` payload. */
export function computeDCCSha256(input: string | Uint8Array): string {
    return bytesToHex(sha256(rawBytesOf(input)));
}

/** Normalizes a `dccHash` (`"sha256:<64-hex>"` or `"<64-hex>"`) to 64 lowercase hex digits, or `null` if malformed. */
export function normalizeExpectedDccHash(expected: string): string | null {
    const match = /^(?:sha256:)?([0-9a-fA-F]{64})$/.exec(expected.trim());
    return match?.[1] !== undefined ? match[1].toLowerCase() : null;
}

/**
 * Pure, DOM-free check whether an XML string or byte buffer is a PTB Digital
 * Calibration Certificate (`<dcc:digitalCalibrationCertificate>` in `https://ptb.de/dcc`).
 */
export function isDigitalCalibrationCertificateXml(input: string | Uint8Array): boolean {
    if (typeof input === "string" && isMcborHexText(input)) return false;
    if (typeof input !== "string" && hasMcborDccTagPrefix(input)) return false;
    const text = rawXmlTextOf(input).trim();
    if (!text.startsWith("<") || !text.includes("digitalCalibrationCertificate"))
        return false;
    try {
        const doc = parseXml(text);
        return doc.root.name.localName === "digitalCalibrationCertificate" &&
               doc.root.name.namespaceUri === DCCSchema.NAMESPACE_URI;
    } catch {
        return false;
    }
}

/**
 * Pure, DOM-free check whether a binary byte buffer is a deterministic `mCBOR-DCC (v1)`
 * certificate (CBOR Tag `55799` `#6.55799(DccRootMap)` or RFC 9052 `COSE_Sign` CBOR Tag `98`).
 */
export function isDigitalCalibrationCertificateMcbor(input: Uint8Array): boolean {
    if (!hasMcborDccTagPrefix(input))
        return false;
    try {
        DigitalCalibrationCertificate.parseAuto(input);
        return true;
    } catch {
        return false;
    }
}

/**
 * Pure, DOM-free check whether an input payload is either a PTB DCC v3.4.0 XML
 * document or a binary `mCBOR-DCC (v1)` certificate.
 */
export function isDigitalCalibrationCertificate(input: string | Uint8Array): boolean {
    if (typeof input === "string") {
        return isMcborHexText(input)
            ? isDigitalCalibrationCertificateMcbor(rawBytesOf(input))
            : isDigitalCalibrationCertificateXml(input);
    }
    return isDigitalCalibrationCertificateMcbor(input) || isDigitalCalibrationCertificateXml(input);
}

export function tryParseAnyDCC(input: string | Uint8Array): DigitalCalibrationCertificate | undefined {
    const mcborBytes = typeof input !== "string"
        ? (hasMcborDccTagPrefix(input) ? input : null)
        : (isMcborHexText(input) ? rawBytesOf(input) : null);
    if (mcborBytes !== null) {
        try {
            return DigitalCalibrationCertificate.parseAuto(mcborBytes);
        } catch {
            return undefined;
        }
    }
    return DigitalCalibrationCertificate.tryParse(rawXmlTextOf(input));
}

function isLiveVerificationKey(entry: DCCTrustedKeyInput): entry is DCCVerificationKey {
    return typeof (entry as { verify?: unknown }).verify === "function" &&
           typeof (entry as { exportSubjectPublicKeyInfo?: unknown }).exportSubjectPublicKeyInfo === "function";
}

/**
 * Produces a deterministic, JSON-serializable snapshot of a caller's DCC trust
 * policy suitable for canonical hashing (`policy.dccTrustSha256`) and VEP archiving.
 */
export function snapshotDCCTrustPolicy(policy: IDCCTrustPolicy): IDCCTrustPolicySnapshot {
    const trustedKeys: IDCCTrustedKeyDescriptor[] = policy.trustedKeys.map(entry => {
        if (isLiveVerificationKey(entry)) {
            return {
                algorithm: entry.algorithm,
                spkiHex: bytesToHex(entry.exportSubjectPublicKeyInfo())
            };
        }
        return {
            ...(entry.keyId !== undefined ? { keyId: entry.keyId } : {}),
            ...(entry.laboratoryCode !== undefined ? { laboratoryCode: entry.laboratoryCode } : {}),
            algorithm: entry.algorithm,
            ...(entry.spkiHex !== undefined ? { spkiHex: entry.spkiHex.trim().toLowerCase() } : {}),
            ...(entry.publicKeyPem !== undefined ? { publicKeyPem: entry.publicKeyPem } : {}),
            ...(entry.rawPublicKeyHex !== undefined ? { rawPublicKeyHex: entry.rawPublicKeyHex.trim().toLowerCase() } : {})
        };
    });
    const certificates = policy.certificates?.map(c => ({
        ...(c.name !== undefined ? { name: c.name } : {}),
        xml: typeof c.xml === "string"
            ? (isMcborHexText(c.xml) ? MCBOR_HEX_PREFIX + c.xml.slice(MCBOR_HEX_PREFIX.length).trim().toLowerCase() : rawXmlTextOf(c.xml))
            : (hasMcborDccTagPrefix(c.xml) ? MCBOR_HEX_PREFIX + bytesToHex(c.xml) : rawXmlTextOf(c.xml))
    }));
    return {
        trustedKeys,
        ...(policy.signaturePolicy !== undefined ? { signaturePolicy: policy.signaturePolicy } : {}),
        ...(policy.allowFinalReleaseVersion !== undefined ? { allowFinalReleaseVersion: policy.allowFinalReleaseVersion } : {}),
        ...(policy.maxCalibrationAgeDays !== undefined ? { maxCalibrationAgeDays: policy.maxCalibrationAgeDays } : {}),
        ...(policy.requireFirmwareMatch !== undefined ? { requireFirmwareMatch: policy.requireFirmwareMatch } : {}),
        ...(certificates !== undefined && certificates.length > 0 ? { certificates } : {})
    };
}

export async function resolveTrustedKeys(policy: IDCCTrustPolicy): Promise<{ keys: DCCVerificationKey[]; errors: string[] }> {
    const keys: DCCVerificationKey[] = [];
    const errors: string[] = [];
    for (const entry of policy.trustedKeys) {
        if (isLiveVerificationKey(entry)) {
            keys.push(entry);
            continue;
        }
        try {
            if (entry.spkiHex !== undefined) {
                keys.push(await DCCKey.importSubjectPublicKeyInfo(entry.algorithm, hexToBytes(entry.spkiHex.trim())));
            } else if (entry.publicKeyPem !== undefined) {
                keys.push(await DCCKey.importFromPem(entry.algorithm, entry.publicKeyPem));
            } else if (entry.rawPublicKeyHex !== undefined) {
                keys.push(await DCCKey.importRawPublicKey(entry.algorithm, hexToBytes(entry.rawPublicKeyHex.trim())));
            } else {
                errors.push(`Trusted key descriptor '${entry.keyId ?? entry.algorithm}' specifies neither spkiHex, publicKeyPem, nor rawPublicKeyHex.`);
            }
        } catch (error) {
            errors.push(`Failed to import trusted DCC key '${entry.keyId ?? entry.algorithm}': ${error instanceof Error ? error.message : String(error)}`);
        }
    }
    return { keys, errors };
}
