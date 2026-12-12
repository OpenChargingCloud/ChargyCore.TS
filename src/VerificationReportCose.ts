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

import { bytesEqual, cbor, CoseHeaders, CoseSign1, HeaderLabel, label, type CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, mcborToJson, type JsonValue } from "@vanaheimr/metrological-cbor";
import { canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { isFreshReport } from "./VerificationReport";
import { parseVerificationReport, serializeVerificationReport, type IVerificationReport } from "./VerificationReportSchema";

export const verificationReportContentType = "application/vnd.openchargingcloud.chargy-verification-report+cbor";

function encode(report: IVerificationReport): Uint8Array {
    return jsonToMcbor(report as unknown as JsonValue, {
        readings: (_text, path) => {
            if (path[0] !== "sessions") return false;
            if (path[2] === "measurements") return (path.length === 5 && path[4] === "energyDelta") ||
                (path.length === 7 && path[4] === "readings" && path[6] === "energy");
            if (path[2] !== "energyBalances" || path[4] !== "budget") return false;
            return (path.length === 6 && (path[5] === "residual" || path[5] === "combinedStandardUncertainty" ||
                path[5] === "expandedUncertainty")) ||
                (path.length === 8 && path[5] === "terms" && (path[7] === "energy" || path[7] === "standardUncertainty"));
        }
    });
}

/** Deterministic Metrological CBOR. Only normalized energy fields use tag 44252. */
export function encodeVerificationReportToMcbor(report: IVerificationReport): Uint8Array {
    const json = serializeVerificationReport(report);
    const bytes = encode(parseVerificationReport(json));
    if (canonicalJSONStringify(mcborToJson(bytes)) !== json)
        throw new Error("Lossy report conversion to Metrological CBOR");
    return bytes;
}

/** Require the same deterministic encoding and quantity tags as the writer. */
export function decodeVerificationReportMcbor(bytes: Uint8Array): IVerificationReport {
    const report = parseVerificationReport(canonicalJSONStringify(mcborToJson(bytes)));
    if (!bytesEqual(bytes, encode(report))) throw new Error("Non-canonical verification report or incorrect quantity tag");
    return report;
}

function reportHeaders(key: CoseKey, contentType: string): CoseHeaders {
    if (key.algorithm === null) throw new Error("Report signing keys require an explicit COSE algorithm");
    return CoseHeaders.create(key.algorithm)
        .set(label(HeaderLabel.contentType), cbor.text(contentType))
        .set(label(HeaderLabel.keyIdentifier), cbor.bytes(key.publicKey().thumbprint()));
}

/** Sign only immutable results of a local verification, never imported claims. */
export function signVerificationReportCose(report: IVerificationReport, key: CoseKey): Uint8Array {
    if (!isFreshReport(report)) throw new Error("Create a fresh verification report from the original files before signing");
    const payload = encodeVerificationReportToMcbor(report);
    return signEvidencePayload(payload, key, verificationReportContentType);
}

export function signEvidencePayload(payload: Uint8Array, key: CoseKey, contentType: string): Uint8Array {
    return CoseSign1.signWithHeaders(payload, key, reportHeaders(key, contentType), null, { canonicalizePayload: false }).toBytes();
}

export type VerificationReportCoseResult =
    | { readonly verified: true; readonly report: IVerificationReport; readonly algorithm: string }
    | { readonly verified: false; readonly reason: "invalid-envelope" | "unexpected-headers" | "invalid-signature" | "invalid-report" };

/** A valid signature authenticates the report under the supplied key, including any negative findings. */
export function verifyVerificationReportCose(bytes: Uint8Array, publicKey: CoseKey): VerificationReportCoseResult {
    const result = verifyEvidencePayload(bytes, publicKey, verificationReportContentType);
    if (!result.verified) return result;
    try {
        return { verified: true, report: decodeVerificationReportMcbor(result.payload), algorithm: result.algorithm };
    } catch {
        return { verified: false, reason: "invalid-report" };
    }
}

export function verifyEvidencePayload(bytes: Uint8Array, publicKey: CoseKey, contentType: string):
    Exclude<VerificationReportCoseResult, { verified: true }> |
    { verified: true; payload: Uint8Array; algorithm: string } {
    let envelope: CoseSign1;
    try {
        envelope = CoseSign1.parse(bytes);
    } catch {
        return { verified: false, reason: "invalid-envelope" };
    }
    if (!envelope.isTagged || envelope.payload === null || !envelope.unprotectedHeader.isEmpty)
        return { verified: false, reason: "invalid-envelope" };
    try {
        if (publicKey.algorithm === null || !bytesEqual(envelope.protectedHeaderBytes, reportHeaders(publicKey, contentType).toProtectedBytes()))
            return { verified: false, reason: "unexpected-headers" };
        if (!envelope.verify(publicKey, { expectedAlgorithm: publicKey.algorithm }).verified)
            return { verified: false, reason: "invalid-signature" };
    } catch {
        return { verified: false, reason: "invalid-signature" };
    }
    return { verified: true, payload: envelope.payload, algorithm: publicKey.algorithm.name };
}
