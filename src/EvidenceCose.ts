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

function reportHeaders(key: CoseKey, contentType: string): CoseHeaders {
    if (key.algorithm === null) throw new Error("Report signing keys require an explicit COSE algorithm");
    return CoseHeaders.create(key.algorithm)
        .set(label(HeaderLabel.contentType), cbor.text(contentType))
        .set(label(HeaderLabel.keyIdentifier), cbor.bytes(key.publicKey().thumbprint()));
}

export function signEvidencePayload(payload: Uint8Array, key: CoseKey, contentType: string): Uint8Array {
    return CoseSign1.signWithHeaders(payload, key, reportHeaders(key, contentType), null, { canonicalizePayload: false }).toBytes();
}

export function verifyEvidencePayload(bytes: Uint8Array, publicKey: CoseKey, contentType: string):
    { verified: false; reason: "invalid-envelope" | "unexpected-headers" | "invalid-signature" } |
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
