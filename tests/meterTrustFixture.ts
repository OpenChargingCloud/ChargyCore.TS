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


import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IMeterKeyBinding, IMeterKeyTrustPolicy } from "@open-charging-cloud/chargy-core";
import meta from "./fixtures/POISession/provenance.json";

export const name = "completed-session-with-evse-proof.chargy";
export const data: Buffer = readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url));
export const raw = JSON.parse(data.toString()) as { publicKey: string; ocmfBegin: string; ocmfEnd: string };
export const at: number = Date.parse(meta.generatedAt);
export const start: number = Date.parse(meta.begin);
export const end: number = Date.parse(meta.end);
export const spkiSha256: string = createHash("sha256").update(Buffer.from(raw.publicKey, "base64")).digest("hex");

// Stand-ins for external authorization. The fixture itself is never an anchor.
export function binding(times: number[] = [start, end], operator = "RNO-1"): IMeterKeyBinding {
    return {
        chargingStationId: "DE*POI*S1", meterId: "DE*POI*M1", evseId: meta.evseId, meterSerialNumber: meta.meterSerial,
        key: { id: meta.meterKeyId, canonicalId: meta.meterKeyId, idScheme: "sha256-spki",
            value: raw.publicKey, encodings: ["SubjectPublicKeyInfo", "DER", "base64"], algorithm: "ECDSA-secp256r1" },
        evidence: { association: "historical-attestation", verifiedAt: at, validUntil: at + 1000,
            measurementTimes: times, historicalStatementDigest: "archived-statement", attestationValidUntil: end,
            roamingNetworkId: meta.networkId, roamingNetworkOperatorId: operator, commitId: "commit", revision: 1,
            treeRoot: "root", keyStatementDigest: "current-statement" }
    };
}

export function policy(...bindings: IMeterKeyBinding[]): IMeterKeyTrustPolicy {
    return { association: "historical-attestation", evaluatedAt: at, bindings };
}
