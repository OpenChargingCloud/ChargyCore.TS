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

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

// Only live verification objects carry these associations. Imported JSON and
// archived report fields cannot manufacture them, even with identical IDs.
interface SignatureMaterial {
    readonly profile: string;
    readonly algorithm: string;
    readonly keyId: string;
    readonly payloadSha256: string;
}
export const signatureMaterial: WeakMap<object, SignatureMaterial> = new WeakMap();
export const receiptScope: WeakMap<object, {
    profile: string; role: "chargingStation" | "electricVehicle" | "stationCountersignature" | "unknown";
    subject: string | null; timestamp: unknown;
}> = new WeakMap();

interface SignedScope {
    readonly subject: string;
    readonly at?: number;
}
export const signedScopes: WeakMap<object, SignedScope> = new WeakMap();

export function rememberSignature(result: object, profile: string, algorithm: string,
                                  key: string | Uint8Array, message: string | Uint8Array,
                                  scope?: SignedScope): void {
    if (typeof key === "string" && !/^(?:[0-9a-f]{2})+$/iu.test(key)) return;
    const bytes = typeof key === "string" ? hexToBytes(key) : key;
    if (scope) signedScopes.set(result, scope);
    signatureMaterial.set(result, {
        profile, algorithm, keyId: bytesToHex(sha256(bytes)),
        payloadSha256: bytesToHex(sha256(typeof message === "string" ? new TextEncoder().encode(message) : message))
    });
}

export function ecdsaProfile(curve: string): string {
    const name = curve.replace(/^curve/u, "secp");
    return "ECDSA-" + name + (name === "secp384r1" ? "-SHA384" : name === "secp521r1" ? "-SHA512" : "-SHA256");
}

export interface CheckpointCandidate {
    readonly role: string;
    readonly signer: string | null;
    readonly signedAt: number;
    readonly keyId: string;
    readonly algorithm: string;
    readonly revokedFrom: number | null;
}

export interface CheckpointReplay {
    readonly candidates: readonly CheckpointCandidate[];
    readonly requiredWitnesses: number;
    /** Delegate holder independence, signer roles, cryptography and the quorum to WWCP. */
    verify(indices: ReadonlySet<number>): { signedBy: readonly string[]; witnessedBy: readonly string[] } | null;
}

type CheckpointReader = (index: number) => CheckpointReplay | undefined;
export const checkpointReaders: WeakMap<object, CheckpointReader> = new WeakMap();

export function carryCheckpointReader<T extends object>(from: object, to: T): T {
    const read = checkpointReaders.get(from);
    if (read) checkpointReaders.set(to, read);
    return to;
}
