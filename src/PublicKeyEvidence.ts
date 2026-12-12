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


import { carryCheckpointReader } from "./ReplayFacts";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { parseJSONWithoutDuplicateKeys } from "./interfaces/chargyLib";
import { snapshotMeterKeyPolicy, type IMeterKeyTrustPolicy } from "./MeterKeyTrust";
import type { IMeterKeyBinding } from "./MeterKeyVerification";

/** Original signed JSON text. The dispatcher reads only @context, never reserializing the proof. */
export interface IPublicKeyEvidence {
    readonly context: string;
    readonly json: string;
    /** Untrusted signed statement, usable only after checking against a local anchor. */
    readonly keyStatementJSON?: string;
}

export interface IPublicKeyEvidenceRequest {
    readonly evseId: string;
    readonly meterSerialNumber: string;
    readonly signatureMethod: string;
    readonly roamingNetworkId?: string;
    readonly evaluatedAt: number;
    readonly association: IMeterKeyTrustPolicy["association"];
    /** Required for historical verification, in Unix milliseconds. */
    readonly measurementTimes?: readonly number[];
}

export interface IEvidencePublication {
    readonly commitId: string;
    readonly publication: "missing" | "rno-checkpoint" | "witnessed-checkpoint";
    readonly checkpointId?: string;
    readonly witnessedBy: readonly string[];
}

type EvidenceFailure =
    | { readonly status: "unsupported"; readonly reason: "unknown-context" | "provider-unavailable" | "unsupported-policy" }
    | { readonly status: "invalid"; readonly reason: "invalid-json" | "invalid-request" | "ambiguous-verifier" |
        "trust-rejected" | "proof-rejected" | "binding-mismatch" | "verifier-error" };

export type EvidenceVerifierResult = EvidenceFailure | {
    readonly status: "verified";
    readonly bindings: readonly IMeterKeyBinding[];
    readonly publications?: readonly IEvidencePublication[];
};

/** Register only locally trusted implementations. Policy belongs to the verifier, never to the proof. */
export interface IPublicKeyEvidenceVerifier {
    readonly supportedContexts: readonly string[];
    /** Hash of the locally configured verifier and its trust inputs for replay. */
    readonly policySha256: string;
    verify(evidence: IPublicKeyEvidence, request: IPublicKeyEvidenceRequest): Promise<EvidenceVerifierResult>;
}

export type PublicKeyEvidenceResult = EvidenceFailure | {
    readonly status: "verified";
    readonly context: string;
    readonly evidenceSha256: string;
    readonly meterKeyTrust: IMeterKeyTrustPolicy;
    readonly publications?: readonly IEvidencePublication[];
};

function validRequest(request: IPublicKeyEvidenceRequest): boolean {
    const { association, measurementTimes, evaluatedAt } = request;
    if (![request.evseId, request.meterSerialNumber, request.signatureMethod].every(
        s => typeof s === "string" && s.length > 0 && s.trim() === s
    ) || !Number.isSafeInteger(evaluatedAt) || evaluatedAt < 0 || evaluatedAt > 8640000000000000) return false;
    if (association === "current-snapshot") return true;
    return Array.isArray(measurementTimes) && measurementTimes.length > 0 &&
        measurementTimes.every(t => Number.isSafeInteger(t) && t >= 0 && t <= evaluatedAt);
}

/** Require one unambiguous binding per requested instant, before handing anything to the meter verifier. */
function matches(request: IPublicKeyEvidenceRequest, bindings: readonly IMeterKeyBinding[]): boolean {
    const times = new Set(request.measurementTimes);
    if (request.association === "current-snapshot" && bindings.length !== 1) return false;
    for (const binding of bindings) {
        const e = binding.evidence;
        if (binding.evseId !== request.evseId || binding.meterSerialNumber !== request.meterSerialNumber ||
            (request.roamingNetworkId !== undefined && request.roamingNetworkId !== e.roamingNetworkId) ||
            binding.signatureMethod !== request.signatureMethod || e.verifiedAt > request.evaluatedAt || e.validUntil < request.evaluatedAt)
            return false;
        if (request.association === "historical-attestation") {
            for (const time of e.measurementTimes ?? []) {
                if (!times.delete(time) || (e.attestationValidUntil !== undefined && time > e.attestationValidUntil)) return false;
            }
        }
    }
    return request.association === "current-snapshot" || times.size === 0;
}

/** Dispatch exactly once. There is no fallback to another context, trust anchor or container key. */
export async function verifyPublicKeyEvidence(
    json: string, measurement: IPublicKeyEvidenceRequest, verifiers: readonly IPublicKeyEvidenceVerifier[],
    keyStatementJSON?: string
): Promise<PublicKeyEvidenceResult> {
    let context: string;
    try {
        const value = parseJSONWithoutDuplicateKeys(json);
        if (value === null || typeof value !== "object" || !Object.hasOwn(value, "@context"))
            return { status: "invalid", reason: "invalid-json" };
        const id = (value as Record<string, unknown>)["@context"];
        if (typeof id !== "string" || !id.trim()) return { status: "invalid", reason: "invalid-json" };
        context = id;
    } catch {
        return { status: "invalid", reason: "invalid-json" };
    }
    try {
        const request = structuredClone(measurement);
        if (!validRequest(request)) return { status: "invalid", reason: "invalid-request" };
        const handlers = verifiers.filter(v => v.supportedContexts.includes(context));
        const verifier = handlers[0];
        if (!verifier) return { status: "unsupported", reason: "unknown-context" };
        if (handlers.length !== 1) return { status: "invalid", reason: "ambiguous-verifier" };
        const evidence = { context, json, ...(keyStatementJSON === undefined ? {} : { keyStatementJSON }) };
        const result = await verifier.verify(evidence, structuredClone(request));
        if (result.status === "unsupported") return { status: result.status, reason: result.reason };
        if (result.status === "invalid") return { status: result.status, reason: result.reason };
        const meterKeyTrust = snapshotMeterKeyPolicy({
            association: request.association, evaluatedAt: request.evaluatedAt, bindings: result.bindings
        });
        if (!matches(request, meterKeyTrust.bindings)) return { status: "invalid", reason: "binding-mismatch" };
        return carryCheckpointReader(result, {
            status: "verified", context, meterKeyTrust,
            evidenceSha256: bytesToHex(sha256(new TextEncoder().encode(json))),
            ...(result.publications === undefined ? {} : { publications: structuredClone(result.publications) })
        } as const);
    } catch {
        return { status: "invalid", reason: "verifier-error" };
    }
}
