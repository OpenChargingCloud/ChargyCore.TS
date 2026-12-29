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
import type { Chargy } from "./chargy";
import type { IChargingSession, IMeasurement } from "./interfaces/IChargeTransparencyRecord";
import type { IOCMFMeasurementValue } from "./OCMFTypes";
import { meterKeySpki, verifyOCMFSessionWithMeterKey, type IMeterKeyBinding } from "./MeterKeyVerification";
import { ocmfSessionContext } from "./SessionVerification";

/** Only application-authorized bindings. Never populate this from a CTR or report. Times are Unix milliseconds. */
export interface IMeterKeyTrustPolicy {
    readonly association: IMeterKeyBinding["evidence"]["association"];
    readonly evaluatedAt: number;
    readonly bindings: readonly IMeterKeyBinding[];
    readonly minimumOperators?: number;
    readonly revocations?: readonly { readonly spkiSha256: string; readonly effectiveAt: number }[];
}

export const meterKeyTrustStatuses = [
    "verified", "current-only", "missing", "ambiguous", "insufficient-quorum", "revoked",
    "evidence-expired", "key-conflict", "identity-conflict", "record-conflict", "invalid-signature", "unsupported"
] as const;
Object.freeze(meterKeyTrustStatuses);
export type MeterKeyTrustStatus = typeof meterKeyTrustStatuses[number];

export interface IMeterKeySource {
    readonly roamingNetworkId: string;
    readonly roamingNetworkOperatorId: string;
    readonly commitId: string;
    readonly revision: number;
    readonly treeRoot: string;
    readonly keyStatementDigest: string;
    readonly historicalStatementDigest: string | null;
    readonly attestationValidUntil: number | null;
    readonly verifiedAt: number;
    readonly validUntil: number;
    readonly meterId: string;
    readonly chargingStationId: string;
    readonly keyId: string;
    readonly spkiSha256: string | null;
    readonly revokedFrom: number | null;
    readonly measurementTimes: readonly number[];
}

export interface IMeterKeyDocumentCheck {
    readonly documentSha256: string;
    readonly measurementTimes: readonly number[];
    readonly status: MeterKeyTrustStatus;
    readonly signaturesValid: boolean | null;
    readonly sources: readonly IMeterKeySource[];
}

export interface IMeterKeyEvidence {
    readonly association: IMeterKeyTrustPolicy["association"];
    readonly evaluatedAt: number;
    readonly minimumOperators: number;
    readonly evseId: string | null;
    readonly meterSerialNumber: string | null;
    readonly documents: readonly IMeterKeyDocumentCheck[];
}

function instant(value: number): boolean {
    return Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
}

/** Snapshot before the first await. Invalid caller policy is a configuration error, not a bad CTR. */
export function snapshotMeterKeyPolicy(policy: IMeterKeyTrustPolicy): IMeterKeyTrustPolicy {
    const copy = structuredClone(policy);
    if (!instant(copy.evaluatedAt) || !["current-snapshot", "historical-attestation"].includes(copy.association) ||
        (copy.minimumOperators !== undefined && (!Number.isSafeInteger(copy.minimumOperators) || copy.minimumOperators < 1)))
        throw new Error("Invalid meter-key evaluation time, association or quorum");
    for (const revocation of copy.revocations ?? []) {
        if (!/^[0-9a-f]{64}$/.test(revocation.spkiSha256) || !instant(revocation.effectiveAt))
            throw new Error("Invalid meter-key revocation");
    }
    for (const { evidence: e, key, evseId, meterSerialNumber, meterId, chargingStationId } of copy.bindings) {
        if (e.association !== copy.association || !instant(e.verifiedAt) || !instant(e.validUntil) ||
            !Number.isSafeInteger(e.revision) || e.revision < 0 ||
            [e.roamingNetworkOperatorId, e.roamingNetworkId, e.commitId, e.keyStatementDigest, e.treeRoot,
             evseId, meterSerialNumber, meterId, chargingStationId, key.id].some(id => typeof id !== "string" || !id.trim() || id.trim() !== id) ||
            (e.association === "historical-attestation" && (!Array.isArray(e.measurementTimes) || e.measurementTimes.length === 0 || !e.measurementTimes.every(instant))) ||
            (e.attestationValidUntil !== undefined && !instant(e.attestationValidUntil)))
            throw new Error("Invalid meter-key binding or mismatched association");
    }
    return copy;
}

function sourceFor(binding: IMeterKeyBinding, times: number[], policy: IMeterKeyTrustPolicy): IMeterKeySource {
    const e = binding.evidence;
    const spki = meterKeySpki(binding);
    const spkiSha256 = spki === undefined ? null : bytesToHex(sha256(hexToBytes(spki)));
    let revokedFrom: number | null = null;
    for (const entry of policy.revocations ?? []) {
        if (entry.spkiSha256 === spkiSha256 && (revokedFrom === null || entry.effectiveAt < revokedFrom))
            revokedFrom = entry.effectiveAt;
    }
    return {
        roamingNetworkId: e.roamingNetworkId, roamingNetworkOperatorId: e.roamingNetworkOperatorId,
        commitId: e.commitId, revision: e.revision, treeRoot: e.treeRoot, keyStatementDigest: e.keyStatementDigest,
        historicalStatementDigest: e.historicalStatementDigest ?? null, attestationValidUntil: e.attestationValidUntil ?? null,
        verifiedAt: e.verifiedAt, validUntil: e.validUntil, chargingStationId: binding.chargingStationId,
        meterId: binding.meterId, keyId: binding.key.id, spkiSha256, revokedFrom, measurementTimes: times
    };
}

type Requirements = Pick<IMeterKeyEvidence, "association" | "evaluatedAt" | "minimumOperators">;

/** Check every instant, including when a single signed document spans several timestamps. */
export function associationFailure(policy: Requirements, times: readonly number[],
                                   sources: readonly IMeterKeySource[]): MeterKeyTrustStatus | undefined {
    if (times.length === 0 || !Number.isSafeInteger(policy.minimumOperators) || policy.minimumOperators < 1)
        return "missing";
    const historical = policy.association === "historical-attestation";
    const votes = new Map(times.map(t => [t, new Set<string>()]));
    if (votes.size !== times.length) return "ambiguous";
    for (const source of sources) {
        if (source.spkiSha256 === null || source.roamingNetworkOperatorId.trim() === "") return "unsupported";
        if (source.verifiedAt > policy.evaluatedAt || source.validUntil < policy.evaluatedAt) return "evidence-expired";
        if (source.spkiSha256 !== sources[0]?.spkiSha256) return "key-conflict";
        const { revokedFrom, attestationValidUntil } = source;
        if (revokedFrom !== null && source.measurementTimes.some(t => (historical ? t : policy.evaluatedAt) >= revokedFrom))
            return "revoked";
        if (historical && attestationValidUntil !== null && source.measurementTimes.some(t => t > attestationValidUntil))
            return "evidence-expired";
        if (source.measurementTimes.length === 0) return "missing";
        for (const time of source.measurementTimes) {
            const operators = votes.get(time);
            if (!operators) return "record-conflict";
            if (operators.has(source.roamingNetworkOperatorId)) return "ambiguous";
            operators.add(source.roamingNetworkOperatorId);
        }
    }
    for (const operators of votes.values()) {
        if (operators.size === 0) return "missing";
        if (operators.size < policy.minimumOperators) return "insufficient-quorum";
    }
    return undefined;
}

export function summarizeMeterKeyTrust(evidence: IMeterKeyEvidence): MeterKeyTrustStatus {
    if (evidence.documents.length === 0) return "unsupported";
    const expected = evidence.association === "historical-attestation" ? "verified" : "current-only";
    return evidence.documents.find(d => d.status !== expected)?.status ?? expected;
}

/** The signed bytes and signed MS/CT/CI are checked again with the agreed key. No container-key fallback. */
export async function evaluateMeterKeyTrust(chargy: Chargy, session: IChargingSession, policy: IMeterKeyTrustPolicy,
                                            conflict: boolean): Promise<IMeterKeyEvidence> {
    const series = session.measurements ?? [];
    const meters = new Set(series.map(m => m.energyMeterId));
    const meter = meters.size === 1 ? series[0]?.energyMeterId ?? null : null;
    const base = {
        association: policy.association, evaluatedAt: policy.evaluatedAt, minimumOperators: policy.minimumOperators ?? 1,
        evseId: session.EVSEId ?? null, meterSerialNumber: meter
    };
    const unavailable = { ...base, documents: [] };
    if (session["@context"] !== ocmfSessionContext || meter === null) return unavailable;
    const groups = new Map<string, Map<IMeasurement, IMeasurement>>();
    for (const measurement of series) {
        for (const value of measurement.values) {
            const raw = (value as IOCMFMeasurementValue).ocmfDocument?.raw;
            if (typeof raw !== "string" || raw === "" || !instant(Date.parse(value.timestamp))) return unavailable;
            let group = groups.get(raw);
            if (!group) { group = new Map(); groups.set(raw, group); }
            let subset = group.get(measurement);
            if (!subset) { subset = { ...measurement, values: [] }; group.set(measurement, subset); }
            subset.values.push(value);
        }
    }

    const bindings = policy.bindings.filter(b => b.evseId === base.evseId && b.meterSerialNumber === meter);
    const documents: IMeterKeyDocumentCheck[] = [];
    for (const [raw, group] of groups) {
        const measurements = [...group.values()];
        const times = [...new Set(measurements.flatMap(m => m.values.map(v => Date.parse(v.timestamp))))];
        const sources: IMeterKeySource[] = [];
        let selected: IMeterKeyBinding | undefined;
        for (const binding of bindings) {
            const covered = policy.association === "current-snapshot" ? times :
                times.filter(t => binding.evidence.measurementTimes?.includes(t) === true);
            if (!covered.length) continue;
            sources.push(sourceFor(binding, covered, policy));
            selected ??= binding;
        }
        let status = conflict ? "key-conflict" as const : associationFailure(base, times, sources);
        let signaturesValid: boolean | null = null;
        if (!status && selected) {
            const binding = { ...selected, evidence: { ...selected.evidence, measurementTimes: times } };
            const check = await verifyOCMFSessionWithMeterKey(chargy, { ...session, measurements }, binding,
                { now: () => policy.evaluatedAt });
            status = check.status === "verified" && policy.association === "current-snapshot" ? "current-only" : check.status;
            if (check.signatureCount > 0) signaturesValid = check.signaturesValid;
        }
        documents.push({
            documentSha256: bytesToHex(sha256(new TextEncoder().encode(raw))),
            measurementTimes: times, status: status ?? "missing", signaturesValid, sources
        });
    }
    return { ...base, documents };
}
