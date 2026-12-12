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
import type { IChargeTransparencyRecord, IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import { asJSONObject } from "./interfaces/chargyLib";
import { ocmfSessionContext } from "./SessionVerification";
import { snapshotMeterKeyPolicy, type IMeterKeyTrustPolicy } from "./MeterKeyTrust";
import type { IMeterKeyBinding } from "./MeterKeyVerification";
import { verifyPublicKeyEvidence, type IPublicKeyEvidenceVerifier, type IEvidencePublication } from "./PublicKeyEvidence";

export interface IEmbeddedEvidencePolicy extends Omit<IMeterKeyTrustPolicy, "bindings"> {
    readonly verifiers: readonly IPublicKeyEvidenceVerifier[];
}

export type MeterKeyPolicy = IMeterKeyTrustPolicy | IEmbeddedEvidencePolicy;

export function snapshotKeyPolicy(policy: MeterKeyPolicy): MeterKeyPolicy {
    if (!("verifiers" in policy)) return snapshotMeterKeyPolicy(policy);
    if ("bindings" in policy) throw new Error("Cannot mix pre-authorized bindings with embedded proofs");
    const { verifiers, ...settings } = policy;
    snapshotMeterKeyPolicy({ ...settings, bindings: [] });
    return { ...structuredClone(settings), verifiers: verifiers.map(v => {
        if (!/^[0-9a-f]{64}$/.test(v.policySha256)) throw new Error("Missing verifier policy digest");
        return { supportedContexts: [...v.supportedContexts], policySha256: v.policySha256, verify: v.verify.bind(v) };
    }) };
}

export interface IProofCheck {
    readonly location: "record" | "session";
    readonly context: string | null;
    readonly evidenceSha256: string | null;
    readonly verifierPolicySha256: string | null;
    readonly status: "verified" | "invalid" | "unsupported";
    readonly reason: string | null;
    readonly commitIds: readonly string[];
    readonly publications: readonly (Omit<IEvidencePublication, "checkpointId"> & { readonly checkpointId: string | null })[];
}

interface EmbeddedProof {
    location: IProofCheck["location"];
    json: string;
    statement?: string;
    network?: string;
    error?: string;
}

export type ProofIndex = WeakMap<IChargingSession, EmbeddedProof[]>;

const sessionContext = "https://open.charging.cloud/contexts/chargy/poiEvidence/v1";

/** Associate before merging files, by the original session object, never by file-global IDs. */
export function indexEmbeddedProofs(input: unknown, record: IChargeTransparencyRecord, originals: WeakMap<object, string>,
                                    index: ProofIndex, policy: IEmbeddedEvidencePolicy): void {
    const sessions = record.chargingSessions ?? [];
    const raw = (value: unknown): string => typeof value === "string" ? value :
        value !== null && typeof value === "object" ? originals.get(value) ?? "" : "";
    for (const session of sessions) {
        const proofs: EmbeddedProof[] = [];
        index.set(session, proofs);
        for (const location of ["record", "session"] as const) {
            const container = asJSONObject(location === "record" ? input : session);
            if (!container) continue;
            const direct = container["publicKeyEvidence"];
            if (direct !== undefined) {
                if (!Array.isArray(direct) || (location === "record" && sessions.length !== 1))
                    proofs.push({ location, json: "", error: "ambiguous-session" });
                else for (const item of direct) proofs.push({ location, json: raw(item) });
            }
            const value = container["poiEvidence"];
            if (value === undefined) continue;
            const wrapper = asJSONObject(value);
            const id = wrapper?.["sessionId"];
            if (location === "record" && sessions.length > 1) {
                if (typeof id !== "string" || sessions.filter(s => s["@id"] === id).length !== 1) {
                    proofs.push({ location, json: raw(value), error: "ambiguous-session" });
                    continue;
                }
                if (id !== session["@id"]) continue;
            }
            const network = wrapper?.["roamingNetworkId"];
            if (wrapper?.["@context"] !== sessionContext || wrapper["EVSEId"] !== session.EVSEId ||
                (id !== undefined && id !== session["@id"]) || (network !== undefined && typeof network !== "string")) {
                proofs.push({ location, json: raw(value), error: "wrapper-mismatch" });
                continue;
            }
            const key = policy.association === "historical-attestation" ? "historicalEvidence" : "chargingStationProof";
            const proof = wrapper[key];
            if (proof === undefined) continue;
            const bootstrap = asJSONObject(wrapper["bootstrap"]);
            const statement = asJSONObject(bootstrap?.["keyStatement"])?.["keyStatement"];
            proofs.push({ location, json: raw(proof),
                ...(statement === undefined ? {} : { statement: raw(statement) }),
                ...(network === undefined ? {} : { network }) });
        }
    }
}

export function evidenceFailure(checks: readonly IProofCheck[]): "invalid-evidence" | "unsupported" | undefined {
    if (checks.some(c => c.status === "invalid")) return "invalid-evidence";
    if (checks.some(c => c.status === "unsupported")) return "unsupported";
    return undefined;
}

export async function resolveEmbeddedProofs(session: IChargingSession, proofs: readonly EmbeddedProof[],
    policy: IEmbeddedEvidencePolicy): Promise<{ policy: IMeterKeyTrustPolicy; checks: IProofCheck[] }> {
    const { verifiers, ...settings } = policy;
    const checks: IProofCheck[] = [];
    const bindings: IMeterKeyBinding[] = [];
    const series = session.measurements ?? [];
    const meters = new Set(series.map(m => m.energyMeterId));
    const meter = series[0]?.energyMeterId;
    const measurementTimes = [...new Set(series.flatMap(m => m.values.map(v => Date.parse(v.timestamp))))];
    for (const proof of proofs) {
        let context: string | null = null;
        try {
            const value = asJSONObject(JSON.parse(proof.json))?.["@context"];
            if (typeof value === "string") context = value;
        } catch { /* The dispatcher returns invalid-json. */ }
        const providers = verifiers.filter(v => context !== null && v.supportedContexts.includes(context));
        const metadata = {
            location: proof.location, context,
            evidenceSha256: proof.json === "" ? null : bytesToHex(sha256(new TextEncoder().encode(proof.json))),
            verifierPolicySha256: providers.length === 1 ? providers[0]?.policySha256 ?? null : null
        };
        if (proof.error !== undefined || session["@context"] !== ocmfSessionContext ||
            meters.size !== 1 || meter === undefined || meter === "" || session.EVSEId == null || session.EVSEId === "") {
            checks.push({ ...metadata, status: proof.error !== undefined ? "invalid" : "unsupported",
                reason: proof.error ?? "unsupported-session", commitIds: [], publications: [] });
            continue;
        }
        const result = await verifyPublicKeyEvidence(proof.json, {
            evseId: session.EVSEId, meterSerialNumber: meter, measurementTimes, signatureMethod: "OCMF",
            association: settings.association, evaluatedAt: settings.evaluatedAt,
            ...(proof.network === undefined ? {} : { roamingNetworkId: proof.network })
        }, verifiers, proof.statement);
        if (result.status !== "verified") {
            checks.push({ ...metadata, status: result.status, reason: result.reason, commitIds: [], publications: [] });
            continue;
        }
        const accepted = result.meterKeyTrust.bindings;
        bindings.push(...accepted);
        checks.push(carryCheckpointReader(result, { ...metadata, status: "verified", reason: null,
            commitIds: [...new Set(accepted.map(b => b.evidence.commitId))],
            publications: (result.publications ?? []).map(p => ({ ...p, checkpointId: p.checkpointId ?? null })) } as const));
    }
    return { policy: { ...settings, bindings: evidenceFailure(checks) ? [] : bindings }, checks };
}
