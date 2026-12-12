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


import { checkpointReaders } from "./ReplayFacts";
import { sha256 } from "@noble/hashes/sha2.js";
import type * as WWCP from "@open-charging-cloud/wwcp-poi";
import { bytesToHex } from "@noble/hashes/utils.js";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import type { EvidenceVerifierResult, IPublicKeyEvidence, IPublicKeyEvidenceRequest, IPublicKeyEvidenceVerifier } from "./PublicKeyEvidence";

export const wwcpStationProofContext = "https://open.charging.cloud/contexts/wwcp/roamingNetwork/proof/v1";
export const wwcpHistoricalProofContext = "https://open.charging.cloud/contexts/wwcp/historicalMeterEvidence/v1";

/** Values in this policy come exclusively from the application. No automatic trust-on-first-use. */
export interface IWWCPPOIEvidencePolicy {
    readonly trustAnchor: string;
    readonly trustedIdentityKeyIds: readonly string[];
    /** A locally supplied statement takes precedence over any embedded bootstrap statement. */
    readonly keyStatementJSON?: string;
    readonly keyFormat?: "spki-der" | "cose-key";
    readonly meterId?: string;
    readonly keyId?: string;
    /** Exact WWCP key.algorithm required for every binding. Never used to choose between keys. */
    readonly keyAlgorithm?: string;
    readonly trustedCertificates?: readonly string[];
    readonly requireCertificateChain?: boolean;
    readonly historical?: {
        readonly requirePublication?: boolean;
        readonly requiredWitnesses?: number;
        readonly trustedWitnessesJSON?: string;
        readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: number }[];
    };
}

async function verifyWWCP(policy: IWWCPPOIEvidencePolicy, evidence: IPublicKeyEvidence,
                          request: IPublicKeyEvidenceRequest): Promise<EvidenceVerifierResult> {
    const historical = request.association === "historical-attestation";
    if (evidence.context !== (historical ? wwcpHistoricalProofContext : wwcpStationProofContext))
        return { status: "invalid", reason: "binding-mismatch" };
    if (!historical && policy.historical !== undefined)
        return { status: "unsupported", reason: "unsupported-policy" };

    let poi: typeof WWCP;
    try {
        poi = await import("@open-charging-cloud/wwcp-poi");
    } catch {
        return { status: "unsupported", reason: "provider-unavailable" };
    }
    const statement = policy.keyStatementJSON ?? evidence.keyStatementJSON;
    if (statement === undefined) return { status: "invalid", reason: "trust-rejected" };
    let context: ReturnType<typeof poi.TrustContext.create>;
    try {
        context = poi.TrustContext.create(
            poi.TrustAnchor.parse(policy.trustAnchor),
            poi.KeyStatement.parse(poi.parseJSON(statement)),
            { trustedIdentityKeyIds: policy.trustedIdentityKeyIds, at: request.evaluatedAt }
        );
    } catch {
        return { status: "invalid", reason: "trust-rejected" };
    }
    try {
        // Preserve the WWCP decimal representation when hashing the Merkle tree.
        const proof = poi.parseJSONObject(evidence.json);
        if (proof["@context"] !== evidence.context) return { status: "invalid", reason: "proof-rejected" };
        const selection = {
            evseId: request.evseId, meterSerialNumber: request.meterSerialNumber,
            keyFormat: policy.keyFormat ?? "spki-der", signatureMethod: request.signatureMethod,
            ...(policy.meterId === undefined ? {} : { meterId: policy.meterId }),
            ...(policy.keyId === undefined ? {} : { keyId: policy.keyId }),
            ...(policy.keyAlgorithm === undefined ? {} : { keyAlgorithm: policy.keyAlgorithm }),
            ...(policy.requireCertificateChain === undefined ? {} : { requireCertificateChain: policy.requireCertificateChain }),
            ...(policy.trustedCertificates === undefined ? {} : { trustedCertificates: policy.trustedCertificates })
        };
        // Also enforce the pin locally. Older providers ignore unknown selection fields.
        const checked = (result: Extract<EvidenceVerifierResult, { status: "verified" }>): EvidenceVerifierResult =>
            policy.keyAlgorithm !== undefined && result.bindings.some(b => b.key.algorithm !== policy.keyAlgorithm)
                ? { status: "invalid", reason: "binding-mismatch" }
                : result;
        if (!historical)
            return checked({ status: "verified", bindings: [poi.verifyMeterKey(context, proof, selection)] });

        const { trustedWitnessesJSON, ...requirements } = policy.historical ?? {};
        const history = {
            ...requirements,
            ...(trustedWitnessesJSON === undefined ? {} : { witnesses: poi.parseTrustedWitnesses(poi.parseJSON(trustedWitnessesJSON)) })
        };
        const result = poi.verifyHistoricalMeterEvidence(context, proof, {
            ...selection, measurementTimes: request.measurementTimes ?? []
        }, history);
        const accepted = checked({ status: "verified", bindings: result.bindings, publications: result.versions });
        // Only the built-in provider can supply this replay capability. Do not
        // infer successful signatures from the checkpoint's untrusted list.
        let parsed: ReturnType<typeof poi.parseHistoricalMeterEvidence> | undefined;
        checkpointReaders.set(accepted, index => {
            const id = result.versions[index]?.checkpointId;
            if (id == null || id === "") return undefined;
            parsed ??= poi.parseHistoricalMeterEvidence(proof);
            const version = parsed.versions[index];
            for (const entry of version?.checkpoints ?? []) {
                const checkpoint = poi.Checkpoint.parse(entry.checkpoint);
                if (checkpoint.id !== id) continue;
                return {
                    requiredWitnesses: history.requiredWitnesses ?? 0,
                    candidates: checkpoint.signatures.map(s => ({
                        role: s.role, signer: s.signer ?? null, signedAt: s.signedAt, keyId: s.keyId, algorithm: s.algorithm,
                        revokedFrom: history.revocations?.reduce<number | null>((earliest, r) =>
                            r.keyId === s.keyId ? Math.min(earliest ?? r.invalidFrom, r.invalidFrom) : earliest, null) ?? null
                    })),
                    verify(indices): { signedBy: readonly string[]; witnessedBy: readonly string[] } | null {
                        try {
                            const subset = checkpoint.withSignaturesOnly(checkpoint.signatures.filter((_, i) => indices.has(i)));
                            const quorum = poi.verifyAuthorizedCheckpoint(context, subset, entry.operator, history);
                            return { signedBy: quorum.signedBy, witnessedBy: quorum.witnessedBy };
                        } catch { return null; }
                    }
                };
            }
            return undefined;
        });
        return accepted;
    } catch {
        return { status: "invalid", reason: "proof-rejected" };
    }
}

const verifierPolicies = new WeakMap<IPublicKeyEvidenceVerifier, IWWCPPOIEvidencePolicy>();

/** Internal archive snapshot. A digest alone cannot reconstruct a custom verifier. */
export function archiveWWCPPolicy(verifier: IPublicKeyEvidenceVerifier): IWWCPPOIEvidencePolicy {
    const policy = verifierPolicies.get(verifier);
    if (!policy) throw new Error("VEP requires a serializable WWCP/POI verifier");
    return structuredClone(policy);
}

/** Lazy, offline WWCP/POI adapter. The published Chargy types have no WWCP/POI import. */
export function createWWCPPOIEvidenceVerifier(options: IWWCPPOIEvidencePolicy): IPublicKeyEvidenceVerifier {
    const policy = structuredClone(options);
    if (!policy.trustAnchor || !Array.isArray(policy.trustedIdentityKeyIds) || !policy.trustedIdentityKeyIds.length)
        throw new Error("WWCP/POI requires a local trust anchor and authorized identity keys");
    const policySha256 = bytesToHex(sha256(canonicalJSONBytes({
        verifier: "wwcp-poi/v1", policy: JSON.parse(JSON.stringify(policy)) as unknown
    })));
    const verifier = Object.freeze({
        supportedContexts: Object.freeze([wwcpStationProofContext, wwcpHistoricalProofContext]),
        policySha256,
        async verify(evidence: IPublicKeyEvidence, request: IPublicKeyEvidenceRequest): Promise<EvidenceVerifierResult> {
            return verifyWWCP(policy, evidence, request);
        }
    });
    verifierPolicies.set(verifier, policy);
    return verifier;
}
