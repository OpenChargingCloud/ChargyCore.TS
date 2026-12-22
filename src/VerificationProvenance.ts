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
import { bytesToHex } from "@noble/hashes/utils.js";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import { snapshotDCCTrustPolicy } from "./DCCVerification";
import { archiveWWCPPolicy } from "./WWCPPOIEvidence";
import { getSessionCostEvidence, getSessionSourceFile, type ISessionCostEvidence } from "./CTRSource";
import { verificationSources } from "./RecordVerification";
import type { IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import type { IVerificationReportOptions } from "./VerificationReport";
import type { IVerificationReport } from "./VerificationReportSchema";

export interface ICostEvidence extends ISessionCostEvidence {
    readonly sourceSha256: string;
    readonly valueSha256: string;
}

export interface IVerificationTrustProfile {
    readonly profile: "evqi-trust/v1";
    readonly configurationSha256: string;
    readonly association: "current-snapshot" | "historical-attestation" | null;
    readonly evaluatedAt: number | null;
    readonly anchors: readonly {
        readonly kind: "ev-key" | "meter-key" | "wwcp-root" | "wwcp-identity" | "wwcp-certificate" | "dcc-key";
        readonly sha256: string;
    }[];
}

type SourceDigest = { readonly path: string; readonly sha256: string };
type BuildInputs = {
    readonly sourceTreeSha256: string;
    readonly packageLockSha256: string;
    readonly dependencies: readonly { readonly purl: string; readonly integrity: string }[];
};
export interface IVerificationInventory extends BuildInputs {
    readonly sources: readonly SourceDigest[];
}
export type IVerificationComponents = BuildInputs & {
    readonly modules: readonly SourceDigest[];
    readonly bySession: readonly (readonly string[])[];
    readonly sha256: string;
};

// Supplied by the build and source test configuration. Never read a host
// filesystem, a network endpoint or a field of an imported CTR.
declare const __CHARGY_COMPONENTS__: IVerificationInventory;

function fingerprint(value: unknown): string {
    return bytesToHex(sha256(canonicalJSONBytes(value)));
}

function stripUndefined(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(stripUndefined);
    if (value !== null && typeof value === "object") {
        const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
        for (const [k, v] of Object.entries(value))
            if (v !== undefined) out[k] = stripUndefined(v);
        return out;
    }
    return value;
}

export function archivePolicy(options: IVerificationReportOptions, defaultRules: unknown): Uint8Array {
    const trust = options.meterKeyTrust;
    const meterKeyTrust = trust && "verifiers" in trust ? {
        ...trust, verifiers: trust.verifiers.map(v => ({
            verifier: "wwcp-poi/v1", policy: archiveWWCPPolicy(v)
        }))
    } : trust ?? null;
    const dccTrust = options.dccTrust === undefined ? undefined : snapshotDCCTrustPolicy(options.dccTrust);
    return canonicalJSONBytes(stripUndefined({
        validationRules: options.validationRules ?? defaultRules,
        evPublicKeys: options.evPublicKeys ?? null,
        meterKeyTrust,
        ...(dccTrust === undefined ? {} : { dccTrust })
    }));
}

// Fingerprint the authorization descriptor, including constraints and encoding.
// These are configuration identifiers, not portable SPKI fingerprints.
export function describeTrust(options: IVerificationReportOptions, rules: unknown): IVerificationTrustProfile {
    const anchors: IVerificationTrustProfile["anchors"][number][] = [];
    function add(kind: IVerificationTrustProfile["anchors"][number]["kind"], value: unknown): void {
        anchors.push({kind, sha256: fingerprint(stripUndefined(value))});
    }
    for (const key of options.evPublicKeys ?? []) add("ev-key", key);
    const trust = options.meterKeyTrust;
    if (trust && "verifiers" in trust) {
        for (const verifier of trust.verifiers) {
            const policy = archiveWWCPPolicy(verifier);
            add("wwcp-root", policy.trustAnchor);
            for (const id of policy.trustedIdentityKeyIds) add("wwcp-identity", id);
            for (const cert of policy.trustedCertificates ?? []) add("wwcp-certificate", cert);
        }
    }
    else if (trust) {
        for (const binding of trust.bindings) add("meter-key", binding.key);
    }
    if (options.dccTrust)
        for (const key of snapshotDCCTrustPolicy(options.dccTrust).trustedKeys) add("dcc-key", key);
    return {
        profile: "evqi-trust/v1", configurationSha256: bytesToHex(sha256(archivePolicy(options, rules))),
        association: trust?.association ?? null, evaluatedAt: trust?.evaluatedAt ?? null, anchors
    };
}

export function describeCosts(session: IChargingSession): readonly ICostEvidence[] {
    const evidence = getSessionCostEvidence(session);
    if (!evidence.length) return [];
    const source = getSessionSourceFile(session);
    if (!source?.data) throw new Error("Missing billing source");
    const sourceSha256 = bytesToHex(sha256(source.data instanceof Uint8Array ? source.data : new Uint8Array(source.data)));
    return evidence.map(item => ({
        ...item, sourceSha256,
        valueSha256: fingerprint(JSON.parse(JSON.stringify(session[item.field])))
    }));
}

export function describeComponents(sessions: readonly IChargingSession[]): IVerificationComponents {
    const {sources, ...build} = __CHARGY_COMPONENTS__;
    const bySession = sessions.map(session => [...verificationSources(session)].sort((a, b) => a < b ? -1 : a > b ? 1 : 0));
    const used = new Set(bySession.flat());
    const modules = sources.filter(item => used.has(item.path));
    if (modules.length !== used.size) throw new Error("Incomplete verification component inventory");
    const inventory = { ...build, modules, bySession };
    return { ...inventory, sha256: fingerprint(inventory) };
}

/** Compare against a separately authenticated build manifest. This does not authenticate the manifest. */
export function verifyReportComponents(report: IVerificationReport, inventory: IVerificationInventory): boolean {
    const components = report.software.components;
    if (!components) return false;
    const {sources, ...build} = inventory;
    const {sha256: digest, modules, bySession, ...reported} = components;
    const available = new Map(sources.map(s => [s.path, s.sha256]));
    return available.size === sources.length && fingerprint(sources) === build.sourceTreeSha256 &&
        fingerprint(build) === fingerprint(reported) && digest === fingerprint({...reported, modules, bySession}) &&
        modules.every(item => available.get(item.path) === item.sha256);
}
