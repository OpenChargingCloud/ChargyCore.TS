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

import { instant } from "./EvidenceTimestamps";

/** All cutoffs are UTC Unix milliseconds. A missing algorithm or key has unknown status. */
export interface IAlgorithmHistory {
    readonly algorithm: string;
    readonly validFrom: number;
    readonly deprecatedFrom: number | null;
    readonly forbiddenFrom: number | null;
}

export interface IKeyHistory {
    /** Hexadecimal COSE public-key thumbprint or OCMF SPKI SHA-256. */
    readonly keyId: string;
    readonly validFrom: number;
    readonly validUntil: number;
    readonly revokedFrom: number | null;
    /** Last instant covered by the locally authenticated revocation information. */
    readonly checkedThrough: number;
}

export interface ILongTermPolicy {
    readonly id: string;
    readonly version: number;
    readonly algorithms: readonly IAlgorithmHistory[];
    readonly keys: readonly IKeyHistory[];
}

export interface ICryptoAssessment {
    readonly at: number;
    readonly algorithm: "acceptable" | "deprecated" | "forbidden" | "unknown";
    readonly key: "valid" | "notYetValid" | "expired" | "revoked" | "unknown" | "stale";
}

function isNonEmptyString(value: unknown): value is string {
    return typeof value === "string" && value.trim().length > 0;
}

/** Monotone retirement timelines make endpoint checks sufficient between renewals. */
export class PolicyTimeline {
    readonly policy: ILongTermPolicy;
    private readonly algorithms = new Map<string, IAlgorithmHistory>();
    private readonly keys = new Map<string, IKeyHistory>();

    constructor(input: ILongTermPolicy) {
        this.policy = structuredClone(input);
        const { id, version, algorithms, keys } = this.policy;
        if (Object.keys(this.policy).length !== 4 || !Array.isArray(algorithms) || !Array.isArray(keys) ||
            !isNonEmptyString(id) || !Number.isSafeInteger(version) || version < 1)
            throw new Error("Invalid long-term policy identifier or version");
        for (const rule of this.policy.algorithms) {
            const { algorithm, validFrom, deprecatedFrom, forbiddenFrom } = rule;
            if (Object.keys(rule).length !== 4 || !isNonEmptyString(algorithm) || this.algorithms.has(algorithm) || !instant(validFrom) ||
                (deprecatedFrom !== null && (!instant(deprecatedFrom) || deprecatedFrom < validFrom)) ||
                (forbiddenFrom !== null && (!instant(forbiddenFrom) || forbiddenFrom < (deprecatedFrom ?? validFrom))))
                throw new Error("Invalid or duplicate algorithm timeline");
            this.algorithms.set(algorithm, rule);
        }
        for (const history of this.policy.keys) {
            const { keyId, validFrom, validUntil, revokedFrom, checkedThrough } = history;
            if (Object.keys(history).length !== 5 || !/^[0-9a-f]{64}$/.test(keyId) || this.keys.has(keyId) ||
                !instant(validFrom) || !instant(validUntil) || validFrom >= validUntil ||
                !instant(checkedThrough) || (revokedFrom !== null && !instant(revokedFrom)))
                throw new Error("Invalid or duplicate key history");
            this.keys.set(keyId, history);
        }
    }

    algorithmAt(name: string, at: number): ICryptoAssessment["algorithm"] {
        const rule = this.algorithms.get(name);
        if (!rule) return "unknown";
        if (at < rule.validFrom || (rule.forbiddenFrom !== null && at >= rule.forbiddenFrom)) return "forbidden";
        return rule.deprecatedFrom !== null && at >= rule.deprecatedFrom ? "deprecated" : "acceptable";
    }

    private keyAt(id: string | null, at: number, evidenceRevocation: number | null): ICryptoAssessment["key"] {
        if (evidenceRevocation !== null && at >= evidenceRevocation) return "revoked";
        const key = id === null ? undefined : this.keys.get(id);
        if (!key) return "unknown";
        if (key.revokedFrom !== null && at >= key.revokedFrom) return "revoked";
        if (at < key.validFrom) return "notYetValid";
        if (at >= key.validUntil) return "expired";
        return at > key.checkedThrough ? "stale" : "valid";
    }

    assess(name: string, keyId: string | null, at: number, revokedFrom: number | null = null): ICryptoAssessment {
        return { at, algorithm: this.algorithmAt(name, at), key: this.keyAt(keyId, at, revokedFrom) };
    }
}
