/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import type { IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import { SessionVerificationResult, VerificationResult } from "./interfaces/chargyInterfaces";
import type { IEVSignaturesResult } from "./EVSignaturePolicy";
import type { ICryptoAssessment, PolicyTimeline } from "./LongTermPolicy";
import { instant } from "./EvidenceTimestamps";
import { asJSONObject, parseJSONWithoutDuplicateKeys, signedTextFromBase64 } from "./interfaces/chargyLib";
import { signedScopes, checkpointReaders, receiptScope, signatureMaterial, type CheckpointCandidate } from "./ReplayFacts";

type Role = "meter" | "stationSession" | "chargingStation" | "electricVehicle" | "stationCountersignature";
type Status = "supported" | "unproven" | "rejected" | "chronologyConflict";

/** External, role-specific assignment, with an exclusive upper bound. */
export interface IHistoricalBinding {
    readonly profile: string;
    readonly role: Role;
    readonly subject: string;
    readonly keyId: string;
    readonly validFrom: number;
    readonly validUntil: number;
}

export interface ISignatureHistoryOptions {
    readonly bindings: readonly IHistoricalBinding[];
}

interface Timeline {
    readonly atEvent: ICryptoAssessment | null;
    readonly atProof: ICryptoAssessment | null;
    readonly atEvaluation: ICryptoAssessment;
}

export interface IHistoricalSignature extends Timeline {
    readonly session: number;
    readonly path: string;
    readonly profile: string;
    readonly role: Role | "unknown";
    readonly subject: string | null;
    readonly keyId: string | null;
    readonly algorithm: string;
    readonly payloadSha256: string | null;
    readonly signature: string;
    readonly authorization: "authorized" | "unproven" | "rejected";
    readonly binding: number | null;
    readonly historicalStatus: Status;
    readonly reason: string;
}

export interface IHistoricalPublication {
    readonly session: number;
    readonly check: number;
    readonly commitId: string;
    readonly checkpointId: string | null;
    readonly requiredWitnesses: number | null;
    readonly candidates: readonly (CheckpointCandidate & Timeline & { eligibility: Status })[];
    readonly signedBy: readonly string[];
    readonly witnessedBy: readonly string[];
    readonly historicalStatus: Status;
}

const roles = new Set(["meter", "stationSession", "chargingStation", "electricVehicle", "stationCountersignature"]);

function bindingKey(row: Pick<IHistoricalSignature, "profile" | "role" | "subject" | "keyId">): string {
    return JSON.stringify([row.profile, row.role, row.subject, row.keyId]);
}

function time(value: unknown): number | null {
    if (typeof value !== "string") return null;
    const match = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:?\d\d)$/u.exec(value);
    if (!match) return null;
    const date = new Date(String(match[1]) + "T00:00:00Z");
    if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== match[1]) return null;
    const at = Date.parse(value);
    return instant(at) ? at : null;
}

// ChargePoint signs the original JSON. A surrounding CTR can supply different
// station or time fields, so only use the signed claims as authorization inputs.
function sessionScope(source: IChargingSession): { subject: string; at: number } | undefined {
    try {
        const raw = asJSONObject(parseJSONWithoutDuplicateKeys(signedTextFromBase64(source.original ?? "").replace(/^\ufeff/u, "")));
        if (!raw) return undefined;
        const info = asJSONObject(raw["additional_info"]) ?? raw;
        const mac = info["station_mac"], outlet = info["outlet"];
        if (typeof mac !== "string" || !mac || typeof outlet !== "number" || !Number.isSafeInteger(outlet)) return undefined;
        const subject = mac + "-" + String(outlet);
        const at = time(source.end);
        if (at === null || subject !== source.EVSEId) return undefined;
        if (info === raw) return raw["end_time"] === at / 1000 ? { subject, at } : undefined;
        for (const list of [raw["energy"], raw["parking"]])
            if (Array.isArray(list) && list.some((item: unknown) => asJSONObject(item)?.["end_time_utc"] === at / 1000))
                return { subject, at };
    } catch { /* No unambiguous signed identity and time. */ }
    return undefined;
}

function statusOf(history: Timeline): Status {
    const { atEvent, atProof, atEvaluation } = history;
    if (!atEvent) return "unproven";
    if (atEvent.at > (atProof ?? atEvaluation).at) return "chronologyConflict";
    if ([atEvent, atProof].some(p => p !== null && (p.algorithm === "forbidden" ||
        p.key === "revoked" || p.key === "expired" || p.key === "notYetValid"))) return "rejected";
    return atEvent.algorithm === "acceptable" && atEvent.key === "valid" &&
        atProof?.algorithm === "acceptable" && atProof.key === "valid" ? "supported" : "unproven";
}

type Claim = Pick<IHistoricalSignature, "session" | "path" | "profile" | "role" | "subject" |
    "keyId" | "algorithm" | "payloadSha256" | "signature" | "authorization">;

/** One instance per replay. Never reconstruct signer identity from an archived result. */
export class SignatureHistory {
    readonly options: ISignatureHistoryOptions;
    readonly signatures: IHistoricalSignature[] = [];
    readonly publications: IHistoricalPublication[] = [];
    private readonly windows = new Map<string, { index: number; row: IHistoricalBinding }[]>();
    assessedReadings = 0;

    constructor(options: ISignatureHistoryOptions, private readonly policy: PolicyTimeline,
                private readonly now: number, private readonly proof: number | null) {
        this.options = structuredClone(options);
        const rows = this.options.bindings;
        if (Object.keys(this.options).length !== 1 || !Array.isArray(this.options.bindings))
            throw new Error("Missing historical bindings");
        for (const [i, row] of rows.entries()) {
            if (Object.keys(row).length !== 6 || !roles.has(row.role) ||
                typeof row.subject !== "string" || !row.subject.trim() ||
                typeof row.profile !== "string" || !row.profile.trim() ||
                typeof row.keyId !== "string" || !/^[0-9a-f]{64}$/u.test(row.keyId) ||
                !instant(row.validFrom) || !instant(row.validUntil) || row.validUntil <= row.validFrom)
                throw new Error("Invalid historical binding");
            const key = bindingKey(row);
            const list = this.windows.get(key) ?? [];
            list.push({ index: i, row });
            this.windows.set(key, list);
        }
        for (const indices of this.windows.values()) {
            indices.sort((a, b) => a.row.validFrom - b.row.validFrom);
            let until = -Infinity;
            for (const { row } of indices) {
                if (row.validFrom < until) throw new Error("Ambiguous historical binding");
                until = row.validUntil;
            }
        }
    }

    private timeline(algorithm: string, key: string | null, at: number | null, revoked: number | null = null): Timeline {
        const assess = (t: number): ICryptoAssessment => this.policy.assess(algorithm, key, t, revoked);
        return { atEvent: at === null ? null : assess(at), atProof: this.proof === null ? null : assess(this.proof),
            atEvaluation: assess(this.now) };
    }

    private add(claim: Claim, at: number | null, primary?: readonly Status[]): Status {
        const timeline = this.timeline(claim.algorithm, claim.keyId, at);
        const binding = this.windows.get(bindingKey(claim))?.find(({ row }) => {
            return at !== null && at >= row.validFrom && at < row.validUntil;
        })?.index ?? null;
        let status = statusOf(timeline);
        let reason: string = status;
        if (claim.signature === "unknownPublicKey" || claim.signature === "unsupportedAlgorithm") {
            status = "unproven";
            reason = claim.signature;
        } else if (claim.signature !== "validSignature" || claim.authorization === "rejected") {
            status = "rejected";
            reason = claim.signature !== "validSignature" ? "signature-failed" : "role-rejected";
        } else if (primary?.some(s => s === "rejected" || s === "chronologyConflict") === true) {
            status = "rejected";
            reason = "primary-rejected";
        } else if (status === "supported") {
            if (claim.authorization !== "authorized") reason = "role-unproven";
            else if (binding === null) reason = "missing-binding";
            else if (primary && (!primary.length || primary.some(s => s !== "supported"))) reason = "primary-unproven";
            if (reason !== "supported") status = "unproven";
        } else if (status === "unproven") {
            reason = at === null ? "missing-time" : this.proof === null ? "missing-proof" : "incomplete-history";
        } else if (status === "rejected") reason = "invalid-history";
        const authorization = binding === null && claim.authorization === "authorized" ? "unproven" : claim.authorization;
        this.signatures.push({ ...claim, ...timeline, authorization, binding, historicalStatus: status, reason });
        return status;
    }

    private receipts(session: number, path: string, receipt: {
        signatureVerification: IEVSignaturesResult; countersignatureVerification?: IEVSignaturesResult | undefined
    }): void {
        const assess = (verification: IEVSignaturesResult, primary?: readonly Status[]): Status[] =>
            verification.signatures.map((math, i) => {
                const scope = receiptScope.get(math);
                const material = signatureMaterial.get(math);
                if (!scope) return "unproven";
                return this.add({
                    session, path: path + (primary ? "/stationCountersignatures/" : "/signatures/") + String(i),
                    role: scope.role, profile: scope.profile, subject: scope.subject,
                    signature: math.status, algorithm: math.algorithm ?? "", keyId: material?.keyId ?? null,
                    payloadSha256: material?.payloadSha256 ?? null,
                    authorization: verification.assessments[i]?.authorization ?? "unproven"
                }, time(scope.timestamp), primary);
            });
        const primary = assess(receipt.signatureVerification);
        if (receipt.countersignatureVerification) assess(receipt.countersignatureVerification, primary);
    }

    private checkpoints(session: number, source: IChargingSession): void {
        const checks = source.verificationResult?.dimensions?.proofChecks ?? [];
        for (const [check, row] of checks.entries()) {
            for (const [i, publication] of row.publications.entries()) {
                const reader = checkpointReaders.get(row)?.(i);
                const eligible = new Set<number>(), possible = new Set<number>();
                const candidates = (reader?.candidates ?? []).map((s, j) => {
                    const timeline = this.timeline(s.algorithm, s.keyId, s.signedAt, s.revokedFrom);
                    const eligibility = statusOf(timeline);
                    if (eligibility === "supported") eligible.add(j);
                    if (eligibility === "unproven" || eligibility === "supported") possible.add(j);
                    return { ...s, ...timeline, eligibility };
                });
                const quorum = reader?.verify(eligible);
                const status = quorum ? "supported" : !reader || reader.verify(possible) ? "unproven" : "rejected";
                this.publications.push({ session, check, commitId: publication.commitId, checkpointId: publication.checkpointId,
                    requiredWitnesses: reader?.requiredWitnesses ?? null, candidates,
                    signedBy: quorum?.signedBy ?? [], witnessedBy: quorum?.witnessedBy ?? [], historicalStatus: status });
            }
        }
    }

    collect(sessions: readonly IChargingSession[]): void {
        for (const [session, source] of sessions.entries()) {
            this.checkpoints(session, source);
            const material = signatureMaterial.get(source);
            if (material && source.verificationResult?.status === SessionVerificationResult.ValidSignature) {
                const scope = sessionScope(source);
                this.add({ session, path: "/signature", ...material, subject: scope?.subject ?? null,
                    role: "stationSession", signature: "validSignature", authorization: "authorized" }, scope?.at ?? null);
            }
            for (const [m, measurement] of (source.measurements ?? []).entries()) {
                for (const [r, value] of measurement.values.entries()) {
                    if (value.result?.status !== VerificationResult.ValidSignature) continue;
                    const signed = signatureMaterial.get(value.result);
                    if (!signed) continue;
                    const scope = signedScopes.get(value.result);
                    const at = time(value.timestamp);
                    const matches = !scope || (scope.subject === measurement.energyMeterId &&
                        (scope.at === undefined || scope.at === at));
                    this.assessedReadings++;
                    this.add({ session, path: "/measurements/" + String(m) + "/values/" + String(r),
                        ...signed, role: "meter", subject: scope?.subject ?? measurement.energyMeterId, signature: "validSignature",
                        authorization: matches ? "authorized" : "rejected" }, at);
                }
            }
            const ev = source.evVerificationResult;
            if (!ev) continue;
            ev.evMeasurementResults.forEach((series, i) => { series.valueResults.forEach(v => { this.receipts(session, "/evMeasurements/" + String(i) + "/values/" + String(v.index), v); }); });
            ev.clockComparisonResults.forEach((series, i) => { series.valueResults.forEach(v => { this.receipts(session, "/clockComparisons/" + String(i) + "/values/" + String(v.index), v); }); });
            ev.evConfirmationResults?.forEach(v => { this.receipts(session, "/evConfirmations/" + String(v.index), v); });
            ev.scheduledReadingResults?.forEach(v => { this.receipts(session, "/scheduledReadingRequests/" + String(v.index), v); });
            ev.controlPilotResult?.events.forEach((v, i) => { this.receipts(session, "/controlPilotResult/events/" + String(i), v); });
        }
    }
}
