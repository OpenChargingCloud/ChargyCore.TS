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

import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { CoseKey } from "@vanaheimr/cose";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import { instant, longTermKeyId, type EvidenceHash } from "./EvidenceTimestamps";
import { targetKey, timeRoundBytes, timeTargetsOf, verifyRoundCOSE, type TimeArchive, type ITimeTarget } from "./TimeRounds";
import { rfc3161KeyId, tsaPublicKey, verifyRFC3161Token } from "./RFC3161";
import type { PolicyTimeline, ICryptoAssessment } from "./LongTermPolicy";
import type { ILongTermVerificationReport, LongTermVerificationOptionsV3 } from "./LongTermVerification";

type Preservation = ILongTermVerificationReport["preservation"];
export interface ITimeQuorum {
    readonly required: number;
    readonly maxUncertaintyMs: number;
    readonly authorities: readonly {
        readonly keyId: string;
        readonly holder: string;
        readonly certificate?: Uint8Array;
        readonly policyOid?: string;
    }[];
}

interface Pin {
    holder: string;
    keyId: string;
    certificateSha256: string | null;
    policyOid: string | null;
}
interface Vote {
    format: "cose" | "rfc3161";
    keyId: string;
    holder: string;
    algorithm: string;
    tokenSha512: string;
    serial: string | null;
    issuedAt: number;
    uncertaintyMs: number;
}
export interface ITimeVote extends Vote {
    readonly earliest: ICryptoAssessment;
    readonly protectedUntil: ICryptoAssessment;
    readonly hashAtIssue: ICryptoAssessment["algorithm"];
    readonly hashAtHandover: ICryptoAssessment["algorithm"];
    readonly cmsHashAtIssue: ICryptoAssessment["algorithm"] | null;
    readonly cmsHashAtHandover: ICryptoAssessment["algorithm"] | null;
    readonly status: Preservation;
}
export interface ITimeRoundAssessment {
    readonly hash: EvidenceHash;
    readonly roundSha512: string;
    readonly targets: readonly ITimeTarget[];
    readonly votes: readonly ITimeVote[];
    readonly holders: readonly string[];
    readonly lower: number;
    readonly upper: number;
    readonly status: Preservation;
    readonly reason: "QUORUM_MET" | "TIME_CONFLICT" | "EXCESSIVE_UNCERTAINTY" | "FUTURE_TIME" | "NOT_YET_SETTLED" |
        "INSUFFICIENT_HOLDERS" | "PROTECTION_GAP" | "INCOMPLETE_HISTORY" | "ROUND_ORDER";
}
export interface ITimeDecision {
    readonly ruleId: "Time.Quorum" | "Time.Target" | "Time.Continuity";
    readonly ruleVersion: 1;
    readonly evidence: string;
    readonly result: string;
    readonly reason: string;
    readonly claimedAt?: number | null;
}
export interface ITimeEvidence {
    readonly timePolicy: { required: number; maxUncertaintyMs: number; authorities: readonly Pin[] };
    readonly timePolicySha256: string;
    readonly timeRounds: readonly ITimeRoundAssessment[];
    readonly timeDecisions: readonly ITimeDecision[];
}

function hash256(value: Uint8Array): string { return bytesToHex(sha256(value)); }

function assessVote(vote: Vote, timeline: PolicyTimeline, hash: EvidenceHash, until: number): ITimeVote {
    const start = vote.issuedAt - vote.uncertaintyMs;
    const earliest = timeline.assess(vote.algorithm, vote.keyId, start);
    const protectedUntil = timeline.assess(vote.algorithm, vote.keyId, until);
    const hashAtIssue = timeline.algorithmAt(hash, start), hashAtHandover = timeline.algorithmAt(hash, until);
    const cmsHashAtIssue = vote.format === "rfc3161" ? timeline.algorithmAt("SHA-256", start) : null;
    const cmsHashAtHandover = vote.format === "rfc3161" ? timeline.algorithmAt("SHA-256", until) : null;
    const algorithms = [earliest.algorithm, protectedUntil.algorithm, hashAtIssue, hashAtHandover, cmsHashAtIssue, cmsHashAtHandover];
    const keys = [earliest.key, protectedUntil.key];
    const status = algorithms.includes("forbidden") || keys.some(k => k === "revoked" || k === "expired" || k === "notYetValid")
        ? "broken" : algorithms.includes("unknown") || keys.some(k => k !== "valid")
        ? "unproven" : algorithms.includes("deprecated") ? "renewalRequired" : "preserved";
    return { ...vote, earliest, protectedUntil, hashAtIssue, hashAtHandover, cmsHashAtIssue, cmsHashAtHandover, status };
}

function count(votes: Vote[]): string[] {
    return [...new Set(votes.map(v => v.holder))].sort();
}

function assessRound(round: TimeArchive["rounds"][number], input: Vote[], timeline: PolicyTimeline,
                     policy: ITimeEvidence["timePolicy"], now: number, next: ITimeRoundAssessment | undefined): ITimeRoundAssessment {
    const { hash, targets } = round.request;
    const votes = input.map(v => assessVote(v, timeline, hash, next?.upper ?? now));
    const eligible = votes.filter(v => v.status === "preserved" || v.status === "renewalRequired");
    const holders = count(eligible);
    const considered = holders.length >= policy.required ? eligible : votes;
    const starts = considered.map(v => v.issuedAt - v.uncertaintyMs);
    const ends = considered.map(v => v.issuedAt + v.uncertaintyMs);
    // Intersection tests consistency only. Use the outer envelope for the
    // existence bound and handover, even when intervals overlap by just 1 ms.
    const lower = Math.min(...starts), upper = Math.max(...ends);
    const result = (status: Preservation, reason: ITimeRoundAssessment["reason"]): ITimeRoundAssessment =>
        ({ hash, targets, roundSha512: bytesToHex(sha512(round.raw)), votes, holders, lower, upper, status, reason });
    if (considered.some(v => v.uncertaintyMs > policy.maxUncertaintyMs)) return result("unproven", "EXCESSIVE_UNCERTAINTY");
    if (considered.some(v => v.issuedAt > now)) return result("broken", "FUTURE_TIME");
    if (Math.max(...starts) > Math.min(...ends)) return result("broken", "TIME_CONFLICT");
    if (next && upper >= next.lower) return result("broken", "ROUND_ORDER");
    // Stamped before now, but its uncertainty has not passed yet: too fresh to prove anything, not wrong.
    if (upper > now) return result("unproven", "NOT_YET_SETTLED");
    if (count(votes).length < policy.required) return result("unproven", "INSUFFICIENT_HOLDERS");
    if (count(votes.filter(v => v.status !== "broken")).length < policy.required) return result("broken", "PROTECTION_GAP");
    if (holders.length < policy.required) return result("unproven", "INCOMPLETE_HISTORY");
    return result(count(eligible.filter(v => v.status === "preserved")).length < policy.required
        ? "renewalRequired" : "preserved", "QUORUM_MET");
}

function authorityPins(options: LongTermVerificationOptionsV3, producers: CoseKey[]): {
    timePolicy: ITimeEvidence["timePolicy"]; keys: Map<string, CoseKey>; pins: Map<string, ITimeQuorum["authorities"][number]>
} {
    const { required, maxUncertaintyMs, authorities } = structuredClone(options.timeQuorum);
    if (!Number.isInteger(required) || required < 1 || required > 32 || !instant(maxUncertaintyMs) ||
        maxUncertaintyMs > 86400000 || authorities.length > 256) throw new Error("Invalid time quorum policy");
    const keys = new Map(options.timeAuthorities.map(key => [longTermKeyId(key), key]));
    const pins = new Map<string, ITimeQuorum["authorities"][number]>();
    const fingerprints = new Set(producers.map(key => hash256(key.publicKeyBytes())));
    const records: Pin[] = [];
    for (const pin of authorities) {
        const { holder, keyId, certificate, policyOid } = pin;
        if (typeof holder !== "string" || !holder.trim() || holder !== holder.trim() || holder.length > 256 || pins.has(keyId))
            throw new Error("Invalid or ambiguous time authority");
        const key = keys.get(keyId);
        let fingerprint: string;
        if (certificate !== undefined) {
            if (!(certificate instanceof Uint8Array) || key || typeof policyOid !== "string" || !policyOid ||
                rfc3161KeyId(certificate) !== keyId) throw new Error("Invalid TSA certificate pin");
            fingerprint = hash256(tsaPublicKey(certificate));
        } else {
            if (!key || policyOid !== undefined) throw new Error("Missing pinned COSE time key");
            fingerprint = hash256(key.publicKeyBytes());
        }
        if (fingerprints.has(fingerprint)) throw new Error("Repeated or non-independent time key");
        fingerprints.add(fingerprint);
        pins.set(keyId, pin);
        records.push({ keyId, holder, certificateSha256: certificate ? hash256(certificate) : null, policyOid: policyOid ?? null });
    }
    if (new Set(records.map(r => r.holder)).size < required) throw new Error("Unreachable time quorum");
    return { timePolicy: { required, maxUncertaintyMs, authorities: records }, keys, pins };
}

export async function verifyTimeRounds(archive: TimeArchive, timeline: PolicyTimeline,
                                       options: LongTermVerificationOptionsV3, producers: CoseKey[]):
    Promise<Omit<ITimeEvidence, "timeDecisions">> {
    const { timePolicy, keys, pins } = authorityPins(options, producers);
    const now = options.evaluatedAt;
    const timeRounds: ITimeRoundAssessment[] = [];
    // Work backwards. The next independently evidenced upper bound is the
    // last instant through which this round must still protect the archive.
    for (const round of archive.rounds.slice().reverse()) {
        const votes: Vote[] = [];
        for (const token of round.tokens) {
            const { keyId, format, bytes } = token;
            const pin = pins.get(keyId);
            if (!pin) throw new Error("Unknown time authority");
            const vote = { keyId, holder: pin.holder, format, tokenSha512: bytesToHex(sha512(bytes)) };
            if (format === "rfc3161") {
                if (!pin.certificate || pin.policyOid === undefined) throw new Error("Unpinned TSA");
                const stamp = await verifyRFC3161Token(bytes, timeRoundBytes(round.request), pin.certificate, pin.policyOid);
                if (stamp.hash !== round.request.hash) throw new Error("Wrong TSA digest");
                votes.push({ ...vote, issuedAt: stamp.issuedAt, uncertaintyMs: stamp.uncertaintyMs,
                    serial: stamp.serial, algorithm: stamp.algorithm });
            } else {
                const key = keys.get(keyId);
                if (!key) throw new Error("Missing COSE key");
                votes.push({ ...vote, ...verifyRoundCOSE(round.request, token, key), serial: null });
            }
        }
        timeRounds.unshift(assessRound(round, votes, timeline, timePolicy, now, timeRounds[0]));
    }
    return { timePolicy, timePolicySha256: hash256(canonicalJSONBytes(timePolicy)), timeRounds };
}

export function timeDecisions(rounds: readonly ITimeRoundAssessment[], preservation: Preservation,
                              replay: Parameters<typeof timeTargetsOf>[0]): ITimeDecision[] {
    const times = new Map<string, number | null>();
    for (const row of replay.signatures)
        times.set("/sessions/" + String(row.session) + row.path, row.atEvent?.at ?? null);
    for (const row of replay.measurements) times.set(row.pointer, row.atMeasurement?.at ?? null);
    const valid = new Set(timeTargetsOf(replay).map(targetKey));
    const decisions: ITimeDecision[] = [];
    const supported = preservation === "preserved" || preservation === "renewalRequired";
    for (const [i, round] of rounds.entries()) {
        const pointer = "/timeRounds/" + String(i);
        decisions.push({ ruleId: "Time.Quorum", ruleVersion: 1, evidence: pointer, result: round.status, reason: round.reason });
        for (const [j, target] of round.targets.entries()) {
            if (!valid.has(targetKey(target))) throw new Error("Unknown or substituted time target");
            const claimedAt = times.get("/sessions/" + String(target.session) + target.path) ?? null;
            const conflict = supported && claimedAt !== null && claimedAt > (rounds[0]?.upper ?? round.upper);
            decisions.push({ ruleId: "Time.Target", ruleVersion: 1, evidence: pointer + "/targets/" + String(j), claimedAt,
                result: conflict ? "chronologyConflict" : supported ? "supported" : "unproven",
                reason: conflict ? "EVENT_AFTER_PROOF" : supported ? "REPLAY_MATCH" : "NO_CONTINUITY" });
        }
    }
    decisions.push({ ruleId: "Time.Continuity", ruleVersion: 1, evidence: "/preservation", result: preservation,
        reason: !rounds.length ? "NO_QUORUM_PROOF" : supported ? "CONTINUOUS" : "NO_CONTINUITY" });
    return decisions;
}
