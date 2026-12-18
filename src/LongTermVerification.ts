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
import { bytesEqual, CoseSign1, type CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import { canonicalJSONBytes, canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { replayWithSessions, type EvidenceReplayOptions } from "./VerificationEvidencePackage";
import { SignatureHistory, type IHistoricalPublication, type IHistoricalSignature, type ISignatureHistoryOptions } from "./SignatureHistory";
export type { IHistoricalPublication, IHistoricalSignature, IHistoricalBinding, ISignatureHistoryOptions } from "./SignatureHistory";
import { signEvidencePayload, verifyEvidencePayload } from "./EvidenceCose";
import type { IVerificationReport } from "./VerificationReportSchema";
import { evidenceTimestampContentType, instant, longTermKeyId, readEvidenceChain, type EvidenceHash } from "./EvidenceTimestamps";
import { evidenceEndorsementContentType } from "./EvidenceEndorsementFormat";
import { readTimeArchive } from "./TimeRounds";
import { tsaCoseKey } from "./RFC3161";
import { timeDecisions, verifyTimeRounds, type ITimeEvidence, type ITimeQuorum } from "./TimeQuorum";
export type { ITimeEvidence, ITimeQuorum, ITimeRoundAssessment, ITimeVote, ITimeDecision } from "./TimeQuorum";
import { PolicyTimeline, type ILongTermPolicy, type ICryptoAssessment } from "./LongTermPolicy";
import { MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";

export const longTermReportContext = "https://open.charging.cloud/contexts/evqi/longTermVerification/v1";
export const longTermReportContextV2 = "https://open.charging.cloud/contexts/evqi/longTermVerification/v2";
export const longTermReportContextV3 = "https://open.charging.cloud/contexts/evqi/longTermVerification/v3";
export const longTermReportContextV4 = "https://open.charging.cloud/contexts/evqi/longTermVerification/v4";
export const longTermReportContentType = "application/vnd.openchargingcloud.evqi-long-term-verification+cbor";

export type LongTermVerificationOptions = EvidenceReplayOptions & {
    readonly evaluatedAt: number;
    readonly policy: ILongTermPolicy;
    readonly timeAuthorities: readonly CoseKey[];
    /** Pin a previously recorded head to detect a rollback to a valid shorter chain. */
    readonly expectedArchiveSha512?: string;
};

export type LongTermVerificationOptionsV2 = LongTermVerificationOptions & { readonly history: ISignatureHistoryOptions };

export type LongTermVerificationOptionsV3 = LongTermVerificationOptionsV2 & { readonly timeQuorum: ITimeQuorum };

/**
 * An unsigned package, such as one a web application created. Only a time
 * quorum can give such a package time evidence; the report says nothing about
 * who produced it.
 */
export type LongTermVerificationOptionsV4 = LongTermVerificationOptionsV3 & {
    readonly trust: { readonly allowUnsigned: true; readonly trustedManifestSigner?: never; readonly trustedReportSigner?: CoseKey };
};

type Preservation = "unproven" | "preserved" | "renewalRequired" | "broken";
interface ISignatureHistory {
    readonly signature: "valid";
    readonly keyId: string | null;
    readonly algorithm: string;
    readonly atProof: ICryptoAssessment | null;
    readonly atEvaluation: ICryptoAssessment;
}
export interface ITimestampAssessment {
    readonly signature: "valid";
    readonly keyId: string;
    readonly algorithm: string;
    readonly hash: EvidenceHash;
    readonly tokenSha512: string;
    readonly issued: ICryptoAssessment;
    readonly protectedUntil: ICryptoAssessment;
    readonly hashAtIssue: ICryptoAssessment["algorithm"];
    readonly hashAtHandover: ICryptoAssessment["algorithm"];
    readonly status: Preservation;
}
export interface IHistoricalMeasurement extends ISignatureHistory {
    /** Pointer into the replayed report. Only verified OCMF readings expose signature algorithms. */
    readonly pointer: string;
    readonly documentSha256: string;
    readonly authorization: string;
    readonly atMeasurement: ICryptoAssessment | null;
    readonly evidenceRevokedFrom: number | null;
    readonly historicalStatus: "supported" | "rejected" | "unproven" | "chronologyConflict";
}
export interface ILongTermVerificationReport {
    readonly "@context": typeof longTermReportContext;
    readonly evaluatedAt: number;
    readonly policy: ILongTermPolicy;
    readonly policySha256: string;
    readonly archiveSha512: string;
    readonly packageSha512: string;
    readonly originalReportSha256: string;
    readonly replayReportSha256: string;
    readonly reproduced: boolean;
    readonly reportMatches: boolean;
    readonly policyMatches: boolean;
    readonly firstProvenAt: number | null;
    /** Integrity continuity only. Never a verdict on a measurement, issuer or billing. */
    readonly preservation: Preservation;
    readonly timestamps: readonly ITimestampAssessment[];
    readonly manifest: ISignatureHistory;
    readonly reportSignature: ISignatureHistory | null;
    readonly measurements: readonly IHistoricalMeasurement[];
    readonly unassessedReadings: number;
}

export interface ILongTermVerificationReportV2 extends Omit<ILongTermVerificationReport, "@context"> {
    readonly "@context": typeof longTermReportContextV2;
    readonly history: ISignatureHistoryOptions;
    readonly historySha256: string;
    readonly signatures: readonly IHistoricalSignature[];
    readonly publications: readonly IHistoricalPublication[];
}
export interface ILongTermVerificationReportV3 extends Omit<ILongTermVerificationReportV2, "@context">, ITimeEvidence {
    readonly "@context": typeof longTermReportContextV3;
}
/** The assessment of an unsigned package. It has no manifest signer to assess. */
export interface ILongTermVerificationReportV4 extends Omit<ILongTermVerificationReportV3, "@context" | "manifest"> {
    readonly "@context": typeof longTermReportContextV4;
    readonly manifest: null;
}
type Assessment = ILongTermVerificationReport | ILongTermVerificationReportV2 | ILongTermVerificationReportV3 | ILongTermVerificationReportV4;
const fresh = new WeakSet<Assessment>();

function freeze<T>(value: T): T {
    if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
        for (const child of Object.values(value) as unknown[]) freeze(child);
        Object.freeze(value);
    }
    return value;
}

function sha256Json(value: unknown): string {
    return bytesToHex(sha256(canonicalJSONBytes(value)));
}

function signatureAlgorithm(key: CoseKey): string {
    if (!key.algorithm) throw new Error("An explicit COSE signature algorithm is required");
    return key.algorithm.name;
}

function invalid(a: ICryptoAssessment): boolean {
    return a.algorithm === "forbidden" || a.key === "revoked" || a.key === "notYetValid" || a.key === "expired";
}

function assessTimestamp(issued: ICryptoAssessment, end: ICryptoAssessment,
                         hashAtIssue: ICryptoAssessment["algorithm"], hashAtEnd: ICryptoAssessment["algorithm"]): Preservation {
    const algorithms = [issued.algorithm, end.algorithm, hashAtIssue, hashAtEnd];
    if (invalid(issued) || invalid(end) || algorithms.includes("forbidden")) return "broken";
    if (issued.key !== "valid" || end.key !== "valid" || algorithms.includes("unknown")) return "unproven";
    return algorithms.includes("deprecated") ? "renewalRequired" : "preserved";
}

function checkTimestamps(chain: ReturnType<typeof readEvidenceChain>, timeline: PolicyTimeline,
                         options: LongTermVerificationOptions, producers: Set<string>, handover?: number): ITimestampAssessment[] {
    const authorities = new Map<string, CoseKey>();
    for (const key of options.timeAuthorities) {
        const id = longTermKeyId(key);
        if (producers.has(id) || authorities.has(id)) throw new Error("Ambiguous or non-independent time authority");
        authorities.set(id, key);
    }
    return chain.tokens.map(({ stamp, keyId, bytes }, i) => {
        const authority = authorities.get(keyId);
        if (!authority) throw new Error("Unknown time authority");
        const verified = verifyEvidencePayload(bytes, authority, evidenceTimestampContentType);
        if (!verified.verified) throw new Error("Invalid timestamp signature");
        if (stamp.issuedAt > options.evaluatedAt) throw new Error("Timestamp after evaluation time");
        const at = chain.tokens[i + 1]?.stamp.issuedAt ?? handover ?? options.evaluatedAt;
        const issued = timeline.assess(verified.algorithm, keyId, stamp.issuedAt);
        const protectedUntil = timeline.assess(verified.algorithm, keyId, at);
        const hashAtIssue = timeline.algorithmAt(stamp.hash, stamp.issuedAt);
        const hashAtHandover = timeline.algorithmAt(stamp.hash, at);
        return { keyId, signature: "valid", algorithm: verified.algorithm, hash: stamp.hash, tokenSha512: bytesToHex(sha512(bytes)),
            issued, protectedUntil, hashAtIssue, hashAtHandover,
            status: assessTimestamp(issued, protectedUntil, hashAtIssue, hashAtHandover) };
    });
}

function preservationOf(stamps: readonly { status: Preservation }[]): Preservation {
    if (stamps.some(s => s.status === "broken")) return "broken";
    if (stamps.some(s => s.status === "unproven")) return "unproven";
    // A timely successor supersedes the earlier renewal warning.
    return stamps.at(-1)?.status ?? "unproven";
}

function measurementsOf(report: IVerificationReport, timeline: PolicyTimeline, evaluatedAt: number,
                        proof: number | null, history?: SignatureHistory): Pick<ILongTermVerificationReport, "measurements" | "unassessedReadings"> {
    const measurements: IHistoricalMeasurement[] = [];
    let unassessedReadings = 0;
    for (const [s, session] of report.sessions.entries()) {
        const evidence = session.dimensions.keyEvidence;
        const documents = new Map(evidence?.documents.map(d => [d.documentSha256, d]));
        for (const [m, measurement] of session.measurements.entries()) {
            for (const [r, reading] of measurement.readings.entries()) {
                if (!reading.ocmf) { unassessedReadings++; continue; }
                const { documentSha256, signatureAlgorithm: algorithm } = reading.ocmf;
                const doc = documents.get(documentSha256);
                const time = Date.parse(reading.timestamp ?? "");
                const historical = evidence?.association === "historical-attestation";
                const covered = historical && instant(time) && doc?.measurementTimes.includes(time) === true;
                const sources = doc?.sources ?? [];
                const ids = new Set(sources.map(source => source.spkiSha256));
                const keyId = ids.size === 1 ? sources[0]?.spkiSha256 ?? null : null;
                let revokedFrom: number | null = null;
                for (const source of sources) {
                    if (source.revokedFrom !== null && (revokedFrom === null || source.revokedFrom < revokedFrom))
                        revokedFrom = source.revokedFrom;
                }
                const atMeasurement = instant(time) ? timeline.assess(algorithm, keyId, time, revokedFrom) : null;
                const atProof = proof === null ? null : timeline.assess(algorithm, keyId, proof, revokedFrom);
                let historicalStatus: IHistoricalMeasurement["historicalStatus"] = "unproven";
                if (atMeasurement && (time > evaluatedAt || (atProof && time > atProof.at)))
                    historicalStatus = "chronologyConflict";
                else if ((atMeasurement && invalid(atMeasurement)) || (history && atProof && invalid(atProof)))
                    historicalStatus = "rejected";
                else if (covered && session.dimensions.keyTrust === "verified" && doc.status === "verified" &&
                         atMeasurement?.key === "valid" && atProof?.key === "valid" &&
                         atMeasurement.algorithm === "acceptable" && atProof.algorithm === "acceptable")
                    historicalStatus = "supported";
                if (history && historicalStatus === "supported" && (session.dimensions.proofChecks?.length ?? 0) > 0) {
                    for (const source of sources) {
                        const links = history.publications.filter(p => p.session === s && p.commitId === source.commitId);
                        if (links.some(p => p.historicalStatus === "rejected")) {
                            historicalStatus = "rejected";
                            break;
                        }
                        if (!links.length || links.some(p => p.historicalStatus !== "supported"))
                            historicalStatus = "unproven";
                    }
                }
                measurements.push({
                    pointer: "/sessions/" + String(s) + "/measurements/" + String(m) + "/readings/" + String(r),
                    documentSha256, signature: "valid", algorithm, keyId, authorization: session.dimensions.keyTrust,
                    atMeasurement, atProof, atEvaluation: timeline.assess(algorithm, keyId, evaluatedAt, revokedFrom),
                    historicalStatus, evidenceRevokedFrom: revokedFrom
                });
            }
        }
    }
    return { measurements, unassessedReadings: unassessedReadings - (history?.assessedReadings ?? 0) };
}

/**
 * Verify and replay the original VEP. Evaluate separately under a caller-selected historical policy.
 * A package with a signed manifest needs its trusted signer. An unsigned package needs
 * `trust.allowUnsigned`, a signature history configuration and a time quorum, and yields report v4.
 */
export function verifyLongTermEvidence(bytes: Uint8Array, options: LongTermVerificationOptionsV4): Promise<ILongTermVerificationReportV4>;
export function verifyLongTermEvidence(bytes: Uint8Array, options: LongTermVerificationOptionsV3): Promise<ILongTermVerificationReportV3>;
export function verifyLongTermEvidence(bytes: Uint8Array, options: LongTermVerificationOptionsV2): Promise<ILongTermVerificationReportV2>;
export function verifyLongTermEvidence(bytes: Uint8Array, options: LongTermVerificationOptions): Promise<ILongTermVerificationReport>;
export async function verifyLongTermEvidence(
    bytes: Uint8Array, options: LongTermVerificationOptions & { readonly history?: ISignatureHistoryOptions; readonly timeQuorum?: ITimeQuorum }
): Promise<Assessment> {
    const { evaluatedAt, trust, expectedArchiveSha512 } = options;
    if (!instant(evaluatedAt) || bytes.length > MAX_DECOMPRESSED_BYTES) throw new Error("Invalid evaluation time or archive size");
    const archiveSha512 = bytesToHex(sha512(bytes));
    if (expectedArchiveSha512 !== undefined && expectedArchiveSha512 !== archiveSha512)
        throw new Error("Unexpected evidence archive head");
    const manifestKey = trust.trustedManifestSigner;
    const reportKey = trust.trustedReportSigner;
    // Without a manifest signer, time evidence is all a package can have, and serial timestamps give
    // no quorum proof. The replay below rejects a signed manifest when no signer is configured.
    if (!manifestKey && trust.allowUnsigned !== true)
        throw new Error("Long-term verification requires a trusted manifest signer, or allowUnsigned for an unsigned package");
    if (!manifestKey && (options.timeQuorum === undefined || options.history === undefined))
        throw new Error("Long-term verification of an unsigned package requires a time quorum and a history configuration");
    const timeline = new PolicyTimeline(options.policy);
    const archive = options.timeQuorum === undefined ? undefined : readTimeArchive(bytes);
    const chain = archive?.chain ?? readEvidenceChain(bytes);
    const endorsements = [...chain.endorsements, ...(archive?.endorsements ?? [])];
    const signers = [manifestKey, reportKey].filter((key): key is CoseKey => key !== undefined);
    const producers = new Set(signers.map(longTermKeyId));
    // A time authority that signed an endorsement can never be the clock for it, neither serial nor in a
    // round, and neither with a COSE key nor as a pinned RFC 3161 TSA. The key ID in an endorsement is
    // unauthenticated: only a signature by that key counts, so an appended forgery naming the authority
    // cannot block the assessment. A TSA key has no COSE algorithm; the endorsement's own one is tried.
    const signedEndorsement = (key: CoseKey): boolean => {
        const keyId = longTermKeyId(key);
        return endorsements.some(e => {
            if (e.keyId !== keyId) return false;
            try {
                const algorithm = CoseSign1.parse(e.bytes).algorithm;
                const signer = key.algorithm !== null ? key : algorithm === null ? null : key.withAlgorithm(algorithm);
                return signer !== null && verifyEvidencePayload(e.bytes, signer, evidenceEndorsementContentType).verified;
            } catch {
                return false;
            }
        });
    };
    const tsaKeys = (options.timeQuorum?.authorities ?? []).flatMap(pin =>
        pin.certificate instanceof Uint8Array ? [tsaCoseKey(pin.certificate)] : []);
    if ([...options.timeAuthorities, ...tsaKeys].some(signedEndorsement))
        throw new Error("Ambiguous or non-independent time authority");
    const bindings = options.history === undefined ? undefined : structuredClone(options.history);
    if (archive && !bindings) throw new Error("Time quorum requires a history configuration");
    const extended = archive ? await verifyTimeRounds(archive, timeline, options as LongTermVerificationOptionsV3, signers) : undefined;
    const first = extended?.timeRounds[0];
    const timestamps = checkTimestamps(chain, timeline, options, producers, first?.upper);
    let preservation = preservationOf(timestamps);
    if (extended) {
        const lastLegacy = timestamps.at(-1);
        preservation = first ? preservationOf([...timestamps, ...extended.timeRounds]) : "unproven";
        if (first && lastLegacy && first.lower <= lastLegacy.issued.at) preservation = "broken";
    }
    const firstProvenAt = preservation === "preserved" || preservation === "renewalRequired"
        ? first?.upper ?? timestamps[0]?.issued.at ?? null : null;
    function signerHistory(key: CoseKey): ISignatureHistory {
        const algorithm = signatureAlgorithm(key), keyId = longTermKeyId(key);
        return { algorithm, keyId, signature: "valid", atEvaluation: timeline.assess(algorithm, keyId, evaluatedAt),
            atProof: firstProvenAt === null ? null : timeline.assess(algorithm, keyId, firstProvenAt) };
    }
    const manifest = manifestKey ? signerHistory(manifestKey) : null;
    const reportSignature = reportKey ? signerHistory(reportKey) : null;
    const history = bindings === undefined ? undefined : new SignatureHistory(bindings, timeline, evaluatedAt, firstProvenAt);
    const replay = await replayWithSessions(chain.original, options, sessions => history?.collect(sessions));
    const common = {
        evaluatedAt, archiveSha512, packageSha512: bytesToHex(sha512(chain.original)),
        policy: timeline.policy, policySha256: sha256Json(timeline.policy),
        originalReportSha256: sha256Json(replay.originalReport), replayReportSha256: sha256Json(replay.actualReport),
        reproduced: replay.reproduced, reportMatches: replay.reportMatches, policyMatches: replay.policyMatches,
        timestamps, firstProvenAt, preservation, reportSignature,
        ...measurementsOf(replay.actualReport, timeline, evaluatedAt, firstProvenAt, history)
    };
    let result: Assessment;
    if (history) {
        const detailed = { ...common, history: history.options, historySha256: sha256Json(history.options),
            signatures: history.signatures, publications: history.publications };
        if (extended) {
            const time = { ...extended, timeDecisions: timeDecisions(extended.timeRounds, preservation, detailed) };
            result = manifest === null ? { "@context": longTermReportContextV4, ...detailed, ...time, manifest }
                : { "@context": longTermReportContextV3, ...detailed, ...time, manifest };
        } else if (manifest) result = { "@context": longTermReportContextV2, ...detailed, manifest };
        else throw new Error("Unreachable: an unsigned package requires a time quorum");
    } else if (manifest) result = { "@context": longTermReportContext, ...common, manifest };
    else throw new Error("Unreachable: an unsigned package requires a history configuration");
    freeze(result);
    fresh.add(result);
    return result;
}

export function serializeLongTermReport(report: Assessment): string {
    return canonicalJSONStringify(report);
}

function encode(report: Assessment): Uint8Array {
    return jsonToMcbor(report as unknown as JsonValue, { readings: () => false });
}

/** Only a fresh immutable local assessment can be signed. */
export function signLongTermReport(report: Assessment, signer: CoseKey): Uint8Array {
    if (!fresh.has(report)) throw new Error("Run long-term verification locally before signing");
    return signEvidencePayload(encode(report), signer, longTermReportContentType);
}

/** Check the signature against the exact expected assessment, normally regenerated offline. */
export function verifyLongTermReport(bytes: Uint8Array, expected: Assessment, signer: CoseKey): boolean {
    const result = verifyEvidencePayload(bytes, signer, longTermReportContentType);
    return result.verified && bytesEqual(result.payload, encode(expected));
}
