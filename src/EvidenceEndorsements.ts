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

import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { CoseKey } from "@vanaheimr/cose";
import { normalizeApplicationIdentity, type IApplicationIdentityInput, type IApplicationReleaseInput } from "./ApplicationIdentity";
import { signEvidencePayload, verifyEvidencePayload } from "./EvidenceCose";
import {
    checkEndorsement, checkEndorsementBinding, encodeEndorsement, endorsementDigest, endorsementRoles, evidenceEndorsementContentType,
    evidenceEndorsementContext, maxEndorsementBytes, packageBinding,
    type ApplicationCheckResult, type EndorsementRole, type IEvidenceEndorsement
} from "./EvidenceEndorsementFormat";
import { longTermKeyId } from "./EvidenceTimestamps";
import { appendArchiveEndorsement, readTimeArchive } from "./TimeRounds";
import { verificationSoftware } from "./VerificationReport";
import { parseVerificationReport, serializeVerificationReport, type IVerificationReport } from "./VerificationReportSchema";
import { replayRecordOf, type IEvidenceReproduction } from "./VerificationEvidencePackage";

interface IEndorsementCommon {
    readonly role: EndorsementRole;
    /** e.g. the calibration authority. */
    readonly authority?: string;
    /** e.g. a file number. */
    readonly reference?: string;
    /** Signing time claimed by the signer, UTC Unix milliseconds. Not independent evidence of time. */
    readonly claimedAt?: number;
    /**
     * Outcome of comparing the application identity claimed in the package with a reference of
     * published releases. Only for a package with an application identity. With `knownRelease`,
     * `release` names the matching release as the reference lists it; it must be the release the
     * identity claims. `reference.document` is the reference itself: the endorsement records its
     * SHA-512 beside `reference.uri`, where it is published, not the document.
     */
    readonly applicationCheck?: {
        readonly result: ApplicationCheckResult;
        readonly release?: IApplicationReleaseInput | null;
        readonly reference: { readonly uri: string; readonly document: Uint8Array };
    };
}

export type IEvidenceEndorsementInput = IEndorsementCommon & ({
    /** No local replay took place. The endorsement says so explicitly. */
    readonly statement: "acknowledged";
    readonly reproduction?: never;
    readonly application?: never;
} | {
    readonly statement: "replayed";
    /** The object returned by `reproduceEvidencePackage` for exactly this package, also a negative one. Copies are rejected. */
    readonly reproduction: IEvidenceReproduction;
    /** Self-description of the application that performed the replay. */
    readonly application?: IApplicationIdentityInput;
});

function deepFreeze<T>(value: T): T {
    if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
        for (const child of Object.values(value)) deepFreeze(child);
        Object.freeze(value);
    }
    return value;
}

/**
 * The payload that `createEvidenceEndorsement` would sign for the same
 * `evidence` and `input`, without signing it. Show it to the signer before
 * signing. It applies the same checks and throws in the same cases.
 */
export function previewEvidenceEndorsement(evidence: Uint8Array, input: IEvidenceEndorsementInput): IEvidenceEndorsement {
    return deepFreeze(endorsementOf(evidence, input));
}

/**
 * Sign an endorsement of the unchanged evidence package contained in `evidence`,
 * a VEP, a timestamp chain or a time-round archive. Returns a detached
 * COSE_Sign1 document. Add it with `appendEvidenceEndorsement`.
 */
export function createEvidenceEndorsement(evidence: Uint8Array, input: IEvidenceEndorsementInput, key: CoseKey): Uint8Array {
    const signed = signEvidencePayload(encodeEndorsement(endorsementOf(evidence, input)), key, evidenceEndorsementContentType);
    if (signed.length > maxEndorsementBytes)
        throw new Error("Evidence endorsement exceeds " + String(maxEndorsementBytes) + " bytes; list fewer application artifacts");
    return signed;
}

function endorsementOf(evidence: Uint8Array, input: IEvidenceEndorsementInput): IEvidenceEndorsement {
    const original = readTimeArchive(evidence).chain.original;
    let replay: IEvidenceEndorsement["replay"] = null;
    if (input.statement === "replayed") {
        const record = replayRecordOf(input.reproduction);
        if (record?.packageSha512 !== bytesToHex(sha512(original)))
            throw new Error("Replay this exact evidence package locally before endorsing it as replayed");
        replay = {
            reproduced: record.reproduced, reportMatches: record.reportMatches, policyMatches: record.policyMatches,
            findingsMatch: record.findingsMatch,
            originalReportDigest: "SHA-256:" + record.originalReportSha256, actualReportDigest: "SHA-256:" + record.actualReportSha256,
            archivedPolicyDigest: "SHA-256:" + record.policySha256, manifestSignature: record.manifestSignature,
            implementation: { name: verificationSoftware.name, version: verificationSoftware.version },
            application: input.application === undefined ? null
                : normalizeApplicationIdentity(input.application, verificationSoftware.version)
        };
    } else {
        // Also for callers without type checks.
        const loose: Record<string, unknown> = { ...input };
        if (loose['statement'] !== "acknowledged" || loose['reproduction'] !== undefined || loose['application'] !== undefined)
            throw new Error("Invalid evidence endorsement: only replayed endorsements carry a reproduction");
    }
    const check = input.applicationCheck;
    if (check !== undefined && !((check.reference as { document?: unknown } | undefined)?.document instanceof Uint8Array))
        throw new Error("Invalid evidence endorsement: applicationCheck.reference.document must be the bytes of the reference document");
    const endorsement = checkEndorsement({
        "@context": evidenceEndorsementContext, packageDigest: endorsementDigest("SHA-512", original), role: input.role,
        statement: input.statement, replay,
        applicationCheck: check === undefined ? null : { result: check.result,
            release: check.release === undefined || check.release === null ? null
                : { ...check.release, commit: check.release.commit ?? null, artifacts: check.release.artifacts ?? [] },
            reference: { uri: check.reference.uri, digest: endorsementDigest("SHA-512", check.reference.document) } },
        authority: input.authority ?? null, reference: input.reference ?? null, claimedAt: input.claimedAt ?? null
    });
    checkEndorsementBinding(endorsement, packageBinding(original));
    return endorsement;
}

/**
 * Append a signed endorsement to a VEP, its serial timestamp chain or a
 * time-round archive. Every later timestamp or time round covers it: before
 * the first time round it joins the serial chain, after it the archive, so an
 * officer or a second service can still sign a package a service answered.
 * Structural checks only, see `verifyEvidenceEndorsements`.
 *
 * `replayedReport` stores the report of a `replayed` endorsement beside it, such as
 * the `actualReport` of the signer's replay. Its digest must equal the signed
 * `actualReportDigest`. Keep it for a refusal: it shows what the signer found.
 */
export function appendEvidenceEndorsement(bytes: Uint8Array, endorsement: Uint8Array, replayedReport?: IVerificationReport): Uint8Array {
    return appendArchiveEndorsement(bytes, endorsement,
        replayedReport === undefined ? undefined : new TextEncoder().encode(serializeVerificationReport(replayedReport)));
}

function storedReport(bytes: Uint8Array): IVerificationReport {
    try {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        const report = parseVerificationReport(text);
        if (serializeVerificationReport(report) === text) return report;
    } catch {
        // Reported below.
    }
    throw new Error("Invalid replayed report: expected a canonical verification report");
}

export interface IEndorsementTrust {
    /** Locally selected keys per role. Never taken from the archive or the endorsement. */
    readonly endorsers: readonly { readonly role: EndorsementRole; readonly key: CoseKey }[];
}

export type EndorsementSignature = "verified" | "unknownSigner" | "invalidSignature" | "roleMismatch";

export interface IEndorsementAssessment {
    /**
     * Zero-based position among all entries: those of the serial timestamp chain first,
     * then those after the first time round.
     */
    readonly position: number;
    readonly keyId: string;
    /** `verified` only if a locally trusted key for the claimed role signed it. */
    readonly signature: EndorsementSignature;
    readonly algorithm: string | null;
    /** Claims of the signer. Authenticated only when `signature` is `verified`. */
    readonly claim: IEvidenceEndorsement;
    /**
     * The signer's replayed report stored with a `replayed` endorsement, or null. Its digest
     * equals `claim.replay.actualReportDigest`, so it is as authentic as the claim.
     */
    readonly report: IVerificationReport | null;
    /** Indices into the serial timestamps that come after this endorsement. */
    readonly coveringTimestamps: readonly number[];
    /** Indices into the parallel time rounds that come after this endorsement. */
    readonly coveringTimeRounds: readonly number[];
}

export interface IEndorsementsAssessment {
    readonly packageSha512: string;
    readonly endorsements: readonly IEndorsementAssessment[];
}

/**
 * Check each endorsement separately against locally selected keys per role.
 * An endorsement never makes the package more valid: authenticate and replay
 * it with `reproduceEvidencePackage` or `verifyLongTermEvidence`, and check
 * the time evidence there. Structurally invalid archives throw.
 */
export function verifyEvidenceEndorsements(bytes: Uint8Array, trust: IEndorsementTrust): IEndorsementsAssessment {
    const trusted = new Map<string, { key: CoseKey; roles: Set<EndorsementRole> }>();
    for (const { role, key } of trust.endorsers) {
        if (!(endorsementRoles as readonly string[]).includes(role) || key.algorithm === null)
            throw new Error("Endorser trust requires a known role and an explicit COSE algorithm");
        const keyId = longTermKeyId(key);
        const entry = trusted.get(keyId) ?? { key: key.publicKey(), roles: new Set<EndorsementRole>() };
        if (entry.roles.has(role)) throw new Error("Repeated endorser trust entry");
        entry.roles.add(role);
        trusted.set(keyId, entry);
    }
    const archive = readTimeArchive(bytes);
    const chain = archive.chain;
    const serial = chain.entries.length;
    // Positions of the serial chain come first; every round lies after all of them.
    const all = [...chain.endorsements.map(e => ({ ...e, inArchive: false })), ...archive.endorsements.map(e => ({ ...e, inArchive: true }))];
    const endorsements = all.map(({ endorsement, keyId, bytes: envelope, position: local, report: attached, inArchive }) => {
        const position = inArchive ? serial + local : local;
        const entry = trusted.get(keyId);
        let signature: EndorsementSignature = "unknownSigner";
        let algorithm: string | null = null;
        if (entry) {
            const result = verifyEvidencePayload(envelope, entry.key, evidenceEndorsementContentType);
            if (!result.verified) signature = "invalidSignature";
            else {
                algorithm = result.algorithm;
                signature = entry.roles.has(endorsement.role) ? "verified" : "roleMismatch";
            }
        }
        const report = attached === null ? null : storedReport(attached);
        return { position, keyId, signature, algorithm, claim: endorsement, report,
            coveringTimestamps: chain.tokens.flatMap((token, i) => !inArchive && token.position > local ? [i] : []),
            coveringTimeRounds: archive.rounds.flatMap((round, i) => !inArchive || round.position > local ? [i] : []) };
    });
    return deepFreeze({ packageSha512: bytesToHex(sha512(chain.original)), endorsements });
}
