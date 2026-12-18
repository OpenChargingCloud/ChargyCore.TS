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

import { sha384, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { bytesEqual, type CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, mcborToJson } from "@vanaheimr/metrological-cbor";
import { canonicalJSONBytes } from "./interfaces/CryptoUtils";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "./EvidenceArchive";
import { signEvidencePayload, verifyEvidencePayload } from "./EvidenceCose";
import { appendEndorsementEntry, attachEndorsementReport, cachedChainDigests, chainDigestCache, endorsementEntry, instant,
         longTermKeyId, readEvidenceChain, requireEndorsementReport,
         type ChainEndorsement, type EvidenceHash, type IChain, type IChainDigestCache } from "./EvidenceTimestamps";
import { packageBinding } from "./EvidenceEndorsementFormat";
import type { ILongTermVerificationReportV2 } from "./LongTermVerification";

const context = "https://open.charging.cloud/contexts/evqi/timeRound/v1";
const mediaType = "application/vnd.openchargingcloud.evqi-time-round+cbor";
const hex64 = /^[0-9a-f]{64}$/u;
const maxRounds = 64;
/** Endorsements after the first time round, e.g. an officer's after a service's answer. */
const maxArchiveEndorsements = 64;
const basePath = "base.vepl";

export interface ITimeTarget {
    readonly kind: "reading" | "event" | "signature";
    readonly session: number;
    readonly path: string;
    readonly sha256: string;
}
export interface ITimeRoundRequest {
    readonly hash: EvidenceHash;
    readonly baseDigest: string;
    readonly previousDigests: readonly string[];
    readonly targets: readonly ITimeTarget[];
}
export interface ITimeToken {
    readonly format: "cose" | "rfc3161";
    readonly keyId: string;
    readonly bytes: Uint8Array;
}
interface Round {
    request: ITimeRoundRequest;
    tokens: ITimeToken[];
    raw: Uint8Array;
    /** Zero-based position among the entries after the base. */
    position: number;
}
/**
 * A time-round archive: the base (a VEP or its serial chain), then time rounds and endorsements
 * in one sequence. Each round covers the base and every earlier entry; the first entry is a round.
 * A plain VEP or chain reads as an archive without entries.
 */
export interface TimeArchive {
    base: Uint8Array;
    /** The serial chain in the base. */
    chain: IChain;
    rounds: Round[];
    endorsements: ChainEndorsement[];
    /** Every entry after the base in order, rounds and endorsements. */
    entries: Uint8Array[];
}

function digest(hash: EvidenceHash, data: Uint8Array): string {
    if (!["SHA-384", "SHA-512"].includes(hash)) throw new Error("Unsupported time round digest");
    return bytesToHex((hash === "SHA-384" ? sha384 : sha512)(data));
}

export function targetKey(t: ITimeTarget): string {
    return JSON.stringify([t.kind, t.session, t.path, t.sha256]);
}

/** A target is a claim until the path and digest match an independently replayed report. */
export function timeTargetsOf(report: Pick<ILongTermVerificationReportV2, "signatures" | "measurements">): ITimeTarget[] {
    const targets: ITimeTarget[] = [];
    for (const row of report.measurements) {
        const match = /^\/sessions\/(\d+)(\/.*)$/u.exec(row.pointer);
        if (match?.[2] === undefined) throw new Error("Invalid OCMF target path");
        for (const kind of ["reading", "signature"] as const)
            targets.push({ session: Number(match[1]), kind, path: match[2], sha256: row.documentSha256 });
    }
    for (const row of report.signatures) {
        if (row.signature !== "validSignature" || row.payloadSha256 === null) continue;
        const item = { session: row.session, path: row.path, sha256: row.payloadSha256 };
        targets.push({ ...item, kind: "signature" });
        targets.push({ ...item, kind: row.role === "meter" || row.profile === "measurement" ? "reading" : "event" });
    }
    return targets;
}

function checkedTargets(input: readonly ITimeTarget[]): ITimeTarget[] {
    if (!Array.isArray(input) || input.length > 4096) throw new Error("Invalid time target list");
    const seen = new Set<string>();
    return input.map((item: ITimeTarget) => {
        const { kind, session, path, sha256 } = item;
        if (!["reading", "event", "signature"].includes(kind) || !Number.isSafeInteger(session) || session < 0 ||
            typeof path !== "string" || !path.startsWith("/") || path.length > 256 ||
            typeof sha256 !== "string" || !hex64.test(sha256) || seen.has(targetKey(item)))
            throw new Error("Invalid or duplicate time target");
        seen.add(targetKey(item));
        return { kind, session, path, sha256 };
    });
}

function request(archive: TimeArchive, targets: readonly ITimeTarget[], hash: EvidenceHash, cache: IChainDigestCache): ITimeRoundRequest {
    if (archive.rounds.length >= maxRounds) throw new Error("Too many time rounds");
    const digests = cachedChainDigests(cache, hash, archive.base, archive.entries, data => digest(hash, data));
    return { hash, baseDigest: digests.original, previousDigests: digests.entries, targets: checkedTargets(targets) };
}

/** RFC 3161 messageImprint covers these bytes. COSE signs their digest and the time interval. */
export function timeRoundBytes(req: ITimeRoundRequest): Uint8Array {
    return canonicalJSONBytes({ ...req, "@context": context });
}

function timePayload(req: ITimeRoundRequest, issuedAt: number, uncertaintyMs: number): Uint8Array {
    if (!instant(issuedAt) || !instant(uncertaintyMs) || !instant(issuedAt - uncertaintyMs) || !instant(issuedAt + uncertaintyMs))
        throw new Error("Invalid time interval");
    const payload = { "@context": context, hash: req.hash, digest: digest(req.hash, timeRoundBytes(req)), issuedAt, uncertaintyMs };
    return jsonToMcbor(payload, { readings: () => false });
}

export function signTimeRound(req: ITimeRoundRequest, issuedAt: number, uncertaintyMs: number, key: CoseKey): ITimeToken {
    return { format: "cose", keyId: longTermKeyId(key), bytes: signEvidencePayload(timePayload(req, issuedAt, uncertaintyMs), key, mediaType) };
}

export function verifyRoundCOSE(req: ITimeRoundRequest, token: ITimeToken, key: CoseKey):
    { issuedAt: number; uncertaintyMs: number; algorithm: string } {
    const signed = verifyEvidencePayload(token.bytes, key, mediaType);
    if (!signed.verified) throw new Error("Invalid time round signature");
    const { issuedAt, uncertaintyMs } = mcborToJson(signed.payload) as { issuedAt: number; uncertaintyMs: number };
    if (!bytesEqual(signed.payload, timePayload(req, issuedAt, uncertaintyMs))) throw new Error("Wrong time round commitment");
    return { issuedAt, uncertaintyMs, algorithm: signed.algorithm };
}

function path(index: number): string {
    return "rounds/" + String(index + 1).padStart(4, "0") + ".json";
}
function endorsementPath(index: number): string {
    return "endorsements/" + String(index + 1).padStart(4, "0") + ".cose";
}
function reportPath(index: number): string {
    return "endorsements/" + String(index + 1).padStart(4, "0") + ".report.json";
}
const reportPattern = /^endorsements\/\d{4}\.report\.json$/u;

function encode(req: ITimeRoundRequest, tokens: readonly ITimeToken[]): Uint8Array {
    if (!tokens.length || tokens.length > 32) throw new Error("Invalid time token count");
    const seen = new Set<string>();
    return canonicalJSONBytes({ request: req, tokens: tokens.map(({ format, keyId, bytes }) => {
        if (typeof keyId !== "string" || !hex64.test(keyId) || seen.has(keyId) || !["rfc3161", "cose"].includes(format) ||
            !bytes.length || bytes.length > 65536) throw new Error("Invalid or repeated time token");
        seen.add(keyId);
        return { format, keyId, hex: bytesToHex(bytes) };
    }) });
}

function readRound(archive: TimeArchive, raw: Uint8Array, cache: IChainDigestCache): void {
    if (raw.length > 8 * 1024 * 1024) throw new Error("Invalid time round inventory");
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as {
        request: ITimeRoundRequest; tokens: { format: ITimeToken["format"]; keyId: string; hex: string }[]
    };
    const req = request(archive, parsed.request.targets, parsed.request.hash, cache);
    if (!Array.isArray(parsed.tokens) || parsed.tokens.length > 32) throw new Error("Invalid time tokens");
    const tokens = parsed.tokens.map(({ format, keyId, hex }) => {
        if (typeof hex !== "string" || hex.length > 131072) throw new Error("Invalid timestamp length");
        return { format, keyId, bytes: hexToBytes(hex) };
    });
    if (!bytesEqual(raw, encode(req, tokens))) throw new Error("Time round does not bind the full archive");
    archive.rounds.push({ request: req, tokens, raw, position: archive.entries.length });
    archive.entries.push(raw);
}

/** Structural checks only. Authentication is always performed by verifyLongTermEvidence. */
export function readTimeArchive(bytes: Uint8Array): TimeArchive {
    const entries = decodeEvidenceArchive(bytes);
    const base = entries.get(basePath);
    if (!base) {
        const own = Uint8Array.from(bytes);
        return { base: own, chain: readEvidenceChain(own), rounds: [], endorsements: [], entries: [] };
    }
    const reports = [...entries.keys()].filter(name => reportPattern.test(name)).length;
    const count = entries.size - 1 - reports;
    if (count < 1 || count > maxRounds + maxArchiveEndorsements) throw new Error("Invalid time round count");
    const chain = readEvidenceChain(base);
    const binding = packageBinding(chain.original);
    const archive: TimeArchive = { base, chain, rounds: [], endorsements: [], entries: [] };
    const cache = chainDigestCache();
    let attached = 0;
    for (let i = 0; i < count; i++) {
        const raw = entries.get(path(i)), endorsement = entries.get(endorsementPath(i)), report = entries.get(reportPath(i));
        if (raw && !endorsement && !report) readRound(archive, raw, cache);
        else if (endorsement && !raw && i > 0 && archive.endorsements.length < maxArchiveEndorsements) {
            const entry = endorsementEntry(endorsement, binding, [...chain.endorsements, ...archive.endorsements], i);
            archive.endorsements.push(entry);
            archive.entries.push(endorsement);
            if (report) {
                attachEndorsementReport(entry, report);
                attached++;
            }
            requireEndorsementReport(entry);
        } else throw new Error("Invalid time round inventory");
    }
    if (attached !== reports) throw new Error("Invalid time round inventory");
    return archive;
}

function encodeTimeArchive(archive: TimeArchive): Uint8Array {
    const entries = new Map([[basePath, archive.base]]);
    for (const round of archive.rounds) entries.set(path(round.position), round.raw);
    for (const { position, bytes, report } of archive.endorsements) {
        entries.set(endorsementPath(position), bytes);
        if (report) entries.set(reportPath(position), report);
    }
    return encodeEvidenceArchive(entries);
}

export function createTimeRoundRequest(bytes: Uint8Array, targets: readonly ITimeTarget[] = [], hash: EvidenceHash = "SHA-384"): ITimeRoundRequest {
    return request(readTimeArchive(bytes), targets, hash, chainDigestCache());
}

/** Assembly performs structural checks. Only verifyLongTermEvidence authenticates the result. */
export function appendTimeRound(bytes: Uint8Array, req: ITimeRoundRequest, tokens: readonly ITimeToken[]): Uint8Array {
    const archive = readTimeArchive(bytes);
    const expected = request(archive, req.targets, req.hash, chainDigestCache());
    if (!bytesEqual(timeRoundBytes(req), timeRoundBytes(expected))) throw new Error("Time round request mismatch");
    const raw = encode(expected, tokens);
    if (raw.length > 8 * 1024 * 1024) throw new Error("Time round too large");
    const position = archive.entries.length;
    archive.rounds.push({ request: expected, tokens: [...tokens], raw, position });
    archive.entries.push(raw);
    return encodeTimeArchive(archive);
}

/**
 * Append an endorsement to a VEP, a serial chain or a time-round archive. Before the first
 * time round it becomes a chain entry; after it, an archive entry that every later round covers.
 * `report` is the canonical JSON of the replayed report. Structural checks only.
 */
export function appendArchiveEndorsement(bytes: Uint8Array, endorsement: Uint8Array, report?: Uint8Array): Uint8Array {
    const archive = readTimeArchive(bytes);
    if (archive.rounds.length === 0) return appendEndorsementEntry(bytes, endorsement, report);
    if (archive.endorsements.length >= maxArchiveEndorsements) throw new Error("Time round archive limit exceeded");
    const entry = endorsementEntry(Uint8Array.from(endorsement), packageBinding(archive.chain.original),
        [...archive.chain.endorsements, ...archive.endorsements], archive.entries.length);
    if (report !== undefined) attachEndorsementReport(entry, report);
    requireEndorsementReport(entry);
    archive.endorsements.push(entry);
    archive.entries.push(entry.bytes);
    return encodeTimeArchive(archive);
}

/**
 * Whether `after` keeps everything in `before` unchanged and in place and only adds entries
 * behind it: the same original package, every timestamp, endorsement, stored report and time
 * round of `before` at its position, then anything new. Equal archives extend each other.
 * Use it to check that an answer, e.g. of a verification service, dropped and replaced nothing.
 * Structurally invalid archives throw. Authenticates nothing.
 */
export function chainExtends(before: Uint8Array, after: Uint8Array): boolean {
    const a = readTimeArchive(before), b = readTimeArchive(after);
    const prefix = (x: readonly Uint8Array[], y: readonly Uint8Array[]): boolean =>
        x.length <= y.length && x.every((entry, i) => { const other = y[i]; return other !== undefined && bytesEqual(entry, other); });
    const sameReports = (x: readonly ChainEndorsement[], y: readonly ChainEndorsement[]): boolean => x.every(e => {
        const other = y.find(f => f.position === e.position);
        return other !== undefined && (e.report === null ? other.report === null : other.report !== null && bytesEqual(e.report, other.report));
    });
    if (!bytesEqual(a.chain.original, b.chain.original)) return false;
    if (a.rounds.length === 0)
        return prefix(a.chain.entries, b.chain.entries) && sameReports(a.chain.endorsements, b.chain.endorsements);
    return bytesEqual(a.base, b.base) && prefix(a.entries, b.entries) && sameReports(a.endorsements, b.endorsements);
}

export function extractOriginalEvidencePackage(bytes: Uint8Array): Uint8Array {
    return readTimeArchive(bytes).chain.original.slice();
}
