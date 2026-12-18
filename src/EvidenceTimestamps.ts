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
import { bytesToHex } from "@noble/hashes/utils.js";
import { bytesEqual, CoseSign1, type CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, mcborToJson, type JsonValue } from "@vanaheimr/metrological-cbor";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "./EvidenceArchive";
import { signEvidencePayload } from "./EvidenceCose";
import {
    checkEndorsementBinding, endorsementDigest, endorsementDigestAlgorithm, packageBinding, parseEndorsementEnvelope,
    type IEndorsementEnvelope, type IPackageBinding
} from "./EvidenceEndorsementFormat";

export const evidenceTimestampContext = "https://open.charging.cloud/contexts/evqi/evidenceTimestamp/v1";
export const evidenceTimestampContentType = "application/vnd.openchargingcloud.evqi-evidence-timestamp+cbor";
export type EvidenceHash = "SHA-384" | "SHA-512";
export interface IEvidenceTimeRequest {
    readonly hash: EvidenceHash;
    readonly packageDigest: string;
    readonly previousDigests: readonly string[];
}
interface IStamp extends IEvidenceTimeRequest {
    readonly "@context": typeof evidenceTimestampContext;
    readonly issuedAt: number;
}
/** An endorsement entry with its position and, for a `replayed` endorsement, the stored report. */
export type ChainEndorsement = IEndorsementEnvelope & { readonly position: number; report: Uint8Array | null };
export interface IChain {
    readonly original: Uint8Array;
    /** Every chain entry in order. Each timestamp covers the original and all earlier entries. */
    readonly entries: Uint8Array[];
    readonly tokens: { bytes: Uint8Array; stamp: IStamp; keyId: string; position: number }[];
    readonly endorsements: ChainEndorsement[];
}

/** Shared limit for timestamps and endorsements in one chain. */
const maxTokens = 64;
const originalPath = "evidence.vep";
function path(i: number): string {
    return "timestamps/" + String(i + 1).padStart(4, "0") + ".cose";
}
function endorsementPath(i: number): string {
    return "endorsements/" + String(i + 1).padStart(4, "0") + ".cose";
}
/** The replayed report a `replayed` endorsement binds by `actualReportDigest`, stored beside it. */
function reportPath(i: number): string {
    return "endorsements/" + String(i + 1).padStart(4, "0") + ".report.json";
}
const reportPattern = /^endorsements\/\d{4}\.report\.json$/u;

export function instant(time: number): boolean {
    return Number.isSafeInteger(time) && time >= 0 && time <= 8640000000000000;
}

/** External pins use the public COSE key thumbprint, never a self-asserted issuer ID. */
export function longTermKeyId(key: CoseKey): string {
    return bytesToHex(key.publicKey().thumbprint());
}

/** Digests of one append-only chain: the original once and each entry once per algorithm. */
export interface IChainDigestCache {
    readonly original: Map<EvidenceHash, string>;
    readonly entries: Map<EvidenceHash, string[]>;
}

export function chainDigestCache(): IChainDigestCache {
    return { original: new Map(), entries: new Map() };
}

/** Keeps a renewal linear in the archive size. Each new entry hashes only itself,
 * never all earlier entries again. Returns a copy that later appends never change. */
export function cachedChainDigests(cache: IChainDigestCache, hash: EvidenceHash, original: Uint8Array,
                                   entries: readonly Uint8Array[], digest: (data: Uint8Array) => string):
    { original: string; entries: string[] } {
    const originalDigest = cache.original.get(hash) ?? digest(original);
    cache.original.set(hash, originalDigest);
    const done = cache.entries.get(hash) ?? [];
    if (done.length > entries.length) throw new Error("Digest cache belongs to another chain");
    for (const entry of entries.slice(done.length)) done.push(digest(entry));
    cache.entries.set(hash, done);
    return { original: originalDigest, entries: done.slice() };
}

function request(chain: IChain, hash: EvidenceHash, cache: IChainDigestCache): IEvidenceTimeRequest {
    if (!["SHA-384", "SHA-512"].includes(hash)) throw new Error("Unsupported timestamp digest");
    const digest = hash === "SHA-384" ? sha384 : sha512;
    const digests = cachedChainDigests(cache, hash, chain.original, chain.entries, data => bytesToHex(digest(data)));
    return { hash, packageDigest: digests.original, previousDigests: digests.entries };
}

function encode(req: IEvidenceTimeRequest, issuedAt: number): Uint8Array {
    const { hash, packageDigest, previousDigests } = req;
    const hex = hash === "SHA-384" ? /^[0-9a-f]{96}$/ : /^[0-9a-f]{128}$/;
    const valid = (d: unknown): boolean => typeof d === "string" && hex.test(d);
    if (!instant(issuedAt) || !["SHA-384", "SHA-512"].includes(hash) || !Array.isArray(previousDigests) ||
        previousDigests.length >= maxTokens || !valid(packageDigest) || !previousDigests.every(valid))
        throw new Error("Invalid evidence timestamp request");
    const stamp: IStamp = { "@context": evidenceTimestampContext, hash, packageDigest, previousDigests, issuedAt };
    return jsonToMcbor(stamp as unknown as JsonValue, { readings: () => false });
}

function collect(chain: IChain, bytes: Uint8Array, cache: IChainDigestCache): void {
    if (!bytes.length || bytes.length > 65536 || chain.entries.length >= maxTokens)
        throw new Error("Timestamp chain limit exceeded");
    const envelope = CoseSign1.parse(bytes);
    const keyId = envelope.keyIdentifier;
    if (!keyId || !envelope.payload || !envelope.isTagged || !envelope.unprotectedHeader.isEmpty ||
        envelope.protectedHeader.contentType?.type !== "text" || envelope.protectedHeader.contentType.value !== evidenceTimestampContentType)
        throw new Error("Invalid timestamp envelope");
    const decoded = mcborToJson(envelope.payload);
    if (decoded === null || typeof decoded !== "object" || Array.isArray(decoded))
        throw new Error("Invalid timestamp envelope");
    const stamp = decoded as unknown as IStamp;
    if (!bytesEqual(envelope.payload, encode(request(chain, stamp.hash, cache), stamp.issuedAt)))
        throw new Error("Timestamp does not bind this VEP and its complete history");
    if (stamp.issuedAt <= (chain.tokens.at(-1)?.stamp.issuedAt ?? -1))
        throw new Error("Timestamp times must strictly increase");
    chain.tokens.push({ stamp, keyId: bytesToHex(keyId), bytes, position: chain.entries.length });
    chain.entries.push(bytes);
}

/**
 * An endorsement binds the original package only, so it stays valid in any chain of
 * that package. Its position decides which later timestamps and time rounds cover it.
 * `earlier` are all endorsements before it, in the chain and after a time round.
 */
export function endorsementEntry(bytes: Uint8Array, binding: IPackageBinding, earlier: readonly ChainEndorsement[],
                                 position: number): ChainEndorsement {
    const envelope = parseEndorsementEnvelope(bytes);
    checkEndorsementBinding(envelope.endorsement, binding);
    if (earlier.some(e => bytesEqual(e.bytes, bytes))) throw new Error("Repeated endorsement");
    return { ...envelope, position, report: null };
}

function endorse(chain: IChain, bytes: Uint8Array, binding: IPackageBinding): void {
    if (chain.entries.length >= maxTokens) throw new Error("Timestamp chain limit exceeded");
    chain.endorsements.push(endorsementEntry(bytes, binding, chain.endorsements, chain.entries.length));
    chain.entries.push(bytes);
}

/**
 * Not an entry of its own: the signed digest in the endorsement binds it, and every later
 * timestamp or time round covers that endorsement. `endorsement` is the entry just before
 * the report, or undefined if that is no endorsement. Structure only: `verifyEvidenceEndorsements`
 * parses it and requires the canonical form of a verification report.
 */
export function attachEndorsementReport(endorsement: ChainEndorsement | undefined, report: Uint8Array): void {
    const digest = endorsement?.endorsement.replay?.actualReportDigest;
    if (endorsement === undefined || digest === undefined)
        throw new Error("A replayed report belongs to the replayed endorsement just before it");
    if (endorsementDigest(endorsementDigestAlgorithm(digest), report) !== digest)
        throw new Error("Replayed report does not match the endorsement's actualReportDigest");
    endorsement.report = report;
}

function attachReport(chain: IChain, report: Uint8Array): void {
    const endorsement = chain.endorsements.at(-1);
    attachEndorsementReport(endorsement?.position === chain.entries.length - 1 ? endorsement : undefined, report);
}

/** A refusal without its reason says nothing anyone could check, so it is not accepted at all. */
export function requireEndorsementReport(endorsement: ChainEndorsement | undefined): void {
    if (endorsement?.endorsement.replay?.findingsMatch === false && endorsement.report === null)
        throw new Error("A replayed endorsement whose findings differ requires the replayed report beside it");
}

function requireRefusalReport(chain: IChain): void {
    requireEndorsementReport(chain.endorsements.at(-1));
}

/** Structural checks only. Authentication is always performed by verifyLongTermEvidence. */
export function readEvidenceChain(bytes: Uint8Array): IChain {
    const entries = decodeEvidenceArchive(bytes);
    const original = entries.get(originalPath);
    if (!original) {
        if (!entries.has("manifest.mcbor") || !entries.has("reports/verification.mcbor"))
            throw new Error("Expected an evidence package");
        return { original: Uint8Array.from(bytes), entries: [], tokens: [], endorsements: [] };
    }
    const reports = [...entries.keys()].filter(name => reportPattern.test(name)).length;
    const count = entries.size - 1 - reports;
    if (count < 1 || count > maxTokens) throw new Error("Invalid timestamp count");
    const chain: IChain = { original, entries: [], tokens: [], endorsements: [] };
    const cache = chainDigestCache();
    const binding = packageBinding(original);
    let attached = 0;
    for (let i = 0; i < count; i++) {
        const token = entries.get(path(i));
        const endorsement = entries.get(endorsementPath(i));
        const report = entries.get(reportPath(i));
        if (token && !endorsement && !report) collect(chain, token, cache);
        else if (endorsement && !token) {
            endorse(chain, endorsement, binding);
            if (report) {
                attachReport(chain, report);
                attached++;
            }
            requireRefusalReport(chain);
        } else throw new Error("Unexpected entry or missing timestamp");
    }
    if (attached !== reports) throw new Error("Unexpected entry or missing timestamp");
    return chain;
}

function encodeChain(chain: IChain): Uint8Array {
    const entries = new Map([[originalPath, chain.original]]);
    const endorsements = new Set(chain.endorsements.map(e => e.position));
    chain.entries.forEach((bytes, i) => { entries.set(endorsements.has(i) ? endorsementPath(i) : path(i), bytes); });
    for (const { position, report } of chain.endorsements) if (report) entries.set(reportPath(position), report);
    return encodeEvidenceArchive(entries);
}

/** Only digests travel to the time authority. A renewal rehashes the original and every previous COSE token. */
export function createEvidenceTimeRequest(bytes: Uint8Array, hash: EvidenceHash = "SHA-384"): IEvidenceTimeRequest {
    const chain = readEvidenceChain(bytes);
    if (chain.entries.length >= maxTokens) throw new Error("Timestamp chain limit exceeded");
    return request(chain, hash, chainDigestCache());
}

/** Authority-side operation. The authority supplies its own trusted UTC millisecond instant. */
export function signEvidenceTimeRequest(req: IEvidenceTimeRequest, issuedAt: number, authority: CoseKey): Uint8Array {
    return signEvidencePayload(encode(req, issuedAt), authority, evidenceTimestampContentType);
}

/** Assemble an untrusted archive. Call verifyLongTermEvidence before relying on it. */
export function appendEvidenceTimestamp(bytes: Uint8Array, token: Uint8Array): Uint8Array {
    const chain = readEvidenceChain(bytes);
    collect(chain, token, chainDigestCache());
    return encodeChain(chain);
}

/** Internal, see `appendEvidenceEndorsement`. `report` is the canonical JSON of the replayed report. */
export function appendEndorsementEntry(bytes: Uint8Array, endorsement: Uint8Array, report?: Uint8Array): Uint8Array {
    const chain = readEvidenceChain(bytes);
    endorse(chain, Uint8Array.from(endorsement), packageBinding(chain.original));
    if (report !== undefined) attachReport(chain, report);
    requireRefusalReport(chain);
    return encodeChain(chain);
}
