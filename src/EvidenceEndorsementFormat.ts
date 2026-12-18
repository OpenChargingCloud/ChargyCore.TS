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

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { bytesEqual, CoseSign1 } from "@vanaheimr/cose";
import { jsonToMcbor, mcborToJson, type JsonValue } from "@vanaheimr/metrological-cbor";
import { identityMatchesRelease, normalizeApplicationIdentityFor, normalizeApplicationRelease, type IApplicationIdentity,
         type IApplicationIdentityInput, type IApplicationRelease, type IApplicationReleaseInput } from "./ApplicationIdentity";
import { decodeEvidenceArchive } from "./EvidenceArchive";

export const evidenceEndorsementContext = "https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1";
export const evidenceEndorsementContentType = "application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor";

/**
 * `application`: a checking application on the signer's own device. `service`: a remote
 * service that replayed a package submitted to it, signing for its operator. `officer`:
 * a person, e.g. at a calibration authority.
 */
export const endorsementRoles = ["application", "service", "officer"] as const;
export type EndorsementRole = typeof endorsementRoles[number];

/**
 * `replayed`: the signer reproduced this package locally. `acknowledged`: no local replay took place.
 * A `service` signs only `replayed`: a service that does not replay has nothing to sign.
 */
export const endorsementStatements = ["replayed", "acknowledged"] as const;
export type EndorsementStatement = typeof endorsementStatements[number];

/**
 * Hash algorithms a digest in an endorsement may name. Every digest is written as
 * `ALGORITHM:hex`, e.g. `SHA-512:…`, so a new algorithm needs a new name, not a new field.
 */
export const endorsementDigestAlgorithms = ["SHA-256", "SHA-384", "SHA-512"] as const;
export type EndorsementDigestAlgorithm = typeof endorsementDigestAlgorithms[number];
const digestFunctions: Record<EndorsementDigestAlgorithm, (data: Uint8Array) => Uint8Array> =
    { "SHA-256": sha256, "SHA-384": sha384, "SHA-512": sha512 };
const digestLengths: Record<EndorsementDigestAlgorithm, number> = { "SHA-256": 64, "SHA-384": 96, "SHA-512": 128 };

/** `ALGORITHM:hex` of `data`. */
export function endorsementDigest(algorithm: EndorsementDigestAlgorithm, data: Uint8Array): string {
    return algorithm + ":" + bytesToHex(digestFunctions[algorithm](data));
}

/** The algorithm a checked digest names. */
export function endorsementDigestAlgorithm(value: string): EndorsementDigestAlgorithm {
    return value.slice(0, value.indexOf(":")) as EndorsementDigestAlgorithm;
}

/** Path of the application identity in a VEP, see `VerificationEvidencePackage`. */
const applicationIdentityPath = "software/application.json";

/** `knownRelease`: the identity the package claims belongs to a release in the reference. `unknownRelease`: it does not. */
export const applicationCheckResults = ["knownRelease", "unknownRelease"] as const;
export type ApplicationCheckResult = typeof applicationCheckResults[number];

/** Where the document the signer compared against is published, and its digest, so a reader can fetch it and be sure it is the same. */
export interface IApplicationCheckReference {
    /** An https URL. A link alone proves nothing; the digest pins the document. */
    readonly uri: string;
    readonly digest: string;
}

/**
 * The signer compared the application identity claimed in the package with a reference
 * of published releases, e.g. a signed release manifest. A claim of the signer. With
 * `knownRelease` the endorsement names the release itself, so a reader sees which
 * application and version were meant without fetching anything.
 */
export interface IApplicationCheck {
    readonly result: ApplicationCheckResult;
    /**
     * `knownRelease`: the release the claimed identity belongs to, as the reference lists it.
     * Its name, version and commit equal the identity's, and every artifact the identity
     * lists is one of its files with the same digests. `unknownRelease`: null.
     */
    readonly release: IApplicationRelease | null;
    readonly reference: IApplicationCheckReference;
}

/** Name and version of an implementation, e.g. `@open-charging-cloud/chargy-core` or ChargyCore.NET. */
export interface IEndorsementSoftware {
    readonly name: string;
    readonly version: string;
}

/** Outcome of the signer's own replay. A negative outcome can be endorsed as well. */
export interface IEndorsementReplay {
    /** Report byte for byte and archived policy match. */
    readonly reproduced: boolean;
    readonly reportMatches: boolean;
    readonly policyMatches: boolean;
    /** The reports are equal apart from `software`, so another implementation can match here only. */
    readonly findingsMatch: boolean;
    /** Digests of the canonical JSON of the packaged and the replayed report, with the same algorithm. */
    readonly originalReportDigest: string;
    readonly actualReportDigest: string;
    /**
     * Digest of the archived policy file the replay used, `policies/verification.json`. With
     * SHA-256 it equals the manifest's `policySha256` when `policyMatches`. Not the report's
     * `policySha256`, which covers only the report's smaller policy projection.
     */
    readonly archivedPolicyDigest: string;
    /** Whether the replay authenticated the package manifest with a locally trusted key. */
    readonly manifestSignature: "verified" | "unsigned";
    /** The implementation that performed the replay. */
    readonly implementation: IEndorsementSoftware;
    /** Self-description of the replaying application. Lists `implementation` as a component. A claim of the signer. */
    readonly application: IApplicationIdentity | null;
}

export interface IEvidenceEndorsement {
    readonly "@context": typeof evidenceEndorsementContext;
    /** Digest of the unchanged Verification Evidence Package. */
    readonly packageDigest: string;
    readonly role: EndorsementRole;
    readonly statement: EndorsementStatement;
    /** Present exactly for `replayed`. */
    readonly replay: IEndorsementReplay | null;
    /** Only for a package with an application identity. `null`: not checked. */
    readonly applicationCheck: IApplicationCheck | null;
    /** e.g. the calibration authority. */
    readonly authority: string | null;
    /** e.g. a file number. */
    readonly reference: string | null;
    /** Signing time claimed by the signer. Not independent evidence of time. */
    readonly claimedAt: number | null;
}

export interface IEndorsementEnvelope {
    readonly endorsement: IEvidenceEndorsement;
    /** COSE key thumbprint from the protected header, see `longTermKeyId`. */
    readonly keyId: string;
    readonly bytes: Uint8Array;
}

const maxText = 256;
const maxUri = 2048;
/** Size limit of a signed endorsement, the same as for every entry of the timestamp chain. */
export const maxEndorsementBytes = 65536;
// eslint-disable-next-line no-control-regex
const forbiddenCharacters = /[\u0000-\u001f\u007f-\u009f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u;

function fail(message: string): never {
    throw new Error("Invalid evidence endorsement: " + message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], where: string): void {
    const actual = Object.keys(value);
    if (actual.length !== keys.length || !keys.every(key => Object.hasOwn(value, key)))
        fail(where + " must contain exactly " + keys.join(", "));
}

function text(value: unknown, where: string): string {
    if (typeof value !== "string" || value.length === 0 || value.length > maxText ||
        value.trim() !== value || forbiddenCharacters.test(value))
        fail(where + " must be a non-empty trimmed string of at most " + String(maxText) + " characters without control characters");
    return value;
}

function optionalText(value: unknown, where: string): string | null {
    return value === null ? null : text(value, where);
}

function digest(value: unknown, where: string): string {
    const algorithm = typeof value === "string" ? value.slice(0, Math.max(0, value.indexOf(":"))) : "";
    const length = (endorsementDigestAlgorithms as readonly string[]).includes(algorithm)
        ? digestLengths[algorithm as EndorsementDigestAlgorithm] : 0;
    if (typeof value !== "string" || !length || value.length !== algorithm.length + 1 + length ||
        !/^[0-9a-f]+$/.test(value.slice(algorithm.length + 1)))
        fail(where + " must be one of " + endorsementDigestAlgorithms.join(", ") + ", a colon and the lowercase hexadecimal digest");
    return value;
}

function flag(value: unknown, where: string): boolean {
    if (typeof value !== "boolean") fail(where + " must be a boolean");
    return value;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], where: string): T {
    if (typeof value !== "string" || !(allowed as readonly string[]).includes(value))
        fail(where + " must be one of " + allowed.join(", "));
    return value as T;
}

function software(value: unknown): IEndorsementSoftware {
    if (!isRecord(value)) fail("replay.implementation must be an object");
    exactKeys(value, ["name", "version"], "replay.implementation");
    return { name: text(value['name'], "replay.implementation.name"), version: text(value['version'], "replay.implementation.version") };
}

function identity(value: unknown, implementation: IEndorsementSoftware): IApplicationIdentity | null {
    if (value === null) return null;
    try {
        // The canonical encoding check in parseEndorsementEnvelope rejects any input that normalization would change.
        return normalizeApplicationIdentityFor(value as IApplicationIdentityInput, implementation);
    } catch (error) {
        fail("replay.application: " + (error instanceof Error ? error.message : String(error)));
    }
}

function replay(value: unknown): IEndorsementReplay {
    if (!isRecord(value)) fail("replay must be an object");
    exactKeys(value, ["reproduced", "reportMatches", "policyMatches", "findingsMatch", "originalReportDigest",
        "actualReportDigest", "archivedPolicyDigest", "manifestSignature", "implementation", "application"], "replay");
    const implementation = software(value['implementation']);
    const result = {
        reproduced: flag(value['reproduced'], "replay.reproduced"),
        reportMatches: flag(value['reportMatches'], "replay.reportMatches"),
        policyMatches: flag(value['policyMatches'], "replay.policyMatches"),
        findingsMatch: flag(value['findingsMatch'], "replay.findingsMatch"),
        originalReportDigest: digest(value['originalReportDigest'], "replay.originalReportDigest"),
        actualReportDigest: digest(value['actualReportDigest'], "replay.actualReportDigest"),
        archivedPolicyDigest: digest(value['archivedPolicyDigest'], "replay.archivedPolicyDigest"),
        manifestSignature: oneOf(value['manifestSignature'], ["verified", "unsigned"] as const, "replay.manifestSignature"),
        implementation,
        application: identity(value['application'], implementation)
    };
    if (result.reproduced !== (result.reportMatches && result.policyMatches))
        fail("replay.reproduced must equal reportMatches and policyMatches");
    if (endorsementDigestAlgorithm(result.originalReportDigest) !== endorsementDigestAlgorithm(result.actualReportDigest))
        fail("replay.originalReportDigest and replay.actualReportDigest must use the same algorithm");
    if (result.reportMatches !== (result.originalReportDigest === result.actualReportDigest))
        fail("replay.reportMatches contradicts the report digests");
    if (result.reportMatches && !result.findingsMatch)
        fail("replay.findingsMatch must hold when the reports match");
    return result;
}

function release(value: unknown): IApplicationRelease {
    if (!isRecord(value)) fail("applicationCheck.release must be an object or null");
    // All fields explicit; the canonical encoding check in parseEndorsementEnvelope rejects unsorted artifacts.
    exactKeys(value, ["name", "version", "commit", "artifacts"], "applicationCheck.release");
    try {
        return normalizeApplicationRelease(value as unknown as IApplicationReleaseInput);
    } catch (error) {
        fail("applicationCheck.release: " + (error instanceof Error ? error.message : String(error)));
    }
}

function httpsUri(value: unknown, where: string): string {
    const message = where + " must be an https URL in normalized form, without credentials, of at most " + String(maxUri) + " characters";
    if (typeof value !== "string" || value.length > maxUri || forbiddenCharacters.test(value) || /\s/u.test(value)) fail(message);
    let url: URL;
    try {
        url = new URL(value);
    } catch {
        fail(message);
    }
    if (url.protocol !== "https:" || url.href !== value || url.username !== "" || url.password !== "") fail(message);
    return value;
}

function applicationCheck(value: unknown): IApplicationCheck | null {
    if (value === null) return null;
    if (!isRecord(value)) fail("applicationCheck must be an object or null");
    exactKeys(value, ["result", "release", "reference"], "applicationCheck");
    const result = oneOf(value['result'], applicationCheckResults, "applicationCheck.result");
    if ((result === "knownRelease") !== (value['release'] !== null))
        fail("applicationCheck.release must name the release exactly for knownRelease");
    const reference = value['reference'];
    if (!isRecord(reference)) fail("applicationCheck.reference must be an object");
    exactKeys(reference, ["uri", "digest"], "applicationCheck.reference");
    return { result, release: value['release'] === null ? null : release(value['release']),
             reference: { uri: httpsUri(reference['uri'], "applicationCheck.reference.uri"),
                          digest: digest(reference['digest'], "applicationCheck.reference.digest") } };
}

function deepFreeze<T>(value: T): T {
    if (typeof value === "object" && value !== null) {
        for (const child of Object.values(value)) deepFreeze(child);
        Object.freeze(value);
    }
    return value;
}

/** Validate every field. All fields are required, optional values are explicit nulls. */
export function checkEndorsement(value: unknown): IEvidenceEndorsement {
    if (!isRecord(value)) fail("must be an object");
    exactKeys(value, ["@context", "packageDigest", "role", "statement", "replay", "applicationCheck", "authority", "reference",
        "claimedAt"], "endorsement");
    if (value["@context"] !== evidenceEndorsementContext) fail("unknown @context");
    const statement = oneOf(value['statement'], endorsementStatements, "statement");
    if ((statement === "replayed") !== (value['replay'] !== null))
        fail("replay must be present exactly for the statement replayed");
    const role = oneOf(value['role'], endorsementRoles, "role");
    if (role === "service" && statement !== "replayed")
        fail("a service signs only the statement replayed");
    const claimedAt = value['claimedAt'];
    if (claimedAt !== null && (typeof claimedAt !== "number" || !Number.isSafeInteger(claimedAt) ||
        claimedAt < 0 || claimedAt > 8640000000000000))
        fail("claimedAt must be UTC Unix milliseconds or null");
    return deepFreeze({
        "@context": evidenceEndorsementContext,
        packageDigest: digest(value['packageDigest'], "packageDigest"),
        role,
        statement,
        replay: statement === "replayed" ? replay(value['replay']) : null,
        applicationCheck: applicationCheck(value['applicationCheck']),
        authority: optionalText(value['authority'], "authority"),
        reference: optionalText(value['reference'], "reference"),
        claimedAt
    });
}

/** Digests of one original package, computed once per algorithm. */
export interface IPackageBinding {
    readonly original: Uint8Array;
    readonly digests: Map<EndorsementDigestAlgorithm, string>;
    /** The claimed application identity, null without one. Read on first use. */
    identity?: IApplicationIdentity | null;
}

// The package's own claim. Its format is checked when the package is opened; here only as far
// as the comparison needs it, and an identity that cannot be read is rejected.
function claimedIdentity(original: Uint8Array): IApplicationIdentity | null {
    const bytes = decodeEvidenceArchive(original).get(applicationIdentityPath);
    if (bytes === undefined) return null;
    try {
        const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
        if (isRecord(parsed) && isRecord(parsed['application']) && Array.isArray(parsed['artifacts']) &&
            parsed['artifacts'].every(isRecord))
            return parsed as unknown as IApplicationIdentity;
    } catch {
        // Reported below.
    }
    fail("applicationCheck: the package's application identity cannot be read");
}

export function packageBinding(original: Uint8Array): IPackageBinding {
    return { original, digests: new Map() };
}

/** The endorsement names this package, and checks an application identity only if the package has one. */
export function checkEndorsementBinding(endorsement: IEvidenceEndorsement, binding: IPackageBinding): void {
    const algorithm = endorsementDigestAlgorithm(endorsement.packageDigest);
    let expected = binding.digests.get(algorithm);
    if (expected === undefined) binding.digests.set(algorithm, expected = endorsementDigest(algorithm, binding.original));
    if (endorsement.packageDigest !== expected) throw new Error("Endorsement does not bind this evidence package");
    const check = endorsement.applicationCheck;
    if (check === null) return;
    if (binding.identity === undefined) binding.identity = claimedIdentity(binding.original);
    if (binding.identity === null) fail("applicationCheck requires a package with an application identity");
    if (check.release !== null && !identityMatchesRelease(binding.identity, check.release))
        fail("applicationCheck.release is not the release the package's application identity claims");
}

/** Deterministic Metrological CBOR of a checked endorsement. */
export function encodeEndorsement(endorsement: IEvidenceEndorsement): Uint8Array {
    return jsonToMcbor(checkEndorsement(endorsement) as unknown as JsonValue, { readings: () => false });
}

/** Structural checks only. The signature is checked against a locally selected key by `verifyEvidenceEndorsements`. */
export function parseEndorsementEnvelope(bytes: Uint8Array): IEndorsementEnvelope {
    if (!bytes.length || bytes.length > maxEndorsementBytes) fail("envelope size");
    let envelope: CoseSign1;
    try {
        envelope = CoseSign1.parse(bytes);
    } catch {
        fail("not a COSE_Sign1 envelope");
    }
    const keyId = envelope.keyIdentifier;
    const contentType = envelope.protectedHeader.contentType;
    if (!keyId || !envelope.payload || !envelope.isTagged || !envelope.unprotectedHeader.isEmpty ||
        contentType?.type !== "text" || contentType.value !== evidenceEndorsementContentType)
        fail("unexpected COSE envelope or content type");
    let decoded: unknown;
    try {
        decoded = mcborToJson(envelope.payload);
    } catch {
        fail("payload is not Metrological CBOR");
    }
    const endorsement = checkEndorsement(decoded);
    if (!bytesEqual(envelope.payload, encodeEndorsement(endorsement))) fail("payload is not in canonical form");
    return { endorsement, keyId: bytesToHex(keyId), bytes };
}
