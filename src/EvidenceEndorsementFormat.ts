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

import { bytesToHex } from "@noble/hashes/utils.js";
import { bytesEqual, CoseSign1 } from "@vanaheimr/cose";
import { jsonToMcbor, mcborToJson, type JsonValue } from "@vanaheimr/metrological-cbor";
import { normalizeApplicationIdentityFor, type IApplicationIdentity, type IApplicationIdentityInput } from "./ApplicationIdentity";

export const evidenceEndorsementContext = "https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1";
export const evidenceEndorsementContentType = "application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor";

/**
 * `application`: a checking application on the signer's own device. `service`: a remote
 * service that replayed a package submitted to it, signing for its operator. `officer`:
 * a person, e.g. at a calibration authority.
 */
export const endorsementRoles = ["application", "service", "officer"] as const;
export type EndorsementRole = typeof endorsementRoles[number];

/** `replayed`: the signer reproduced this package locally. `acknowledged`: no local replay took place. */
export const endorsementStatements = ["replayed", "acknowledged"] as const;
export type EndorsementStatement = typeof endorsementStatements[number];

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
    /** SHA-256 of the canonical JSON of the packaged and the replayed report. */
    readonly originalReportSha256: string;
    readonly actualReportSha256: string;
    /** SHA-256 of the archived form of the policy the replay used. Equals the packaged policy when `policyMatches`. */
    readonly policySha256: string;
    /** Whether the replay authenticated the package manifest with a locally trusted key. */
    readonly manifestSignature: "verified" | "unsigned";
    /** The implementation that performed the replay. */
    readonly implementation: IEndorsementSoftware;
    /** Self-description of the replaying application. Lists `implementation` as a component. A claim of the signer. */
    readonly application: IApplicationIdentity | null;
}

export interface IEvidenceEndorsement {
    readonly "@context": typeof evidenceEndorsementContext;
    /** SHA-512 of the unchanged Verification Evidence Package. */
    readonly packageSha512: string;
    readonly role: EndorsementRole;
    readonly statement: EndorsementStatement;
    /** Present exactly for `replayed`. */
    readonly replay: IEndorsementReplay | null;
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

function hex(value: unknown, length: number, where: string): string {
    if (typeof value !== "string" || value.length !== length || !/^[0-9a-f]+$/.test(value))
        fail(where + " must be lowercase hexadecimal with " + String(length) + " digits");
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
    exactKeys(value, ["reproduced", "reportMatches", "policyMatches", "findingsMatch", "originalReportSha256",
        "actualReportSha256", "policySha256", "manifestSignature", "implementation", "application"], "replay");
    const implementation = software(value['implementation']);
    const result = {
        reproduced: flag(value['reproduced'], "replay.reproduced"),
        reportMatches: flag(value['reportMatches'], "replay.reportMatches"),
        policyMatches: flag(value['policyMatches'], "replay.policyMatches"),
        findingsMatch: flag(value['findingsMatch'], "replay.findingsMatch"),
        originalReportSha256: hex(value['originalReportSha256'], 64, "replay.originalReportSha256"),
        actualReportSha256: hex(value['actualReportSha256'], 64, "replay.actualReportSha256"),
        policySha256: hex(value['policySha256'], 64, "replay.policySha256"),
        manifestSignature: oneOf(value['manifestSignature'], ["verified", "unsigned"] as const, "replay.manifestSignature"),
        implementation,
        application: identity(value['application'], implementation)
    };
    if (result.reproduced !== (result.reportMatches && result.policyMatches))
        fail("replay.reproduced must equal reportMatches and policyMatches");
    if (result.reportMatches !== (result.originalReportSha256 === result.actualReportSha256))
        fail("replay.reportMatches contradicts the report digests");
    if (result.reportMatches && !result.findingsMatch)
        fail("replay.findingsMatch must hold when the reports match");
    return result;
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
    exactKeys(value, ["@context", "packageSha512", "role", "statement", "replay", "authority", "reference", "claimedAt"], "endorsement");
    if (value["@context"] !== evidenceEndorsementContext) fail("unknown @context");
    const statement = oneOf(value['statement'], endorsementStatements, "statement");
    if ((statement === "replayed") !== (value['replay'] !== null))
        fail("replay must be present exactly for the statement replayed");
    const claimedAt = value['claimedAt'];
    if (claimedAt !== null && (typeof claimedAt !== "number" || !Number.isSafeInteger(claimedAt) ||
        claimedAt < 0 || claimedAt > 8640000000000000))
        fail("claimedAt must be UTC Unix milliseconds or null");
    return deepFreeze({
        "@context": evidenceEndorsementContext,
        packageSha512: hex(value['packageSha512'], 128, "packageSha512"),
        role: oneOf(value['role'], endorsementRoles, "role"),
        statement,
        replay: statement === "replayed" ? replay(value['replay']) : null,
        authority: optionalText(value['authority'], "authority"),
        reference: optionalText(value['reference'], "reference"),
        claimedAt
    });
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
