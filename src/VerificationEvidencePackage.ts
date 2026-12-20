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
import { bytesEqual, type CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import defaultRules from "../validationRules.json";
import { MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";
import {
    normalizeApplicationIdentity, parseApplicationIdentity, serializeApplicationIdentity,
    type IApplicationIdentity, type IApplicationIdentityInput
} from "./ApplicationIdentity";
import type { IFileInfo } from "./interfaces/chargyInterfaces";
import { parseJSONWithoutDuplicateKeys } from "./interfaces/chargyLib";
import { canonicalJSONBytes, canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "./EvidenceArchive";
import { archiveWWCPPolicy, createWWCPPOIEvidenceVerifier, type IWWCPPOIEvidencePolicy } from "./WWCPPOIEvidence";
import type { IEmbeddedEvidencePolicy } from "./EmbeddedEvidence";
import type { IMeterKeyTrustPolicy } from "./MeterKeyTrust";
import { createVerificationReport, rerunVerification, snapshotDCCTrustPolicy, verificationSoftware, type IVerificationReportOptions } from "./VerificationReport";
import { serializeVerificationReport, type IVerificationReport } from "./VerificationReportSchema";
import { createVerificationDecisionLog, type IVerificationDecisionLog } from "./VerificationDecisionLog";
import {
    decodeVerificationReportMcbor, encodeVerificationReportToMcbor, signVerificationReportCose,
    signEvidencePayload, verifyEvidencePayload, verificationReportContentType
} from "./VerificationReportCose";

export const evidencePackageContext = "https://open.charging.cloud/contexts/evqi/verificationEvidencePackage/v1";
/** Selected only when the package carries an application identity. Earlier decoders reject it. */
export const evidencePackageContextV2 = "https://open.charging.cloud/contexts/evqi/verificationEvidencePackage/v2";
export const evidenceManifestContentType = "application/vnd.openchargingcloud.evqi-evidence-manifest+cbor";

const softwarePaths = {
    buildManifest: "software/build.json",
    cyclonedxSBOM: "software/sbom.cdx.json",
    spdxSBOM: "software/sbom.spdx.json"
} as const;
type SoftwareRole = keyof typeof softwarePaths;
const roles = Object.keys(softwarePaths) as SoftwareRole[];
export type SoftwareEvidence = Partial<Record<SoftwareRole, Uint8Array>>;

const applicationPath = "software/application.json";

export interface IEvidenceArtifact {
    readonly role: "input" | "policy" | "report" | "reportJSON" | "reportSignature" | "decisionLog" | SoftwareRole | "applicationIdentity";
    readonly path: string;
    readonly length: number;
    readonly sha384: string;
}

export interface IEvidenceManifest {
    readonly "@context": typeof evidencePackageContext | typeof evidencePackageContextV2;
    readonly profile: "evidence";
    readonly software: IVerificationReport["software"];
    readonly createdAt: string | null;
    readonly policySha256: string;
    readonly artifacts: readonly IEvidenceArtifact[];
}

export interface IEvidencePackageOptions {
    readonly verification?: IVerificationReportOptions;
    readonly signing?: { readonly manifestKey: CoseKey; readonly reportKey?: CoseKey };
    readonly softwareEvidence?: SoftwareEvidence;
    /** Self-description of the checking application. Selects manifest v2. */
    readonly application?: IApplicationIdentityInput;
}

export interface IEvidencePackageTrust {
    readonly trustedManifestSigner?: CoseKey;
    readonly trustedReportSigner?: CoseKey;
    /** Applies only to an absent manifest signature when no signer is required. */
    readonly allowUnsigned?: boolean;
}

export interface IOpenedEvidencePackage {
    readonly manifest: IEvidenceManifest;
    readonly manifestSignature: "verified" | "unsigned";
    readonly reportSignature: "verified" | "unsigned";
    readonly report: IVerificationReport;
    readonly decisionLog: IVerificationDecisionLog;
    readonly files: readonly IFileInfo[];
    /** Producer claims for inspection. Never passed to a verifier automatically. */
    readonly policyJSON: string;
    readonly softwareEvidence: SoftwareEvidence;
    /** Claims of the producing application, format-checked only. Null in manifest v1. */
    readonly application: IApplicationIdentity | null;
}

const manifestPath = "manifest.mcbor";
const policyPath = "policies/verification.json";
const reportPath = "reports/verification.mcbor";
const reportSignaturePath = "reports/verification.cose";
const reportJSONPath = "reports/verification.json";
const logPath = "reports/decisions.json";
const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function inputPath(index: number): string {
    return "inputs/" + String(index + 1).padStart(4, "0") + ".bin";
}

function required(entries: ReadonlyMap<string, Uint8Array>, path: string): Uint8Array {
    const bytes = entries.get(path);
    if (!bytes) throw new Error("Missing VEP artifact: " + path);
    return bytes;
}

function stripUndefined(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(stripUndefined);
    if (value !== null && typeof value === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value))
            if (v !== undefined) out[k] = stripUndefined(v);
        return out;
    }
    return value;
}

function archivePolicy(options: IVerificationReportOptions): Uint8Array {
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

/** Pin a policy from an independently trusted local configuration before reviewing an archive. */
export function evidencePolicySha256(options: Omit<IVerificationReportOptions, "createdAt">): string {
    return bytesToHex(sha256(archivePolicy(options)));
}

/** Rebuild only the built-in adapter after an independent, exact policy pin. */
function restoreApprovedPolicy(json: string, pin: string): IVerificationReportOptions {
    if (bytesToHex(sha256(new TextEncoder().encode(json))) !== pin)
        throw new Error("VEP policy does not match the independently approved SHA-256");
    const archived = JSON.parse(json) as {
        validationRules: NonNullable<IVerificationReportOptions["validationRules"]>;
        evPublicKeys: NonNullable<IVerificationReportOptions["evPublicKeys"]> | null;
        meterKeyTrust: null | IMeterKeyTrustPolicy | (Omit<IEmbeddedEvidencePolicy, "verifiers"> & {
            verifiers: { verifier: string; policy: IWWCPPOIEvidencePolicy }[]
        });
        dccTrust?: NonNullable<IVerificationReportOptions["dccTrust"]>;
    };
    const trust = archived.meterKeyTrust;
    const meterKeyTrust = trust && "verifiers" in trust ? {
        ...trust, verifiers: trust.verifiers.map(v => {
            if (v.verifier !== "wwcp-poi/v1") throw new Error("Unknown VEP provider");
            return createWWCPPOIEvidenceVerifier(v.policy);
        })
    } : trust;
    const options: IVerificationReportOptions = {
        validationRules: archived.validationRules,
        ...(archived.evPublicKeys === null ? {} : { evPublicKeys: archived.evPublicKeys }),
        ...(meterKeyTrust === null ? {} : { meterKeyTrust }),
        ...(archived.dccTrust === undefined ? {} : { dccTrust: archived.dccTrust })
    };
    if (text.decode(archivePolicy(options)) !== json) throw new Error("Invalid archived VEP policy");
    return options;
}

// A single run and a closed role-to-path mapping. Reconstruct the manifest from
// the indexed report and actual bytes instead of trusting paths from the ZIP.
function manifestFor(entries: ReadonlyMap<string, Uint8Array>, report: IVerificationReport): IEvidenceManifest {
    const artifacts: IEvidenceArtifact[] = [];
    const add = (role: IEvidenceArtifact["role"], path: string): void => {
        const bytes = required(entries, path);
        artifacts.push({ role, path, length: bytes.length, sha384: bytesToHex(sha384(bytes)) });
    };
    if (!report.inputs.length || report.inputs.length > MAX_ARCHIVE_ENTRIES) throw new Error("Invalid VEP input count");
    report.inputs.forEach((input, i) => {
        const path = inputPath(i);
        const bytes = required(entries, path);
        if (input.bytes !== bytes.length || input.sha256 !== bytesToHex(sha256(bytes)) || /[\\/]/.test(input.name))
            throw new Error("VEP input differs from report: " + path);
        add("input", path);
    });
    add("policy", policyPath);
    add("report", reportPath);
    add("reportJSON", reportJSONPath);
    add("decisionLog", logPath);
    if (entries.has(reportSignaturePath)) add("reportSignature", reportSignaturePath);
    for (const role of roles) if (entries.has(softwarePaths[role])) add(role, softwarePaths[role]);
    const hasApplication = entries.has(applicationPath);
    if (hasApplication) add("applicationIdentity", applicationPath);
    return {
        "@context": hasApplication ? evidencePackageContextV2 : evidencePackageContext,
        profile: "evidence", createdAt: report.createdAt, software: report.software,
        policySha256: bytesToHex(sha256(required(entries, policyPath))), artifacts
    };
}

function encodeManifest(manifest: IEvidenceManifest): Uint8Array {
    return jsonToMcbor(manifest as unknown as JsonValue, { readings: () => false });
}

/** Capture owned copies before the first await. Only a fresh local run can be packaged. */
export async function createVerificationEvidencePackage(
    files: readonly IFileInfo[], options: IEvidencePackageOptions = {}
): Promise<Uint8Array> {
    if (!files.length || files.length > MAX_ARCHIVE_ENTRIES) throw new Error("Invalid VEP input count");
    const entries = new Map<string, Uint8Array>();
    const verification = options.verification ?? {};
    const manifestKey = options.signing?.manifestKey;
    const reportKey = options.signing?.reportKey;
    const policy = archivePolicy(verification);
    entries.set(policyPath, policy);
    let total = policy.length;
    const capture = (path: string, value: Uint8Array | ArrayBuffer): Uint8Array => {
        total += value.byteLength;
        if (total > MAX_DECOMPRESSED_BYTES) throw new Error("VEP input limit exceeded");
        const bytes = value instanceof ArrayBuffer ? new Uint8Array(value.slice(0)) : Uint8Array.from(value);
        entries.set(path, bytes);
        return bytes;
    };
    for (const role of roles) {
        const bytes = options.softwareEvidence?.[role];
        if (bytes) capture(softwarePaths[role], bytes);
    }
    if (options.application !== undefined)
        capture(applicationPath, serializeApplicationIdentity(
            normalizeApplicationIdentity(options.application, verificationSoftware.version)));
    const copies = files.map((file, i) => {
        if (file.data === undefined) throw new Error("VEP requires original input bytes");
        return { name: file.name, type: file.type, data: capture(inputPath(i), file.data) };
    });
    const report = await createVerificationReport(copies, verification);
    entries.set(reportPath, encodeVerificationReportToMcbor(report));
    entries.set(reportJSONPath, canonicalJSONBytes(report));
    entries.set(logPath, canonicalJSONBytes(createVerificationDecisionLog(report)));
    if (reportKey) entries.set(reportSignaturePath, signVerificationReportCose(report, reportKey));
    const manifest = manifestFor(entries, report);
    const payload = encodeManifest(manifest);
    entries.set(manifestPath, payload);
    entries.set("manifest.json", canonicalJSONBytes(manifest));
    if (manifestKey) entries.set("manifest.cose", signEvidencePayload(payload, manifestKey, evidenceManifestContentType));
    return encodeEvidenceArchive(entries);
}

function checkEnvelope(signature: Uint8Array | undefined, payload: Uint8Array, key: CoseKey | undefined,
                       contentType: string, optional: boolean): "verified" | "unsigned" {
    if (!signature) {
        if (optional && !key) return "unsigned";
        throw new Error("Missing VEP signature for " + contentType);
    }
    if (!key) throw new Error("No trusted signer for " + contentType);
    const result = verifyEvidencePayload(signature, key, contentType);
    if (!result.verified || !bytesEqual(result.payload, payload)) throw new Error("Invalid VEP signature for " + contentType);
    return "verified";
}

/** Authenticate with externally selected keys. No network access or execution of archive contents. */
export function decodeVerificationEvidencePackage(
    bytes: Uint8Array, trust: IEvidencePackageTrust = {}
): IOpenedEvidencePackage {
    const entries = decodeEvidenceArchive(bytes);
    const payload = required(entries, manifestPath);
    const manifestSignature = checkEnvelope(entries.get("manifest.cose"), payload, trust.trustedManifestSigner,
        evidenceManifestContentType, trust.allowUnsigned === true);
    const raw = required(entries, reportPath);
    const reportSignature = checkEnvelope(entries.get(reportSignaturePath), raw, trust.trustedReportSigner,
        verificationReportContentType, true);
    const report = decodeVerificationReportMcbor(raw);
    const manifest = manifestFor(entries, report);
    if (entries.size !== manifest.artifacts.length + (manifestSignature === "verified" ? 3 : 2) ||
        !bytesEqual(payload, encodeManifest(manifest)) ||
        !bytesEqual(required(entries, "manifest.json"), canonicalJSONBytes(manifest)) ||
        !bytesEqual(required(entries, reportJSONPath), canonicalJSONBytes(report)))
        throw new Error("Unexpected VEP artifacts or inconsistent manifest and report");
    const decisionLog = createVerificationDecisionLog(report);
    if (!bytesEqual(required(entries, logPath), canonicalJSONBytes(decisionLog)))
        throw new Error("VEP decision log differs from report");
    const policyJSON = text.decode(required(entries, policyPath));
    if (canonicalJSONStringify(parseJSONWithoutDuplicateKeys(policyJSON)) !== policyJSON)
        throw new Error("Non-canonical VEP policy");
    const softwareEvidence: SoftwareEvidence = {};
    for (const role of roles) {
        const content = entries.get(softwarePaths[role]);
        if (content) softwareEvidence[role] = content.slice();
    }
    const applicationBytes = entries.get(applicationPath);
    const application = applicationBytes ? parseApplicationIdentity(applicationBytes, report.software) : null;
    const files = report.inputs.map((input, i) => ({
        name: input.name, type: input.mediaType ?? undefined, data: required(entries, inputPath(i)).slice()
    }));
    return { manifest, manifestSignature, reportSignature, report, decisionLog, files, policyJSON, softwareEvidence, application };
}

export interface IEvidenceReproduction {
    /** Both the report, byte for byte, and the archived policy match. */
    readonly reproduced: boolean;
    readonly reportMatches: boolean;
    readonly policyMatches: boolean;
    /**
     * The reports are equal apart from `software`, the name and version of the producing
     * implementation. Another version or implementation can match the findings only.
     */
    readonly findingsMatch: boolean;
    readonly originalReport: IVerificationReport;
    readonly actualReport: IVerificationReport;
    /** First 100 differing report paths in JSON Pointer notation. */
    readonly differences: readonly string[];
    readonly truncated: boolean;
}

function compare(expected: unknown, actual: unknown, path: string, result: string[]): void {
    if (expected === actual || result.length > 100) return;
    if (typeof expected !== "object" || expected === null || typeof actual !== "object" || actual === null ||
        Array.isArray(expected) !== Array.isArray(actual)) {
        result.push(path);
        return;
    }
    const a = expected as Record<string, unknown>, b = actual as Record<string, unknown>;
    for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
        compare(a[key], b[key], path + "/" + key.replaceAll("~", "~0").replaceAll("/", "~1"), result);
        if (result.length > 100) return;
    }
}

/**
 * Where two verification reports differ: the first 100 paths in JSON Pointer notation.
 * Use it to show what a signer of a refusal found, from the report stored with its endorsement.
 */
export function verificationReportDifferences(expected: IVerificationReport, actual: IVerificationReport):
    { readonly differences: readonly string[]; readonly truncated: boolean } {
    const differences: string[] = [];
    compare(expected, actual, "", differences);
    return { differences: differences.slice(0, 100), truncated: differences.length > 100 };
}

export type EvidenceReplayOptions = { readonly trust: IEvidencePackageTrust } & (
    { readonly verification?: Omit<IVerificationReportOptions, "createdAt">; readonly approvedPolicySha256?: never } |
    { readonly approvedPolicySha256: string; readonly verification?: never }
);

/** Facts of a replay captured when it ran. Later changes to the returned object do not alter them. */
export interface IReplayRecord {
    readonly packageSha512: string;
    readonly reproduced: boolean;
    readonly reportMatches: boolean;
    readonly policyMatches: boolean;
    readonly findingsMatch: boolean;
    readonly originalReportSha256: string;
    readonly actualReportSha256: string;
    /** SHA-256 of the archived form of the policy the replay used. */
    readonly policySha256: string;
    /** Whether the replay authenticated the package manifest with a locally trusted key. */
    readonly manifestSignature: "verified" | "unsigned";
}
const replays = new WeakMap<IEvidenceReproduction, IReplayRecord>();

/** Internal. Only a result returned by a local replay in this process has a record. */
export function replayRecordOf(reproduction: IEvidenceReproduction): IReplayRecord | undefined {
    return replays.get(reproduction);
}

/** Use local options or an independently approved policy digest. Never trust a pin from the package itself. */
export async function reproduceEvidencePackage(
    bytes: Uint8Array,
    options: EvidenceReplayOptions
): Promise<IEvidenceReproduction> {
    return replayWithSessions(bytes, options);
}

/** Internal observer receives the same fresh, source-isolated replay as the report. */
export async function replayWithSessions(
    bytes: Uint8Array, options: EvidenceReplayOptions, observe?: Parameters<typeof rerunVerification>[3]
): Promise<IEvidenceReproduction> {
    // Hash before the first await, so the record names exactly the decoded bytes.
    const packageSha512 = bytesToHex(sha512(bytes));
    const { report: originalReport, files, policyJSON, manifestSignature } = decodeVerificationEvidencePackage(bytes, options.trust);
    if (options.approvedPolicySha256 !== undefined && Object.hasOwn(options, "verification"))
        throw new Error("Choose either local verification or an approved archived policy");
    const verification = options.approvedPolicySha256 === undefined
        ? options.verification ?? {}
        : restoreApprovedPolicy(policyJSON, options.approvedPolicySha256);
    const replayPolicy = archivePolicy(verification);
    const policyMatches = text.decode(replayPolicy) === policyJSON;
    const actualReport = await rerunVerification(originalReport, files, verification, observe);
    const original = serializeVerificationReport(originalReport), actual = serializeVerificationReport(actualReport);
    const reportMatches = original === actual;
    const findings = (report: IVerificationReport): string =>
        canonicalJSONStringify(Object.fromEntries(Object.entries(report).filter(([key]) => key !== "software")));
    const findingsMatch = reportMatches || findings(originalReport) === findings(actualReport);
    const { differences, truncated } = reportMatches ? { differences: [], truncated: false }
        : verificationReportDifferences(originalReport, actualReport);
    const result = { reproduced: policyMatches && reportMatches, policyMatches, reportMatches, findingsMatch, originalReport, actualReport,
        differences, truncated };
    const digest = (json: string): string => bytesToHex(sha256(new TextEncoder().encode(json)));
    replays.set(result, Object.freeze({ packageSha512, reproduced: result.reproduced, reportMatches, policyMatches, findingsMatch,
        originalReportSha256: digest(original), actualReportSha256: digest(actual),
        policySha256: bytesToHex(sha256(replayPolicy)), manifestSignature }));
    return result;
}
