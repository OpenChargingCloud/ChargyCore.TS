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
import { MAX_ARCHIVE_ENTRIES } from "./ResourceLimits";
import { parseJSONWithoutDuplicateKeys } from "./interfaces/chargyLib";
import { canonicalJSONBytes, canonicalJSONStringify } from "./interfaces/CryptoUtils";

export const applicationIdentityContext = "https://open.charging.cloud/contexts/ChargyApplicationIdentity/v1";

export const applicationRuntimeKinds = ["browser", "electron", "node", "android", "ios", "other"] as const;
export type ApplicationRuntimeKind = typeof applicationRuntimeKinds[number];

export interface IApplicationComponent {
    readonly name: string;
    readonly version: string;
}

/** A delivered file of the application, e.g. a script bundle or an installer, with its digests. */
export interface IApplicationArtifact {
    readonly path: string;
    readonly bytes: number;
    readonly sha256: string;
    readonly sha512: string;
}

/**
 * What the checking application states about itself. Every field is a claim of
 * that application. A modified build can copy the values of an original build.
 * The identity names the build a reviewer obtains independently for a replay.
 */
export interface IApplicationIdentity {
    readonly "@context": typeof applicationIdentityContext;
    readonly application: {
        readonly name: string;
        readonly version: string;
        /** Full Git commit, 40 or 64 lowercase hexadecimal digits, or null. */
        readonly commit: string | null;
    };
    /**
     * Sorted by name, unique. Always contains the implementation that produced the report,
     * or, in an endorsement, the implementation that performed the replay.
     */
    readonly components: readonly IApplicationComponent[];
    /** Sorted by path, unique. May be empty. */
    readonly artifacts: readonly IApplicationArtifact[];
    readonly runtime: {
        readonly kind: ApplicationRuntimeKind;
        readonly description: string | null;
    };
    /** Where the application was served from, e.g. the origin of a web application, or null. */
    readonly origin: string | null;
}

/** Caller input. Missing optional fields become null, components and artifacts are sorted. */
export interface IApplicationIdentityInput {
    readonly application: { readonly name: string; readonly version: string; readonly commit?: string | null };
    readonly components?: readonly IApplicationComponent[];
    readonly artifacts?: readonly IApplicationArtifact[];
    readonly runtime: { readonly kind: ApplicationRuntimeKind; readonly description?: string | null };
    readonly origin?: string | null;
}

/**
 * A published release of an application as the publisher lists it, e.g. in a signed release
 * manifest: name, version, commit and every delivered file with its digests.
 */
export interface IApplicationRelease {
    readonly name: string;
    readonly version: string;
    /** Full Git commit, 40 or 64 lowercase hexadecimal digits, or null. */
    readonly commit: string | null;
    /** Sorted by path, unique. */
    readonly artifacts: readonly IApplicationArtifact[];
}

/** Caller input. A missing commit becomes null, artifacts are sorted. */
export interface IApplicationReleaseInput {
    readonly name: string;
    readonly version: string;
    readonly commit?: string | null;
    readonly artifacts?: readonly IApplicationArtifact[];
}

export const maxApplicationArtifacts = 1000;
export const maxApplicationComponents = 100;
const maxText = 256;
const maxLongText = 2048;
const chargyCore = "@open-charging-cloud/chargy-core";

// No control characters and no unpaired surrogates, so every value survives
// canonical JSON, Metrological CBOR and display without ambiguity.
// eslint-disable-next-line no-control-regex
const forbiddenCharacters = /[\u0000-\u001f\u007f-\u009f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u;

function fail(message: string): never {
    throw new Error("Invalid application identity: " + message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function onlyKeys(value: Record<string, unknown>, allowed: readonly string[], where: string): void {
    for (const key of Object.keys(value))
        if (!allowed.includes(key)) fail("unexpected field " + where + "." + key);
}

function textField(value: unknown, where: string, max = maxText): string {
    if (typeof value !== "string" || value.length === 0 || value.length > max ||
        value.trim() !== value || forbiddenCharacters.test(value))
        fail(where + " must be a non-empty trimmed string of at most " + String(max) + " characters without control characters");
    return value;
}

function optionalText(value: unknown, where: string, max = maxText): string | null {
    return value === undefined || value === null ? null : textField(value, where, max);
}

function hexField(value: unknown, lengths: readonly number[], where: string): string {
    if (typeof value !== "string" || !lengths.includes(value.length) || !/^[0-9a-f]+$/.test(value))
        fail(where + " must be lowercase hexadecimal with " + lengths.join(" or ") + " digits");
    return value;
}

function artifactPath(value: unknown, where: string): string {
    const path = textField(value, where, maxLongText);
    if (path.includes("\\") || path.startsWith("/") || /^[a-z][a-z0-9+.-]*:/i.test(path) ||
        path.split("/").some(segment => segment === "" || segment === "." || segment === ".."))
        fail(where + " must be a relative path with forward slashes and without empty, '.' or '..' segments");
    return path;
}

function component(value: unknown, where: string): IApplicationComponent {
    if (!isRecord(value)) fail(where + " must be an object");
    onlyKeys(value, ["name", "version"], where);
    return { name: textField(value['name'], where + ".name"), version: textField(value['version'], where + ".version") };
}

function artifact(value: unknown, where: string): IApplicationArtifact {
    if (!isRecord(value)) fail(where + " must be an object");
    onlyKeys(value, ["path", "bytes", "sha256", "sha512"], where);
    if (typeof value['bytes'] !== "number" || !Number.isSafeInteger(value['bytes']) || value['bytes'] < 0)
        fail(where + ".bytes must be a non-negative safe integer");
    return {
        path: artifactPath(value['path'], where + ".path"), bytes: value['bytes'],
        sha256: hexField(value['sha256'], [64], where + ".sha256"),
        sha512: hexField(value['sha512'], [128], where + ".sha512")
    };
}

function list<T>(value: unknown, max: number, where: string, item: (v: unknown, w: string) => T,
                 key: (v: T) => string): T[] {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > max) fail(where + " must be an array of at most " + String(max) + " entries");
    const items = value.map((v, i) => item(v, where + "[" + String(i) + "]"));
    items.sort((a, b) => key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0);
    for (let i = 1; i < items.length; i++)
        if (key(items[i - 1] as T) === key(items[i] as T)) fail("duplicate " + where + " entry " + key(items[i] as T));
    return items;
}

function deepFreeze<T>(value: T): T {
    if (typeof value === "object" && value !== null) {
        for (const child of Object.values(value)) deepFreeze(child);
        Object.freeze(value);
    }
    return value;
}

/**
 * Validate caller input and return the normalized, frozen identity. The
 * chargy-core component is set to `coreVersion`. A different claimed version
 * of chargy-core is rejected instead of silently replaced.
 */
export function normalizeApplicationIdentity(input: IApplicationIdentityInput, coreVersion: string): IApplicationIdentity {
    return normalizeApplicationIdentityFor(input, { name: chargyCore, version: coreVersion });
}

/**
 * Internal. Like `normalizeApplicationIdentity`, but for any implementation,
 * e.g. ChargyCore.NET that replayed a package for an endorsement. The
 * component `implementation.name` is set to `implementation.version`.
 */
export function normalizeApplicationIdentityFor(input: IApplicationIdentityInput, implementation: IApplicationComponent): IApplicationIdentity {
    const value: unknown = input;
    if (!isRecord(value)) fail("must be an object");
    onlyKeys(value, ["@context", "application", "components", "artifacts", "runtime", "origin"], "identity");
    if (value["@context"] !== undefined && value["@context"] !== applicationIdentityContext) fail("unknown @context");
    const app = value['application'], runtime = value['runtime'];
    if (!isRecord(app)) fail("application must be an object");
    onlyKeys(app, ["name", "version", "commit"], "application");
    if (!isRecord(runtime)) fail("runtime must be an object");
    onlyKeys(runtime, ["kind", "description"], "runtime");
    if (typeof runtime['kind'] !== "string" || !(applicationRuntimeKinds as readonly string[]).includes(runtime['kind']))
        fail("runtime['kind'] must be one of " + applicationRuntimeKinds.join(", "));
    const components = list(value['components'], maxApplicationComponents, "components", component, c => c.name);
    const core = components.find(c => c.name === implementation.name);
    if (core && core.version !== implementation.version)
        fail("claims " + implementation.name + " " + core.version + " but the report was produced by " + implementation.version);
    if (!core) {
        if (components.length >= maxApplicationComponents) fail("too many components");
        components.push({ name: textField(implementation.name, "implementation name"),
            version: textField(implementation.version, "core version") });
        components.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    }
    return deepFreeze({
        "@context": applicationIdentityContext,
        application: {
            name: textField(app['name'], "application.name"),
            version: textField(app['version'], "application.version"),
            commit: app['commit'] === undefined || app['commit'] === null ? null : hexField(app['commit'], [40, 64], "application.commit")
        },
        components,
        artifacts: list(value['artifacts'], Math.min(maxApplicationArtifacts, MAX_ARCHIVE_ENTRIES), "artifacts", artifact, a => a.path),
        runtime: { kind: runtime['kind'] as ApplicationRuntimeKind, description: optionalText(runtime['description'], "runtime['description']", maxLongText) },
        origin: optionalText(value['origin'], "origin", maxLongText)
    });
}

/** Validate a release and return it normalized and frozen. Throws on invalid input. */
export function normalizeApplicationRelease(input: IApplicationReleaseInput): IApplicationRelease {
    const value: unknown = input;
    if (!isRecord(value)) fail("release must be an object");
    onlyKeys(value, ["name", "version", "commit", "artifacts"], "release");
    return deepFreeze({
        name: textField(value['name'], "release.name"),
        version: textField(value['version'], "release.version"),
        commit: value['commit'] === undefined || value['commit'] === null ? null : hexField(value['commit'], [40, 64], "release.commit"),
        artifacts: list(value['artifacts'], Math.min(maxApplicationArtifacts, MAX_ARCHIVE_ENTRIES), "release.artifacts", artifact, a => a.path)
    });
}

/**
 * Whether `identity` claims to be `release`: the same name, version and commit, and every
 * artifact the identity lists is a file of the release with the same size and digests.
 * The release may list more files than the identity.
 */
export function identityMatchesRelease(identity: IApplicationIdentity, release: IApplicationRelease): boolean {
    const { name, version, commit } = identity.application;
    if (name !== release.name || version !== release.version || commit !== release.commit) return false;
    const files = new Map(release.artifacts.map(a => [a.path, a]));
    return identity.artifacts.every(a => {
        const file = files.get(a.path);
        return file?.bytes === a.bytes && file.sha256 === a.sha256 && file.sha512 === a.sha512;
    });
}

/** Hash algorithms a build digest may use. */
export const applicationBuildDigestAlgorithms = ["SHA-256", "SHA-384", "SHA-512"] as const;
export type ApplicationBuildDigestAlgorithm = typeof applicationBuildDigestAlgorithms[number];
const buildDigestFunctions: Record<ApplicationBuildDigestAlgorithm, (data: Uint8Array) => Uint8Array> =
    { "SHA-256": sha256, "SHA-384": sha384, "SHA-512": sha512 };

/**
 * One digest that pins all delivered files of a build, e.g. of an application identity or a
 * release: `ALGORITHM:hex` over the UTF-8 bytes of the canonical JSON of the artifact list,
 * sorted by path, each object with exactly the keys `bytes`, `path`, `sha256` and `sha512` in
 * this order and without whitespace. The same files give the same digest in any order; null
 * without files. Validates the artifacts like an identity does. Like the artifacts, a claim:
 * equal digests show that two lists name the same files, not that these files ran.
 */
export function applicationBuildDigest(artifacts: readonly IApplicationArtifact[],
                                       algorithm: ApplicationBuildDigestAlgorithm = "SHA-512"): string | null {
    // Also for callers without type checks.
    if (!(applicationBuildDigestAlgorithms as readonly string[]).includes(algorithm))
        throw new Error("Unsupported build digest algorithm: " + algorithm);
    const files = list(artifacts, Math.min(maxApplicationArtifacts, MAX_ARCHIVE_ENTRIES), "artifacts", artifact, a => a.path);
    return files.length ? algorithm + ":" + bytesToHex(buildDigestFunctions[algorithm](canonicalJSONBytes(files))) : null;
}

export function serializeApplicationIdentity(identity: IApplicationIdentity): Uint8Array {
    return canonicalJSONBytes(identity);
}

/**
 * Parse the canonical bytes from `software/application.json`. Requires the
 * exact canonical, normalized form and the implementation that produced the
 * report as a component with its version: `implementation` is the report's
 * `software`, or a chargy-core version as a string. Validates format only.
 * The content remains a claim of the producer.
 */
export function parseApplicationIdentity(bytes: Uint8Array, implementation: string | IApplicationComponent): IApplicationIdentity {
    let json: string;
    try {
        json = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
        fail("not UTF-8");
    }
    const parsed = parseJSONWithoutDuplicateKeys(json);
    if (!isRecord(parsed) || parsed["@context"] !== applicationIdentityContext) fail("unknown @context");
    const app = parsed['application'];
    if (!isRecord(app) || !Object.hasOwn(app, "commit")) fail("application.commit must be present");
    const runtime = parsed['runtime'];
    if (!isRecord(runtime) || !Object.hasOwn(runtime, "description") || !Object.hasOwn(parsed, "origin") ||
        !Object.hasOwn(parsed, "components") || !Object.hasOwn(parsed, "artifacts"))
        fail("missing required field");
    const identity = normalizeApplicationIdentityFor(parsed as unknown as IApplicationIdentityInput,
        typeof implementation === "string" ? { name: chargyCore, version: implementation } : implementation);
    if (canonicalJSONStringify(identity) !== json) fail("not in canonical, normalized form");
    return identity;
}

/** Digest a delivered file for `IApplicationIdentityInput.artifacts`, e.g. in a build script. */
export function applicationArtifact(path: string, data: Uint8Array): IApplicationArtifact {
    return artifact({ path, bytes: data.length, sha256: bytesToHex(sha256(data)), sha512: bytesToHex(sha512(data)) }, "artifact");
}
