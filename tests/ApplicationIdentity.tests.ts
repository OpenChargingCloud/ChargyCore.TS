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

import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import Ajv from "ajv";
import manifestSchemaV1 from "../schemas/verification-evidence-package-v1.schema.json";
import manifestSchemaV2 from "../schemas/verification-evidence-package-v2.schema.json";
import identitySchema from "../schemas/application-identity-v1.schema.json";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    applicationArtifact, applicationBuildDigest, applicationIdentityContext, createVerificationEvidencePackage, decodeVerificationEvidencePackage,
    identityMatchesRelease, normalizeApplicationRelease, parseVerificationReport, serializeVerificationReport,
    verificationImplementations, verificationReportSchema, verificationReportSchemaV2, verificationReportSchemaV3,
    verificationReportSchemaV4,
    evidencePackageContext, evidencePackageContextV2, normalizeApplicationIdentity, parseApplicationIdentity,
    reproduceEvidencePackage, serializeApplicationIdentity, type IApplicationIdentityInput
} from "@open-charging-cloud/chargy-core";
import packageInfo from "../package.json";
import { canonicalJSONBytes } from "../src/interfaces/CryptoUtils";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";

const name = "historical-session.chargy";
const data = readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url));
const file = { name, data, type: "application/json" };
const core = "@open-charging-cloud/chargy-core";
const bundle = new TextEncoder().encode("console.log('chargy');");
const application: IApplicationIdentityInput = {
    application: { name: "ChargyWebApp", version: "1.6.0", commit: "1dd335cafde5f4906638214338f1a478782b4b21" },
    components: [{ name: "@open-charging-cloud/wwcp-poi", version: "0.8.0" }, { name: "@open-charging-cloud/chargy-gui", version: "0.8.1" }],
    artifacts: [applicationArtifact("index.html", Uint8Array.of(1)), applicationArtifact("chargyWebApp-bundle.js", bundle)],
    runtime: { kind: "browser" },
    origin: "https://chargy.charging.cloud"
};
const manifestKey = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(7), { algorithm: CoseAlgorithms.ES384 });
const trust = { trustedManifestSigner: manifestKey.publicKey() };
const unsigned = { allowUnsigned: true };

function rewriteUnsigned(bytes: Uint8Array, path: string, replacement: Uint8Array): Uint8Array {
    const entries = decodeEvidenceArchive(bytes);
    const { manifest } = decodeVerificationEvidencePackage(bytes, unsigned);
    entries.set(path, replacement);
    const rewritten = { ...manifest, artifacts: manifest.artifacts.map(a => a.path !== path ? a :
        { ...a, length: replacement.length, sha384: createHash("sha384").update(replacement).digest("hex") }) };
    entries.set("manifest.json", canonicalJSONBytes(rewritten));
    entries.set("manifest.mcbor", jsonToMcbor(rewritten as unknown as JsonValue, { readings: () => false }));
    return encodeEvidenceArchive(entries);
}

describe("Application identity in the Verification Evidence Package", () => {
    test("records the application identity in manifest v2 and replays unchanged", async () => {
        const bytes = await createVerificationEvidencePackage([file], { signing: { manifestKey }, application });
        const opened = decodeVerificationEvidencePackage(bytes, trust);
        expect(opened.manifest["@context"]).toBe(evidencePackageContextV2);
        expect(new Ajv().validate(manifestSchemaV2, opened.manifest)).toBe(true);
        expect(new Ajv().validate(manifestSchemaV1, opened.manifest)).toBe(false);
        expect(opened.manifest.artifacts.at(-1)).toMatchObject({ role: "applicationIdentity", path: "software/application.json" });
        const identity = opened.application;
        expect(identity).not.toBeNull();
        expect(new Ajv().validate(identitySchema, identity)).toBe(true);
        expect(identity?.["@context"]).toBe(applicationIdentityContext);
        expect(identity?.components.map(c => c.name)).toEqual([core, "@open-charging-cloud/chargy-gui", "@open-charging-cloud/wwcp-poi"]);
        expect(identity?.components[0]?.version).toBe(packageInfo.version);
        expect(identity?.components[0]?.version).toBe(opened.report.software.version);
        expect(identity?.artifacts.map(a => a.path)).toEqual(["chargyWebApp-bundle.js", "index.html"]);
        expect(identity?.artifacts[0]).toEqual({ path: "chargyWebApp-bundle.js", bytes: bundle.length,
            sha256: createHash("sha256").update(bundle).digest("hex"), sha512: createHash("sha512").update(bundle).digest("hex") });
        expect(identity?.runtime).toEqual({ kind: "browser", description: null });
        expect(Object.isFrozen(identity?.artifacts[0])).toBe(true);
        expect(await reproduceEvidencePackage(bytes, { trust })).toMatchObject({ reproduced: true, differences: [] });
        if (!identity) throw new Error("Expected an application identity");
        expect(await createVerificationEvidencePackage(opened.files, { signing: { manifestKey }, application: identity }))
            .toEqual(bytes);
    });

    test("keeps packages without an identity byte-identical to manifest v1", async () => {
        const bytes = await createVerificationEvidencePackage([file]);
        const opened = decodeVerificationEvidencePackage(bytes, unsigned);
        expect(opened.manifest["@context"]).toBe(evidencePackageContext);
        expect(opened.application).toBeNull();
        expect(new Ajv().validate(manifestSchemaV1, opened.manifest)).toBe(true);
        expect(decodeEvidenceArchive(bytes).has("software/application.json")).toBe(false);
    });

    test("rejects an unknown manifest version and a version that does not match the artifacts", async () => {
        const withContext = (bytes: Uint8Array, context: string): Uint8Array => {
            const entries = decodeEvidenceArchive(bytes);
            const rewritten = { ...decodeVerificationEvidencePackage(bytes, unsigned).manifest, "@context": context };
            entries.set("manifest.json", canonicalJSONBytes(rewritten));
            entries.set("manifest.mcbor", jsonToMcbor(rewritten as unknown as JsonValue, { readings: () => false }));
            return encodeEvidenceArchive(entries);
        };
        const plain = await createVerificationEvidencePackage([file]);
        const identified = await createVerificationEvidencePackage([file], { application });
        // The rewrite alone keeps both packages readable.
        expect(decodeVerificationEvidencePackage(withContext(plain, evidencePackageContext), unsigned).application).toBeNull();
        expect(decodeVerificationEvidencePackage(withContext(identified, evidencePackageContextV2), unsigned).application).not.toBeNull();
        const v3 = evidencePackageContextV2.replace(/v2$/, "v3");
        for (const [bytes, context] of [[plain, v3], [identified, v3], [plain, evidencePackageContextV2],
                                        [identified, evidencePackageContext]] as const)
            expect(() => decodeVerificationEvidencePackage(withContext(bytes, context), unsigned), context).toThrow();
    });

    test("rejects a changed, removed or added identity and a downgrade to manifest v1", async () => {
        const bytes = await createVerificationEvidencePackage([file], { signing: { manifestKey }, application });
        const changed = decodeEvidenceArchive(bytes);
        const json = new TextDecoder().decode(changed.get("software/application.json"));
        changed.set("software/application.json", new TextEncoder().encode(json.replace("1.6.0", "1.6.1")));
        expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(changed), trust)).toThrow();
        const removed = decodeEvidenceArchive(bytes);
        removed.delete("software/application.json");
        expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(removed), trust)).toThrow();

        const plain = await createVerificationEvidencePackage([file]);
        const added = decodeEvidenceArchive(plain);
        added.set("software/application.json", decodeEvidenceArchive(bytes).get("software/application.json") ?? new Uint8Array());
        expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(added), unsigned)).toThrow(/inconsistent/);
    });

    test("checks format and canonical form even in a consistently rewritten unsigned package", async () => {
        const bytes = await createVerificationEvidencePackage([file], { application });
        const identity = decodeVerificationEvidencePackage(bytes, unsigned).application;
        const valid = serializeApplicationIdentity(identity ?? normalizeApplicationIdentity(application, packageInfo.version));
        expect(decodeVerificationEvidencePackage(rewriteUnsigned(bytes, "software/application.json", valid), unsigned).application)
            .toEqual(identity);
        const variants: Record<string, unknown>[] = [
            { ...identity, components: [{ name: core, version: "0.0.1" }] },
            { ...identity, components: [...(identity?.components ?? [])].reverse() },
            { ...identity, artifacts: [...(identity?.artifacts ?? [])].reverse() },
            { ...identity, artifacts: [{ ...identity?.artifacts[0], sha256: "AB".repeat(32) }] },
            { ...identity, artifacts: [{ ...identity?.artifacts[0], path: "../bundle.js" }] },
            { ...identity, "@context": "https://example.org/other" },
            { ...identity, runtime: { kind: "browser" } },
            { ...identity, extra: true }
        ];
        for (const variant of variants)
            expect(() => decodeVerificationEvidencePackage(
                rewriteUnsigned(bytes, "software/application.json", canonicalJSONBytes(variant)), unsigned)).toThrow(/application identity/);
        const pretty = new TextEncoder().encode(JSON.stringify(identity, null, 2));
        expect(() => decodeVerificationEvidencePackage(rewriteUnsigned(bytes, "software/application.json", pretty), unsigned))
            .toThrow(/canonical/);
        const duplicate = new TextEncoder().encode(new TextDecoder().decode(valid).replace('{"@context"', '{"origin":null,"@context"'));
        expect(() => decodeVerificationEvidencePackage(rewriteUnsigned(bytes, "software/application.json", duplicate), unsigned)).toThrow();
    });

    test("validates caller input before the run and never replaces a claimed core version", async () => {
        const invalid: unknown[] = [
            { ...application, components: [{ name: core, version: "0.1.0" }] },
            { ...application, components: [{ name: "a", version: "1" }, { name: "a", version: "2" }] },
            { ...application, artifacts: [...(application.artifacts ?? []), applicationArtifact("index.html", Uint8Array.of(2))] },
            { ...application, application: { name: " ChargyWebApp", version: "1.6.0" } },
            { ...application, application: { name: "ChargyWebApp", version: "1.6.0", commit: "1DD335CA" } },
            { ...application, application: { name: "Chargy\u0007", version: "1.6.0" } },
            { ...application, application: { name: "Chargy\ud800", version: "1.6.0" } },
            { ...application, runtime: { kind: "toaster" } },
            { ...application, artifacts: [{ path: "a.js", bytes: -1, sha256: "0".repeat(64), sha512: "0".repeat(128) }] },
            { ...application, artifacts: [{ path: "a.js", bytes: 1.5, sha256: "0".repeat(64), sha512: "0".repeat(128) }] },
            { ...application, origin: "" },
            { ...application, signature: "trust me" }
        ];
        for (const input of invalid)
            await expect(createVerificationEvidencePackage([file], { application: input as IApplicationIdentityInput }))
                .rejects.toThrow(/application identity/);
        for (const path of ["/abs.js", "C:/x.js", "https://cdn/x.js", "a\\b.js", "a//b.js", "./a.js", "a/../b.js", ""])
            expect(() => applicationArtifact(path, bundle)).toThrow(/application identity/);
        const explicit = normalizeApplicationIdentity({ ...application, components: [{ name: core, version: packageInfo.version }] }, packageInfo.version);
        expect(explicit.components.filter(c => c.name === core)).toHaveLength(1);
        expect(() => parseApplicationIdentity(serializeApplicationIdentity(explicit), "0.0.1")).toThrow(/claims/);
        expect(() => parseApplicationIdentity(Uint8Array.of(0xff), packageInfo.version)).toThrow(/UTF-8/);
    });

    test("captures the caller identity synchronously", async () => {
        const artifacts = [applicationArtifact("chargyWebApp-bundle.js", bundle)];
        const input = { ...application, artifacts };
        const pending = createVerificationEvidencePackage([file], { application: input });
        artifacts.length = 0;
        const opened = decodeVerificationEvidencePackage(await pending, unsigned);
        expect(opened.application?.artifacts).toHaveLength(1);
    });

    test("agrees with its schema on paths and texts the decoder accepts or rejects", () => {
        const base = JSON.parse(JSON.stringify(normalizeApplicationIdentity(application, packageInfo.version))) as Record<string, unknown>;
        const artifact = { path: "a.js", bytes: 1, sha256: "0".repeat(64), sha512: "0".repeat(128) };
        const withPath = (path: string): unknown => ({ ...base, artifacts: [{ ...artifact, path }] });
        const withName = (name: string): unknown => ({ ...base, application: { ...(base['application'] as object), name } });
        const decodes = (value: unknown): boolean => {
            try {
                normalizeApplicationIdentity(value as IApplicationIdentityInput, packageInfo.version);
                return true;
            } catch {
                return false;
            }
        };
        const validate = new Ajv().compile(identitySchema);
        const cases: [string, unknown, boolean][] = [
            ["path", withPath("dist/chargy.js"), true], ["path with spaces inside", withPath("my app/a.js"), true],
            ["name with emoji", withName("Chargy \u{1F50C}"), true], ["name with accents", withName("Prüfstelle Köln"), true],
            ["trailing slash", withPath("dist/"), false], ["leading space", withPath(" a.js"), false],
            ["trailing space", withPath("a.js "), false], ["empty segment", withPath("dist//a.js"), false],
            ["absolute path", withPath("/a.js"), false], ["dot segment", withPath("dist/../a.js"), false],
            ["lone high surrogate", withName("a\ud800b"), false], ["lone low surrogate", withName("a\udc00"), false],
            ["control character", withName("a\u0007"), false]
        ];
        for (const [label, value, valid] of cases) {
            expect(decodes(value), label).toBe(valid);
            expect(validate(value), label).toBe(valid);
        }
        // Only the length differs: JSON Schema counts code points, the decoder UTF-16 code units.
        const astral = withName("\u{1F50C}".repeat(200));
        expect([validate(astral), decodes(astral)]).toEqual([true, false]);
    });

    test("pins all delivered files of a build with one digest, independent of their order", () => {
        const index = applicationArtifact("assets/index.js", new TextEncoder().encode("example web bundle"));
        const html = applicationArtifact("index.html", new TextEncoder().encode("<!doctype html>"));
        // Known answer, also for ChargyCore.NET: computed outside Core from the documented byte form.
        const hex = (algorithm: string, text: string): string => createHash(algorithm).update(text).digest("hex");
        const bytes = "[" + [index, html].map(a => '{"bytes":' + String(a.bytes) + ',"path":' + JSON.stringify(a.path) +
            ',"sha256":"' + a.sha256 + '","sha512":"' + a.sha512 + '"}').join(",") + "]";
        expect(applicationBuildDigest([html, index])).toBe("SHA-512:" + hex("sha512", bytes));
        expect(applicationBuildDigest([index, html])).toBe("SHA-512:2f81f9ceac37bfdd68d8b5fb51666559e81e2f3a0ae8a1044f52d9e5fc53ad23" +
            "f9c3c5a22454853110ac41823b4f826fed2bd9b93c9d1b558b70cea559d52e9e");
        expect(applicationBuildDigest([index, html], "SHA-256")).toBe("SHA-256:5aa3a27a0b022c0c3a3d1cc9e8ad1c70446798be6b9638210fe1cc0e91b5e151");
        expect(applicationBuildDigest([index, html], "SHA-384")).toBe("SHA-384:" + hex("sha384", bytes));
        // An identity and the release it claims to be give the same digest for the same files.
        const identity = normalizeApplicationIdentity({ ...application, artifacts: [html, index] }, packageInfo.version);
        const release = normalizeApplicationRelease({ ...identity.application, artifacts: [index, html] });
        expect(identityMatchesRelease(identity, release)).toBe(true);
        expect(applicationBuildDigest(identity.artifacts)).toBe(applicationBuildDigest(release.artifacts));
        // Any change to a file changes the digest; no files, no digest.
        expect(applicationBuildDigest([{ ...index, bytes: index.bytes + 1 }, html])).not.toBe(applicationBuildDigest([index, html]));
        expect(applicationBuildDigest([index])).not.toBe(applicationBuildDigest([index, html]));
        expect(applicationBuildDigest([])).toBeNull();
        expect(() => applicationBuildDigest([index, index])).toThrow("duplicate");
        expect(() => applicationBuildDigest([{ ...index, sha256: index.sha256.toUpperCase() }])).toThrow("Invalid application identity");
        expect(() => applicationBuildDigest([index], "MD5" as "SHA-512")).toThrow("Unsupported build digest algorithm");
    });

    test.each([["ChargyCore.NET", "0.24.1"], ["ChargyCore.RS", "0.1.0"]])("accepts %s as the implementation that produced a report or a package identity", async (name, version) => {
        expect(verificationImplementations).toEqual([core, "ChargyCore.NET", "ChargyCore.RS"]);
        const opened = decodeVerificationEvidencePackage(await createVerificationEvidencePackage([file], { application }), unsigned);
        const port = { name, version };
        // A report of a port names itself; the decoder and every report schema accept it, and nothing else.
        const report = { ...opened.report, software: port };
        expect(parseVerificationReport(serializeVerificationReport(report)).software).toEqual(port);
        const schemas = [verificationReportSchema, verificationReportSchemaV2, verificationReportSchemaV3, verificationReportSchemaV4];
        expect(schemas.some(s => new Ajv().validate(s, report))).toBe(true);
        const other = { ...opened.report, software: { name: "Other", version: "1.0.0" } };
        expect(schemas.some(s => new Ajv().validate(s, other))).toBe(false);
        expect(() => parseVerificationReport(JSON.stringify(other))).toThrow();
        // Its package identity lists the port as the implementation, with the report's version.
        const identity = opened.application;
        if (!identity) throw new Error("Expected an application identity");
        const components = [...identity.components.filter(c => c.name !== core), port].sort((a, b) => a.name < b.name ? -1 : 1);
        const bytes = canonicalJSONBytes({ ...identity, components });
        expect(parseApplicationIdentity(bytes, port).components).toContainEqual(port);
        expect(new Ajv().validate(identitySchema, JSON.parse(new TextDecoder().decode(bytes)))).toBe(true);
        expect(() => parseApplicationIdentity(bytes, { ...port, version: "0.0.1" })).toThrow(`claims ${name} ${version}`);
        expect(() => parseApplicationIdentity(bytes, packageInfo.version)).toThrow("canonical");
        expect(parseApplicationIdentity(serializeApplicationIdentity(identity), packageInfo.version)).toEqual(identity);
    });
});
