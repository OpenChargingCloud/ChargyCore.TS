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
import { createHash, X509Certificate } from "node:crypto";
import Ajv from "ajv";
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import schema from "../schemas/evidence-endorsement-v1.schema.json";
import longTermSchemaV3 from "../schemas/long-term-verification-v3.schema.json";
import longTermSchemaV4 from "../schemas/long-term-verification-v4.schema.json";
import {
    appendEvidenceEndorsement, appendEvidenceTimestamp, appendTimeRound, chainExtends, createEvidenceEndorsement, createEvidenceTimeRequest,
    createTimeRoundRequest, createVerificationDecisionLog, createVerificationEvidencePackage, decodeVerificationEvidencePackage,
    encodeVerificationReportToMcbor, evidenceEndorsementContentType, evidenceEndorsementContext, extractOriginalEvidencePackage,
    longTermKeyId, longTermReportContextV4, normalizeApplicationIdentity, previewEvidenceEndorsement, reproduceEvidencePackage, rfc3161KeyId, signEvidenceTimeRequest, signTimeRound,
    verificationReportDifferences, verificationSoftware, verifyEvidenceEndorsements, verifyLongTermEvidence, type IApplicationIdentityInput,
    type IEvidencePackageTrust, type ILongTermPolicy, type IMeterKeyTrustPolicy
} from "@open-charging-cloud/chargy-core";
import bindings from "./fixtures/VerificationReport/historical.key-policy.json";
import { applicationArtifact, normalizeApplicationIdentityFor } from "../src/ApplicationIdentity";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";
import { signEvidencePayload } from "../src/EvidenceCose";
import { canonicalJSONBytes } from "../src/interfaces/CryptoUtils";
import { tsaCoseKey } from "../src/RFC3161";

const name = "historical-session.chargy";
const file = { name, data: readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url)) };
const year = (y: number): number => Date.UTC(y, 0, 1);
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384,
    new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), clock = key(4), app = key(8), officer = key(9), service = key(10);
const verification = { meterKeyTrust: bindings as IMeterKeyTrustPolicy };
const meterId = bindings.bindings[0]?.key.id;
if (meterId === undefined || meterId === "") throw new Error("Missing fixture meter key");
const trust = { trustedManifestSigner: producer.publicKey() };
const vep = await createVerificationEvidencePackage([file], { signing: { manifestKey: producer },
    verification: { ...verification, createdAt: new Date(year(2025)) } });
const other = await createVerificationEvidencePackage([file], { signing: { manifestKey: producer },
    verification: { ...verification, createdAt: new Date(year(2026)) } });
const policy: ILongTermPolicy = {
    id: "endorsement-test-policy", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ECDSA-secp256r1-SHA256"].map(algorithm => ({
        algorithm, validFrom: year(2020), deprecatedFrom: null, forbiddenFrom: null
    })),
    keys: [producer, clock].map(k => longTermKeyId(k)).concat(meterId)
        .map(keyId => ({ keyId, validFrom: year(2020), validUntil: year(2060), revokedFrom: null, checkedThrough: year(2050) }))
};
const longTerm = { trust, verification, evaluatedAt: year(2030), policy, timeAuthorities: [clock.publicKey()] };
const application: IApplicationIdentityInput = {
    application: { name: "ChargyWebApp", version: "1.6.0" }, runtime: { kind: "browser" }
};
const endorsers = { endorsers: [{ role: "application" as const, key: app.publicKey() }, { role: "officer" as const, key: officer.publicKey() }] };
const sha512 = (bytes: Uint8Array): string => createHash("sha512").update(bytes).digest("hex");
const sha256 = (bytes: Uint8Array | string): string => createHash("sha256").update(bytes).digest("hex");
const unsigned: IEvidencePackageTrust = { allowUnsigned: true };
const implementation = { name: verificationSoftware.name, version: verificationSoftware.version };

function stamp(bytes: Uint8Array, y: number): Uint8Array {
    return appendEvidenceTimestamp(bytes, signEvidenceTimeRequest(createEvidenceTimeRequest(bytes), year(y), clock));
}

const reproduction = await reproduceEvidencePackage(vep, { trust, verification });
const appEndorsement = createEvidenceEndorsement(vep, { role: "application", statement: "replayed", reproduction, application }, app);
const first = stamp(appendEvidenceEndorsement(vep, appEndorsement), 2027);
const officerEndorsement = createEvidenceEndorsement(first, { role: "officer", statement: "acknowledged",
    authority: "Eichamt Musterstadt", reference: "AZ 4711/2026", claimedAt: year(2028) }, officer);
const chain = stamp(appendEvidenceEndorsement(first, officerEndorsement), 2029);

describe("Endorsements of a Verification Evidence Package", () => {
    test("records application and officer endorsements in the chain and covers them by later timestamps", async () => {
        expect([...decodeEvidenceArchive(chain).keys()]).toEqual(["endorsements/0001.cose", "endorsements/0003.cose",
            "evidence.vep", "timestamps/0002.cose", "timestamps/0004.cose"]);
        expect(extractOriginalEvidencePackage(chain)).toEqual(vep);
        const result = verifyEvidenceEndorsements(chain, endorsers);
        expect(Object.isFrozen(result.endorsements[0]?.claim)).toBe(true);
        expect(result.packageSha512).toBe(sha512(vep));
        const archivedPolicyDigest = "SHA-256:" + sha256(decodeVerificationEvidencePackage(vep, trust).policyJSON);
        expect(result.endorsements).toMatchObject([
            { position: 0, keyId: longTermKeyId(app), signature: "verified", algorithm: "ES384",
              coveringTimestamps: [0, 1], coveringTimeRounds: [],
              claim: { "@context": evidenceEndorsementContext, packageDigest: "SHA-512:" + sha512(vep), role: "application",
                       statement: "replayed", applicationCheck: null, authority: null, reference: null, claimedAt: null,
                       replay: { reproduced: true, reportMatches: true, policyMatches: true, findingsMatch: true, archivedPolicyDigest,
                                 manifestSignature: "verified", implementation,
                                 application: normalizeApplicationIdentity(application, verificationSoftware.version) } } },
            { position: 2, keyId: longTermKeyId(officer), signature: "verified", coveringTimestamps: [1],
              claim: { role: "officer", statement: "acknowledged", replay: null, authority: "Eichamt Musterstadt",
                       reference: "AZ 4711/2026", claimedAt: year(2028) } }
        ]);
        const replay = result.endorsements[0]?.claim.replay;
        expect(replay?.originalReportDigest).toBe(replay?.actualReportDigest);
        // The archived policy digest is the manifest's, not the report's digest of its policy projection.
        const opened = decodeVerificationEvidencePackage(vep, trust);
        expect(replay?.archivedPolicyDigest).toBe("SHA-256:" + opened.manifest.policySha256);
        expect(replay?.archivedPolicyDigest).not.toBe("SHA-256:" + opened.report.policySha256);
        for (const endorsement of result.endorsements) expect(new Ajv().validate(schema, endorsement.claim)).toBe(true);
        const report = await verifyLongTermEvidence(chain, longTerm);
        expect(report).toMatchObject({ reproduced: true, preservation: "preserved", firstProvenAt: year(2027),
            packageSha512: sha512(vep), timestamps: [{ issued: { at: year(2027) } }, { issued: { at: year(2029) } }] });
        // Each timestamp covers the original and every earlier entry, endorsements included.
        const entries = decodeEvidenceArchive(chain);
        const digest = (path: string): string => createHash("sha384").update(entries.get(path) ?? new Uint8Array()).digest("hex");
        expect(createEvidenceTimeRequest(chain).previousDigests).toEqual(
            ["endorsements/0001.cose", "timestamps/0002.cose", "endorsements/0003.cose", "timestamps/0004.cose"].map(digest));
        const request = createTimeRoundRequest(chain);
        const rounds = appendTimeRound(chain, request, [signTimeRound(request, year(2030), 1000, clock)]);
        expect(verifyEvidenceEndorsements(rounds, endorsers).endorsements.map(e => e.coveringTimeRounds)).toEqual([[0], [0]]);
        expect(() => appendEvidenceEndorsement(rounds, officerEndorsement)).toThrow();
    });

    test("rejects an endorsement of another package and a package changed afterwards", async () => {
        expect(() => appendEvidenceEndorsement(other, appEndorsement)).toThrow("does not bind this evidence package");
        expect(() => appendEvidenceEndorsement(first, appEndorsement)).toThrow("Repeated endorsement");
        const changed = decodeEvidenceArchive(chain);
        changed.set("evidence.vep", other);
        const tampered = encodeEvidenceArchive(changed);
        expect(() => verifyEvidenceEndorsements(tampered, endorsers)).toThrow();
        await expect(verifyLongTermEvidence(tampered, longTerm)).rejects.toThrow();
        const moved = decodeEvidenceArchive(chain);
        const endorsement = moved.get("endorsements/0003.cose");
        if (!endorsement) throw new Error("Missing endorsement");
        moved.delete("endorsements/0003.cose");
        moved.set("endorsements/0005.cose", endorsement);
        expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(moved), endorsers)).toThrow();
        const removed = decodeEvidenceArchive(chain);
        removed.delete("endorsements/0001.cose");
        expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(removed), endorsers)).toThrow();
    });

    test("separates unknown signers, swapped roles and damaged signatures per endorsement", () => {
        const signatures = (endorserTrust: Parameters<typeof verifyEvidenceEndorsements>[1], bytes = chain): string[] =>
            verifyEvidenceEndorsements(bytes, endorserTrust).endorsements.map(e => e.signature);
        expect(signatures({ endorsers: [] })).toEqual(["unknownSigner", "unknownSigner"]);
        expect(signatures({ endorsers: [{ role: "application", key: app.publicKey() }] })).toEqual(["verified", "unknownSigner"]);
        expect(signatures({ endorsers: [{ role: "officer", key: app.publicKey() }, { role: "application", key: officer.publicKey() }] }))
            .toEqual(["roleMismatch", "roleMismatch"]);
        expect(signatures({ endorsers: [{ role: "application", key: app.publicKey() }, { role: "officer", key: app.publicKey() },
            { role: "officer", key: officer.publicKey() }] })).toEqual(["verified", "verified"]);
        // A valid signature over no endorsement at all is rejected before any key is consulted.
        const forged = signEvidencePayload(new Uint8Array(0), app, evidenceEndorsementContentType);
        const envelope = decodeEvidenceArchive(chain).get("endorsements/0001.cose");
        if (!envelope) throw new Error("Missing endorsement");
        const damaged = envelope.slice();
        damaged[damaged.length - 1] = (damaged.at(-1) ?? 0) ^ 1;
        expect(signatures(endorsers, appendEvidenceEndorsement(vep, damaged))).toEqual(["invalidSignature"]);
        expect(() => appendEvidenceEndorsement(vep, forged)).toThrow("Invalid evidence endorsement");
        expect(() => verifyEvidenceEndorsements(chain, { endorsers: [...endorsers.endorsers, { role: "officer", key: officer }] }))
            .toThrow("Repeated endorser trust entry");
    });

    test("requires a fresh local replay of exactly this package and an independent clock", async () => {
        const foreign = await reproduceEvidencePackage(other, { trust, verification });
        expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "replayed", reproduction: foreign }, officer))
            .toThrow("Replay this exact evidence package");
        expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "replayed",
            reproduction: structuredClone(reproduction) }, officer)).toThrow("Replay this exact evidence package");
        expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged",
            reproduction } as unknown as Parameters<typeof createEvidenceEndorsement>[1], officer)).toThrow();
        // Changing the returned object does not change the recorded outcome.
        const negative = await reproduceEvidencePackage(vep, { trust, verification: {} });
        expect(negative).toMatchObject({ reproduced: false, policyMatches: false });
        const mutable = negative as { reproduced: boolean };
        mutable.reproduced = true;
        const signed = appendEvidenceEndorsement(vep, createEvidenceEndorsement(vep,
            { role: "officer", statement: "replayed", reproduction: negative }, officer), negative.actualReport);
        expect(verifyEvidenceEndorsements(signed, endorsers).endorsements[0]).toMatchObject({
            signature: "verified", claim: { replay: { reproduced: false, policyMatches: false, findingsMatch: false, application: null } } });
        await expect(verifyLongTermEvidence(chain, { ...longTerm, timeAuthorities: [clock.publicKey(), officer.publicKey()] }))
            .rejects.toThrow("non-independent time authority");
    });

    test("lets only a valid signature of the time authority disqualify it as the clock", async () => {
        const byClock = createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged" }, clock);
        const forged = byClock.slice();
        forged[forged.length - 1] = (forged.at(-1) ?? 0) ^ 1;
        // The forgery names the clock in its unauthenticated key ID but carries no valid signature of it.
        const withForgery = stamp(appendEvidenceEndorsement(first, forged), 2029);
        expect(verifyEvidenceEndorsements(withForgery, { endorsers: [{ role: "officer", key: clock.publicKey() }] })
            .endorsements.map(e => [e.keyId, e.signature])).toEqual([
            [longTermKeyId(app), "unknownSigner"], [longTermKeyId(clock), "invalidSignature"]]);
        await expect(verifyLongTermEvidence(withForgery, longTerm)).resolves.toMatchObject({ reproduced: true, preservation: "preserved" });
        await expect(verifyLongTermEvidence(stamp(appendEvidenceEndorsement(first, byClock), 2029), longTerm))
            .rejects.toThrow("non-independent time authority");
    });

    test("disqualifies a pinned RFC 3161 time authority whose key signed an endorsement", async () => {
        const fixture = (path: string): Uint8Array => Uint8Array.from(readFileSync(new URL("./fixtures/time/" + path, import.meta.url)));
        const fromJwk = (certificate: Uint8Array): CoseKey => {
            const jwk = new X509Certificate(certificate).publicKey.export({ format: "jwk" });
            const bytes = (value: string | undefined): Uint8Array => Uint8Array.from(Buffer.from(value ?? "", "base64url"));
            return jwk.kty === "RSA" ? CoseKey.fromRsaPublicKey(bytes(jwk.n), bytes(jwk.e))
                : CoseKey.fromCoordinates(CoseCurves.P256, bytes(jwk.x), bytes(jwk.y));
        };
        // RSA and P-256 leaves yield the key that Node reads from the certificate.
        for (const leaf of ["tsa.der", "ec-tsa.der", "endorsing-tsa.der"])
            expect(longTermKeyId(tsaCoseKey(fixture(leaf))), leaf).toBe(longTermKeyId(fromJwk(fixture(leaf))));
        // The public test scalar of endorsing-tsa.der, see tests/fixtures/time/README.md.
        const tsa = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(11), { algorithm: CoseAlgorithms.ES256 });
        const certificate = fixture("endorsing-tsa.der");
        expect(longTermKeyId(tsaCoseKey(certificate))).toBe(longTermKeyId(tsa));
        const second = key(5);
        const options = { ...longTerm, history: { bindings: [] }, timeAuthorities: [clock.publicKey(), second.publicKey()],
            policy: { ...policy, keys: [...policy.keys, { ...policy.keys[0], keyId: longTermKeyId(second) }] as ILongTermPolicy["keys"] },
            timeQuorum: { required: 2, maxUncertaintyMs: 2000, authorities: [
                { keyId: longTermKeyId(clock), holder: "A" }, { keyId: longTermKeyId(second), holder: "B" },
                { keyId: rfc3161KeyId(certificate), holder: "TSA", certificate, policyOid: "1.2.3.4.1" }] } };
        const rounded = (endorsement: Uint8Array): Uint8Array => {
            const endorsed = appendEvidenceEndorsement(vep, endorsement);
            const request = createTimeRoundRequest(endorsed);
            return appendTimeRound(endorsed, request, [signTimeRound(request, year(2027), 10, clock),
                signTimeRound(request, year(2027) + 5, 10, second)]);
        };
        const byTsa = createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged" }, tsa);
        const forged = byTsa.slice();
        forged[forged.length - 1] = (forged.at(-1) ?? 0) ^ 1;
        await expect(verifyLongTermEvidence(rounded(forged), options)).resolves.toMatchObject({ reproduced: true });
        await expect(verifyLongTermEvidence(rounded(byTsa), options)).rejects.toThrow("non-independent time authority");
    });

    test("never makes a package more valid", async () => {
        const plain = stamp(stamp(vep, 2027), 2029);
        const relevant = (r: Awaited<ReturnType<typeof verifyLongTermEvidence>>): unknown =>
            ({ reproduced: r.reproduced, preservation: r.preservation, firstProvenAt: r.firstProvenAt, packageSha512: r.packageSha512 });
        // The application endorsement claims a successful replay, but without the meter-key trust the replay fails.
        const options = { ...longTerm, verification: {} };
        const [without, endorsed] = await Promise.all([verifyLongTermEvidence(plain, options), verifyLongTermEvidence(chain, options)]);
        expect(verifyEvidenceEndorsements(chain, endorsers).endorsements[0]).toMatchObject({
            signature: "verified", claim: { replay: { reproduced: true } } });
        expect(without.reproduced).toBe(false);
        expect(relevant(endorsed)).toEqual(relevant(without));
        expect(relevant(await verifyLongTermEvidence(chain, longTerm))).toEqual(relevant(await verifyLongTermEvidence(plain, longTerm)));
        const original = extractOriginalEvidencePackage(chain);
        expect(original).toEqual(vep);
        expect(await reproduceEvidencePackage(original, { trust, verification: {} }))
            .toEqual(await reproduceEvidencePackage(vep, { trust, verification: {} }));
    });

    test("supports the service flow: an unsigned package of a web application, replayed and endorsed by a service", async () => {
        // The web application holds no key. It packages its local check unsigned and with its identity.
        const submitted = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const replayed = await reproduceEvidencePackage(submitted, { trust: unsigned, verification });
        expect(replayed).toMatchObject({ reproduced: true, findingsMatch: true });
        const server: IApplicationIdentityInput = { application: { name: "Chargy Verification Service", version: "1.0.0" },
            runtime: { kind: "node" }, origin: "https://verify.example.org" };
        const endorsed = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted, { role: "service",
            statement: "replayed", reproduction: replayed, application: server, authority: "Example Open Source Services" }, service));
        const trusted = (role: "service" | "application"): string | undefined =>
            verifyEvidenceEndorsements(endorsed, { endorsers: [{ role, key: service.publicKey() }] }).endorsements[0]?.signature;
        expect(trusted("service")).toBe("verified");
        expect(trusted("application")).toBe("roleMismatch");
        const [assessment] = verifyEvidenceEndorsements(endorsed, { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements;
        expect(assessment?.claim).toMatchObject({ role: "service", authority: "Example Open Source Services",
            replay: { reproduced: true, manifestSignature: "unsigned", implementation,
                      application: { application: { name: "Chargy Verification Service" }, origin: "https://verify.example.org",
                                     components: [{ name: verificationSoftware.name, version: verificationSoftware.version }] } } });
        expect(new Ajv().validate(schema, assessment?.claim)).toBe(true);
        // The package identity stays the web application's, unchanged by the endorsement.
        expect(decodeVerificationEvidencePackage(extractOriginalEvidencePackage(endorsed), unsigned).application?.application.name)
            .toBe("ChargyWebApp");
    });

    test("separates matching findings from a byte-identical report of the same implementation", async () => {
        // A package produced by another version: the report differs in software only.
        const plain = await createVerificationEvidencePackage([file], { verification: { ...verification, createdAt: new Date(year(2025)) } });
        const opened = decodeVerificationEvidencePackage(plain, unsigned);
        const report = { ...opened.report, software: { ...opened.report.software, version: "0.0.1" } };
        const entries = decodeEvidenceArchive(plain);
        entries.set("reports/verification.mcbor", encodeVerificationReportToMcbor(report));
        entries.set("reports/verification.json", canonicalJSONBytes(report));
        entries.set("reports/decisions.json", canonicalJSONBytes(createVerificationDecisionLog(report)));
        const manifest = { ...opened.manifest, software: report.software, artifacts: opened.manifest.artifacts.map(artifact => {
            const bytes = entries.get(artifact.path) ?? new Uint8Array();
            return { ...artifact, length: bytes.length, sha384: createHash("sha384").update(bytes).digest("hex") };
        }) };
        entries.set("manifest.json", canonicalJSONBytes(manifest));
        entries.set("manifest.mcbor", jsonToMcbor(manifest, { readings: () => false }));
        const older = encodeEvidenceArchive(entries);
        const replayed = await reproduceEvidencePackage(older, { trust: unsigned, verification });
        expect(replayed).toMatchObject({ reproduced: false, reportMatches: false, policyMatches: true, findingsMatch: true,
            differences: ["/software/version"] });
        const claim = verifyEvidenceEndorsements(appendEvidenceEndorsement(older, createEvidenceEndorsement(older,
            { role: "service", statement: "replayed", reproduction: replayed }, service)), { endorsers: [] }).endorsements[0]?.claim;
        expect(claim?.replay).toMatchObject({ reproduced: false, reportMatches: false, findingsMatch: true });
        expect(claim?.replay?.originalReportDigest).not.toBe(claim?.replay?.actualReportDigest);
        // Different findings never match.
        expect(await reproduceEvidencePackage(older, { trust: unsigned, verification: {} })).toMatchObject({ findingsMatch: false });
    });

    test("accepts a replay by another implementation that lists itself in the replaying application", () => {
        const dotnet = { name: "ChargyCore.NET", version: "1.0.0" };
        const server = JSON.parse(JSON.stringify(normalizeApplicationIdentityFor({
            application: { name: "Chargy Verification Service", version: "1.0.0" }, runtime: { kind: "other", description: ".NET 10" }
        }, dotnet))) as Record<string, unknown>;
        const replay = { reproduced: false, reportMatches: false, policyMatches: true, findingsMatch: true,
            originalReportDigest: "SHA-256:" + "a".repeat(64), actualReportDigest: "SHA-256:" + "b".repeat(64),
            archivedPolicyDigest: "SHA-256:" + "c".repeat(64), manifestSignature: "unsigned", implementation: dotnet, application: server };
        const claim = { "@context": evidenceEndorsementContext, packageDigest: "SHA-512:" + sha512(vep), role: "service",
            statement: "replayed", replay, applicationCheck: null, authority: null, reference: null, claimedAt: null };
        const sign = (value: Record<string, unknown>): Uint8Array => signEvidencePayload(
            jsonToMcbor(value as JsonValue, { readings: () => false }), service, evidenceEndorsementContentType);
        const [accepted] = verifyEvidenceEndorsements(appendEvidenceEndorsement(vep, sign(claim)),
            { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements;
        expect(accepted).toMatchObject({ signature: "verified", claim: { replay: { implementation: dotnet, findingsMatch: true } } });
        expect(new Ajv().validate(schema, claim)).toBe(true);
        const ownCore = JSON.parse(JSON.stringify(normalizeApplicationIdentity(application, verificationSoftware.version))) as unknown;
        const otherVersion = { ...server, components: [{ ...dotnet, version: "1.0.1" }] };
        const { implementation: _, ...withoutImplementation } = replay;
        for (const changed of [{ application: ownCore }, { application: otherVersion }, { reportMatches: true,
            actualReportDigest: "SHA-256:" + "a".repeat(64), findingsMatch: false }, { manifestSignature: "maybe" }, { implementation: { name: "ChargyCore.NET" } }])
            expect(() => appendEvidenceEndorsement(vep, sign({ ...claim, replay: { ...replay, ...changed } })), JSON.stringify(changed))
                .toThrow("Invalid evidence endorsement");
        expect(() => appendEvidenceEndorsement(vep, sign({ ...claim, replay: withoutImplementation }))).toThrow("Invalid evidence endorsement");
    });

    test("validates every claim and requires the canonical payload", () => {
        const invalid = [{ authority: "" }, { authority: " Eichamt" }, { reference: "AZ\n4711" }, { authority: "x".repeat(257) },
            { claimedAt: -1 }, { claimedAt: 1.5 }];
        for (const extra of invalid)
            expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged", ...extra }, officer))
                .toThrow("Invalid evidence endorsement");
        expect(() => createEvidenceEndorsement(vep, { role: "auditor" as "officer", statement: "acknowledged" }, officer)).toThrow();
        const claim = { "@context": evidenceEndorsementContext, packageDigest: "SHA-512:" + sha512(vep), role: "officer",
            statement: "acknowledged", replay: null, applicationCheck: null, authority: null, reference: null, claimedAt: null };
        const sign = (value: Record<string, unknown>): Uint8Array => signEvidencePayload(
            jsonToMcbor(value as JsonValue, { readings: () => false }), officer, evidenceEndorsementContentType);
        expect(verifyEvidenceEndorsements(appendEvidenceEndorsement(vep, sign(claim)), endorsers).endorsements[0]?.signature)
            .toBe("verified");
        for (const value of [{ ...claim, extra: 1 }, { ...claim, authority: undefined }, { ...claim, statement: "replayed" },
            { ...claim, "@context": "https://example.org/v2" }, { ...claim, packageDigest: "SHA-512:" + sha512(vep).toUpperCase() }, { ...claim, applicationCheck: undefined }])
            expect(() => appendEvidenceEndorsement(vep, sign(JSON.parse(JSON.stringify(value)) as Record<string, unknown>))).toThrow();
        expect(() => appendEvidenceEndorsement(vep, signEvidencePayload(jsonToMcbor(claim, { readings: () => false }),
            officer, "application/cbor"))).toThrow();
        expect(new Ajv().validate(schema, { ...claim, statement: "replayed" })).toBe(false);
    });

    test("lets a service sign only what it replayed", () => {
        // A service that does not replay has nothing to sign: no builder, decoder or schema accepts it.
        expect(() => createEvidenceEndorsement(vep, { role: "service", statement: "acknowledged" }, service))
            .toThrow("a service signs only the statement replayed");
        expect(() => previewEvidenceEndorsement(vep, { role: "service", statement: "acknowledged" }))
            .toThrow("a service signs only the statement replayed");
        const claim = { "@context": evidenceEndorsementContext, packageDigest: "SHA-512:" + sha512(vep), role: "service",
            statement: "acknowledged", replay: null, applicationCheck: null, authority: null, reference: null, claimedAt: null };
        const signed = signEvidencePayload(jsonToMcbor(claim, { readings: () => false }), service, evidenceEndorsementContentType);
        expect(() => appendEvidenceEndorsement(vep, signed)).toThrow("a service signs only the statement replayed");
        expect(new Ajv().validate(schema, claim)).toBe(false);
        for (const role of ["application", "officer"])
            expect(new Ajv().validate(schema, { ...claim, role })).toBe(true);
    });

    test("names the hash algorithm in every digest and accepts any listed algorithm", () => {
        const digestOf = (algorithm: string, bytes: Uint8Array | string): string =>
            algorithm.toUpperCase().replace("SHA", "SHA-") + ":" + createHash(algorithm).update(bytes).digest("hex");
        const sign = (value: Record<string, unknown>): Uint8Array => signEvidencePayload(
            jsonToMcbor(value as JsonValue, { readings: () => false }), service, evidenceEndorsementContentType);
        const claim = { "@context": evidenceEndorsementContext, packageDigest: digestOf("sha384", vep), role: "service",
            statement: "replayed", applicationCheck: null, authority: null, reference: null, claimedAt: null,
            replay: { reproduced: false, reportMatches: false, policyMatches: true, findingsMatch: true,
                originalReportDigest: digestOf("sha512", "a"), actualReportDigest: digestOf("sha512", "b"),
                archivedPolicyDigest: digestOf("sha256", "c"), manifestSignature: "unsigned", implementation, application: null } };
        for (const algorithm of ["sha256", "sha384", "sha512"]) {
            const value = { ...claim, packageDigest: digestOf(algorithm, vep) };
            expect(verifyEvidenceEndorsements(appendEvidenceEndorsement(vep, sign(value)), { endorsers: [] }).endorsements[0]?.claim
                .packageDigest, algorithm).toBe(value.packageDigest);
            expect(new Ajv().validate(schema, value), algorithm).toBe(true);
        }
        expect(() => appendEvidenceEndorsement(vep, sign({ ...claim, packageDigest: digestOf("sha384", other) })))
            .toThrow("does not bind this evidence package");
        const hex512 = sha512(vep);
        for (const packageDigest of ["SHA-1:" + "a".repeat(40), "MD5:" + "a".repeat(32), "sha-512:" + hex512, "SHA512:" + hex512,
            "SHA-512:" + hex512.slice(1), "SHA-512:" + hex512.toUpperCase(), "SHA-512 " + hex512, hex512, "SHA-512:", ":" + hex512]) {
            expect(() => appendEvidenceEndorsement(vep, sign({ ...claim, packageDigest })), packageDigest).toThrow("Invalid evidence endorsement");
            expect(new Ajv().validate(schema, { ...claim, packageDigest }), packageDigest).toBe(false);
        }
        // Both report digests use one algorithm, so equal reports always give equal digests.
        const mixed = { ...claim, replay: { ...claim.replay, actualReportDigest: digestOf("sha256", "b") } };
        expect(() => appendEvidenceEndorsement(vep, sign(mixed))).toThrow("must use the same algorithm");
    });

    test("names the release an identity check found and where its reference is published, only for a matching identity", async () => {
        const bundle = applicationArtifact("app.js", new TextEncoder().encode("bundle"));
        const styles = applicationArtifact("app.css", new TextEncoder().encode("styles"));
        const submitted = await createVerificationEvidencePackage([file], { application: { ...application, artifacts: [bundle] },
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const document = new TextEncoder().encode('{"name":"ChargyWebApp","version":"1.6.0"}');
        const reference = { uri: "https://releases.example.org/chargy-webapp/1.6.0/release.json", document };
        const signedReference = { uri: reference.uri, digest: "SHA-512:" + sha512(document) };
        // The release may list more files than the identity; they are stored sorted, with an explicit commit.
        const release = { name: "ChargyWebApp", version: "1.6.0", artifacts: [bundle, styles] };
        const signedRelease = { name: "ChargyWebApp", version: "1.6.0", commit: null, artifacts: [styles, bundle] };
        const serviceKey = { endorsers: [{ role: "service" as const, key: service.publicKey() }] };
        const replayedBy = { role: "service" as const, statement: "replayed" as const, application,
            reproduction: await reproduceEvidencePackage(submitted, { trust: unsigned, verification }) };
        for (const [check, expected] of [
            [{ result: "knownRelease", release, reference }, { result: "knownRelease", release: signedRelease, reference: signedReference }],
            [{ result: "unknownRelease", reference }, { result: "unknownRelease", release: null, reference: signedReference }]] as const) {
            const endorsed = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted,
                { ...replayedBy, applicationCheck: check }, service));
            const [assessment] = verifyEvidenceEndorsements(endorsed, serviceKey).endorsements;
            expect(assessment).toMatchObject({ signature: "verified" });
            expect(assessment?.claim.applicationCheck).toEqual(expected);
            expect(new Ajv().validate(schema, assessment?.claim)).toBe(true);
        }
        // knownRelease names exactly the release the package claims to be.
        const known = (changed: Record<string, unknown>): () => Uint8Array => () => createEvidenceEndorsement(submitted,
            { ...replayedBy, applicationCheck: { result: "knownRelease", release: { ...release, ...changed }, reference } }, service);
        for (const changed of [{ version: "1.6.1" }, { name: "ChargyApp" }, { commit: "a".repeat(40) }, { artifacts: [styles] },
            { artifacts: [{ ...bundle, sha512: sha512(new TextEncoder().encode("other")) }] }, { artifacts: [{ ...bundle, bytes: 7 }] }])
            expect(known(changed), JSON.stringify(changed)).toThrow("is not the release the package's application identity claims");
        expect(() => createEvidenceEndorsement(submitted, { ...replayedBy,
            applicationCheck: { result: "knownRelease", reference } }, service)).toThrow("exactly for knownRelease");
        expect(() => createEvidenceEndorsement(submitted, { ...replayedBy,
            applicationCheck: { result: "unknownRelease", release, reference } }, service)).toThrow("exactly for knownRelease");
        // A link alone proves nothing, so the digest pins the document; the link itself must be plain https.
        for (const uri of ["http://releases.example.org/r.json", "https://Releases.example.org/r.json", "https://user:pw@example.org/r.json",
            "releases/r.json", " https://example.org/r.json", "https://example.org/" + "a".repeat(2048)])
            expect(() => createEvidenceEndorsement(submitted, { ...replayedBy,
                applicationCheck: { result: "unknownRelease", reference: { uri, document } } }, service), uri).toThrow("https URL");
        // A package without an application identity has nothing to check.
        expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged",
            applicationCheck: { result: "unknownRelease", reference } }, service))
            .toThrow("applicationCheck requires a package with an application identity");
        const sign = (value: Record<string, unknown>): Uint8Array => signEvidencePayload(
            jsonToMcbor(value as JsonValue, { readings: () => false }), service, evidenceEndorsementContentType);
        const claim = { "@context": evidenceEndorsementContext, packageDigest: "SHA-512:" + sha512(vep), role: "officer",
            statement: "acknowledged", replay: null, authority: null, reference: null, claimedAt: null,
            applicationCheck: { result: "knownRelease", release: signedRelease, reference: signedReference } };
        expect(() => appendEvidenceEndorsement(vep, sign(claim))).toThrow("applicationCheck requires a package with an application identity");
        const forSubmitted = { ...claim, packageDigest: "SHA-512:" + sha512(submitted) };
        expect(verifyEvidenceEndorsements(appendEvidenceEndorsement(submitted, sign(forSubmitted)), { endorsers: [] })
            .endorsements[0]?.claim.applicationCheck).toEqual(claim.applicationCheck);
        // A signer that bypasses the builder cannot store a release the package does not claim either.
        expect(() => appendEvidenceEndorsement(submitted, sign({ ...forSubmitted,
            applicationCheck: { ...claim.applicationCheck, release: { ...signedRelease, version: "1.7.0" } } })))
            .toThrow("is not the release");
        for (const applicationCheck of [{ ...claim.applicationCheck, result: "maybe" }, { result: "knownRelease", reference: signedReference },
            { ...claim.applicationCheck, extra: 1 }, { ...claim.applicationCheck, release: null },
            { result: "unknownRelease", release: signedRelease, reference: signedReference },
            { ...claim.applicationCheck, reference: "SHA-512:" + sha512(document) },
            { ...claim.applicationCheck, reference: { uri: reference.uri, digest: sha512(document) } },
            { ...claim.applicationCheck, reference: { uri: "http://releases.example.org/r.json", digest: signedReference.digest } },
            { ...claim.applicationCheck, release: { name: signedRelease.name, version: signedRelease.version, artifacts: signedRelease.artifacts } },
            { ...claim.applicationCheck, release: { ...signedRelease, artifacts: [{ ...bundle, path: "../app.js" }] } },
            "knownRelease"]) {
            const value = { ...forSubmitted, applicationCheck };
            expect(() => appendEvidenceEndorsement(submitted, sign(value)), JSON.stringify(applicationCheck)).toThrow("Invalid evidence endorsement");
            expect(new Ajv().validate(schema, JSON.parse(JSON.stringify(value))), JSON.stringify(applicationCheck)).toBe(false);
        }
        // Unsorted artifacts are not canonical.
        expect(() => appendEvidenceEndorsement(submitted, sign({ ...forSubmitted,
            applicationCheck: { ...claim.applicationCheck, release: { ...signedRelease, artifacts: [bundle, styles] } } })))
            .toThrow("canonical form");
        expect(() => createEvidenceEndorsement(submitted, { ...replayedBy,
            applicationCheck: { result: "knownRelease", release, reference: document as unknown as typeof reference } }, service))
            .toThrow("must be the bytes of the reference document");
    });

    test("lets a service sign a refusal whose report anyone can check against the signed digest", async () => {
        const submitted = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        // The service replays without the meter-key trust the package was checked with, so its findings differ.
        const refused = await reproduceEvidencePackage(submitted, { trust: unsigned, verification: {} });
        expect(refused).toMatchObject({ reproduced: false, findingsMatch: false });
        expect(refused.differences.length).toBeGreaterThan(0);
        const refusal = createEvidenceEndorsement(submitted, { role: "service", statement: "replayed", reproduction: refused }, service);
        // A refusal without its reason is not accepted at all.
        expect(() => appendEvidenceEndorsement(submitted, refusal)).toThrow("requires the replayed report");
        const endorsed = appendEvidenceEndorsement(submitted, refusal, refused.actualReport);
        const [assessment] = verifyEvidenceEndorsements(endorsed, { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements;
        expect(assessment).toMatchObject({ signature: "verified", claim: { role: "service",
            replay: { reproduced: false, findingsMatch: false, policyMatches: false } } });
        // The service returns its own report. The signed digest binds it, so the differences can be recomputed by anyone.
        expect(assessment?.claim.replay?.actualReportDigest).toBe("SHA-256:" + sha256(canonicalJSONBytes(refused.actualReport)));
        expect(assessment?.claim.replay?.originalReportDigest).toBe("SHA-256:" +
            sha256(canonicalJSONBytes(decodeVerificationEvidencePackage(submitted, unsigned).report)));
    });

    test("keeps the signer's replayed report in the chain, bound by the signed digest", async () => {
        const submitted = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const refused = await reproduceEvidencePackage(submitted, { trust: unsigned, verification: {} });
        const accepted = await reproduceEvidencePackage(submitted, { trust: unsigned, verification });
        const refusal = createEvidenceEndorsement(submitted, { role: "service", statement: "replayed", reproduction: refused }, service);
        const chain = appendEvidenceEndorsement(submitted, refusal, refused.actualReport);
        expect([...decodeEvidenceArchive(chain).keys()].sort()).toEqual(["endorsements/0001.cose", "endorsements/0001.report.json", "evidence.vep"]);
        // Later entries and a time round keep it; the endorsement it belongs to binds it.
        const stamped = stamp(chain, 2027);
        const request = createTimeRoundRequest(stamped);
        const archive = appendTimeRound(stamped, request, [signTimeRound(request, year(2028), 10, clock)]);
        const [assessment] = verifyEvidenceEndorsements(archive, { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements;
        expect(assessment).toMatchObject({ signature: "verified", report: refused.actualReport, coveringTimestamps: [0], coveringTimeRounds: [0] });
        const packaged = decodeVerificationEvidencePackage(submitted, unsigned).report;
        expect(verificationReportDifferences(packaged, assessment?.report ?? packaged))
            .toEqual({ differences: refused.differences, truncated: refused.truncated });
        expect(verifyEvidenceEndorsements(submitted, { endorsers: [] }).endorsements).toEqual([]);
        // Only the report whose digest the endorsement signed, only beside a replayed endorsement, only canonical.
        expect(() => appendEvidenceEndorsement(submitted, refusal, accepted.actualReport)).toThrow("actualReportDigest");
        const acknowledged = createEvidenceEndorsement(submitted, { role: "officer", statement: "acknowledged" }, officer);
        expect(() => appendEvidenceEndorsement(submitted, acknowledged, refused.actualReport)).toThrow("belongs to the replayed endorsement");
        const entries = decodeEvidenceArchive(chain);
        const report = entries.get("endorsements/0001.report.json") ?? new Uint8Array();
        const changed = (name: string, bytes: Uint8Array | undefined): Uint8Array => {
            const copy = new Map(entries);
            if (bytes) copy.set(name, bytes); else copy.delete(name);
            return encodeEvidenceArchive(copy);
        };
        const flipped = report.slice();
        flipped[flipped.length - 3] = (flipped.at(-3) ?? 0) ^ 1;
        expect(() => verifyEvidenceEndorsements(changed("endorsements/0001.report.json", flipped), endorsers)).toThrow();
        const spaced = new TextEncoder().encode(JSON.stringify(refused.actualReport, null, 1));
        expect(() => verifyEvidenceEndorsements(changed("endorsements/0001.report.json", spaced), endorsers)).toThrow("actualReportDigest");
        // Even a signer that signed the digest of a non-canonical report cannot store it.
        const claim = { ...(assessment?.claim ?? {}), replay: { ...assessment?.claim.replay, actualReportDigest: "SHA-256:" + sha256(spaced) } };
        const odd = signEvidencePayload(jsonToMcbor(claim as unknown as JsonValue, { readings: () => false }), service, evidenceEndorsementContentType);
        const oddEntries = new Map(entries);
        oddEntries.set("endorsements/0001.cose", odd);
        oddEntries.set("endorsements/0001.report.json", spaced);
        expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(oddEntries), endorsers)).toThrow("canonical");
        expect(() => verifyEvidenceEndorsements(changed("endorsements/0002.report.json", report), endorsers)).toThrow("Unexpected entry");
        const orphan = new Map(entries);
        orphan.delete("endorsements/0001.cose");
        expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(orphan), endorsers)).toThrow();
        // A refusal whose report was removed afterwards does not open; a confirmation needs no report.
        expect(() => verifyEvidenceEndorsements(changed("endorsements/0001.report.json", undefined), endorsers))
            .toThrow("requires the replayed report");
        expect(accepted.findingsMatch).toBe(true);
        const confirmation = appendEvidenceEndorsement(submitted,
            createEvidenceEndorsement(submitted, { role: "service", statement: "replayed", reproduction: accepted }, service));
        expect(verifyEvidenceEndorsements(confirmation, { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements[0])
            .toMatchObject({ signature: "verified", report: null });
    });

    test("previews exactly the payload that a signature covers, with the same checks", async () => {
        const reference = { uri: "https://releases.example.org/chargy-webapp/1.6.0/release.json",
            document: new TextEncoder().encode("published release") };
        const release = { name: "ChargyWebApp", version: "1.6.0" };
        const identified = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const replayed = await reproduceEvidencePackage(identified, { trust: unsigned, verification });
        const inputs = [
            { role: "officer", statement: "acknowledged", authority: "Eichamt", reference: "AZ 1", claimedAt: year(2026) },
            { role: "application", statement: "replayed", reproduction: replayed, application,
              applicationCheck: { result: "knownRelease", release, reference } }
        ] as const;
        for (const input of inputs) {
            const preview = previewEvidenceEndorsement(identified, input);
            expect(Object.isFrozen(preview) && (preview.replay === null || Object.isFrozen(preview.replay.application))).toBe(true);
            const signed = appendEvidenceEndorsement(identified,
                createEvidenceEndorsement(identified, input, input.role === "officer" ? officer : app));
            expect(verifyEvidenceEndorsements(signed, endorsers).endorsements[0]?.claim).toEqual(preview);
            expect(new Ajv().validate(schema, preview)).toBe(true);
        }
        // A preview refuses what signing refuses.
        expect(() => previewEvidenceEndorsement(vep, inputs[1])).toThrow("Replay this exact evidence package");
        expect(() => previewEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged",
            applicationCheck: { result: "knownRelease", release, reference } })).toThrow("applicationCheck requires");
    });

    test("assesses the time round over a service-endorsed unsigned package as long-term report v4", async () => {
        const submitted = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const replayed = await reproduceEvidencePackage(submitted, { trust: unsigned, verification });
        const endorsed = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted,
            { role: "service", statement: "replayed", reproduction: replayed }, service));
        // The service fetches a time round right after signing, so the round covers its endorsement.
        const second = key(5);
        const request = createTimeRoundRequest(endorsed);
        const archive = appendTimeRound(endorsed, request, [signTimeRound(request, year(2027), 10, clock),
            signTimeRound(request, year(2027) + 5, 10, second)]);
        const options = { ...longTerm, trust: { allowUnsigned: true as const }, history: { bindings: [] },
            timeAuthorities: [clock.publicKey(), second.publicKey()],
            policy: { ...policy, keys: [...policy.keys, { ...policy.keys[0], keyId: longTermKeyId(second) }] as ILongTermPolicy["keys"] },
            timeQuorum: { required: 2, maxUncertaintyMs: 2000, authorities: [
                { keyId: longTermKeyId(clock), holder: "A" }, { keyId: longTermKeyId(second), holder: "B" }] } };
        const report = await verifyLongTermEvidence(archive, options);
        expect(report).toMatchObject({ "@context": longTermReportContextV4, manifest: null, reportSignature: null,
            reproduced: true, preservation: "preserved", firstProvenAt: year(2027) + 15, packageSha512: sha512(submitted) });
        expect(report.timeDecisions.at(-1)).toMatchObject({ ruleId: "Time.Continuity", result: "preserved", reason: "CONTINUOUS" });
        const ajv = new Ajv();
        expect(ajv.validate(longTermSchemaV4, report), JSON.stringify(ajv.errors)).toBe(true);
        expect(ajv.validate(longTermSchemaV3, report)).toBe(false);
        expect(verifyEvidenceEndorsements(archive, { endorsers: [{ role: "service", key: service.publicKey() }] }).endorsements[0])
            .toMatchObject({ signature: "verified", coveringTimeRounds: [0] });
        // Without a time quorum an unsigned package has no time evidence, and a serial timestamp gives no quorum proof.
        await expect(verifyLongTermEvidence(stamp(endorsed, 2027), { ...longTerm, trust: unsigned }))
            .rejects.toThrow("requires a time quorum");
        await expect(verifyLongTermEvidence(archive, { ...options, trust: {} } as unknown as typeof options))
            .rejects.toThrow("requires a trusted manifest signer, or allowUnsigned");
        // A signed manifest still needs its signer, and the service's key is never the clock.
        const signedRequest = createTimeRoundRequest(vep);
        const signedRound = appendTimeRound(vep, signedRequest, [signTimeRound(signedRequest, year(2027), 10, clock),
            signTimeRound(signedRequest, year(2027) + 5, 10, second)]);
        await expect(verifyLongTermEvidence(signedRound, options)).rejects.toThrow("No trusted signer");
        await expect(verifyLongTermEvidence(archive, { ...options, timeAuthorities: [clock.publicKey(), second.publicKey(), service.publicKey()] }))
            .rejects.toThrow("non-independent time authority");
    });

    describe("after a service's time round", async () => {
        const submitted = await createVerificationEvidencePackage([file], { application,
            verification: { ...verification, createdAt: new Date(year(2025)) } });
        const replayed = await reproduceEvidencePackage(submitted, { trust: unsigned, verification });
        const endorsed = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted,
            { role: "service", statement: "replayed", reproduction: replayed }, service));
        const second = key(5);
        const round = (bytes: Uint8Array, at: number): Uint8Array => {
            const request = createTimeRoundRequest(bytes);
            return appendTimeRound(bytes, request, [signTimeRound(request, at, 10, clock), signTimeRound(request, at + 5, 10, second)]);
        };
        const answered = round(endorsed, year(2027));
        const officerSigned = createEvidenceEndorsement(answered, { role: "officer", statement: "acknowledged", reference: "AZ 1" }, officer);
        const countersigned = appendEvidenceEndorsement(answered, officerSigned);
        const renewed = round(countersigned, year(2028));
        const options = { ...longTerm, trust: { allowUnsigned: true as const }, history: { bindings: [] },
            timeAuthorities: [clock.publicKey(), second.publicKey()],
            policy: { ...policy, keys: [...policy.keys, { ...policy.keys[0], keyId: longTermKeyId(second) }] as ILongTermPolicy["keys"] },
            timeQuorum: { required: 2, maxUncertaintyMs: 2000, authorities: [
                { keyId: longTermKeyId(clock), holder: "A" }, { keyId: longTermKeyId(second), holder: "B" }] } };
        const trusted = { endorsers: [{ role: "service" as const, key: service.publicKey() }, { role: "officer" as const, key: officer.publicKey() }] };

        test("lets an officer sign a package a service answered, covered by every later time round", async () => {
            const [byService, byOfficer] = verifyEvidenceEndorsements(countersigned, trusted).endorsements;
            expect(byService).toMatchObject({ position: 0, signature: "verified", coveringTimeRounds: [0] });
            expect(byOfficer).toMatchObject({ position: 2, signature: "verified", coveringTimestamps: [], coveringTimeRounds: [],
                claim: { role: "officer", reference: "AZ 1" } });
            const after = verifyEvidenceEndorsements(renewed, trusted).endorsements;
            expect(after.map(e => e.coveringTimeRounds)).toEqual([[0, 1], [1]]);
            const report = await verifyLongTermEvidence(renewed, options);
            expect(report).toMatchObject({ preservation: "preserved", firstProvenAt: year(2027) + 15 });
            expect(report.timeRounds.map(r => r.reason)).toEqual(["QUORUM_MET", "QUORUM_MET"]);
            expect(extractOriginalEvidencePackage(renewed)).toEqual(submitted);
            // The officer is no clock for the round over its own endorsement.
            await expect(verifyLongTermEvidence(renewed, { ...options, timeAuthorities: [clock.publicKey(), second.publicKey(), officer.publicKey()] }))
                .rejects.toThrow("non-independent time authority");
            // Serial timestamps belong before the first round; after it only rounds and endorsements follow.
            expect(() => createEvidenceTimeRequest(countersigned)).toThrow("Expected an evidence package");
        });

        test("applies the chain's rules to an endorsement after a round", async () => {
            const refused = await reproduceEvidencePackage(submitted, { trust: unsigned, verification: {} });
            const otherService = key(11);
            const refusal = createEvidenceEndorsement(answered, { role: "service", statement: "replayed", reproduction: refused }, otherService);
            expect(() => appendEvidenceEndorsement(answered, refusal)).toThrow("requires the replayed report");
            const withReport = appendEvidenceEndorsement(answered, refusal, refused.actualReport);
            expect(verifyEvidenceEndorsements(withReport, { endorsers: [{ role: "service", key: otherService.publicKey() }] }).endorsements[1])
                .toMatchObject({ signature: "verified", report: refused.actualReport, claim: { replay: { findingsMatch: false } } });
            expect(Object.keys(Object.fromEntries(decodeEvidenceArchive(withReport))).sort())
                .toEqual(["base.vepl", "endorsements/0002.cose", "endorsements/0002.report.json", "rounds/0001.json"]);
            // The same endorsement twice, one of another package, or a report beside an acknowledgement are rejected.
            const first = verifyEvidenceEndorsements(endorsed, { endorsers: [] }).endorsements[0];
            const serviceBytes = decodeEvidenceArchive(endorsed).get("endorsements/0001.cose");
            if (!first || !serviceBytes) throw new Error("Expected the service endorsement");
            expect(() => appendEvidenceEndorsement(answered, serviceBytes)).toThrow("Repeated endorsement");
            expect(() => appendEvidenceEndorsement(countersigned, officerSigned)).toThrow("Repeated endorsement");
            expect(() => appendEvidenceEndorsement(answered, createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged" }, officer)))
                .toThrow();
            expect(() => appendEvidenceEndorsement(answered, officerSigned, refused.actualReport)).toThrow("belongs to the replayed endorsement");
            // The first entry after the base is a round, and nothing may be dropped or renumbered.
            const entries = decodeEvidenceArchive(renewed);
            const without = new Map(entries);
            without.delete("rounds/0001.json");
            expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(without), trusted)).toThrow();
            const leading = new Map([["base.vepl", endorsed], ["endorsements/0001.cose", officerSigned]]);
            expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(leading), trusted)).toThrow("Invalid time round inventory");
            const stray = new Map(decodeEvidenceArchive(countersigned));
            stray.set("endorsements/0002.report.json", canonicalJSONBytes(refused.actualReport));
            expect(() => verifyEvidenceEndorsements(encodeEvidenceArchive(stray), trusted)).toThrow();
        });

        test("tells whether an answer kept everything that was sent", () => {
            const steps = [submitted, endorsed, answered, countersigned, renewed];
            for (const [i, before] of steps.entries())
                for (const [j, after] of steps.entries())
                    expect(chainExtends(before, after), String(i) + " -> " + String(j)).toBe(i <= j);
            // Another package, a dropped endorsement or a swapped one is no extension.
            expect(chainExtends(vep, endorsed)).toBe(false);
            expect(chainExtends(countersigned, round(answered, year(2028)))).toBe(false);
            expect(chainExtends(endorsed, round(submitted, year(2027)))).toBe(false);
            const swapped = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted,
                { role: "service", statement: "replayed", reproduction: replayed, authority: "Other operator" }, service));
            expect(chainExtends(endorsed, swapped)).toBe(false);
            expect(() => chainExtends(endorsed, new Uint8Array([1, 2, 3]))).toThrow();
        });
    });
});
