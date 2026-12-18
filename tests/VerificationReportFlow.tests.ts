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

// Fixtures of the verification report flow for applications and other implementations:
//   step 1: view a charging record, export it with its check as a report, load it again;
//   step 2: send the report to a verification service, which endorses it and adds a time stamp.
// The test regenerates every file and compares it byte for byte with tests/fixtures/VerificationReportFlow/.
// After an intended change, rewrite them with CHARGY_UPDATE_FIXTURES=1.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    appendEvidenceEndorsement, appendTimeRound, applicationArtifact, applicationBuildDigest, createEvidenceEndorsement, createTimeRoundRequest,
    createVerificationEvidencePackage, decodeVerificationEvidencePackage, longTermKeyId, reproduceEvidencePackage,
    signTimeRound, verificationReportDifferences, verifyEvidenceEndorsements, verifyLongTermEvidence,
    type IApplicationIdentityInput, type ILongTermPolicy, type IMeterKeyTrustPolicy, type ITimeQuorum
} from "@open-charging-cloud/chargy-core";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";

const directory = new URL("./fixtures/VerificationReportFlow/", import.meta.url);
const fixture = (path: string): Uint8Array => Uint8Array.from(readFileSync(new URL("./fixtures/" + path, import.meta.url)));
const json = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value, null, 2) + "\n");
const iso = (time: number | null): string | null => time === null ? null : new Date(time).toISOString();

// Public, deterministic TEST keys. Anyone can sign with them. Never trust them outside these fixtures.
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const service = key(10), timeAuthority = key(4), otherService = key(12);
const record = fixture("POISession/historical-session.chargy");
const meterKeyTrust = JSON.parse(new TextDecoder().decode(fixture("VerificationReport/historical.key-policy.json"))) as IMeterKeyTrustPolicy;
const createdAt = Date.UTC(2026, 10, 2, 10, 0, 0);
const stampedAt = Date.UTC(2026, 10, 2, 10, 5, 0);
const evaluatedAt = Date.UTC(2027, 0, 1);
const webApp: IApplicationIdentityInput = {
    application: { name: "ChargyWebApp", version: "1.6.0" },
    artifacts: [applicationArtifact("assets/index.js", new TextEncoder().encode("example web bundle"))],
    runtime: { kind: "browser" }, origin: "https://chargy.example.org"
};
// The release manifest the service compared the identity with, published at releaseUri. The endorsement names the
// release and pins the manifest by digest.
const release = { name: "ChargyWebApp", version: "1.6.0", commit: null, artifacts: webApp.artifacts ?? [] };
const releaseReference = json(release);
const releaseUri = "https://releases.example.org/chargy-webapp/1.6.0/release.json";
const policy: ILongTermPolicy = {
    id: "verification-report-flow", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ECDSA-secp256r1-SHA256"].map(algorithm => ({
        algorithm, validFrom: Date.UTC(2020, 0, 1), deprecatedFrom: null, forbiddenFrom: null })),
    keys: [longTermKeyId(timeAuthority), meterKeyTrust.bindings[0]?.key.id ?? ""].map(keyId => ({
        keyId, validFrom: Date.UTC(2020, 0, 1), validUntil: Date.UTC(2060, 0, 1), revokedFrom: null, checkedThrough: Date.UTC(2050, 0, 1) }))
};
// One time stamp service: a time round with a single authority and a quorum of one.
const timeQuorum: ITimeQuorum = { required: 1, maxUncertaintyMs: 1000,
    authorities: [{ keyId: longTermKeyId(timeAuthority), holder: "Example time stamp service" }] };
const unsigned = { allowUnsigned: true } as const;
const verification = { meterKeyTrust };
const replayOptions = { trust: unsigned, verification };
const timeOptions = { trust: unsigned, verification, policy, evaluatedAt, history: { bindings: [] },
    timeAuthorities: [timeAuthority.publicKey()], timeQuorum };
const endorsers = { endorsers: [{ role: "service" as const, key: service.publicKey() }] };

function publicKey(k: CoseKey): { keyId: string; coseKey: string } {
    return { keyId: longTermKeyId(k), coseKey: Buffer.from(k.publicKey().toBytes()).toString("hex") };
}

async function serviceAnswer(submitted: Uint8Array, serviceVerification: typeof verification | Record<string, never>,
                             signer: CoseKey): Promise<Uint8Array> {
    const reproduction = await reproduceEvidencePackage(submitted, { trust: unsigned, verification: serviceVerification });
    const endorsement = createEvidenceEndorsement(submitted, { role: "service", statement: "replayed", reproduction,
        application: { application: { name: "Example Verification Service", version: "1.0.0" }, runtime: { kind: "node" },
                       origin: "https://verify.example.org" },
        authority: "Example Open Source Services", applicationCheck: { result: "knownRelease", release,
            reference: { uri: releaseUri, document: releaseReference } } }, signer);
    const chain = appendEvidenceEndorsement(submitted, endorsement, reproduction.actualReport);
    const request = createTimeRoundRequest(chain);
    return appendTimeRound(chain, request, [signTimeRound(request, stampedAt, 50, timeAuthority)]);
}

async function step1(bytes: Uint8Array): Promise<Record<string, unknown>> {
    try {
        const opened = decodeVerificationEvidencePackage(bytes, unsigned);
        const replay = await reproduceEvidencePackage(bytes, replayOptions);
        return { opens: true, manifestSignature: opened.manifestSignature, createdAt: opened.report.createdAt,
            software: opened.report.software, application: opened.application?.application ?? null,
            buildDigest: opened.application ? applicationBuildDigest(opened.application.artifacts) : null,
            replay: { findingsMatch: replay.findingsMatch, policyMatches: replay.policyMatches, differences: replay.differences } };
    } catch (error) {
        return { opens: false, error: (error as Error).message };
    }
}

async function step2(bytes: Uint8Array): Promise<Record<string, unknown>> {
    try {
        const { endorsements } = verifyEvidenceEndorsements(bytes, endorsers);
        const time = await verifyLongTermEvidence(bytes, timeOptions);
        const packaged = decodeVerificationEvidencePackage(extract(bytes), unsigned).report;
        return { opens: true,
            endorsements: endorsements.map(e => ({ role: e.claim.role, signature: e.signature, statement: e.claim.statement,
                authority: e.claim.authority, findingsMatch: e.claim.replay?.findingsMatch ?? null,
                applicationCheck: e.claim.applicationCheck?.result ?? null,
                release: e.claim.applicationCheck?.release ? e.claim.applicationCheck.release.name + " " + e.claim.applicationCheck.release.version : null,
                releaseReference: e.claim.applicationCheck?.reference ?? null, coveringTimeRounds: e.coveringTimeRounds,
                differences: e.report ? verificationReportDifferences(packaged, e.report).differences : null })),
            time: { context: time["@context"], manifest: time.manifest, reproduced: time.reproduced,
                preservation: time.preservation, firstProvenAt: iso(time.firstProvenAt) } };
    } catch (error) {
        return { opens: false, error: (error as Error).message };
    }
}

function extract(bytes: Uint8Array): Uint8Array {
    const base = decodeEvidenceArchive(bytes).get("base.vepl") ?? bytes;
    return decodeEvidenceArchive(base).get("evidence.vep") ?? base;
}

async function createFixtures(): Promise<Map<string, Uint8Array>> {
    const files = new Map<string, Uint8Array>();
    // Step 1: the web application exports the record with its check, unsigned.
    const exported = await createVerificationEvidencePackage([{ name: "record.chargy", data: record }],
        { application: webApp, verification: { ...verification, createdAt: new Date(createdAt) } });
    // Checked without the meter-key trust: loading it with the trust gives other findings.
    const deviating = await createVerificationEvidencePackage([{ name: "record.chargy", data: record }],
        { application: webApp, verification: { createdAt: new Date(createdAt) } });
    const entries = decodeEvidenceArchive(exported);
    const input = [...entries.keys()].find(name => name.startsWith("inputs/")) ?? "";
    const changed = (entries.get(input) ?? new Uint8Array()).slice();
    changed[100] = (changed[100] ?? 0) ^ 1;
    const tampered = encodeEvidenceArchive(new Map(entries).set(input, changed));
    // Step 2: the service answers with its endorsement, its report and a time stamp.
    const endorsed = await serviceAnswer(exported, verification, service);
    const refused = await serviceAnswer(exported, {}, service);
    const unknownService = await serviceAnswer(exported, verification, otherService);
    const chain = decodeEvidenceArchive(decodeEvidenceArchive(endorsed).get("base.vepl") ?? new Uint8Array());
    const foreign = decodeEvidenceArchive(decodeEvidenceArchive(await serviceAnswer(deviating, verification, service)).get("base.vepl")
        ?? new Uint8Array());
    const wrongPackage = encodeEvidenceArchive(new Map(chain)
        .set("endorsements/0001.cose", foreign.get("endorsements/0001.cose") ?? new Uint8Array())
        .set("endorsements/0001.report.json", foreign.get("endorsements/0001.report.json") ?? new Uint8Array()));
    files.set("record.chargy", record);
    files.set("release-reference.json", releaseReference);
    files.set("step1-export.vep", exported);
    files.set("step1-deviating.vep", deviating);
    files.set("step1-tampered.vep", tampered);
    files.set("step2-endorsed.vepl", endorsed);
    files.set("step2-refused.vepl", refused);
    files.set("step2-unknown-service.vepl", unknownService);
    files.set("step2-wrong-package.vepl", wrongPackage);
    files.set("keys.json", json({
        warning: "Public TEST keys. Anyone can sign with them. Never trust them outside these fixtures.",
        service: publicKey(service), unknownService: publicKey(otherService), timeAuthorities: [publicKey(timeAuthority)],
        timeQuorum, longTermPolicy: policy, evaluatedAt: iso(evaluatedAt), meterKeyTrust: "../VerificationReport/historical.key-policy.json"
    }));
    const expected: Record<string, unknown> = {};
    for (const name of ["step1-export.vep", "step1-deviating.vep", "step1-tampered.vep"])
        expected[name] = await step1(files.get(name) ?? new Uint8Array());
    for (const name of ["step2-endorsed.vepl", "step2-refused.vepl", "step2-unknown-service.vepl", "step2-wrong-package.vepl"])
        expected[name] = await step2(files.get(name) ?? new Uint8Array());
    files.set("expected.json", json(expected));
    return files;
}

describe("Verification report flow fixtures", () => {
    test("show the export, reload, service endorsement, refusal and rejected cases as documented", async () => {
        const files = await createFixtures();
        const expected = JSON.parse(new TextDecoder().decode(files.get("expected.json"))) as Record<string, Record<string, unknown>>;
        expect(expected["step1-export.vep"]).toMatchObject({ opens: true, manifestSignature: "unsigned",
            application: { name: "ChargyWebApp" }, buildDigest: applicationBuildDigest(webApp.artifacts ?? []),
            replay: { findingsMatch: true, differences: [] } });
        expect(expected["step1-deviating.vep"]).toMatchObject({ opens: true, replay: { findingsMatch: false } });
        expect((expected["step1-deviating.vep"]?.["replay"] as { differences: string[] }).differences.length).toBeGreaterThan(0);
        expect(expected["step1-tampered.vep"]).toMatchObject({ opens: false });
        const time = { context: "https://open.charging.cloud/contexts/evqi/longTermVerification/v4", manifest: null,
            reproduced: true, preservation: "preserved", firstProvenAt: iso(stampedAt + 50) };
        expect(expected["step2-endorsed.vepl"]).toMatchObject({ opens: true, time, endorsements: [{ role: "service",
            signature: "verified", statement: "replayed", findingsMatch: true, applicationCheck: "knownRelease",
            release: "ChargyWebApp 1.6.0", releaseReference: { uri: releaseUri },
            coveringTimeRounds: [0], differences: [] }] });
        expect(expected["step2-refused.vepl"]).toMatchObject({ opens: true, time,
            endorsements: [{ signature: "verified", findingsMatch: false }] });
        expect((expected["step2-refused.vepl"]?.["endorsements"] as { differences: string[] }[])[0]?.differences.length).toBeGreaterThan(1);
        expect(expected["step2-unknown-service.vepl"]).toMatchObject({ opens: true, time, endorsements: [{ signature: "unknownSigner" }] });
        expect(expected["step2-wrong-package.vepl"]).toMatchObject({ opens: false, error: "Endorsement does not bind this evidence package" });

        if (process.env["CHARGY_UPDATE_FIXTURES"] === "1") {
            mkdirSync(directory, { recursive: true });
            for (const [name, bytes] of files) writeFileSync(new URL(name, directory), bytes);
        }
        expect(existsSync(directory), "Run with CHARGY_UPDATE_FIXTURES=1 to create the fixtures").toBe(true);
        expect(readdirSync(directory).filter(name => name !== "README.md").sort()).toEqual([...files.keys()].sort());
        for (const [name, bytes] of files)
            expect(Buffer.from(readFileSync(new URL(name, directory))).equals(Buffer.from(bytes)), name + " is stale").toBe(true);
    });
});
