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
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import schema from "../schemas/evidence-endorsement-v1.schema.json";
import {
    appendEvidenceEndorsement, appendEvidenceTimestamp, appendTimeRound, createEvidenceEndorsement, createEvidenceTimeRequest,
    createTimeRoundRequest, createVerificationEvidencePackage, evidenceEndorsementContentType, evidenceEndorsementContext,
    extractOriginalEvidencePackage, longTermKeyId, normalizeApplicationIdentity, reproduceEvidencePackage,
    serializeApplicationIdentity, signEvidenceTimeRequest, signTimeRound, verificationSoftware, verifyEvidenceEndorsements,
    verifyLongTermEvidence, type IApplicationIdentityInput, type ILongTermPolicy, type IMeterKeyTrustPolicy
} from "@open-charging-cloud/chargy-core";
import bindings from "./fixtures/VerificationReport/historical.key-policy.json";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";
import { signEvidencePayload } from "../src/EvidenceCose";

const name = "historical-session.chargy";
const file = { name, data: readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url)) };
const year = (y: number): number => Date.UTC(y, 0, 1);
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384,
    new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), clock = key(4), app = key(8), officer = key(9);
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
        const identity = serializeApplicationIdentity(normalizeApplicationIdentity(application, verificationSoftware.version));
        expect(result.endorsements).toMatchObject([
            { position: 0, keyId: longTermKeyId(app), signature: "verified", algorithm: "ES384",
              coveringTimestamps: [0, 1], coveringTimeRounds: [],
              claim: { "@context": evidenceEndorsementContext, packageSha512: sha512(vep), role: "application",
                       statement: "replayed", authority: null, reference: null, claimedAt: null,
                       replay: { reproduced: true, reportMatches: true, policyMatches: true, core: verificationSoftware.version,
                                 application: { name: "ChargyWebApp", version: "1.6.0",
                                                identitySha256: createHash("sha256").update(identity).digest("hex") } } } },
            { position: 2, keyId: longTermKeyId(officer), signature: "verified", coveringTimestamps: [1],
              claim: { role: "officer", statement: "acknowledged", replay: null, authority: "Eichamt Musterstadt",
                       reference: "AZ 4711/2026", claimedAt: year(2028) } }
        ]);
        const replay = result.endorsements[0]?.claim.replay;
        expect(replay?.originalReportSha256).toBe(replay?.actualReportSha256);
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
            { role: "officer", statement: "replayed", reproduction: negative }, officer));
        expect(verifyEvidenceEndorsements(signed, endorsers).endorsements[0]).toMatchObject({
            signature: "verified", claim: { replay: { reproduced: false, policyMatches: false, application: null } } });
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

    test("validates every claim and requires the canonical payload", () => {
        const invalid = [{ authority: "" }, { authority: " Eichamt" }, { reference: "AZ\n4711" }, { authority: "x".repeat(257) },
            { claimedAt: -1 }, { claimedAt: 1.5 }];
        for (const extra of invalid)
            expect(() => createEvidenceEndorsement(vep, { role: "officer", statement: "acknowledged", ...extra }, officer))
                .toThrow("Invalid evidence endorsement");
        expect(() => createEvidenceEndorsement(vep, { role: "auditor" as "officer", statement: "acknowledged" }, officer)).toThrow();
        const claim = { "@context": evidenceEndorsementContext, packageSha512: sha512(vep), role: "officer",
            statement: "acknowledged", replay: null, authority: null, reference: null, claimedAt: null };
        const sign = (value: Record<string, unknown>): Uint8Array => signEvidencePayload(
            jsonToMcbor(value as JsonValue, { readings: () => false }), officer, evidenceEndorsementContentType);
        expect(verifyEvidenceEndorsements(appendEvidenceEndorsement(vep, sign(claim)), endorsers).endorsements[0]?.signature)
            .toBe("verified");
        for (const value of [{ ...claim, extra: 1 }, { ...claim, authority: undefined }, { ...claim, statement: "replayed" },
            { ...claim, "@context": "https://example.org/v2" }, { ...claim, packageSha512: sha512(vep).toUpperCase() }])
            expect(() => appendEvidenceEndorsement(vep, sign(JSON.parse(JSON.stringify(value)) as Record<string, unknown>))).toThrow();
        expect(() => appendEvidenceEndorsement(vep, signEvidencePayload(jsonToMcbor(claim, { readings: () => false }),
            officer, "application/cbor"))).toThrow();
        expect(new Ajv().validate(schema, { ...claim, statement: "replayed" })).toBe(false);
    });
});
