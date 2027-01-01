/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
import { describe, expect, test } from "vitest";
import Ajv from "ajv";
import schema from "../schemas/long-term-verification-v1.schema.json";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    createVerificationEvidencePackage, createEvidenceTimeRequest, signEvidenceTimeRequest,
    appendEvidenceTimestamp, verifyLongTermEvidence, longTermKeyId, extractOriginalEvidencePackage,
    signLongTermReport, verifyLongTermReport, createVerificationReport, serializeLongTermReport,
    type ILongTermPolicy, type IMeterKeyTrustPolicy
} from "@open-charging-cloud/chargy-core";
import bindings from "./fixtures/VerificationReport/historical.key-policy.json";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";
import { PolicyTimeline } from "../src/LongTermPolicy";
import { evidenceTimestampContentType } from "../src/EvidenceTimestamps";
import { signEvidencePayload } from "../src/VerificationReportCose";

const name = "historical-session.chargy";
const file = { name, data: readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url)) };
const year = (y: number): number => Date.UTC(y, 0, 1);
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384,
    new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), clock = key(4), auditor = key(5);
const pq = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(6));
const verification = { meterKeyTrust: bindings as IMeterKeyTrustPolicy };
const meterId = bindings.bindings[0]?.key.id;
if (meterId === undefined || meterId === "") throw new Error("Missing fixture meter key");
const signing = { manifestKey: producer, reportKey: auditor };
const trust = { trustedManifestSigner: producer.publicKey(), trustedReportSigner: auditor.publicKey() };
const vep = await createVerificationEvidencePackage([file], { signing, verification: {
    ...verification, createdAt: new Date(year(2025))
} });
const policy: ILongTermPolicy = {
    id: "test-policy", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ML-DSA-65", "ECDSA-secp256r1-SHA256"].map(algorithm => ({
        algorithm, validFrom: year(2020),
        deprecatedFrom: algorithm === "ES384" ? year(2030) : null,
        forbiddenFrom: algorithm === "ES384" ? year(2035) : null
    })),
    keys: [producer, auditor, clock, pq].map(k => longTermKeyId(k)).concat(meterId)
        .map(keyId => ({ keyId, validFrom: year(2020), validUntil: year(2060),
            revokedFrom: null, checkedThrough: year(2050) }))
};
const options = { trust, verification, evaluatedAt: year(2045), policy, timeAuthorities: [clock.publicKey(), pq.publicKey()] };

function stamp(bytes: Uint8Array, y: number, signer: CoseKey = clock, hash: "SHA-384" | "SHA-512" = "SHA-384"): Uint8Array {
    return signEvidenceTimeRequest(createEvidenceTimeRequest(bytes, hash), year(y), signer);
}

const initial = appendEvidenceTimestamp(vep, stamp(vep, 2027));
const renewed = appendEvidenceTimestamp(initial, stamp(initial, 2031, pq, "SHA-512"));

describe("Offline long-term evidence", () => {
    test("never treats report creation time or historic association as proof of existence", async () => {
        const report = await verifyLongTermEvidence(vep, options);
        expect(report).toMatchObject({ firstProvenAt: null, preservation: "unproven", reproduced: true });
        expect(report.manifest.atProof).toBeNull();
    });

    test("distinguishes deprecation, rejection and timely renewal without rewriting the signed package", async () => {
        expect((await verifyLongTermEvidence(initial, { ...options, evaluatedAt: year(2030) })).preservation).toBe("renewalRequired");
        expect((await verifyLongTermEvidence(initial, options)).preservation).toBe("broken");
        expect(extractOriginalEvidencePackage(renewed)).toEqual(vep);
        const report = await verifyLongTermEvidence(renewed, options);
        expect(new Ajv().validate(schema, report)).toBe(true);
        expect(serializeLongTermReport(report)).toBe(serializeLongTermReport(await verifyLongTermEvidence(renewed, options)));
        expect(report).toMatchObject({ firstProvenAt: year(2027), preservation: "preserved", reproduced: true,
            manifest: { atProof: { algorithm: "acceptable" }, atEvaluation: { algorithm: "forbidden" } },
            timestamps: [{ algorithm: "ES384" }, { algorithm: "ML-DSA-65", hash: "SHA-512" }]
        });
        expect(report.measurements[0]).toMatchObject({ atMeasurement: { algorithm: "acceptable", key: "valid" },
            authorization: "verified", atProof: { key: "valid" } });
        const signature = signLongTermReport(report, auditor);
        expect(verifyLongTermReport(signature, report, auditor.publicKey())).toBe(true);
        expect(verifyLongTermReport(signature, report, producer.publicKey())).toBe(false);
        expect(verifyLongTermReport(signature, { ...report, evaluatedAt: year(2046) }, auditor.publicKey())).toBe(false);
        expect(() => signLongTermReport(structuredClone(report), auditor)).toThrow();
        await expect(verifyLongTermEvidence(initial, { ...options, expectedArchiveSha512: report.archiveSha512 })).rejects.toThrow();
    });

    test("a late renewal cannot repair an expired proof or a retroactive revocation", async () => {
        const late = appendEvidenceTimestamp(initial, stamp(initial, 2035, pq));
        expect((await verifyLongTermEvidence(late, options)).preservation).toBe("broken");
        const changed = structuredClone(policy);
        const affected = changed.keys.find(k => k.keyId === longTermKeyId(clock));
        if (!affected) throw new Error("Missing test key");
        const revoked = { ...changed, keys: changed.keys.map(k => k === affected ? { ...k, revokedFrom: year(2031) } : k) };
        expect((await verifyLongTermEvidence(renewed, { ...options, policy: revoked })).firstProvenAt).toBeNull();
    });

    test("rejects foreign authorities, a producer acting as its own clock, future and non-increasing time", async () => {
        await expect(verifyLongTermEvidence(initial, { ...options, timeAuthorities: [] })).rejects.toThrow();
        await expect(verifyLongTermEvidence(initial, { ...options, evaluatedAt: year(2026) })).rejects.toThrow();
        const self = appendEvidenceTimestamp(vep, stamp(vep, 2027, producer));
        await expect(verifyLongTermEvidence(self, { ...options, timeAuthorities: [producer.publicKey()] })).rejects.toThrow();
        expect(() => appendEvidenceTimestamp(initial, stamp(initial, 2027))).toThrow();
    });

    test("rejects substitutions, reordered evidence, opaque extra entries and damaged COSE signatures", async () => {
        const changed = await createVerificationEvidencePackage([file], { signing });
        expect(() => appendEvidenceTimestamp(changed, stamp(vep, 2027))).toThrow();
        for (const path of ["timestamps/0001.cose", "timestamps/0002.cose", "evidence.vep", "extra.bin"]) {
            const entries = decodeEvidenceArchive(renewed);
            const bytes = entries.get(path)?.slice() ?? new Uint8Array(1);
            bytes[bytes.length - 1] = (bytes.at(-1) ?? 0) ^ 1;
            entries.set(path, bytes);
            await expect(verifyLongTermEvidence(encodeEvidenceArchive(entries), options)).rejects.toThrow();
        }
        const reordered = decodeEvidenceArchive(renewed);
        const second = reordered.get("timestamps/0002.cose");
        if (!second) throw new Error("Missing token");
        reordered.set("timestamps/0001.cose", second);
        await expect(verifyLongTermEvidence(encodeEvidenceArchive(reordered), options)).rejects.toThrow();
        const entries = decodeEvidenceArchive(initial);
        const first = entries.get("timestamps/0001.cose");
        if (!first) throw new Error("Missing first token");
        first[first.length - 1] = (first.at(-1) ?? 0) ^ 1;
        await expect(verifyLongTermEvidence(encodeEvidenceArchive(entries), options)).rejects.toThrow(/signature/);
        expect((await createVerificationReport([{ name: "renamed.zip", data: renewed }])).sessions).toHaveLength(0);
    });

    test("distinguishes revocation before measurement, between measurement and proof, and after proof", async () => {
        const measured = Date.parse("2026-06-01T10:00:00Z");
        for (const [revokedFrom, historicalStatus] of [
            [measured, "rejected"], [year(2027), "unproven"], [year(2027) + 1, "supported"]
        ] as const) {
            const keys = policy.keys.map(k => k.keyId === meterId ? { ...k, revokedFrom } : k);
            const result = await verifyLongTermEvidence(renewed, { ...options, policy: { ...policy, keys } });
            expect(result.measurements[0]).toMatchObject({ historicalStatus, atEvaluation: { key: "revoked" } });
        }
        const backdated = appendEvidenceTimestamp(vep, stamp(vep, 2025, pq));
        expect((await verifyLongTermEvidence(backdated, options)).measurements[0]?.historicalStatus).toBe("chronologyConflict");
    });

    test("treats missing or stale authority history and hash-policy gaps as unproven", async () => {
        const id = longTermKeyId(pq);
        const check = async (rules: ILongTermPolicy): Promise<string> =>
            (await verifyLongTermEvidence(renewed, { ...options, policy: rules })).preservation;
        expect(await check({ ...policy, keys: policy.keys.filter(k => k.keyId !== id) })).toBe("unproven");
        expect(await check({ ...policy, keys: policy.keys.map(k => k.keyId === id ? { ...k, checkedThrough: year(2045) - 1 } : k) }))
            .toBe("unproven");
        expect(await check({ ...policy, algorithms: policy.algorithms.filter(a => a.algorithm !== "SHA-512") })).toBe("unproven");
        expect(await check({ ...policy, algorithms: policy.algorithms.map(a => a.algorithm === "SHA-384" ?
            { ...a, forbiddenFrom: year(2031) } : a) })).toBe("broken");
        expect(await check({ ...policy, keys: policy.keys.map(k => k.keyId === id ? { ...k, validUntil: year(2045) } : k) }))
            .toBe("broken");
        expect(await check({ ...policy, keys: policy.keys.map(k => k.keyId === id ? { ...k, validFrom: year(2032) } : k) }))
            .toBe("broken");
        await expect(check({ ...policy, version: 0 })).rejects.toThrow();
        await expect(check({ ...policy, keys: [...policy.keys, ...policy.keys] })).rejects.toThrow();
        await expect(check({ ...policy, algorithms: [...policy.algorithms, ...policy.algorithms] })).rejects.toThrow();
    });

    test("supports hybrid renewal and keeps preservation independent of replay and meter authorization", async () => {
        const hybrid = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44_Ed25519, new Uint8Array(64).fill(7));
        const bytes = appendEvidenceTimestamp(initial, stamp(initial, 2031, hybrid, "SHA-512"));
        const result = await verifyLongTermEvidence(bytes, {
            trust, evaluatedAt: options.evaluatedAt, timeAuthorities: [clock.publicKey(), hybrid.publicKey()],
            policy: { ...policy, algorithms: [...policy.algorithms,
                { algorithm: "ML-DSA-44-Ed25519", validFrom: 0, deprecatedFrom: null, forbiddenFrom: null }],
                keys: [...policy.keys, { keyId: longTermKeyId(hybrid), validFrom: 0, validUntil: year(2050),
                    checkedThrough: year(2045), revokedFrom: null }] }
        });
        expect(result).toMatchObject({ preservation: "preserved", reproduced: false, policyMatches: false });
        expect(result.measurements.every(m => m.historicalStatus !== "supported")).toBe(true);
    });

    test("refuses unsigned packages and invalid limits and reports unsupported readings separately", async () => {
        const plain = await createVerificationEvidencePackage([file]);
        await expect(verifyLongTermEvidence(plain, { ...options, trust: {} })).rejects.toThrow(/manifest signer/);
        // Without a time quorum an unsigned package has no time evidence to assess.
        await expect(verifyLongTermEvidence(plain, { ...options, trust: { allowUnsigned: true } })).rejects.toThrow(/requires a time quorum/);
        await expect(verifyLongTermEvidence(renewed, { ...options, evaluatedAt: -1 })).rejects.toThrow();
        expect(() => signEvidenceTimeRequest(createEvidenceTimeRequest(vep), -1, clock)).toThrow();
        expect(() => appendEvidenceTimestamp(vep, new Uint8Array(65537))).toThrow();
        expect(() => createEvidenceTimeRequest(encodeEvidenceArchive(new Map([["extra.bin", vep]])))).toThrow();
        const raw = readFileSync(new URL("./fixtures/chargeIT/chargeIT-Testdata-02.chargy", import.meta.url));
        const bytes = await createVerificationEvidencePackage([{ name: "test.chargy", data: raw }], { signing: { manifestKey: producer } });
        const checked = await verifyLongTermEvidence(bytes, { ...options, trust: { trustedManifestSigner: producer.publicKey() } });
        expect(checked.unassessedReadings).toBeGreaterThan(0);
        expect(checked.reportSignature).toBeNull();
        expect(checked.measurements).toHaveLength(0);

        // Non-object CBOR payload in timestamp envelope yields a structured Error, not a TypeError
        const nullToken = signEvidencePayload(new Uint8Array([0xf6]), clock, evidenceTimestampContentType);
        expect(() => appendEvidenceTimestamp(vep, nullToken)).toThrow(/Invalid timestamp envelope/);

        // Non-string policy id / algorithm throws a descriptive policy Error, not a TypeError
        await expect(verifyLongTermEvidence(renewed, {
            ...options,
            policy: { ...policy, id: 123 as unknown as string }
        })).rejects.toThrow(/Invalid long-term policy identifier/);
        await expect(verifyLongTermEvidence(renewed, {
            ...options,
            policy: { ...policy, algorithms: [{ algorithm: null as unknown as string, validFrom: 0, deprecatedFrom: null, forbiddenFrom: null }] }
        })).rejects.toThrow(/Invalid or duplicate algorithm timeline/);
    });
});

describe("Algorithm and key histories", () => {

    const keyId = "0".repeat(64);
    const rules = { id: "policy", version: 1,
        algorithms: [{ algorithm: "ES384", validFrom: 10, deprecatedFrom: 20, forbiddenFrom: 30 }],
        keys: [{ keyId, validFrom: 10, validUntil: 40, revokedFrom: 35, checkedThrough: 25 }] };

    test("a status changes exactly at its instant", () => {
        const timeline = new PolicyTimeline(rules);
        for (const [at, algorithm, keyStatus] of [
            [ 9, "forbidden",  "notYetValid"], [10, "acceptable", "valid"], [19, "acceptable", "valid"], [20, "deprecated", "valid"],
            [25, "deprecated", "valid"],       [26, "deprecated", "stale"], [29, "deprecated", "stale"], [30, "forbidden",  "stale"],
            [34, "forbidden",  "stale"],       [35, "forbidden",  "revoked"], [40, "forbidden", "revoked"]
        ] as const) expect(timeline.assess("ES384", keyId, at)).toEqual({ at, algorithm, key: keyStatus });
        const { revokedFrom: _, ...unrevoked } = { ...rules.keys[0], keyId, validFrom: 10, validUntil: 40, checkedThrough: 50 };
        expect([39, 40].map(at => new PolicyTimeline({ ...rules, keys: [{ ...unrevoked, revokedFrom: null }] }).assess("ES384", keyId, at).key)).
            toEqual(["valid", "expired"]);
        expect(timeline.assess("ES256", null, 15)).toEqual({ at: 15, algorithm: "unknown", key: "unknown" });
        // The evidence itself can revoke a key that the policy does not know.
        expect([14, 15].map(at => timeline.assess("ES384", null, at, 15).key)).toEqual(["unknown", "revoked"]);
    });

    test.each([
        ["a blank id",                                   { id: " " }],
        ["version 0",                                    { version: 0 }],
        ["a further member",                             { more: 1 }],
        ["no keys",                                      { keys: null }],
        ["an algorithm without a name",                  { algorithms: [{ ...rules.algorithms[0], algorithm: "" }] }],
        ["an algorithm valid after its deprecation",     { algorithms: [{ ...rules.algorithms[0], validFrom: 21 }] }],
        ["an algorithm forbidden before its deprecation", { algorithms: [{ ...rules.algorithms[0], forbiddenFrom: 19 }] }],
        ["a negative instant",                           { algorithms: [{ ...rules.algorithms[0], deprecatedFrom: -1 }] }],
        ["the same algorithm twice",                     { algorithms: [rules.algorithms[0], rules.algorithms[0]] }],
        ["a key that is never valid",                    { keys: [{ ...rules.keys[0], validUntil: 10 }] }],
        ["a key id in upper case",                       { keys: [{ ...rules.keys[0], keyId: "A".repeat(64) }] }],
        ["a key without a history",                      { keys: [{}] }]
    ])("refuses %s", (_, change) => {
        expect(() => new PolicyTimeline(rules)).not.toThrow();
        expect(() => new PolicyTimeline({ ...rules, ...change } as unknown as ILongTermPolicy)).toThrow();
    });
});
