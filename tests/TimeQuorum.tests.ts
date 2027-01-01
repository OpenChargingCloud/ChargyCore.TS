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

import "./testHelper";
import { readFileSync } from "node:fs";
import Ajv from "ajv";
import meterTrust from "./fixtures/VerificationReport/historical.key-policy.json";
import schema from "../schemas/long-term-verification-v3.schema.json";
import { expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    appendEvidenceTimestamp, createEvidenceTimeRequest, signEvidenceTimeRequest,
    createVerificationEvidencePackage, longTermKeyId, verifyLongTermEvidence, signLongTermReport, verifyLongTermReport,
    createTimeRoundRequest, appendTimeRound, signTimeRound, extractOriginalEvidencePackage, timeTargetsOf,
    createRFC3161Request, rfc3161KeyId, verifyRFC3161Token, timeRoundBytes,
    type ILongTermVerificationReportV3, type ITimeToken, type ITimeTarget, type ILongTermPolicy, type IMeterKeyTrustPolicy, type LongTermVerificationOptionsV3
} from "@open-charging-cloud/chargy-core";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";

const validate = new Ajv().compile(schema);
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384,
    new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), a = key(4), b = key(5), rotated = key(6);
const pq = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(7));
const fixture = (path: string): Uint8Array => Uint8Array.from(readFileSync(new URL("./fixtures/" + path, import.meta.url)));
const vep = await createVerificationEvidencePackage([{ name: "meter.alfen", data: fixture("ALFEN/signed-negative-scale.alfen") }],
    { signing: { manifestKey: producer } });
const year = (y: number): number => Date.UTC(y, 0);
const t = year(2027);
const keys = [a, b, rotated, pq];
const policy: ILongTermPolicy = {
    id: "time-test", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ML-DSA-65", "SHA-256", "RSASSA-PKCS1-v1_5-SHA256"].map(algorithm => ({
        algorithm, validFrom: 0, deprecatedFrom: algorithm === "ES384" ? year(2030) : null,
        forbiddenFrom: algorithm === "ES384" ? year(2035) : null
    })),
    keys: [producer, ...keys].map(k => ({ keyId: longTermKeyId(k), validFrom: 0, validUntil: year(2060),
        revokedFrom: null, checkedThrough: year(2050) }))
};
const options: LongTermVerificationOptionsV3 = {
    trust: { trustedManifestSigner: producer.publicKey() }, history: { bindings: [] },
    policy, evaluatedAt: year(2029), timeAuthorities: keys.map(k => k.publicKey()),
    timeQuorum: { required: 2, maxUncertaintyMs: 2000, authorities: keys.map((k, i) => ({
        keyId: longTermKeyId(k), holder: i === 2 ? "A" : String.fromCharCode(65 + i)
    })) }
};
function round(bytes: Uint8Array, votes: [CoseKey, number, number][], targets: ITimeTarget[] = []): Uint8Array {
    const req = createTimeRoundRequest(bytes, targets, bytes === vep ? "SHA-384" : "SHA-512");
    return appendTimeRound(bytes, req, votes.map(([k, at, u]) => signTimeRound(req, at, u, k)));
}
const first = round(vep, [[a, t, 10], [b, t + 5, 10]]);

test("time quorum counts independent holders and preserves the conservative existence bound", async () => {
    const report = await verifyLongTermEvidence(first, options);
    expect(report).toMatchObject({ firstProvenAt: t + 15, preservation: "preserved", reproduced: true });
    expect(validate(report), JSON.stringify(validate.errors)).toBe(true);
    expect(report.timeRounds[0]).toMatchObject({ lower: t - 10, upper: t + 15, holders: ["A", "B"], reason: "QUORUM_MET" });
    expect(extractOriginalEvidencePackage(first)).toEqual(vep);
    const duplicate = await verifyLongTermEvidence(round(vep, [[a, t, 1], [rotated, t, 1]]), options);
    expect(duplicate).toMatchObject({ preservation: "unproven", firstProvenAt: null });
    expect(duplicate.timeRounds[0]?.reason).toBe("INSUFFICIENT_HOLDERS");
    const signed = signLongTermReport(report, producer);
    expect(verifyLongTermReport(signed, report, producer.publicKey())).toBe(true);
    expect(verifyLongTermReport(signed, duplicate, producer.publicKey())).toBe(false);
});

test("inconsistent time, excessive uncertainty and future evidence never produce usable proof", async () => {
    for (const [at, accuracy, reason] of [[t + 21, 10, "TIME_CONFLICT"], [t, 2001, "EXCESSIVE_UNCERTAINTY"],
        [year(2029) + 1000, 1, "FUTURE_TIME"]] as const) {
        const report = await verifyLongTermEvidence(round(vep, [[a, t, 10], [b, at, accuracy]]), options);
        expect(report.timeRounds[0]?.reason).toBe(reason);
        expect(report.firstProvenAt).toBeNull();
    }
    await expect(verifyLongTermEvidence(first, { ...options, timeQuorum: { ...options.timeQuorum, required: 0 } })).rejects.toThrow();
    await expect(verifyLongTermEvidence(first, { ...options, timeAuthorities: [producer.publicKey()] })).rejects.toThrow();
});

test("a fresh time round is not yet settled, not broken, until its uncertainty has passed", async () => {
    const now = options.evaluatedAt;
    const fresh = round(vep, [[a, now - 5, 10], [b, now - 3, 10]]);
    const report = await verifyLongTermEvidence(fresh, options);
    expect(validate(report), JSON.stringify(validate.errors)).toBe(true);
    expect(report.timeRounds[0]).toMatchObject({ status: "unproven", reason: "NOT_YET_SETTLED" });
    expect(report.firstProvenAt).toBeNull();
    expect((await verifyLongTermEvidence(fresh, { ...options, evaluatedAt: now + 7 })).timeRounds[0])
        .toMatchObject({ status: "preserved", reason: "QUORUM_MET" });
    // A stamp after the evaluation time stays broken, and a conflict is not hidden by freshness.
    expect((await verifyLongTermEvidence(round(vep, [[a, now - 5, 10], [b, now + 1, 10]]), options)).timeRounds[0])
        .toMatchObject({ status: "broken", reason: "FUTURE_TIME" });
    expect((await verifyLongTermEvidence(round(vep, [[a, now - 100, 10], [b, now - 3, 10]]), options)).timeRounds[0])
        .toMatchObject({ status: "broken", reason: "TIME_CONFLICT" });
});

test("a renewal covers every earlier time round before retirement and detects rollback", async () => {
    const future = { ...options, evaluatedAt: year(2045), timeQuorum: { ...options.timeQuorum, required: 1 } };
    expect((await verifyLongTermEvidence(first, future)).preservation).toBe("broken");
    const renewed = round(first, [[pq, year(2031), 2]]);
    const report = await verifyLongTermEvidence(renewed, future);
    expect(report).toMatchObject({ preservation: "preserved", firstProvenAt: t + 15 });
    expect(report.timeRounds[0]?.status).toBe("renewalRequired");
    expect((await verifyLongTermEvidence(round(first, [[pq, year(2035), 1]]), future)).preservation).toBe("broken");
    expect((await verifyLongTermEvidence(round(first, [[pq, t + 16, 1]]), future)).firstProvenAt).toBeNull();
    await expect(verifyLongTermEvidence(first, { ...future, expectedArchiveSha512: report.archiveSha512 })).rejects.toThrow();
    const entries = decodeEvidenceArchive(renewed);
    entries.set("rounds/0001.json", new Uint8Array([0]));
    await expect(verifyLongTermEvidence(encodeEvidenceArchive(entries), future)).rejects.toThrow();
});

test("time targets resolve against fresh reading and signature bytes and reject substituted paths", async () => {
    const bare = await verifyLongTermEvidence(vep, options);
    const targets = timeTargetsOf(bare);
    expect(targets.map(v => v.kind)).toContain("reading");
    const archive = round(vep, [[a, t, 0], [b, t, 0]], targets);
    const report = await verifyLongTermEvidence(archive, options);
    expect(report.timeDecisions.some(d => d.ruleId === "Time.Target" && d.result === "supported")).toBe(true);
    const bad = round(vep, [[a, t, 0], [b, t, 0]], targets.map(v => ({ ...v, sha256: "f".repeat(64) })));
    await expect(verifyLongTermEvidence(bad, options)).rejects.toThrow(/target/u);
});

test("RFC 3161 OpenSSL response binds the exact round, timestamping certificate, policy and accuracy", async () => {
    const bytes = fixture("time/alfen.vep"), certificate = fixture("time/tsa.der"), token = fixture("time/response.tsr");
    const req = createTimeRoundRequest(bytes);
    const policyOid = "1.2.3.4.1";
    const data = timeRoundBytes(req);
    expect(createRFC3161Request(data, "SHA-384")).toEqual(fixture("time/request.tsq"));
    const stamp = await verifyRFC3161Token(token, data, certificate, policyOid);
    expect(stamp.uncertaintyMs).toBe(501);
    await expect(verifyRFC3161Token(token, new Uint8Array(), certificate, policyOid)).rejects.toThrow();
    await expect(verifyRFC3161Token(token, data, certificate, "1.2.3")).rejects.toThrow();
    const keyId = rfc3161KeyId(certificate);
    const vote: ITimeToken = { format: "rfc3161", keyId, bytes: token };
    const archive = appendTimeRound(bytes, req, [vote, signTimeRound(req, stamp.issuedAt, 1, a)]);
    const result = await verifyLongTermEvidence(archive, { ...options, evaluatedAt: year(2031),
        policy: { ...policy, keys: [...policy.keys, { keyId, validFrom: 0, validUntil: year(2060), revokedFrom: null, checkedThrough: year(2050) }] },
        timeQuorum: { ...options.timeQuorum, authorities: [...options.timeQuorum.authorities,
            { keyId, holder: "TSA", certificate, policyOid }] } });
    expect(validate(result), JSON.stringify(validate.errors)).toBe(true);
    expect(result.timeRounds[0]?.holders).toEqual(["A", "TSA"]);
    expect(result.firstProvenAt).toBe(stamp.issuedAt + 501);
});

test("RFC 3161 validates ECDSA and rejects substituted certificates, invalid CMS signatures and trailing data", async () => {
    const cert = fixture("time/ec-tsa.der"), token = fixture("time/ec-response.tsr");
    const data = timeRoundBytes(createTimeRoundRequest(fixture("time/alfen.vep"), [], "SHA-512"));
    const verify = async (bytes: Uint8Array, pin = cert): ReturnType<typeof verifyRFC3161Token> =>
        verifyRFC3161Token(bytes, data, pin, "1.2.3.4.1");
    expect(await verify(token)).toMatchObject({ algorithm: "ECDSA-secp256r1-SHA256", hash: "SHA-512", uncertaintyMs: 1020 });
    await expect(verify(token, fixture("time/tsa.der"))).rejects.toThrow();
    await expect(verify(Uint8Array.of(...token, 0))).rejects.toThrow();
    const altered = token.slice();
    altered[altered.length - 1] = (altered.at(-1) ?? 0) ^ 1;
    await expect(verify(altered)).rejects.toThrow();
    const wrongCert = cert.slice();
    wrongCert[wrongCert.length - 1] = (wrongCert.at(-1) ?? 0) ^ 1;
    await expect(verify(token, wrongCert)).rejects.toThrow();
    await expect(verify(new Uint8Array(65537))).rejects.toThrow();
});

test("EV events and countersignatures carry replayable time decisions independent of reported event time", async () => {
    const bytes = await createVerificationEvidencePackage([{ name: "ev.json", data: fixture("CTR-EV/full-session-ctr-ev.json") }],
        { signing: { manifestKey: producer } });
    const targets = timeTargetsOf(await verifyLongTermEvidence(bytes, options));
    expect(targets.some(v => v.kind === "event" && v.path.includes("evConfirmations"))).toBe(true);
    expect(targets.some(v => v.kind === "signature" && v.path.includes("stationCountersignatures"))).toBe(true);
    const archive = round(bytes, [[a, year(2025), 1], [b, year(2025), 1]], targets);
    const report = await verifyLongTermEvidence(archive, options);
    expect(report.timeDecisions.some(d => d.reason === "EVENT_AFTER_PROOF")).toBe(true);
    expect(validate(report), JSON.stringify(validate.errors)).toBe(true);
    const insufficient = await verifyLongTermEvidence(round(bytes, [[a, t, 0]], targets), options);
    expect(insufficient.timeDecisions.find(d => d.ruleId === "Time.Target")?.result).toBe("unproven");
});

test("legacy timestamp chains can be renewed without treating serial timestamps as a quorum", async () => {
    const token = signEvidenceTimeRequest(createEvidenceTimeRequest(vep), t, a);
    const legacy = appendEvidenceTimestamp(vep, token);
    expect((await verifyLongTermEvidence(legacy, options)).firstProvenAt).toBeNull();
    const overlap = round(legacy, [[a, t + 5, 5], [b, t + 5, 5]]);
    expect((await verifyLongTermEvidence(overlap, options)).preservation).toBe("broken");
    const renewed = round(legacy, [[a, t + 20, 1], [b, t + 20, 1]]);
    const report = await verifyLongTermEvidence(renewed, options);
    expect(report.firstProvenAt).toBe(t + 21);
    expect(report.timestamps[0]?.protectedUntil.at).toBe(t + 21);
    expect(extractOriginalEvidencePackage(renewed)).toEqual(vep);
    const { timeQuorum, ...legacyOptions } = options;
    await expect(verifyLongTermEvidence(renewed, legacyOptions)).rejects.toThrow();
    await expect(verifyLongTermEvidence(renewed, { ...legacyOptions, timeQuorum, history: undefined } as unknown as LongTermVerificationOptionsV3))
        .rejects.toThrow();
});

test("quorum checks both uncertainty endpoints, effective revocation and incomplete authority history", async () => {
    const assess = async (delta: Partial<ILongTermPolicy["keys"][number]>): Promise<ILongTermVerificationReportV3> =>
        verifyLongTermEvidence(first, { ...options, policy: { ...policy,
            keys: policy.keys.map(k => k.keyId === longTermKeyId(b) ? { ...k, ...delta } : k) } });
    expect((await assess({ validFrom: t - 4 })).preservation).toBe("broken");
    expect((await assess({ revokedFrom: options.evaluatedAt })).preservation).toBe("broken");
    expect((await assess({ checkedThrough: t })).preservation).toBe("unproven");
    const old = await verifyLongTermEvidence(first, { ...options, evaluatedAt: year(2031) });
    expect(old.preservation).toBe("renewalRequired");
    expect(old.firstProvenAt).toBe(t + 15);
});

test("time round encoding rejects duplicate tokens, bad pins, changed targets and detached votes", async () => {
    const req = createTimeRoundRequest(vep);
    const vote = signTimeRound(req, t, 0, a);
    expect(() => signTimeRound(req, t, -1, a)).toThrow();
    expect(() => appendTimeRound(vep, req, [])).toThrow();
    expect(() => appendTimeRound(vep, req, [vote, vote])).toThrow();
    expect(() => appendTimeRound(first, req, [vote])).toThrow();
    const target: ITimeTarget = { kind: "reading", session: 0, path: "/bad", sha256: "0".repeat(64) };
    expect(() => createTimeRoundRequest(vep, [target, target])).toThrow();
    const changed = createTimeRoundRequest(vep, [target]);
    await expect(verifyLongTermEvidence(appendTimeRound(vep, changed, [vote]), options)).rejects.toThrow(/commitment/u);
    const swapped = appendTimeRound(vep, req, [{ ...vote, keyId: longTermKeyId(b) }]);
    await expect(verifyLongTermEvidence(swapped, options)).rejects.toThrow(/signature/u);
    const { authorities } = options.timeQuorum;
    for (const pins of [authorities.slice(1), [...authorities, ...authorities], authorities.slice(0, 1),
        [...authorities, { holder: "TSA", keyId: "1".repeat(64), certificate: fixture("time/tsa.der"), policyOid: "1.2" }]])
        await expect(verifyLongTermEvidence(first, { ...options, timeQuorum: { ...options.timeQuorum, authorities: pins } })).rejects.toThrow();
    const current = decodeEvidenceArchive(first);
    current.set("unexpected.json", new Uint8Array([0]));
    expect(() => createTimeRoundRequest(encodeEvidenceArchive(current))).toThrow();
    const history = decodeEvidenceArchive(round(first, [[pq, t + 100, 1]]));
    const replacement = decodeEvidenceArchive(round(vep, [[a, t, 2]]));
    history.set("rounds/0001.json", replacement.get("rounds/0001.json") ?? new Uint8Array());
    expect(() => createTimeRoundRequest(encodeEvidenceArchive(history))).toThrow(/full archive/u);
});

test("OCMF document targets retain the historical meter decision through hybrid time renewal", async () => {
    const verification = { meterKeyTrust: meterTrust as IMeterKeyTrustPolicy };
    const bytes = await createVerificationEvidencePackage([{ name: "history.chargy", data: fixture("POISession/historical-session.chargy") }],
        { verification, signing: { manifestKey: producer } });
    const hybrid = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44_Ed25519, new Uint8Array(64).fill(7));
    const keyId = longTermKeyId(hybrid);
    const meterKey = meterTrust.bindings[0]?.key.id;
    if (meterKey === undefined) throw new Error("Missing historical meter key");
    const local = { ...options, verification, evaluatedAt: year(2045), timeAuthorities: [...options.timeAuthorities, hybrid.publicKey()],
        timeQuorum: { ...options.timeQuorum, authorities: [...options.timeQuorum.authorities, { holder: "B", keyId }] },
        policy: { ...policy,
            algorithms: [...policy.algorithms, ...["ML-DSA-44-Ed25519", "ECDSA-secp256r1-SHA256"].map(algorithm => ({
                algorithm, validFrom: 0, deprecatedFrom: null, forbiddenFrom: null
            }))],
            keys: [...policy.keys, ...[keyId, meterKey].map(id => ({
                keyId: id, validFrom: 0, validUntil: year(2060), revokedFrom: null, checkedThrough: year(2050)
            }))] } };
    const targets = timeTargetsOf(await verifyLongTermEvidence(bytes, local));
    expect(targets[0]?.kind).toBe("reading");
    const stamped = round(bytes, [[a, t, 3], [b, t, 4]], targets);
    const archived = round(stamped, [[pq, year(2031), 1], [hybrid, year(2031), 1]]);
    const report = await verifyLongTermEvidence(archived, local);
    expect(report.measurements[0]).toMatchObject({ historicalStatus: "supported", atProof: { at: t + 4 } });
    expect(report.timeDecisions.find(d => d.ruleId === "Time.Target")?.result).toBe("supported");
});

test("RFC 3161 finds every changed byte and every truncation of an answer and refuses a certificate that is cut off", async () => {
    const certificate = fixture("time/ec-tsa.der"), token = fixture("time/ec-response.tsr");
    const data = timeRoundBytes(createTimeRoundRequest(fixture("time/alfen.vep"), [], "SHA-512"));
    const accepted = async (bytes: Uint8Array): Promise<boolean> =>
        verifyRFC3161Token(bytes, data, certificate, "1.2.3.4.1").then(() => true, () => false);
    expect(await accepted(token)).toBe(true);
    const undetected: string[] = [];
    for (let index = 0; index < token.length; index++) {
        const damaged = Uint8Array.from(token);
        damaged[index] = (damaged[index] ?? 0) ^ 1;
        if (await accepted(damaged)) undetected.push(`byte ${index.toString()}`);
        if (await accepted(token.subarray(0, index))) undetected.push(`length ${index.toString()}`);
    }
    expect(undetected).toEqual([]);
    expect(rfc3161KeyId(certificate)).toMatch(/^[0-9a-f]{64}$/);
    for (let length = 0; length < certificate.length; length++)
        expect(() => rfc3161KeyId(certificate.subarray(0, length)), length.toString()).toThrow();
});

test("RFC 3161 requests support no hash that is weaker than SHA-384", () => {
    for (const hash of ["SHA-256", "SHA-1", ""])
        expect(() => createRFC3161Request(new Uint8Array(1), hash as "SHA-384")).toThrow();
});

// A date that is read in two ways could move the validity of a certificate.
test("RFC 3161 reads only exact times", () => {
    const der = (tag: number, ...content: Uint8Array[]): Uint8Array => {
        const value = Buffer.concat(content);
        return Buffer.concat([Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 129, value.length]), value]);
    };
    const usage = der(48, Buffer.from("0603551d250101ff", "hex"), der(4, der(48, Buffer.from("06082b06010505070308", "hex"))));
    const reads = (tag: 23 | 24, text: string): boolean => {
        const integer = Buffer.from("020102", "hex"), nothing = der(48);
        const certificate = der(48, der(48, der(160, integer), integer, nothing, nothing,
            der(48, der(tag, Buffer.from(text)), der(24, Buffer.from("20400101000000Z"))), nothing, nothing, der(163, der(48, usage))),
            nothing, der(3, Buffer.of(0)));
        try { rfc3161KeyId(certificate); return true; } catch { return false; }
    };
    const generalized = 24, utc = 23;
    for (const good of ["20240229120000Z", "20240229120000.1Z", "20240229120000.1234567Z", "19700101000000Z"])
        expect(reads(generalized, good), good).toBe(true);
    for (const bad of ["20230229120000Z", "20240230120000Z", "20240229240000Z", "20240229126000Z", "20240229120060Z", "20241301000000Z",
        "20240229120000.10Z", "20240229120000.0Z", "20240229120000.Z", "20240229120000,5Z", "20240229120000", "202402291200Z",
        "20240229120000+0100", "20240229120000z", " 20240229120000Z", "20240229120000Z\n", "2024\u00e9229120000Z", "", "Z"])
        expect(reads(generalized, bad), bad).toBe(false);
    for (const good of ["240229120000Z", "500101000000Z", "490101000000Z"]) expect(reads(utc, good), good).toBe(true);
    for (const bad of ["230229120000Z", "500101000000.5Z", "2402291200Z", "240229120000", "240229120000+0100", "20240229120000Z"])
        expect(reads(utc, bad), bad).toBe(false);
});

test("a holder is a name without blanks around it", async () => {
    const named = async (holder: string): Promise<ILongTermVerificationReportV3> => verifyLongTermEvidence(first, { ...options,
        timeQuorum: { ...options.timeQuorum, authorities: options.timeQuorum.authorities.map((v, i) => i === 1 ? { ...v, holder } : v) } });
    expect((await named("B")).timeRounds[0]?.reason).toBe("QUORUM_MET");
    for (const holder of [" B", "B ", "", " "]) await expect(named(holder), `'${holder}'`).rejects.toThrow();
});

test("no file of an archive with time rounds can be removed or changed", async () => {
    const archive = round(first, [[a, t + 1000, 10], [b, t + 1005, 10]]);
    expect((await verifyLongTermEvidence(archive, options)).timeRounds).toHaveLength(2);
    const paths = [...decodeEvidenceArchive(archive).keys()];
    const last  = paths.filter(path => path.startsWith("rounds/")).sort((x, y) => x < y ? -1 : 1).at(-1);
    expect(last).toBeDefined();
    for (const path of paths) {
        const removed = decodeEvidenceArchive(archive), changed = decodeEvidenceArchive(archive);
        removed.delete(path);
        changed.set(path, Buffer.concat([changed.get(path) ?? Buffer.alloc(0), Buffer.from(" ")]));
        // Without its last round an archive is a valid older one.
        if (path === last) expect((await verifyLongTermEvidence(encodeEvidenceArchive(removed), options)).timeRounds).toHaveLength(1);
        else await expect(verifyLongTermEvidence(encodeEvidenceArchive(removed), options), `${path} removed`).rejects.toThrow();
        await expect(verifyLongTermEvidence(encodeEvidenceArchive(changed), options), `${path} changed`).rejects.toThrow();
    }
});
