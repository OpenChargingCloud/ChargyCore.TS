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


import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import Ajv from "ajv";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    Chargy, IsAChargeTransparencyRecord, createVerificationReport, reproduceVerificationReport,
    serializeVerificationReport, parseVerificationReport, signVerificationReportCose, verifyVerificationReportCose,
    verificationReportSchemaV2, verificationReportContextV2, type IMeterKeyTrustPolicy, type IMeterKeySource,
    type IVerificationReport, type ISessionVerificationDimensions, type IOCMFMeasurementValue
} from "@open-charging-cloud/chargy-core";
import { associationFailure } from "../src/MeterKeyTrust";
import schema from "../schemas/verification-report-v2.schema.json";
import meta from "./fixtures/POISession/provenance.json";
import { name, data, raw, at, start, end, spkiSha256, binding, policy } from "./meterTrustFixture";

async function report(meterKeyTrust: IMeterKeyTrustPolicy, input = data): Promise<IVerificationReport> {
    return createVerificationReport([{ name, data: input }], { meterKeyTrust });
}

function dimensions(r: IVerificationReport): ISessionVerificationDimensions {
    const session = r.sessions[0];
    if (!session) throw new Error("Missing session: " + r.importStatus);
    return session.dimensions;
}

describe("Caller-authorized meter keys", () => {
    test("snapshots the policy, authenticates the exact readings and discards imported claims", async () => {
        const times = [start, end];
        const caller = new Chargy({}, ["en"]);
        const pending = caller.DetectAndConvertContentFormat([{ name, data }], policy(binding(times)));
        times.length = 0;
        const ctr = await pending;
        if (!IsAChargeTransparencyRecord(ctr)) throw new Error("Expected PTB record");
        expect(ctr.chargingSessions?.[0]?.verificationResult?.dimensions).toMatchObject({
            signature: "valid", keyTrust: "verified", keyEvidence: { meterSerialNumber: meta.meterSerial,
                documents: [start, end].map(time => ({ status: "verified", signaturesValid: true, measurementTimes: [time],
                    sources: [{ spkiSha256, historicalStatementDigest: "archived-statement" }] }))
            }
        });
        const original = JSON.stringify(ctr);
        const again = await createVerificationReport([{ name: "ctr.json", data: Buffer.from(original) }]);
        expect(dimensions(again).keyTrust).toBe("not-evaluated");
        expect(dimensions(again)).not.toHaveProperty("keyEvidence");
        expect(dimensions(await report(policy())).keyTrust).toBe("missing");
        expect(dimensions(await report(policy({ ...binding(), evseId: "foreign" }))).keyTrust).toBe("missing");
    });

    test("keeps a current snapshot separate from an assignment at the time of measurement", async () => {
        const b = binding();
        const current: IMeterKeyTrustPolicy = { association: "current-snapshot", evaluatedAt: at,
            bindings: [{ ...b, evidence: { ...b.evidence, association: "current-snapshot" } }] };
        expect(dimensions(await report(current)).keyTrust).toBe("current-only");
        expect(dimensions(await report({ ...current, revocations: [{ spkiSha256, effectiveAt: at }] })).keyTrust).toBe("revoked");
        await expect(report({ ...current, bindings: [b] })).rejects.toThrow(/association/);
    });

    test("rejects a changed transaction even if its original document and meter key are intact", async () => {
        const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name, data }]);
        if (!IsAChargeTransparencyRecord(ctr)) throw new Error("Missing session");
        const first = ctr.chargingSessions?.[0]?.measurements?.[0]?.values[0] as IOCMFMeasurementValue;
        first.transaction = "E";
        const modified = await createVerificationReport([{ name: "ctr.json", data: Buffer.from(JSON.stringify(ctr)) }],
            { meterKeyTrust: policy(binding()) });
        expect(dimensions(modified).keyTrust).toBe("record-conflict");
    });

    test("requires unique independent operators for each instant and rejects partial, conflicting or stale evidence", async () => {
        const b = binding();
        const other = binding([start, end], "RNO-2");
        const quorum = { ...policy(b, other), minimumOperators: 2 };
        expect(dimensions(await report(quorum)).keyTrust).toBe("verified");
        expect(dimensions(await report({ ...quorum, bindings: [b, b] })).keyTrust).toBe("ambiguous");
        const partial = await report({ ...quorum, bindings: [b, binding([start], "RNO-2")] });
        expect(dimensions(partial).keyEvidence?.documents.map(d => d.status)).toEqual(["verified", "insufficient-quorum"]);
        expect(dimensions(await report(policy(binding([start])))).keyTrust).toBe("missing");
        expect(dimensions(await report({ ...policy(b), evaluatedAt: at - 1 })).keyTrust).toBe("evidence-expired");
        expect(dimensions(await report({ ...policy(b), evaluatedAt: at + 1001 })).keyTrust).toBe("evidence-expired");
        expect(dimensions(await report(policy({ ...b, evidence: { ...b.evidence, attestationValidUntil: end - 1 } }))).keyTrust)
            .toBe("evidence-expired");
        expect(dimensions(await report(policy({ ...b, key: { ...b.key, algorithm: "unknown" } }))).keyTrust).toBe("unsupported");
        const wrong = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "der" });
        const foreign = { ...other, key: { ...other.key, value: wrong.toString("base64") } };
        expect(dimensions(await report(policy(b, foreign))).keyTrust).toBe("key-conflict");
        expect(dimensions(await report(policy(foreign)))).toMatchObject({ signature: "valid", keyTrust: "key-conflict" });
    });

    test("evaluates revocation at the exact signed instant, with no silent fallback to container keys", async () => {
        const revoked = { ...policy(binding()), revocations: [{ spkiSha256, effectiveAt: end }] };
        const d = dimensions(await report(revoked));
        expect(d.signature).toBe("valid");
        expect(d.keyTrust).toBe("revoked");
        expect(d.keyEvidence?.documents.map(item => item.status)).toEqual(["verified", "revoked"]);
        expect(dimensions(await report({ ...revoked, revocations: [{ spkiSha256, effectiveAt: end + 1 }] })).keyTrust).toBe("verified");
        const changed = Buffer.from(data.toString().replace("1011", "1012"));
        expect(dimensions(await report(policy(binding()), changed)).keyTrust).toBe("invalid-signature");
        await expect(report({ ...revoked, minimumOperators: 0 })).rejects.toThrow(/quorum/);
        await expect(report({ ...revoked, revocations: [{ spkiSha256: "wrong", effectiveAt: at }] })).rejects.toThrow(/revocation/);
    });

    test("allows rotation between signed documents while preserving a global container-key conflict", async () => {
        const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const key = pair.publicKey.export({ type: "spki", format: "der" });
        const endKey = binding([end]);
        const id = createHash("sha256").update(key).digest("hex");
        const rotated = { ...endKey, key: { ...endKey.key, value: key.toString("base64"), id, canonicalId: id } };
        const payload = raw.ocmfEnd.split("|")[1] ?? "";
        const signature = sign("sha256", Buffer.from(payload), pair.privateKey).toString("hex");
        const ocmfEnd = raw.ocmfEnd.replace(/"SD":"[^"]+"/, '"SD":"' + signature + '"');
        const meterKeyTrust = policy(binding([start]), rotated);
        const container = Buffer.from(JSON.stringify({ ...raw, ocmfEnd }));
        const conflict = dimensions(await report(meterKeyTrust, container));
        expect(conflict.keyTrust).toBe("key-conflict");
        expect(conflict.keyEvidence?.documents.map(d => d.signaturesValid)).toEqual([true, true]);

        const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name, data: container }]);
        if (!IsAChargeTransparencyRecord(ctr)) throw new Error("Missing rotated CTR");
        const last = ctr.chargingSessions?.[0]?.measurements?.[0]?.values[1] as IOCMFMeasurementValue;
        if (!last.ocmfDocument) throw new Error("Missing end document");
        last.ocmfDocument.publicKey = key.toString("hex");
        last.ocmfDocument.publicKeyEncoding = "hex";
        const input = { name: "rotation.json", data: Buffer.from(JSON.stringify(ctr)) };
        const result = dimensions(await createVerificationReport([input], { meterKeyTrust }));
        expect(result.keyTrust).toBe("verified");
        expect(result.keyEvidence?.documents.map(d => d.sources[0]?.spkiSha256)).toEqual([spkiSha256, id]);
    });

    test("refuses a policy that cannot be meant", async () => {
        const b = binding();
        const evidence = (change: object): IMeterKeyTrustPolicy => policy({ ...b, evidence: { ...b.evidence, ...change } });
        expect(dimensions(await report(policy(b))).keyTrust).toBe("verified");
        for (const wrong of [
            { ...policy(b), evaluatedAt: -1 }, { ...policy(b), evaluatedAt: at + 0.5 }, { ...policy(b), minimumOperators: 1.5 },
            evidence({ measurementTimes: [] }), evidence({ measurementTimes: [-1] }), evidence({ revision: -1 }),
            evidence({ roamingNetworkOperatorId: " RNO-1" }), evidence({ roamingNetworkOperatorId: "" }), evidence({ commitId: "commit " }),
            policy({ ...b, meterSerialNumber: meta.meterSerial + " " })
        ]) await expect(report(wrong)).rejects.toThrow(/Invalid meter-key/);
    });

    test("a binding for another signature method does not apply", async () => {
        expect(dimensions(await report(policy({ ...binding(), signatureMethod: "OCMF" }))).keyTrust).toBe("verified");
        expect(dimensions(await report(policy({ ...binding(), signatureMethod: "GDF" }))).keyTrust).toBe("unsupported");
    });
});

describe("Coverage of the readings of one document", () => {

    const source = (measurementTimes: number[], operator = "A", change: Partial<IMeterKeySource> = {}): IMeterKeySource => ({
        roamingNetworkId: "n", roamingNetworkOperatorId: operator, commitId: "c", revision: 1, treeRoot: "r", keyStatementDigest: "d",
        historicalStatementDigest: null, attestationValidUntil: null, verifiedAt: 5, validUntil: 20, chargingStationId: "s", meterId: "m",
        keyId: "k", spkiSha256: "a", revokedFrom: null, measurementTimes, ...change
    });
    const check = (minimumOperators: number, times: number[], ...sources: IMeterKeySource[]): string | undefined =>
        associationFailure({ association: "historical-attestation", evaluatedAt: 10, minimumOperators }, times, sources);

    test.each([
        ["each reading by its own source",       undefined,             check(1, [1, 2], source([1]), source([2]))],
        ["two operators for both",               undefined,             check(2, [1, 2], source([1, 2]), source([1, 2], "B"))],
        ["a second operator for one only",       "insufficient-quorum", check(2, [1, 2], source([1, 2]), source([1], "B"))],
        ["the same operator twice",              "ambiguous",           check(2, [1], source([1]), source([1]))],
        ["a reading shown twice",                "ambiguous",           check(1, [1, 1], source([1]))],
        ["a reading without a source",           "missing",             check(1, [1, 2], source([1]))],
        ["no reading",                           "missing",             check(1, [])],
        ["a quorum of nobody",                   "missing",             check(0, [1], source([1]))],
        ["a quorum of a fraction",               "missing",             check(1.5, [1], source([1]), source([1], "B"))],
        ["a source for an unknown instant",      "record-conflict",     check(1, [1], source([1, 2]))],
        ["a key that cannot be read",            "unsupported",         check(1, [1], source([1], "A", { spkiSha256: null }))],
        ["another key",                          "key-conflict",        check(1, [1, 2], source([1]), source([2], "B", { spkiSha256: "b" }))],
        ["a source from the future",             "evidence-expired",    check(1, [1], source([1], "A", { verifiedAt: 11 }))],
        ["a source of the past",                 "evidence-expired",    check(1, [1], source([1], "A", { validUntil: 9 }))],
        ["an attestation that ended before",     "evidence-expired",    check(1, [1, 2], source([1, 2], "A", { attestationValidUntil: 1 }))],
        ["revoked at the last reading",          "revoked",             check(1, [1, 2], source([1, 2], "A", { revokedFrom: 2 }))],
        ["revoked after the last reading",       undefined,             check(1, [1, 2], source([1, 2], "A", { revokedFrom: 3 }))],
        // For a snapshot it counts whether the key is revoked now.
        ["a snapshot, revoked now",              "revoked",             associationFailure(
            { association: "current-snapshot", evaluatedAt: 10, minimumOperators: 1 }, [1], [source([1], "A", { revokedFrom: 10 })])]
    ])("%s", (_, expected, found) => { expect(found).toBe(expected); });
});

describe("Meter-key evidence on the wire", () => {
    test("reproduces the archived WWCP/POI handoff even after the original statement expired", async () => {
        const fixture = (file: string): Buffer => readFileSync(new URL("./fixtures/" + file, import.meta.url));
        const meterKeyTrust = JSON.parse(fixture("VerificationReport/historical.key-policy.json").toString()) as IMeterKeyTrustPolicy;
        const reference = parseVerificationReport(fixture("VerificationReport/historical.report.json").toString());
        const archive = "historical-session.chargy";
        const files = [{ name: archive, data: fixture("POISession/" + archive) }];
        const live = await createVerificationReport(files, { meterKeyTrust });
        expect(live).toEqual({ ...reference, software: live.software });
        expect(dimensions(live).keyTrust).toBe("verified");
        const proof = dimensions(live).keyEvidence?.documents[0]?.sources[0];
        expect(proof?.attestationValidUntil).toBeLessThan(meterKeyTrust.evaluatedAt);
        expect(proof?.validUntil).toBeGreaterThan(meterKeyTrust.evaluatedAt);
        expect(proof?.spkiSha256).toBe(meta.meterKeyId);
        expect(dimensions(await createVerificationReport(files)).keyTrust).toBe("not-evaluated");
    });

    test("round-trips the v2 schema, COSE signature and replay without deriving authority from the report", async () => {
        const meterKeyTrust = policy(binding([start]), binding([end]));
        const r = await report(meterKeyTrust);
        expect(r["@context"]).toBe(verificationReportContextV2);
        expect(verificationReportSchemaV2).toEqual(schema);
        expect(new Ajv().validate(schema, r)).toBe(true);
        expect(serializeVerificationReport(r)).not.toContain(raw.publicKey);
        const signer = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(7), { algorithm: CoseAlgorithms.ES384 });
        const signed = signVerificationReportCose(r, signer);
        expect(verifyVerificationReportCose(signed, signer.publicKey())).toEqual({ verified: true, algorithm: "ES384", report: r });
        expect(await reproduceVerificationReport(r, [{ name, data }], { meterKeyTrust })).toBe(true);
        expect(await reproduceVerificationReport(r, [{ name, data }])).toBe(false);
        const extra = binding([start], "unused");
        const different = { ...meterKeyTrust, bindings: [...meterKeyTrust.bindings, { ...extra, evseId: "other" }] };
        expect(await reproduceVerificationReport(r, [{ name, data }], { meterKeyTrust: different })).toBe(false);
    });

    test("rejects inconsistent success claims, missing sources and substituted evidence", async () => {
        const json = serializeVerificationReport(await report(policy(binding())));
        for (const altered of [
            json.replace('"keyTrust":"verified"', '"keyTrust":"missing"'),
            json.replace('"minimumOperators":1', '"minimumOperators":2'),
            json.replace('"signaturesValid":true', '"signaturesValid":false'),
            json.replace('"meterSerialNumber":"' + meta.meterSerial + '"', '"meterSerialNumber":"other"'),
            json.replace(/"documentSha256":"[0-9a-f]{64}"/, '"documentSha256":"' + "f".repeat(64) + '"'),
            json.replace('"association":"historical-attestation"', '"association":"current-snapshot"')
        ]) expect(() => parseVerificationReport(altered)).toThrow();
        const nonOCMF = await report(policy(binding()), Buffer.from(JSON.stringify({
            "@context": "https://open.charging.cloud/contexts/CTR+json", "@id": "test", chargingSessions: [{ "@id": "s" }]
        })));
        expect(dimensions(nonOCMF).keyTrust).toBe("unsupported");
    });
});
