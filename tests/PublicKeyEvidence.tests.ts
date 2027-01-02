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
import { createHash, createPrivateKey, sign } from "node:crypto";
import Ajv from "ajv";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { describe, test, expect } from "vitest";
import {
    Chargy, IsAChargeTransparencyRecord, createVerificationReport, verifyPublicKeyEvidence,
    createWWCPPOIEvidenceVerifier, verifyVerificationReportCose, signVerificationReportCose,
    reproduceVerificationReport, parseVerificationReport, serializeVerificationReport,
    verificationReportContextV3, verificationReportSchemaV3, wwcpHistoricalProofContext,
    type IEmbeddedEvidencePolicy, type IPublicKeyEvidenceRequest, type IPublicKeyEvidenceVerifier,
    type IWWCPPOIEvidencePolicy, type IVerificationReport
} from "@open-charging-cloud/chargy-core";
import { canonicalJSONBytes } from "../src/interfaces/CryptoUtils";
import local from "./fixtures/VerificationReport/poi-trust.json";
import reference from "./fixtures/VerificationReport/historical.embedded.report.json";
import schema from "../schemas/verification-report-v3.schema.json";

const name = "historical-session.chargy";
function fixture(file: string): Buffer {
    return readFileSync(new URL("./fixtures/POISession/" + file, import.meta.url));
}
const data = fixture(name);
const current = fixture("completed-session-with-evse-proof.chargy");
const { poiEvidence } = JSON.parse(data.toString()) as {
    poiEvidence: { historicalEvidence: object; bootstrap: { trustAnchor: string; keyStatement: { keyStatement: object } } }
};
const raw = JSON.stringify(poiEvidence.historicalEvidence);
const keyStatementJSON = JSON.stringify(poiEvidence.bootstrap.keyStatement.keyStatement);
const evaluatedAt = Date.parse("2026-11-01T00:16:21Z");
const request: IPublicKeyEvidenceRequest = {
    evseId: "DE*POI*E1*1", meterSerialNumber: "CHARGY-POI-METER-001", signatureMethod: "OCMF",
    association: "historical-attestation", evaluatedAt,
    measurementTimes: [Date.parse("2026-06-01T10:00:00Z"), Date.parse("2026-06-01T10:30:00Z")]
};

function policy(options: IWWCPPOIEvidencePolicy = local): IEmbeddedEvidencePolicy {
    return { association: "historical-attestation", evaluatedAt, verifiers: [createWWCPPOIEvidenceVerifier(options)] };
}
async function report(bytes: Buffer = data, meterKeyTrust = policy()): Promise<IVerificationReport> {
    return createVerificationReport([{ name, data: bytes }], { meterKeyTrust });
}

describe("Public key evidence dispatch", () => {
    test("requires one exact provider, a local quorum and complete measurement coverage", async () => {
        const { verifiers } = policy({ ...local, keyStatementJSON });
        const ok = await verifyPublicKeyEvidence(raw, request, verifiers);
        expect(ok.status).toBe("verified");
        if (ok.status !== "verified") throw new Error(ok.reason);
        expect(ok.meterKeyTrust.bindings).toHaveLength(2);
        expect(ok.publications?.[0]?.publication).toBe("rno-checkpoint");
        expect(ok.evidenceSha256).toBe(createHash("sha256").update(raw).digest("hex"));
        expect(await verifyPublicKeyEvidence(raw, request, [])).toEqual({ status: "unsupported", reason: "unknown-context" });
        expect(await verifyPublicKeyEvidence(raw, request, [...verifiers, ...verifiers])).toMatchObject({ reason: "ambiguous-verifier" });
        for (const json of ["{}", "null", "[]", "{", '{"@context":1}', '{"@context":"x",' + raw.slice(1)])
            expect(await verifyPublicKeyEvidence(json, request, verifiers)).toMatchObject({ reason: "invalid-json" });
        for (const change of [{ measurementTimes: [] }, { measurementTimes: [evaluatedAt + 1] }, { evseId: "" }])
            expect(await verifyPublicKeyEvidence(raw, { ...request, ...change }, verifiers)).toMatchObject({ reason: "invalid-request" });
        for (const change of [{ evseId: "wrong" }, { signatureMethod: "GDF" }, { meterSerialNumber: "wrong" },
            { association: "current-snapshot" as const }, { roamingNetworkId: "wrong" }]) {
            const result = await verifyPublicKeyEvidence(raw, { ...request, ...change }, verifiers);
            expect(result.status).toBe("invalid");
            expect(result).not.toHaveProperty("meterKeyTrust");
        }
        const custom: IPublicKeyEvidenceVerifier = {
            policySha256: "1".repeat(64), supportedContexts: [wwcpHistoricalProofContext],
            async verify() { return Promise.resolve({ status: "verified" as const, bindings: ok.meterKeyTrust.bindings.slice(0, 1) }); }
        };
        expect(await verifyPublicKeyEvidence(raw, request, [custom])).toMatchObject({ reason: "binding-mismatch" });
        expect(await verifyPublicKeyEvidence(raw, request, [{ ...custom, async verify(): Promise<never> { return Promise.reject(new Error()); } }]))
            .toMatchObject({ reason: "verifier-error" });
    });

    test("enforces external witness, revocation, key-statement and publication policies", async () => {
        // The URL form of the same anchor. A host in front of "@" would only pretend to be the server.
        const anchorURL = `https://poi.example/RNs/CHARGY-POI-DEMO?keys=${local.trustedIdentityKeyIds.join(",")}&minConsensus=2`;
        expect((await report(data, policy({ ...local, trustAnchor: anchorURL }))).sessions[0]?.dimensions.keyTrust).toBe("verified");
        for (const options of [
            { ...local, trustAnchor: anchorURL.replace("//", "//hub.example@") },
            { ...local, trustedIdentityKeyIds: local.trustedIdentityKeyIds.slice(0, 1) },
            { ...local, trustAnchor: "malformed" },
            { ...local, keyStatementJSON: "{}" },
            { ...local, historical: { requiredWitnesses: 1 } },
            { ...local, historical: { revocations: [{ keyId: "0cfefc81f7537db1d2b85ae423bfa45835e664d6f4e77021f6adbc5b83c7e89c", invalidFrom: 0 }] } },
            { ...local, requireCertificateChain: true }
        ]) {
            const d = (await report(data, policy(options))).sessions[0]?.dimensions;
            expect(d).toMatchObject({ signature: "valid", keyTrust: "invalid-evidence" });
            expect(d?.proofChecks?.[0]?.status).toBe("invalid");
            expect(d?.keyEvidence?.documents.every(item => !item.sources.length)).toBe(true);
        }
        expect(() => policy({ ...local, trustedIdentityKeyIds: [] })).toThrow();
    });

    test("refuses a signed key statement that says more than the specification allows", async () => {
        // The identity keys of the demo network, from the public seeds in its provenance.json.
        const signers = [41, 43].map(seed => createPrivateKey({
            key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]), format: "der", type: "pkcs8"
        }));
        const { signatures, ...content } = JSON.parse(keyStatementJSON) as {
            signatures: { algorithm: string; keyId: string }[]; identityKeys: object[];
        };
        const trust = async (statement: string): Promise<unknown> => {
            const result = await verifyPublicKeyEvidence(raw, request, policy({ ...local, keyStatementJSON: statement }).verifiers);
            return result.status === "verified" ? result.status : result.reason;
        };
        const keysWith = (more: object): string => {
            const identityKeys = content.identityKeys.map(key => ({ ...key, ...more }));
            const changed = { "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3", ...content, identityKeys };
            return JSON.stringify({ ...changed, signatures: signatures.map(({ algorithm, keyId }, i) => {
                const signer = signers[i];
                if (!signer) throw new Error("Missing signer");
                return { algorithm, keyId, value: sign(null, canonicalJSONBytes({ ...changed, algorithm, keyId }), signer).toString("base64") };
            }) });
        };
        expect(await trust(keysWith({}))).toBe("verified");
        expect({
            unknownProperty:  await trust(keysWith({ note: "unknown" })),
            usages:           await trust(keysWith({ usages: ["infrastructure"] })),
            networkWithSpace: await trust(keyStatementJSON.replace('"CHARGY-POI-DEMO"', '"CHARGY-POI-DEMO "'))
        }).toEqual({ unknownProperty: "trust-rejected", usages: "trust-rejected", networkWithSpace: "trust-rejected" });
    });
});

describe("Embedded CTR and PTB evidence", () => {
    test("separates historical and current assignments and never imports the bundle's own anchor", async () => {
        const snapshot = { ...policy(), association: "current-snapshot" as const };
        expect((await report(current, snapshot)).sessions[0]?.dimensions.keyTrust).toBe("current-only");
        const pinned = policy({ ...local, keyAlgorithm: "MLDSA44-Ed25519-SHA512" });
        expect((await report(current, { ...pinned, association: "current-snapshot" })).sessions[0]?.dimensions.keyTrust)
            .toBe("invalid-evidence");
        expect((await report(data, pinned)).sessions[0]?.dimensions.keyTrust).toBe("invalid-evidence");
        expect((await report(current)).sessions[0]?.dimensions.keyTrust).toBe("missing");
        expect((await report(data, { ...policy(), verifiers: [] })).sessions[0]?.dimensions.keyTrust).toBe("unsupported");
        const changedAnchor = Buffer.from(data.toString().replace(poiEvidence.bootstrap.trustAnchor, "untrusted"));
        expect((await report(changedAnchor)).sessions[0]?.dimensions.keyTrust).toBe("verified");
        const broken = Buffer.from(data.toString().replace("68760b654959ebc5", "18760b654959ebc5"));
        expect((await report(broken)).sessions[0]?.dimensions).toMatchObject({ signature: "valid", keyTrust: "invalid-evidence" });
        const dup = Buffer.from('{"poiEvidence":{},' + data.toString().trim().slice(1));
        expect((await report(dup)).sessions).toHaveLength(0);
    });

    test("isolates merged files and verifies session-scoped CTR objects and strings with the original JSON", async () => {
        const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name, data }]);
        if (!IsAChargeTransparencyRecord(ctr)) throw new Error("Missing session");
        const session = ctr.chargingSessions?.[0];
        if (!session) throw new Error("Missing session");
        const input = (extra: object): Buffer => Buffer.from(JSON.stringify({ ...ctr, chargingSessions: [{ ...session, ...extra }] }));
        const a = input({ poiEvidence: { ...poiEvidence, sessionId: session["@id"], historicalEvidence: raw } });
        const b = input({});
        const merged = await createVerificationReport([{ name: "a.json", data: a }, { name: "b.json", data: b }], { meterKeyTrust: policy() });
        expect(merged.sessions.map(s => s.dimensions.keyTrust)).toEqual(["verified", "missing"]);
        const reversed = await createVerificationReport([{ name: "b.json", data: b }, { name: "a.json", data: a }], { meterKeyTrust: policy() });
        expect(reversed.sessions).toEqual([merged.sessions[1], merged.sessions[0]]);
        expect(merged.sessions[0]).toEqual((await report(a)).sessions[0]);
        expect(merged.sessions[1]).toEqual((await report(b)).sessions[0]);
        expect(merged.sessions[0]?.dimensions.proofChecks?.[0]?.location).toBe("session");
        const wrong = input({ poiEvidence: { ...poiEvidence, sessionId: "wrong" } });
        expect((await report(wrong)).sessions[0]?.dimensions.keyTrust).toBe("invalid-evidence");
        const direct = input({ publicKeyEvidence: [poiEvidence.historicalEvidence] });
        expect((await report(direct, policy({ ...local, keyStatementJSON }))).sessions[0]?.dimensions.keyTrust).toBe("verified");
        const text = '{"@context":"example","amount":1.50}';
        const bytes = Buffer.from(input({ publicKeyEvidence: ["placeholder"] }).toString().replace('"placeholder"', text));
        let seen = "";
        const custom: IPublicKeyEvidenceVerifier = {
            policySha256: "1".repeat(64), supportedContexts: ["example"],
            async verify(e) { seen = e.json; return Promise.resolve({ status: "invalid", reason: "proof-rejected" } as const); }
        };
        expect((await report(bytes, { ...policy(), verifiers: [custom] })).sessions[0]?.dimensions.keyTrust).toBe("invalid-evidence");
        expect(seen).toBe(text);
    });

    test("v3 binds both proof and local policy, rejects inconsistent claims and replays under independent trust", async () => {
        const trust = policy({ ...local, historical: { requirePublication: true } });
        const r = await report(data, trust);
        expect(r["@context"]).toBe(verificationReportContextV3);
        expect(r).toEqual({ ...reference, software: r.software });
        expect(verificationReportSchemaV3).toEqual(schema);
        expect(new Ajv().validate(schema, r)).toBe(true);
        expect(r.sessions[0]?.dimensions).toMatchObject({ keyTrust: "verified", proofChecks: [{
            status: "verified", location: "record", publications: [{ publication: "rno-checkpoint" }]
        }] });
        const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(9), { algorithm: CoseAlgorithms.ES384 });
        expect(verifyVerificationReportCose(signVerificationReportCose(r, key), key.publicKey())).toMatchObject({ verified: true, report: r });
        const json = serializeVerificationReport(r);
        expect(json).not.toContain(local.trustAnchor);
        for (const changed of [json.replace('"rno-checkpoint"', '"missing"'), json.replace('"status":"verified"', '"status":"missing"'),
            json.replace(/"evidenceSha256":"[0-9a-f]+"/, '"evidenceSha256":null'), json.replace(/"commitIds":\[[^\]]+\]/, '"commitIds":[]')])
            expect(() => parseVerificationReport(changed)).toThrow();
        expect(await reproduceVerificationReport(r, [{ name, data }], { meterKeyTrust: trust })).toBe(true);
        expect(await reproduceVerificationReport(r, [{ name, data }], { meterKeyTrust: policy() })).toBe(false);
    });
});

describe("Which session an embedded proof belongs to", () => {

    const ocmf = "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json";
    const session = (id: string, more: object = {}): object => ({
        "@id": id, "@context": ocmf, EVSEId: "E",
        measurements: [{ energyMeterId: "M", values: [{ timestamp: "2026-06-01T10:00:00Z", value: 1 }] }], ...more
    });
    const wrapper = (more: object = {}): object => ({ poiEvidence: {
        "@context": "https://open.charging.cloud/contexts/chargy/poiEvidence/v1", EVSEId: "E",
        historicalEvidence: { "@context": "example" }, ...more
    } });
    const rejecting: IPublicKeyEvidenceVerifier = {
        policySha256: "1".repeat(64), supportedContexts: ["example"],
        async verify() { return Promise.resolve({ status: "invalid", reason: "proof-rejected" } as const); }
    };
    const rejected  = ["invalid-evidence", "record proof-rejected"];
    const ambiguous = ["invalid-evidence", "record ambiguous-session"];
    const mismatch  = ["invalid-evidence", "record wrapper-mismatch"];

    test.each([
        ["a proof of the only session",           [session("a")],               wrapper(),                                 [rejected]],
        ["a proof for another session",           [session("a")],               wrapper({ sessionId: "b" }),               [mismatch]],
        ["a proof for another EVSE",              [session("a")],               wrapper({ EVSEId: "F" }),                  [mismatch]],
        ["a network that is no text",             [session("a")],               wrapper({ roamingNetworkId: 1 }),          [mismatch]],
        ["two sessions and no name",              [session("a"), session("b")], wrapper(),                                 [ambiguous, ambiguous]],
        ["two sessions and the name of one",      [session("a"), session("b")], wrapper({ sessionId: "b" }),               [["unsupported"], rejected]],
        ["two sessions with the same name",       [session("a"), session("a")], wrapper({ sessionId: "a" }),               [ambiguous, ambiguous]],
        ["a proof that is not in a list",         [session("a")],               { publicKeyEvidence: {} },                 [ambiguous]],
        ["a list of proofs for two sessions",     [session("a"), session("b")], { publicKeyEvidence: [] },                 [ambiguous, ambiguous]],
        ["a proof that is given as a text",       [session("a")],               { publicKeyEvidence: ['{"@context":"example"}'] }, [rejected]],
        ["a proof of a kind nobody can check",    [session("a")],               { publicKeyEvidence: [{ "@context": "x" }] },
            [["unsupported", "record unknown-context"]]],
        ["proofs of a session, one no object",    [session("a", { publicKeyEvidence: [{ "@context": "example" }, 1] })], {},
            [["invalid-evidence", "session proof-rejected", "session invalid-json"]]]
    ])("%s", async (_, chargingSessions, more, expected) => {
        const record = { "@context": "https://open.charging.cloud/contexts/CTR+json", "@id": "r", chargingSessions, ...more };
        const { sessions } = await report(Buffer.from(JSON.stringify(record)), { ...policy(), verifiers: [rejecting] });
        expect(sessions.map(({ dimensions: d }) =>
            [d.keyTrust, ...(d.proofChecks ?? []).map(check => `${check.location} ${check.reason ?? ""}`)])).toEqual(expected);
    });

    test("one wrong proof takes away the trust that another one gives", async () => {
        const verified = await verifyPublicKeyEvidence(raw, request, policy({ ...local, keyStatementJSON }).verifiers);
        if (verified.status !== "verified") throw new Error(verified.reason);
        const { bindings } = verified.meterKeyTrust;
        const verifier: IPublicKeyEvidenceVerifier = { ...rejecting, async verify(evidence) {
            return Promise.resolve(evidence.json.includes("wrong")
                ? { status: "invalid", reason: "proof-rejected" } as const : { status: "verified", bindings } as const);
        } };
        const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name, data }]);
        if (!IsAChargeTransparencyRecord(ctr)) throw new Error("Missing session");
        const trust = async (...proofs: object[]): Promise<unknown> => {
            const { poiEvidence: _, ...plain } = ctr as unknown as Record<string, unknown>;
            const d = (await report(Buffer.from(JSON.stringify({ ...plain, publicKeyEvidence: proofs })),
                                    { ...policy(), verifiers: [verifier] })).sessions[0]?.dimensions;
            return [d?.keyTrust, ...(d?.proofChecks ?? []).map(check => check.status), d?.keyEvidence?.documents[0]?.status];
        };
        const good = { "@context": "example" };
        expect(await trust(good)).toEqual(["verified", "verified", "verified"]);
        expect(await trust(good, { ...good, wrong: true })).toEqual(["invalid-evidence", "verified", "invalid", "missing"]);
    });

    test("evidence for another EVSE is reported, not ignored", async () => {
        const changed = JSON.parse(current.toString()) as { poiEvidence: { EVSEId: string } };
        const read = async (): Promise<unknown> => {
            const d = (await report(Buffer.from(JSON.stringify(changed)))).sessions[0]?.dimensions;
            return [d?.keyTrust, d?.proofChecks?.map(check => check.reason)];
        };
        expect(await read()).toEqual(["missing", []]);
        changed.poiEvidence.EVSEId = "DE*GEF*E1*2";
        expect(await read()).toEqual(["invalid-evidence", ["wrapper-mismatch"]]);
    });

    test("refuses a verifier without a digest of its policy", async () => {
        await expect(report(data, { ...policy(), verifiers: [{ ...rejecting, policySha256: "not a digest" }] })).rejects.toThrow(/digest/);
    });

    test("a number of witnesses is a whole number", async () => {
        const trust = async (historical: object): Promise<unknown> => {
            try { return (await report(data, policy({ ...local, historical }))).sessions[0]?.dimensions.keyTrust; }
            catch { return "refused"; }
        };
        expect(await trust({ requirePublication: true })).toBe("verified");
        for (const requiredWitnesses of ["1", 1.5, null, 1, -1])
            expect(await trust({ requirePublication: true, requiredWitnesses })).not.toBe("verified");
    });
});
