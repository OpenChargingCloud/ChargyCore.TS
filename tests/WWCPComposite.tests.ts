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
import { describe, expect, test } from "vitest";
import {
    createVerificationReport, createWWCPPOIEvidenceVerifier, decodeVerificationReportMcbor,
    encodeVerificationReportToMcbor, ocmfCompositeAlgorithms, reproduceVerificationReport,
    verificationReportContextV3, verifyPublicKeyEvidence, type IWWCPPOIEvidencePolicy, type IEmbeddedEvidencePolicy,
    type PublicKeyEvidenceResult, type IVerificationReport
} from "@open-charging-cloud/chargy-core";
import provider from "@open-charging-cloud/wwcp-poi/package.json";
import manifest from "./fixtures/POISession/composite/manifest.json";
import local from "./fixtures/POISession/composite/policy.json";

type Vector = typeof manifest.vectors[number];
const evaluatedAt = Date.parse(manifest.evaluatedAt);
const legacy = provider.version.startsWith("0.7.");
function input(vector: Vector): { name: string; data: Buffer } {
    return { name: vector.file, data: readFileSync(new URL("./fixtures/POISession/composite/" + vector.file, import.meta.url)) };
}
function policy(options: IWWCPPOIEvidencePolicy = local): IEmbeddedEvidencePolicy {
    return { association: "historical-attestation", evaluatedAt, verifiers: [createWWCPPOIEvidenceVerifier(options)] };
}
function digest(bytes: Buffer): string {
    return createHash("sha256").update(bytes).digest("hex");
}

describe("WWCP/POI composite meter assignments", () => {
    test("covers every supported OCMF composite profile", () => {
        expect(manifest.vectors.map(v => v.algorithm).sort()).toEqual([...ocmfCompositeAlgorithms].sort());
    });

    test.each(manifest.vectors)("binds $algorithm to one witnessed SPKI for both readings", async vector => {
        const file = input(vector);
        expect(digest(file.data)).toBe(vector.sha256);
        const { publicKey } = JSON.parse(file.data.toString()) as { publicKey: string };
        expect(digest(Buffer.from(publicKey, "base64"))).toBe(vector.canonicalId);
        const meterKeyTrust = policy({ ...local, keyAlgorithm: vector.algorithm, keyId: vector.canonicalId });
        const report = await createVerificationReport([file], { meterKeyTrust });
        expect(report["@context"]).toBe(verificationReportContextV3);
        expect(report.sessions).toHaveLength(1);
        const session = report.sessions[0];
        if (!session) throw new Error("Missing session");
        if (legacy) {
            expect(session.dimensions).toMatchObject({ signature: "valid", keyTrust: "invalid-evidence" });
            return;
        }
        expect(session.dimensions).toMatchObject({
            signature: "valid", keyTrust: "verified", proofChecks: [{
                status: "verified", verifierPolicySha256: meterKeyTrust.verifiers[0]?.policySha256,
                publications: [{ publication: "witnessed-checkpoint", witnessedBy: ["CHARGY-DEMO-WITNESS"] }]
            }]
        });
        expect(session.measurements.flatMap(m => m.readings.map(r => r.ocmf?.signatureAlgorithm)))
            .toEqual([vector.algorithm, vector.algorithm]);
        expect(session.dimensions.keyEvidence?.documents).toMatchObject(manifest.measurementTimes.map(t => ({
            signaturesValid: true, measurementTimes: [Date.parse(t)],
            sources: [{ keyId: vector.canonicalId, spkiSha256: vector.canonicalId }]
        })));
        const decoded = decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report));
        expect(decoded).toEqual(report);
        expect(await reproduceVerificationReport(decoded, [file], { meterKeyTrust })).toBe(true);
    });

    test.skipIf(legacy)("checks current station evidence against the exact local profile", async () => {
        const vector = manifest.vectors[0];
        if (!vector) throw new Error("Missing vector");
        const container = JSON.parse(input(vector).data.toString()) as {
            poiEvidence: { historicalEvidence: { versions: { chargingStationProof: {
                roamingNetwork: { operator: { keyStatement: object } }
            } }[] } }
        };
        const proof = container.poiEvidence.historicalEvidence.versions[0]?.chargingStationProof;
        if (!proof) throw new Error("Missing station proof");
        const { trustAnchor, trustedIdentityKeyIds } = local;
        const check = async (keyAlgorithm: string): Promise<PublicKeyEvidenceResult> => verifyPublicKeyEvidence(JSON.stringify(proof), {
            association: "current-snapshot", evaluatedAt: Date.parse(manifest.measurementTimes[0] ?? ""),
            evseId: "DE*POI*E1*1", meterSerialNumber: "CHARGY-POI-METER-001", signatureMethod: "OCMF"
        }, [createWWCPPOIEvidenceVerifier({ trustAnchor, trustedIdentityKeyIds, keyAlgorithm })],
        JSON.stringify(proof.roamingNetwork.operator.keyStatement));
        expect(await check(vector.algorithm)).toMatchObject({
            status: "verified", meterKeyTrust: { bindings: [{ key: {
                algorithm: vector.algorithm, idScheme: "sha256-spki", canonicalId: vector.canonicalId
            } }] }
        });
        expect(await check(vector.algorithm.toLowerCase())).toMatchObject({ status: "invalid" });
    });

    test.skipIf(legacy)("keeps the proof and the two signature components independent", async () => {
        const vector = manifest.vectors[0];
        if (!vector) throw new Error("Missing vector");
        const file = input(vector);
        const original = file.data.toString();
        const { publicKey, ocmfBegin } = JSON.parse(original) as { publicKey: string; ocmfBegin: string };
        const { SD } = JSON.parse(ocmfBegin.slice(ocmfBegin.lastIndexOf("|") + 1)) as { SD: string };
        const report = async (changed: string): Promise<IVerificationReport["sessions"][number]["dimensions"] | undefined> => {
            const result = await createVerificationReport([{ ...file, data: Buffer.from(changed) }], { meterKeyTrust: policy() });
            return result.sessions[0]?.dimensions;
        };
        for (const index of [0, -1]) {
            const signature = Buffer.from(SD, "base64");
            const at = index === 0 ? 0 : signature.length - 1;
            signature[at] = signature.readUInt8(at) ^ 1;
            const damaged = await report(original.replace(SD, signature.toString("base64")));
            expect(damaged?.proofChecks?.[0]?.status).toBe("verified");
            expect(damaged?.signature).toBe("invalid");
            expect(damaged?.keyTrust).toBe("invalid-signature");
        }
        // Change only the authenticated key in the proof, leaving the PTB key and both signatures intact.
        const spki = Buffer.from(publicKey, "base64");
        spki[32] = spki.readUInt8(32) ^ 1;
        const offset = original.lastIndexOf(publicKey);
        expect(offset).toBeGreaterThan(original.indexOf(publicKey));
        expect(await report(original.slice(0, offset) + spki.toString("base64") + original.slice(offset + publicKey.length)))
            .toMatchObject({ signature: "valid", keyTrust: "invalid-evidence" });
    });

    test.skipIf(legacy)("rejects a wrong profile, an insufficient quorum and revocation at the final reading", async () => {
        const [vector, other] = manifest.vectors;
        const end = manifest.measurementTimes[1];
        if (!vector || !other || end === undefined) throw new Error("Incomplete manifest");
        const file = input(vector);
        for (const options of [
            { ...local, keyAlgorithm: other.algorithm },
            { ...local, historical: { ...local.historical, requiredWitnesses: 2 } },
            { ...local, historical: { ...local.historical, revocations: [
                { keyId: vector.canonicalId, invalidFrom: Date.parse(end) }
            ] } }
        ]) {
            const report = await createVerificationReport([file], { meterKeyTrust: policy(options) });
            expect(report.sessions[0]?.dimensions).toMatchObject({
                signature: "valid", keyTrust: "invalid-evidence", proofChecks: [{ status: "invalid" }]
            });
        }
    });
});
