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
import schema from "../schemas/verification-evidence-package-v1.schema.json";
import { jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import { canonicalJSONBytes } from "../src/interfaces/CryptoUtils";
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { createVerificationEvidencePackage, decodeVerificationEvidencePackage, reproduceEvidencePackage,
         createVerificationReport, createWWCPPOIEvidenceVerifier, evidencePolicySha256, type IVerificationReportOptions,
         type IMeterKeyTrustPolicy } from "@open-charging-cloud/chargy-core";
import { decodeEvidenceArchive, encodeEvidenceArchive } from "../src/EvidenceArchive";
import local from "./fixtures/VerificationReport/poi-trust.json";
import bindings from "./fixtures/VerificationReport/historical.key-policy.json";

const name = "historical-session.chargy";
const data = readFileSync(new URL("./fixtures/POISession/" + name, import.meta.url));
const file = { name, data, type: "application/json" };
const verification: IVerificationReportOptions = {
    createdAt: new Date("2026-11-02T10:00:00Z"),
    meterKeyTrust: {
        association: "historical-attestation", evaluatedAt: Date.parse("2026-11-01T00:16:21Z"),
        verifiers: [createWWCPPOIEvidenceVerifier({ ...local, historical: { requirePublication: true } })]
    }
};
function key(seed: number): CoseKey {
    return CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(seed), { algorithm: CoseAlgorithms.ES384 });
}
const signing = { manifestKey: key(3), reportKey: key(4) };
const trust = { trustedManifestSigner: signing.manifestKey.publicKey(), trustedReportSigner: signing.reportKey.publicKey() };
const unsigned = { allowUnsigned: true };

describe("Verification Evidence Package v1", () => {
    test("reproduces a historical run with explicit local trust and compares an independent run", async () => {
        const bytes = await createVerificationEvidencePackage([file], { signing, verification });
        const opened = decodeVerificationEvidencePackage(bytes, trust);
        expect(opened.manifestSignature).toBe("verified");
        expect(new Ajv().validate(schema, opened.manifest)).toBe(true);
        expect(opened.reportSignature).toBe("verified");
        expect(opened.report.sessions[0]?.dimensions.keyTrust).toBe("verified");
        expect(opened.decisionLog.decisions.some(d => d.ruleId === "OCMF.MeterKey.HistoricalBinding")).toBe(true);
        expect(opened.policyJSON).toContain(local.trustAnchor);
        expect(opened.files[0]?.data).toEqual(new Uint8Array(data));
        expect(opened.manifest.policySha256).toBe(createHash("sha256").update(opened.policyJSON).digest("hex"));
        expect(await reproduceEvidencePackage(bytes, { trust, verification }))
            .toMatchObject({ reproduced: true, differences: [] });
        const approvedPolicySha256 = evidencePolicySha256(verification);
        expect((await reproduceEvidencePackage(bytes, { trust, approvedPolicySha256 })).reproduced).toBe(true);
        await expect(reproduceEvidencePackage(bytes, { trust, approvedPolicySha256: "0".repeat(64) })).rejects.toThrow(/approved/);
        const independent = await reproduceEvidencePackage(bytes, { trust });
        expect(independent.reproduced).toBe(false);
        expect(independent.actualReport.sessions[0]?.dimensions.keyTrust).toBe("not-evaluated");
        expect(independent.differences).toContain("/sessions/0/dimensions/keyTrust");
    });

    test("archives v2 bindings, explicit EV keys and all software roles", async () => {
        const options = { meterKeyTrust: bindings as IMeterKeyTrustPolicy, evPublicKeys: [], validationRules: {} };
        const bytes = await createVerificationEvidencePackage([file], {
            verification: options, signing: { manifestKey: signing.manifestKey },
            softwareEvidence: { cyclonedxSBOM: Buffer.of(1), spdxSBOM: Buffer.of(2) }
        });
        const keys = { trustedManifestSigner: trust.trustedManifestSigner };
        const opened = decodeVerificationEvidencePackage(bytes, keys);
        expect(opened.reportSignature).toBe("unsigned");
        expect(opened.report["@context"]).toMatch(/v2$/);
        expect(opened.softwareEvidence.spdxSBOM).toEqual(Uint8Array.of(2));
        expect((await reproduceEvidencePackage(bytes, { trust: keys, approvedPolicySha256: evidencePolicySha256(options) })).reproduced).toBe(true);
        expect(() => decodeVerificationEvidencePackage(bytes, trust)).toThrow(/Missing/);
    });

    test("rejects unknown verifier functions and refuses regular ZIP import of archived records", async () => {
        const verifier = { ...createWWCPPOIEvidenceVerifier(local) };
        await expect(createVerificationEvidencePackage([file], { verification: { meterKeyTrust: {
            association: "current-snapshot", evaluatedAt: 0, verifiers: [verifier]
        } } })).rejects.toThrow(/serializable/);
        const bytes = await createVerificationEvidencePackage([file]);
        expect((await createVerificationReport([{ name: "archive.zip", data: bytes }])).sessions).toHaveLength(0);
    });

    test("validates the complete inventory even after a ZIP writer recalculates all CRCs", async () => {
        const bytes = await createVerificationEvidencePackage([file], { signing });
        for (const path of ["inputs/0001.bin", "manifest.json", "manifest.mcbor", "policies/verification.json",
                            "reports/verification.json", "reports/decisions.json", "reports/verification.cose", "manifest.cose", "extra.bin"]) {
            const entries = decodeEvidenceArchive(bytes);
            entries.set(path, Buffer.of(0));
            expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(entries), trust)).toThrow();
        }
        const missing = decodeEvidenceArchive(bytes);
        missing.delete("inputs/0001.bin");
        expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(missing), trust)).toThrow(/Missing/);
        expect(() => encodeEvidenceArchive(new Map([["../secret", data]]))).toThrow(/path/);
        expect(() => decodeVerificationEvidencePackage(new Uint8Array(), unsigned)).toThrow(/limits/);
    });

    test("does not accept an unknown signer or downgrade a rejected signature to unsigned", async () => {
        const bytes = await createVerificationEvidencePackage([file], { signing });
        for (const options of [unsigned, { ...trust, trustedManifestSigner: key(5).publicKey(), allowUnsigned: true },
            { ...trust, trustedReportSigner: key(6).publicKey() }, { trustedManifestSigner: trust.trustedManifestSigner }])
            expect(() => decodeVerificationEvidencePackage(bytes, options)).toThrow();
        const plain = await createVerificationEvidencePackage([file]);
        expect(() => decodeVerificationEvidencePackage(plain)).toThrow();
        expect(() => decodeVerificationEvidencePackage(plain, { ...trust, allowUnsigned: true })).toThrow();
    });

    test("preserves order, duplicate basenames, byte views, rejected files and optional build evidence", async () => {
        const view = Buffer.concat([Buffer.of(1), data, Buffer.of(2)]).subarray(1, -1);
        const files = [{ ...file, name: "private/" + name, data: view }, { name, data: Buffer.of(0xff) }];
        const buildManifest = Buffer.from('{"build":1}');
        const pending = createVerificationEvidencePackage(files, { softwareEvidence: { buildManifest } });
        view.fill(0);
        buildManifest.fill(0);
        const bytes = await pending;
        const opened = decodeVerificationEvidencePackage(bytes, unsigned);
        expect(opened.files.map(f => f.name)).toEqual([name, name]);
        expect(opened.files[0]?.data).toEqual(new Uint8Array(data));
        expect(opened.files[1]?.data).toEqual(Uint8Array.of(0xff));
        expect(new TextDecoder().decode(opened.softwareEvidence.buildManifest)).toBe('{"build":1}');
        expect(await reproduceEvidencePackage(bytes, { trust: unsigned })).toMatchObject({ reproduced: true });
        expect(await createVerificationEvidencePackage(opened.files, { softwareEvidence: opened.softwareEvidence })).toEqual(bytes);
    });

    test("checks the decision log against the report even with a fully rewritten unsigned manifest", async () => {
        const bytes = await createVerificationEvidencePackage([file]);
        const entries = decodeEvidenceArchive(bytes);
        const { manifest } = decodeVerificationEvidencePackage(bytes, unsigned);
        const fake = canonicalJSONBytes({ decisions: [] });
        entries.set("reports/decisions.json", fake);
        const rewritten = { ...manifest, artifacts: manifest.artifacts.map(a => a.role !== "decisionLog" ? a :
            { ...a, length: fake.length, sha384: createHash("sha384").update(fake).digest("hex") }) };
        entries.set("manifest.json", canonicalJSONBytes(rewritten));
        entries.set("manifest.mcbor", jsonToMcbor(rewritten as unknown as JsonValue, { readings: () => false }));
        expect(() => decodeVerificationEvidencePackage(encodeEvidenceArchive(entries), unsigned)).toThrow(/decision log/);
    });

    test("retains a complete source ZIP and never adds a timestamp on replay", async () => {
        const original = readFileSync(new URL("./fixtures/chargeIT/chargeIT-Testdata-02.zip", import.meta.url));
        const bytes = await createVerificationEvidencePackage([{ name: "original.zip", data: original }]);
        const opened = decodeVerificationEvidencePackage(bytes, unsigned);
        expect(opened.files[0]?.data).toEqual(new Uint8Array(original));
        expect(opened.report.sessions.length).toBeGreaterThan(0);
        const options: IVerificationReportOptions = { createdAt: new Date() };
        expect((await reproduceEvidencePackage(bytes, { trust: unsigned, verification: options })).reproduced).toBe(true);
    });

    test("rejects changed ZIP data, ambiguous framing and missing input bytes", async () => {
        await expect(createVerificationEvidencePackage([])).rejects.toThrow();
        await expect(createVerificationEvidencePackage([{ name }])).rejects.toThrow();
        const bytes = await createVerificationEvidencePackage([file]);
        const corrupted = Buffer.from(bytes);
        const offset = corrupted.indexOf(data);
        expect(offset).toBeGreaterThan(0);
        corrupted[offset] = 0;
        for (const invalid of [corrupted, bytes.subarray(0, -1), Buffer.concat([bytes, Buffer.of(0)])])
            expect(() => decodeVerificationEvidencePackage(invalid, unsigned)).toThrow();
        for (const badPath of ["inputs/0001..bin", "inputs/0001.", "inputs/.bin"])
            expect(() => encodeEvidenceArchive(new Map([[badPath, new Uint8Array(1)]]))).toThrow(/Invalid VEP entry path/);
    });

    test("ignores explicit undefined properties in verification policy options", async () => {
        const baseKey = {
            algorithm: "ECDSA-secp256r1",
            encodings: ["raw", "hex"],
            value:     "04" + "11".repeat(64),
            keyUsage:  ["signEVMeasurements"]
        };
        const withUndefined = { ...baseKey, id: undefined, subject: undefined } as unknown as NonNullable<IVerificationReportOptions["evPublicKeys"]>[number];
        const cleanPin = evidencePolicySha256({ evPublicKeys: [baseKey] });
        const undefPin = evidencePolicySha256({ evPublicKeys: [withUndefined] });
        expect(undefPin).toBe(cleanPin);
        const bytes = await createVerificationEvidencePackage([file], { verification: { evPublicKeys: [withUndefined] } });
        const replayed = await reproduceEvidencePackage(bytes, { trust: unsigned, approvedPolicySha256: cleanPin });
        expect(replayed.reproduced).toBe(true);
    });
});
