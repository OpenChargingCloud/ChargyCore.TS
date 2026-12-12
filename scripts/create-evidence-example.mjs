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


import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    createVerificationEvidencePackage, createWWCPPOIEvidenceVerifier, decodeVerificationEvidencePackage,
    evidencePolicySha256, reproduceEvidencePackage, serializeVerificationDecisionLog, serializeVerificationReport
} from "../dist/node/index.js";

const fixtures = new URL("../tests/fixtures/", import.meta.url);
const target = new URL("../artifacts/evidence-example/", import.meta.url);
const name = "historical-session.chargy";
const data = readFileSync(new URL("POISession/" + name, fixtures));
const local = JSON.parse(readFileSync(new URL("VerificationReport/poi-trust.json", fixtures), "utf8"));
const verification = {
    createdAt: new Date("2026-11-02T10:00:00Z"),
    meterKeyTrust: {
        association: "historical-attestation", evaluatedAt: Date.parse("2026-11-01T00:16:21Z"),
        verifiers: [createWWCPPOIEvidenceVerifier({ ...local, historical: { requirePublication: true } })]
    }
};

// Public, deterministic TEST keys. Anyone can sign with these. Never trust them outside this example.
function exampleKey(value) {
    return CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(value), { algorithm: CoseAlgorithms.ES384 });
}
const signing = { manifestKey: exampleKey(3), reportKey: exampleKey(4) };
const trust = { trustedManifestSigner: signing.manifestKey.publicKey(), trustedReportSigner: signing.reportKey.publicKey() };
const approvedPolicySha256 = evidencePolicySha256(verification);
const bytes = await createVerificationEvidencePackage([{ name, data, type: "application/json" }], { signing, verification });
const opened = decodeVerificationEvidencePackage(bytes, trust);
const replay = await reproduceEvidencePackage(bytes, { trust, approvedPolicySha256 });
if (!replay.reproduced || opened.report.sessions[0]?.dimensions.keyTrust !== "verified")
    throw new Error("Historical evidence example did not reproduce with verified key provenance");

mkdirSync(target, { recursive: true });
writeFileSync(new URL("historical-session.vep", target), bytes);
writeFileSync(new URL("decisions.json", target), serializeVerificationDecisionLog(opened.decisionLog));
writeFileSync(new URL("verification.json", target), serializeVerificationReport(opened.report));
console.log(JSON.stringify({ manifestSignature: opened.manifestSignature, reportSignature: opened.reportSignature,
    approvedPolicySha256, reproduced: replay.reproduced, decisions: opened.decisionLog.decisions.length }, null, 2));
