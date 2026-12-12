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
    createVerificationEvidencePackage, createEvidenceTimeRequest, signEvidenceTimeRequest,
    appendEvidenceTimestamp, verifyLongTermEvidence, longTermKeyId, signLongTermReport,
    verifyLongTermReport, serializeLongTermReport, evidencePolicySha256
} from "../dist/node/index.js";

// Public demo keys and simulated times only. No live authority or actual retirement dates.
const key = (n) => CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), clock = key(4), auditor = key(5);
const pq = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(6));
const year = y => Date.UTC(y, 0, 1);
const input = new URL("../tests/fixtures/", import.meta.url);
const out = new URL("../artifacts/long-term/", import.meta.url);
const name = "historical-session.chargy";
const file = { name, data: readFileSync(new URL("POISession/" + name, input)) };
const meterKeyTrust = JSON.parse(readFileSync(new URL("VerificationReport/historical.key-policy.json", input), "utf8"));
const verification = { meterKeyTrust, createdAt: new Date("2026-11-02T10:00:00Z") };
const policy = {
    id: "demo-only", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ML-DSA-65", "ECDSA-secp256r1-SHA256"].map(algorithm => {
        const retire = algorithm === "ES384" || algorithm === "ECDSA-secp256r1-SHA256";
        return { algorithm, validFrom: year(2020), deprecatedFrom: retire ? year(2030) : null,
            forbiddenFrom: retire ? year(2035) : null };
    }),
    keys: [producer, clock, auditor, pq].map(longTermKeyId).concat(meterKeyTrust.bindings[0].key.id)
        .map(keyId => ({ keyId, validFrom: year(2020), validUntil: year(2060),
            revokedFrom: null, checkedThrough: year(2045) }))
};
const options = {
    policy, timeAuthorities: [clock.publicKey(), pq.publicKey()], approvedPolicySha256: evidencePolicySha256(verification),
    trust: { trustedManifestSigner: producer.publicKey(), trustedReportSigner: auditor.publicKey() }
};
const vep = await createVerificationEvidencePackage([file], { verification, signing: { manifestKey: producer, reportKey: auditor } });
const initial = appendEvidenceTimestamp(vep, signEvidenceTimeRequest(createEvidenceTimeRequest(vep), year(2027), clock));
const renewed = appendEvidenceTimestamp(initial, signEvidenceTimeRequest(createEvidenceTimeRequest(initial, "SHA-512"), year(2031), pq));
const retirement = await verifyLongTermEvidence(initial, { ...options, evaluatedAt: year(2030) });
const expired = await verifyLongTermEvidence(initial, { ...options, evaluatedAt: year(2045) });
const report = await verifyLongTermEvidence(renewed, { ...options, evaluatedAt: year(2045) });
const signature = signLongTermReport(report, pq);
if (retirement.preservation !== "renewalRequired" || expired.preservation !== "broken" ||
    report.preservation !== "preserved" || !report.reproduced || report.measurements[0]?.historicalStatus !== "supported" ||
    !verifyLongTermReport(signature, report, pq.publicKey()))
    throw new Error("Unexpected long-term verification result");

mkdirSync(out, { recursive: true });
writeFileSync(new URL("historical-session.vepl", out), renewed);
writeFileSync(new URL("long-term.json", out), serializeLongTermReport(report));
writeFileSync(new URL("long-term.cose", out), signature);
console.log({ beforeRenewal: retirement.preservation, withoutRenewal: expired.preservation,
    renewed: report.preservation, measurement: report.measurements[0].historicalStatus, replay: report.reproduced });
