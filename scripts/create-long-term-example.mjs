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

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    createVerificationEvidencePackage, createEvidenceTimeRequest, signEvidenceTimeRequest,
    appendEvidenceTimestamp, verifyLongTermEvidence, longTermKeyId, signLongTermReport,
    verifyLongTermReport, serializeLongTermReport, evidencePolicySha256,
    createTimeRoundRequest, signTimeRound, appendTimeRound, timeTargetsOf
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

// Separately published test fingerprints. Never build an allowlist from the
// untrusted package under review. The pins here belong only to this fixture.
const evName = "full-session-ctr-ev.json";
const evData = readFileSync(new URL("CTR-EV/" + evName, input));
const ev = JSON.parse(evData.toString("utf8"));
const actors = [
    { subject: "urn:ev:fixture:1", keyId: "363b91cc982452b82ebd0195c163c65399e46dcbba27fb04959665808e0e53d5" },
    { subject: "urn:evse:fixture:1", keyId: "50988344c72a75a498ff81519afcd3a414bc9443b372aa7e13efd96ea20188ae" }
];
const evVerification = {
    createdAt: new Date("2026-12-10T00:00:00Z"),
    evPublicKeys: [...ev.electricVehicles[0].publicKeys, ...ev.chargingStations[0].publicKeys].map(k => ({ ...k, id: k["@id"] }))
};
for (const [i, k] of evVerification.evPublicKeys.entries()) {
    if (k.subject !== actors[i]?.subject || createHash("sha256").update(Buffer.from(k.value, "hex")).digest("hex") !== actors[i].keyId)
        throw new Error("Unexpected EV test key");
}
const evPackage = await createVerificationEvidencePackage([{ name: evName, data: evData }], {
    verification: evVerification, signing: { manifestKey: producer }
});
const evArchive = appendEvidenceTimestamp(evPackage, signEvidenceTimeRequest(createEvidenceTimeRequest(evPackage), year(2027), clock));
const history = { bindings: actors.flatMap((actor, i) =>
    ["measurement", "clockComparison", "confirmation", "scheduledReading"].map(profile => ({
        ...actor, profile, role: i === 0 ? "electricVehicle" : profile === "scheduledReading" ? "chargingStation" : "stationCountersignature",
        validFrom: year(2026), validUntil: year(2027)
    }))) };
const assessment = await verifyLongTermEvidence(evArchive, {
    evaluatedAt: year(2029), approvedPolicySha256: evidencePolicySha256(evVerification),
    trust: { trustedManifestSigner: producer.publicKey() }, timeAuthorities: [clock.publicKey()], history,
    policy: { ...policy, keys: [...policy.keys, ...actors.map(({ keyId }) => ({
        keyId, validFrom: year(2026), validUntil: year(2028), revokedFrom: null, checkedThrough: year(2029)
    }))] }
});
const signedHistory = signLongTermReport(assessment, auditor);
if (!assessment.reproduced || !assessment.signatures.some(s => s.role === "stationCountersignature" && s.historicalStatus === "supported") ||
    !verifyLongTermReport(signedHistory, assessment, auditor.publicKey()))
    throw new Error("Unexpected historical signature verification result");
writeFileSync(new URL("ev-history.vepl", out), evArchive);
writeFileSync(new URL("ev-history.json", out), serializeLongTermReport(assessment));
writeFileSync(new URL("ev-history.cose", out), signedHistory);
console.log({ history: assessment.historySha256, signatures: assessment.signatures.length });

// Two independent demo holders, each with a separate renewal key.
const clockB = key(8);
const pqB = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(9));
const initialRound = createTimeRoundRequest(evPackage, timeTargetsOf(assessment));
const timed = appendTimeRound(evPackage, initialRound, [
    signTimeRound(initialRound, year(2027), 12, clock),
    signTimeRound(initialRound, year(2027) + 4, 9, clockB)
]);
const next = createTimeRoundRequest(timed, [], "SHA-512");
const quorumArchive = appendTimeRound(timed, next, [
    signTimeRound(next, year(2031), 3, pq),
    signTimeRound(next, year(2031) + 1, 4, pqB)
]);
const clocks = [clock, clockB, pq, pqB];
const quorum = await verifyLongTermEvidence(quorumArchive, {
    evaluatedAt: year(2045), approvedPolicySha256: evidencePolicySha256(evVerification), history,
    trust: { trustedManifestSigner: producer.publicKey() }, timeAuthorities: clocks.map(k => k.publicKey()),
    timeQuorum: { required: 2, maxUncertaintyMs: 20, authorities: clocks.map((k, i) => ({
        keyId: longTermKeyId(k), holder: i % 2 === 0 ? "Test-A" : "Test-B"
    })) },
    policy: { ...policy, keys: [...assessment.policy.keys, ...[clockB, pqB].map(k => ({
        keyId: longTermKeyId(k), validFrom: year(2020), validUntil: year(2060), revokedFrom: null, checkedThrough: year(2045)
    }))] }
});
const quorumAuditor = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(10));
const signedQuorum = signLongTermReport(quorum, quorumAuditor);
if (quorum.firstProvenAt !== year(2027) + 13 || quorum.preservation !== "preserved" || !quorum.reproduced ||
    !verifyLongTermReport(signedQuorum, quorum, quorumAuditor.publicKey()))
    throw new Error("Unexpected quorum verification result");
writeFileSync(new URL("ev-quorum.vepl", out), quorumArchive);
writeFileSync(new URL("ev-quorum.json", out), serializeLongTermReport(quorum));
writeFileSync(new URL("ev-quorum.cose", out), signedQuorum);
console.log({ firstProvenAt: new Date(quorum.firstProvenAt).toISOString(), timeDecisions: quorum.timeDecisions.length });
