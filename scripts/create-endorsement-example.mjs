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

// Signed verification reports with endorsements, in three scenarios:
//   1. desktop: a signed package with application identity, endorsed by the application and an officer;
//   2. service: an unsigned package of a web application, endorsed by a verification service and
//      stamped in a time round, assessed as long-term report v4;
//   3. refusal: the same service signs a refusal when its findings differ.
// Run `npm run build` first. Writes to artifacts/endorsement-example/.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    appendEvidenceEndorsement, appendEvidenceTimestamp, appendTimeRound, applicationArtifact, createEvidenceEndorsement,
    createEvidenceTimeRequest, createTimeRoundRequest, createVerificationEvidencePackage, decodeVerificationEvidencePackage,
    longTermKeyId, previewEvidenceEndorsement, reproduceEvidencePackage, serializeLongTermReport, serializeVerificationReport,
    signEvidenceTimeRequest, signLongTermReport, signTimeRound, verificationReportDifferences, verifyEvidenceEndorsements,
    verifyLongTermEvidence, verifyLongTermReport
} from "../dist/node/index.js";

// Public, deterministic TEST keys and simulated times. Anyone can sign with these keys.
// Never trust them outside this example.
const key = (n) => CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const installation = key(3), clockA = key(4), clockB = key(5), auditor = key(6), app = key(8), officer = key(9), service = key(10);
const year = (y) => Date.UTC(y, 0, 1);
const fixtures = new URL("../tests/fixtures/", import.meta.url);
const out = new URL("../artifacts/endorsement-example/", import.meta.url);
const name = "historical-session.chargy";
const file = { name, data: readFileSync(new URL("POISession/" + name, fixtures)) };
const meterKeyTrust = JSON.parse(readFileSync(new URL("VerificationReport/historical.key-policy.json", fixtures), "utf8"));
const verification = { meterKeyTrust, createdAt: new Date("2026-11-02T10:00:00Z") };
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const json = (value) => JSON.stringify(value, null, 2) + "\n";
const files = {};
const write = (path, content, description) => { files[path] = description; writeFileSync(new URL(path, out), content); };
function expect(condition, message) {
    if (!condition) throw new Error("Unexpected example result: " + message);
}

const policy = {
    id: "endorsement-example", version: 1,
    algorithms: ["ES384", "SHA-384", "SHA-512", "ECDSA-secp256r1-SHA256"].map(algorithm => ({
        algorithm, validFrom: year(2020), deprecatedFrom: null, forbiddenFrom: null
    })),
    keys: [installation, clockA, clockB].map(longTermKeyId).concat(meterKeyTrust.bindings[0].key.id)
        .map(keyId => ({ keyId, validFrom: year(2020), validUntil: year(2060), revokedFrom: null, checkedThrough: year(2050) }))
};
mkdirSync(out, { recursive: true });

// 1. Desktop application. It signs the package with its installation key and
//    records its own identity. An officer later acknowledges it.
const desktopIdentity = {
    application: { name: "ChargyDesktopApp", version: "2.0.0", commit: "0123456789abcdef0123456789abcdef01234567" },
    artifacts: [applicationArtifact("resources/app.asar", new TextEncoder().encode("example application bundle"))],
    runtime: { kind: "electron" }
};
const desktop = await createVerificationEvidencePackage([file], {
    application: desktopIdentity, verification, signing: { manifestKey: installation } });
const desktopTrust = { trustedManifestSigner: installation.publicKey() };
const desktopReplay = await reproduceEvidencePackage(desktop, { trust: desktopTrust, verification });
expect(desktopReplay.reproduced && desktopReplay.reportMatches, "desktop replay");
let chain = appendEvidenceEndorsement(desktop, createEvidenceEndorsement(desktop,
    { role: "application", statement: "replayed", reproduction: desktopReplay, application: desktopIdentity }, app));
chain = appendEvidenceTimestamp(chain, signEvidenceTimeRequest(createEvidenceTimeRequest(chain), year(2027), clockA));
const officerInput = { role: "officer", statement: "acknowledged",
    authority: "Example calibration office", reference: "File 4711/2027", claimedAt: Date.UTC(2027, 2, 1) };
const officerPreview = previewEvidenceEndorsement(chain, officerInput);
chain = appendEvidenceEndorsement(chain, createEvidenceEndorsement(chain, officerInput, officer));
chain = appendEvidenceTimestamp(chain, signEvidenceTimeRequest(createEvidenceTimeRequest(chain, "SHA-512"), Date.UTC(2027, 2, 2), clockA));
const desktopEndorsements = verifyEvidenceEndorsements(chain, { endorsers: [
    { role: "application", key: app.publicKey() }, { role: "officer", key: officer.publicKey() }] });
expect(desktopEndorsements.endorsements.every(e => e.signature === "verified"), "desktop endorsements");
expect(JSON.stringify(desktopEndorsements.endorsements[1].claim) === JSON.stringify(officerPreview), "officer preview");
const desktopLongTerm = await verifyLongTermEvidence(chain, { trust: desktopTrust, verification, policy,
    evaluatedAt: year(2030), timeAuthorities: [clockA.publicKey()] });
expect(desktopLongTerm.preservation === "preserved" && desktopLongTerm.reproduced, "desktop long-term");
write("desktop.vep", desktop, "Signed package with the identity of the desktop application (manifest v2).");
write("desktop.vepl", chain, "The package with an application endorsement, a timestamp, an officer endorsement and a second timestamp.");
write("desktop-officer-preview.json", json(officerPreview), "What the officer saw before signing, from previewEvidenceEndorsement.");
write("desktop-endorsements.json", json(desktopEndorsements), "verifyEvidenceEndorsements: both signatures verified, with covering timestamps.");
write("desktop-long-term.json", serializeLongTermReport(desktopLongTerm), "verifyLongTermEvidence: long-term report v1 of the signed package.");

// 2. Web application and verification service. The web application holds no key:
//    it packages its check unsigned. The service replays, signs and fetches a time round.
const webIdentity = {
    application: { name: "ChargyWebApp", version: "1.6.0" },
    artifacts: [applicationArtifact("assets/index.js", new TextEncoder().encode("example web bundle"))],
    runtime: { kind: "browser" }, origin: "https://chargy.example.org"
};
const unsigned = { allowUnsigned: true };
const submitted = await createVerificationEvidencePackage([file], { application: webIdentity, verification });
const serviceReplay = await reproduceEvidencePackage(submitted, { trust: unsigned, verification });
expect(serviceReplay.reproduced && serviceReplay.findingsMatch, "service replay");
// The release manifest of the release the service found, published at releaseUri.
const release = { name: "ChargyWebApp", version: "1.6.0", commit: null, artifacts: webIdentity.artifacts };
const releaseReference = new TextEncoder().encode(json(release));
const releaseUri = "https://releases.example.org/chargy-webapp/1.6.0/release.json";
const serviceIdentity = { application: { name: "Example Verification Service", version: "1.0.0" },
    runtime: { kind: "node" }, origin: "https://verify.example.org" };
const serviceInput = { role: "service", statement: "replayed", reproduction: serviceReplay, application: serviceIdentity,
    authority: "Example Open Source Services", applicationCheck: { result: "knownRelease", release,
        reference: { uri: releaseUri, document: releaseReference } } };
// The service stores its own report beside its endorsement.
const endorsed = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted, serviceInput, service),
    serviceReplay.actualReport);
const request = createTimeRoundRequest(endorsed);
const archive = appendTimeRound(endorsed, request,
    [signTimeRound(request, year(2027), 10, clockA), signTimeRound(request, year(2027) + 5, 10, clockB)]);
const serviceEndorsements = verifyEvidenceEndorsements(archive, { endorsers: [{ role: "service", key: service.publicKey() }] });
expect(serviceEndorsements.endorsements[0]?.signature === "verified", "service endorsement");
const serviceLongTerm = await verifyLongTermEvidence(archive, { trust: unsigned, verification, policy,
    evaluatedAt: year(2030), history: { bindings: [] }, timeAuthorities: [clockA.publicKey(), clockB.publicKey()],
    timeQuorum: { required: 2, maxUncertaintyMs: 2000, authorities: [
        { keyId: longTermKeyId(clockA), holder: "Time authority A" }, { keyId: longTermKeyId(clockB), holder: "Time authority B" }] } });
expect(serviceLongTerm.manifest === null && serviceLongTerm.preservation === "preserved", "service long-term v4");
const serviceLongTermSignature = signLongTermReport(serviceLongTerm, auditor);
expect(verifyLongTermReport(serviceLongTermSignature, serviceLongTerm, auditor.publicKey()), "signed long-term report");
write("service-submitted.vep", submitted, "Unsigned package of the web application, as it is uploaded.");
write("service-release-reference.json", releaseReference, "The simulated release manifest the service compared the identity with, published at " + releaseUri + ".");
write("service.vepl", archive, "The package with the service endorsement, the service's report beside it, and a time round of two time authorities.");
write("service-endorsements.json", json(serviceEndorsements), "verifyEvidenceEndorsements: the service signature, covered by time round 0.");
write("service-long-term.json", serializeLongTermReport(serviceLongTerm), "verifyLongTermEvidence: long-term report v4, manifest null.");
write("service-long-term.cose", serviceLongTermSignature, "The long-term report v4, signed by an auditor with signLongTermReport.");

// 3. Refusal. The service replays without the meter-key trust the package was
//    checked with, so its findings differ. It signs that, and returns its report.
const refusedReplay = await reproduceEvidencePackage(submitted, { trust: unsigned, verification: {} });
expect(!refusedReplay.findingsMatch, "refused replay");
const refused = appendEvidenceEndorsement(submitted, createEvidenceEndorsement(submitted,
    { role: "service", statement: "replayed", reproduction: refusedReplay, application: serviceIdentity }, service),
    refusedReplay.actualReport);
const refusal = verifyEvidenceEndorsements(refused, { endorsers: [{ role: "service", key: service.publicKey() }] });
const stored = refusal.endorsements[0]?.report;
expect(stored && refusal.endorsements[0].claim.replay?.actualReportDigest === "SHA-256:" + sha256(serializeVerificationReport(stored)),
    "refusal digest");
// Anyone who opens the chain can recompute where the service's findings differ.
const refusalDifferences = verificationReportDifferences(decodeVerificationEvidencePackage(submitted, unsigned).report, stored);
expect(JSON.stringify(refusalDifferences.differences) === JSON.stringify(refusedReplay.differences), "refusal differences");
write("refusal.vepl", refused, "The package with a signed refusal (findingsMatch false) and the service's report beside it.");
write("refusal-differences.json", json(refusalDifferences), "verificationReportDifferences: where the stored report differs. Recomputable, not signed.");
write("refusal-endorsements.json", json(refusal), "verifyEvidenceEndorsements: the refusal, verified, with the stored report.");

const keys = { installation, clockA, clockB, auditor, app, officer, service };
write("README.md", ["# Endorsement example", "",
    "Created by `node scripts/create-endorsement-example.mjs`. All keys are public TEST keys,",
    "all times are simulated. Never trust these keys outside this example.", "",
    "| File | Content |", "| --- | --- |",
    ...Object.entries(files).map(([path, description]) => "| `" + path + "` | " + description + " |"), "",
    "| Test key | Key ID (SHA-256 of the COSE public key) |", "| --- | --- |",
    ...Object.entries(keys).map(([role, k]) => "| " + role + " | `" + longTermKeyId(k) + "` |"), ""].join("\n"),
    "This file.");

console.log(json({
    desktop: { application: decodeVerificationEvidencePackage(desktop, desktopTrust).application?.application,
        endorsements: desktopEndorsements.endorsements.map(e => e.claim.role + ": " + e.signature), preservation: desktopLongTerm.preservation },
    service: { applicationCheck: serviceEndorsements.endorsements[0].claim.applicationCheck?.result,
        longTermContext: serviceLongTerm["@context"], firstProvenAt: new Date(serviceLongTerm.firstProvenAt).toISOString() },
    refusal: { findingsMatch: refusal.endorsements[0].claim.replay?.findingsMatch, differences: refusedReplay.differences.length }
}));
