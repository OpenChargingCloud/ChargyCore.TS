import { describe, expect, test } from "vitest";
import i18n from "@open-charging-cloud/chargy-core/i18n.json";
import { CoseAlgorithms, CoseCurves, CoseKey, compositePublicKeyFor, compositeSign } from "@vanaheimr/cose";
import {
  createTimeRoundRequest, timeRoundBytes, verifyRFC3161Token, signTimeRound, appendTimeRound,
  createVerificationReport,
  appendEvidenceTimestamp,
  createEvidenceTimeRequest,
  signEvidenceTimeRequest,
  verifyLongTermEvidence,
  longTermKeyId,
  createVerificationEvidencePackage,
  decodeVerificationEvidencePackage,
  reproduceEvidencePackage,
  verifyVerificationDecisionLog,
  serializeVerificationDecisionLog,
  getSessionSourceFile,
  getSessionCostEvidence,
  createWWCPPOIEvidenceVerifier,
  signVerificationReportCose,
  verifyVerificationReportCose,
  Chargy,
  Alfen,
  OCMF,
  SAFEXML,
  SessionVerificationResult,
  VerificationResult,
  generateSignatureKeyPair,
  signJSONMessage,
  verifyJSONMessageSignatures,
  collectDocumentPublicKeys,
  verificationReportContextV6
} from "@open-charging-cloud/chargy-core";

import vepUrl from "../fixtures/time/alfen.vep?url&inline";
import tsaUrl from "../fixtures/time/tsa.der?url&inline";
import tokenUrl from "../fixtures/time/response.tsr?url&inline";
import signedXML from "../fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml?raw";
import edlXML from "../fixtures/format-audit/edl.xml?raw";
import ocmfText from "../fixtures/OCMF/OCMF-Testdata-01.ocmf?raw";
import ocmfPublicKey from "../fixtures/OCMF/OCMF-Testdata-01_publicKey.txt?raw";
import qrPngUrl from "../fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.png?url";
import qrSvgUrl from "../fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.svg?url";
import pdfA3Url from "../fixtures/SAFE/SAFE-Testdata-02_withXMLNamespace.pdf?url";
import signedEVRecord from "../fixtures/CTR-EV/signed-reading.json?raw";
import fullSession from "../fixtures/CTR-EV/full-session-ctr-ev.json?raw";
import legacyChargeIT from "../fixtures/chargeIT/chargeIT-Testdata-02.chargy?raw";
import historical from "../fixtures/POISession/historical-session.chargy?raw";
import compositeSession from "../fixtures/POISession/composite/MLDSA65-ECDSA-P384-SHA512.chargy?raw";
import compositeTrust from "../fixtures/POISession/composite/policy.json";
import meterKeyTrust from "../fixtures/VerificationReport/historical.key-policy.json";
import localTrust from "../fixtures/VerificationReport/poi-trust.json";
import dccOverbillingSession from "../fixtures/DCC/dc-overbilling-60kwh/session.json?raw";
import dccStationXml from "../fixtures/DCC/dc-overbilling-60kwh/station-meter-dcc.xml?raw";
import dccEvXml from "../fixtures/DCC/dc-overbilling-60kwh/ev-inlet-meter-dcc.xml?raw";
import dccOverbillingTrust from "../fixtures/DCC/dc-overbilling-60kwh/dcc-trust-policy.json";

describe("browser package entry", () => {
  test("verifies the EDL XML profile and rejects tampered signatures in Chromium", async () => {
    for (const [xml, status] of [[edlXML, SessionVerificationResult.ValidSignature],
        [edlXML.replace("GKC2", "AKC2"), SessionVerificationResult.InvalidSignature]]) {
      const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([
        { name: "meter.xml", data: new TextEncoder().encode(xml) }
      ]);
      expect(ctr.chargingSessions[0].verificationResult.status).toBe(status);
    }
  });


  test("preserves source-local EV pipelines and exact legacy energy in a combined browser import", async () => {
    const record = JSON.parse(signedEVRecord);
    const key = record.electricVehicles[0].publicKeys[0];
    delete key["@id"];
    record.keyIdGeneration = ["raw", "SHA-256", "base64"];
    const digest = await crypto.subtle.digest("SHA-256", Uint8Array.from(key.value.match(/../g), h => parseInt(h, 16)));
    record.chargingSessions[0].evMeasurements[0].values[0].signatures[0].keyId = btoa(String.fromCharCode(...new Uint8Array(digest)));
    const files = [JSON.stringify(record), signedEVRecord, legacyChargeIT].map((text, i) => ({
      name: i + ".json", data: new TextEncoder().encode(text)
    }));
    const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat(files);
    for (const session of ctr.chargingSessions.slice(0, 2))
      expect(session.evVerificationResult.evMeasurementResults[0].valueResults[0].signatureVerification.status).toBe("allValid");
    const restored = ctr.chargingSessions.map(getSessionSourceFile);
    expect(restored.map(f => f.data)).toEqual(files.map(f => f.data));
    const report = await createVerificationReport(restored);
    expect(report.sessions[2].measurements[0].energyDelta).toBe("2334240 J");
  });

  test("verifies the embedded POI proof against local trust in Chromium", async () => {
    const report = await createVerificationReport([
      { name: "historical-session.chargy", data: new TextEncoder().encode(historical) }
    ], { meterKeyTrust: {
      association: "historical-attestation", evaluatedAt: 1793492181000,
      verifiers: [createWWCPPOIEvidenceVerifier(localTrust)]
    } });
    expect(report.sessions[0].dimensions).toMatchObject({ keyTrust: "verified", proofChecks: [{ status: "verified" }] });
  });

  test("reproduces a v4 energy budget without unsigned station or loss terms in Chromium", async () => {
    const verification = { validationRules: { chargingSession: { energyBalance: {
      tolerance: "120 Wh", coverageFactor: "2", alignmentUncertainty: "1 Wh", unlistedCorrelations: "independent"
    } } } };
    const bytes = await createVerificationEvidencePackage([
      { name: "full.json", data: new TextEncoder().encode(fullSession) }
    ], { verification });
    const trust = { allowUnsigned: true };
    const { report } = decodeVerificationEvidencePackage(bytes, trust);
    expect(report.sessions[0].energyBalances.charge.budget).toMatchObject({
      terms: [], decision: "notEvaluated", reason: "BALANCE_UNAVAILABLE", residual: null, varianceJoulesSquared: null
    });
    expect((await reproduceEvidencePackage(bytes, { trust, verification })).reproduced).toBe(true);
  });

  test("reconstructs EMH signature history in Chromium without assuming an archive time", async () => {
    const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(8), { algorithm: CoseAlgorithms.ES384 });
    const vep = await createVerificationEvidencePackage([
      { name: "edl.xml", data: new TextEncoder().encode(edlXML) }
    ], { signing: { manifestKey: key } });
    const result = await verifyLongTermEvidence(vep, {
      evaluatedAt: Date.UTC(2030, 0), trust: { trustedManifestSigner: key.publicKey() }, timeAuthorities: [],
      policy: { id: "browser", version: 1, algorithms: [], keys: [] }, history: { bindings: [] }
    });
    expect(result.signatures[0]).toMatchObject({ profile: "EMHCrypt01", role: "meter",
      historicalStatus: "unproven", reason: "missing-proof", atProof: null });
    expect(result.signatures[0].payloadSha256).toMatch(/^[a-f0-9]{64}$/u);
  });

  test("verifies the OpenSSL time response and a two-holder quorum in Chromium", async () => {
    const [vep, cert, token] = await Promise.all([vepUrl, tsaUrl, tokenUrl].map(async url =>
      new Uint8Array(await (await fetch(url)).arrayBuffer())));
    expect([vep[0], cert[0], token[0]]).toEqual([0x50, 0x30, 0x30]);
    const req = createTimeRoundRequest(vep);
    const stamp = await verifyRFC3161Token(token, timeRoundBytes(req), cert, "1.2.3.4.1");
    expect(stamp.uncertaintyMs).toBe(501);
    const [producer, a, b] = [3, 4, 5].map(n => CoseKey.fromPrivateScalar(CoseCurves.P384,
      new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 }));
    const archive = appendTimeRound(vep, req, [a, b].map(k => signTimeRound(req, stamp.issuedAt, 2, k)));
    const now = Date.UTC(2030, 0);
    const report = await verifyLongTermEvidence(archive, {
      trust: { trustedManifestSigner: producer.publicKey() }, history: { bindings: [] }, evaluatedAt: now,
      timeAuthorities: [a.publicKey(), b.publicKey()],
      timeQuorum: { required: 2, maxUncertaintyMs: 5, authorities: [a, b].map((k, i) => ({ holder: "T" + i, keyId: longTermKeyId(k) })) },
      policy: { id: "browser", version: 1, algorithms: ["ES384", "SHA-384"].map(algorithm => ({
        algorithm, validFrom: 0, deprecatedFrom: null, forbiddenFrom: null
      })), keys: [producer, a, b].map(k => ({ keyId: longTermKeyId(k), validFrom: 0, validUntil: now + 1,
        revokedFrom: null, checkedThrough: now })) }
    });
    expect(report.firstProvenAt).toBe(stamp.issuedAt + 2);
    expect(report.timeRounds[0].holders).toEqual(["T0", "T1"]);
  });

  test("checks independent archive time and ML-DSA renewal in Chromium", async () => {
    const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(8), { algorithm: CoseAlgorithms.ES384 });
    const clock = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(6));
    const vep = await createVerificationEvidencePackage([
      { name: "session.chargy", data: new TextEncoder().encode(historical) }
    ], { signing: { manifestKey: key } });
    const token = signEvidenceTimeRequest(createEvidenceTimeRequest(vep, "SHA-512"), Date.UTC(2027, 0), clock);
    const result = await verifyLongTermEvidence(appendEvidenceTimestamp(vep, token), {
      evaluatedAt: Date.UTC(2030, 0), trust: { trustedManifestSigner: key.publicKey() }, timeAuthorities: [clock.publicKey()],
      policy: {
        id: "browser", version: 1,
        algorithms: ["ES384", "SHA-512", "ML-DSA-65"].map(algorithm => ({
          algorithm, validFrom: 0, deprecatedFrom: null, forbiddenFrom: null
        })),
        keys: [key, clock].map(k => ({ keyId: longTermKeyId(k), validFrom: 0, validUntil: Date.UTC(2050, 0),
          revokedFrom: null, checkedThrough: Date.UTC(2030, 0) }))
      }
    });
    expect(result).toMatchObject({ firstProvenAt: Date.UTC(2027, 0), preservation: "preserved", reproduced: true });
  });

  test("opens and replays a signed VEP and its decision log offline", async () => {
    const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(8), { algorithm: CoseAlgorithms.ES384 });
    const verification = { meterKeyTrust: {
      association: "historical-attestation", evaluatedAt: 1793492181000,
      verifiers: [createWWCPPOIEvidenceVerifier(localTrust)]
    } };
    const bytes = await createVerificationEvidencePackage([
      { name: "session.chargy", data: new TextEncoder().encode(historical) }
    ], { verification, signing: { manifestKey: key } });
    const trust = { trustedManifestSigner: key.publicKey() };
    const { report, decisionLog } = decodeVerificationEvidencePackage(bytes, trust);
    expect(verifyVerificationDecisionLog(serializeVerificationDecisionLog(decisionLog), report)).toBe(true);
    expect((await reproduceEvidencePackage(bytes, { trust, verification })).reproduced).toBe(true);
  });

  test("checks witnessed composite OCMF evidence with the installed WWCP provider", async () => {
    const report = await createVerificationReport([
      { name: "composite.chargy", data: new TextEncoder().encode(compositeSession) }
    ], { meterKeyTrust: {
      association: "historical-attestation", evaluatedAt: 1793492181000,
      verifiers: [createWWCPPOIEvidenceVerifier({ ...compositeTrust, keyAlgorithm: "MLDSA65-ECDSA-P384-SHA512" })]
    } });
    expect(report.sessions[0].dimensions).toMatchObject({
      signature: "valid", keyTrust: "verified", proofChecks: [{ status: "verified" }]
    });
  });

  test("verifies composite OCMF in Chromium", async () => {
    const SA = "MLDSA44-Ed25519-SHA512";
    const seed = new Uint8Array(64).fill(17);
    const payload = JSON.parse(historical).ocmfBegin.split("|")[1];
    const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    const SD = hex(compositeSign(SA, new TextEncoder().encode(payload), seed));
    const doc = "OCMF|" + payload + "|" + JSON.stringify({ SA, SE: "hex", SD });
    const ctr = await new OCMF(new Chargy(i18n, ["en"])).TryToParseOCMFDocument(doc, hex(compositePublicKeyFor(SA, seed)), "hex");
    expect(ctr.chargingSessions[0].measurements[0].values[0].result.status).toBe(VerificationResult.ValidSignature);
  });

  test("rechecks historical meter-key assignments through the packaged verification API", async () => {
    const report = await createVerificationReport([
      { name: "historical-session.chargy", data: new TextEncoder().encode(historical) }
    ], { meterKeyTrust });
    const dimensions = report.sessions[0].dimensions;
    expect(dimensions.keyTrust).toBe("verified");
    expect(dimensions.keyEvidence.documents.map(doc => doc.signaturesValid)).toEqual([true, true]);
  });

  test("signs a report in Chromium and verifies it with an explicitly supplied public key", async () => {
    const report = await createVerificationReport([
      { name: "session.xml", data: new TextEncoder().encode(signedXML) }
    ]);
    const key = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(5), { algorithm: CoseAlgorithms.ES384 });
    const bytes = signVerificationReportCose(report, key);
    const checked = verifyVerificationReportCose(bytes, key.publicKey());
    expect(checked).toEqual({ verified: true, algorithm: "ES384", report });
    expect(checked.report.sessions[0].dimensions.signature).toBe("valid");
  });

  test("imports a signed CTR-EV reading in Chromium", async () => {
    const record = await new Chargy(i18n, ["en"]).DetectAndConvertContentFormat([{
      name: "ev.json", data: new TextEncoder().encode(signedEVRecord)
    }]);
    const result = record.chargingSessions?.[0]?.evVerificationResult;
    expect(result?.status).toBe("warning");
    expect(result.evMeasurementResults[0].valueResults[0].signatureVerification.status).toBe("allValid");
  });

  test("imports the browser build in Chromium", () => {
    expect(typeof window).toBe("object");
    expect(typeof window.DOMParser).toBe("function");
    expect(typeof Chargy).toBe("function");
    expect(typeof Alfen).toBe("function");
    expect(typeof OCMF).toBe("function");
    expect(typeof SAFEXML).toBe("function");
  });

  test("creates a Chargy instance with browser-resolved dependencies", () => {
    const chargy = new Chargy(
      i18n,
      [ "en" ]
    );

    expect(chargy).toBeInstanceOf(Chargy);
    expect(chargy.GetLocalizedMessage("No charge transparency records found!")).toBeTruthy();
  });

  test("verifies both signed Alfen readings from a SAFE XML container", async () => {
    const chargy = new Chargy(i18n, ["en"]);
    const record = await chargy.DetectAndConvertContentFormat([{
      name: "session.xml",
      data: new TextEncoder().encode(signedXML)
    }]);

    expect(record.chargingSessions, JSON.stringify(record.message ?? record.errors)).toHaveLength(1);
    const [session] = record.chargingSessions;
    expect(session["@id"]).toBe("19");
    expect(getSessionCostEvidence(session)).toEqual([]);
    expect(session.verificationResult.status).toBe(SessionVerificationResult.ValidSignature);
    expect(session.verificationResult.dimensions).toMatchObject({
      signatureScope: "readings", signature: "valid", keyTrust: "not-evaluated",
      readings: { valid: 2, invalid: 0, notEvaluated: 0 }
    });
    expect(session.measurements[0].values.map(reading => reading.result.status)).toEqual([
      VerificationResult.ValidSignature, VerificationResult.ValidSignature
    ]);
  });

  test("verifies an OCMF record paired with a separate public key file in Chromium", async () => {
    const chargy = new Chargy(i18n, ["en"]);
    const record = await chargy.DetectAndConvertContentFormat([
      { name: "OCMF-Testdata-01.ocmf",          data: new TextEncoder().encode(ocmfText) },
      { name: "OCMF-Testdata-01_publicKey.txt", data: new TextEncoder().encode(ocmfPublicKey) }
    ]);

    expect(record.chargingSessions, JSON.stringify(record.message ?? record.errors)).toHaveLength(1);
    const [session] = record.chargingSessions;
    expect(session.measurements[0].values[0].result.status).toBe(VerificationResult.ValidSignature);
    expect(session.verificationResult.dimensions).toMatchObject({
      signature: "valid", signatureScope: "readings", completeness: "incomplete",
      timestampOrder: "not-evaluated", totalEnergyPlausibility: "not-evaluated"
    });
  });

  test("decodes and verifies a QR-code PNG using the browser QR adapter in Chromium", async () => {
    const response = await fetch(qrPngUrl);
    const pngBytes = new Uint8Array(await response.arrayBuffer());
    const chargy   = new Chargy(i18n, ["en"]);
    const record   = await chargy.DetectAndConvertContentFormat([{
      name: "alfen-qr.png",
      type: "image/png",
      data: pngBytes
    }]);

    expect(record.chargingSessions, JSON.stringify(record.message ?? record.errors)).toHaveLength(1);
    expect(record.chargingSessions[0].verificationResult.status).toBe(SessionVerificationResult.ValidSignature);
  });

  // The SVG has nothing but a viewBox of 101 x 101 units - one unit per module.
  // Drawn at that size, jsQR cannot read it; it must be rasterised larger, as
  // the Node adapter does.
  test("decodes and verifies a viewBox-only QR-code SVG using the browser QR adapter in Chromium", async () => {
    const response = await fetch(qrSvgUrl);
    const svgBytes = new Uint8Array(await response.arrayBuffer());

    for (const type of [ "image/svg+xml", undefined ]) {
      const chargy = new Chargy(i18n, ["en"]);
      const record = await chargy.DetectAndConvertContentFormat([{
        name: "alfen-qr.svg",
        type,
        data: svgBytes
      }]);

      expect(record?.chargingSessions, `type ${String(type)}: ${JSON.stringify(record?.message ?? record?.errors)}`).toHaveLength(1);
      expect(record.chargingSessions[0].verificationResult.status).toBe(SessionVerificationResult.ValidSignature);
    }
  });

  test("extracts and verifies a SAFE XML attachment from a PDF/A-3 invoice in Chromium", async () => {
    const response = await fetch(pdfA3Url);
    const pdfBytes = new Uint8Array(await response.arrayBuffer());
    const chargy   = new Chargy(i18n, ["en"]);
    const record   = await chargy.DetectAndConvertContentFormat([{
      name: "SAFE-Testdata-02_withXMLNamespace.pdf",
      type: "application/pdf",
      data: pdfBytes
    }]);

    expect(record.chargingSessions, JSON.stringify(record.message ?? record.errors)).toHaveLength(1);
    expect(record.chargingSessions[0].verificationResult.status).toBe(SessionVerificationResult.ValidSignature);
  });

  test("signs and verifies ML-DSA-65 and Ed25519 JSON messages in Chromium", async () => {
    for (const algorithm of ["Ed25519", "ML-DSA-65"]) {
      const keyPair = generateSignatureKeyPair(algorithm);
      const doc     = { sessionId: "DE*TEST*BROWSER", energyKWh: 42.5 };
      expect(await signJSONMessage(doc, [keyPair], { algorithm })).toBe(true);
      expect(await verifyJSONMessageSignatures(doc)).toBe(true);
    }
  });

  test("verifies RFC 10073 hybrid & P-256 PTB DCC v3.4.0 certificates and proves 60 kWh DC overbilling in Chromium", async () => {
    const evKeys = collectDocumentPublicKeys(JSON.parse(dccOverbillingSession));
    const chargy = new Chargy(
      i18n,
      ["en"],
      { chargingSession: { energyBalance: { tolerance: "1.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent" } } },
      false,
      undefined,
      evKeys,
      dccOverbillingTrust
    );
    const record = await chargy.DetectAndConvertContentFormat([
      { name: "session.json", data: new TextEncoder().encode(dccOverbillingSession) },
      { name: "station-meter-dcc.xml", data: new TextEncoder().encode(dccStationXml) },
      { name: "ev-inlet-meter-dcc.xml", data: new TextEncoder().encode(dccEvXml) }
    ]);
    const session = record.chargingSessions?.[0];
    expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
    expect(session?.evVerificationResult?.dccVerification?.stationMeters["DE-PTB-DC-2026-8801"]?.isHybridProtected).toBe(true);
    expect(session?.evVerificationResult?.reconciliationResult?.charge?.dccBalance?.budget.decision).toBe("nonConforming");
    expect(chargy.GetMultilanguageText("DCC_BALANCE_NON_CONFORMING")["en"]).toMatch(/tolerance/i);

    const v6Report = await createVerificationReport([
      { name: "session.json", data: new TextEncoder().encode(dccOverbillingSession) },
      { name: "station-meter-dcc.xml", data: new TextEncoder().encode(dccStationXml) },
      { name: "ev-inlet-meter-dcc.xml", data: new TextEncoder().encode(dccEvXml) }
    ], {
      validationRules: { chargingSession: { energyBalance: { tolerance: "1.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent" } } },
      evPublicKeys: evKeys,
      dccTrust: dccOverbillingTrust
    });
    expect(v6Report["@context"]).toBe(verificationReportContextV6);
    expect(v6Report.sessions[0]?.dccVerification?.balances.charge?.budget.decision).toBe("nonConforming");
    expect(v6Report.sessions[0]?.dccVerification?.meters[0]).toMatchObject({
      binding: "match",
      schema: "valid",
      signature: "intact",
      signer: "trusted",
      contentBasis: "authenticated"
    });

    // Without dccTrust (C1/C3/C6), Core still evaluates declared DCCs and populates unauthenticated metadata in Chromium
    const noTrustRecord = await new Chargy(i18n, ["en"], undefined, false, undefined, evKeys).DetectAndConvertContentFormat([
      { name: "session.json", data: new TextEncoder().encode(dccOverbillingSession) },
      { name: "station-meter-dcc.xml", data: new TextEncoder().encode(dccStationXml) },
      { name: "ev-inlet-meter-dcc.xml", data: new TextEncoder().encode(dccEvXml) }
    ]);
    const noTrustDcc = noTrustRecord.chargingSessions?.[0]?.evVerificationResult?.dccVerification;
    expect(noTrustDcc?.status).toBe("not-evaluated");
    expect(noTrustDcc?.declaredMeters).toHaveLength(2);
    expect(noTrustDcc?.stationMeters["DE-PTB-DC-2026-8801"]).toMatchObject({
      signer: "noTrustAnchors",
      signature: "intact",
      contentBasis: "unauthenticated",
      trusted: false,
      certificateId: "DE-DAKKS-DC-2026-8801"
    });
  });

});
