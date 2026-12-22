import signedEVRecord from "../fixtures/CTR-EV/signed-reading.json" with { type: "json" };
import dccTrustJson from "../fixtures/DCC/dc-overbilling-60kwh/dcc-trust-policy.json" with { type: "json" };
import schema from "@open-charging-cloud/chargy-core/verification-report.schema.json" with { type: "json" };
import schemaV2 from "@open-charging-cloud/chargy-core/verification-report-v2.schema.json" with { type: "json" };
import schemaV3 from "@open-charging-cloud/chargy-core/verification-report-v3.schema.json" with { type: "json" };
import schemaV4 from "@open-charging-cloud/chargy-core/verification-report-v4.schema.json" with { type: "json" };
import schemaV5 from "@open-charging-cloud/chargy-core/verification-report-v5.schema.json" with { type: "json" };
import schemaV6 from "@open-charging-cloud/chargy-core/verification-report-v6.schema.json" with { type: "json" };
import schemaV7 from "@open-charging-cloud/chargy-core/verification-report-v7.schema.json" with { type: "json" };
import manifestSchema from "@open-charging-cloud/chargy-core/verification-evidence-package.schema.json" with { type: "json" };
import manifestSchemaV2 from "@open-charging-cloud/chargy-core/verification-evidence-package-v2.schema.json" with { type: "json" };
import applicationSchema from "@open-charging-cloud/chargy-core/application-identity.schema.json" with { type: "json" };
import endorsementSchema from "@open-charging-cloud/chargy-core/evidence-endorsement.schema.json" with { type: "json" };
import longTermSchema from "@open-charging-cloud/chargy-core/long-term-verification.schema.json" with { type: "json" };
import historySchema from "@open-charging-cloud/chargy-core/long-term-verification-v2.schema.json" with { type: "json" };
import quorumSchema from "@open-charging-cloud/chargy-core/long-term-verification-v3.schema.json" with { type: "json" };
import unsignedSchema from "@open-charging-cloud/chargy-core/long-term-verification-v4.schema.json" with { type: "json" };
import decisionSchema from "@open-charging-cloud/chargy-core/verification-decision-log.schema.json" with { type: "json" };
import decisionSchemaV2 from "@open-charging-cloud/chargy-core/verification-decision-log-v2.schema.json" with { type: "json" };
import decisionSchemaV3 from "@open-charging-cloud/chargy-core/verification-decision-log-v3.schema.json" with { type: "json" };
import { createVerificationReport, encodeVerificationReportToMcbor, decodeVerificationReportMcbor,
         applicationArtifact, applicationIdentityContext, evidencePackageContextV2, evidenceEndorsementContext,
         createEvidenceEndorsement, verifyEvidenceEndorsements, verificationReportContextV6,
         type IVerificationReport } from "@open-charging-cloud/chargy-core";
import { Chargy, IsAChargeTransparencyRecord, parseMetrologicalEnergyToKWh, SessionVerificationResult,
         getSessionCostEvidence, type ISessionCostEvidence,
         collectSessionDeclaredDCCs, isDigitalCalibrationCertificate, isDigitalCalibrationCertificateMcbor,
         isDigitalCalibrationCertificateXml, verifyDigitalCalibrationCertificate, buildDCCSessionDetailSummary,
         dccFindingCodes, type IDCCSessionDetailSummary, type IDCCTrustPolicy } from "@open-charging-cloud/chargy-core";
import coreI18n from "@open-charging-cloud/chargy-core/i18n.json" with { type: "json" };
import type { IChargeTransparencyRecord, ISessionVerificationDimensions } from "@open-charging-cloud/chargy-core";

const result = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([]);
if (IsAChargeTransparencyRecord(result)) {
    const record: IChargeTransparencyRecord = result;
    throw new Error("Unexpected record " + record["@id"]);
}
if (!("status" in result) || result.status !== SessionVerificationResult.NoChargeTransparencyRecordsFound)
    throw new Error("Unexpected empty-input result");

const data = new TextEncoder().encode(JSON.stringify(signedEVRecord));
const report: IVerificationReport = await createVerificationReport([{ name: "ev.json", data }]);
if (longTermSchema.type !== "object" || !schemaV4.anyOf.length || schemaV5.anyOf.length !== 6 || schemaV6.anyOf.length !== 6 || schemaV7.anyOf.length !== 6 ||
    manifestSchema.type !== "object" || decisionSchema.type !== "object" || decisionSchemaV2.type !== "object" || decisionSchemaV3.type !== "object" ||
    schema.type !== "object" || schemaV2.type !== "object" || schemaV3.type !== "object" ||
    !verificationReportContextV6.endsWith("/v6") || typeof collectSessionDeclaredDCCs !== "function" ||
    decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report)).sessions[0]?.dimensions.ev !== "warning")
    throw new Error("Missing packaged verification report schema or EV result");
const evRecord = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name: "ev.json", data }]);
if (!IsAChargeTransparencyRecord(evRecord) || evRecord.chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status !== "allValid")
    throw new Error("Expected a verified EV reading from the packed package");
const dimensions: ISessionVerificationDimensions | undefined = evRecord.chargingSessions?.[0]?.verificationResult?.dimensions;
const costs: readonly ISessionCostEvidence[] = getSessionCostEvidence({ "@id": "test", totalCosts: { total: 1, currency: "EUR" } });
if (costs[0]?.source !== "session" || costs[0].verification !== "not-evaluated")
    throw new Error("Unexpected cost verification claim");
if (dimensions?.ev !== "warning" || dimensions.keyTrust !== "not-evaluated")
    throw new Error("Expected independent session dimensions from the packed package");
if (!parseMetrologicalEnergyToKWh("1000 Wh")?.equals(1))
    throw new Error("Expected 1 kWh");

if (historySchema.properties.signatures.type !== "array" || quorumSchema.properties.timeRounds.type !== "array" ||
    unsignedSchema.properties.manifest.type !== "null")
    throw new Error("Missing signature histories or time rounds");
if (manifestSchemaV2.properties["@context"].const !== evidencePackageContextV2 ||
    applicationSchema.properties["@context"].const !== applicationIdentityContext ||
    applicationArtifact("bundle.js", data).bytes !== data.length)
    throw new Error("Missing packaged application identity schema or API");
if (endorsementSchema.properties["@context"].const !== evidenceEndorsementContext ||
    typeof createEvidenceEndorsement !== "function" || typeof verifyEvidenceEndorsements !== "function")
    throw new Error("Missing packaged evidence endorsement schema or API");

const probeDccXml = '<dcc:digitalCalibrationCertificate xmlns:dcc="https://ptb.de/dcc" schemaVersion="3.4.0-rc.4"/>';
if (!isDigitalCalibrationCertificateXml(probeDccXml) || !isDigitalCalibrationCertificate(probeDccXml) ||
    isDigitalCalibrationCertificateMcbor(new Uint8Array([0xd2, 0x84])))
    throw new Error("Expected PTB DCC XML and mCBOR-DCC detection from packed package");
const checkedDcc = await verifyDigitalCalibrationCertificate(probeDccXml, dccTrustJson as unknown as IDCCTrustPolicy);
if (checkedDcc.status !== "schema-invalid" || checkedDcc.trusted || checkedDcc.schema !== "invalid" || checkedDcc.contentBasis !== "unauthenticated")
    throw new Error("Expected offline PTB DCC v3.4.0 XSD rejection on incomplete XML from packed package");
const packedDccSummary: IDCCSessionDetailSummary = buildDCCSessionDetailSummary({
    status: "invalid",
    declaredMeters: [],
    stationMeters: { "METER-1": checkedDcc },
    evMeters: {},
    findings: checkedDcc.findings
});
if (packedDccSummary.totalMetersCount !== 1 || packedDccSummary.verifiedMetersCount !== 0 ||
    dccFindingCodes.length < 22 || !Object.hasOwn(coreI18n, "DCC_SCHEMA_INVALID"))
    throw new Error("Expected DOM-free DCC summary and i18n finding catalog from packed package");
