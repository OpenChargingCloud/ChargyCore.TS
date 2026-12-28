import { componentInventory } from "./scripts/component-inventory.mjs";
import { defineConfig } from "vitest/config";

const config: ReturnType<typeof defineConfig> = defineConfig({
  define: { __CHARGY_COMPONENTS__: JSON.stringify(componentInventory()) },
  resolve: {
    alias: {
      "@open-charging-cloud/chargy-core": new URL("./src/index.ts", import.meta.url).pathname,
      "#pdfjs-runtime": new URL("./src/pdfjs/node.ts", import.meta.url).pathname,
      "#qrcode-runtime": new URL("./src/qrcode/node.ts", import.meta.url).pathname
    }
  },
  test: {
    name: "node",
    environment: "node",
    globals: false,
    // Deliberately not Europe/Berlin: the fixtures are signed with German local
    // time, so running the suite anywhere else is what exposes code that reads
    // the offset from the host instead of from the record.
    env: {
      TZ: "UTC"
    },
    // The QR code and PDF/A-3 cases lazily import pdfjs and the native canvas
    // binding inside the test body, and that first import is charged to the
    // test. It costs about 0.2s here and on Linux CI, but the Windows runner
    // needs well over the 5s default: one run spent 10.9s on imports alone
    // against 2s for the whole suite on Linux. Raised far enough to absorb
    // that, while still failing a test that genuinely hangs.
    testTimeout: 30_000,
    include: [
      "tests/**/*.test.ts",
      "tests/**/*.tests.ts"
    ],
    exclude: [
      "tests/browser/**",
      "tests/build/**"
    ],
    coverage: {
      reporter: ["text", "html", "json-summary"],
      include: ["src/**/*.ts"],
      exclude: [
        "src/declarations.d.ts",
        "src/index.ts"
      ],
      // Minimum branch-coverage gates for the central cryptographic, ASN.1,
      // trust-boundary, and CTR-EV verification modules (PTB / EU MID & EU CRA regression guard).
      thresholds: {
        "src/SignatureCrypto.ts":              { branches: 95 },
        "src/ArchiveExtraction.ts":            { branches: 80 },
        "src/FormatDetection.ts":              { branches: 85 },
        "src/ImportKeys.ts":                   { branches: 85 },
        "src/ImportMedia.ts":                  { branches: 70 },
        "src/ImportScopes.ts":                 { branches: 75 },
        "src/LiveLinkImport.ts":               { branches: 70 },
        "src/RecordIndex.ts":                  { branches: 80 },
        "src/CTRMerge.ts":                     { branches: 90 },
        "src/RecordVerification.ts":           { branches: 80 },
        "src/SessionVerification.ts":          { branches: 90 },
        "src/VerificationProvenance.ts":        { branches: 85 },
        "src/VerificationReport.ts":           { branches: 85 },
        "src/EvidenceArchive.ts":              { branches: 80 },
        "src/TimeRounds.ts":                   { branches: 85 },
        "src/TimeQuorum.ts":                   { branches: 85 },
        "src/RFC3161.ts":                      { branches: 80 },
        "src/EvidenceTimestamps.ts":           { branches: 88 },
        "src/LongTermPolicy.ts":               { branches: 90 },
        "src/SignatureHistory.ts":             { branches: 85 },
        "src/ReplayFacts.ts":                  { branches: 85 },
        "src/LongTermVerification.ts":         { branches: 88 },
        "src/VerificationEvidencePackage.ts":  { branches: 85 },
        "src/VerificationDecisionLog.ts":      { branches: 72 },
        "src/VerificationReportCose.ts":       { branches: 85 },
        "src/VerificationReportSchema.ts":     { branches: 90 },
        "src/ASN1.ts":                         { branches: 95 },
        "src/interfaces/secp224k1.ts":         { branches: 90 },
        "src/ACrypt.ts":                       { branches: 85 },
        "src/PTBContainer.ts":                 { branches: 85 },
        "src/DocumentSignatures.ts":           { branches: 85 },
        "src/CTRSource.ts":                    { branches: 75 },
        "src/OCMF.ts":                         { branches: 85 },
        "src/OCMFAlgorithms.ts":               { branches: 90 },
        "src/OCMFDocuments.ts":                { branches: 85 },
        "src/OCMFRecords.ts":                  { branches: 85 },
        "src/OCMFSessionVerification.ts":      { branches: 82 },
        "src/OCMFSignatureValidation.ts":      { branches: 85 },
        "src/chargeIT.ts":                     { branches: 90 },
        "src/MeterKeyVerification.ts":         { branches: 85 },
        "src/MeterKeyTrust.ts":                { branches: 85 },
        "src/OCMFKeyProfiles.ts":              { branches: 85 },
        "src/PublicKeyEvidence.ts":            { branches: 85 },
        "src/EmbeddedEvidence.ts":             { branches: 70 },
        "src/WWCPPOIEvidence.ts":              { branches: 75 },
        "src/LiveLinkPublicKeys.ts":           { branches: 83 },
        "src/interfaces/CryptoUtils.ts":       { branches: 83 },
        "src/PCDF.ts":                         { branches: 83 },
        "src/SAFE_XML.ts":                     { branches: 82 },
        "src/GDFCrypt01.ts":                   { branches: 80 },
        "src/OCPI.ts":                         { branches: 90 },
        "src/XMLContainer.ts":                 { branches: 92 },
        "src/LiveSessionContinuity.ts":        { branches: 82 },
        // CTR-EV verification, energy arithmetic, and mCBOR/COSE gates
        "src/EVSignaturePolicy.ts":            { branches: 85 },
        "src/ScheduledReadingVerification.ts": { branches: 85 },
        "src/EnergyQuantities.ts":             { branches: 83 },
        "src/MeasurementUncertainty.ts":       { branches: 90 },
        "src/DCCVerification.ts":              { branches: 80 },
        "src/DCCCalibration.ts":               { branches: 77 },
        "src/DCCDocuments.ts":                 { branches: 83 },
        "src/DCCSessionVerification.ts":       { branches: 80 },
        "src/DCCSummary.ts":                   { branches: 85 },
        "src/EVConfirmationVerification.ts":   { branches: 82 },
        "src/EVMeasurementVerification.ts":    { branches: 80 },
        "src/EVReconciliation.ts":             { branches: 75 },
        "src/EVMetrologicalCBOR.ts":           { branches: 74 },
        "src/EVDualCTRMerge.ts":               { branches: 73 },
        "src/EVClockAlignment.ts":             { branches: 72 }
      }
    }
  }
});

export default config;
