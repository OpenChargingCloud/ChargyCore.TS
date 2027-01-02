# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
While the version number is below 1.0.0, breaking changes are released in minor
versions and are always listed first below.


## [Unreleased]

### Breaking changes

- **Separate public key files are tried, not assigned by their names.** An OCMF
  document or a ChargePoint payload is checked with every key file that was loaded
  with it, and the signature decides. Before, the file name had to match, or a
  single document had to come with a key file without a name of its own, otherwise
  the key was reported as missing. Several documents can now share one key.
  - Keys from an archive are still only used within this archive.
  - When several keys were tried and none fits, the error is
    `Verification_NoSuppliedKeyFits`: either the right key is missing or the data was
    changed. Signed readings of a live link have the same error when none of the keys
    in the document fits. A ChargePoint payload has it with a single key as well,
    because it had no error before.
  - Two different key files with the same name are no longer refused with
    `AMBIGUOUS_EXTERNAL_KEY`. The fitting one is used.
  - Above 2,000 combinations of keys and documents (`MAX_KEY_ATTEMPTS`) only the
    key with the name of the document is used.
  - Reports on such files can differ from those of 0.28.0. An OCMF document with
    one key that was already used for it gives the same findings as before, so older
    evidence packages with such a pair can still be reproduced.
- **An unusable OCMF key is no longer reported as an invalid signature.** For
  Ed25519, Ed448, ML-DSA and the composite algorithms, and for a key without
  coordinates, the reading is now `InvalidPublicKey`, as it was for ECDSA. A text in
  no known encoding is `UnknownPublicKeyFormat`. Both have the error
  `Verification_PublicKeyDecodingFailed`. An empty key is `PublicKeyNotFound`.
- **OCMF signature data has to be readable completely.** Characters that are neither
  hexadecimal nor Base64 were skipped or cut off, and a list of bytes was accepted
  instead of a text. Such a signature could be valid. It is now `InvalidSignature`
  with the error `Verification_SignatureMalformed`, and so is Base64 without its
  padding or with the characters `-` and `_`. White space around the data is still
  allowed, in Base64 also within it. No edited reading could become valid this way.
- **The optional `@open-charging-cloud/wwcp-poi` provider must be `^0.11.0`.** It
  reads meter-key proofs and key statements more strictly than 0.10.0. A proof is
  refused when an identity key of the roaming network operator or the signing key of a
  certificate has an unknown property, when the operator names `signingKeys`, or when
  an identification is empty or has white space around it. In a key statement, an
  identity key must not name `usages` either. With such data a meter key is no longer
  confirmed (`trust-rejected` or `proof-rejected`), and reports made earlier no longer
  reproduce. Check the key statements an application ships or stores before updating.
- **JSON with half of a Unicode character is refused.** An unpaired surrogate such as
  `"\ud83d"` is not allowed in canonical JSON (RFC 8785), but was signed, hashed and
  accepted. `canonicalJSONStringify`, `canonicalJSONBytes` and `signJSONMessage` now
  throw a `CanonicalJSONError`, and a signature over such a text is not valid. A JSON
  file or an OCMF document that contains one is refused when it is read, and the
  message states the reason. Reports made earlier from such data no longer reproduce.
  Complete characters such as emojis are not affected.

### Added

- `parseJSONText` reads JSON like `JSON.parse`, but refuses unpaired surrogates with an
  `UnpairedSurrogateError`. `hasUnpairedSurrogate` checks a single text.

### Changed

- The text for `Verification_SignatureMismatch` names both possible reasons: the data
  was changed, or the public key is not the right one.
- The manual CI job runs the differential test against ChargyCore.NET `2efb2de`,
  which follows the changes to OCMF keys and signatures listed here. All eleven cases
  of 0.28.0 match.
- The comparison between Node, Chromium and ChargyCore.NET has eight more cases: single
  and complete surrogates, several key files, changed readings and unreadable
  signatures. ChargyCore.NET differs in two of them, because it still accepts files with
  an unpaired surrogate. The baseline records this.

### Fixed

- **A refused file states its reason even with a key file next to it.** The message was
  only "No charge transparency records found!" as soon as more than one file was
  loaded. When exactly one of them was refused, its own message is now given.
- **A refused OCMF key stays in the record.** When an EdDSA, ML-DSA or composite
  key could not be used, or the signature algorithm is unknown, the document was
  stored without the key. An exported record was then `Unvalidated` without a reason
  when it was read again. It now gives the same result as the original file.
- **An OCMF signature that cannot be checked states why.** An unknown signature
  algorithm or encoding is always `UnknownSignatureFormat`. It was
  `InvalidSignature` when the signature was not DER either. The reading now has
  the error `Verification_UnknownSignatureFormat`, and a signature that cannot be
  read has `Verification_SignatureMalformed`. Both had no error before.
- **The details of an OCMF reading can be shown when its signature cannot be read.**
  `BuildMeasurementDetails` failed with an exception, for example for an unknown
  encoding. The details now have no `expectedSignature` in this case. The signature
  is still part of the plain text.
- **White space around an OCMF signature is ignored at the beginning too.** It was
  only ignored at the end. The details showed a wrong value for such a signature.
- **An edited OCMF, EDL40 or PCDF record states why its reading is refused.** The
  reading was `InvalidMeasurement` without an error, although the notes of 0.28.0
  promised one. It now has `Verification_UnitDescriptorMismatch` when the unit or
  scale shown is not the signed one, otherwise `Verification_SignatureMismatch`,
  as in the other formats. The verification results do not change. Reports made
  with 0.28.0 from such an edited record no longer reproduce exactly, since they
  list these codes.

### Documentation

- The guides for OCMF and ChargePoint and both audit guides describe the changes
  of 0.28.0: files with several sessions, the signed bytes in `original` and the
  limits for XML and SML.


## [0.28.0] - 2027-01-01

### Breaking changes

- **OCMF files with several charging sessions show all of them.** Documents of
  the same user at the same meter were merged into one session, which added up
  their energy and the consumption in between. Of several users or meters only
  the first was shown, without a notice. Each transaction is now a session of
  its own, found by its begin and end readings in the order of the signed
  counter `PG`. When some OCMF records of a file cannot be read, the result
  states the error `OCMF_RECORDS_UNREADABLE` instead of leaving them out
  without a notice. An OCPI envelope describes one session, so several
  transactions in it are refused. Files with one session keep their session id
  and values. Reports made earlier from files with several sessions can no
  longer be reproduced with this version.
- **The optional `@open-charging-cloud/wwcp-poi` provider must be `^0.10.0`.** It
  refuses trust anchors whose URL names user information, an invalid host or
  port, or a host that is not written in ASCII (`xn--…` for an international
  one). 0.9.0 accepted them. With such an anchor in the policy, a meter key is
  no longer confirmed (`trust-rejected`) and reports made earlier no longer
  reproduce. Check the anchors an application ships or stores before updating.
- Reports made earlier with a calibration certificate that states its uncertainty in
  deprecated D-SI elements no longer reproduce exactly (see Fixed).

### Security

- **Edited charge transparency records no longer show changed readings as
  validly signed.** The signatures cover the original meter data, but a record
  read as JSON also states what an application shows. In all formats some of
  these fields were not compared with the signed data, so a record could be
  edited and stayed `ValidSignature`. Among them were the unit (`Wh` shown as
  `kWh`), the scale, the time, the meter id, the OBIS code and, for ChargePoint,
  the value itself. A number that exceeds its signed width, such as a value
  2^32 higher, was cut to the signed one. After a signature was verified, the
  shown value, time, unit, scale, OBIS code, status, counters and meter id must
  now be the signed ones. Otherwise the reading is `InvalidMeasurement` with
  the error `Verification_UnitDescriptorMismatch` or
  `Verification_SignatureMismatch`, and the session is not valid. This applies
  to Alfen, BSM, chargeIT/EMH, ChargePoint, EDL40, GDF, Mennekes, OCMF and
  PCDF. Loading the original file of the manufacturer is not affected, since the
  shown values are then read from the signed data itself. The problem needs a
  converted record (`.chargy`, CTR JSON) that was edited afterwards. The results
  for original files do not change.
- **An OCMF session is no longer valid when its last reading was not
  verified.** A reading without its signed document took over the result of the
  reading before, so a last value with an invented amount was accepted. The
  session is now `Unvalidated`.
- An OCMF public key whose shown value differs from the coordinates that verify
  the signature is now an `InvalidPublicKey`. OCMF, EDL40 and PCDF documents
  that were not verified no longer keep the status the record claims, nor does a
  series of readings.
- **A calibration certificate can no longer stall the verification.** The
  uncertainties of a DCC were combined with a precision of tens of thousands of
  digits. A certificate with eight pairs of values took minutes, now it takes
  less than a second. The results are the same.
- **Deeply nested XML files no longer block the application.** Under Node.js the
  time to read an XML file grew with the square of its depth, so a file of less
  than 1 MB could take many minutes. More than 100 nested elements or 128
  attributes of an element are now refused before the file is parsed. Real files
  have about ten levels. XML that is not well-formed, such as a `<` in the value
  of an attribute, is refused as well, as browsers always did.
- A length in SML data (EDL40, ISA-EDL40) that exceeds the data is refused at
  once. From 2^32 on it wrapped around, so that a list with an invalid length was
  read as an empty one. Lists can be nested 64 levels deep. Neither problem made
  an invalid record valid.

Not compared are the statements of the operator: begin and end of the session,
EVSE and location, names, tariffs and, in most formats, who authorized the
session. Not every format reveals a reading that is missing or listed twice.
EMH, GDF and Mennekes meters sign their local time without its offset, and
Mennekes meters only the lowest byte of the meter status.

### Added

- **ChargyCore.NET can state its build in reports v7.** A report named
  `ChargyCore.NET` lists its C# sources by repository and path and its packages
  as `pkg:nuget/…`. Reports of chargy-core follow the same rules as before. Each
  implementation is held to its own inventory: a v7 report named
  `ChargyCore.NET` with `src/….ts` and `pkg:npm/…`, which the schema of 0.27.0
  admitted although no build could produce it, is now refused. 0.27.0 rejects
  v7 reports of ChargyCore.NET.
- **`ChargyCore.RS` is accepted as the implementation that produced a report.**
  `verificationImplementations`, the schemas of the reports v1 to v7, of the
  evidence package manifests v1 and v2 and of the application identity admit the
  name of the Rust port. In v7 it lists its sources as `src/….rs` and its crates
  as `pkg:cargo/…`, with the SHA-256 checksum of `Cargo.lock` or the commit of a
  Git dependency as `integrity`. Reports with the other names follow the same
  rules as before. Versions up to 0.27.0 reject reports and packages of
  ChargyCore.RS.
- German and English texts for 74 error messages of the chargeIT, OCPI, OCMF, EDL40,
  XML and other readers that `i18n.json` did not contain. Applications showed
  their key, such as `MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitP`,
  without the number of the reading. A test now requires both texts for every
  fixed message.

### Changed

- **OCMF signatures on `secp192k1` and `secp192r1` are verified.** They were
  reported as `UnknownSignatureFormat`, although stations in the field use them.
- A session with valid signatures on a 192 or 224 bit curve gets the warning
  `Verification_OutdatedCryptography` in `verificationResult.warnings`, with the
  algorithms in `details`. This applies to all formats. The verification result
  and the reports do not change. `IWarning` has the optional fields `code` and
  `details` for this, as `IError` has.
- Authorized meter keys can be on `secp192k1`, `secp192r1` and `secp256k1`. The
  checks with a `MeterKeyBinding` refused them as unsupported.
- **An ISA-EDL40 transaction without its end gets a warning.** The meter signs
  whether a document is from the start, the course or the end of a transaction.
  When a session has valid signatures but none from the end, it gets the warning
  `Verification_TransactionNotCompleted` in `verificationResult.warnings`, with
  `START` or `UPDATE` in `details`. The verification result, `completeness` and
  the reports do not change. `listNameContext` of a record read again as CTR JSON
  is now taken from the signed data.
- **A gap in the OCMF counter `PG` makes a session `incomplete`.** Its
  signatures stay valid. Documents that share a counter are no gap, since some
  vendors use it as the number of the transaction.
- A single OCMF reading of a further register no longer fails the session with
  `AtLeastTwoMeasurementsRequired` when its signed document also states the
  begin and the end of the transaction, and has no other reading of that
  register. KEBA stations write such records.
- CI no longer fails when GitHub has no macOS runner free. The macOS build runs
  as a workflow run of its own; without a runner it is skipped with a warning,
  and the reproducibility report covers Linux and Windows only. A macOS build
  that runs and fails still fails CI.
- The differential test compares native v7 reports of a current ChargyCore.NET,
  not only their findings. `--findings` is gone, the strict command covers all
  versions. Its evidence has the format `report-differential/v3`.
- The manual CI job runs the differential test against ChargyCore.NET `1a97207`
  and now also fetches DCC.NET and TOTP.NET. All eleven cases match, so the
  baseline has no known differences left. A ChargyCore.NET without v7 reports is
  refused.
- Update `@vanaheimr/dcc` to 0.7.0, `@vanaheimr/cose` to 0.21.0 and
  `@vanaheimr/metrological-cbor` to 0.16.0. wwcp-poi 0.10.0 uses the same
  versions, so each is installed once.
- Update `@noble/post-quantum` to 0.8.2. It computes ML-DSA-44 and SLH-DSA
  signatures in a different way with the same results, and still requires
  `@noble/curves` 2.5.2 and `@noble/hashes` 2.5.1.
- Update the development tools. `rimraf` 6.1.7 brings a `glob` without the
  advisories GHSA-ph72-6qx5-m2gq and GHSA-w4g8-mp59-hhc3, so the override that
  kept `glob` at 14 is gone. The published package never contained `glob`.
- The README is an overview of what Chargy Core can do and of the Chargy
  ecosystem. The API topics moved to `documentation/Usage.md`, building and
  releasing to `documentation/Development.md`, and the format details to
  `documentation/README.md`. Both new guides are part of the npm package.
- `src/OCMF.ts` and `src/DCCVerification.ts` are split into smaller files by task:
  types, reading of documents, records, signatures, calibration, session results
  and summary. The exports of the package and all results are unchanged. A v7
  report lists each of these files that took part, so its inventory names more
  modules than one of 0.27.0.

### Fixed

- **ChargePoint texts with characters outside of ASCII verify.** A correctly
  signed text with a character outside of Latin-1, such as `Łódź` or `€`, could
  not be imported, and a record of another implementation with an umlaut was an
  `InvalidSignature`. `original` now holds the signed bytes as they are, in
  UTF-8. Records written by earlier versions still verify. Versions up to 0.27.0
  refuse a record of this version when its text is not pure ASCII. An `original`
  that is not correct base64 is an `InvalidSignature`.
- **The OCMF details of a record remain when the key is a file of its own.**
  `ocmf`, with the version of the format and the tariff text, was lost as soon as
  a public key was given as a second file. When several records are combined, only
  the statements that are the same in all of them remain.
- **Calibration certificates that state their uncertainty in deprecated D-SI
  elements are read completely.** D-SI 2.3.0 still allows elements such as
  `si:expandedUnc`, but they were skipped. The certificate then seemed to state
  no uncertainty for these values or, next to other statements, a smaller one.
  Reports made earlier with such a certificate no longer reproduce exactly.
- chargeIT containers and OCPI objects in the new format reported a wrong field
  for some errors, such as a missing meter id for an invalid connector type.
  Each optional field of the meter and the connector now has its own message.
- The ids of the conformity and calibration certificates in these containers were
  only accepted when they were URLs. They are text now.
- A BSM record in which a snapshot between begin and end is not of the type
  `CURRENT` states the reason in `errors`. It had only the status
  `InvalidSessionFormat`, and the message was lost. The message now also names the
  right snapshot. `recordErrorCount` of a report counts these errors.

### Documentation

- `SECURITY.md` describes in which order a security fix is released.
- The application identity may contain the full user agent of the browser in
  `runtime.description`. `VerificationEvidencePackage.md` advised against it
  before. Names of devices and users and local paths still do not belong there.
- State what the DCC fields mean when a declared certificate was not supplied
  (`status: "missing-certificate"`): `binding`, `schema`, `signature`,
  `signatureAlgorithms` and `uncertaintyConsistent` are placeholders, and
  `binding: "undeclared"` does not say that no digest was declared. The declared
  digest is in `declaredMeters[].dccHash`. The values themselves are unchanged,
  since reports v6 and v7 are released with them; a test now pins them.
- State that ChargyCore.NET creates v7 reports itself.


## [0.27.0] - 2026-12-22

The tag `v0.27.0` was first set on 2026-12-21 without an npm release and has been
moved to this release.

### Breaking changes

- Require Node.js 24.11.0 or later. CI and nightly tests exercise the
  minimum version alongside the current Node 24 and Node 26 releases.
- **Orthogonal DCC verification dimensions, `declaredMeters`, and automatic evaluation without laboratory keys (C1–C7):**
  - `IDCCVerificationResult` and `IDCCMeterDetailSummary` now always carry five
    orthogonal verification fields:
    - `binding: "match" | "mismatch" | "undeclared"`
    - `schema: "valid" | "invalid"`
    - `signature: "intact" | "invalid" | "unsigned" | "notCheckable"`
    - `signer: "trusted" | "unknown" | "noTrustAnchors"`
    - `contentBasis: "authenticated" | "unauthenticated"`
  - `ISessionDCCVerificationResult` and `IDCCSessionDetailSummary` now always
    include `declaredMeters: readonly IDCCDeclaredMeterReference[]` listing all
    declared station and vehicle DCC references (`role`, `meterId`, `dccHash`,
    `dccUrl`, `hasInlineXml`).
  - `Chargy` and `createVerificationReport` now evaluate declared and companion
    PTB DCC certificates even when `dccTrust` is omitted (treating absence as
    the empty policy `{ trustedKeys: [] }` with zero TOFU); pass `dccTrust: null`
    to `Chargy` to opt out explicitly. Fresh reports select **`VerificationReport` v6**
    whenever `dccTrust` is supplied or any session carries declared/companion
    DCCs. Sessions without DCCs and without `dccTrust` remain byte-identical to
    v1–v4, and `reproduceVerificationReport` / `reproduceEvidencePackage`
    preserve archived v1–v5 report versions without automatic upgrade.
  - Adjusted DCC finding severities and session statuses: `DCC_NO_TRUST_ANCHORS`
    is now `"informational"` (session DCC status `"not-evaluated"`), and
    `DCC_UNTRUSTED_SIGNER` with an intact or `notCheckable` signature is now
    `"warning"` (session DCC status `"warning"`), while tampered/invalid
    signatures, hash mismatches, unsigned DCCs, and invalid schemas remain
    `"error"` (`"invalid"`).
  - Decoders up to 0.26.0 reject `VerificationReport` v6 and
    `VerificationDecisionLog` v2 reports and archives.

- An mCBOR-DCC signature whose X.509 `x5chain` lies unprotected in the signer
  header is now `invalid`, even with a trusted laboratory key (DCC 0.5.0).
  Anyone can replace such a certificate, so ChargyCore does not accept it as a
  key hint either. DCC.NET versions without the X.509 binding of DCC.TS 0.5.0
  write this form; re-sign with the chain or its thumbprint in the protected
  header. Signatures without a certificate and XML signatures are unaffected.

### Added

- **`VerificationReport` v6 (`verificationReportContextV6`, `verificationReportSchemaV6`, `./verification-report-v6.schema.json`):**
  - Extends `sessions[].dccVerification` with `declaredMeters[]` and per-meter
    `binding`, `schema`, `signature`, `signer`, and `contentBasis`.
  - Records the hash of the empty laboratory trust policy in
    `policy.dccTrustSha256` when `dccTrust` is omitted on a DCC-bearing session
    for deterministic offline replay.
  - `parseVerificationReport` strictly enforces v6 invariants (rejecting
    `contentBasis: "authenticated"` without trusted signer / intact signature /
    valid schema / non-mismatched binding, duplicate `declaredMeters`, and
    GUM balances backed by untrusted DCCs).
- **`VerificationDecisionLog` v2 (`verificationDecisionLogContextV2`, `./verification-decision-log-v2.schema.json`):**
  - Emitted for v6 reports, adding per-meter `DCC.Certificate` decisions
    (`implementation: "DCCVerification.ts"`) pointing to `/binding`, `/schema`,
    `/signature`, `/signer`, and `/policy/dccTrustSha256`. Reports v1–v5 continue
    to emit `VerificationDecisionLog` v1 byte-identically.
- **`collectSessionDeclaredDCCs(session, enclosingDocument)`:**
  - Exported helper exposing all declared station and vehicle meter DCC
    references (`IDCCDeclaredMeterReference`) independently of automatic C1
    evaluation.
- **Unauthenticated descriptive metadata & `signature: "notCheckable"`:**
  - Every schema-valid DCC now populates descriptive fields (`certificateId`,
    laboratory, dates, device/model/firmware, ranges, uncertainties, algorithms)
    marked `contentBasis: "unauthenticated"` when not backed by a trusted
    laboratory key, and distinguishes XMLDSig / `COSE_Sign` envelopes lacking
    embedded key material (`signature: "notCheckable"`) from invalid signatures.
  - Secondary checks (validity window, device/firmware binding, operating
    ranges) run on unauthenticated contents with reduced severity
    (`"informational"` / `"warning"`) without affecting `trusted` or GUM energy
    balances.
- **Session cost provenance (`getSessionCostEvidence`, `ISessionCostEvidence`):**
  - Reports the wrapper source (`"alfen-container"` vs `"session"`) and
    explicit `"not-covered"` / `"not-evaluated"` scope for `chargingTariffs`,
    `chargingPeriods`, and `totalCosts` outside the signed meter payload.
- **Audit tooling & review documentation:**
  - Verify newly declared package schemas and audit-matrix inputs in local
    software-audit previews (`scripts/software-audit.mjs`) and report unmapped
    Node test titles per suite (`scripts/audit-matrix.mjs`).

- Add a findings comparison for the updated .NET peer. Distinguish v7
  findings and wire verification from native report production.

- Compare fresh ChargyCore.NET reports with the eleven portable TypeScript
  vectors. Check both producers' canonical JSON, mCBOR and decision logs,
  replay a signed VEP and record unsupported profiles and finding differences
  separately. Manual CI checks the reviewed regression baseline.

- Opt in to Verification Report v7 and Decision Log v3 with `reportVersion: 7`.
  Record session billing provenance, verifier source hashes, locked dependency
  identities and versioned trust fingerprints. Bind the VEP policy and replay
  the original profile. Existing report selection stays unchanged.
- Classify each Node test by requirement or a reviewed technical exclusion.
  Reject stale exceptions and compare verifier dependencies with CycloneDX.

- Compare canonical reports, Metrological CBOR and decision logs across the
  packed Node and Chromium entries. Verify ES384 signatures in both directions
  and export portable vectors with original inputs, policies and SHA-256 digests.

- Expose `getSessionCostEvidence` for session tariffs, periods and costs.
  Preserve chargeIT billing metadata on Alfen imports and identify it as
  outside the AP meter signature. No independent billing check is performed.
- List unlinked Node test outcomes by suite in the audit evidence and link
  the BSM and energy normalization cases by decision rule.

### Changed

- Update globals to 17.15.1, rimraf to 6.1.6, typescript-eslint to 8.77.0
  and Vite to 8.4.5. Refresh compatible transitive dependencies.
- Keep the development compiler on TypeScript 6.0.x within the supported
  typescript-eslint range.

- Update `@vanaheimr/dcc` to 0.5.0, `@vanaheimr/cose` to 0.20.0 and
  `@vanaheimr/metrological-cbor` to 0.15.0. DCC now shares COSE and the CBOR
  codec with ChargyCore. Test the COSE copies resolved from ChargyCore and DCC
  against the same signed report and check all three direct dependencies'
  versions and integrity values in the v7 report inventory.

- Update the optional `@open-charging-cloud/wwcp-poi` to 0.9.0. It uses the
  same COSE, Metrological CBOR, DCC and Noble versions as ChargyCore, so one
  copy of each is installed; COSE 0.17.0 and Metrological CBOR 0.13.0 are gone.
  A range of `^0.8.0` does not admit 0.9.0.

- Update `@noble/post-quantum` to 0.8.1 with the exact `@noble/curves` 2.5.2
  and `@noble/hashes` 2.5.1 it requires. One copy of each is installed.

- Split the Chargy importer into archive and media handling, format and key
  detection, live links, source-local verification and CTR merging. The public
  API, report schemas and decision-log identifiers remain unchanged.

### Fixed

- Include `documentation/README.md` explicitly across npm 11 and 12. Check
  the names and sizes returned by `npm pack` against the build manifest.

- Report an mCBOR-DCC signature without embedded key material as
  `notCheckable` again with DCC 0.5.0, which words that error differently.

- Preserve ordinary GZIP and BZIP2 documents of 512 bytes or more. Check the
  first TAR header checksum before interpreting a decompressed stream as TAR.

- Include declared new schemas, tests and vectors in local audit previews.
  Reject incomplete snapshots and mismatched static package files before signing.


## [0.26.0] - 2026-12-21

### Added

- **Offline PTB Digital Calibration Certificate (DCC v3.4.0 / D-SI v2.3.0)
  verification (`src/DCCVerification.ts`, `@vanaheimr/dcc@^0.3.0`):**
  - `verifyDigitalCalibrationCertificate`, `verifySessionDCCs`,
    `evaluateDCCEnergyBalance`, `snapshotDCCTrustPolicy`, `computeDCCSha256`,
    `normalizeExpectedDccHash`, `isDigitalCalibrationCertificate`,
    `isDigitalCalibrationCertificateXml` and
    `isDigitalCalibrationCertificateMcbor`; requirement `CHARGY-DCC-001` and
    property invariants `CHARGY-INV-013` and `CHARGY-INV-014`.
  - Verifies both standard PTB DCC-XML (W3C XMLDSig) and deterministic binary
    `mCBOR-DCC (v1)` (`application/vnd.ptb.dcc+cbor`, RFC 9052 `COSE_Sign` CBOR
    Tag `98` and Self-Described CBOR Tag `55799`, including preserved canonical
    XMLDSig blocks) strictly offline against caller-pinned laboratory public
    keys (zero TOFU, XXE/DTD prohibited).
  - Supports classical (`p256`, `p384`, `p521`, `ed25519`, `ed448`, RSA),
    post-quantum (`ML-DSA`, `HashML-DSA`, `SLH-DSA`, RFC 9909 `HashSLH-DSA`),
    dual-hybrid co-signatures and all 18 RFC 10073 hybrid composite profiles
    under `RequireAllPresentValid`, `RequirePostQuantum` and `RequireHybrid`.
  - Enforces `dccHash` SHA-256 pinning, meter serial/manufacturer/model/firmware
    binding (including nested `subItems`), calibration validity windows and
    `maxCalibrationAgeDays`, operating range intervals (`current`, `voltage`,
    `power`, `temperature`) and anti-understatement of declared uncertainties.
  - Derives authenticated GUM energy-balance uncertainty budgets, bidirectional
    V2G import/export systematic bias curves (`v2gRoundTripBiasPercent`,
    `estimatedStationSystematicBiasKWh`, `biasCorrectedResidualKWh`) and 4-wire
    DC cable / HPC connector resistance degradation diagnostics
    (`peakExcessHeatPowerWatts`, `estimatedUncompensatedLossKWh`).
  - `Chargy.DetectAndConvertContentFormat` auto-detects companion PTB DCC XML
    and binary `.mcbor` / `.cbor` certificates across multi-file, archive and
    PDF/A-3 imports and threads `dccVerification` into `verifySessionEVData`
    and `verifyEVReconciliation`.
- **`VerificationReport` v5 (`verificationReportContextV5`,
  `./verification-report-v5.schema.json`):**
  - Selected when `options.dccTrust` is passed to `createVerificationReport` or
    `createVerificationEvidencePackage`. Binds `policy.dccTrustSha256` and
    `sessions[].dccVerification` (verified meters, per-direction DCC-backed GUM
    balances, 4-wire connector diagnostics and finding codes) across canonical
    JSON, mCBOR (CBOR Tag `44252`), `COSE_Sign1`, `VerificationDecisionLog` and
    `.vep` offline replay (`reproduceEvidencePackage`).
  - Reports and packages created without `options.dccTrust` stay byte-identical
    to v1–v4. Decoders up to 0.25.1 reject v5 reports and packages.
- **DOM-free DCC detail summary & localized diagnostic codes:**
  - `IDCCSessionDetailSummary`, `IDCCMeterDetailSummary`,
    `IDCCEnergyBalanceDetailSummary` and `IDCCConnectorCheckDetailSummary` in
    `src/MeasurementDetails.ts` (`IEVSessionDetailSummary.dcc`), built by
    `buildDCCSessionDetailSummary` with lossless `Decimal` `J → kWh`
    conversions for downstream rendering in `ChargyGUI.TS`.
  - Exported `DCCFindingCode` / `dccFindingCodes` and bilingual (`de` / `en`)
    entries for all 22 `DCC_*` verification finding codes in `i18n.json`.

### Fixed

- `scripts/verify-reproducible-build.mjs` now includes
  `schemas/verification-report-v5.schema.json` in `staticFiles` so all 40
  published package files are covered by `SHA256SUMS.txt`, `SHA512SUMS.txt` and
  `build-manifest.json`.

### Internal dependencies

- Runtime: added `@vanaheimr/dcc` `^0.3.0`.


## [0.25.1] - 2026-12-19

### Fixed

- **The published build is reproducible from its tag again.** Three files,
  `src/EVMeasurementVerification.ts`, `src/EVDualCTRMerge.ts` and
  `tests/TimeRoundHashing.tests.ts`, had CRLF line endings in the release
  working tree, while the repository holds them as LF. Git reported the tree as
  clean, and the source maps of 0.24.0, 0.24.1 and 0.25.0 embedded the two
  sources with CRLF. A build from a clean checkout of those tags therefore
  differs from the published package in `dist/node/index.js.map` and
  `dist/browser/index.js.map`; every other file, including all code, is
  identical. 0.25.1 is built from a tree checked out again. Its own code
  and API are unchanged from 0.25.0; it brings the dependency updates below.
- `npm run verify:reproducible` refuses a working tree whose files have other
  line endings than the repository, and names them. Both of its builds run in
  the same working tree, so they agreed with each other and could not notice.

### Internal dependencies

- Runtime: `file-type` 22.3.0 → 22.4.0.
- Test and build time: `playwright` 1.66.1, `fast-check` 4.11.0 → 5.0.1. The
  property harness reads the run details from an `onAllRunsComplete` plugin,
  since fast-check 5 no longer has `fc.check`.
- `@noble/curves` and `@noble/hashes` stay at 2.5.0: `@noble/post-quantum`
  0.8.0 pins exactly 2.5.0, so 2.5.1 would install a second copy of both, and
  its fixes (OPRF, FROST, BLAKE on very large inputs) do not touch Chargy Core.
  TypeScript stays at 6.0: `typescript-eslint` supports only TypeScript below
  6.1.


## [0.25.0] - 2026-12-18

### Added

- **ChargyCore.NET names itself.** A report may name `ChargyCore.NET` in
  `software.name` besides `@open-charging-cloud/chargy-core`, in the decoder
  and in the report schemas v1 to v4 and the package manifest schemas v1 and
  v2 (`verificationImplementations`). A package identity then lists
  `ChargyCore.NET` with the report's version; `parseApplicationIdentity` takes
  the report's `software` or, as before, a chargy-core version. An independent
  replay is thus visible by name instead of by a version suffix. Decoders up to
  0.24.1 reject reports and packages named `ChargyCore.NET`.
- **Endorsements after a time round.** `appendEvidenceEndorsement` also
  appends to a time-round archive: rounds and endorsements share one numbering
  after `base.vepl`, and each later round covers the endorsements before it.
  An officer or a second service can thus sign a package a service already
  answered. `verifyEvidenceEndorsements` lists them after the chain's
  endorsements, with the rounds that cover them, and `verifyLongTermEvidence`
  rejects a time authority that signed one. Archives with rounds only are
  unchanged; decoders up to 0.24.1 reject an endorsement after a round.
- `chainExtends(before, after)`: whether an archive keeps everything of an
  earlier one unchanged and in place and only adds entries, e.g. to check a
  verification service's answer.

### Changed

- **A service signs only `replayed`.** The builder, the decoder and the
  endorsement schema reject the statement `acknowledged` for the role
  `service`: a service that does not replay has nothing to sign.
- **A fresh time round is not yet settled.** A round whose stamped times lie
  at or before the evaluation time but whose uncertainty reaches past it is
  `unproven` with the new reason `NOT_YET_SETTLED` instead of `broken` with
  `FUTURE_TIME`. A stamp after the evaluation time stays `FUTURE_TIME`, and a
  conflict between votes stays `TIME_CONFLICT`. The long-term report schemas
  v3 and v4 list the new reason.


## [0.24.1] - 2026-12-18

### Added

- `applicationBuildDigest(artifacts, algorithm?)` pins all delivered files of a
  build with one digest, `SHA-512:…` by default, also `SHA-256` or `SHA-384`:
  the hash of the canonical JSON of the artifact list sorted by path. The same
  files give the same digest in any order, so an application identity, a
  release in an `applicationCheck` and a release manifest can be compared by one
  value. Null without files. Derived, not stored: the formats do not change.


## [0.24.0] - 2026-12-17

### Added

- **Application identity in Verification Evidence Packages (manifest v2):**
  the new option `application` of `createVerificationEvidencePackage` records
  the checking application (name, version, Git commit, components, SHA-256 and
  SHA-512 of its delivered files, runtime, origin) as `software/application.json`.
  Such a package uses the manifest context `…/verificationEvidencePackage/v2`
  (`evidencePackageContextV2`) and the artifact role `applicationIdentity`.
  `decodeVerificationEvidencePackage` returns it as `application`, or `null`.
  New module `src/ApplicationIdentity.ts` with `normalizeApplicationIdentity`,
  `serializeApplicationIdentity`, `parseApplicationIdentity` and
  `applicationArtifact`; new schemas `verification-evidence-package-v2.schema.json`
  and `application-identity-v1.schema.json`; requirement `CHARGY-VEP-002`.
  - Packages without an identity stay byte-identical to manifest v1. Decoders
    of 0.23.0 and earlier reject v2 packages.
  - Chargy Core lists itself with the version that produced the report. A
    contradicting claim for chargy-core is rejected.
  - The identity is a claim of the producer. It names the build to obtain for
    a replay and proves neither that this build ran nor that it was unmodified.
- `verificationSoftware`, the name and version this build writes into reports.
- **Long-term verification of an unsigned package (report v4):**
  `verifyLongTermEvidence` accepts a package without a manifest signer, such as
  one a web application created, with `trust: { allowUnsigned: true }`,
  `history` and `timeQuorum`. It returns the new context
  `longTermReportContextV4` (`…/longTermVerification/v4`), shaped like v3 with
  `manifest: null`; new schema `long-term-verification-v4.schema.json`.
  - Only a time quorum can give such a package time evidence. Without
    `history` and `timeQuorum` the call throws with its own message. A signed
    manifest still needs its trusted signer and yields v1 to v3 as before.
  - Report v4 says the package and every endorsement before the round existed
    by `firstProvenAt`, not who produced the package.
  - `LongTermVerification.md` states which form a time stamp takes: a serial
    timestamp gives no quorum proof, and an RFC 3161 token enters a chain only
    inside a time round. A verification service therefore appends a time round
    after signing its endorsement.
- **Endorsements of a Verification Evidence Package:** `createEvidenceEndorsement`
  signs a COSE_Sign1 statement over a digest of an unchanged VEP with the
  role `application`, `service` or `officer` and the statement `replayed` or
  `acknowledged`, optionally with authority, file reference and a claimed
  signing time. `replayed` requires the result object of a local
  `reproduceEvidencePackage` run for exactly this package and records its
  outcome, also a negative one, with the replaying implementation and
  application identity, the digest of the policy used, whether the manifest
  was authenticated and whether the report or only the findings match.
  `service` is for a verification service that replays a package a web
  application submitted unsigned, see the service flow in
  `documentation/EvidenceEndorsements.md`. `appendEvidenceEndorsement` adds it to the
  long-term chain as `endorsements/NNNN.cose`, numbered together with the
  timestamps, so every later timestamp covers it. `verifyEvidenceEndorsements`
  checks each endorsement against locally selected keys per role and returns
  `verified`, `unknownSigner`, `invalidSignature` or `roleMismatch` with the
  covering timestamps and time rounds. New modules `src/EvidenceEndorsementFormat.ts`
  and `src/EvidenceEndorsements.ts`, schema `evidence-endorsement-v1.schema.json`,
  documentation `documentation/EvidenceEndorsements.md`, requirement `CHARGY-ENDORSE-001`.
  - Every digest in an endorsement names its hash algorithm, `SHA-256`,
    `SHA-384` or `SHA-512`, before a colon: `packageDigest`,
    `originalReportDigest`, `actualReportDigest` and `archivedPolicyDigest`.
    A new algorithm needs no new field. `archivedPolicyDigest` covers the
    archived policy file, like the manifest's `policySha256`, not the report's
    smaller policy projection.
  - `applicationCheck` records that the signer compared the application
    identity claimed in the package with a reference of published releases:
    `knownRelease` or `unknownRelease`. For `knownRelease`, `release` names
    the release with name, version, commit and its files with their digests;
    Core checks that it is the release the package's identity claims. The
    `reference` gives the https URL of the reference document and pins it by
    digest. Only a package with an application identity can carry a check.
    `normalizeApplicationRelease` and `identityMatchesRelease` are exported.
  - A verification service also signs a refusal. The endorsement then records
    `findingsMatch: false` and binds the digest of the service's replayed
    report, so its differences can be recomputed.
  - `appendEvidenceEndorsement(chain, endorsement, report)` stores the signer's
    replayed report beside a `replayed` endorsement as
    `endorsements/NNNN.report.json`, bound by `actualReportDigest`. A refusal,
    a `replayed` endorsement with `findingsMatch: false`, is accepted only
    with its report, when appending and when reading a chain.
    `verifyEvidenceEndorsements` returns it as `report`, and
    `verificationReportDifferences` compares it with the packaged report.
  - `reproduceEvidencePackage` also returns `findingsMatch`: the reports are
    equal apart from `software`. Another version or implementation, such as
    ChargyCore.NET, can match the findings, never the report bytes.
  - `previewEvidenceEndorsement(evidence, input)` returns the frozen payload
    that `createEvidenceEndorsement` would sign, with the same checks, so an
    application can show it before a person signs.
  - Chains without endorsements are unchanged. Decoders of 0.23.0 and earlier
    reject chains with endorsements.
  - An endorsement never changes the decoded package, its replay or the
    long-term assessment. `verifyLongTermEvidence` rejects a time authority
    whose key also signed an endorsement in the chain, also an RFC 3161 TSA
    pinned in a time quorum. Only a signature that verifies with that key
    counts, so a forged endorsement naming the time authority in its
    unauthenticated key ID cannot block the assessment.

### Internal

- Fixtures of the verification report flow in
  `tests/fixtures/VerificationReportFlow/`: export and reload of a report,
  and the answers of a verification service, with the expected results.
  `tests/VerificationReportFlow.tests.ts` regenerates and compares them.
- `scripts/create-endorsement-example.mjs` writes example files of a desktop
  application, a verification service and a signed refusal.
- The signed software audit workflow signs only when the environment variable
  `CHARGY_AUDIT_SIGNER_SHA256` of `software-audit-release` is set. Without it,
  the release tag keeps the checked, unsigned audit candidate as the workflow
  artifact `unsigned-software-audit-<tag>` instead of failing. A configured
  signer with a missing or mismatched key still fails the job.

### Internal dependencies

- Build-time: `typescript-eslint` 8.76.0, `vite` 8.4.4.


## [0.23.0] - 2026-12-14

### Security

- **Only 0.23.0 and later are supported for security updates** (`SECURITY.md`).
  Earlier versions take the station reading uncertainty and the declared cable
  and OBC loss estimates for EV reconciliation from the unsigned charge
  transparency record. An edited record can therefore set the reconciliation
  verdict to `withinTolerance` or `deviation` (the two breaking changes below).
  Earlier versions get no backport.

### Changed

- **BREAKING — EV reconciliation ignores the station reading uncertainty
  (`verifyEVReconciliation` in `src/EVReconciliation.ts`):** the
  `measurementUncertainty` of a station reading no longer sets the tolerance
  of the charge or discharge balance. The verdict is `unknown` instead of
  `withinTolerance` or `deviation`, with `RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED`
  (informational) and `RECONCILIATION_UNRESOLVED`. The v4 energy budget lists
  the station terms without uncertainty and reports `notEvaluated` with
  `UNCERTAINTY_UNAVAILABLE`. `parseVerificationReport` rejects a v4 report whose
  station terms claim an uncertainty. Residual, interval and energies are still
  computed.
  - *Why:* no station format signs this field. OCMF, EMH and the other meter
    signatures cover the register value only. Whoever edits the CTR JSON could
    widen the tolerance until any overbilling counted as `withinTolerance`, or
    narrow it to force a `deviation`.
- **BREAKING — EV reconciliation ignores declared loss estimates
  (`verifyEVReconciliation` in `src/EVReconciliation.ts`):** `estimatedCableLoss`
  and `estimatedObcLoss` from the `evReconciliation` summary no longer enter
  the residual or the v4 energy budget. A balance that needs a loss term (`inlet`,
  `obcInput` or `bms`) reports the signed `difference` and
  `RECONCILIATION_UNRESOLVED` (`Unsigned interval estimate: …`), but no
  residual. Its v4 budget has no terms (`BALANCE_UNAVAILABLE`). Only a reference
  meter still yields a residual. `parseVerificationReport` rejects a v4 report
  with loss or auxiliary terms.
  - *Why:* the summary carries no signature. A declared loss could absorb any
    overbilling, and its stated uncertainty could widen the tolerance.
- **The optional `@open-charging-cloud/wwcp-poi` provider must be `^0.8.0`**
  (was `^0.7.0 || ^0.8.0`), and the lockfile installs the published 0.8.0.
  0.7.x cannot verify composite meter-key assignments, so hybrid OCMF keys
  would end as `keyTrust: "invalid-evidence"`. An application that pins
  0.7.x gets a second copy of the provider for Chargy Core.
  - The tests no longer branch on the provider version. The composite,
    witness and Chromium checks run in every CI leg instead of a separate
    step that built WWCP_POI.TS at commit `9a34ab3` and installed it with
    `--no-save`.
  - The composite fixtures are byte-identical to the vectors of WWCP_POI.TS
    v0.8.0 (`20fdabe`).

### Added

- Add twelve executable invariants for signed readings, source isolation, key
  history, metrology, reports and parsers. Record seeded fast-check runs in
  audit evidence, retain minimized failures and exercise larger nightly samples.
- Extend the bilingual requirements matrix to all implementation modules and
  Node suites, with reverse mappings and transitive change impact.
- Check runtime layer boundaries and cycles. Separate network access, archive
  limits and COSE primitives while retaining the public package exports.
- Build deterministic software audit ZIPs with source, coverage, test evidence,
  SBOMs and the reproducible npm tarball. Verify detached Ed25519 signatures
  offline and isolate tag signing from preview builds.
- Add optional long-term verification v3 with holder-based time quorums,
  signed uncertainty intervals, a pinned RFC 3161 profile, evidence targets,
  full-history renewal and machine-readable time decisions. Include OpenSSL
  interoperability vectors and a signed two-authority example.
- Add opt-in long-term verification v2 for CTR-EV receipts, countersignatures,
  manufacturer signatures and historical WWCP/POI checkpoint and witness quorums.
  Include scoped key assignments, payload digests, separate event, proof and
  evaluation results, a JSON Schema and an offline signed example. Calls without
  `history` retain the v1 assessment.
- Verify the documented multi-reading EDL XML profile via EMHCrypt01.
  Add Node and browser vectors and branch gates for XML, OCPI and GDF.
- Publish a bilingual verification matrix and threat model with a JSON
  Schema, file impact analysis and CI checks against executed Node tests.
- Offline long-term verification with a versioned external algorithm and
  key history, COSE time attestations, hash renewal and ML-DSA or hybrid
  migration. The VEPL wrapper retains the original VEP. A separately
  signable assessment distinguishes archive continuity, report replay
  and historical OCMF authorization.
- Opt-in verification report v4 and decision log entries for EV energy
  balances. Propagate absolute and relative uncertainties with coverage
  factors, correlated endpoints, explicit quantization and alignment terms.
  Compare the exact variance against a caller-defined tolerance. Preserve
  the legacy reconciliation result and report calibration claims separately.
- Verification Evidence Package v1 captures original inputs, policy, reports
  and optional build evidence for offline replay. The manifest and report
  support independent COSE signatures.
- Decision log v1 links versioned rules, findings, proof checks and decimal
  comparisons to report JSON Pointers. Both profiles include JSON Schemas.
  Existing report wire formats are unchanged.
- WWCP/POI 0.8.0 can authenticate composite OCMF meter keys in current
  and historical proofs. The optional local `keyAlgorithm` policy pins the
  exact profile for all bindings. Report v3 retains the full SPKI digest,
  checkpoint and witness information without a schema change.
- `getSessionSourceFile` returns original expanded input bytes for replay.
  Authorized OCMF meter keys now support P-521/SHA-512 through PTB import,
  historical binding checks and verification reports.
- Five hybrid OCMF signature profiles combine ML-DSA with Ed25519, Ed448
  or ECDSA P-384. Both components must verify. Meter-key authorization also
  supports P-384, Ed25519, Ed448 and all three ML-DSA parameter sets.
- Offline proof verification for CTR and PTB containers with an optional
  WWCP/POI adapter and caller-selected trust anchors. Verification report
  v3 records proof and policy digests, commit IDs, checkpoints and witnesses.
- Optional OCMF meter-key authorization per import and verification report.
  Version 2 records document-level evidence, historical assignments, operator
  quorum, key rotation, revocation and conflicts. The default v1 wire format
  and original measurement verdicts remain unchanged.
- Offline verification reports v1 with input and policy digests, session
  dimensions, OCMF evidence, EV findings and replay against original files.
  Canonical JSON, JSON Schema, Metrological CBOR with energy quantities and
  optional COSE_Sign1 signatures are available in Node.js and browsers.
- Session imports now expose `verificationResult.dimensions` with the original
  verifier status, signature scope and reading counts, public key and trust
  status, transaction boundaries, timestamp order, import plausibility and EV
  results. The legacy `status` and `totalEnergyPlausibility` fields are unchanged.
- `Chargy` reports `totalEnergyPlausibility` on session verification results
  independently of individual reading signatures. Direct verifier results
  may omit it.
- PTB container tests cross-check separate signed start and end readings
  with Node crypto and verify threshold handling and legacy format errors.
- **SBOM validation against the official schemas** (`npm run sbom:validate`,
  `scripts/validate-sboms.mjs`, development only): `artifacts/sbom.cdx.json` and
  `artifacts/sbom.spdx.json` are validated offline against the CycloneDX 1.6 and
  SPDX 2.3 schemas vendored in `schemas/`, each pinned by SHA-256 (the same
  script and schemas as ChargyGUI.TS). Ajv 8.20.0 in strict mode with
  `ajv-formats` and `ajv-formats-draft2019`. The CI job `supply-chain-audit`
  runs it after the determinism check. Before, the SBOMs were only checked
  structurally by `tests/build/bundle-conditions.test.js`.

### Fixed

- Validate every OCMF entry in OCPI signed values and reject incomplete or
  mixed groups. Dispatch the explicit ocpi-2.1 context, enforce its field
  checks and omit the hard-coded operator identity and keys.
- Reject GDF fields that would truncate or overlap in the signed message.
  Correct the SHA-256 display length and handle missing signature components.
- Verify each CTR against its own key ID pipeline, issuers, meter index and
  proof evidence before merging. Conflicting keys fail closed within a source.
  A cross-file collision blocks unscoped meter lookup while preserving the
  independent signature verdicts. Keep detached keys local to their container.
- Resolve legacy `WATT_HOUR` readings and DLMS energy codes consistently
  across plausibility, EV comparisons and reports. Report unavailable
  conversions through machine-readable diagnostic codes.
- Station plausibility and EV reconciliation now share the same import/export
  classification. OCMF `1-b:1.8.0` is checked against the configured energy
  limit. The derived names are `ENERGY_TOTAL` and `ENERGY_DISCHARGED` for
  recognized import and export counters. Original OBIS strings are preserved.
- chargeIT/EMH readings are signed, displayed and converted with the unit code
  and scale of their measurement. Exports with mixed unit codes or scales are
  rejected as `InvalidSessionFormat`. A stored per-reading descriptor that
  differs from its measurement makes the reading `InvalidMeasurement`
  (`Verification_UnitDescriptorMismatch`) and its energy unavailable.
- Reading a time round archive or evidence timestamp chain hashes each entry
  once per algorithm. Every renewal used to hash all earlier entries again,
  so a crafted archive cost CPU time quadratic in its size before any
  signature check.
- The CI and nightly workflows grant the `GITHUB_TOKEN` only `contents: read`
  and no longer store it in the checkout. Lifecycle scripts of installed
  packages and the floating-dependency job can no longer use it.

### Internal dependencies

- `@vanaheimr/cose` 0.16.1 → 0.17.0 and `@vanaheimr/metrological-cbor`
  0.12.0 → 0.13.0, together because COSE re-exports the codec.
  - COSE now copies byte arrays on input and on every public read, freezes
    messages, keys and certificates, enforces `key_ops` and `alg`, checks
    X.509 path length, name constraints and critical extensions, applies
    parse limits and wraps codec failures in `CoseError`. ChargyCore catches
    no `CborError`, changes no parsed message in place and sets no `key_ops`.
    Only one test compared a payload with a Node `Buffer` view and now
    compares bytes.
  - The codec refuses JavaScript numbers that are not safe integers and
    leaves a coverage factor of one out of the text. CBOR bytes, and with
    them signed records, are unchanged.
  - WWCP/POI 0.8.0 uses the same COSE and codec versions, so the tree
    holds one copy of each.
- Build-time: `@oozcitak/dom` 5.2.1, `@types/node` 26.6.12, `eslint` 10.17.0,
  `playwright` 1.66.0, `rimraf` 6.1.5, `vite` 8.4.3. TypeScript stays on 6.0:
  TypeScript 7 has no compiler API in its main export, and `typescript-eslint`
  8.75 supports TypeScript below 6.1 only.


## [0.22.2] - 2026-12-09

### Security

- **Only 0.22.2 and later are supported for security updates** (`SECURITY.md`).
  Earlier versions show a forged EDL40, PCDF or BSM reading in a charge
  transparency record read as JSON as validly signed (below) and get no
  backport.
- **EDL40 and PCDF readings are verified from their signed data, not from a
  status the record states (`EDL40Crypt01.VerifyMeasurement` in
  `src/EDL40.ts`, `PCDFCrypt01.VerifyMeasurement` in `src/PCDF.ts`):** both
  verifiers used to take the `validationStatus` of the reading's document as
  the reading's result. For a record read as CTR JSON that status comes from
  the file, so a changed meter value, or a document whose signature does not
  verify, was shown as a valid signature. They now parse the document's `raw`
  signed data again, verify its signature with the document's key, and
  require the reading shown (time, value, meter status, pagination, OBIS code
  and unit) to be one the document signs; otherwise the reading is
  `InvalidMeasurement` or `InvalidSignature`. A document without `raw` is
  `Unvalidated`. The document's derived fields (hash, signature, status) are
  replaced by those found now.
- **A BSM reading's displayed value must be the signed RCR
  (`BSMCrypt01.VerifyMeasurement`):** the signature covers RCR and the other
  snapshot fields, but not the separate `value` that is shown. The import
  compares them; a record read as CTR JSON was not compared. A different
  value is now `InvalidMeasurement`.

### Fixed

- **OCMF sessions read as CTR JSON are verified again (`OCMFv1_x.VerifyMeasurement`
  in `src/OCMF.ts`):** since 0.21.1 they were `Unvalidated`, although every
  reading still carries its original OCMF document. A reading without a result
  of this run is now verified from its `ocmfDocument.raw` with the document's
  public key, the same way the import does, and must be a reading that document
  signs, with the same OBIS code, unit and current type; a reading that does
  not match is `InvalidMeasurement`, and the session as well. A reading without
  an original document stays `Unvalidated` and shows no result, as in 0.21.1.
  An application that exports a verified OCMF record and opens it again gets
  the same verdict as for the original.
- **Every OCMF reading shows the pagination counter of its own document:** a
  session of several signed OCMF documents showed the counter (`PG`) and
  transaction type of the first document on all readings. Each reading now
  carries the values of the document that signs it. Every document of a
  session must therefore have a valid `PG` (`T` or `F` and a number), as OCMF
  requires; before, only the first document's was checked, and a session
  whose later documents have none or a malformed one is now
  `InvalidSessionFormat`.


## [0.22.1] - 2026-12-09

### Internal dependencies

- `@vanaheimr/cose` 0.15.1 → 0.16.1. COSE now verifies Ed25519 strictly by
  RFC 8032 instead of ZIP-215, as ChargyCore's own EdDSA verification already
  does; every signature an RFC 8032 signer makes still verifies. It also adds
  the ML-DSA-44 + Ed25519 composite of RFC 10073, which ChargyCore does not
  use yet. 0.16.0 is skipped: its declarations referred to the `NodeJS`
  namespace and broke the packed-consumer type check.


## [0.22.0] - 2026-12-09

### Changed

- **BREAKING — Ed25519ctx needs a non-empty context (`assertRawEdDSAOptions` in
  `src/SignatureCrypto.ts`):** signing or verifying with `Ed25519ctx` without a
  `context`, or with an empty one, now throws a `TypeError`. A signed JSON
  message whose `Ed25519ctx` signature carries no `context`/`contextHEX`
  verifies as `InvalidSignature`.
  - *Why:* RFC 8032 says the Ed25519ctx context should not be empty, and
    `@noble/curves` 2.5.0 rejects an empty one. The check in ChargyCore gives
    the same, clear message whichever `@noble/curves` version is installed.
  - *Migration:* pass a non-empty `context` (for example
    `"ChargyCore/session-signature/v1"`), or sign with `Ed25519` if no
    domain separation is wanted. Signatures that were made with an empty
    context can no longer be verified.
- **`IsAChargeTransparencyRecord` checks the record's shape:** `chargingSessions`
  must be an array of objects with a string `@id`; `begin` and `end` are
  optional but must be strings when present. A record-level `begin` is no
  longer required.

### Fixed

- **A malformed charge transparency record is reported instead of imported
  (`src/chargy.ts`):** a JSON file with the CTR `@context` whose
  `chargingSessions` is missing, not an array, or holds sessions without a
  string `@id`, or whose `begin`/`end` is not a string, now ends as
  `InvalidSessionFormat`. In a batch import it lands in `invalidDataSets`
  under its file name, and the valid records are still merged. Before, such
  a file was taken as a CTR as it was. This holds for a CTR `@context` given
  as a string and as an array.

### Internal

- The nightly `npm audit` summary moved to `scripts/summarize-npm-audit.mjs`,
  with tests in `tests/build/npm-audit-summary.test.js`. It checks that the
  report is complete and consistent and that npm finished, and reports an
  audit that could not be read as unavailable instead of as a clean result.

### Internal dependencies

- The Noble cryptography stack moved to `@noble/curves` 2.5.0,
  `@noble/hashes` 2.5.0 and `@noble/post-quantum` 0.8.0, again together:
  `@noble/post-quantum` 0.7.1 pins curves and hashes to exactly 2.4.0, and
  0.8.0 pins them to exactly 2.5.0. `@noble/ciphers` is no longer a
  dependency of `@noble/post-quantum`.
- `@vanaheimr/cose` 0.15.0 → 0.15.1, which asks for `@noble/post-quantum`
  `^0.8.0`. 0.15.0 still wanted `^0.7.1` and so brought its own nested copies
  of post-quantum 0.7.1, curves 2.4.0 and hashes 2.4.0. Now every Noble
  package is installed once.
- Build-time: `@oozcitak/dom` 3.0.1, `typescript-eslint` 8.75.0, `vite` 8.4.2.

### Security

- **Only 0.21.1 and later are supported for security updates** (`SECURITY.md`).
  0.18.x to 0.21.0 trust the verification results stored in a charge
  transparency record read as JSON (see 0.21.1) and get no backport.


## [0.21.1] - 2026-12-05

### Security

- **A charge transparency record read as JSON no longer brings its own
  verification results along (`withoutStoredReadingResults` in `src/chargy.ts`):**
  the `result` a reading carries in the file is dropped when the record is
  read, so that a reading's result is always what this library found.
  - *Why:* the OCMF session verifier takes a reading as verified by the OCMF
    document it was read from and only collects the reading's result. A CTR
    JSON with an OCMF session whose readings said
    `"result": { "status": "ValidSignature" }` — with no signature, no key and
    no OCMF document at all — therefore verified as `ValidSignature`. Readings
    no verifier gets to, in a session that names no signature format (the
    station readings of the CTR-EV fixtures) or in a measurement with a single
    value, displayed the stored result as well.
  - Records the parsers produce (OCMF, SAFE XML, Alfen, …) keep the results
    they verified while reading. An OCMF session handed over as CTR JSON is now
    `Unvalidated`: it has nothing that could be verified.


## [0.21.0] - 2026-12-04

### Changed

- **BREAKING — Links inside a verified record are no longer enumerable
  (`setInternalReference` in `src/interfaces/chargyLib.ts`):** the links the
  core adds while verifying are now non-enumerable properties. That covers
  `chargingSession.ctr` and `chargingSession.method`, `measurement.chargingSession`,
  `measurementValue.measurement` and `measurementValue.method`, and
  `EVSE.chargingStation`, `meter.EVSE` and `meter.chargingStation`. They
  are read and written as before, but `JSON.stringify`, object spread and
  `Object.keys` no longer see them.
  - *Why:* as ordinary properties, they made every verified record cyclic.
    Through `method` (verifier → `Chargy` → current record), every reading
    also carried the whole record again. A cycle-tolerant serialiser turned
    `KEBA_container.xml` (285 readings) into 238 MB, and the DesktopApp's
    HTTP API timed out on it after 30 s. Now it is 771 KB, and plain
    `JSON.stringify` works on every result of the test corpus; it threw on
    148 of 241 before.
  - *Migration:* code that copies a reading with `{ ...value }` and then hands
    the copy to `BuildMeasurementDetails()` must carry the link along
    explicitly: `{ ...value, measurement: value.measurement }`.

### Fixed

- **SVG QR codes in browsers (`src/qrcode/browser.ts`):** an SVG with nothing
  but a `viewBox` (such as `ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.svg`,
  101 × 101 modules) was drawn at its default size, too small for jsQR, and
  could not be read in Chromium, Firefox or WebKit, although Node read it. The
  browser adapter now rasterises SVGs like the Node adapter: at no less than
  1024 pixels (at most 4096), on a white background. SVGs are recognised by
  MIME type or, without one, by content. Covered by a new Chromium test in
  `tests/browser/browser-entry.test.js`.
- **Empty default XML namespace in Firefox (`src/chargy.ts`):** for
  `<values xmlns="">` Firefox's `lookupNamespaceURI(null)` returns `""` instead
  of `null` (DOM specification, Chromium, WebKit, Node). That sent the file down
  a separate `case ""` branch, which also handed *valid* SAFE results to the
  XML container parser, so `SAFE-Testdata-02_emptyXMLNamespace.xml` was
  rejected as `InvalidSessionFormat` in Firefox only. An empty namespace is now
  treated as no namespace, and the divergent branch is gone. Covered by a test
  that reproduces Firefox's behaviour in `tests/SAFE.tests.ts`.


## [0.20.0] - 2026-12-03

### Added

- **CTR-EV Vehicle Verification & Metrological Extensions (`src/EVSignaturePolicy.ts`, `src/EnergyQuantities.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVClockAlignment.ts`, `src/EVMeasurementVerification.ts`, `src/EVConfirmationVerification.ts`, `src/ScheduledReadingVerification.ts`, `src/EVReconciliation.ts`, `src/EVDualCTRMerge.ts`, `src/interfaces/IChargeTransparencyRecordEV.ts`):**
  - Pinned-key JCS signature profile v1 (`documentation/CTR_EV_JCS.md`) with strict `signatureContext` binding, `keyId`/`subject`/`certificateRole`/`keyUsage` authorization, and whitelisted `excludedProperties`.
  - Exact joule-based energy arithmetic (`src/EnergyQuantities.ts`) with case-sensitive SI prefix handling (`mWh` vs. `MWh`, `mJ` vs. `MJ`) and uncertainty propagation.
  - Schema-path-enforced Metrological CBOR (CBOR Tag 44252) encoding/decoding (`encodeEVObjectToMcbor`, `decodeMcborToEVObject`, `EVMcborValidationError`), explicit JCS round-trip contract (`jcsSignaturePolicy`: `"strict"` | `"stripSignatures"` | `"allowRewrite"`), and hardened `COSE_Sign1` + RFC 9338 `CounterSignatureV2` verification (`verifyEVObjectCose`, supporting embedded and detached payloads, structured per-countersignature reporting, and fail-closed handling of malformed headers).
  - Clock-step segmentation & uncertainty-bounded clock alignment (`src/EVClockAlignment.ts`), EV confirmation `rawPayloadHash` verification across OCMF / OCMF-PAYLOAD / EDL40 / PCDF (`src/EVConfirmationVerification.ts`), scheduled reading verification (`src/ScheduledReadingVerification.ts`), documented charge/discharge reconciliation balance equations (`src/EVReconciliation.ts`), and conflict-preserving dual-CTR reconciliation (`src/EVDualCTRMerge.ts`).
- **Frozen CTR-EV golden fixtures & simulated 40-minute DC charging sessions (`tests/fixtures/CTR-EV/`, `tests/EVGoldenFixturesAndCoverage.tests.ts`):**
  - Includes end-to-end signed CTR-EV, dual-CTR conflict originals, frozen binary `COSE_Sign1` + RFC 9338 countersignature (`confirmation-countersigned.cose`), and two 40-minute simulated DC fast-charging sessions (20 samples / 18 intermediate readings, tapering power curve, variable EV heating auxiliary load, 10-minute clock comparisons, and 20 signed EV confirmations — both regular winter charging and station-overbilling anomaly).
  - Adds 150 seeded COSE/mCBOR fuzz mutations and prototype-pollution checks in `tests/AdversarialSecurity.tests.ts`, plus signed CTR-EV verification in the packed `NodeNext` and Chromium browser consumers.
- **9 new CTR-EV branch-coverage CI gates (`vitest.config.ts`):**
  Raises the total number of enforced per-file branch-coverage gates in CI from 13 to **22** (13 core crypto/trust modules at 82–95 % + 9 CTR-EV/mCBOR/COSE modules at 72–85 %).
- **Bilingual Audit Guide (`documentation/AUDIT.md`, `documentation/AUDIT.de.md`):**
  Provides complete English and German audit guides covering EU MID / PTB, EU CRA, EU NIS2, CTR-EV / mCBOR / COSE, and root-graph SBOM verification.

### Changed

- Updated dependencies including `@vanaheimr/cose` `0.15.0`, `glob` `14.0.7`, `cross-spawn` `7.1.2`, and `minimatch` `11.0.10`.
- Made `GITHUB_STEP_SUMMARY` output in `scripts/compare-cross-os-builds.mjs` opt-in via `--github-summary`.
- Included `documentation/CTR_EV_JCS.md` in the published npm package `files` list.

### Fixed

- **Root-graph SBOM resolution & spec-compliant hash identifiers (`scripts/generate-sbom.mjs`):**
  Resolves runtime and optional dependencies by traversing the dependency graph from root `package.json` through `package-lock.json` (ensuring optional runtime packages such as `pngjs` are always included and linked to the root package), emits CycloneDX 1.6 (`SHA-512`) and SPDX 2.3 (`SHA512`) hash identifiers separately per specification, and validates both formats plus `SOURCE_DATE_EPOCH` determinism in `tests/build/bundle-conditions.test.js`.


## [0.19.2] - 2026-12-01

### Added

- **Adversarial security & parser hardening suite (`tests/AdversarialSecurity.tests.ts`):**
  Tests streaming BZIP2 decompression bomb aborts (> 50 MiB), lied STORED ZIP
  headers, duplicate and Unicode-escaped JSON keys in signed OCMF payloads,
  prototype pollution across JSON entrypoints, corrupted ZIP/TAR/PDF/QR/XML
  containers, and seeded fuzz mutations across ASN.1 DER, OCMF, Alfen, and PCDF.
- **OCMF & MeterKeyVerification branch-coverage suite (`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`):**
  Raises branch coverage for `src/OCMF.ts` to 88.8 % and
  `src/MeterKeyVerification.ts` to 88.0 %, enforcing 13 per-file branch-coverage
  gates (82–95 %) in `vitest.config.ts` and CI (`npm run test:coverage`).
- **Cross-OS reproducible build & tarball verification (`scripts/compare-cross-os-builds.mjs`, `npm run verify:cross-os`):**
  Extends `scripts/verify-reproducible-build.mjs` to hash all 13 published files
  plus the `npm pack` `.tar` and `.tgz` archives (`TARBALL-SHA256SUMS.txt`,
  `TARBALL-SHA512SUMS.txt`), adds Linux/Windows/macOS build and comparison jobs
  in `.github/workflows/ci.yml`, and guards LF-only / host-path-free build
  outputs in `tests/build/bundle-conditions.test.js`.
- **Expanded packed Chromium E2E browser consumer tests (`tests/browser/browser-entry.test.js`):**
  Verifies Alfen/SAFE XML, OCMF + public key, QR-PNG decoding, PDF/A-3 invoice
  attachment extraction (`pdfjs-dist` browser adapter), and Ed25519 / ML-DSA-65
  verification against the real packed npm tarball (7 Chromium tests).
- **Multi-regime audit guide (`documentation/AUDIT.md`):**
  Covers EU MID / WELMEC 7.2 / PTB-A 50.7, EU CRA (Annex I, Art. 14/24 & Annex VII),
  and EU NIS2 (Art. 21 & Art. 23 for CPO/operator supply-chain audits), plus a
  formal Threat Model & Trust Boundaries section, PTB-Freeze change classification,
  and transparent disclosure of known boundaries.

### Changed

- Raise the charging-session energy plausibility threshold in `validationRules.json`
  from `500 kWh` to `1500 kWh` to accommodate heavy-duty e-truck (MCS) charging
  sessions without false plausibility warnings.
- Mark already-scaled measurement values explicitly (`IMeasurement.alreadyScaled`)
  in `src/EDL40.ts` and `src/PCDF.ts`, parse BSM energy values with `Decimal`,
  and check BSM `phenomena` energy deltas as well as negative energy deltas
  (`InplausibleMeasurement`) in `src/chargy.ts`.

### Fixed

- **Strict disjoint 64-bit serialization (`SetUInt64D` / `SetInt64D`):**
  Restrict `SetUInt64D` strictly to `[0, 2^64 - 1]` and add `SetInt64D` strictly
  for `[-2^63, 2^63 - 1]` (`src/interfaces/chargyLib.ts`), switching `src/Alfen.ts`
  to `SetInt64D` and failing closed (`InvalidMeasurement`) on out-of-range values
  in `Alfen`, `EMHCrypt01`, and `GDFCrypt01` to prevent `-1` vs. `2^64 - 1`
  signature-reconstruction collisions.
- **Strict duplicate JSON key rejection in OCMF (`parseJSONWithoutDuplicateKeys`):**
  Reject duplicate and Unicode-escaped duplicate keys in both OCMF payload and
  signature JSON objects (`src/interfaces/chargyLib.ts`, `src/OCMF.ts`).
- **Streaming BZIP2 size cap & STORED ZIP header bounds (`src/chargy.ts`):**
  Abort oversized `.bz2` archives mid-decompression via a bounded streaming
  writer (`decodeBzip2WithinLimit`) and reject STORED ZIP entries whose declared
  size exceeds remaining archive bytes.
- **Fail-closed PDF/A-3 loading (`src/chargy.ts`):**
  Catch corrupted/truncated PDF errors inside `importPdfJs()` / `getDocument()`
  so malformed PDFs fail closed without unhandled rejections.
- **Meter-key conflict detection on merge (`src/chargy.ts`):**
  Detect conflicting `publicKeys` for the same `energyMeterId` in
  `RecordIndex.addMeter()`, fail closed on lookup, and record a conflict error.


## [0.19.1] - 2026-11-30

### Fixed

- Concurrent imports on one Chargy instance keep each record and its meter lookups together. The public device lookups reflect the last completed record.
- Alfen reads the signed scale byte and preserves 64-bit meter readings when rebuilding signature input. The energy rule compares the decimal difference in the configured unit and accounts for formats that already provide scaled values.
- Batch imports and explicit CTR merges preserve embedded public keys, contracts and tariffs, retain independent result arrays, and compare session boundaries across UTC offsets.
- The public ESM package provides bundled NodeNext-compatible declarations. The package test compiles and runs a Node consumer and verifies a signed SAFE XML session in Chromium without application-provided globals.


## [0.19.0] - 2026-11-29

### Added

- **DOM-free measurement detail model (`src/MeasurementDetails.ts`):** Introduce
  `ACrypt.BuildMeasurementDetails()` and `IMeasurementDetailModel` so all
  legally relevant verification verifiers return pure structured data instead
  of mutating or constructing HTML DOM nodes (strict WELMEC 7.2 / PTB-A 50.7
  separation between `ChargyCore.TS` and `ChargyGUI.TS`).
- **Zero-dependency strict ASN.1 DER decoder (`src/ASN1.ts`):** Strict DER
  parsing for SubjectPublicKeyInfo, OIDs, BIT STRINGs, and ECDSA `(r, s)`
  signatures, rejecting indefinite lengths, non-minimal length encodings,
  non-canonical integers, and trailing bytes.
- **PTB / EU MID & EU CRA audit guide and supply-chain tooling:**
  - Dedicated audit guide in `documentation/AUDIT.md` covering software
    separation boundaries, traceability matrix, cryptographic inventory,
    and EU CRA Annex I mapping.
  - Zero-dependency SBOM generator (`npm run sbom`, `scripts/generate-sbom.mjs`)
    producing CycloneDX 1.6 (`artifacts/sbom.cdx.json`) and SPDX 2.3
    (`artifacts/sbom.spdx.json`) with `SOURCE_DATE_EPOCH` determinism.
  - Deterministic two-pass reproducible build and checksum verifier
    (`npm run verify:reproducible`, `npm run checksums`,
    `scripts/verify-reproducible-build.mjs`) integrated into CI
    (`.github/workflows/ci.yml` `supply-chain-audit` job).
- **Security policy (`SECURITY.md`):** Document vulnerability reporting
  channels (GitHub Private Vulnerability Reporting), disclosure timelines,
  and supported versions.
- **Targeted core branch-coverage test suite (`tests/CoreBranchCoverage.tests.ts`):**
  Systematic tests covering manipulation, boundary, and error paths across
  `ASN1`, `SignatureCrypto`, `secp224k1`, `CryptoUtils`, `DocumentSignatures`,
  `LiveLinkPublicKeys`, `PCDF`, `SAFE_XML`, and `BuildMeasurementDetails`
  across all supported charge transparency formats.

### Changed

- **BREAKING — Strict DOM-free `Chargy` core (WELMEC 7.2 / PTB-A 50.7):**
  - `new Chargy(...)` no longer accepts a `showPKIDetails` callback parameter
    or produces DOM elements.
  - All `ACrypt` subclasses implement `BuildMeasurementDetails()` instead of
    `ViewMeasurement()`.
  - Presentation helpers (`GUI`, `CreateDiv*`, `openFullscreen`,
    `closeFullscreen`, `jsonPrettyPrinter`) have moved out of `ChargyCore.TS`
    into the separate `@open-charging-cloud/chargy-gui` package.
- Replace legacy `elliptic`, `@types/elliptic`, `asn1.js`, and `moment`
  dependencies with `@noble/curves` (including legacy `secp192r1` /
  `secp192k1` / `secp224k1` verification), `src/ASN1.ts`, and standard
  `Intl` / `Date` utilities.
- Include `SECURITY.md` and `documentation/AUDIT.md` in published npm package
  files.
- Update Vitest and its browser, Playwright, coverage and UI packages to 5.1.0.
- Update architecture and container documentation
  (`documentation/SoftwareArchitecture.md`, `documentation/PTBContainer/README.md`,
  `README.md`).

### Removed

- Remove `elliptic`, `@types/elliptic`, `asn1.js`, and `moment` dependencies.
- Remove DOM/GUI rendering layer (`src/GUI.ts`, `ViewMeasurement`,
  `CheckMeterPublicKeySignature` and `showPKIDetails` hooks) from the legally
  relevant core.
- Remove unused `src/OIDs` file and duplicate `LiveSessionContinuity` re-export
  in `src/index.ts`.

### Fixed

- Validate BSM numeric fields against the snapshot model before reconstructing
  signatures: check unit codes and labels, scale factors and integer ranges,
  and reject missing or duplicate numeric fields. Preserve valid exports with
  implicit zero scales on unscaled fields and retain per-snapshot energy/power
  scaling, including negative exponents and signed power values.
- Include `signatureCheck` badge in `PCDFCrypt01.BuildMeasurementDetails()` so
  PCDF measurement detail views consistently expose verification status.
- Fix `JSONLDObject` interface (`"@context": string | unknown[]`) and add
  `!Array.isArray(value)` guard in `isJSONLDObject()`.
- Add defensive `undefined`-measurement/result guards in
  `AlfenCrypt01.VerifyMeasurement()` and
  `AlfenCrypt01.BuildMeasurementDetails()` (matching `EMHCrypt01` and
  `PCDFCrypt01`).

### Security

- Eliminate the unpatched `elliptic` vulnerability advisory by removing
  `elliptic` completely and migrating all legacy ECDSA verification to audited
  `@noble/curves`.
- Harden archive decompression (`ZIP`, `tar`, `gzip`, `bzip2`) with explicit
  resource limits (`MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`, nesting
  and path-traversal checks) to mitigate decompression bombs and archive DoS.
- Enforce strict ASN.1 DER validation in `src/ASN1.ts` against signature
  malleability and non-canonical SPKI/DER inputs.

### Migration

- Applications rendering measurement verification details in HTML should
  migrate from `ChargyCore.TS` DOM helpers to `@open-charging-cloud/chargy-gui`
  (or render `IMeasurementDetailModel` returned by
  `measurementValue.method.BuildMeasurementDetails(measurementValue)` directly).
- Remove the `showPKIDetails` argument when calling `new Chargy(...)`.
- Remove any imports of `GUI`, `CreateDiv*`, `openFullscreen`,
  `closeFullscreen`, `jsonPrettyPrinter`, or `ViewMeasurement` from
  `@open-charging-cloud/chargy-core`.


## [0.18.0] - 2026-11-02

Includes the shared trust-integration APIs previously supplied as the unpublished
0.17.1-dev.0 development candidate, together with the dependency updates below.

### Added

- Caller-authorized OCMF meter-key verification through
  `verifyOCMFSessionWithMeterKey`, including signed meter/EVSE identities,
  original container-key conflicts, displayed-reading consistency and support
  for a single start reading. Cryptographic details report each reading's result.
- Historical original-document verification through
  `verifyHistoricalOCMFSession`, selecting the unique caller-authorized key
  covering each document's signed measurement timestamps.
- Original start-price context extraction, explicit start-document verification
  and exact decimal comparisons for unconditional gross Bonner tariff-text rates:
  `readOCMFSessionPriceContext`, `verifyOCMFPriceStart` and
  `compareOCMFPriceRates`. Price assertions, rate consistency, publication and
  customer agreement remain separate claims.
  `readOCMFSessionPriceContext.allTariffTexts` discovers the original tariff
  texts; compare them only after their meter signatures and associations pass.
- Original cumulative live-envelope parsing and continuity checks through
  `readLiveSessionDocument` and `verifyLiveSessionTransition`, plus document
  signature verification with explicitly supplied keys.
- Independent CPO live-document authority through
  `verifyLiveSessionAuthority`. Embedded keys and document-key continuity do
  not authorize the initial CPO signer; subsequent envelopes require both
  independent authority and the previous document's signed key list, including
  an old/new co-signed bridge for key rotation.

### Changed

- Update COSE to 0.12.0, Metrological CBOR to 0.12.0, file-type to 22.3.0,
  PDF.js to 6.5.438, Canvas to 1.1.0, Node.js types to 26.6.6, ESLint to
  10.14.0, globals to 17.14.0, and typescript-eslint to 8.72.1. Refresh
  compatible transitive dependencies; TypeScript remains on 6.0.3 and PDF.js
  remains pinned to an exact version.

### Fixed

- Exclude generated `artifacts/` output from ESLint so release consumer smoke
  checks do not cause `npm run verify` to fail.

### Security

- Apply npm overrides for minimatch and rimraf's glob dependency in the
  development tooling, using minimatch 11.0.3 and glob 14.0.3 to address their
  denial-of-service advisories. Remove these temporary overrides once the parent
  packages accept patched versions.
- Update brace-expansion to 5.0.12 to address denial-of-service advisories.
  After `npm audit fix`, only the elliptic advisory remains, with no available
  fix.


### Migration

- The new verification APIs are additive. The minimum runtime remains Node.js
  22.18; the package remains ESM with separate browser and Node.js bundles.
- Core has no dependency on WWCP POI. Applications verify POI evidence with
  their currently authorized trust policy and pass explicit bindings or CPO
  keys to Core. Imported JSON, archived success flags and embedded keys never
  grant that authority. Reread local authorization after asynchronous work.
- The meter-key handoff and historical pilot support P-256/OCMF; this does not
  limit the algorithms supported by the existing standalone OCMF verifier.
  Signed timestamps do not independently prove actual measurement time.
- Consumers importing COSE or Metrological CBOR directly should align both
  dependency ranges with ^0.12.0. Update PDF.js worker assets to match the
  pinned PDF.js version when updating the application.


## [0.17.0] - 2026-10-24

### Changed

- **Node.js 22.18 is now the minimum supported version.** CI and nightly runs
  test this minimum alongside Node.js 24 and 26.
- Update dependencies, including Moment 2.31.0, PDF.js 6.4.299, Canvas 1.0.13,
  Playwright 1.64.1, Vitest 5.0.5, Vite 8.3.5, and tsup 9.0.0. PDF.js remains
  pinned to an exact version; TypeScript stays on 6.0.3 for compatibility with
  typescript-eslint.

### Fixed

- Rasterize SVG QR codes at sufficient resolution in Node.js so SVGs without
  explicit dimensions remain readable with the updated Canvas renderer.

- **A live link key that is not hexadecimal was left out without a word.**
  `TryToParseLiveLinkMeterValues()` only collected keys whose `encodings` end in
  `hex`, so the readings a `base64` or COSE key signed then failed against the
  remaining keys as if their signatures did not match. Such a key is now read,
  and one that still cannot be read is reported: a reading no readable key
  verified gets that key's status - `UnknownPublicKeyFormat`, or
  `InvalidPublicKey` for a value that does not decode - with the reason, unless
  it failed for a reason no key would have changed, and the record carries one
  error per unreadable key.

### Added

- **`readPublicKey()` and `readLiveLinkPublicKey()`** read a key by its
  `encodings` pipeline: `hex`, `base64`, `base64url` and `PEM` text; a
  `SubjectPublicKeyInfo` or raw key as it is, an EdDSA or ML-DSA one unwrapped
  to the raw octets its verifier takes; a `COSE_Key` through `@vanaheimr/cose`,
  an EC2 key becoming the `SubjectPublicKeyInfo` of its curve and an OKP or AKP
  key its raw octets; an `ECPoint` wrapped with the curve its `algorithm` names.
  A hexadecimal key is passed on byte for byte as before. The document
  signatures read keys the same way, so a COSE key has a key id and can sign a
  live link.

- **`Verification_COSEKeyCurveNotExpressible`**, exported as
  `COSECurveNotExpressible`, for a COSE key whose `crv` is missing, unregistered
  or private use. The IANA "COSE Elliptic Curves" registry has no secp192r1,
  secp192k1 or secp224k1, so a key on those curves has no COSE form and travels
  as a `SubjectPublicKeyInfo`; the format README says so next to the encodings
  it lists.


## [0.16.1] - 2026-09-09

### Added

- **A signed log message is verified, not merely carried.** A legally relevant
  log message may sign itself, and reading a live link now checks those
  signatures alongside the document's own. The two prove different things: the
  document signature says the message has not been changed since the operator
  collected it, the message signature says the grid operator is who asked for
  the constraint. Changing a message breaks both, since the document covers the
  message - what only the message's signature survives is an operator who
  re-signs the document around a forged constraint, which produces a document
  that verifies as a whole while the grid never asked for anything.

  `verifyEmbeddedSignatures(message, liveLink)` is exported for it: the
  signatures sit on the message, the keys to check them and the
  `keyIdGeneration` belong to the enclosing document, so the two objects are
  passed separately. The message is canonicalized on its own, exactly as a
  document is.

  Nothing here refuses a document. A changed message, one signed with a key the
  document does not list, and one carrying no signature at all are each reported
  as a graded warning and change nothing else. There is deliberately no
  `signatureVerification` written onto the message: that would change the very
  bytes its signature covers.

- **`collectDocumentPublicKeys()` also collects `gridOperator.publicKeys`.**
  A grid operator signs the constraints it sends rather than the document
  carrying them, so its keys were listed in the fixtures and reachable by
  nothing. The five new `LogMessageSignature_*` warning texts are in `i18n.json`.

- **`TT` may record a tariff change.** A Bonn tariff text names one tariff,
  which is all a document needs until the tariff changes - and OCMF clearly
  expects that it can, because it reserves a reading reason for exactly that
  case. So this extends the format: `TT` carries the tariffs that have metered
  something so far, separated by a vertical bar and in the order they took
  effect.

      001;EUR;0;35;0;0
      001;EUR;0;35;0;0|001;EUR;0;25;0;0
      001;EUR;0;35;0;0|001;EUR;0;25;0;0|001;EUR;0;35;0;0

  The last entry is the tariff in effect, the ones before it are the history
  that led there, and the list only grows - so the newest document carries the
  whole history and no earlier one is needed. The entries are tariff periods
  rather than distinct tariffs: a tariff that comes back is written again,
  which is why the base price appears twice above. A session whose tariff never
  changes writes a list of one, byte-identical to the single-tariff form.

  `parseOCMFBonnTariffTexts()` reads the list, `parseOCMFBonnTariffText()` one
  entry. The vertical bar is also the OCMF envelope separator, but `TT` sits
  inside the JSON payload, which is read by tracking the brace depth rather
  than by splitting on bars; a reader that does split must take the payload
  between the first and the last bar.

- **The OCMF-Test-01 series states its tariffs and marks the changes.** The
  session has three tariff periods - the base energy price, the lower one for
  the minute the grid limits the power, and the base price again - and every
  document now carries the history up to its last reading. The two readings at
  the ends of the limit carry `TX` = `T`, the OCMF reading reason for a tariff
  change, so where the tariff changed and what it changed to are stated in
  agreement with each other.

### Fixed

- **A tariff change split a charging session in two, and silently lost half of
  it.** `TT` was part of the key OCMF documents are grouped by, so the
  documents before and after a tariff change formed two groups - and
  `TryToParseOCMFDocuments()` returns only the first of them. Every reading
  metered under a later tariff was parsed and then dropped without a word: for
  the OCMF-Test-01 series, seven of thirty-three signed meter values. `TT` is
  no longer part of that key. That only the first group is returned at all
  remains as it was, and is worth revisiting separately.

- **Merging charge transparency records dropped the grid operators.** The merge
  enumerates every top-level array by hand, and `gridOperators` was added to
  `IChargeTransparencyRecord` in 0.16.0 without being added there - two records
  merged into one lost a party, silently. A test now merges two records and
  checks that both survive.


## [0.16.0] - 2026-09-08

### Added

- **A grid operator is a party to a charging session.** When the grid asks a
  station to charge more slowly, the session's power drops for a reason that is
  neither the car's nor the station's, and without the constraint and the key
  it was signed with that dip is indistinguishable from a fault. `IGridOperator`
  carries the identity and the keys to tell the two apart: a charging station
  operator minus everything about charging infrastructure, because a grid
  operator runs no pools, stations or tariffs. `@id` is all it requires. A live
  link names one in `gridOperator`, a charge transparency record several in
  `gridOperators` - a live link describes one ongoing session, a record may
  span several grids.

- **`signGridPowerConstraints` is the key usage a grid operator signs under.**
  It joins `signCTRs` for whole records and `signMeterValues` /
  `signEnergyMeterValues` for readings. A constraint is signed with every key
  the operator holds for that usage, so a verifier supporting either algorithm
  can check it.

- **The OCMF-Test-01 series carries a power constraint.** It is now a five
  minute session in 35 documents instead of a three minute one in twenty, and
  the grid operator limits the charging power to 6 kW for one minute in the
  middle of it. The constraint is a `legallyRelevantLogMessage` signed by
  `DE*VEN` under `signGridPowerConstraints` with one ECDSA and one Ed25519 key,
  the meter takes an extra reading where it begins and where it ends, the power
  in between stays below the limit, and the charging periods are cut at both
  ends of it - which is the whole point of the fixture: a dip in the curve with
  a signed explanation next to it. The generator gained
  `OCMF-Test-01__LRLMs.json`, the log messages whose times are relative to the
  start reading, and `--log-messages` / `--no-log-messages` to steer them.

- **Every optional property of the live link document may now be explicitly
  `undefined`.**
  Under `exactOptionalPropertyTypes` a bare `?:` means the property may be
  omitted but not set to `undefined`, which made building a live link from
  optional sources need a conditional per property. `description`, `timeSource`,
  `chargingStationOperator`, `chargingStation`, `chargingSessionId`,
  `eMobilityProvider`, `contract`, `warnings` and `signatureVerification` now
  say `| undefined` like their neighbours already did.

### Fixed

- **The live link documentation described a format two releases old.** Every
  one of these would have produced a document the current code turns away, and
  the format documentation is where a producer looks first:

  - The TOTP configuration was documented as `initialSharedSecret`, renamed to
    `sharedSecret` in 0.15.0. `isTOTPConfig()` requires the new name, so a
    transport copied from the documentation failed `isLiveTransport()` and was
    dropped by a filtering reader without a word - the same failure 0.15.1
    fixed in the fixtures, still sitting in the prose.
  - Transports named their endpoint in `url`, removed in 0.15.0. A transport
    copied from the documentation was well-formed and named no endpoint at all.
  - The minimal document had no `created` and was described as the smallest
    recognised live link. Since 0.15.0 it is not a live link at all:
    recognition requires `@context`, `created` and `liveTransports`, and the
    documentation still said `@context` alone decided it.
  - Reading a document was described as filling in a missing `created`. It
    stopped doing that in 0.15.0, because that timestamp recorded when the
    document was *read*.
  - The TOTP table listed two properties of seven and declared `timeStep`
    required, which it is not; the paragraph below it said the format does not
    specify a hash algorithm, digits or encoding, which it has since done in
    `hashAlgorithm`, `totpLength` and `alphabet`.
  - `refresh` was said to be validated by `IsAChargeTransparencyLiveLink()` and
    the point-of-use guards to include an `isTransport`. Both are
    `isLiveTransport()` now.

### Changed

- **The format documentation lists the properties a live link declares.** The
  interfaces grew in 0.14.0 and 0.15.0 without the documentation following, so
  `chargingSessionId`, `eMobilityProvider`, `chargingPeriods`,
  `legallyRelevantLogMessages` and `supportMessages` appeared nowhere, while
  nine properties that *are* declared were still listed as carried by the
  fixtures and unvalidated. That section now holds what it says: `@id`,
  `imageURLs` and the superseded `geoLocation` and `connector`.

- **An operator's `contact`, `support` and `privacy` are optional.**
  `IChargingStationOperator` had required all three since it was written, and
  `IGridOperator` inherited that when it took its shape. No document in the
  repository carries any of them, nothing validates them, and requiring them
  forced anyone building an operator in TypeScript to invent three properties
  the format's own fixtures do without.

- **The fixtures write an operator's `name` as the `I18NString` it is typed
  as.** The template said `"GraphDefined"` and `"Vanaheimr Electric"` where the
  interfaces say a language-tag-to-string object, so the one document meant to
  show the format did not follow it. It is `{ "en": ... }` now, and the series
  is regenerated.

- **`ILegallyRelevantLogMessage` names its `text` before its `data`.** The
  message comes before the payload that qualifies it, the way `ISupportMessage`
  already had it.

- **`CTR_Format.md` lists `gridOperators`** among the top-level properties of a
  charge transparency record.

- **Two live link tests no longer spell out what the generator regenerates.**
  One asserted `created` to be a fixed timestamp and one the meter values to
  number twenty; both are properties of the moment the fixture was generated
  and of the session parameters, so both broke the first time the series was
  regenerated. They now compare `created` against what the document itself
  states - which is the actual assertion, that reading neither fills in nor
  replaces it - and count the OCMF documents rather than naming a number.


## [0.15.1] - 2026-09-07

### Fixed

- **`isTOTPConfig()` rejected every TOTP configuration that named its hash
  algorithm.** It asked for a number where `TOTPConfig.hashAlgorithm` is a
  string, so a transport stating `"SHA-256"` was not a transport any more.
  Nothing said so: `isLiveTransport()` simply returned false, and a reader
  filtering its transports through it dropped that one without a word. Only
  configurations leaving the property out were unaffected, which is why the
  fixtures did not catch it.

### Changed

- **The OCMF-Test-01 series still spelled the TOTP secret the old way.** The
  rename to `sharedSecret` reached the interfaces in 0.15.0 but not the
  fixtures, so `isLiveTransport()` dropped the websocket and the httpSSE
  transport of every document in it - the test data did not survive its own
  type guard. The template says `sharedSecret` now, and the series and
  `ChargeTransparencyLiveLink_1.json` are regenerated and re-signed from it.


## [0.15.0] - 2026-09-07

### Breaking

- **A live link is recognised by the three things every one of them has.**
  `IsAChargeTransparencyLiveLink()` requires the `@context`, a `created`
  timestamp and a `liveTransports` array; a document missing any of them is not
  a live link. Everything else stays unvalidated there - a malformed optional
  field, and a broken transport most of all, must not turn a document into an
  unrecognised one that then fails as an "unknown format". A transport is
  judged where the transports are read, not where the document is identified.

- **Reading a document no longer fills in a missing `created`.** It used to get
  the current UTC time, which recorded when the document was *read*. In a
  legally relevant document that is not what "created" means, and reading is
  not creating. A live link states its own timestamp, and one that does not is
  not a live link.

- **A transport names its endpoints in `urls`, and only there.** The singular
  `url` was the older spelling of the same thing, was never part of
  `ILiveTransport`, and `isLiveTransport()` no longer looks at it. A transport
  that carries only `url` is still recognised - an unknown property is not an
  error - but it names no endpoint, so there is nothing to show and nothing to
  poll. The fixtures, the format documentation and the tests all say `urls`.

- **`Transport` is now `LiveTransports`, `ITransport` is `ILiveTransport`, and
  `ITransportURL` is gone.** An entry of `urls` is either the URL itself or a
  `chargyInterfaces.IURL` carrying it alongside a `priority` and a `weight`.
  The type guard is `isLiveTransport()`; the top-level export keeps the name
  `isTransport`, so a consumer importing it from the package index sees no
  rename, while one reaching through the `ChargeTransparencyLiveLink` namespace
  has to follow.

- **`TOTPConfig` moved to `chargyInterfaces`, and `initialSharedSecret` is now
  `sharedSecret`.** It also gained `validityTime`, `totpLength`, `alphabet`,
  `timestamp` and `hashAlgorithm`, and `timeStep` became optional - the shape
  the TOTP library actually takes. `isTOTPConfig()` validates it, and
  `isLiveTransport()` calls it, so a transport still spelling the secret the
  old way is dropped along with its TOTP.

- **The top-level `IURL` is a different type now.** `chargyInterfaces.IURL` -
  a `url` with an optional `priority` and `weight` - is what the name resolves
  to when it is imported from the package index; the JSON-LD document with the
  `@context` of `URLContext` is `SimpleURL.IURL` and is no longer re-exported
  by name. The two guards keep them apart: `IsAURL()` judges the document,
  `isURL()` the transport endpoint. Code importing `IURL` from the index keeps
  compiling and means something else.

- **`IChargeTransparencyLiveLink` lost `imageURLs`, `geoLocation` and
  `connector`.** Images belong to whoever they show, so they hang off
  `IChargingStationOperator`, `IChargingStation` and the other things that have
  one; the position belongs to the charging station, and the connector to its
  EVSE. A document keeps saying all of it, one level further in.

- **`ILegallyRelevantLogMessage` moved from `IChargeTransparencyRecord` to
  `chargyInterfaces`,** where a live link can reach it as easily as a record
  can, and `isConnector()` moved to `chargyInterfaces` next to the `IConnector`
  it validates. Both keep their names at the package index; only the
  namespace-qualified paths change.

### Added

- **The interfaces name the quantities they carry.** A metrological value is
  text - `"22 kW"`, `"(230.00 ±0.12) V, k=2"` - because resolution and
  uncertainty are part of the reading and a number would drop both, so `Volt`,
  `Ampere`, `Watt`, `WattHour`, `Ohm`, `Meter`, `Second` and `Kelvin` are
  aliases of `MetrologicalText` rather than of `number`. `Timestamp`,
  `CalendarDate`, `LocalTime`, `ISO8601Duration`, `DurationSeconds`, `Degrees`,
  `LinkedDataContext`, `URL`, `UnitSymbol`, `DecimalScale` and
  `MeasurementMagnitude` do the same for the values that were plain strings and
  numbers before. They document meaning and do not validate syntax: parse at
  the serialization boundary before doing arithmetic.

- **A live link says what it is about, not only where to fetch it.** It may now
  carry its `timeSource`, `lastUpdated`, `updates` and `docRefIdGeneration`,
  the `chargingStationOperator`, `chargingStation`, `chargingSessionId`,
  `eMobilityProvider` and `contract` of the session, its `signedMeterValues`,
  `chargingPeriods`, `legallyRelevantLogMessages` and `supportMessages`, and
  the `keyIdGeneration` its signatures are read under. Most of it was already
  in the documents and read untyped; it is described now.

- **`@context` may be a list.** A document can name an extension context
  alongside this one, and is recognised as long as the list contains the live
  link context.

- **New shapes for what the documents already contained:**
  `IDocumentSignature` - the signature `verifyDocumentSignatures()` consumes -,
  `ISignedMeterValues`, `ITimeSource` with `ITimeServer`, `ISupportMessage`,
  `ILocalController`, `ITemperatureSensor` and `IMetrologicalCable`, the cable
  profile that states its length and resistance as quantity text without a
  second unit field.

- **The topology interfaces carry ids next to their objects.** A charging pool,
  station, EVSE or energy meter can name what it belongs to and what belongs to
  it by id - `chargingStationIds`, `EVSEIds`, `energyMeterIds`,
  `chargingTariffIds`, `temperaturSensorIds` and the singular counterparts -
  so a document may reference rather than nest. They also gained `imageURLs`,
  an operator gained a `name`, an EVSE a `powerType` and a `maxPower`, and a
  public key `keyUsage` and `encodings`.

### Changed

- **The OCMF-Test-01 fixture series is regenerated from its template and
  re-signed,** which the changed transport of every document required.

### Internal dependencies

- @types/node 26.4.1, eslint 10.10.0, globals 17.12.0, playwright 1.63.0 and
  typescript-eslint 8.69.0. The last of those extends
  `no-meaningless-void-operator` to expressions that are not calls, which
  caught the `void x;` idiom marking a parameter as deliberately unused. Those
  parameters now carry the underscore prefix `argsIgnorePattern` already
  covers, the way `_Context` always did.


## [0.14.4] - 2026-09-05

### Changed

- **An https transport without a `refresh` is polled at the default period.**
  Absent used to mean "do not poll"; it now means `defaultRefreshSeconds`,
  which is 10. An https transport exists to be asked, and a document that names
  one without saying how often still wants its readers to see what the session
  does next. A client is still expected to clamp what a document states.

- **`customHeaders` moved from `TransportHTTPS` to `ITransport`.** An https
  poll, the opening request of a server-sent event stream and the handshake of
  a websocket are all HTTP requests, and all three can face an endpoint that
  expects a header - so all three may state them, and all three are validated.
  A document that stated them on https alone is unaffected.

## [0.14.3] - 2026-09-05

### Added

- **An https transport can state the HTTP headers to send with it.**
  `TransportHTTPS.customHeaders` names them - an API key the operator's endpoint
  expects, a tenant selector - and a value is either the literal string to send
  or an object naming a `valueProvider` that computes it per request, because a
  one-time password would be stale the moment it was written into a document.
  Version 1.0 defines that shape, not the providers: what `"TOTP"` means needs
  an external profile, the same way the TOTP configuration does, and ChargyCore
  computes no values.

  Like `refresh`, the headers belong to `https` alone and are validated only
  there; on the other two transports the property is unknown like any other.
  `isCustomHeaders()`, `isCustomHeaderValue()` and
  `isCustomHeaderValueProvider()` are exported for point-of-use filtering. What
  HTTP itself requires of a name and a value is the sending client's business:
  a document says what it wants sent, it does not get to write the request.

## [0.14.0] - 2026-08-30

### Added

- **The signatures over a whole document are verified.** A charge transparency
  live link may be signed as a whole by its operator, and that signature is what
  ties the transport URLs and the listed public keys to whoever signed them.
  Until now the `signatures` array was carried around but never read. Every
  entry is checked now: the properties it excludes are removed, what remains is
  canonicalized and read as UTF-8, the key is resolved by the `keyId` the entry
  names - following the document's own `keyIdGeneration` - and the signature is
  verified with it. ECDSA over P-256, P-384 and P-521, Ed25519, Ed448 and
  ML-DSA-44/65/87 are understood.

  A key id is defined over the canonical `SubjectPublicKeyInfo` form of a key,
  no matter which form the document stores the key in. A key stored as bare key
  material - as Ed25519 keys usually are - is therefore wrapped before its id is
  computed: hashing the raw bytes would yield a different id for the same key,
  and the signature would look as though no key of the document had signed it.

- **`verifyDocumentSignatures()` and `collectDocumentPublicKeys()`** do this for
  any JSON document, for callers who want to check one without going through
  `DetectAndConvertContentFormat()`. Neither throws: a document that is
  unsigned, signed by an unknown key or signed badly is reported as such.

### Changed

- **A live link says what its signatures did, and stays usable either way.**
  `IChargeTransparencyLiveLink.signatureVerification` carries the outcome per
  signature, and anything short of "all valid" also adds a `warning`. None of it
  is fatal: an unsigned document, an unknown key and even a signature that
  demonstrably does not match are all warnings, never a reason to refuse the
  document. Its transports still work, and its signed meter values carry their
  own signatures, which are verified separately. The warnings are graded by what
  they actually say - that nothing was claimed (unsigned), that the claim cannot
  be judged here (unknown key, unsupported algorithm, malformed), or that the
  claim is demonstrably false (the signature does not match).

  Verification runs before anything is added to the document, because the
  signatures cover every property but their own: a timestamp defaulted into
  `created` first would become part of what is verified and would turn a good
  signature into a bad one.


## [0.13.0] - 2026-08-28

### Breaking

- **`IChargeTransparencyLiveLink.timestamp` is now `created`, and
  `transports` is now `liveTransports`.** The names now say what the properties
  are: the timestamp records when the link was created rather than some
  unspecified event, and the transports are the ones carrying the live data,
  which distinguishes them from any other transport a document may come to
  describe. `IsAChargeTransparencyLiveLink()` validates the new names, and a
  live link without a `created` timestamp gets the current UTC time in that
  property instead. There is no fallback to the old names: a document still
  using `timestamp` or `transports` is accepted by the type guard, because both
  properties are optional, but the values are ignored. Consuming code reading
  either property has to be updated, and so do stored documents.

### Added

- **`Chargy.TryToParseLiveLinkMeterValues()`** turns the `signedMeterValues` of
  a charge transparency live link into a verified charge transparency record.
  Until now that property was never read: the meter values were not parsed, not
  verified and not displayed anywhere. They are fed through the OCMF parser
  together with the public keys the very same document carries, and through the
  same verification every other record goes through. The live link itself stays
  a live link - it describes a session that is still running, a record a
  collection of finished ones - so the meter values are produced on demand and
  shown next to it rather than in its place. Returns `undefined` when a live
  link carries no meter values yet, which is the normal state of the first
  document of a series.

- **An https transport may say how often to ask for the document again.**
  `TransportHTTPS.refresh` is a number of seconds, and
  `IsAChargeTransparencyLiveLink()` validates it. It belongs to https alone: a
  websocket or a server-sent event stream delivers a new document when there is
  one. Its absence means: do not poll.

- **`OCMF.TryToParseOCMFDocuments()` and `TryToParseOCMFDocument()` accept an
  array of public keys.** A single key stays valid and behaves as before. This
  is needed because a session is regularly signed by more than one key: many
  meters sign their start and end values with a different key than the
  intermediate ones, and an operator may hold several keys at once while
  rotating them. Each document is tried against every candidate and keeps the
  first signature that verifies.

## [0.12.0] - 2026-08-15

### Breaking

- **`IECCurves.secp512r1` is now `IECCurves.secp521r1`.** The old member named a
  curve that does not exist. The rest of the library already used the correct
  `secp521r1` throughout, so `IECCurves` had no valid member for the NIST P-521
  curve it actually supports. Anything referring to the old name has to be
  updated; the string value changes from `"secp512r1"` to `"secp521r1"` as well.

- **`signJSONMessage()` no longer reports success when it produced no signature.**
  Previously it resolved to `true` even when every key pair was unusable, so a
  caller guarding on the return value could publish an unsigned message. It now
  resolves to `true` only if at least one signature was created, which matches
  the behaviour that already applied to an empty key pair array. This also
  affects the `signMessage()` and `SignMessage()` aliases. A signature that
  fails its own verification is no longer left behind in the caller's message.

- **PDF/A-3 attachment extraction now requires PDF.js 6.2.** The bundled
  `pdfjs-dist` moved from 6.0.227 to 6.2.108, whose `getAttachments()` returns a
  `Map` and no longer delivers the file bytes eagerly. This is handled inside
  the library and needs no change in consuming code, but applications pinning
  their own `pdfjs-dist` need to move along.

- **The declared minimum Node version is now 22.13**, corrected from 20.19. The
  old value never held: `pdfjs-dist` requires `>=22.13.0` and `file-type`
  requires `>=22`, so installing on Node 20 produced `EBADENGINE` warnings and
  failed outright under `engine-strict`. No code changed, the declaration now
  states what the dependency tree already demanded.

### Fixed

- **EMH and GDF signatures no longer depend on the verifying machine's time
  zone.** These meters sign their own local time, and the offset used to
  reconstruct the signed buffer was taken from the host instead of from the
  record. A correctly signed charging record therefore verified in one time zone
  and was reported as `InvalidSignature` in another. The offset is now read from
  the timestamp when it states one, and otherwise assumed to be `Europe/Berlin`,
  resolved for the instant of the record including daylight saving time. Alfen
  was never affected.

- **A valid ChargePoint signature could be overwritten by a later public key.**
  When no key matches the EVSE Id, all available keys are tried in turn, but the
  loop did not stop after a successful verification, so a subsequent
  non-matching key turned a valid result into `InvalidSignature`.

- **secp224k1 verification accepted public keys that are not on the curve** and
  fed them straight into the group arithmetic. Points are now validated against
  `y² = x³ + 5` with reduced coordinates, and verification fails closed instead
  of throwing, so a caller trying several candidate keys is not interrupted.
  Two arithmetic defects behind it were corrected as well: `modInv()` returned
  `1` for a non-invertible value instead of reporting that no inverse exists,
  and `ECadd()` divided by zero when adding a point to itself, silently
  returning a result that was not even on the curve.

- **P-521 charging sessions showed no hash information**, because the display
  branch matched the misspelled curve name.

- `npm run typecheck` and `npm run lint` pass again. The type error came from
  `@types/node` 26 dropping the `createPublicKey(KeyObject)` overload; the lint
  errors were two nullable booleans in a conditional.

- **OCMF charging sessions no longer all carry the same identifier.** The
  session `@id` was a string literal, so every record parsed from OCMF — across
  different meters, containers and charging processes — was labelled
  `1554181214441:-1965658344385548683:2`. It is now `OCMF-` followed by the
  SHA-256 over the canonical form of the payload and signature of each OCMF
  document the session was built from: reproducible for a given record, and
  distinct between records. Canonical rather than the document text, so that
  formatting the record does not carry — pretty-printed JSON, or line endings
  rewritten by a checkout — cannot change it. The record-level `@id` follows it.

- **OCMF charging sessions report their actual start and end.** `begin` and
  `end` were the literal `"?"`, both on the session and, since it copies them,
  on the record. They are now the earliest and latest reading timestamp, ordered
  by instant rather than lexically, because the timestamps keep the offset the
  meter reported.

- **OCPI containers no longer drop their EVSE Id and meter information.** The
  container infos handed to the OCMF parser carried an `EVSEIds` field that does
  not exist on `IContainerInfos`, so it was silently ignored and the charging
  session ended up without an `EVSEId`; the `meterInfo` block was not passed on
  at all. Both are now converted into the `EVSEs` and `energyMeters` the parser
  actually merges, and what the signed OCMF payload states about the meter takes
  precedence over the container, which only fills the gaps.

### Added

- `url` on `IManufacturer`, so that a manufacturer URL supplied by a container
  survives. OCMF itself has no field for it.
- `secp224k1.isOnCurve()` for validating a point against the curve equation.
- `timeZoneOffsetMinutes()` and `meterTimeZone` in `chargyLib`, which resolve a
  daylight-saving-aware offset for an IANA time zone at a given instant.
- ML-DSA-44 and ML-DSA-87 are recognised when parsing DER public keys; only
  ML-DSA-65 was mapped before.
- Test fixtures for the Porsche Charging Data Format (PCDF).

### Internal dependencies

- The Noble cryptography stack moved to `@noble/curves` 2.3.0,
  `@noble/hashes` 2.3.0 and `@noble/post-quantum` 0.7.0. The three are updated
  together on purpose: `@noble/post-quantum` 0.6.1 pins curves and hashes to
  `~2.2.0`, so raising curves on its own would have installed a second, nested
  copy of both rather than upgrading them. 0.7.0 asks for `~2.3.0`, which keeps
  a single deduplicated copy of each.

### Security

- `pdfjs-dist` 6.0.227 → 6.2.108, closing
  [GHSA-hq66-cqwq-w95j](https://github.com/advisories/GHSA-hq66-cqwq-w95j)
  (high severity: arbitrary JavaScript execution when opening a malicious PDF).
- `postcss` 8.5.16 → 8.5.26 and `brace-expansion` 5.0.7 → 5.0.9, both build-time
  dependencies.
- `npm audit --omit=dev` now reports only `elliptic`, which has no fix available
  and is used solely for verifying legacy P-192 charging data.

### Internal

Nothing here changes the published package; it is listed for contributors.

- CI and Nightly GitHub Actions workflows. CI gates every push across three legs
  (Ubuntu on the declared minimum Node 22.13 and on 26, Windows on 24) and
  uploads JUnit results per leg. Nightly repeats that, additionally installs
  without the lockfile so an upstream release that breaks us shows up before a
  lockfile refresh pulls it in, and reports `npm audit`.
- `pdfjs-dist` stays pinned to an exact version on purpose, since it has shipped
  a silently breaking attachment API change within a minor release. See
  "PDF.js Version Pin" in the README before raising it.
- The test suite pins `TZ` to `UTC`, deliberately not `Europe/Berlin`, so that
  code reading the time zone from the host fails the suite instead of passing on
  a German workstation.
- `CHARGY_UPDATE_FIXTURES=1` regenerates the expected verification reports
  rather than having a dozen golden files edited by hand.
- New tests for secp224k1, for signed timestamps, and for the OCMF session
  identity. The OCPI test is no longer skipped. Three PTB container tests remain
  skipped: their fixtures were signed over payloads that OCMF rejects, so they
  have never run and need regenerating.
- The BSM `ocmf_withoutIF` fixture was a byte-identical copy of its neighbour
  and is replaced by `ocmf_withIF.xml`, which covers the branch that actually
  lacked one. Since identification flags sit inside the signed payload, that
  fixture is generated and signed by a script committed next to it.
- The `.npmignore` was removed. With a `files` array it had no effect, which
  packing with and without it confirmed.


## [0.11.3] and earlier

See the commit history at
<https://github.com/OpenChargingCloud/ChargyCore.TS/commits/master>.
