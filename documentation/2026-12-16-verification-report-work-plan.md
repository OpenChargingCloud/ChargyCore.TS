# Work plan for signed verification reports in the Chargy apps, and the white paper on them

Status: 2 January 2027. Started on 16 December, based on ChargyCore.TS 0.23.0, chargy-gui 0.8.1 and ChargyWebApp 1.6.0. ChargyCore.TS 0.24.0 (application identity and endorsements), 0.24.1 (build digest), 0.25.0 (the name `ChargyCore.NET` for reports of the .NET port, and the decisions on G22, G23, G26 and G27), 0.25.1 (19 December, clean LF checkout again) and 0.26.0 (21 December: offline PTB DCC v3.4.0 XML & binary `mCBOR-DCC` verification via `@vanaheimr/dcc@^0.3.0`, Verification Report v5 with VEP policy binding & replay, DOM-free `IDCCSessionDetailSummary`, localized `DCC_*` finding codes and `CHARGY-INV-013`/`014`) are published on npm, as are 0.27.0 (22 December: Verification Reports v6 and v7 and Verification Decision Logs v2 and v3) and 0.28.0 (1 January 2027: shown readings are compared with the signed ones, reports of ChargyCore.NET in v7 and of ChargyCore.RS are accepted). chargy-gui 0.9.0 (22 December) is published on npm with `^0.27.0`. ChargyWebApp, ChargyDesktopApp and ChargyMobileApp use it and can create, open and save verification reports. ChargyCore.NET follows on `master` and creates reports v7 itself. ChargyCore.RS, an independent port in Rust, writes reports v1 to v7 as well; Core accepts its name since 0.28.0. Building the GUI turned up 27 questions this plan did not answer. They are entered below as G1 to G27, each in the package it belongs to.

**Goal:** Instead of a green tick, a Chargy app produces a verification report that anyone can trace. It contains the original data that was checked, the verification policy, the result, and the identity of the checking software with its hashes. It also carries the signature of a verification service that replayed the package with an independent implementation, and an independently signed time stamp. An officer of a calibration authority can add their own signature. The use case is described first in an English white paper.

## 0. Findings: what exists and what is missing

In ChargyCore.TS:

- **Verification Report v1 to v7** (`src/VerificationReport*.ts`, [VerificationReport.md](VerificationReport.md)): JSON, mCBOR and COSE_Sign1. Only a fresh result of the same run can be signed. Since 0.26.0, v5 binds offline PTB DCC v3.4.0 XML & binary `mCBOR-DCC` verification results and `policy.dccTrustSha256`.
- **Verification Evidence Package** (`.vep`, [VerificationEvidencePackage.md](VerificationEvidencePackage.md)): a ZIP archive with:
  - the original files,
  - the verification policy,
  - the report and the decision log,
  - an optional build manifest and SBOM,
  - a signed manifest.

  A reviewer can replay it offline (`reproduceEvidencePackage`).
- **Long-term archive** (`.vepl`, [LongTermVerification.md](LongTermVerification.md)): independent COSE time stamps, pinned RFC 3161 tokens, time quorums and renewal. The original VEP stays byte-identical.
- **Software audit package** ([SoftwareAudit.md](SoftwareAudit.md)): a dossier for one build of ChargyCore.TS. Since 0.24.0, signing it in the release workflow is optional.

In ChargyGUI.TS:

- `VerificationReview` (`src/verificationEvidence.ts`) creates, opens, exports and replays VEPs.
- `src/longTermReview.ts` shows long-term assessments.
- Since 17 December (`80167e7`): `src/verificationService.ts` and `src/verificationServiceView.ts`. They provide the notice from D6, sending through a transport the host supplies, and checking and showing the answer. `VerificationReview.endorsementPreview` shows what an endorsement would sign.

In ChargyCore.NET:

- It verifies charging records, kept in line with ChargyCore.TS up to 0.22.2 and compared through ChargyConformanceTests.
- Since 18 December it follows ChargyCore.TS 0.25.0 (`9e20ccd`, on `master` as `2a4ca97`): reports, evidence packages with application identity, endorsements and time-round archives, naming itself `ChargyCore.NET`. Its schemas in `ChargyCore/Audit/` are byte-identical to Core's. By its own report, a cross-check over eight archives gave the same endorsements, time requests, originals and `chainExtends` answers in both implementations. The shared vectors in ChargyConformanceTests are still missing (package 7).

What was missing on 16 December, and where each point stands on 17 December:

1. **The apps use none of this.** On 16 December ChargyWebApp, ChargyDesktopApp and ChargyMobileApp never called `VerificationReview`.
   - *Solved for local reports (by 26 December):* all three apps create, open and save verification reports with their application identity.
   - *Open:* sending a report to a verification service (package 8, needs package 6) and the officer's signature (package 9).
2. **Application identity.** The report only names `software: { name, version }` of chargy-core. It does not record the version and hashes of the app, of the GUI package or of the bundle that was served. Nor could anyone check such a statement: an app can claim any version and any hashes.
   - *Recorded in Core, but only as a statement (package 3).* The app records its identity, but the decoder checks only the format and hash of that file, not whether the statement is true. A manipulated app can enter the hashes of a genuine release, and the verification service would not notice, because it replays the findings, not the app.
   - *Open:* checking the statement, in packages 6, 8 and 9.
3. **The app's signing key.** Core signs with a COSE key that the caller passes in. Nobody had defined where an app in the browser would get this key, or what its signature would state.
   - *Decided in D1:* the WebApp does not sign; the verification service does. The format is prepared for it (role `service`, package 4).
4. **Time stamps.** Core deliberately makes no network calls. Nothing connected a time stamp service and the archive.
   - *Decided in D2:* the verification service fetches the time stamp right after it signs, because that is the step in which it signs anyway. The app needs no connection to a time stamp service.
   - *Open (G1 to G3):* no app can check that time stamp on a package from the WebApp yet, and the form it takes in the chain is not written down (D2, package 4).
5. **The officer's signature.** There was no format for a person's additional signature over a finished package.
   - *Solved in Core (package 4):* an endorsement with the role `officer`.
   - *Open:* the key in the apps according to D3 (package 9).
6. **Human-readable record.** There is no printable, archivable document for the case file.
   - *Decided in D4:* PDF/A-3 with the package embedded.
   - *Open:* the export (package 5).
7. **White paper.** No document described the use case as a whole.
   - *Version 0.1 is written (package 2).*
   - *Version 0.2 is written (18 December):* with the decisions D1 to D6, G18 to G21 and what Core 0.25.0 built.

**Gaps found by the GUI build (17 and 18 December).** Building the GUI side of packages 5, 8 and 9 against the 0.24.0 tarball raised 21 questions. Adapting it to the final 0.24.0 raised four more, G22 to G25, and the stand-in verification service for the WebApp two more, G26 and G27. The reasoning behind each is in ChargyGUI.TS [`documentation/2026-12-17-verification-report-gui.md`](../../ChargyGUI.TS/documentation/2026-12-17-verification-report-gui.md), section 3. They are entered below as G1 to G27:

- Core format, G1 to G6, G22, G23, G26 and G27: package 4, and D2 for G2 and G3.
- Service API, G7 to G12, G24 and G25: package 6.
- Host, G13 to G17: packages 8 and 9.
- White paper, G18 to G21: package 2, written into version 0.2 on 18 December.

G1 to G3 block the flow decided in D1 and D2. Each was found by an actual call, not by reading.

## 1. Decisions

These decisions shape packages 3 to 9. The white paper (package 2) presents open points as alternatives.

- [x] **D1 Key of the WebApp.** A page in the browser cannot hold a key that identifies the operator of the page.

  *Decided on 17 December:* The WebApp does not sign. A verification service replays the package and signs it (formerly option b). The flow:
  1. The calibration authority checks a record in the WebApp.
  2. It requests a verification report with a button.
  3. The WebApp creates the package locally, unsigned and with its application identity. After the notice and confirmation in D6, it sends the package to the verification service.
  4. The service replays the package with an implementation of its own, such as ChargyCore.NET, and adds its identity and its result.
  5. If the findings match (`findingsMatch` and `policyMatches`), the service signs an endorsement with the role `service`. If they differ, it signs a refusal: an endorsement with `findingsMatch: false` that binds the digest of its replayed report. It stores that report in the chain beside the endorsement, so anyone can recompute the differences (G8, decided on 17 December).

  GraphDefined operates the verification service as an open source service provider. The signature is therefore a statement by a third party, not by the authority. The public key of the service must be known through a separate channel.

  Option (a), an installation key in the browser, only proves "the same installation". It is dropped for the WebApp. The role `application` remains available for Desktop and Mobile.
- [x] **D2 Time stamp service.**

  *Decided on 17 December:*
  - The protocol is RFC 3161.
  - The verification service fetches the time stamp right after it signs. The time stamp therefore covers the endorsement, and the upload in D6 covers this step as well.
  - The time authority is the PTB.
  - The time service is not hard-wired. Other RFC 3161 TSAs and GraphDefined's own time services remain usable, including the COSE time authority from Core. Several of them can be combined in a time quorum.

  *What this means for the chain (G2, G3, found on 17 December):*
  - Only a time round (`appendTimeRound`) produces quorum votes. A serial time stamp from `appendEvidenceTimestamp` leaves the preservation `unproven`, with `NO_QUORUM_PROOF`.
  - An RFC 3161 token enters the chain only as a time token with `format: "rfc3161"` inside a time round, pinned by certificate and policy OID in the quorum.
  - With RFC 3161 and the PTB, the service therefore appends a time round, not a serial time stamp. Core documents this since 17 December (G2, G3), the white paper since version 0.2 (G20, section 7.1).

  Each time service needs a key of its own. Core rejects a time authority whose key signed an endorsement in the chain. Since 0.24.0 this also applies to an RFC 3161 TSA.

  The check compares keys, not organisations. A GraphDefined time stamp over a GraphDefined endorsement is therefore technically allowed, but it is not an independent statement. An independent statement needs the PTB or another third party.

  *Still open:*
  - whether and how the PTB offers the service,
  - who takes care of long-term renewal,
  - G1: how an app checks the time stamp on a package from the WebApp at all (package 4).
- [x] **D3 Officer's signature.**

  *Decided on 17 December:*
  - The format is an endorsement with the role `officer` (package 4).
  - On the desktop the key sits on a smartcard or token accessed through PKCS#11. On mobile it sits in the keystore or the Secure Enclave.
  - We do not build a qualified signature (PAdES) over the PDF in advance. Instead, we ask calibration authorities and the PTB whether one is needed (package 10).
- [x] **D4 Human-readable record.** *Decided on 17 December:* PDF/A-3 with the `.vep` or `.vepl` embedded, based on `D:\Coding\PDF-A3`. The case file and the machine-readable evidence then stay one file.
- [x] **D5 Title and location of the white paper.** *Done with version 0.1:*
  - Folder: `ChargyVerificationReports/` in the Whitepapers repository.
  - Title: "Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy".
  - Index entry: under "2.2 EVQI End-to-End Security", with the note (EU MID).
- [ ] **D6 Upload and data handling at the verification service.** The upload is not an optional extra. It is the purpose of the request: the service can only replay and sign what it receives, so the whole package with the original records leaves the authority's computer.

  *Partly decided on 17 December:*
  - **No signature without upload.** An authority that wants the service signature sends the package. One that does not want to send it gets a report without a service signature, clearly labelled.
  - **No consent dialog.** The WebApp does not ask for consent in the sense of a voluntary agreement. Before the upload it shows:
    - what is sent,
    - to whom (the operator),
    - for what purpose,
    - that the packages stay stored at the service.

    The user then confirms the request itself, for example with "Send for verification and signature".
  - **Storage.** For now there is no automatic deletion.
  - **Logs.** Operational logs (access, error and debug logs) contain no charging data.
  - **Signing journal.** Separately, the service keeps a signing journal as evidence of what it confirmed or refused, and when (package 6). The journal holds no charging data, only hashes and the issued signatures. It stays valid even if packages are deleted later.

  *Still open:*
  - The legal basis. Because the upload is necessary for the requested service, consent is probably the wrong basis; more likely the authority's own task, with the service working for it. To be checked, for packages and journal alike.
  - Whether a data processing agreement with the authority is needed, or whether GraphDefined acts as a controller of its own.
  - Retention period and deletion process for the packages.
  - A separate, rather long retention period for the signing journal, set by how long its statements are legally needed.
  - Location of the servers.

## 2. White paper (English, concept paper)

Location: `D:\Coding\OpenChargingTechnology\Whitepapers`. Header as in "Chargy in the Vehicle": status, version, point of contact, prototype.

- [x] Agree on the outline. *Versions 0.1 and 0.2 follow it.*
  1. Summary
  2. The problem: a green tick is not a record (what an authority can put into a case file today)
  3. Roles: driver, operator, verifier, calibration officer, court expert, archive
  4. What the report states and what it does not (signature ≠ key authorisation ≠ correct billing)
  5. The evidence package: inputs, policy, report, decision log, software identity
  6. Software identity: versions, bundle hashes, SBOM, reproducible build
  7. Time: claimed, independently attested and evaluation time; RFC 3161 and renewal
  8. Signatures: application, time authority, officer; what each one means
  9. Reproduction by a third party, also years later
  10. Workflow at a calibration authority, step by step, in Web, Desktop and Mobile
  11. Human-readable record (PDF/A-3) and legal context (MessEG/MessEV, MID, eIDAS)
  12. Privacy
  13. Threats and limits
  14. Status: built, planned, open questions
- [x] Write version 0.1 (16 December 2026, `ChargyVerificationReports/README.md`, Whitepapers `66c7407`). Keep what is built strictly apart from what is planned, as in the other papers.
- [x] Mark legal statements (evidential value, eIDAS levels, retention) as questions to calibration authorities and the PTB, not as findings (section 12).
- [x] Entry in the repository's `README.md` (under 2.2, Whitepapers `66c7407`).
- [x] Version 0.2 (18 December 2026, `ChargyVerificationReports/README.md`). Every "is built" statement links to the documentation or tests at the tag `v0.25.0`. The index entry in the repository's `README.md` names the verification service instead of the application's signature. It covers:
  - section 3, 8 and 10: the verification service from D1;
  - section 9: the role `service` and the independent implementation;
  - section 7: the PTB via RFC 3161 and other time services from D2;
  - section 8: smartcard and keystore for the officer's signature from D3;
  - section 11: PDF/A-3 from D4;
  - section 13: upload as the purpose of the request, notice, storage without automatic deletion, and the signing journal from D6;
  - section 14: the operator as a third party, and an independence check that compares keys only;
  - section 14: the application identity shows what was served and claimed, not what actually ran. In the browser the running code can differ, for example through extensions or injected scripts. The independent replay by the verification service compensates for this;
  - section 8 (G18): the role `service` and what it does not say. It is a third party's statement that rests on its operator's key management. It says nothing about whether the manifest was signed (`manifestSignature: unsigned`) or whether the app was unmodified;
  - section 14 (G19): a refusal is signed and binds the service's replayed report, but the list of differences itself is not signed; a reader recomputes it from the two reports;
  - section 7 (G20): the form of the time stamp, as Core documents it since 17 December (G2, G3), and that a serial COSE time stamp alone yields no quorum;
  - section 10 (G21): an authority that does not send the package still gets a complete, replayable report, without a service signature;
  - section 16: mark the decided points as decided.
- **Caution:** The statements on laws and standards in sections 11 and 12 have not yet been checked against the texts; version 0.2 still says so at its end. The link to `TSP-over-OCPP.md` resolves since that paper was committed (Whitepapers `ac88c09`).
- **Acceptance:** After reading section 10, a reader without Chargy knowledge can retell the flow. After section 4, they can say what the report does not prove. Every "is built" statement links to code or a test.

## 3. Core: identity of the checking application

- [x] Define the application identity format:
  - name, version and commit,
  - hashes of the served files (SHA-256 and SHA-512),
  - versions of chargy-core, chargy-gui and wwcp-poi,
  - runtime.
- [x] Decide where it is stored: a new artifact `software/application.json` in the VEP (manifest v2), or a new field in the report (v5). *Decided:* an artifact in the VEP with manifest v2. Reports v1 to v4 and packages without an application identity stay byte-identical.
- [x] The decoder checks format and hash. It does not claim that the statements are true.
- [ ] Decide whether the application identity also lists the trust configuration built into the app, such as trust anchors for meter keys and transparency checkpoints. The policy and key trust used for the check are already in the package.
- **Acceptance:**
  - Create, open and replay a VEP with an application identity.
  - Negative tests for a changed hash, a missing required field and an unknown manifest version.
  - Old v1 VEPs stay readable.

Built on 16 December 2026 and released in 0.24.0:

- Code: `src/ApplicationIdentity.ts` and `src/VerificationEvidencePackage.ts`, requirement `CHARGY-VEP-002`.
- Tests: `tests/ApplicationIdentity.tests.ts`.
- Schemas: `verification-evidence-package-v2.schema.json` and `application-identity-v1.schema.json`.
- Documentation: [VerificationEvidencePackage.md](VerificationEvidencePackage.md#application-identity-in-manifest-v2).

Chargy Core enters itself with the version that created the report and rejects any other version claimed for it. Decoders up to 0.23.0 reject v2 packages.

Proposed on 18 December after reviewing the identity in the GUI:

- [x] **Build digest.** "ChargyWebApp · 1.6.0" names a version but nothing pins it. The commit pins the source, and the artifacts pin the delivered files, but only as a list.
  - A function in Core computes one digest over the sorted artifact list, e.g. SHA-512 over its canonical JSON, written as `SHA-512:…`. ChargyCore.NET computes the same value.
  - The release manifest (package 8) carries the same value, so a reader compares one value instead of a list.
  - Derived when displayed, so the format does not change. It can come with 0.24.x.
  - *Built on 18 December, released in 0.24.1:* `applicationBuildDigest(artifacts, algorithm?)`, documented in [VerificationEvidencePackage.md](VerificationEvidencePackage.md#application-identity-in-manifest-v2) with the exact byte form and a known answer for ChargyCore.NET. The flow fixtures' `expected.json` gives `buildDigest` for step 1.
- [x] **Browser in `runtime.description`.** [VerificationEvidencePackage.md](VerificationEvidencePackage.md#application-identity-in-manifest-v2) forbade user agents in `runtime.description` for privacy, because the package goes to the verification service. The proposal was to allow only the browser name and its major version.
  - *Decided on 29 December:* the full user agent is allowed, as the WebApp records it. An application may record a shorter form, as the Mobile app does, because on Android the user agent can name the device model. Device names, user names and local paths stay forbidden.
  - The notice before the upload (G17) should name it.
  - This helps to explain a differing replay caused by a browser. It stays a claim of the application.
- [ ] **A digest per component.** Components carry only name and version. For an npm package the `integrity` value of the lockfile pins exactly what was installed, so the build could record it.
  - *Format decided on 29 December:* each component carries `package` with `purl` and `integrity`, or null, the same pair as in report v7. The values can then be compared directly with the report and the lockfiles. ChargyCore.NET and ChargyCore.RS record their NuGet and Cargo packages in the same field.
  - This needs an application identity v2. The manifest of the package stays v2, because it does not name the context of the identity. Without a package the identity stays v1, byte for byte.
  - The digest is a claim of the application, like every field of the identity.
  - *Still open:* endorsements stay v1 and reject a v2 identity of the verification service. This is a proposal, not a decision.
  - *Order:* Core, then ChargyCore.NET, ChargyCore.RS and the GUI, then the apps. Older versions cannot open a package with a v2 identity, so the apps write it only once every reader is released.
  - *Status on 2 January 2027:* a draft with schema and example exists, nothing is built. The start is postponed.

## 4. Core: additional signatures over a finished package

- [x] An "endorsement" as a COSE_Sign1 document of its own. It contains:
  - the digest of the unchanged package,
  - a role (application, service, officer),
  - a statement: "replayed myself with software X" or "acknowledged",
  - optionally the name of the authority and a case reference.
- [x] Allow several endorsements side by side. Choose an envelope that works with the long-term archive, so that a time stamp also covers the endorsements. *Decided:* entries `endorsements/NNNN.cose` in the time stamp chain of the `.vepl`, numbered together with the time stamps.
- [x] Verification: a locally chosen key per role, separate results per signature. An endorsement never makes a package more valid.
- [x] Verification service from D1: role `service`, replay by another implementation, comparison of findings without the software field.
- **Acceptance:**
  - A package with an application signature and an officer's signature.
  - Negative tests for a wrong package, a swapped role, an unknown key and a VEP changed afterwards.

Built on 16 December 2026:

- Code: `src/EvidenceEndorsementFormat.ts`, `src/EvidenceEndorsements.ts` and `src/EvidenceTimestamps.ts`, requirement `CHARGY-ENDORSE-001`.
- Tests: `tests/EvidenceEndorsements.tests.ts`.
- Schema: `evidence-endorsement-v1.schema.json`.
- Documentation: [EvidenceEndorsements.md](EvidenceEndorsements.md).

How it works:

- **Statements.** An endorsement states either `replayed` ("replayed myself") or `acknowledged` ("acknowledged, not replayed"). `replayed` requires the result object of a local `reproduceEvidencePackage` for exactly this package, and it records a negative result too.
- **Time stamps.** Every later time stamp covers an endorsement, so the authority can sign after the first time stamp. An endorsement key must not also be a time authority.
- **Compatibility.** Chains without endorsements stay unchanged. Decoders up to 0.23.0 reject chains with endorsements.
- **Package 9.** This also lays the ground for package 9: the officer's signature requires a replay, or states explicitly that none took place.

Extended on 16 and 17 December 2026 for the verification service. This happened before 0.24.0 was published, so the format did not break.

- A new role `service`, for a remote service that signs on behalf of its operator.
- `replay.implementation` names the name and version of the replaying implementation, such as ChargyCore.NET. `replay.application` holds the full identity of the replaying application, which must list this implementation as a component.
- `replay.archivedPolicyDigest` records the verification policy that was used. `replay.manifestSignature` records whether the manifest was authenticated (`unsigned` for a package from the WebApp).
- `findingsMatch` in `reproduceEvidencePackage` and in the endorsement: the reports are equal except for `software`. A report names the software that created it, so another implementation can never reproduce it byte for byte.
- The independence check also covers RFC 3161 TSAs pinned by certificate in the time quorum. It compares keys, not organisations.

Open, found while building the GUI on 17 December:

- [x] **G1 Time evidence over an unsigned package.** This blocked the time stamp check in package 8.
  - `verifyLongTermEvidence` required a trusted manifest signer ([LongTermVerification.ts](../src/LongTermVerification.ts)), and a package from the WebApp is always unsigned.
  - So no app could check the service's time stamp on such a package.
  - Until then the GUI reports such a time stamp as unchecked, and a test pins that.
  - *Done on 17 December, before 0.24.0 was published:* `verifyLongTermEvidence` accepts an unsigned package with `trust: { allowUnsigned: true }`, `history` and `timeQuorum`. It returns the new long-term report v4: the shape of v3 with `manifest: null` ([LongTermVerification.md](LongTermVerification.md#unsigned-packages-in-v4)). Without a time quorum it throws. Report v4 shows when the bytes existed, not who produced them.
- [x] **G2, G3 Document the form of the time stamp** in [LongTermVerification.md](LongTermVerification.md) and [EvidenceEndorsements.md](EvidenceEndorsements.md#service-flow):
  - a serial time stamp alone gives no quorum proof,
  - an RFC 3161 token enters the chain only inside a time round (see D2).
  - *Done on 17 December:* [LongTermVerification.md](LongTermVerification.md#which-form-a-time-stamp-takes) and the service flow in [EvidenceEndorsements.md](EvidenceEndorsements.md#service-flow) say so. The service appends a time round right after signing.
- [x] **G4 Two digests are called `policySha256`.**
  - The report's and the manifest's differ for the same package (`bc90de…` against `84742f…` in the GUI's test fixture).
  - The endorsement field was the manifest's, but the schema description read like the report's.
  - *Done on 17 December, before 0.24.0 was published:* the field is now `archivedPolicyDigest`. Schema and [EvidenceEndorsements.md](EvidenceEndorsements.md#payload) say that it covers the archived policy file, like the manifest, not the report's policy projection.
  - At the same time, every digest in an endorsement names its algorithm in the value, for crypto agility: `SHA-256:…`, `SHA-384:…` or `SHA-512:…`. The fields are `packageDigest`, `originalReportDigest`, `actualReportDigest` and `archivedPolicyDigest`.
- [x] **G5 Preview of an endorsement.** A function such as `previewEvidenceEndorsement(evidence, input)` that returns exactly the payload a signature would cover. Until it exists, the GUI assembles the preview from Core values, and a test compares it field by field with the signed claim.
  - *Done on 17 December, before 0.24.0 was published:* `previewEvidenceEndorsement(evidence, input)` returns the frozen payload with the same checks as signing. A test compares it with the claim of the signed endorsement.
- [x] **G6 A field for the application identity check.** Package 6 records whether the claimed identity is a known release.
  - *Done on 17 December, before 0.24.0 was published:* format v1 has a field `applicationCheck`, either null or a result (`knownRelease` or `unknownRelease`) with the digest of the reference document.
  - Only a package with an application identity can carry it.
  - Since 18 December the check names the release and links its reference (G25).

Open, found while adapting the GUI to the final 0.24.0 on 17 and 18 December:

- [x] **G22 May a service answer `acknowledged`?** Core allows the statement `acknowledged` for every role. A service could therefore sign that it did not replay at all. Nothing in the flow says whether that is a legitimate answer.
  - The GUI shows such an answer as a refusal, never as a confirmation.
  - Options: Core rejects `acknowledged` for the role `service` when signing and when verifying, or the flow defines what it means.
  - *Decided and built on 18 December, released in 0.25.0:* a service signs only `replayed`. The builder, the decoder and the endorsement schema reject `acknowledged` for the role `service`.
- [x] **G23 Nothing compares two chains.** An application has to check that the service's answer kept everything it sent (see G9).
  - The digests of `createEvidenceTimeRequest` would show it, but the function throws once a time round wraps the chain, and every service answer has that shape.
  - The GUI therefore compares the endorsements by position and signing key, so a dropped time stamp shifts the positions. Its first approach fell back to counting entries and would have accepted a swapped entry.
  - Proposal: a `chainExtends(before, after)` in Core, so that no application has to invent this check.
  - *Decided and built on 18 December, released in 0.25.0:* `chainExtends(before, after)` is true when `after` has the same original package and keeps every timestamp, endorsement, stored report and time round of `before` unchanged at its position, then only new entries. It works across chains and time-round archives and authenticates nothing. The GUI can replace its comparison by position and key with it.

Open, found while building a stand-in verification service for the WebApp on 18 December (ChargyWebApp `dde1736`):

- [x] **G26 A fresh time round reads as `broken`.** `TimeQuorum` reports `broken` with `FUTURE_TIME` when the stamped time plus its declared uncertainty lies after `evaluatedAt` ([TimeQuorum.ts](../src/TimeQuorum.ts), `upper > now`).
  - This happens with every service whose clock runs ahead of the reader's, and with a service on the same machine that answers within its own uncertainty, e.g. 50 ms. The GUI then shows "time evidence: broken", which reads as a verdict on the evidence, not as "too fresh to prove anything yet".
  - A time stamp that lies truly in the future must stay `broken`.
  - Options: a time whose stamp `issuedAt` is not after `evaluatedAt` but whose upper bound is reports `unproven` with a reason of its own, such as `NOT_YET_SETTLED`, instead of `broken`; or applications evaluate a fresh answer only once the uncertainty has passed, and the view explains `FUTURE_TIME`.
  - *Decided and built on 18 December, released in 0.25.0:* a round whose stamped times lie at or before `evaluatedAt` but whose uncertainty reaches past it is `unproven` with `NOT_YET_SETTLED`. A stamp after `evaluatedAt` stays `broken` with `FUTURE_TIME`, and a conflict between votes stays `TIME_CONFLICT` however fresh the round is. The long-term report schemas v3 and v4 list the new reason.
- [x] **G27 An answered package cannot be endorsed again.** Every service answer wraps the chain in a time round. `appendEvidenceEndorsement` and `createEvidenceTimeRequest` reject such an archive ("Expected an evidence package"), so neither a second service nor an officer can add an endorsement afterwards.
  - `createEvidenceEndorsement` accepts such an archive for `acknowledged`, so it looks as if appending were possible.
  - The GUI's submission exports a `.vepl` as soon as the review holds a chain, with the note that a service appends its endorsement. That fails for every answered package.
  - This sharpens G9 and G23. Options: endorsements may follow a time round, and a later round covers them; or the order is fixed (all endorsements first, rounds last), and a chain with a round is closed for endorsements; or a service accepts only the original package and the application merges the answers.
  - *Decided and built on 18 December, released in 0.25.0:* endorsements may follow a time round. Rounds and endorsements share one numbering after `base.vepl` (`rounds/0001.json`, `endorsements/0002.cose` with an optional `.report.json`, `rounds/0003.json`, …); the first entry is a round, and each round covers the base and every earlier entry. `appendEvidenceEndorsement` appends there with the chain's rules (same package, no repetition, a refusal with its report); serial timestamps stay before the first round. Archives with rounds only are byte-identical to before. An officer or a second service can therefore sign a package a service answered.

## 5. GUI: create, view and export a report

- [x] Extend the existing `VerificationReview` with application identity, endorsements and time stamp requests.
- [x] A "verification report" view showing:
  - inputs with hashes,
  - decisions per reading,
  - software identity and times,
  - signatures with what each one states,
  - the limits of the report.
- [ ] Export `.vep`, `.vepl`, the report as JSON and the human-readable record from D4. *Status:* `.vep`, `.vepl`, JSON, mCBOR and the decision log are built. The PDF/A-3 record from D4 is still missing. Before it can be built, 19 questions on content, layout and embedding need answers (GUI document, section 4). Some of them only the authorities can answer (package 10).
- [x] Texts in German and English.
- [ ] **Software identity view**, after the review on 18 December:
  - Show the commit and the build digest under "Application", not only name and version.
  - Components under one label, "Component", with name and version as the value, e.g. "@open-charging-cloud/chargy-core 0.24.0" or "ChargyCore.NET …". Today the component name is used as the label.
  - Rename "Origin" ("Herkunft") to "Served from" ("Ausgeliefert von"): it is the address the application was delivered from, `location.origin` in a browser, and usually null for Desktop and Mobile. A claim of the application, like every field there.
- [x] Adapt to the final 0.24.0 format:
  - `replay.core` → `replay.implementation`,
  - `replay.application.name` → `replay.application.application.name`,
  - a label of its own for the role `service`,
  - show `findingsMatch` and `manifestSignature`.

  *Done on 17 December (ChargyGUI.TS `80167e7`).* Every endorsement now shows `reproduced`, `reportMatches`, `findingsMatch`, `policyMatches` with `policySha256`, `manifestSignature` and both report digests. `VerificationReview.packageSha512` takes the digest every endorsement binds from Core.
- [x] Adapt to the changes of 17 December made before 0.24.0 was published (G4, G6, G8): the digest fields with the algorithm in the value, `archivedPolicyDigest`, a display of `applicationCheck`, and a signed refusal shown as a refusal, not as a confirmation.

  *Done on 17 and 18 December (ChargyGUI.TS `e4c7fc7` and `a2270dd`).*
  - Whether an answer confirms is read from the signed claim, never from the transport. `ServiceResponse` has only the outcomes `answered` and `failed`.
  - The views write every digest with its algorithm in the value, also those Core still keeps as bare hex.
- [x] Test against the fixtures in [tests/fixtures/VerificationReportFlow](../tests/fixtures/VerificationReportFlow/README.md): export, reload, deviation, tampering, and the service's answers with `expected.json`. The service's report now travels in the chain beside its endorsement (`endorsements/NNNN.report.json`), not as a separate file. *Done on 17 December:* the GUI keeps a copy of the fixtures with their source commit. A refusal's differences are recomputed from the stored report.
- [x] Check the service's time round with long-term report v4 instead of reporting it as unchecked (G1), and take the preview from `previewEvidenceEndorsement` instead of assembling it (G5). *Done on 17 December.*
- **Acceptance:** Tests against the fixtures from Core, and a package created in the GUI is replayed with a separately installed Core version. *Open:* that replay.

Built on 16 December 2026 in ChargyGUI.TS:

- Code: `src/verificationEvidence.ts` and `src/verificationReviewView.ts`.
- Tests: `tests/verificationEndorsements.test.ts` and `tests/verificationReview.browser.ts`, audit section 5.5.

How it works:

- `VerificationReview` also opens `.vepl` and shows the application identity.
- For an endorsement and for a time stamp it returns a new review of the same check each time.
- The view derives the statement from the replay in the view: `replayed` with a result, otherwise `acknowledged`.
- The host chooses role, key and texts.
- For a time stamp only hashes leave the device.
- The GUI requires Core 0.25.0 since 18 December (`cadef5b`).
- *Found by the GUI on 19 December:* its pinned integration test compares a digest over the installed `dist/` of Core with the one recorded for its fixtures, and a clean build of `v0.25.0` gave other source maps than the npm package. Core 0.25.1 fixes the build; the GUI still has to move to it (fixtures, `coreBuild` in `SOURCE.json`, `^0.25.1`, the Core pin in `ci.yml` and `test-core-poi.mjs`).
- *Found when moving to 0.25.0:* the GUI's own check that an answer kept every earlier entry compared serial entries by the digests of the next time request. A time round hides those digests, so for an answer with a round the check accepted anything, and every real answer comes with a round. `chainExtends` from Core replaces it.

## 6. Verification service

Operated by GraphDefined according to D1. The code is open source; where it lives is still to be decided.

- [ ] **Interface.** Accept a package and replay it.
  - If the findings match, return the chain with the endorsement.
  - Otherwise, return a signed refusal with the service's replayed report (G8).
  - Limit request size and rate.
- [ ] **G7 Request, response and errors.**
  - Content type, size limit and status codes.
  - How a refusal, a rate limit, an unsupported manifest version, an oversized package and an internal error are told apart.
  - The GUI defines only three outcomes (`endorsed`, `refused`, `failed`) and leaves the wire format to the host.
- [x] **G8 Refusals.** *Decided on 17 December:*
  - The service signs a refusal: an endorsement with `findingsMatch: false`. The format already allowed it; nothing changed.
  - It stores its own replayed report in the chain beside its endorsement (`endorsements/NNNN.report.json`). The signature binds the report's digest (`actualReportDigest`), so anyone can check the report and recompute the differences with `verificationReportDifferences`.
  - A `differences` list in the answer is a convenience and is not signed. Its shape is part of G7. The GUI assumes Core's JSON Pointers into the report, capped and with a `truncated` flag.
  - *Decided on 18 December:* a refusal always carries the service's replayed report. A refusal without its reason is useless: nobody could see what the service found differently.
  - *Enforced in Core on 18 December, before 0.24.0 was published:* `appendEvidenceEndorsement` rejects a `replayed` endorsement with `findingsMatch: false` without its report, and a chain where it is missing does not open. This holds for every role.
- [ ] **G9 What the service accepts.**
  - Only a `.vep`, or also a `.vepl` with earlier signatures, for example an officer's.
  - For a chain, `reproduceEvidencePackage` cannot be called directly. The service first calls `extractOriginalEvidencePackage`, replays, and appends to the chain it received.
  - It must keep earlier entries. That is nowhere stated yet. Core checks it with `chainExtends` since 18 December (G23); the GUI still compares the endorsements by position and signing key. Since G27 a chain that already carries a service's time round can be submitted too: the service appends after the last round.
- [ ] **G10 Replay trust.** `{ trust: { allowUnsigned: true } }` throws on a package whose manifest is signed. A service that accepts both kinds has to choose the trust per package. Define how.
  - *Proposed by the stand-in service on 18 December, for the policy:* the service does not take the sender's verification settings from the package. It keeps a list of policies its operator approved, by the SHA-256 of the archived policy file, and replays with `reproduceEvidencePackage(package, { trust, approvedPolicySha256 })`.
  - A package with a policy that is not approved is replayed with the service's own settings. The findings then differ, and the answer is a signed refusal instead of a confirmation of findings the service never checked.
  - Three digests are in play and are easily confused: `report.policySha256`, `policy.meterKeyTrustSha256` and the digest of the archived policy file. Only the last one selects an approved policy.
  - Still open: the trust for a package with a signed manifest.
- [ ] **Replay with ChargyCore.NET** (package 7). Until then ChargyCore.TS can serve as a stopgap. Its signature then only shows that the browser was not tampered with; it does not show that an independent implementation agreed. The endorsement names the implementation in any case.
- [ ] **Own policy and key trust.** The service uses its own verification policy and key trust, independent of the package. `policyMatches` must hold.
- [ ] **Signing key.** The key sits in an HSM.
  - Publish the public key and its fingerprint through a separate channel.
  - Define key rollover and revocation (G11): how a new key reaches apps already deployed, what an app does with an endorsement from a retired key, and how a revocation is published.
- [ ] **Time stamp** according to D2, right after signing:
  - RFC 3161 from the PTB.
  - Configurable time services: other TSAs, GraphDefined's own time services, the COSE time authority.
  - Each with a key of its own, separate from the endorsement key.
  - As a time round, not a serial time stamp (G2, G3, see D2).
  - G12: whether the answer waits for the time stamp, carries it separately, or may come back signed but not yet stamped. *Partly settled:* the answer is the archive with the time round already in it, for a refusal too (G24).
  - [x] **G24 Is a refusal stamped too?** The fixtures stamp it, and the GUI accepts both.
    - *Decided on 18 December:* yes. The service stamps a refusal exactly like a confirmation. The time stamp is optional in the format, but the service always fetches one.
    - The time matters mostly for a confirmation: a signature alone cannot show when the replay took place, so only the time stamp dates the confirmation, for example before a later key rollover or revocation (G11).
    - For a refusal the time is of little interest. A signed refusal without time evidence is still a refusal, and an application shows it as one.
- [ ] **Application identity check.** Compare the claimed application identity with the published releases (package 8) and record the result, known release or unknown, in the endorsement (`applicationCheck`, G6) and in the signing journal.
  - [x] **G25 Which releases `applicationCheck.reference` digests.** The endorsement carried only the digest of the reference document, not the document and not where to find it. An application showing `knownRelease` could not say which release that was, nor check it.
    - *Decided and built on 18 December, before 0.24.0 was published:* `applicationCheck` is `{ result, release, reference }`.
    - `release` names, for `knownRelease`, the release with name, version, commit and every file with size, SHA-256 and SHA-512, so a reader sees which application and version were meant without guessing or long release lists. Core checks when signing and when reading that it is the release the package's identity claims. For `unknownRelease` it is null.
    - `reference` is `{ uri, digest }`: the https URL where the reference document is published, and its digest, because a link alone is not trustworthy.
    - What the reference document looks like and where it is published stays with package 8.
- [ ] **Data handling** according to D6: store packages without automatic deletion for now, and keep charging data out of operational logs.
- [ ] **Signing journal.** It records every request, refusals included. Per request it holds:
  - time of receipt,
  - SHA-256 of the package,
  - result (signed, or refused with the differences),
  - implementation and version,
  - hash of the policy,
  - key ID,
  - the issued endorsement and time stamp bytes.

  How it is protected:
  - **Append-only.** Each entry contains the hash of the previous one.
  - **Regular time stamps.** The PTB or another time service time-stamps the current state regularly, so that not even the operator can insert, backdate or remove anything afterwards.
  - **Optional publication.** The state can be published, with hashes only, as a transparency log, modelled on Core's checkpoints for meter keys.

  The package itself lives in the separate package store, and the journal refers to it by hash.
- **Acceptance:**
  - An unsigned package from the WebApp is accepted, replayed and returned signed with the role `service`.
  - A package with altered findings is not signed.
  - Both requests appear in the signing journal. An entry changed or removed afterwards is detected against the last time stamp.
  - The WebApp verifies the endorsement with the known service key.

## 7. ChargyCore.NET: independent replay

- [x] **Name of the .NET port.** *Decided on 18 December:* ChargyCore.NET names itself `ChargyCore.NET` with its own version in `software` of its reports, in the identity of its packages and as `replay.implementation` of its endorsements, not `@open-charging-cloud/chargy-core` with a `-dotnet` suffix. Core accepts the name since 0.25.0 (`verificationImplementations`); decoders up to 0.24.1 reject it.
- [x] Produce report v4 in canonical form, byte-identical to ChargyCore.TS except for `software`. *Done:* v4, and v1 to v3, v6 and v7 as well. `npm run test:differential` compares eleven cases, all match.
- [x] Read VEP v1 and v2. Take the verification policy from the archived policy JSON, replay, and determine `reportMatches`, `policyMatches` and `findingsMatch` as Core does. *Done:* `VerificationEvidencePackage.Reproduce`. The flow fixtures of Core give the outcomes of `expected.json` there too.
- [x] When reading and producing reports, follow the decoder's rules, not only the JSON schemas. The report schemas v1 to v4 only check the shape. In addition, `parseVerificationReport` in `src/VerificationReportSchema.ts` rejects:
  - duplicate JSON members,
  - lone surrogates in texts,
  - invalid timestamps,
  - a wrong `policySha256`,
  - sessions without a record,
  - inconsistent reading counts,
  - contradictory key evidence, energy balances and OCMF data.

  The same applies to application identity and endorsements. Only the decoder checks:
  - canonical form, ordering and uniqueness,
  - the implementation's component,
  - text lengths in UTF-16 code units.

  *Done, checked on 29 December:* 13 changed reports that break the rules of the first list are refused by both implementations. ChargyCore.NET has its own tests for the application identity and the endorsements. The changed reports are not shared vectors yet (see below).
- [x] Produce endorsements in format v1 (COSE_Sign1, canonical Metrological CBOR) and append them to the chain. *Done:* `EvidenceEndorsements.Create` and `Append`. A shared vector signed by ChargyCore.NET is still missing (see below).
- [x] **The reason for a refused reading.** Since 2 January 2027 Core names an error code when an edited OCMF, EDL40 or PCDF record shows a reading that is not the signed one (`759c444`, not yet released). Reports list these codes, so ChargyCore.NET and ChargyCore.RS must name the same ones. Requested on 2 January, on their `master` since then (ChargyCore.NET `db3ad66`, ChargyCore.RS `5979262`).
  - `npm run test:differential` compares such a record with its error code (`record-edited-reading`).
  - *Done:* `ci.yml` uses ChargyCore.NET `2efb2de`, which contains this.
- [x] **Separate public key files.** *Decided and built in Core on 2 January 2027, not yet released:* every key file is tried and the signature decides, instead of a rule on file names that differed between the implementations. The rules are in the [OCMF guide](OCMF/README.md#separate-public-key-files).
  - ChargyCore.NET (`1a5fea6`) and ChargyCore.RS (`99fe92e`) have the rule, `Verification_NoSuppliedKeyFits`, the limit and the same status and error for an unusable OCMF key on their `master` since 2 January.
  - They have the errors for a signature that cannot be checked since then as well (ChargyCore.NET `8d45c42`, ChargyCore.RS `70da576`).
  - *Corrected in Core on 2 January 2027, not yet released:* an OCMF document for which only one key was tried has no `Verification_NoSuppliedKeyFits`. Otherwise packages of older versions with changed data could not be reproduced (`vep-negative` in ChargyConformanceTests).
  - *Decided and built in Core on 2 January 2027, not yet released:* the signature data `SD` has to be readable completely, otherwise it is `Verification_SignatureMalformed`.
  - Add vectors: several documents and keys in any order, a changed document beside its key, a foreign key, unusable keys.
  - *Done:* ChargyCore.NET (`f961b10`) and ChargyCore.RS (`2dedd88`) have both rules on their `master`. ChargyConformanceTests `f7b8fe0` has shared vectors for the keys.
- [ ] **Stricter key statements.** Since 2 January 2027 Core uses wwcp-poi 0.11.0 (`4a1afc9`, not yet released), which refuses some proofs and key statements that 0.10.0 accepted. ChargyCore.NET `e825bec` checks these rules, `ci.yml` still uses `2efb2de`.
- [ ] **Unpaired surrogates in JSON.** Since 2 January 2027 Core refuses them as RFC 8785 requires (`06b03e4`, not yet released). ChargyCore.RS cannot read such JSON either. ChargyCore.NET replaces them and accepts the file, so `ocmf-lone-surrogate` and `record-lone-surrogate` are recorded as different in `tests/differential/baseline.json`. Remove this there once ChargyCore.NET follows.
- [ ] Shared test vectors in ChargyConformanceTests:
  - replay the same packages in TS and .NET,
  - compare the canonical reports without `software`,
  - verify endorsements produced by .NET with ChargyCore.TS,
  - add negative vectors: schema-valid reports, identities and endorsements that break a decoder rule.
- **Acceptance:**
  - For every package in the corpus, ChargyCore.NET reports the same `findingsMatch` as ChargyCore.TS.
  - `verifyEvidenceEndorsements` in ChargyCore.TS accepts the endorsements signed by .NET.
  - Both implementations reject every negative vector.

## 8. WebApp: connect the use case

- [ ] The build writes the bundle hashes and the build manifest into the deployment (an SBOM exists already).
- [ ] Reference hashes per release: a signed release manifest with the hashes of all served files, published with the release and optionally in a transparency log.
- [ ] A reproducible WebApp build, as Core has with `verify:reproducible`, so that anyone can rebuild a release and get the same hashes.
- [ ] The application identity the WebApp writes always carries the commit. The browser's user agent is already in `runtime.description` (package 3).
- [x] A "Create verification report" button after a check. The package is created locally and unsigned, with the WebApp's application identity. *Done on 18 December (ChargyWebApp `30463f5`), released in 1.6.1.*
- [ ] Upload to the verification service after the notice and confirmation from D6.
  - Show the returned endorsement with the built-in service key and its fingerprint.
  - G13: how the service key and its fingerprint reach the app. Options are building them into the bundle, fetching them from a well-known URL, pinning them in a release manifest, or having the user compare them by hand.
  - If the user does not send the package, the report has no service signature and is clearly labelled as such. If the findings differ, the service signs a refusal (G8), and the app shows it as a refusal.
- [ ] Time stamp according to D2: it comes with the service's response. The WebApp shows it and checks it against the configured time services.
  - G1 is settled: `verifyLongTermEvidence` with `allowUnsigned` and a time quorum returns report v4.
  - G14: where the WebApp gets its time service configuration, who updates it, and what the default is. The configuration is a full `LongTermVerificationOptionsV4`: a long-term policy with algorithm and key history, the COSE time authority keys, and a quorum with TSA certificates and policy OIDs. A quorum of `required: 1` is met by a single authority, so the configuration also decides how much the time evidence is worth.
- [ ] **G16 Storage of the result.** Keep the signed chain, replace the local package, or only offer an export.
- [ ] **G17 Wording of the notice.** D6 lists what the notice names, not the text. The purpose and the storage sentence need a reviewed wording in German and English.
- [x] Open an existing report by drag and drop and replay it. *Done on 18 December (ChargyWebApp `54eaa1e`), released in 1.6.1.*

*GUI building blocks built on 17 December (ChargyGUI.TS `80167e7`):*
- the notice from D6,
- sending through a transport the host supplies,
- checking the answer against the pinned key, including that no earlier signature was dropped,
- the views for signed, refused and without service signature.

The WebApp does not use them yet.
- [ ] A new screenshot suite `docs:screenshots:verification-report`, following the rules in `AGENTS.md`: the real app, public test keys, a fixed clock, no injected results.
- **Acceptance:** an end-to-end Playwright run:
  1. load a file,
  2. create a report,
  3. send it to a test verification service and receive it back signed,
  4. export it,
  5. open it in a fresh profile and replay it.

  The case "check invalid" also produces a report.

## 9. Desktop and Mobile: the officer's signature

- [ ] Desktop: key access according to D3 in the main process, never in the renderer. Show what will be signed before signing. *GUI part built on 17 December:* `endorsementPreview` and `renderEndorsementPreview`.
- [ ] Mobile: key in the keystore or the Secure Enclave, released by biometrics.
- [ ] Bind the application identity to the code signature of the binaries (Authenticode, Apple and Android signing), not only to bundle hashes.
- [ ] The officer's signature requires a successful local replay, or states explicitly that none took place. *The GUI enforces this since 17 December.*
- [ ] **G15 Time stamp after the officer signs.** Whether one is fetched, by whom, and whether Desktop and Mobile may reach the network for it at all.
- **Acceptance:** A package created with the WebApp and signed by the verification service is opened in the Desktop app, replayed and signed, then shown in the WebApp with both signatures.

## 10. Completion

- [ ] Update the documentation:
  - in Core: `VerificationEvidencePackage.md` and a new page on the use case,
  - in the GUI and the WebApp.

  The flow of the verification service is already described in [EvidenceEndorsements.md](EvidenceEndorsements.md#service-flow).
- [ ] Bring the white paper up to what is built, and raise its status and version.
- [ ] Releases in the order Core → GUI → ChargyCore.NET → verification service → WebApp → Desktop → Mobile. Core 0.28.0 is published, chargy-gui 0.10.0 is next.
- [ ] Ask a calibration authority and the PTB for feedback on:
  - the flow,
  - the verification service,
  - the human-readable record,
  - whether a qualified signature is needed (D3),
  - the PDF/A-3 questions that only they can answer, such as house style, case reference, bilingual documents and size limits for e-filing (GUI document, section 4).

  Ask the PTB whether it offers an RFC 3161 time stamp service for this (D2).

## Order

Done:

- white paper 0.1 and 0.2,
- packages 3 and 4,
- package 5, except the human-readable record,
- the GUI building blocks for packages 8 and 9 (ChargyGUI.TS `80167e7`),
- the GUI adapted to the final 0.24.0 and tested against the flow fixtures (`e4c7fc7`, `a2270dd`),
- the GUI and the WebApp on Core 0.25.0 and pushed (ChargyGUI.TS `cadef5b`, ChargyWebApp `c48b514`),
- ChargyCore.NET on 0.25.0 (`2a4ca97`),
- Core 0.27.0 and chargy-gui 0.9.0 published, all three apps on both,
- local verification reports in the WebApp, the Desktop and the Mobile app,
- reports v7 of ChargyCore.NET with its own inventory. The differential test matches in all eleven cases (`824e6a8`),
- ChargyCore.RS as a third implementation of the reports,
- Core 0.28.0 published (`dc8c3e3`), and ChargyCore.NET (`c31445a`) and ChargyCore.RS (`599e03a`) adapted to its last corrections.

Next:

1. Release chargy-gui 0.10.0 and then the three apps with Core 0.28.0. They still use 0.27.0, which does not compare every shown reading with the signed one. Follow the order of [SECURITY.md](../SECURITY.md#how-a-fix-is-released), including its last step, the advisories. The apps also have to:
   - move to wwcp-poi 0.10.0 and check their bundled and stored trust anchors, because it refuses some that 0.9.0 accepted,
   - show the errors of a record, such as `OCMF_RECORDS_UNREADABLE`,
   - show every session of a record, because an OCMF file with several sessions no longer becomes one.
2. Specify the service API, G7 and G9 to G12, before package 6 starts. G22, G23, G26 and G27 were decided and built in Core on 18 December and released in 0.25.0. G4, G6 and G8 were settled before publishing 0.24.0. G1, G2/G3 and G5 were settled on 17 December as well, also in 0.24.0.
3. In parallel: ask the PTB about the time stamp service and settle the open points of D6. White paper 0.2 lists both as open questions (sections 13 and 16).
4. The digest per component (package 3), in the order given there. It does not depend on the other steps.
5. Then the rest of package 7 (ChargyCore.NET), then 6 (verification service), then the rest of 8 (WebApp).

Package 9 depends on D3 and can start at any time.
