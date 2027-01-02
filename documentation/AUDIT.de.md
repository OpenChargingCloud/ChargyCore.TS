# Audit-Leitfaden für ChargyCore.TS (EU MID / PTB, EU CRA & EU NIS2)

> **Sprache / Language:** [English (`AUDIT.md`)](AUDIT.md) | **Deutsch (`AUDIT.de.md`)**

### Prüfbare Anforderungen und Bedrohungsmodell

Die [Unterstützungsmatrix mit Bedrohungsmodell](Traceability.de.md) und die
[maschinenlesbare Matrix](audit-matrix.json) verwenden stabile Projekt-IDs.
Sie bezeichnen technische Anforderungen und enthalten keine rechtliche
Konformitätsaussage. Beispielsweise verknüpft `CHARGY-XML-001` den EDL-Import,
die EMH-Prüfung, den Originalvektor und konkrete Node-Tests mit dem Risiko
mehrdeutiger Container. Schlüsselautorisierung, Zeitgenauigkeit und
Vollständigkeit sind getrennt von der Signatur zu beurteilen.

Im Quellrepository prüft `npm run audit:verify` das Schema, die Verweise,
die Aktualität beider Sprachfassungen und die Zweigabdeckung. Pro referenzierter
Datei und Testtitel muss genau ein bestandener Test vorliegen.
`artifacts/audit-evidence.json` zusammen mit Matrix und Build-Manifesten
archivieren. Der lokale Nachweis ist unsigniert und enthält HEAD sowie
eine Kennzeichnung lokaler Änderungen. Für Revisionsvergleiche eine saubere
Arbeitskopie verwenden. Quellcode- und Testverweise benötigen auch beim
npm-Paket den zugehörigen Quellstand.

Im Nachweis zählt `selection.linked` jeden zugeordneten Node-Test einmal,
auch wenn er mehrere Anforderungen belegt. `selection.suites[].unmapped`
listet die übrigen Titel mit Status und Begründung. Jede technische Ausnahme
braucht einen eindeutigen Eintrag mit Datei und Titel in
[test-exclusions.json](test-exclusions.json). Fehlende Zuordnungen, doppelte
oder veraltete Ausnahmen und übersprungene Tests stoppen die Nachweisprüfung. Ein bestandener
Test ohne Zuordnung belegt keine konkrete Anforderung der Matrix.
Für BSM trennen `CHARGY-BSM-001` bis `003` Einheitencodes, Skalen und
Feldstruktur. `CHARGY-ENERGY-002` und `003` behandeln Einheitenkonflikte
und die sechs Grenzwertvergleiche.

Vor der Signatur gleicht die [Audit-Vorschau](SoftwareAudit.md) die
deklarierten Quellen, Tests und Vektoren mit dem Quellinventar ab.
Statische npm-Dateien müssen denselben SHA-256-Wert im Quellteil und
im Build-Manifest haben.

### Prüfberichte zwischen Laufzeiten vergleichen

`CHARGY-REPORT-002` prüft die Reproduzierbarkeit bei unterschiedlichen
Puffersichten und die Zeitbindung des Entscheidungsprotokolls in Node.
Der zusätzliche Lauf mit `npm run build` und `npm run test:browser` prüft
die Node- und Browser-Einstiegspunkte desselben npm-Archivs. 19 Fälle
decken unter anderem die exakte 648,4-Wh-Grenze, eine ungültige EDL-Signatur,
historische Schlüssel, hybride POI-Nachweise, DCCs mit und ohne
Laborvertrauen sowie abgelehnte OCMF-Daten und Datensätze ab. Beide
Laufzeiten prüfen die ES384-Signatur der jeweils anderen gegen den selbst
erstellten Bericht.

Im Software-Audit-Paket stehen die bestandenen Fälle in
`evidence/audit-browser.json`. [Die Vergleichsvektoren](VerificationReport.md#portable-test-vectors)
in `evidence/report-parity.json` enthalten Originalbytes, Prüfkonfiguration,
Sollwerte, kanonisches JSON, mCBOR, Entscheidungsprotokoll und SHA-256-Werte.
Bei Abweichungen werden der erste JSON Pointer oder die Byteposition sowie
Soll- und Istwert ausgegeben. Ein gefilterter Lauf erzeugt keinen Gesamtnachweis.

### Unabhängige Prüfung mit ChargyCore.NET

Nach dem Browsertest führt `npm run test:differential` den Vergleich mit
den [festgelegten .NET-Quellständen](VerificationReport.md#independent-differential-tests)
aus. In `artifacts/report-differential.json` die SHA-256-Werte von Testkorpus,
Assembly, Berichten und Entscheidungsprotokollen sowie die Werte an den
angegebenen JSON Pointern prüfen. Ein erfolgreicher Lesetest bestätigt,
dass .NET die TS-Berichte einlesen und die Protokolle rekonstruieren konnte.
Erst `matched` bestätigt übereinstimmende Befunde aus den Originaldateien
und der jeweiligen Prüfkonfiguration.

Die manuell gestartete CI verwendet `npm run test:differential -- --baseline`.
Auch ein erfolgreicher Regressionslauf ergibt `conformant: false`, wenn die
Vergleichsbasis eine bekannte Abweichung enthält. Bei den festgelegten
Quellständen enthält sie zwei: ChargyCore.NET nimmt Dateien mit einem einzelnen
Surrogat noch an. Die übrigen 17 Fälle stimmen überein, auch bei v7.
Vor jeder Änderung der Vergleichsbasis jede neue Abweichung prüfen.
Das Ergebnis zusammen mit den passenden Vektoren gesondert archivieren.
Es ist nicht Bestandteil des signierten Audit-ZIPs.

Die v7-Berichte von ChargyCore.NET enthalten ein eigenes Verzeichnis der
C#-Quelldateien und NuGet-Pakete. Die Werte `wireChecks` und `conformant` getrennt auswerten.
`conformant: true` setzt voraus, dass jeder Fall `matched` ergibt.

### Herkunft von Tarif- und Kostenangaben

`getSessionCostEvidence(session)` liefert pro vorhandenem Feld
(`chargingTariffs`, `chargingPeriods`, `totalCosts`) einen Eintrag.
Bei `source: "alfen-container"` stammt das Feld aus der äußeren Hülle.
Die AP-Zählersignatur umfasst es nicht (`meterSignature: "not-covered"`).
Bei anderweitig übernommenen Feldern und nach einem JSON-Rundlauf
bleibt die Abdeckung offen (`source: "session"`, `meterSignature: "not-evaluated"`).
In beiden Fällen bedeutet `verification: "not-evaluated"`, dass keine
eigenständige Tarif- oder Rechnungsprüfung erfolgt ist. Für das Original
`getSessionSourceFile(session)` verwenden. Die Zuordnung gilt für die
importierte Feldreferenz und bestätigt keine nachträglichen Änderungen.
Der Nachweis ist eine Laufzeitabfrage. Die Berichtsformate v1 bis v6
bleiben unverändert. Siehe `CHARGY-COST-001`.

### Ausführbare Invarianten und Fuzzing

`npm run test:properties` führt zuerst je Invariante die festen Beispiele
und anschließend die generierten Fälle aus. Das [Prüfprofil](invariants.json)
enthält Prädikate, Standard-Seed, Fallzahlen und den Regressionskorpus.
Die [Matrix](Traceability.de.md) verbindet jede ID mit Bedrohungen,
Implementierung und Test. Die Prädikate gelten unter den Voraussetzungen der
jeweiligen Generatoren. Bestandene Stichproben sind kein formaler Beweis.

Im Standardlauf dokumentiert `artifacts/audit-evidence.json` zu jeder
Invariante die fast-check-Version, den Seed und die ausgeführten Fallzahlen.
Der Audit-Check lehnt abweichende Seeds, verkürzte Läufe und einzelne
Wiederholungen ab. Bei einem Fehler in einem generierten Fall enthält
`artifacts/counterexamples/<ID>.json` das verkleinerte Beispiel und den
Pfad zur Wiederholung. Für eine [gezielte Wiederholung](SoftwareAudit.md#property-tests)
`CHARGY_INVARIANT`, `CHARGY_PROPERTY_SEED` und `CHARGY_PROPERTY_PATH`
aus der Datei übernehmen. Das Beispiel nach Prüfung dauerhaft in die
Liste `examples` der betroffenen ID aufnehmen.

### Softwaretrennung und signiertes Software-Audit-Paket

`npm run audit:check` prüft die [Modulgrenzen](software-boundaries.json),
erlaubte Laufzeitimporte, Zyklen und die Zuordnung aller Implementierungsmodule
und Node-Testsuiten. `artifacts/module-graph.json` dokumentiert die Ergebnisse
von `audit:verify`. `npm run audit:impact -- src/SignatureCrypto.ts` zeigt auch
indirekt betroffene Module und Anforderungen. Die statische Prüfung ersetzt
keine Prozessisolation und erfasst keinen Code in Fremdbibliotheken.

`npm run audit:package` erstellt eine lokale Vorschau mit Einmalschlüssel.
Das [Software-Audit-Paket](SoftwareAudit.md) enthält Quellen, Prüfnachweise,
Teststatus einschließlich übersprungener Fälle, SBOMs und das npm-Archiv.
Vor dem Entpacken die Freigabe mit einem unabhängig bezogenen Prüfer und
öffentlichen Schlüssel offline prüfen. Der Befehl
`node verify-software-audit.mjs ARCHIV.zip VERTRAUENSSCHLÜSSEL.pem COMMIT VERSION`
erwartet die vollständige Commit-ID und die Version ohne v. Ein mitgelieferter
Schlüssel allein belegt keine Herkunft. Die Freigabe bezieht sich auf den
Softwarestand. Einzelne Ladevorgänge benötigen weiterhin eigene Nachweise.

Bei Änderungen mit `npm run audit:impact -- src/OCPI.ts` beginnen.
Gemeinsame Hilfsfunktionen, neue Dateien und indirekte Abhängigkeiten
zusätzlich manuell prüfen. JSON aktualisieren, `npm run audit:generate`
ausführen und beide Sprachfassungen vor dem Prüflauf kontrollieren.
Für dieselbe Eigenschaft die ID beibehalten, bei verändertem Abnahmekriterium
eine neue vergeben. Die Matrix erfasst ausgewählte Prüfziele.

Dieses Dokument ist der zentrale technische Audit-Leitfaden für die Bibliothek **`@open-charging-cloud/chargy-core`** (`ChargyCore.TS`). Es richtet sich sowohl an Prüfstellen im gesetzlichen Mess- und Eichrecht (**Physikalisch-Technische Bundesanstalt (PTB)**, insb. AG 8.51 Metrologiesoftware / FB 2.3) als auch an **Benannte Stellen nach EU CRA** sowie an **NIS2-regulierte Ladeinfrastrukturbetreiber (CPOs, Stadtwerke, eMSPs)** und deren Prüfer im Umfeld des **BSI**.

> Dieser Leitfaden ordnet technische Nachweise den jeweiligen Prüfaufgaben zu. Die Bewertung des konkreten Produkts, seiner Einsatzumgebung und der Betreiberpflichten bleibt gesondert erforderlich.

---

## 1. Prüfgegenstand, Normativer Rahmen & Zuständigkeiten

| Merkmal | Wert |
|---|---|
| Paketname | `@open-charging-cloud/chargy-core` |
| Paketversion | Siehe [package.json](../package.json). Für lokale Änderungen zusätzlich Commit und Diff erfassen. |
| Lizenz | `AGPL-3.0-only` ([`LICENSE`](../LICENSE)) |
| Ziel-Laufzeiten | Node.js `>= 24.11.0` (`dist/node/index.js`) & Browser-ESM (`dist/browser/index.js`) |
| Sprache / Build | TypeScript 6 (`strict: true`, `noImplicitAny`, `strictNullChecks`), `tsup`, ESLint `strictTypeChecked` (`--max-warnings=0`) |
| Sicherheitsrichtlinie | [`SECURITY.md`](../SECURITY.md) (GitHub Private Vulnerability Reporting + PGP `0xC6CBE6A4`) |

### 1.1 Abgrenzung der Regelwerke & Prüfstellen

| Regelwerk | Prüfebene | Zuständige Stelle (DE / EU) | Rolle von `ChargyCore.TS` & Prüfungsfokus |
|---|---|---|---|
| **EU MID (RL 2014/32/EU)**, MessEG / MessEV, **WELMEC 7.2**, **PTB-A 50.7** | **Produkt** (Metrologie & Eichrecht) | **PTB** / Benannte Stelle nach MID (Modul B/D/F) | **Prüfgegenstand (Schicht A und beteiligte Schnittstellen)**: kryptografische Signaturprüfung, unverfälschte Messwertrekonstruktion, Softwaretrennung, Software-Identifikation & Freeze |
| **EU CRA (VO (EU) 2024/2847)** | **Produkt** (Cybersicherheit „Product with Digital Elements“) | **Benannte Stelle nach CRA** (Art. 39 ff.) / Marktüberwachungsbehörde | **Software-Komponente** (Abgrenzung Open-Source-Bibliothek `AGPL-3.0-only` / Open-Source-Steward nach Art. 24 vs. kommerzieller Inverkehrbringer nach Art. 13): Security-by-Design, Risikobewertung, SBOM, Reproducible Builds, Schwachstellenmanagement (Anhang I & VII) |
| **EU NIS2 (RL (EU) 2022/2555)** & deutsches BSIG | **Einrichtung / Betreiber** *(keine Benannte Stelle)* | **BSI** (nationale Aufsichtsbehörde) & Betreiber-Auditoren | **Lieferketten- & Krypto-Nachweis** für regulierte Betreiber im Sektor Energie (Anhang I Sektor 1 Elektrizität, inkl. Betreiber von Ladepunkten nach RL (EU) 2019/944 Art. 2 Nr. 33): Art. 21 Abs. 2 lit. d/e/f/h & Art. 23 |
| **EU AFIR (VO (EU) 2023/1804)** *(Kontext)* | **Ladeinfrastruktur / Preistransparenz** | Nationale Markt-/Regulierungsbehörden | Kontextbezug für Schicht-C-Erweiterungen ([`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts), [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts)) |

---

## 2. Softwaretrennung & Schichtenmodell (WELMEC 7.2 / PTB-A 50.7)

### 2.1 Drei-Schichten-Ökosystem

Die drei Komponenten teilen sich die Aufgaben der Prüfung, Anzeige und Ausführung. Der Prüfplan muss die tatsächlich eingesetzten Komponenten benennen.

```mermaid
flowchart TD
    subgraph Shells["Schicht 3: Plattform-Shells"]
        Web["ChargyWebApp (Browser)"]
        Desktop["ChargyDesktopApp (Electron / CLI / HTTP-API)"]
        Mobile["ChargyMobileApp (Cordova iOS/Android)"]
    end

    subgraph GUI["Schicht 2: ChargyGUI.TS (@open-charging-cloud/chargy-gui)"]
        Renderer["DOM-Renderer (measurementDetailsRenderer, domHelpers, SessionElementRegistry)"]
        POI["WWCP-POI Trust-UI & Panels (sessionPOIPanel, stationProofPanel, trustManagement, ...)"]
    end

    subgraph Core["Schicht 1: ChargyCore.TS (@open-charging-cloud/chargy-core)"]
        LR["Schicht A: Legally Relevant Core (Signaturprüfung, Hashbildung, Parsing signierter Messwerte, Plausibilität)"]
        CC["Schicht B: Container & Convenience Layer (ZIP/TAR/GZIP/BZIP2, PDF/A-3, QR-Code, URLs, I18N)"]
        EXP["Schicht C: Experimental / Extensions (PQC ML-DSA, LiveLink, COSE, BET-Tarif, QI-Digital)"]
    end

    Web --> GUI
    Desktop --> GUI
    Mobile --> GUI
    GUI --> Core
```

**Grenzen der Trennung**
- Die GUI rendert die Prüfergebnisse. Der XML-Import in `src/FormatDetection.ts` nutzt `DOMParser`, der [QR-Adapter](../src/qrcode/browser.ts) im Browser nutzt Canvas. Der [Bundle-Test](../tests/build/bundle-conditions.test.js) prüft `dist/node/index.js` auf `innerHTML`, `document.createElement` und `requestFullscreen`.
- [IMeasurementDetailModel](../src/MeasurementDetails.ts) verwendet `readonly` für die TypeScript-Schnittstelle. OCMF enthält Funktionen zur Beschriftung. Der [Prüfbericht](VerificationReport.md) hält die Ergebnisse für die maschinelle Verarbeitung separat und unveränderlich fest.
- `ChargyCore.TS` speichert keine DOM-Knoten an Mess- oder Sitzungsobjekten (kein `GUI`-Feld an `IChargingSession`); die Zuordnung erfolgt extern über `SessionElementRegistry` (`WeakMap`) in `ChargyGUI.TS`.
- `ChargyCore.TS` trifft **keine Vertrauensanker-Entscheidungen** (keine Root-CA-Verwaltung, kein persistenter Trust-Store); es prüft rein mathematisch gegen den im Datensatz oder explizit übergebenen öffentlichen Schlüssel.

### 2.2 Interne Abgrenzung innerhalb von `ChargyCore.TS`

A, B und C beschreiben Aufgaben. Eine Datei kann mehrere Aufgaben erfüllen. Die Builds für Node und Browser bündeln diese gemeinsam. Bei der Änderungsbewertung zählen alle aufgerufenen Funktionen und Abhängigkeiten.

#### Schicht A — Legally Relevant Core (eichrechtlich & metrologisch relevanter Prüfkern)
Der Prüfpfad umfasst die folgenden Module sowie gemeinsam genutzte Funktionen aus B und C. Siehe Abschnitt 8 zur Änderungsbewertung.

| Bereich | Quelldateien | Verantwortung |
|---|---|---|
| **Kryptografie & Kodierung** | `src/SignatureCrypto.ts`, `src/ASN1.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts` | Signaturverifikation (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), strikte Zero-Dependency ASN.1-DER-Dekodierung (SPKI & `ECDSA-Sig-Value`), Legacy-`secp224k1`, kanonisches JSON (RFC 8785) |
| **Abstrakte Prüferbasis & Detailmodell** | `src/ACrypt.ts`, `src/MeasurementDetails.ts` | Kurven-Instanziierung, gemeinsame Verifikations- und Detailmodell-Builder (`BuildMeasurementDetails`), DOM-freie Ausgabe (`IMeasurementDetailModel`) |
| **Signierte Messwertformate** | `src/OCMF.ts`, `src/OCMFTypes.ts`, `src/OCMFDocuments.ts`, `src/OCMFRecords.ts`, `src/OCMFSessionVerification.ts`, `src/OCMFSignatureValidation.ts`, `src/OCMFAlgorithms.ts`, `src/Alfen.ts`, `src/BSMCrypt01.ts`, `src/chargeIT.ts`, `src/chargePoint.ts`, `src/EDL40.ts`, `src/EMHCrypt01.ts`, `src/GDFCrypt01.ts`, `src/Mennekes.ts`, `src/PCDF.ts` | Parsing der signierten Nutzdaten, Rekonstruktion der Hash-Eingabe, kryptografische Signaturprüfung, Messwert- und Statusauswertung (inkl. disjunkter 64-Bit-Serialisierung `SetUInt64D`/`SetInt64D` und strikter Ablehnung doppelter JSON-Schlüssel in OCMF) |
| **Eichrechtliche Hüllformate & Plausibilität** | `src/SAFE_XML.ts`, `src/PTBContainer.ts`, `src/MeterKeyVerification.ts`, `validationRules.json` | SAFE-XML-Verarbeitung, PTB-OCMF-Container, autoritative Zählerschlüssel-Bindung, Plausibilitätsregeln (Energie-/Zeit-/Leistungsgrenzen; `1500 kWh`-E-LKW-Grenze als nicht-metrologische Warnung) |
| **Metrologische Datenmodelle & Hilfsfunktionen** | `src/interfaces/IChargeTransparencyRecord.ts`, `src/interfaces/chargyInterfaces.ts`, `src/interfaces/chargyLib.ts` | Unverfälschte Datenstrukturen (`IChargeTransparencyRecord`, `IChargingSession`, `IMeasurement`, `IMeasurementValue`, Verifikationsergebnisse), UTC-Zeitparsing, strikte 64-Bit-Codierer, RFC-8259-Duplicate-Key-Scanner, Hash-Helfer |
| **Steuerung und gemeinsame Prüfpfade** | `src/chargy.ts`, `src/RecordVerification.ts`, `src/RecordIndex.ts`, `src/SessionVerification.ts`, `src/EnergyQuantities.ts`, `src/LiveLinkPublicKeys.ts` | Auswahl des Verfahrens, Schlüsselkonflikte, Sitzungsstatus und Plausibilität, Umrechnung in Joule sowie `readPublicKey` für die externe Schlüsselbindung |

Für [Bericht v7](VerificationReport.md#audit-profile-v7) mit
`reportVersion: 7` ausschließlich den Preis im Alfen-Container ändern.
Der Feldhash muss sich ändern, beide Zählersignaturen müssen gültig bleiben.
`Billing.Evidence` im Entscheidungsprotokoll v3 weist die Abrechnung als
ungeprüft aus. `software.components` mit dem unabhängig authentifizierten
Build-Manifest abgleichen. Die Quellhashes betreffen die aufgerufenen Prüfer,
die Paket-URLs und SHA-512-Werte den Lockfile-Stand. Die tatsächliche
Installation der Anwendung gesondert prüfen. Den Vertrauensanker für das
Replay mit `evidencePolicySha256` aus der lokalen Konfiguration berechnen.
Eine andere Prüfzeit oder ein abweichender Pin muss erkennbar sein. Die im
Bericht genannten Fingerabdrücke erteilen keine Schlüsselberechtigung.

Für die [Importprüfung](SoftwareArchitecture.md#import-and-verification-boundaries)
den Weg eines Belegs von `ImportScopes.ts` und `ImportKeys.ts` über
`FormatDetection.ts` bis zu `RecordVerification.ts` verfolgen. Bei Live-Links
prüft `LiveLinkImport.ts` Dokument und Logmeldungen vor der optionalen
Messwertprüfung. `CTRMerge.ts` führt die Ergebnisse erst nach der Einzelprüfung
zusammen. Mit `ImportIsolation.tests.ts` Originalbytes, Schlüsselkonflikte und
die Archivtiefe prüfen. Die sechste GZIP-Schicht muss scheitern, ein neuer
Aufruf mit fünf Schichten muss wieder gelingen. In Entscheidungsprotokollen
bleibt `chargy.ts` der stabile öffentliche Einstiegspunkt.

#### Schicht B — Container- & Convenience-Layer
Diese Module wählen Dokumente aus und übergeben Originaldaten, Schlüssel und Metadaten an die Prüfer. Prüfen, welche Felder die Signatur abdeckt und welche aus dem Container stammen.

| Bereich | Quelldateien | Verantwortung & Sicherheitsgrenzen |
|---|---|---|
| **Format-Erkennung & Archiv-Entpackung** | `src/FormatDetection.ts`, `src/ArchiveExtraction.ts`, `src/ImportMedia.ts`, `src/XMLContainer.ts`, `src/OCPI.ts` | Erkennung von JSON/XML/OCMF/PCDF/ZIP/TAR/GZIP/BZIP2/PDF/A-3; pro-Aufruf isolierter `RecordIndex` (bei Parallelverarbeitung den Rückgabewert verwenden); harte DoS-Grenzen: `MAX_ARCHIVE_NESTING_DEPTH = 5`, `MAX_ARCHIVE_ENTRIES = 1000`, `MAX_DECOMPRESSED_BYTES = 50 MiB` (inkl. Streaming-BZIP2-Abbruch & STORED-ZIP-Längenprüfung); `resolveURLs = false` als sicherer Default |
| **PDF/A-3-Anhang-Extraktion** | `src/pdfjs/browser.ts`, `src/pdfjs/node.ts`, `src/pdfjs/runtime.ts` | Extraktion eingebetteter `.chargy`-, `.xml`-, `.json`- und `.csv`-Anhänge aus PDF/A-3-Rechnungen über `pdfjs-dist` (`#pdfjs-runtime`, saubere Trennung Browser vs. Node-Legacy, Fail-Closed-Fehlerfang bei korrupten PDFs) |
| **QR-Code-Extraktion** | `src/qrCodeReader.ts`, `src/qrcode/browser.ts`, `src/qrcode/node.ts`, `src/qrcode/runtime.ts`, `src/qrcode/types.ts` | Dekodierung von QR-Code-Bildern (PNG/JPEG/SVG) über `jsqr` (`#qrcode-runtime`, optional `@napi-rs/canvas` / `pngjs` / `jpeg-js` in Node) |
| **Schlüsseldateien, URLs & Lokalisierung** | `src/interfaces/IPublicKeyInfo.ts`, `src/interfaces/IURL.ts`, `i18n.json`, `src/index.ts`, `src/declarations.d.ts` | Erkennung separater Public-Key-Dateien, URL-Validierung (`is-url-superb`), mehrsprachige Meldungstexte |

#### Schicht C — Experimental / Erweiterungen
Die folgenden Erweiterungen teilen sich Code mit A. Insbesondere `OCMF*.ts`, `SignatureCrypto.ts`, `EnergyQuantities.ts` und `LiveLinkPublicKeys.ts` sind jeweils auch auf Auswirkungen auf bestehende Formate zu prüfen.

| Bereich | Quelldateien | Status & Abgrenzung |
|---|---|---|
| **Post-Quantum & EdDSA in OCMF / JSON** | `src/SignatureCrypto.ts` (`ML-DSA-44/65/87`, `Ed25519*`, `Ed448*`), `src/OCMFSignatureValidation.ts`, `src/OCMFAlgorithms.ts` | Chargy-Erweiterung über OCMF-Basisstandard hinaus; nutzt `@noble/post-quantum` (FIPS 204) und `@noble/curves` |
| **Charge Transparency LiveLink & COSE-Schlüssel** | `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/LiveSessionContinuity.ts`, `src/interfaces/IChargeTransparencyLiveLink.ts` | Dokument-Signaturen auf LiveLink-JSON, COSE_Key (RFC 9052 via `@vanaheimr/cose` & `@vanaheimr/metrological-cbor`), CPO-Schlüsselrotation & Live-Sitzungskontinuität |
| **CTR-EV Fahrzeugprüfung, mCBOR & COSE** | `src/EVSignaturePolicy.ts`, `src/EnergyQuantities.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVClockAlignment.ts`, `src/EVMeasurementVerification.ts`, `src/EVConfirmationVerification.ts`, `src/ScheduledReadingVerification.ts`, `src/EVReconciliation.ts`, `src/EVDualCTRMerge.ts`, `src/interfaces/IChargeTransparencyRecordEV.ts`, [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | Fahrzeugseitige Charge-Transparency-Record-Prüfung: gepinntes JCS-Signaturprofil v1 (`CTR_EV_JCS.md`), exakte Joule-Arithmetik, schemapfadgeprüftes Metrological CBOR (Tag 44252) & `COSE_Sign1` + RFC-9338-Gegensignaturen (inkl. Detached Payloads), Uhrschritt-Segmentierung, Bestätigungs- & Terminmesswertprüfung, Bezug-/Rückspeisungsbilanz sowie konflikterhaltender Dual-CTR-Merge |
| **Tarif- & Preisbindung** | `src/SessionPriceContext.ts`, `src/OCMF_BET_TariffTextExtension.ts` | Auswertung der Bonner-Eichrechtstage-Tariftext-Erweiterung (BET) und Sitzungs-Preisbindung |
| **QI-Digital & PTB-DCC-v3.4.0-Prüfung** | `src/DCCVerification.ts`, `src/DCCTypes.ts`, `src/DCCDocuments.ts`, `src/DCCCalibration.ts`, `src/DCCSessionVerification.ts`, `src/DCCSummary.ts`, `src/QIDigital_DCC.ts`, `src/QIDigital_DCoC.ts`, `src/QIDigital_DCoA.ts` | Offline-PTB-DCC-v3.4.0-/D-SI-v2.3.0-XSD-, XMLDSig- & binäre `mCBOR-DCC`-Prüfung (`COSE_Sign` Tag `98` / Tag `55799`; klassisch, `ML-DSA`, `HashML-DSA`, `SLH-DSA`, RFC-9909-`HashSLH-DSA` & RFC-10073-Hybrid via `@vanaheimr/dcc`) gegen gepinnte Laborschlüssel; `dccHash`- & Seriennummer-/Modell-/Firmware-Bindung, Zeit- & Betriebsbereichsprüfung, Ablehnung unterschätzter Unsicherheiten, DCC-gestützte GUM-Energiebilanzen, V2G-Asymmetrie- & 4-Leiter-HPC-Steckerwiderstandsdiagnose |

---

## 3. Bedrohungsmodell & Vertrauensgrenzen (Threat Model — EU CRA Anh. I & VII / WELMEC 7.2)

### 3.1 Vertrauensgrenzen (Trust Boundaries)

```mermaid
flowchart LR
    Untrusted["Nicht vertrauenswürdige Eingaben (.chargy, .xml, .pdf, .zip, .bz2, QR-PNG, JSON)"]
    TB1["Vertrauensgrenze 1: Schicht B (Archiv-Limits, Fail-Closed-Parser, kein Netz bei resolveURLs=false)"]
    TB2["Vertrauensgrenze 2: Schicht A (ASN.1 DER, Duplicate-Key-Ablehnung, Kryptografie, Plausibilität)"]
    Out["Reines Datenmodell (IChargeTransparencyRecord / IMeasurementDetailModel — kein HTML/DOM)"]
    Host["Vertrauensgrenze 3: Aufrufer / GUI / Trust Store (PKI, Zähler-Key-Abgleich, Rendering)"]

    Untrusted --> TB1 --> TB2 --> Out --> Host
```

### 3.2 Angreifermodell & Schutzziele (Risikobewertung)

**Angenommener Angreifer:** Ein externer oder manipulativer Akteur (z. B. kompromittiertes Backend, gefälschte Rechnung per E-Mail, manipulierter Container), der beliebige Bytes als Eingabedateien an `ChargyCore.TS` übergeben kann — **ohne** Besitz des privaten Schlüssels des eichrechtskonformen Messgeräts.

| Bedrohung / Angriffsvektor | Risiko ohne Gegenmaßnahme | Technische Kontrolle in `ChargyCore.TS` | Automatisierter Nachweis |
|---|---|---|---|
| **Signaturfälschung / Payload-Manipulation** | Falsche kWh-, Preis- oder Zeitwerte erscheinen als gültig | Mathematische Verifikation über `@noble/*`, striktes DER (`src/ASN1.ts`), striktes EdDSA (`zip215: false`), keine stillen Kurven-Fallbacks | Format-Testsuites, [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) |
| **JSON Duplicate-Key Smuggling (`"RV"` doppelt / Unicode-Escape)** | Signierte Rohbytes enthalten anderen Wert als `JSON.parse()` anzeigt | Iterativer RFC-8259-Scanner `parseJSONWithoutDuplicateKeys` lehnt doppelte und Unicode-escapte Schlüssel in OCMF-Payload & -Signatur fail-closed ab | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Einzelne Surrogate in JSON (`"\ud83d"`)** | UTF-8 kann den Text nicht darstellen, Implementierungen signieren und hashen deshalb verschiedene Bytes | `parseJSONText` lehnt solche JSON- und OCMF-Daten beim Einlesen ab, `canonicalJSONStringify` lehnt sie ab, wie RFC 8785 es verlangt | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts) |
| **64-Bit-Signaturrekonstruktions-Kollision (`-1` vs. `2^64-1`)** | Verschiedene numerische Werte serialisieren auf identische Hash-Eingabebytes | Disjunkte Grenzen in `SetUInt64D` (`[0, 2^64-1]`) und `SetInt64D` (`[-2^63, 2^63-1]`), Ablehnung außerhalb des Bereichs (`InvalidMeasurement`) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Falscher / ausgetauschter Public Key im Container** | Angreifer legt eigenes Schlüsselpaar zur gefälschten Signatur bei | `RecordIndex.addMeter()` schlägt bei abweichenden Schlüsseln zur gleichen `energyMeterId` fehl (Fail-Closed); `verifyOCMFSessionWithMeterKey()` prüft ausschließlich gegen extern autorisierten Schlüssel und meldet `key-conflict` | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **DoS via Archivbomben (ZIP, GZIP, BZIP2, Rekursion)** | OOM-Absturz oder CPU-Erschöpfung im Browser/Server | Harte Limits: Tiefe `<= 5`, Einträge `<= 1000`, Größe `<= 50 MiB`; Streaming-Abbruch bei GZIP und BZIP2 (`decodeBzip2WithinLimit`); STORED-ZIP-Längenprüfung | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **DoS via tief verschachteltes XML oder SML** | Das Einlesen blockiert die Anwendung minutenlang oder erschöpft den Stack | `checkXMLLimits` (`src/ResourceLimits.ts`) vor dem Parsen: `<= 100` Ebenen, `<= 128` Attribute je Element, nur wohlgeformtes XML; SML-Listen `<= 64` Ebenen, Längen nur innerhalb der Daten (`src/EDL40.ts`) | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) |
| **Cross-Request State Leakage bei Parallelverarbeitung** | Parallele `Promise.all()`-Aufrufe vertauschen Sitzungen oder Zähler | Pro-Aufruf isolierter `RecordIndex` in `processChargeTransparencyRecord()` | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) |
| **XSS / Code-Injection über Messwert-Metadaten** | Einschleusung von Skriptcode über `TT`, `GI`, XML-Texte oder Dateinamen | Getrennte HTML-Darstellung, Prüfung ausgewählter DOM-Zugriffe im Node-Bundle. Die GUI muss Metadaten als Text behandeln. | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Ungewollte Netzwerkzugriffe (SSRF / Tracking)** | Eingebettete URLs lösen stille HTTP-Anfragen aus | `resolveURLs = false` per Default; Netzabruf nur bei expliziter Aktivierung durch den Aufrufer | [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts) |

### 3.3 Bewusste Scope-Grenzen (Was `ChargyCore.TS` ausdrücklich NICHT löst)
- **Zähler-Vertrauensanker / PKI** — Die Anwendung legt vertrauenswürdige Identitäten fest. ChargyCore kann damit signierte Schlüsselzuordnungen prüfen. Der Abgleich mit dem Aufdruck am Zähler erfordert eine unabhängige Kontrolle vor Ort.
- **Integrität der Laufzeitumgebung:** Kompromittierte Betriebssysteme, Browser-Erweiterungen, Node.js-Binaries oder manipulierte Abhängigkeiten außerhalb von `package-lock.json` liegen außerhalb des Kontrollbereichs der Bibliothek.
- **Manipulation vor dem Messgerät:** Physische Eingriffe am Messwandler oder vor der Signaturbildung im geeichten Zähler liegen im Bereich der Messgeräte-Zulassung.

---

## 4. Zuordnung technischer Nachweise (EU MID, EU CRA und EU NIS2)

### 4.1 Messsoftware und Nachprüfbarkeit

Grundlage sind [WELMEC Guide 7.2:2025](https://www.welmec.org/welmec/documents/guides/7.2/2025/WELMEC_Guide_7.2_2025.pdf) und [PTB-A 50.7](https://www.ptb.de/cms/fileadmin/internet/fachabteilungen/abteilung_2/2.3_elektrische_energiemesstechnik/2.34/download_234/ptb-a50_7.pdf#page=8). Die Zuordnung ist eine Arbeitshilfe. Typ P oder U, Risikoklasse und anwendbare Erweiterungen sind für das jeweilige Messsystem zu begründen.

| WELMEC-7.2- / PTB-Anforderung | Technische Umsetzung in `ChargyCore.TS` | Nachweis / Verifikation |
|---|---|---|
| **P1 / U1 — Dokumentation** | Messsystem, Datenfluss, Schnittstellen und eingesetzte Formate dokumentieren. | [Architektur](SoftwareArchitecture.md), Abschnitte 2 und 5 |
| **P2 / U2 — Softwareidentifikation** | Version, Commit und Prüfsummen erfassen. Identifikation am eingesetzten System gesondert prüfen. | [Build-Manifest](../scripts/verify-reproducible-build.mjs), Abschnitt 7 |
| **Rechengenauigkeit** | Vorzeichen des Alfen-Skalars und Differenzen oberhalb von `2^53` prüfen. Energiegrenzen werden in Joule verglichen. | [Alfen](../tests/ALFEN.tests.ts), [Energie](../src/EnergyQuantities.ts) |
| **P3 / P4 — Benutzer- und Kommunikationsschnittstellen** | Eingaben, Befehle und Parameter am Gesamtsystem prüfen. Der Core prüft importierte Messwerte erneut anhand der Originaldokumente, soweit vom Format unterstützt. | [CTR-Reimport](../tests/CTRJSONReverification.tests.ts), [Schlüsselbindung](../tests/MeterKeyVerification.tests.ts) |
| **Plausibilität** | `chargingSession.totalEnergy.rule` prüft Bezug pro Register. Bei Überschreitung wechselt der Sitzungsstatus zu `InplausibleMeasurement`. Die Signaturstatus der Einzelwerte bleiben erhalten. | [Regeln](../validationRules.json), [Grenzwerte](../tests/PTBContainer.tests.ts), Abschnitt 9 |
| **Extension S — Softwaretrennung** | Relevante Funktionen, Parameter und schützende Schnittstellen im Produkt bestimmen. Die Rollen A/B/C allein belegen keine Trennung. | Abschnitte 2 und 8 |
| **Extension T — Schutz übertragener Daten** | Prüfung der vom Zähler signierten Nutzdaten. Schlüsselherkunft und unsignierte Hüllfelder separat bewerten. | Abschnitt 5.1 (Traceability Matrix) |
| **Extension L — Speicherung von Messdaten** | Wiederholungsprüfung archivierter Messwerte und historischer Schlüsselzuordnungen. Speicher und Aufbewahrung im Gesamtsystem prüfen. | [Reimport](../tests/CTRJSONReverification.tests.ts), [historische Bindung](../tests/MeterKeyVerification.tests.ts) |
| **Extension I — Gerätespezifische Anforderungen** | Zutreffende Anforderungen für die Messgeräteart auswählen. | Produktspezifischer Prüfplan |
| **PTB-A 50.7 Abschn. 3.1.1.3 B — Transparenzsoftware** | `BuildMeasurementDetails` liefert Prüfdaten für die Anzeige. Rechnungsvergleich durch Laien und Gebrauchsanleitung am konkreten Produkt prüfen. | [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |

### 4.2 EU CRA (Verordnung (EU) 2024/2847 — Produkt-Cybersicherheit & Anhang VII)

> **Rollenabgrenzung (Art. 13 vs. Art. 24 EU CRA):** Als unter `AGPL-3.0-only` veröffentlichte Open-Source-Bibliothek unterstützt `ChargyCore.TS` sowohl kommerzielle Hersteller, die die Bibliothek in ein Produkt mit digitalen Elementen (z. B. Desktop-/Mobile-Transparenzsoftware) integrieren (**Art. 13**), als auch Anforderungen an Open-Source-Software-Stewards (**Art. 24**). Die folgende Tabelle deckt die wesentlichen Anforderungen aus **Anhang I Teil I & II** sowie die technische Dokumentation nach **Anhang VII** ab:

| EU-CRA-Anforderung | Technische Umsetzung in `ChargyCore.TS` | Nachweis / Verifikation |
|---|---|---|
| **Anhang I Teil I (1) — Security-by-Design, keine bekannten ausnutzbaren Schwachstellen** | Kein `elliptic` (CVE-belastet), kein `asn1.js`, kein `moment`; stattdessen auditierte `@noble/*`-Bibliotheken, eigener strikter Zero-Dependency ASN.1-DER-Parser (`src/ASN1.ts`), lockfile-gepinnte Abhängigkeiten | `npm audit --omit=dev --audit-level=high` in CI (`supply-chain-audit`); [`package-lock.json`](../package-lock.json) |
| **Anhang I Teil I (2)(a)/(b) — Sichere Standardkonfiguration** | `resolveURLs = false` per Default; keine stillen Fallbacks bei unbekannten Kurven/Algorithmen; strikte Fail-Closed-Ablehnung | [`src/FormatDetection.ts`](../src/FormatDetection.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) |
| **Anhang I Teil I (2)(e)/(f) — Integrität & Vertraulichkeit** | Verifikationspfade arbeiten rein lesend auf öffentlichen Schlüsseln; kanonische JSON-Serialisierung (RFC 8785); striktes EdDSA (`zip215: false`); Schutz gegen Duplicate-JSON-Keys | [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Anhang I Teil I (2)(g)/(i) — Verfügbarkeit & DoS-Härtung** | Harte Grenzen bei Archiv-Entpackung: Tiefe `<= 5`, Einträge `<= 1000`, Größe `<= 50 MiB`; Streaming-Abbruch bei GZIP & BZIP2; XML: Tiefe `<= 100`, Attribute je Element `<= 128`; SML-Listen: Tiefe `<= 64`; separate Schlüssel mal Dokumente: `<= 2.000` Prüfungen | [`src/ArchiveExtraction.ts`](../src/ArchiveExtraction.ts), [`src/ResourceLimits.ts`](../src/ResourceLimits.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Anhang I Teil I (2)(j) — Minimierung der Angriffsfläche** | Getrennte Darstellung und Bundle-Tests für ausgewählte DOM-Zugriffe, striktes TypeScript und ESLint | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`eslint.config.js`](../eslint.config.js) |
| **Anhang I Teil II (1) — Maschinenlesbare SBOM** | Deterministische Erzeugung von **CycloneDX 1.6** (`sbom.cdx.json`) **und** **SPDX 2.3** (`sbom.spdx.json`) ausgehend vom Root-`package.json`-Abhängigkeitsgraphen (inkl. optionaler Laufzeitpakete wie `pngjs`), mit spezifikationskonformen Hashbezeichnern (`SHA-512` in CycloneDX, `SHA512` in SPDX), PURLs, Lizenzen, Abhängigkeitsgraph automatisierter Struktur- und `SOURCE_DATE_EPOCH`-Determinismusprüfung sowie Offline-Validierung gegen die SHA-256-gepinnten offiziellen Schemas (`schemas/`) | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs), [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs), [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), CI-Job `supply-chain-audit` |
| **Anhang I Teil II (2)/(5) & Art. 14 — Schwachstellenbehandlung & Meldefähigkeit** | Vertrauliche Meldung über GitHub Private Vulnerability Reporting sowie PGP (`0xC6CBE6A4`); klare Support-Versionstabelle (nur `>= 0.28.0`). Bei Integration in kommerzielle Produkte unterstützt die Versionierungs- und Advisory-Struktur die **24h-Frühwarnung / 72h-Meldung** nach Art. 14 CRA gegenüber ENISA/CSIRT | [`SECURITY.md`](../SECURITY.md), [`CHANGELOG.md`](../CHANGELOG.md) |
| **Anhang I Teil II (8) & Anhang VII — Technische Dokumentation & Reproduzierbarkeit** | Zweckbestimmung, Architektur (Abschnitt 2), Risikobewertung (Abschnitt 3), Traceability Matrix (Abschnitt 5), Krypto-Inventar (Abschnitt 6) sowie **Cross-OS Reproducible Builds (Linux vs. Windows vs. macOS)** inkl. Tarball-Hashes | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

### 4.3 EU NIS2 (Richtlinie (EU) 2022/2555 & BSIG) — Lieferketten-Nachweise für Betreiber (CPOs / Stadtwerke / eMSPs)

Ladeinfrastrukturbetreiber (CPOs), Stadtwerke und Energieversorger fallen im Sektor **Energie (Anhang I Sektor 1 Elektrizität)** unter die Risikomanagement- und Meldepflichten der **EU NIS2**. Obwohl NIS2 **keine Produktzertifizierung durch eine Benannte Stelle** vorsieht, müssen Betreiber im Rahmen von BSI-Prüfungen die Sicherheit ihrer Software-Lieferkette nachweisen. `ChargyCore.TS` stellt hierfür folgende prüffähige Nachweise bereit:

| NIS2-Artikel (RL 2022/2555) | Anforderung an den Betreiber (CPO / eMSP) | Konkreter Nachweis durch `ChargyCore.TS` |
|---|---|---|
| **Art. 21 Abs. 2 lit. d — Sicherheit der Lieferkette** | Nachvollziehbarkeit von Komponenten, Drittbibliotheken und Build-Integrität bei Zulieferern | Deterministische & **offline schema-validierte CycloneDX-1.6- & SPDX-2.3-SBOMs**, lockfile-gepinnte Abhängigkeiten (`package-lock.json`), **Cross-OS Reproducible Builds (Linux/Windows/macOS)** mit `SHA512SUMS.txt` & `TARBALL-SHA512SUMS.txt`, automatisierter `npm audit`-Check |
| **Art. 21 Abs. 2 lit. e — Sicherheit bei Erwerb, Entwicklung & Wartung inkl. Schwachstellenmanagement** | Geordneter Prozess für Schwachstellenmeldungen, Patches und sichere Entwicklung | [`SECURITY.md`](../SECURITY.md) (Private Vulnerability Reporting + PGP `0xC6CBE6A4`), strikte statische Analyse (`tsc`, `eslint --max-warnings=0`), dokumentierte Patch- & PTB-Freeze-Regeln (Abschnitt 8), lückenloses [`CHANGELOG.md`](../CHANGELOG.md) |
| **Art. 21 Abs. 2 lit. f — Wirksamkeitsprüfung** | Node-, Bundle- und Chromium-Tests unter Linux und Windows, Build-Vergleich zusätzlich unter macOS | JUnit-Berichte je CI-Lauf, Branch-Schwellwerte in [vitest.config.ts](../vitest.config.ts) |
| **Art. 21 Abs. 2 lit. h — Konzepte und Verfahren für Kryptografie und Verschlüsselung** | Vollständige Transparenz über eingesetzte Algorithmen, Schlüssellängen, Altlasten und Post-Quantum-Readiness | Vollständiges Kryptografie-Inventar (Abschnitt 6) mit klarer Abgrenzung historischer Eichrechts-Kurven (`secp192r1`/`secp224k1`, in OCMF gesperrt), Verzicht auf `elliptic` und vorhandenem **NIST-FIPS-204-Post-Quantum-Migrationspfad (`ML-DSA-44/65/87`)** |
| **Art. 23 — Berichtspflichten bei Sicherheitsvorfällen (24h / 72h / 1 Monat)** | Betreiber müssen erhebliche Vorfälle fristgerecht an das BSI melden können | Vertrauliche Erstkoordination über [`SECURITY.md`](../SECURITY.md) und GitHub Security Advisories mit eindeutigen betroffenen Versionsbereichen, sodass integrierende Betreiber ihre eigene Betroffenheitsanalyse innerhalb der 24h-/72h-Frist durchführen können |

---

## 5. Traceability Matrix (Anforderung / Format → Code → Positive & Negative Tests)

### 5.1 Signierte Messwert- & Containerformate

| Format / Bereich | Schicht | Quelldatei(en) & zentrale Symbole | Positive Testfälle (gültige Nachweise) | Negative & Randfall-Testfälle (Manipulation / Ablehnung) |
|---|---|---|---|---|
| **OCMF (v0.1 – v1.4)** | A | [`src/OCMF.ts`](../src/OCMF.ts) (`OCMF`, `TryToParseOCMFDocuments`), [`src/OCMFRecords.ts`](../src/OCMFRecords.ts), [`src/OCMFSessionVerification.ts`](../src/OCMFSessionVerification.ts) (`OCMFv1_x`, `VerifyChargingSession`, `BuildMeasurementDetails`) | [`tests/OCMF.tests.ts`](../tests/OCMF.tests.ts), [`tests/OCMFVersions.tests.ts`](../tests/OCMFVersions.tests.ts), [`tests/OCMFSessionIdentity.tests.ts`](../tests/OCMFSessionIdentity.tests.ts), [`tests/OCMFTariffText.tests.ts`](../tests/OCMFTariffText.tests.ts) | [`tests/OCMFDiagnostics.tests.ts`](../tests/OCMFDiagnostics.tests.ts), [`tests/OCMFErrorPropagation.tests.ts`](../tests/OCMFErrorPropagation.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) |
| **OCMF Moderne & PQC-Signaturen (Ed25519, Ed448, ML-DSA)** | C | [`src/OCMFSignatureValidation.ts`](../src/OCMFSignatureValidation.ts), [`src/OCMFAlgorithms.ts`](../src/OCMFAlgorithms.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) (`getSignatureSuite`) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (Ed25519, Ed448, ML-DSA-44/65/87, SHA-384/SHA-512) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (manipulierte Payload, falscher Schlüssel, ungültige Kodierung, abgelehnte Brainpool-/192-Bit-Kurven) |
| **ALFEN (inkl. SAFE XML & QR-PNG)** | A | [`src/Alfen.ts`](../src/Alfen.ts) (`Alfen`, `AlfenCrypt01`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (SAFE-XML, QR-Code PNG/JPEG, negativer Skalar `signed-negative-scale.alfen`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (unplausible Messwerte, 64-Bit-Grenzen, manipulierte Signatur/Nutzdaten) |
| **BAUER BSMCrypt01** | A | [`src/BSMCrypt01.ts`](../src/BSMCrypt01.ts) (`BSMCrypt01`) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (`secp256r1`, Statusbits, Zählerstände) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (manipulierte Felder, BSM-Energie-Plausibilität, ungültige Signatur) |
| **chargeIT (Alt & Neu)** | A | [`src/chargeIT.ts`](../src/chargeIT.ts) (`ChargeIT`) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (EMH, BSM, Alfen in chargeIT-Hülle) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (ungültige Signatur, defekte/unvollständige Container) |
| **ChargePoint (`secp224k1` / `secp256r1`)** | A | [`src/chargePoint.ts`](../src/chargePoint.ts) (`ChargePoint`, `ChargePointCrypt01`), [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) (Off-Curve-Punkte, ungültige Signaturen, falsche Schlüssel) |
| **EDL40 / ISA-EDL40** | A | [`src/EDL40.ts`](../src/EDL40.ts) (`EDL40Crypt01`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (SML-Rohdaten, PDF/A-3, `secp192r1`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (Signaturfehler, beschädigte Nutzdaten) |
| **EMHCrypt01** | A | [`src/EMHCrypt01.ts`](../src/EMHCrypt01.ts) (`EMHCrypt01`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (320-Byte-Struktur, `secp192r1`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (fehlerhafte Signatur / Statusflags / 64-Bit-Grenzen) |
| **Mennekes EDL40 XML** | A | [`src/Mennekes.ts`](../src/Mennekes.ts) (`Mennekes`, `MennekesCrypt01`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (XML & PDF/A-3, `secp192r1`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (ungültige Signatur, fehlerhafte XML-Struktur) |
| **PCDF (Porsche Charging Data Format)** | A | [`src/PCDF.ts`](../src/PCDF.ts) (`PCDF`, `PCDFCrypt01`) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (DC-Ladevorgang, Signaturprüfung) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (manipulierte Felder, Fuzz-Mutationen, ungültige Signatur/Header) |
| **SAFE XML & KEBA** | A | [`src/SAFE_XML.ts`](../src/SAFE_XML.ts) (`SAFEXML`), [`src/XMLContainer.ts`](../src/XMLContainer.ts) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts), [`tests/SAFE_withChargyExtensions.tests.ts`](../tests/SAFE_withChargyExtensions.tests.ts), [`tests/KEBA.tests.ts`](../tests/KEBA.tests.ts) (inkl. PDF/A-3) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts) (fehlerhafte XML-Namespaces, manipulierte Nutzdaten) |
| **PTB OCMF Container** | A | [`src/PTBContainer.ts`](../src/PTBContainer.ts) (`PTB`) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (Start- und Endsignatur, Altdaten, Schemafehler) |
| **OCPI CDR Container** | B | [`src/OCPI.ts`](../src/OCPI.ts) (`OCPI`) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) |
| **Zählerschlüssel-Bindung (POI → Core)** | A | [`src/MeterKeyVerification.ts`](../src/MeterKeyVerification.ts) (`verifyOCMFSessionWithMeterKey`, `verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (Schlüsselkonflikt, fremder Zähler, nicht-kanonische Schlüssel, Algorithmus-/CT-Abweichung, Schlüsselwechsel im historischen Dokument, abgelaufene Zuordnung) |
| **OCMF BET Tariftext-Erweiterung** | C | [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts), [`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) (ungültige Tarifsyntax, Dezimalgenauigkeit) |
| **Charge Transparency LiveLink, Dokument-Signaturen & COSE-Schlüssel** | C | [`src/DocumentSignatures.ts`](../src/DocumentSignatures.ts), [`src/LiveLinkPublicKeys.ts`](../src/LiveLinkPublicKeys.ts), [`src/LiveSessionContinuity.ts`](../src/LiveSessionContinuity.ts) | [`tests/ChargeTransparencyLiveLink.tests.ts`](../tests/ChargeTransparencyLiveLink.tests.ts), [`tests/DocumentSignatures.tests.ts`](../tests/DocumentSignatures.tests.ts), [`tests/LiveLinkPublicKeys.tests.ts`](../tests/LiveLinkPublicKeys.tests.ts), [`tests/LiveSessionContinuity.tests.ts`](../tests/LiveSessionContinuity.tests.ts), [`tests/LiveCPOAuthority.tests.ts`](../tests/LiveCPOAuthority.tests.ts) | Dieselben Test-Suites prüfen explizit: unregistrierte COSE-Kurven, Schlüsselwechsel ohne Co-Signatur, manipulierte Dokument-Signaturen, unbekannte Key-IDs, fehlerhafte Kodierungen |
| **CTR-EV (Fahrzeugmessungen, JCS-Profil v1, mCBOR Tag 44252, COSE_Sign1, Dual-CTR & Energiebilanz)** | C | [`src/EVSignaturePolicy.ts`](../src/EVSignaturePolicy.ts), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts), [`src/EVMetrologicalCBOR.ts`](../src/EVMetrologicalCBOR.ts), [`src/EVClockAlignment.ts`](../src/EVClockAlignment.ts), [`src/EVMeasurementVerification.ts`](../src/EVMeasurementVerification.ts), [`src/EVConfirmationVerification.ts`](../src/EVConfirmationVerification.ts), [`src/ScheduledReadingVerification.ts`](../src/ScheduledReadingVerification.ts), [`src/EVReconciliation.ts`](../src/EVReconciliation.ts), [`src/EVDualCTRMerge.ts`](../src/EVDualCTRMerge.ts), [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js), [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs) | Gepinnter Rollen-/KeyId-Mismatch, unzulässige `excludedProperties`, groß-/kleinschreibungssensitive SI-Präfixe (`mWh` vs. `MWh`), Uhrschritt-Segmentierung, Bestätigungs-`rawPayloadHash`-Abweichung, widersprüchliche Dual-CTR-Originale, als Klartext codierte mCBOR-Pflichtfelder, Ablehnung nichtkanonischer JCS-Roundtrips, Detached-COSE-Payloads, fehlerhafte `label 11`-Gegenzeichnungsheader |

### 5.2 Querschnitts-, Sicherheits- & WELMEC-/CRA-/NIS2-Anforderungen

#### Mehrdimensionales Verifikationsergebnis

[`Chargy`](../src/chargy.ts) berechnet für jede importierte Sitzung [`verificationResult.dimensions`](../src/SessionVerification.ts) neu. `verifierStatus` bewahrt den Befund vor der Plausibilitätsregel. `status` bleibt für bestehende Anwendungen erhalten. Ohne separat autorisierte Schlüsselbindungen aus Abschnitt 5.1 bleibt `keyTrust` auf `not-evaluated`.

| Prüffall | Erwartete unabhängige Befunde |
|---|---|
| [11 kWh bei einem Grenzwert von 10 kWh](../tests/PTBContainer.tests.ts) | `signature=valid`, `totalEnergyPlausibility=implausible`, `keyTrust=not-evaluated`. |
| [Zweimal dasselbe signierte Startdokument](../tests/PTBContainer.tests.ts) | Zwei gültige Messwertsignaturen, `completeness=incomplete`, `timestampOrder=non-increasing`. Gezählt werden Messwerte, auch wenn sie dasselbe Dokument referenzieren. |
| [ChargePoint und OCMF](../tests/SessionVerification.tests.ts) | ChargePoint signiert die Sitzung. Bei OCMF prüft der Kern je Reihe die angezeigten Transaktionsgrenzen B und E/L/R/A/P. Eine streng steigende Zeitfolge belegt keine Uhrengenauigkeit. |
| [Erneuter Import](../tests/CTRJSONReverification.tests.ts) | Ein gültiger und ein ungeprüfter Messwert ergeben `signature=partial`. Die Einzelursache steht in `values[].result.status`, sofern ein Prüfergebnis vorliegt. |
| [CTR-EV](../tests/EVGoldenFixturesAndCoverage.tests.ts) | `ev=warning` mit `evReconciliation.charge=unknown` und exakter signierter Differenz. Die Messunsicherheit der Station und die erklärten Verlustschätzungen sind von keiner Signatur gedeckt: Sie setzen keine Toleranz und verrechnen keine Energie, auch nicht aufgebläht. Die Energiebilanz autorisiert keinen Schlüssel. |

#### Gemeinsamer Dateiimport und Energiemengen

Prüflauf mit `npm run test:node -- tests/ImportIsolation.tests.ts tests/EnergyNormalization.tests.ts tests/PublicKeyEvidence.tests.ts tests/OCMFComposite.tests.ts`.

1. `signed-reading.json` einzeln, mit einem unabhängigen CTR und in
   umgekehrter Reihenfolge prüfen. [RecordIndex](../src/RecordIndex.ts) baut pro
   Quelldokument einen eigenen Zählerindex auf. [CTRSource](../src/CTRSource.ts)
   ordnet die Belege über die Objektidentität ihrem Ursprungsdokument zu.
   Ableitung der Schlüssel-ID, Aussteller, externe Schlüssel, Signatur und
   Gegensignatur getrennt prüfen. Beim Dual-CTR beide Originaldokumente
   verifizieren. Die zusammengeführte Ansicht dient dem Vergleich.
2. Unterschiedliche Schlüssel mit gleicher ID in einer Quelle ergeben
   `ambiguousPublicKey`. Bei Kollisionen zwischen Dokumenten liefert die
   globale Zählersuche `null` und der CTR meldet `AMBIGUOUS_METER_KEY`.
   Jede Sitzung behält ihr eigenes Prüfergebnis. Auch bei gleichen
   Sitzungs-IDs darf ein POI-Nachweis nur für seine Quelle gelten.
3. [EnergyQuantities](../src/EnergyQuantities.ts) am [chargeIT-Original](../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy)
   nachvollziehen. `(116765 − 110281) × 10⁻¹ Wh = 648,4 Wh = 2.334.240 J`.
   Bei `> 0 Wh` müssen eine Plausibilitätswarnung und eine gültige
   Signatur gleichzeitig vorliegen. Alle sechs Vergleiche bei Gleichheit
   durchspielen und Rückspeiseregister getrennt prüfen.
4. Die DLMS-Codes 30 (Wh) und 22/25 (J) bezeichnen die Basiseinheit.
   Bei Milli und Mega entscheidet die Großschreibung. EMH-Skala oder
   BSM-`RCR_SF` je Messwert einmal anwenden. EDL40 und PCDF liefern bereits
   skalierte Werte. Für metrologischen EV-Text gilt weiterhin die eigene
   Grammatik. Bestätigungen und Energiebilanzen vergleichen Joule vor der
   Rundung für die kWh-Anzeige. Die Grenzen für Mantisse und Exponent der
   Festkommadarstellung in Metrological CBOR beachten.
5. [Diagnosecodes](VerificationReport.md#source-isolation-and-energy-diagnostics)
   mit den Originaldateien in gleicher Reihenfolge reproduzieren. Der
   P-521-Test verwendet `ECDSA-secp521r1-SHA512` und einen unkomprimierten
   Punkt mit 133 Byte einschließlich der führenden `04` in DER-SPKI.

#### Vertrauensnachweise für Zählerschlüssel und Prüfberichte v2 und v3

Bei expliziter Übergabe von `meterKeyTrust` prüft [MeterKeyTrust](../src/MeterKeyTrust.ts) jeden OCMF-Originalbeleg mit dem für EVSE, Zähler und Messzeitpunkt zugeordneten Schlüssel. Die Anwendung autorisiert die Betreiber und übergibt geprüfte Zuordnungen (v2) oder konfiguriert lokale Nachweisprüfer (v3). ChargyCore zählt je Messzeitpunkt die unterschiedlichen autorisierten Betreiber. Die Unabhängigkeit dieser Betreiber muss die Anwendung gewährleisten. Eingebettete POI-Daten, gespeicherte Befunde und Berichtssignaturen erteilen keine Berechtigung.

Für [v3](VerificationReport.md#embedded-proofs-in-v3) `npm run test:node -- tests/PublicKeyEvidence.tests.ts tests/OCMFComposite.tests.ts` ausführen. Die Angaben unter `proofChecks` im [Referenzbericht](../tests/fixtures/VerificationReport/historical.embedded.report.json) mit dem Originalnachweis und der lokalen Testkonfiguration vergleichen. Ein Austausch des Vertrauensankers oder des Commits muss die Autorisierung verhindern. Bei jedem [hybriden OCMF-Profil](OCMF/README.md#hybrid-ocmf-signatures) muss die Manipulation einer beliebigen Teilsignatur die Gesamtsignatur ungültig machen. Die Beispielschlüssel dienen ausschließlich dem Test.

Für [hybride Zählerschlüssel](VerificationReport.md#hybrid-meter-key-evidence) mit dem im Lockfile festgelegten WWCP/POI 0.11.0
`npm run test:node -- tests/WWCPComposite.tests.ts` ausführen. Für jedes der fünf
Profile den SHA-256-Wert des vollständigen DER-SPKI bei beiden Ablesungen
mit der `canonicalId` im [Testmanifest](../tests/fixtures/POISession/composite/manifest.json)
vergleichen. Der veröffentlichte Checkpoint muss den extern autorisierten Zeugen ausweisen.
Ein falsches `keyAlgorithm`, ein unzureichendes Zeugenquorum oder ein ab der
Endablesung wirksamer Widerruf muss die Zuordnung verhindern. Die Signaturen
der unveränderten Messwerte bleiben gültig. ChargyCore verlangt WWCP/POI `^0.8.0`,
weil 0.7.x diese Schlüsselzuordnung nicht nachweisen kann.

Mit `npm run test:node -- tests/MeterKeyTrust.tests.ts` die [Referenzprüfung](../tests/MeterKeyTrust.tests.ts) wiederholen. Die [Testbindungen](../tests/fixtures/VerificationReport/historical.key-policy.json) decken beide Messzeitpunkte ab. Im [Prüfbericht v2](../tests/fixtures/VerificationReport/historical.report.json) müssen die Dokument-Hashes, Schlüssel-Fingerabdrücke, historischen Belege und Gültigkeitszeiten mit den autorisierten Quellen übereinstimmen. Bei der Wiederholung die Prüfzeit und die Widerrufsliste aus der eigenen Prüfkonfiguration beziehen.

| Gegenprobe | Erwarteter Befund |
|---|---|
| Aktuelle Zuordnung ohne historischen Nachweis | `current-only` |
| Nur der Start ist historisch abgedeckt | `missing` beim Ende |
| Zweimal derselbe Betreiber für einen Zeitpunkt | `ambiguous` |
| Widerruf exakt zum Ende | Start `verified`, Ende `revoked` |
| Schlüsselwechsel zwischen zwei Belegen | Beide Signaturen separat nachprüfen. Ein abweichender Containerschlüssel bleibt als `key-conflict` sichtbar. |

#### Maschinenlesbarer Prüfbericht v1

Die [Berichtserstellung](../src/VerificationReport.ts) bildet die Hashes über dieselben Bytes, die eine neue Prüfinstanz verarbeitet. [Schema und Konsistenzprüfungen](../src/VerificationReportSchema.ts) sowie [Metrological CBOR und COSE](../src/VerificationReportCose.ts) lassen sich mit der [Formatbeschreibung](VerificationReport.md) abgleichen.

### Messunsicherheit und Toleranzentscheidung prüfen

Mit `npm run test:node -- tests/MeasurementUncertainty.tests.ts tests/EVExtensionsM2.tests.ts`
die [v4-Bilanz](VerificationReport.md#energy-balances-in-v4) prüfen. Die
Testregel für `full-session-ctr-ev.json` verwendet 120 Wh Toleranz,
Erweiterungsfaktor 2, unabhängige Beiträge und 1 Wh Standardunsicherheit
für die zeitliche Zuordnung. Diese Werte dienen ausschließlich dem Test.

1. Die signierte Differenz beträgt 25 kWh − 24,9 kWh = 0,1 kWh. Der
   EV-Zähler misst am Ladeeingang, und der erklärte Kabelverlust von
   0,1 kWh ist unsigniert. Die Bilanz hat deshalb keine Terme und lautet
   `notEvaluated` mit `BALANCE_UNAVAILABLE`. Der Vergleich ergibt `unknown`.
2. Ein Referenzzähler braucht keinen Verlustterm. Die Tests bilden seine
   Bilanz aus Stations-, Fahrzeug- und Zuordnungsbeiträgen. Die
   Stationsstände tragen keine Unsicherheit, weil keine Zählersignatur sie
   abdeckt. Die Entscheidung ist `notEvaluated` mit `UNCERTAINTY_UNAVAILABLE`,
   ohne den erforderlichen Zeitbeitrag mit `ALIGNMENT_UNCERTAINTY_UNAVAILABLE`.
3. Die Toleranzentscheidung anhand der exakten Varianz und des externen
   Regelwerks in den direkten Bilanztests nachvollziehen. Prüfen, ob die angenommenen Korrelationen und die
   Behandlung der Quantisierung für die Messkette begründet sind.
4. Die EV-Zählerangabe `calibrated` und die DCC-Referenzen bleiben Angaben
   aus der Quelle. `calibration.verification` lautet `notEvaluated`. Weder
   eine Kalibrierkorrektur noch ein Vertrauensurteil wird daraus abgeleitet.

### Kryptographische Langzeitverifikation

Nach dem Build `node scripts/create-long-term-example.mjs` und
`npm run test:node -- tests/LongTermVerification.tests.ts` ausführen.
Das [VEPL-Profil](LongTermVerification.md) verwendet eigene COSE-Zeitnachweise.
Die Beispielschlüssel sind öffentlich, die Fristen und Uhrzeiten simuliert.

1. Das ursprüngliche VEP mit `extractOriginalEvidencePackage` byteweise
   vergleichen. Jede Erneuerung muss das VEP und alle früheren COSE-Token mit
   dem neuen Hashverfahren binden. Den letzten Archivhash separat hinterlegen,
   um das Zurücksetzen auf eine kürzere gültige Kette zu erkennen.
2. Schlüssel der Zeitstellen, Algorithmusfristen und Widerrufshistorie
   unabhängig freigeben. Die Zeitstelle muss Zeitquelle, Schlüssel und
   Schutz gegen Rückdatierung selbst absichern. Weder `createdAt` noch
   die Zähleruhr beweisen den Zeitpunkt der Signatur. `firstProvenAt`
   gibt eine obere Grenze für den Existenzzeitpunkt der Paketbytes an.
3. Im Testjahr 2045 ergibt sich ohne rechtzeitige Erneuerung `broken`,
   nach Erneuerung mit ML-DSA-65 und SHA-512 im Jahr 2031 `preserved`.
   Ein nachträglicher Widerruf mit Wirkung vor der Übergabe kann die
   frühere Bewertung ändern. Fehlende Statusdaten führen zu `unproven`.
4. Archivschutz, Wiederholbarkeit, Signaturprüfung und Zählerautorisierung
   getrennt prüfen. Die historische Messwertbewertung in v1 erfasst verifizierte
   OCMF-Nachweise. Weitere Messwerte stehen in `unassessedReadings`.
   Die serielle COSE-Kette enthält keine RFC-3161-Token.
5. Für [v2](LongTermVerification.md#historical-signatures-and-publications-in-v2)
   `npm run test:node -- tests/SignatureHistory.tests.ts` ausführen und
   `ev-history.json` mit der eigenen Prüfung von `ev-history.vepl` vergleichen.
   Die extern freigegebenen SHA-256-Werte für Richtlinie und Zuordnungen
   mit `policySha256` und `historySha256` abgleichen. Je Signatur den
   Schlüssel, die Rolle, die Identität und das halboffene Zeitintervall
   am Ereignis prüfen. Die Gegenzeichnung setzt historisch belegte
   Erstsignaturen voraus. Eine ChargePoint-Sitzungssignatur belegt keine
   einzelnen Messwertsignaturen.
6. In `publications` die tatsächlich bestätigten Betreiber und Witnesses
   von den Kandidaten unterscheiden. Den Widerruf eines erforderlichen
   Witness vor dem ersten Archivnachweis simulieren und die Auswirkung
   auf Quorum und OCMF-Zuordnung prüfen. Fehlende Statusdaten dürfen
   keine historische Freigabe bewirken.
7. Für [v3](LongTermVerification.md#parallel-time-evidence-in-v3)
   `npm run test:node -- tests/TimeQuorum.tests.ts` ausführen. Die
   [OpenSSL-Testvektoren](../tests/fixtures/time/README.md) unabhängig prüfen.
   Das eingeschränkte RFC-3161-Profil verlangt ein extern freigegebenes
   TSA-Zertifikat, eine Policy-OID und eine explizite Zeitunsicherheit.
   Zertifikatspfad, Widerrufsinformationen und Unabhängigkeit der Zeitstellen
   müssen extern geprüft werden.
8. Für `ev-quorum.vepl` die Zuordnung der Schlüssel zu Haltern mit
   `timePolicySha256` abgleichen. Zwei Schlüssel desselben Halters zählen
   einmal. Alle zulässigen Intervalle müssen sich überschneiden. Die späteste
   obere Grenze der ersten Runde ergibt im Beispiel 2027-01-01T00:00:00.013Z.
   Sie ist eine Existenzschranke für das Paket. Die tatsächliche Messzeit
   bleibt eine eigene Aussage. In `ev-quorum.json` die Verweise unter
   `timeDecisions`, die Erneuerung mit ML-DSA und den Schutz aller früheren
   Runden bis zur Übergabe prüfen. Bei widersprüchlichen Intervallen darf
   keine historische Freigabe erfolgen.

### Audit-Paket und Entscheidungsprotokoll prüfen

1. Mit installiertem WWCP/POI nach `npm run build` das Beispiel über
   `node scripts/create-evidence-example.mjs` erzeugen. Das
   [Audit-Paket](VerificationEvidencePackage.md) unter `artifacts/evidence-example/`
   verwendet öffentlich bekannte Testschlüssel. Bei echten Prüfungen die
   Schlüssel für Manifest und Bericht unabhängig auswählen.
2. Mit `decodeVerificationEvidencePackage` beide Signaturen, das vollständige
   Inventar und das neu abgeleitete Protokoll prüfen. Originale nach Position
   zuordnen. Das Paket enthält auch verworfene Dateien und kann personenbezogene
   Daten enthalten. Es ist unverschlüsselt.
3. Mit `reproduceEvidencePackage` und eigener Konfiguration erneut prüfen.
   Für die archivierte Konfiguration nur einen separat freigegebenen SHA-256
   verwenden. Den Hash aus dem Paket selbst niemals als Freigabe übernehmen.
   Ohne lokale Vertrauensanker die Abweichung bei `keyTrust` prüfen.
   Auch ein negatives Ergebnis kann reproduzierbar sein.
4. Die JSON-Pointer aus `reports/decisions.json` im Bericht auflösen.
   Das [Protokoll](VerificationEvidencePackage.md#decision-log-v1-and-v2) erklärt
   die im Bericht sichtbaren Entscheidungen. Bei chargeIT löst die Ausschlussregel
   `>= 648,4 Wh` bei exakt 2.334.240 J aus. Die Signatur bleibt gültig.
   Die Regressionstests laufen mit `npm run test:node -- tests/VerificationEvidencePackage.tests.ts tests/VerificationDecisionLog.tests.ts`.

Mit `npm run test:node -- tests/VerificationReport.tests.ts` reproduzieren die [Tests](../tests/VerificationReport.tests.ts) das Beispiel, prüfen die ES384-Signatur unabhängig mit Node/OpenSSL und weisen veränderte Bytes, falsche Schlüssel und fehlende Tags für Messgrößen zurück. Für ein Audit zuerst den Bericht mit einem separat autorisierten Prüfschlüssel verifizieren, dann die Prüfung mit Originaldaten und eigenen Regeln wiederholen und die einzelnen Dimensionen bewerten. Ein korrekt signierter Bericht kann ungültige Zählersignaturen dokumentieren. Die Berechtigung des Zählerschlüssels ist separat zu prüfen.

#### Übergreifende Anforderungen und Testnachweise

| Anforderung | Normbezug | Quelldatei(en) | Positive & Negative Testfälle |
|---|---|---|---|
| **Strikte ASN.1-DER-Dekodierung** | PTB-A 50.7, EU CRA Anh. I | [`src/ASN1.ts`](../src/ASN1.ts) (`decodeDERSubjectPublicKeyInfo`, `decodeDERECDSASignature`) | [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (gültige SPKI/ECDSA-DER; Ablehnung von Trailing-Bytes, nicht-minimalen Längen, Indefinite-Length, negativen/überflüssigen Null-Integern, nicht-minimalen OIDs) |
| **Kanonisches JSON & Signatur-Primitiven** | WELMEC 7.2, EU CRA Anh. I | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) | [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/CryptoUtils.test.ts`](../tests/CryptoUtils.test.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (RFC 8785 Sortierung/Zahlenformat, ECDSA/EdDSA/ML-DSA Sign+Verify, Ablehnung ungültiger Schlüssel/Signaturen) |
| **Archiv-Bombenschutz, Duplicate-JSON-Key-Schutz & Adversarial Fuzzing** | EU CRA Anh. I Teil I (2)(g)/(i)/(j), EU NIS2 Art. 21 | [`src/ArchiveExtraction.ts`](../src/ArchiveExtraction.ts) (`MAX_ARCHIVE_NESTING_DEPTH`, `MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`, `decodeBzip2WithinLimit`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseJSONWithoutDuplicateKeys`), [`src/OCMFDocuments.ts`](../src/OCMFDocuments.ts) | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (GZIP- & BZIP2-Streaming-Bomben > 50 MiB, gelogene STORED-ZIP-Header, ZIP > 1000 Einträge, Schachtelungstiefe > 5, doppelte & Unicode-escapte JSON-Schlüssel in signiertem OCMF, Prototype Pollution, beschädigte ZIP/TAR/PDF/QR/XML-Container, 500+ Seeded-Fuzz-Mutationen auf ASN.1/OCMF/Alfen/PCDF) |
| **Trennung der Darstellung** | WELMEC 7.2 (Softwaretrennung), EU CRA Anh. I | [`src/ACrypt.ts`](../src/ACrypt.ts), [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) (kein `innerHTML`/`document.createElement`/`requestFullscreen` in `dist/node/index.js`, LF-only & keine Host-Pfade), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) |
| **Zeitstempel & Zeitzonen-Korrektheit** | PTB-A 50.7 (Zeitangaben) | [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseUTC`, `parseTimestamp`, `formatDuration`) | [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts) (UTC, Offsets, Sommerzeit, ungültige Datumsstrings) |
| **Public-Key-Dateien, URLs & Datenstrukturen** | WELMEC 7.2 | [`src/interfaces/IPublicKeyInfo.ts`](../src/interfaces/IPublicKeyInfo.ts), [`src/interfaces/IURL.ts`](../src/interfaces/IURL.ts), [`src/FormatDetection.ts`](../src/FormatDetection.ts) | [`tests/PublicKeyFiles.tests.ts`](../tests/PublicKeyFiles.tests.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts), [`tests/data-structures.test.ts`](../tests/data-structures.test.ts) |
| **Aufruf-Isolation, 64-Bit-Grenzen, Energie-Plausibilität (1500 kWh / BSM / negative Deltas) & Zählerschlüssel-Konflikte im Merge** | PTB-A 50.7, WELMEC 7.2 | [`src/RecordVerification.ts`](../src/RecordVerification.ts), [`src/CTRMerge.ts`](../src/CTRMerge.ts) (`RecordIndex`, `assessTotalEnergy`), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts) (`stationEnergyDirection`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`SetUInt64D`, `SetInt64D`), [`validationRules.json`](../validationRules.json) | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) (Parallel-Importe, CTR-Merge), [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (`signed-negative-scale.alfen`), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (`-1` vs. `2^64-1`, BSM- & Negativ-Delta-Plausibilität, Meter-Key-Konflikt) |
| **Gepackter Consumer-Test (`NodeNext` & Chromium E2E)** | WELMEC 7.2, EU CRA Anh. I | [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs), [`tests/browser/consumer.mts`](../tests/browser/consumer.mts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) | Installiert das reale `npm pack`-Tarball ohne Quellcode-Alias, kompiliert & startet strikten `NodeNext`-Consumer (`skipLibCheck: false`) und prüft Alfen/SAFE-XML, OCMF+PublicKey, QR-PNG, PDF/A-3 (`pdfjs-dist`) sowie Ed25519/ML-DSA-65 im echten Chromium-Browser |
| **Systematische Branch-Abdeckung & CI-Schwellwerte im Kern & CTR-EV** | PTB-A 50.7, EU CRA Anh. I, EU NIS2 Art. 21(2)(f) | 19 Kernmodule (`src/ASN1.ts`, `src/SignatureCrypto.ts`, `src/ACrypt.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts`, `src/DocumentSignatures.ts`, `src/OCMF.ts`, `src/OCMFAlgorithms.ts`, `src/OCMFDocuments.ts`, `src/OCMFRecords.ts`, `src/OCMFSessionVerification.ts`, `src/OCMFSignatureValidation.ts`, `src/chargeIT.ts`, `src/MeterKeyVerification.ts`, `src/LiveLinkPublicKeys.ts`, `src/PTBContainer.ts`, `src/PCDF.ts`, `src/SAFE_XML.ts`, `src/LiveSessionContinuity.ts`) + 9 CTR-EV-Module (`src/EVSignaturePolicy.ts`, `src/ScheduledReadingVerification.ts`, `src/EnergyQuantities.ts`, `src/EVConfirmationVerification.ts`, `src/EVMeasurementVerification.ts`, `src/EVReconciliation.ts`, `src/EVClockAlignment.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVDualCTRMerge.ts`), [`vitest.config.ts`](../vitest.config.ts) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/EVGoldenFixturesAndCoverage.tests.ts`](../tests/EVGoldenFixturesAndCoverage.tests.ts) — **22 verbindliche per-File-Branch-Schwellwerte** (Kern: 82–95 %; CTR-EV/mCBOR/COSE: 72–85 %), automatisch erzwungen in CI (`npm run test:coverage`) |

---

## 6. Kryptografie-Inventar, Schlüssellängen & bewusste Einschränkungen

### 6.1 Signaturverfahren & Kurven

| Verfahren / Kurve | Standard / OID | Schlüssellänge (Public) | Signaturlänge | Hash | Implementierung | Einstufung & Verwendungszweck |
|---|---|---|---|---|---|---|
| **ECDSA `secp192r1` (P-192)** | SEC 2 / FIPS 186-4 (`1.2.840.10045.3.1.1`) | 192 Bit (25 B komp. / 49 B unkomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Eichrecht-Bestand (Legacy)** — Alfen, EDL40, EMHCrypt01, Mennekes, GDFCrypt01, PCDF, OCMF; Prüfung mit Warnung |
| **ECDSA `secp192k1`** | SEC 2 (`1.3.132.0.31`) | 192 Bit (25 B komp. / 49 B unkomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Eichrecht-Bestand (Legacy)** — OCMF, Prüfung mit Warnung |
| **ECDSA `secp224k1`** | SEC 2 (`1.3.132.0.32`) | 224 Bit (29 B komp. / 57 B unkomp.) | 56 B (raw) / DER | SHA-256 >> 31 (225 Bit) | [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) (BigInt-Weierstrass) | **Eichrecht-Bestand (Legacy)** — ChargePoint, ausgewählte Alfen-Datensätze |
| **ECDSA `secp256r1` (P-256)** | FIPS 186-4 (`1.2.840.10045.3.1.7`) | 256 Bit (33 B komp. / 65 B unkomp.) | 64 B (raw) / DER | SHA-256 | `@noble/curves/nist.js` (`p256`) | **Standard (Eichrecht & LiveLink)** — OCMF-Default, BSMCrypt01, ChargePoint, Dokument-Signaturen |
| **ECDSA `secp256k1`** | SEC 2 (`1.3.132.0.10`) | 256 Bit (33 B komp. / 65 B unkomp.) | 64 B (raw) / DER | SHA-256 | `@noble/curves/secp256k1.js` | **Standard** — OCMF, chargeIT, Dokument-Signaturen, COSE |
| **ECDSA `secp384r1` (P-384)** | FIPS 186-4 (`1.3.132.0.34`) | 384 Bit (49 B komp. / 97 B unkomp.) | 96 B (raw) / DER | SHA-256 (OCMF-Spec) / SHA-384 (Erweiterung) | `@noble/curves/nist.js` (`p384`) | **Standard / Erweiterung** — OCMF, Alfen, ChargePoint, Dokument-Signaturen |
| **ECDSA `secp521r1` (P-521)** | FIPS 186-4 (`1.3.132.0.35`) | 521 Bit (67 B komp. / 133 B unkomp.) | 132 B (raw) / DER | SHA-512 | `@noble/curves/nist.js` (`p521`) | **Erweiterung** — OCMF, Alfen, ChargePoint, Dokument-Signaturen |
| **EdDSA `Ed25519` / `Ed25519ctx` / `Ed25519ph`** | RFC 8032 (`1.3.101.112`) | 256 Bit (32 B) | 64 B (raw) | SHA-512 (intern) | `@noble/curves/ed25519.js` (`zip215: false`) | **Experimental / Erweiterung** — OCMF-Erweiterung & Dokument-Signaturen |
| **EdDSA `Ed448` / `Ed448ph`** | RFC 8032 (`1.3.101.113`) | 456 Bit (57 B) | 114 B (raw) | SHAKE256 (intern) | `@noble/curves/ed448.js` (`zip215: false`) | **Experimental / Erweiterung** — OCMF-Erweiterung & Dokument-Signaturen |
| **ML-DSA-44** | NIST FIPS 204 (Kat. 2) | 1.312 Bytes | 2.420 Bytes (raw) | SHAKE256 (intern) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF-Erweiterung & Dokument-Signaturen |
| **ML-DSA-65** | NIST FIPS 204 (Kat. 3) | 1.952 Bytes | 3.309 Bytes (raw) | SHAKE256 (intern) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF-Erweiterung & Dokument-Signaturen |
| **ML-DSA-87** | NIST FIPS 204 (Kat. 5) | 2.592 Bytes | 4.627 Bytes (raw) | SHAKE256 (intern) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF-Erweiterung & Dokument-Signaturen |

### 6.2 Hash-Funktionen & Kanonisierung

| Primitiv | Ausgabelänge | Implementierung | Einsatz |
|---|---|---|---|
| **SHA-256** | 256 Bit (32 B) | Web Crypto / `@noble/hashes/sha2.js` | Standard-Hash für Messwert-Payloads (OCMF, EMH, BSM, EDL40, Mennekes, Alfen, PCDF, ChargePoint), Key-ID-Ableitung, Prüfsummen |
| **SHA-384** | 384 Bit (48 B) | Web Crypto / `@noble/hashes/sha2.js` | P-384-Erweiterung (OCMF, ChargePoint, Alfen, Dokument-Signaturen) |
| **SHA-512** | 512 Bit (64 B) | Web Crypto / `@noble/hashes/sha2.js` | P-521-Erweiterung, Dokument-Signaturen, PTB-/Release-Integritätshashes |
| **RFC 8785 Canonical JSON** | variabel | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts) (`canonicalJSONBytes`) | Deterministische Byte-Darstellung für JSON-Dokument-Signaturen |

### 6.3 Bewusste Einschränkungen, Legacy-Risiken & Fail-Closed-Entscheidungen

1. **Legacy-Schlüssellängen unter 128 Bit Sicherheitsniveau (`secp192r1`, `secp192k1`, `secp224k1`):**
   - `secp192r1` und `secp192k1` (~96 Bit Sicherheitsniveau) und `secp224k1` (~112 Bit) entsprechen nicht mehr heutigen BSI-TR-02102-1-Empfehlungen für Neugeräte, sind aber für die **gesetzlich vorgeschriebene Verifikation von Bestands-Ladeeinrichtungen** mit gültiger PTB-Baumusterprüfbescheinigung zwingend erforderlich.
   - Gültige Signaturen auf diesen Kurven behalten in jedem Format das Ergebnis `ValidSignature`, auch in OCMF. Die Sitzung erhält zusätzlich die Warnung `Verification_OutdatedCryptography` in `verificationResult.warnings`, mit den Verfahren in `details` (siehe [`src/SessionVerification.ts`](../src/SessionVerification.ts)). Die Warnung ist nicht Teil des Prüfberichts. Ob ein Verfahren zu einem bestimmten Zeitpunkt zulässig war, entscheidet die Richtlinie der [Langzeitprüfung](LongTermVerification.md).
2. **Explizite Ablehnung von Brainpool-Kurven in OCMF:**
   - `ECDSA-brainpool256r1-SHA256`, `ECDSA-brainpool384r1-SHA256` und `ECDSA-brainpool384r1-SHA384` werden aktuell explizit mit `UnknownSignatureFormat` abgewiesen (Fail-Closed statt ungeprüfter Drittimplementierung).
3. **OCMF-Spezifikations-Anomalie `ECDSA-secp384r1-SHA256`:**
   - OCMF definiert `ECDSA-secp384r1-SHA256`, wobei SHA-256 die effektive Kollisionssicherheit auf 128 Bit begrenzt (unterhalb der 192-Bit-Kurvenstärke von P-384). ChargyCore unterstützt diese Kombination zur Spezifikationskompatibilität und bietet zusätzlich `ECDSA-secp384r1-SHA384` sowie `ECDSA-secp521r1-SHA512` mit angepasster Hash-Stärke an.
4. **ECDSA `lowS`-Verhalten:**
   - Bei der **Verifikation** ist `lowS: false` gesetzt, da Bestandszähler im Feld auch nicht-normalisierte High-S-Signaturen erzeugen. Bei der **Signaturerzeugung** in Test-/Hilfsfunktionen gilt standardmäßig `lowS: true`.
5. **Strikte EdDSA-Verifikation (`zip215: false`):**
   - Ed25519 und Ed448 werden ausschließlich im strikten RFC-8032-Modus (`zip215: false`) geprüft, um Signatur-Malleability und Small-Subgroup-Mehrdeutigkeiten auszuschließen.
6. **Strikter ASN.1-DER-Parser (`src/ASN1.ts`):**
   - Kein BER, keine Indefinite-Length-Kodierung, keine nicht-minimalen Längen- oder OID-Kodierungen, keine Trailing-Bytes, Ablehnung von `INTEGER`-Vorzeichen-/Füllfehler-Varianten.
7. **Signierfunktionen ausschließlich für Tests / Werkzeuge:**
   - `SignatureSuite.sign` / `generateSignatureKeyPair` (`src/SignatureCrypto.ts`) und `signJSONMessage` (`src/interfaces/CryptoUtils.ts`) werden im gesamten Messwert-Verifikationspfad **nicht aufgerufen**; sie dienen deterministischen Testvektoren und nachgelagerten Signierwerkzeugen.

---

## 7. SBOM, Checksummen & Cross-OS Reproducible-Build-Prüfung (Linux vs. Windows vs. macOS)

Für eine lückenlose Nachvollziehbarkeit im PTB-Einfrierprozess (Software-Identifikation über SHA-512), für **EU CRA Anhang I Teil II** (maschinenlesbare SBOM & Lieferkettenintegrität) sowie für **EU NIS2 Art. 21(2)(d)** stehen reproduzierbare Skripte (ohne Abhängigkeiten, bis auf die Ajv-basierte Schemaprüfung) direkt im Repository bereit und laufen automatisch in GitHub Actions.

### 7.1 Lokale & CI-Befehle

| Befehl | Skript | Zweck |
|---|---|---|
| `npm run verify` | `typecheck && lint && test && build` | Typprüfung, ESLint, Node- und Bundle-Tests, gepacktes Paket unter NodeNext und Chromium, Build |
| `npm run verify:reproducible` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) | Führt **zwei saubere Clean-Builds inkl. `npm pack`** nacheinander aus, vergleicht **alle veröffentlichten Dateien sowie das unkomprimierte `.tar` und komprimierte `.tgz` Byte-für-Byte** (SHA-512) und schreibt `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA256SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt` sowie `artifacts/build-manifest.json` |
| `npm run verify:cross-os` | [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs) | Vergleicht mehrere `build-manifest.json`-Dateien aus unabhängigen Betriebssystem-Builds (Linux, Windows, macOS) auf 100 % Byte-Identität aller veröffentlichten Dateien sowie der `.tar`- und `.tgz`-Tarball-Hashes und erzeugt JSON-/Markdown-Berichte |
| `npm run checksums` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) (`--checksums-only`) | Erzeugt die Prüfsummendateien über den aktuellen Build-Stand inkl. Tarball ohne zweiten Build-Durchlauf |
| `npm run sbom` | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs) | Erzeugt deterministische SBOMs in **CycloneDX 1.6** (`artifacts/sbom.cdx.json`) und **SPDX 2.3** (`artifacts/sbom.spdx.json`) direkt aus `package.json` und `package-lock.json` (unterstützt `SOURCE_DATE_EPOCH`) |
| `npm run sbom:validate` | [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs) | Validiert `artifacts/sbom.cdx.json` und `artifacts/sbom.spdx.json` **100 % offline** gegen die SHA-256-gepinnten offiziellen Schemas in `schemas/` (Ajv 8, Strict Mode; optional `--remote` für hashgeprüften Online-Abruf) |

### 7.2 CI-Verankerung ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Neben der Multi-OS/Multi-Node-Testmatrix (`ubuntu-latest` Node 24.11.0 & 26, `windows-latest` Node 24) sichern drei dedizierte Supply-Chain-Jobs bei jedem Push und Pull Request die Reproduzierbarkeit. `ci.yml` und `nightly.yml` geben dem `GITHUB_TOKEN` nur `contents: read`. Ausgenommen sind der Job `macos`, der keinen Code auscheckt und Workflow-Läufe starten und abbrechen darf (`actions: write`), und der Vergleich, der deren Artefakte lesen darf (`actions: read`). Jeder Checkout nutzt `persist-credentials: false`. `npm ci`, `npm install` und die Testsuiten laufen dadurch ohne gespeicherte Repository-Zugangsdaten:

1. **`supply-chain-audit` (`ubuntu-latest`, Node 24):**
   - `npm ci` (strikte Lockfile-Installation)
   - `npm run verify:reproducible` (Zwei-Pass-Build- & Tarball-Determinismus über alle veröffentlichten Dateien + `npm pack`-Tarball)
   - Unabhängige Gegenprüfung via GNU coreutils: `sha256sum -c artifacts/SHA256SUMS.txt`, `sha512sum -c artifacts/SHA512SUMS.txt`, `sha256sum -c artifacts/TARBALL-SHA256SUMS.txt`, `sha512sum -c artifacts/TARBALL-SHA512SUMS.txt`
   - Deterministische SBOM-Generierung mit `SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom` und anschließender Byte-Vergleich (`cmp -s`) über eine zweite Generierung
   - `npm run sbom:validate` (Offline-Validierung gegen die SHA-256-gepinnten offiziellen Schemas für CycloneDX 1.6 und SPDX 2.3 in `schemas/`)
   - `npm run test:coverage` prüft alle dateibezogenen Schwellwerte aus `vitest.config.ts`.
   - `npm audit --omit=dev --audit-level=high` zur Prüfung der Produktions-Abhängigkeiten auf bekannte Schwachstellen
   - Upload aller Audit-Artefakte (`sbom.cdx.json`, `sbom.spdx.json`, `SHA256SUMS.txt`, `SHA512SUMS.txt`, `TARBALL-SHA256SUMS.txt`, `TARBALL-SHA512SUMS.txt`, `build-manifest.json`) als Workflow-Artifact `audit-supply-chain-artifacts`
2. **`reproducible-build-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest`, jeweils Node 24 & `TZ=UTC`):**
   - Führt auf allen drei Betriebssystemen unabhängig `npm ci` + `npm run verify:reproducible` aus und lädt pro Plattform `build-manifest.json` sowie alle SHA-256/SHA-512-Manifeste hoch
   - Der Job `macos` startet den macOS-Build als eigenen Lauf ([`macos-if-available.yml`](../.github/workflows/macos-if-available.yml)) und wartet auf ihn. Hat GitHub keinen macOS-Runner frei, wird macOS mit einer Warnung übersprungen, und nur Linux und Windows werden verglichen; der Bericht nennt die erfassten Plattformen. Ein ausgeführter, fehlgeschlagener macOS-Build lässt den CI-Lauf fehlschlagen.
3. **`reproducible-build-compare` (`ubuntu-latest`, nach `reproducible-build-matrix` und `macos`):**
   - Vergleicht `SHA256SUMS.txt` und `SHA512SUMS.txt` direkt per `cmp -s` zwischen Linux, Windows und macOS
   - Prüft über `scripts/compare-cross-os-builds.mjs --github-summary` die Byte-Identität aller veröffentlichten Dateien sowie des unkomprimierten `.tar`- und komprimierten `.tgz`-Tarballs über alle drei Betriebssysteme, schreibt die Hash-Vergleichstabelle in die GitHub Actions Step Summary und lädt `cross-os-reproducibility-report.json` / `.md` als Artifact `cross-os-reproducibility-report` hoch

### 7.3 Schritt-für-Schritt-Prüfablauf für Auditoren (PTB / CRA / NIS2)

Die folgenden Befehle setzen eine POSIX-Shell und GNU coreutils voraus. Für einen Offline-Lauf zunächst Abhängigkeiten und Playwright Chromium einschließlich der Systembibliotheken bereitstellen. Testzahlen und übersprungene Fälle stehen in den JUnit-Berichten des jeweiligen CI-Laufs. Die Anzahl und Hashes der Paketdateien stehen in `artifacts/build-manifest.json`.

```bash
set -e
# 1. RELEASE auf den zu prüfenden signierten Tag setzen und den Signaturschlüssel separat bestätigen.
git verify-tag "${RELEASE:?}"
git checkout --detach "refs/tags/$RELEASE"
git rev-parse HEAD
node --version
npm --version
git status

# 2. Gepinnte Abhängigkeiten exakt gemäß package-lock.json installieren
npm ci
npx playwright install chromium
npm run test:node -- tests/PTBContainer.tests.ts

# 3. Vollständige Verifikation (Typprüfung, ESLint --max-warnings=0, Node-/Bundle-/Browser-Tests)
npm run verify

# 4. Branch-Abdeckung und Schwellwerte prüfen
npm run test:coverage

# 5. Zwei-Pass-Reproduzierbarkeit prüfen und SHA-256/SHA-512-Prüfsummen inkl. Tarball erzeugen
npm run verify:reproducible

# 6. Prüfsummen mit Systemwerkzeugen gegenprüfen
sha256sum -c artifacts/SHA256SUMS.txt
sha512sum -c artifacts/SHA512SUMS.txt
sha256sum -c artifacts/TARBALL-SHA256SUMS.txt
sha512sum -c artifacts/TARBALL-SHA512SUMS.txt

# 7. Deterministische SBOMs (CycloneDX 1.6 & SPDX 2.3) erzeugen und offline gegen die SHA-256-gepinnten Schemas validieren
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom
npm run sbom:validate
```

Vergleiche die SHA-512-Werte mit unabhängig bezogenen Referenzwerten. Die Paket-Hashes erfassen externe Laufzeitimporte wie `decimal.js`, `@noble/curves` und `@vanaheimr/cose` nicht. Für die eingesetzte Anwendung zusätzlich den aufgelösten Abhängigkeitsbaum, ihre Lockdatei, die SBOM und die tatsächlich verwendeten Prüfregeln dokumentieren.

---

## 8. Software-Identifikation, PTB-Freeze & Änderungsklassifizierung

### 8.1 Änderungsklassifizierung (WELMEC 7.2 / PTB-Freeze)

Die folgenden Kategorien dienen der internen Änderungsbewertung. Entscheidend ist der Einfluss auf den geprüften Datenfluss einschließlich Laufzeitabhängigkeiten und Konfiguration.

| Änderungsart | Betroffene Pfade | Eichrechtliche Auswirkung | Erforderliche Maßnahme |
|---|---|---|---|
| **Typ 1 — Prüfpfad** | Parser, Schlüsselbindung, `chargy.ts`, `EnergyQuantities.ts`, Kryptografie, Regeln | Kann Prüfergebnis oder Anzeige verändern | Auswirkungen, Referenzfälle, Hashes und Freigabe mit der zuständigen Stelle bewerten |
| **Typ 2 — Adapter und Erweiterungen** | B oder C | Kann Dokumentauswahl, Metadaten oder gemeinsam genutzte Funktionen beeinflussen | Datenfluss und Regressionstests prüfen, bei Einfluss auf die Verifikation wie Typ 1 behandeln |
| **Typ 3 — Ohne Laufzeitwirkung** | Beispielsweise reine Dokumentation | Paket-Hash kann sich trotz identischer Bundles ändern | Bundle-Hashes vergleichen und Änderungen an Build-Skripten gesondert bewerten |

### 8.2 Koordinierte Schwachstellenbehandlung
- **Meldeweg:** Ausschließlich vertraulich über GitHub Private Vulnerability Reporting oder PGP-verschlüsselt an `info@graphdefined.com` (Key ID `0xC6CBE6A4`, Fingerprint `3CD0 09F4 0008 616A 91D0 7646 2DD3 B48B C6CB E6A4`, Details siehe [`SECURITY.md`](../SECURITY.md)).
- **Reihenfolge der Veröffentlichung:** Korrektur und Testdaten bleiben vertraulich, bis korrigierte Versionen von Core und den Apps veröffentlicht sind. Einzelheiten und das Advisory folgen danach, siehe [`SECURITY.md`](../SECURITY.md#how-a-fix-is-released).
- **Transparenz gegenüber Betreibern:** Sicherheitskorrekturen erscheinen als klar versionierte Releases mit dokumentiertem `git diff`, SBOM-Diff und aktualisierten Prüfsummen — unter ausdrücklicher Berücksichtigung eichrechtlicher Re-Zertifizierungszyklen.

---

## 9. Transparente Offenlegung: Bekannte Einschränkungen & Abgrenzungen

Für eine objektive Audit-Bewertung werden bekannte Abgrenzungen und bewusste Nicht-Ziele explizit dokumentiert:

| Punkt | Aktueller Stand | Bewertung & Begründung |
|---|---|---|
| **PTB-Container** | [Referenzfall](../tests/fixtures/POISession/completed-session-with-evse-proof.chargy) mit 1000 und 1011 kWh, getrennten B/E-Signaturen und 11 kWh Differenz | [Tests](../tests/PTBContainer.tests.ts) vergleichen beide Hashes und Signaturen mit Node/OpenSSL. Das doppelte Startdokument prüft nur die Hüllendaten. `ValidSignature` allein belegt weder Vollständigkeit noch Schlüsselautorisierung. |
| **Testabdeckung** | `GDFCrypt01.ts`, `OCPI.ts`, `XMLContainer.ts` | Die Mindestwerte der Zweigabdeckung in Node sind 80 %, 90 % und 92 %. Der GDF-Vektor ist synthetisch. Das EDL-Beispiel stammt aus der XML-Dokumentation. Eine Herstellerbestätigung steht jeweils aus. |
| **Bezugsenergie** | `verificationResult.totalEnergyPlausibility` beim Import über `Chargy`, Standardregel `> 1500 kWh` | `plausible` oder `implausible` für bewertete Register. Ohne gültige Sitzungssignatur, geeignete Messreihe oder nutzbare Regel gilt `not-evaluated`. Negative Bezugsdifferenzen sind auch ohne Regel unplausibel. Rückspeisung zählt separat. |
| **Erweiterungen** | `ML-DSA`, `EdDSA`, `LiveLink`, BET | Prüfprofil und Testabdeckung pro Laufzeit festlegen. Gemeinsam genutzte Funktionen nach Abschnitt 8 bewerten. |
