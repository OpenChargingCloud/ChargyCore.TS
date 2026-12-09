# Audit-Leitfaden für ChargyCore.TS (EU MID / PTB, EU CRA & EU NIS2)

> **Sprache / Language:** [English (`AUDIT.md`)](AUDIT.md) | **Deutsch (`AUDIT.de.md`)**

Dieses Dokument ist der zentrale technische Audit-Leitfaden für die Bibliothek **`@open-charging-cloud/chargy-core`** (`ChargyCore.TS`). Es richtet sich sowohl an Prüfstellen im gesetzlichen Mess- und Eichrecht (**Physikalisch-Technische Bundesanstalt (PTB)**, insb. AG 8.51 Metrologiesoftware / FB 2.3) als auch an **Benannte Stellen nach EU CRA** sowie an **NIS2-regulierte Ladeinfrastrukturbetreiber (CPOs, Stadtwerke, eMSPs)** und deren Prüfer im Umfeld des **BSI**.

> **Regulatorischer Hinweis (Multi-Regime-Abgrenzung):** In der Praxis fallen **EU MID**, **EU CRA** und **EU NIS2** in die Zuständigkeit **unterschiedlicher Prüfstellen und Aufsichtsbehörden** — die PTB prüft ausschließlich Mess- und Eichrecht, nicht Cybersicherheit nach CRA oder Betreiberpflichten nach NIS2. Dieser Leitfaden dokumentiert alle drei Perspektiven bewusst in **einem konsistenten, widerspruchsfreien Referenzdokument**, damit Hersteller, Prüfstellen und Betreiber auf derselben technischen Evidenzbasis arbeiten können.

---

## 1. Prüfgegenstand, Normativer Rahmen & Zuständigkeiten

| Merkmal | Wert |
|---|---|
| Paketname | `@open-charging-cloud/chargy-core` |
| Aktuelle Version | `0.22.2` (siehe [`package.json`](../package.json)) |
| Lizenz | `AGPL-3.0-only` ([`LICENSE`](../LICENSE)) |
| Ziel-Laufzeiten | Node.js `>= 22.18` (`dist/node/index.js`) & Browser-ESM (`dist/browser/index.js`), 100 % DOM- und HTML-frei |
| Sprache / Build | TypeScript 6 (`strict: true`, `noImplicitAny`, `strictNullChecks`), `tsup`, ESLint `strictTypeChecked` (`--max-warnings=0`) |
| Sicherheitsrichtlinie | [`SECURITY.md`](../SECURITY.md) (GitHub Private Vulnerability Reporting + PGP `0xC6CBE6A4`) |

### 1.1 Abgrenzung der Regelwerke & Prüfstellen

| Regelwerk | Prüfebene | Zuständige Stelle (DE / EU) | Rolle von `ChargyCore.TS` & Prüfungsfokus |
|---|---|---|---|
| **EU MID (RL 2014/32/EU)**, MessEG / MessEV, **WELMEC 7.2**, **PTB-A 50.7** | **Produkt** (Metrologie & Eichrecht) | **PTB** / Benannte Stelle nach MID (Modul B/D/F) | **Prüfgegenstand (Schicht A)**: kryptografische Signaturprüfung, unverfälschte Messwertrekonstruktion, Softwaretrennung, Software-Identifikation & Freeze |
| **EU CRA (VO (EU) 2024/2847)** | **Produkt** (Cybersicherheit „Product with Digital Elements“) | **Benannte Stelle nach CRA** (Art. 39 ff.) / Marktüberwachungsbehörde | **Software-Komponente** (Abgrenzung Open-Source-Bibliothek `AGPL-3.0-only` / Open-Source-Steward nach Art. 24 vs. kommerzieller Inverkehrbringer nach Art. 13): Security-by-Design, Risikobewertung, SBOM, Reproducible Builds, Schwachstellenmanagement (Anhang I & VII) |
| **EU NIS2 (RL (EU) 2022/2555)** & deutsches BSIG | **Einrichtung / Betreiber** *(keine Benannte Stelle)* | **BSI** (nationale Aufsichtsbehörde) & Betreiber-Auditoren | **Lieferketten- & Krypto-Nachweis** für regulierte Betreiber im Sektor Energie (Anhang I Sektor 1 Elektrizität, inkl. Betreiber von Ladepunkten nach RL (EU) 2019/944 Art. 2 Nr. 33): Art. 21 Abs. 2 lit. d/e/f/h & Art. 23 |
| **EU AFIR (VO (EU) 2023/1804)** *(Kontext)* | **Ladeinfrastruktur / Preistransparenz** | Nationale Markt-/Regulierungsbehörden | Kontextbezug für Schicht-C-Erweiterungen ([`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts), [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts)) |

---

## 2. Softwaretrennung & Schichtenmodell (WELMEC 7.2 / PTB-A 50.7)

### 2.1 Drei-Schichten-Ökosystem

Um den von der PTB zu prüfenden und langfristig einzufrierenden Softwareanteil so klein, klar abgegrenzt und wartbar wie möglich zu halten, ist das Chargy-Ökosystem strikt in drei Schichten getrennt:

```mermaid
flowchart TD
    subgraph Shells["Schicht 3: Plattform-Shells (nicht eichrechtlich relevant)"]
        Web["ChargyWebApp (Browser)"]
        Desktop["ChargyDesktopApp (Electron / CLI / HTTP-API)"]
        Mobile["ChargyMobileApp (Cordova iOS/Android)"]
    end

    subgraph GUI["Schicht 2: ChargyGUI.TS (@open-charging-cloud/chargy-gui)"]
        Renderer["XSS-freier DOM-Renderer (measurementDetailsRenderer, domHelpers, SessionElementRegistry)"]
        POI["WWCP-POI Trust-UI & Panels (sessionPOIPanel, stationProofPanel, trustManagement, ...)"]
    end

    subgraph Core["Schicht 1: ChargyCore.TS (@open-charging-cloud/chargy-core) — 100 % DOM-frei"]
        LR["Schicht A: Legally Relevant Core (Signaturprüfung, Hashbildung, Parsing signierter Messwerte, Plausibilität)"]
        CC["Schicht B: Container & Convenience Layer (ZIP/TAR/GZIP/BZIP2, PDF/A-3, QR-Code, URLs, I18N)"]
        EXP["Schicht C: Experimental / Extensions (PQC ML-DSA, LiveLink, COSE, BET-Tarif, QI-Digital)"]
    end

    Web --> GUI
    Desktop --> GUI
    Mobile --> GUI
    GUI --> Core
```

**Zentrale Trennungsgarantien:**
- `ChargyCore.TS` enthält **keinerlei DOM-Zugriffe, HTML-Erzeugung, `innerHTML`, `document.createElement` oder Fullscreen-APIs**. Diese Trennung wird bei jedem Build automatisch durch [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) gegen `dist/node/index.js` geprüft.
- Für die Detailanzeige geprüfter Messwerte liefert `ChargyCore.TS` ausschließlich unveränderliche, rein datengetriebene Strukturen (`IMeasurementDetailModel` aus [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts)), deren HTML-Darstellung ausschließlich in `ChargyGUI.TS` erfolgt.
- `ChargyCore.TS` speichert keine DOM-Knoten an Mess- oder Sitzungsobjekten (kein `GUI`-Feld an `IChargingSession`); die Zuordnung erfolgt extern über `SessionElementRegistry` (`WeakMap`) in `ChargyGUI.TS`.
- `ChargyCore.TS` trifft **keine Vertrauensanker-Entscheidungen** (keine Root-CA-Verwaltung, kein persistenter Trust-Store); es prüft rein mathematisch gegen den im Datensatz oder explizit übergebenen öffentlichen Schlüssel.

### 2.2 Interne Abgrenzung innerhalb von `ChargyCore.TS`

Jede Quelldatei unter `src/` ist eindeutig genau einer der folgenden drei Klassen zugeordnet:

#### Schicht A — Legally Relevant Core (eichrechtlich & metrologisch relevanter Prüfkern)
Diese Module bilden den engeren Prüfgegenstand gemäß WELMEC 7.2 / PTB-A 50.7. Jede Änderung in dieser Schicht verändert potenziell die kryptografische oder metrologische Bewertung und erfordert eine Änderungsbewertung bzw. erneute Hash-Freigabe (siehe Abschnitt 8).

| Bereich | Quelldateien | Verantwortung |
|---|---|---|
| **Kryptografie & Kodierung** | `src/SignatureCrypto.ts`, `src/ASN1.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts` | Signaturverifikation (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), strikte Zero-Dependency ASN.1-DER-Dekodierung (SPKI & `ECDSA-Sig-Value`), Legacy-`secp224k1`, kanonisches JSON (RFC 8785) |
| **Abstrakte Prüferbasis & Detailmodell** | `src/ACrypt.ts`, `src/MeasurementDetails.ts` | Kurven-Instanziierung, gemeinsame Verifikations- und Detailmodell-Builder (`BuildMeasurementDetails`), DOM-freie Ausgabe (`IMeasurementDetailModel`) |
| **Signierte Messwertformate** | `src/OCMF.ts`, `src/Alfen.ts`, `src/BSMCrypt01.ts`, `src/chargeIT.ts`, `src/chargePoint.ts`, `src/EDL40.ts`, `src/EMHCrypt01.ts`, `src/GDFCrypt01.ts`, `src/Mennekes.ts`, `src/PCDF.ts` | Parsing der signierten Nutzdaten, Rekonstruktion der Hash-Eingabe, kryptografische Signaturprüfung, Messwert- und Statusauswertung (inkl. disjunkter 64-Bit-Serialisierung `SetUInt64D`/`SetInt64D` und strikter Ablehnung doppelter JSON-Schlüssel in OCMF) |
| **Eichrechtliche Hüllformate & Plausibilität** | `src/SAFE_XML.ts`, `src/PTBContainer.ts`, `src/MeterKeyVerification.ts`, `validationRules.json` | SAFE-XML-Verarbeitung, PTB-OCMF-Container, autoritative Zählerschlüssel-Bindung, Plausibilitätsregeln (Energie-/Zeit-/Leistungsgrenzen; `1500 kWh`-E-LKW-Grenze als nicht-metrologische Warnung) |
| **Metrologische Datenmodelle & Hilfsfunktionen** | `src/interfaces/IChargeTransparencyRecord.ts`, `src/interfaces/chargyInterfaces.ts`, `src/interfaces/chargyLib.ts` | Unverfälschte Datenstrukturen (`IChargeTransparencyRecord`, `IChargingSession`, `IMeasurement`, `IMeasurementValue`, Verifikationsergebnisse), UTC-Zeitparsing, strikte 64-Bit-Codierer, RFC-8259-Duplicate-Key-Scanner, Hash-Helfer |

#### Schicht B — Container- & Convenience-Layer (nicht-metrologische Vorverarbeitung)
Diese Module extrahieren oder normalisieren Eingabedaten, **bevor** sie an Schicht A übergeben werden. Sie beeinflussen das kryptografische Prüfergebnis **nicht** positiv — manipulierte Container führen höchstens zu einem Parse-Fehler (Fail-Closed), niemals zu einer fälschlich gültigen Signatur. Gleichzeitig sind sie wegen ihrer Exponiertheit gegenüber nicht vertrauenswürdigen Eingaben ein zentraler Fokus der **EU-CRA-** und **EU-NIS2-Prüfung**.

| Bereich | Quelldateien | Verantwortung & Sicherheitsgrenzen |
|---|---|---|
| **Format-Erkennung & Archiv-Entpackung** | `src/chargy.ts`, `src/XMLContainer.ts`, `src/OCPI.ts` | Erkennung von JSON/XML/OCMF/PCDF/ZIP/TAR/GZIP/BZIP2/PDF/A-3; pro-Aufruf isolierter `RecordIndex` (kein geteilter Mutable-State bei parallelen Prüfungen); harte DoS-Grenzen: `MAX_ARCHIVE_NESTING_DEPTH = 5`, `MAX_ARCHIVE_ENTRIES = 1000`, `MAX_DECOMPRESSED_BYTES = 50 MiB` (inkl. Streaming-BZIP2-Abbruch & STORED-ZIP-Längenprüfung); `resolveURLs = false` als sicherer Default |
| **PDF/A-3-Anhang-Extraktion** | `src/pdfjs/browser.ts`, `src/pdfjs/node.ts`, `src/pdfjs/runtime.ts` | Extraktion eingebetteter `.chargy`-, `.xml`-, `.json`- und `.csv`-Anhänge aus PDF/A-3-Rechnungen über `pdfjs-dist` (`#pdfjs-runtime`, saubere Trennung Browser vs. Node-Legacy, Fail-Closed-Fehlerfang bei korrupten PDFs) |
| **QR-Code-Extraktion** | `src/qrCodeReader.ts`, `src/qrcode/browser.ts`, `src/qrcode/node.ts`, `src/qrcode/runtime.ts`, `src/qrcode/types.ts` | Dekodierung von QR-Code-Bildern (PNG/JPEG/SVG) über `jsqr` (`#qrcode-runtime`, optional `@napi-rs/canvas` / `pngjs` / `jpeg-js` in Node) |
| **Schlüsseldateien, URLs & Lokalisierung** | `src/interfaces/IPublicKeyInfo.ts`, `src/interfaces/IURL.ts`, `i18n.json`, `src/index.ts`, `src/declarations.d.ts` | Erkennung separater Public-Key-Dateien, URL-Validierung (`is-url-superb`), mehrsprachige Meldungstexte |

#### Schicht C — Experimental / Erweiterungen
Diese Module implementieren neue Standards, Forschungs- und Pilotfunktionen (z. B. Post-Quantum-Kryptografie, Live-Transparenz, Preis-/Tarif-Bindung, QI-Digital), für die **noch keine abschließende PTB-Baumusterprüfbescheinigung** vorausgesetzt wird. Sie sind sauber gekapselt und beeinträchtigen keinen der bestehenden Eichrechts-Prüfpfade.

| Bereich | Quelldateien | Status & Abgrenzung |
|---|---|---|
| **Post-Quantum & EdDSA in OCMF / JSON** | `src/SignatureCrypto.ts` (`ML-DSA-44/65/87`, `Ed25519*`, `Ed448*`), `src/OCMF.ts` | Chargy-Erweiterung über OCMF-Basisstandard hinaus; nutzt `@noble/post-quantum` (FIPS 204) und `@noble/curves` |
| **Charge Transparency LiveLink & COSE-Schlüssel** | `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/LiveSessionContinuity.ts`, `src/interfaces/IChargeTransparencyLiveLink.ts` | Dokument-Signaturen auf LiveLink-JSON, COSE_Key (RFC 9052 via `@vanaheimr/cose` & `@vanaheimr/metrological-cbor`), CPO-Schlüsselrotation & Live-Sitzungskontinuität |
| **CTR-EV Fahrzeugprüfung, mCBOR & COSE** | `src/EVSignaturePolicy.ts`, `src/EnergyQuantities.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVClockAlignment.ts`, `src/EVMeasurementVerification.ts`, `src/EVConfirmationVerification.ts`, `src/ScheduledReadingVerification.ts`, `src/EVReconciliation.ts`, `src/EVDualCTRMerge.ts`, `src/interfaces/IChargeTransparencyRecordEV.ts`, [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | Fahrzeugseitige Charge-Transparency-Record-Prüfung: gepinntes JCS-Signaturprofil v1 (`CTR_EV_JCS.md`), exakte Joule-Arithmetik, schemapfadgeprüftes Metrological CBOR (Tag 44252) & `COSE_Sign1` + RFC-9338-Gegensignaturen (inkl. Detached Payloads), Uhrschritt-Segmentierung, Bestätigungs- & Terminmesswertprüfung, Bezug-/Rückspeisungsbilanz sowie konflikterhaltender Dual-CTR-Merge |
| **Tarif- & Preisbindung** | `src/SessionPriceContext.ts`, `src/OCMF_BET_TariffTextExtension.ts` | Auswertung der Bonner-Eichrechtstage-Tariftext-Erweiterung (BET) und Sitzungs-Preisbindung |
| **QI-Digital (DCC / DCoC / DCoA)** | `src/QIDigital_DCC.ts`, `src/QIDigital_DCoC.ts`, `src/QIDigital_DCoA.ts` | Prototypische Datenmodelle für Digitale Kalibrierscheine und Konformitätserklärungen |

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
| **64-Bit-Signaturrekonstruktions-Kollision (`-1` vs. `2^64-1`)** | Verschiedene numerische Werte serialisieren auf identische Hash-Eingabebytes | Disjunkte Grenzen in `SetUInt64D` (`[0, 2^64-1]`) und `SetInt64D` (`[-2^63, 2^63-1]`), Ablehnung außerhalb des Bereichs (`InvalidMeasurement`) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Falscher / ausgetauschter Public Key im Container** | Angreifer legt eigenes Schlüsselpaar zur gefälschten Signatur bei | `RecordIndex.addMeter()` schlägt bei abweichenden Schlüsseln zur gleichen `energyMeterId` fehl (Fail-Closed); `verifyOCMFSessionWithMeterKey()` prüft ausschließlich gegen extern autorisierten Schlüssel und meldet `key-conflict` | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **DoS via Archivbomben (ZIP, GZIP, BZIP2, Rekursion)** | OOM-Absturz oder CPU-Erschöpfung im Browser/Server | Harte Limits: Tiefe `<= 5`, Einträge `<= 1000`, Größe `<= 50 MiB`; Streaming-Abbruch bei GZIP und BZIP2 (`decodeBzip2WithinLimit`); STORED-ZIP-Längenprüfung | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Cross-Request State Leakage bei Parallelverarbeitung** | Parallele `Promise.all()`-Aufrufe vertauschen Sitzungen oder Zähler | Pro-Aufruf isolierter `RecordIndex` in `processChargeTransparencyRecord()` | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) |
| **XSS / Code-Injection über Messwert-Metadaten** | Einschleusung von Skriptcode über `TT`, `GI`, XML-Texte oder Dateinamen | 100 % DOM-/HTML-freier Core, kein `innerHTML`/`eval`/`new Function`, Prototype-Pollution-Resistenz | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Ungewollte Netzwerkzugriffe (SSRF / Tracking)** | Eingebettete URLs lösen stille HTTP-Anfragen aus | `resolveURLs = false` per Default; Netzabruf nur bei expliziter Aktivierung durch den Aufrufer | [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts) |

### 3.3 Bewusste Scope-Grenzen (Was `ChargyCore.TS` ausdrücklich NICHT löst)
- **Zähler-Vertrauensanker / PKI:** `ChargyCore.TS` prüft die mathematische Korrektheit gegen einen gegebenen öffentlichen Schlüssel, **nicht**, ob dieser Schlüssel physisch auf einer bestimmten Ladesäule aufgedruckt oder durch ein Zertifikat autorisiert ist (Aufgabe von `ChargyGUI.TS`, `@open-charging-cloud/wwcp-poi` bzw. Endnutzer-Abgleich).
- **Integrität der Laufzeitumgebung:** Kompromittierte Betriebssysteme, Browser-Erweiterungen, Node.js-Binaries oder manipulierte Abhängigkeiten außerhalb von `package-lock.json` liegen außerhalb des Kontrollbereichs der Bibliothek.
- **Manipulation vor dem Messgerät:** Physische Eingriffe am Messwandler oder vor der Signaturbildung im geeichten Zähler liegen im Bereich der Messgeräte-Zulassung.

---

## 4. Normative Konformitätsmatrizen (EU MID, EU CRA & EU NIS2)

### 4.1 EU MID (2014/32/EU), MessEG/MessEV, WELMEC 7.2 (Risikoklasse C) & PTB-A 50.7

| WELMEC-7.2- / PTB-Anforderung | Technische Umsetzung in `ChargyCore.TS` | Nachweis / Verifikation |
|---|---|---|
| **P1 — Software-Identifikation** | Eindeutige Paketversion ([`package.json`](../package.json)), deterministische SHA-256-/SHA-512-Prüfsummen über alle 15 veröffentlichten Dateien & das `.tgz`-Tarball (`artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt`) | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), Abschnitt 7 & 8 |
| **P2 — Korrektheit der Algorithmen & Berechnungen** | Exakte Dezimalarithmetik via `decimal.js` (kein IEEE-754-Rundungsfehler bei Energie-/Preisdeltas), vorzeichenbehafteter Alfen-Skalar (`getInt8(45)`), UTC-/Offset-korrekte Zeitstempel-Sortierung, auditierte `@noble/*`-Primitiven | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts) |
| **P3 / P4 — Schutz gegen unzulässige Beeinflussung & Betrug** | Fail-Closed bei allen Signatur-, ASN.1-, Duplicate-Key-, 64-Bit-Bereichs- und Schlüsselkonflikt-Fehlern; gecachte `validationStatus`-Felder werden bei autorisierter Nachprüfung (`verifyOCMFSessionWithMeterKey`) niemals vertraut | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Parametertrennung (Messwerte vs. Plausibilität)** | [`validationRules.json`](../validationRules.json) (`maxChargingSessionTotalEnergy: 1500 kWh` für E-LKW/MCS) erzeugt ausschließlich eine **Plausibilitätswarnung** (`InplausibleMeasurement`), verändert niemals die Messwerte und kann eine ungültige Signatur niemals gültig machen | [`src/chargy.ts`](../src/chargy.ts), [`validationRules.json`](../validationRules.json), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Extension S — Softwaretrennung** | Dreistufige Trennung (Core vs. GUI vs. Shell) sowie interne Klassifizierung Schicht A / B / C; 100 % DOM-freier Kern über `IMeasurementDetailModel` | Abschnitt 2, [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) |
| **Extension T — Schutz übertragener Daten** | Ende-zu-Ende-Signaturprüfung der vom Messgerät signierten Nutzdaten unabhängig vom Transportcontainer (SAFE-XML, ZIP, TAR, PDF/A-3, QR-PNG, PTB-Container) | Abschnitt 5.1 (Traceability Matrix) |
| **Extension I — Langzeitarchivierung** | Deterministische Verifikation historischer Datensätze unabhängig von lokaler Zeitzone (`TZ=UTC` in Test & CI) und mit zeitpunktbezogener historischer Schlüsselbindung (`verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`vitest.config.ts`](../vitest.config.ts) |
| **PTB-A 50.7 Abschn. 3.1.1.3 B — Transparenzsoftware** | Vollständige, unverfälschte Aufbereitung von Rohdaten, Hash-Eingabe, Schlüssel, Signaturkomponenten (`r`/`s` bzw. Raw) und Prüfergebnis für die Anzeige in der GUI (`BuildMeasurementDetails`) | [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |

### 4.2 EU CRA (Verordnung (EU) 2024/2847 — Produkt-Cybersicherheit & Anhang VII)

> **Rollenabgrenzung (Art. 13 vs. Art. 24 EU CRA):** Als unter `AGPL-3.0-only` veröffentlichte Open-Source-Bibliothek unterstützt `ChargyCore.TS` sowohl kommerzielle Hersteller, die die Bibliothek in ein Produkt mit digitalen Elementen (z. B. Desktop-/Mobile-Transparenzsoftware) integrieren (**Art. 13**), als auch Anforderungen an Open-Source-Software-Stewards (**Art. 24**). Die folgende Tabelle deckt die wesentlichen Anforderungen aus **Anhang I Teil I & II** sowie die technische Dokumentation nach **Anhang VII** ab:

| EU-CRA-Anforderung | Technische Umsetzung in `ChargyCore.TS` | Nachweis / Verifikation |
|---|---|---|
| **Anhang I Teil I (1) — Security-by-Design, keine bekannten ausnutzbaren Schwachstellen** | Kein `elliptic` (CVE-belastet), kein `asn1.js`, kein `moment`; stattdessen auditierte `@noble/*`-Bibliotheken, eigener strikter Zero-Dependency ASN.1-DER-Parser (`src/ASN1.ts`), lockfile-gepinnte Abhängigkeiten | `npm audit --omit=dev --audit-level=high` in CI (`supply-chain-audit`); [`package-lock.json`](../package-lock.json) |
| **Anhang I Teil I (2)(a)/(b) — Sichere Standardkonfiguration** | `resolveURLs = false` per Default; keine stillen Fallbacks bei unbekannten Kurven/Algorithmen; strikte Fail-Closed-Ablehnung | [`src/chargy.ts`](../src/chargy.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) |
| **Anhang I Teil I (2)(e)/(f) — Integrität & Vertraulichkeit** | Verifikationspfade arbeiten rein lesend auf öffentlichen Schlüsseln; kanonische JSON-Serialisierung (RFC 8785); striktes EdDSA (`zip215: false`); Schutz gegen Duplicate-JSON-Keys | [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Anhang I Teil I (2)(g)/(i) — Verfügbarkeit & DoS-Härtung** | Harte Grenzen bei Archiv-Entpackung: Tiefe `<= 5`, Einträge `<= 1000`, Größe `<= 50 MiB`; Streaming-Abbruch bei GZIP & BZIP2 | [`src/chargy.ts`](../src/chargy.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Anhang I Teil I (2)(j) — Minimierung der Angriffsfläche** | 100 % DOM-/HTML-freier Kern (kein XSS-Sink, kein `innerHTML`, kein `eval`); striktes TypeScript & ESLint (`--max-warnings=0`) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`eslint.config.js`](../eslint.config.js) |
| **Anhang I Teil II (1) — Maschinenlesbare SBOM** | Deterministische Erzeugung von **CycloneDX 1.6** (`sbom.cdx.json`) **und** **SPDX 2.3** (`sbom.spdx.json`) ausgehend vom Root-`package.json`-Abhängigkeitsgraphen (inkl. optionaler Laufzeitpakete wie `pngjs`), mit spezifikationskonformen Hashbezeichnern (`SHA-512` in CycloneDX, `SHA512` in SPDX), PURLs, Lizenzen, Abhängigkeitsgraph automatisierter Struktur- und `SOURCE_DATE_EPOCH`-Determinismusprüfung sowie Offline-Validierung gegen die SHA-256-gepinnten offiziellen Schemas (`schemas/`) | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs), [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs), [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), CI-Job `supply-chain-audit` |
| **Anhang I Teil II (2)/(5) & Art. 14 — Schwachstellenbehandlung & Meldefähigkeit** | Vertrauliche Meldung über GitHub Private Vulnerability Reporting sowie PGP (`0xC6CBE6A4`); klare Support-Versionstabelle (nur `>= 0.22.2`). Bei Integration in kommerzielle Produkte unterstützt die Versionierungs- und Advisory-Struktur die **24h-Frühwarnung / 72h-Meldung** nach Art. 14 CRA gegenüber ENISA/CSIRT | [`SECURITY.md`](../SECURITY.md), [`CHANGELOG.md`](../CHANGELOG.md) |
| **Anhang I Teil II (8) & Anhang VII — Technische Dokumentation & Reproduzierbarkeit** | Zweckbestimmung, Architektur (Abschnitt 2), Risikobewertung (Abschnitt 3), Traceability Matrix (Abschnitt 5), Krypto-Inventar (Abschnitt 6) sowie **Cross-OS Reproducible Builds (Linux vs. Windows vs. macOS)** inkl. Tarball-Hashes | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

### 4.3 EU NIS2 (Richtlinie (EU) 2022/2555 & BSIG) — Lieferketten-Nachweise für Betreiber (CPOs / Stadtwerke / eMSPs)

Ladeinfrastrukturbetreiber (CPOs), Stadtwerke und Energieversorger fallen im Sektor **Energie (Anhang I Sektor 1 Elektrizität)** unter die Risikomanagement- und Meldepflichten der **EU NIS2**. Obwohl NIS2 **keine Produktzertifizierung durch eine Benannte Stelle** vorsieht, müssen Betreiber im Rahmen von BSI-Prüfungen die Sicherheit ihrer Software-Lieferkette nachweisen. `ChargyCore.TS` stellt hierfür folgende prüffähige Nachweise bereit:

| NIS2-Artikel (RL 2022/2555) | Anforderung an den Betreiber (CPO / eMSP) | Konkreter Nachweis durch `ChargyCore.TS` |
|---|---|---|
| **Art. 21 Abs. 2 lit. d — Sicherheit der Lieferkette** | Nachvollziehbarkeit von Komponenten, Drittbibliotheken und Build-Integrität bei Zulieferern | Deterministische & **offline schema-validierte CycloneDX-1.6- & SPDX-2.3-SBOMs**, lockfile-gepinnte Abhängigkeiten (`package-lock.json`), **Cross-OS Reproducible Builds (Linux/Windows/macOS)** mit `SHA512SUMS.txt` & `TARBALL-SHA512SUMS.txt`, automatisierter `npm audit`-Check |
| **Art. 21 Abs. 2 lit. e — Sicherheit bei Erwerb, Entwicklung & Wartung inkl. Schwachstellenmanagement** | Geordneter Prozess für Schwachstellenmeldungen, Patches und sichere Entwicklung | [`SECURITY.md`](../SECURITY.md) (Private Vulnerability Reporting + PGP `0xC6CBE6A4`), strikte statische Analyse (`tsc`, `eslint --max-warnings=0`), dokumentierte Patch- & PTB-Freeze-Regeln (Abschnitt 8), lückenloses [`CHANGELOG.md`](../CHANGELOG.md) |
| **Art. 21 Abs. 2 lit. f — Bewertung der Wirksamkeit von Risikomanagementmaßnahmen** | Kontinuierliche, reproduzierbare technische Verifikation statt bloßer Papierkonzepte | Automatisierte CI-Prüfung über 3 Betriebssysteme & 3 Node-Versionen: 513 Node-Tests (45 Suites), 8 Bundle-/SBOM-Tests, 8 gepackte Chromium-E2E-Tests (inkl. signiertem CTR-EV), **22 erzwungene Branch-Coverage-Gates** (13 zentrale Krypto-/Trust-Module bei 82–95 % + 9 CTR-EV-/mCBOR-/COSE-Module bei 72–85 %) und Adversarial-/Fuzz-Tests (`tests/AdversarialSecurity.tests.ts`) |
| **Art. 21 Abs. 2 lit. h — Konzepte und Verfahren für Kryptografie und Verschlüsselung** | Vollständige Transparenz über eingesetzte Algorithmen, Schlüssellängen, Altlasten und Post-Quantum-Readiness | Vollständiges Kryptografie-Inventar (Abschnitt 6) mit klarer Abgrenzung historischer Eichrechts-Kurven (`secp192r1`/`secp224k1`, in OCMF gesperrt), Verzicht auf `elliptic` und vorhandenem **NIST-FIPS-204-Post-Quantum-Migrationspfad (`ML-DSA-44/65/87`)** |
| **Art. 23 — Berichtspflichten bei Sicherheitsvorfällen (24h / 72h / 1 Monat)** | Betreiber müssen erhebliche Vorfälle fristgerecht an das BSI melden können | Vertrauliche Erstkoordination über [`SECURITY.md`](../SECURITY.md) und GitHub Security Advisories mit eindeutigen betroffenen Versionsbereichen, sodass integrierende Betreiber ihre eigene Betroffenheitsanalyse innerhalb der 24h-/72h-Frist durchführen können |

---

## 5. Traceability Matrix (Anforderung / Format → Code → Positive & Negative Tests)

### 5.1 Signierte Messwert- & Containerformate

| Format / Bereich | Schicht | Quelldatei(en) & zentrale Symbole | Positive Testfälle (gültige Nachweise) | Negative & Randfall-Testfälle (Manipulation / Ablehnung) |
|---|---|---|---|---|
| **OCMF (v0.1 – v1.4)** | A | [`src/OCMF.ts`](../src/OCMF.ts) (`OCMF`, `OCMFv1_x`, `TryToParseOCMFDocuments`, `VerifyChargingSession`, `BuildMeasurementDetails`) | [`tests/OCMF.tests.ts`](../tests/OCMF.tests.ts), [`tests/OCMFVersions.tests.ts`](../tests/OCMFVersions.tests.ts), [`tests/OCMFSessionIdentity.tests.ts`](../tests/OCMFSessionIdentity.tests.ts), [`tests/OCMFTariffText.tests.ts`](../tests/OCMFTariffText.tests.ts) | [`tests/OCMFDiagnostics.tests.ts`](../tests/OCMFDiagnostics.tests.ts), [`tests/OCMFErrorPropagation.tests.ts`](../tests/OCMFErrorPropagation.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) |
| **OCMF Moderne & PQC-Signaturen (Ed25519, Ed448, ML-DSA)** | C | [`src/OCMF.ts`](../src/OCMF.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) (`getSignatureSuite`) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (Ed25519, Ed448, ML-DSA-44/65/87, SHA-384/SHA-512) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (manipulierte Payload, falscher Schlüssel, ungültige Kodierung, abgelehnte Brainpool-/192-Bit-Kurven) |
| **ALFEN (inkl. SAFE XML & QR-PNG)** | A | [`src/Alfen.ts`](../src/Alfen.ts) (`Alfen`, `AlfenCrypt01`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (SAFE-XML, QR-Code PNG/JPEG, negativer Skalar `signed-negative-scale.alfen`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (unplausible Messwerte, 64-Bit-Grenzen, manipulierte Signatur/Nutzdaten) |
| **BAUER BSMCrypt01** | A | [`src/BSMCrypt01.ts`](../src/BSMCrypt01.ts) (`BSMCrypt01`) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (54 Tests: `secp256r1`, Statusbits, Zählerstände) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (manipulierte Felder, BSM-Energie-Plausibilität, ungültige Signatur) |
| **chargeIT (Alt & Neu)** | A | [`src/chargeIT.ts`](../src/chargeIT.ts) (`ChargeIT`) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (EMH, BSM, Alfen in chargeIT-Hülle) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (ungültige Signatur, defekte/unvollständige Container) |
| **ChargePoint (`secp224k1` / `secp256r1`)** | A | [`src/chargePoint.ts`](../src/chargePoint.ts) (`ChargePoint`, `ChargePointCrypt01`), [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) (Off-Curve-Punkte, ungültige Signaturen, falsche Schlüssel) |
| **EDL40 / ISA-EDL40** | A | [`src/EDL40.ts`](../src/EDL40.ts) (`EDL40Crypt01`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (SML-Rohdaten, PDF/A-3, `secp192r1`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (Signaturfehler, beschädigte Nutzdaten) |
| **EMHCrypt01** | A | [`src/EMHCrypt01.ts`](../src/EMHCrypt01.ts) (`EMHCrypt01`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (320-Byte-Struktur, `secp192r1`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (fehlerhafte Signatur / Statusflags / 64-Bit-Grenzen) |
| **Mennekes EDL40 XML** | A | [`src/Mennekes.ts`](../src/Mennekes.ts) (`Mennekes`, `MennekesCrypt01`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (XML & PDF/A-3, `secp192r1`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (ungültige Signatur, fehlerhafte XML-Struktur) |
| **PCDF (Porsche Charging Data Format)** | A | [`src/PCDF.ts`](../src/PCDF.ts) (`PCDF`, `PCDFCrypt01`) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (DC-Ladevorgang, Signaturprüfung) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (manipulierte Felder, Fuzz-Mutationen, ungültige Signatur/Header) |
| **SAFE XML & KEBA** | A | [`src/SAFE_XML.ts`](../src/SAFE_XML.ts) (`SAFEXML`), [`src/XMLContainer.ts`](../src/XMLContainer.ts) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts), [`tests/SAFE_withChargyExtensions.tests.ts`](../tests/SAFE_withChargyExtensions.tests.ts), [`tests/KEBA.tests.ts`](../tests/KEBA.tests.ts) (inkl. PDF/A-3) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts) (fehlerhafte XML-Namespaces, manipulierte Nutzdaten) |
| **PTB OCMF Container** | A | [`src/PTBContainer.ts`](../src/PTBContainer.ts) (`PTB`) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (Schema-Verletzungen, fehlendes/ungültiges OCMF-Paar; siehe Abschnitt 9 zu 3 Legacy-Skips) |
| **OCPI CDR Container** | B | [`src/OCPI.ts`](../src/OCPI.ts) (`OCPI`) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) |
| **Zählerschlüssel-Bindung (POI → Core)** | A | [`src/MeterKeyVerification.ts`](../src/MeterKeyVerification.ts) (`verifyOCMFSessionWithMeterKey`, `verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (Schlüsselkonflikt, fremder Zähler, nicht-kanonische Schlüssel, Algorithmus-/CT-Abweichung, Schlüsselwechsel im historischen Dokument, abgelaufene Zuordnung) |
| **OCMF BET Tariftext-Erweiterung** | C | [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts), [`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) (ungültige Tarifsyntax, Dezimalgenauigkeit) |
| **Charge Transparency LiveLink, Dokument-Signaturen & COSE-Schlüssel** | C | [`src/DocumentSignatures.ts`](../src/DocumentSignatures.ts), [`src/LiveLinkPublicKeys.ts`](../src/LiveLinkPublicKeys.ts), [`src/LiveSessionContinuity.ts`](../src/LiveSessionContinuity.ts) | [`tests/ChargeTransparencyLiveLink.tests.ts`](../tests/ChargeTransparencyLiveLink.tests.ts), [`tests/DocumentSignatures.tests.ts`](../tests/DocumentSignatures.tests.ts), [`tests/LiveLinkPublicKeys.tests.ts`](../tests/LiveLinkPublicKeys.tests.ts), [`tests/LiveSessionContinuity.tests.ts`](../tests/LiveSessionContinuity.tests.ts), [`tests/LiveCPOAuthority.tests.ts`](../tests/LiveCPOAuthority.tests.ts) | Dieselben Test-Suites prüfen explizit: unregistrierte COSE-Kurven, Schlüsselwechsel ohne Co-Signatur, manipulierte Dokument-Signaturen, unbekannte Key-IDs, fehlerhafte Kodierungen |
| **CTR-EV (Fahrzeugmessungen, JCS-Profil v1, mCBOR Tag 44252, COSE_Sign1, Dual-CTR & Energiebilanz)** | C | [`src/EVSignaturePolicy.ts`](../src/EVSignaturePolicy.ts), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts), [`src/EVMetrologicalCBOR.ts`](../src/EVMetrologicalCBOR.ts), [`src/EVClockAlignment.ts`](../src/EVClockAlignment.ts), [`src/EVMeasurementVerification.ts`](../src/EVMeasurementVerification.ts), [`src/EVConfirmationVerification.ts`](../src/EVConfirmationVerification.ts), [`src/ScheduledReadingVerification.ts`](../src/ScheduledReadingVerification.ts), [`src/EVReconciliation.ts`](../src/EVReconciliation.ts), [`src/EVDualCTRMerge.ts`](../src/EVDualCTRMerge.ts), [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js), [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs) | Gepinnter Rollen-/KeyId-Mismatch, unzulässige `excludedProperties`, groß-/kleinschreibungssensitive SI-Präfixe (`mWh` vs. `MWh`), Uhrschritt-Segmentierung, Bestätigungs-`rawPayloadHash`-Abweichung, widersprüchliche Dual-CTR-Originale, als Klartext codierte mCBOR-Pflichtfelder, Ablehnung nichtkanonischer JCS-Roundtrips, Detached-COSE-Payloads, fehlerhafte `label 11`-Gegenzeichnungsheader |

### 5.2 Querschnitts-, Sicherheits- & WELMEC-/CRA-/NIS2-Anforderungen

| Anforderung | Normbezug | Quelldatei(en) | Positive & Negative Testfälle |
|---|---|---|---|
| **Strikte ASN.1-DER-Dekodierung** | PTB-A 50.7, EU CRA Anh. I | [`src/ASN1.ts`](../src/ASN1.ts) (`decodeDERSubjectPublicKeyInfo`, `decodeDERECDSASignature`) | [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (gültige SPKI/ECDSA-DER; Ablehnung von Trailing-Bytes, nicht-minimalen Längen, Indefinite-Length, negativen/überflüssigen Null-Integern, nicht-minimalen OIDs) |
| **Kanonisches JSON & Signatur-Primitiven** | WELMEC 7.2, EU CRA Anh. I | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) | [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/CryptoUtils.test.ts`](../tests/CryptoUtils.test.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (RFC 8785 Sortierung/Zahlenformat, ECDSA/EdDSA/ML-DSA Sign+Verify, Ablehnung ungültiger Schlüssel/Signaturen) |
| **Archiv-Bombenschutz, Duplicate-JSON-Key-Schutz & Adversarial Fuzzing** | EU CRA Anh. I Teil I (2)(g)/(i)/(j), EU NIS2 Art. 21 | [`src/chargy.ts`](../src/chargy.ts) (`MAX_ARCHIVE_NESTING_DEPTH`, `MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`, `decodeBzip2WithinLimit`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseJSONWithoutDuplicateKeys`), [`src/OCMF.ts`](../src/OCMF.ts) | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (GZIP- & BZIP2-Streaming-Bomben > 50 MiB, gelogene STORED-ZIP-Header, ZIP > 1000 Einträge, Schachtelungstiefe > 5, doppelte & Unicode-escapte JSON-Schlüssel in signiertem OCMF, Prototype Pollution, beschädigte ZIP/TAR/PDF/QR/XML-Container, 500+ Seeded-Fuzz-Mutationen auf ASN.1/OCMF/Alfen/PCDF) |
| **DOM-/HTML-Freiheit des Kerns** | WELMEC 7.2 (Softwaretrennung), EU CRA Anh. I | [`src/ACrypt.ts`](../src/ACrypt.ts), [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) (kein `innerHTML`/`document.createElement`/`requestFullscreen` in `dist/node/index.js`, LF-only & keine Host-Pfade), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) |
| **Zeitstempel & Zeitzonen-Korrektheit** | PTB-A 50.7 (Zeitangaben) | [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseUTC`, `parseTimestamp`, `formatDuration`) | [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts) (UTC, Offsets, Sommerzeit, ungültige Datumsstrings) |
| **Public-Key-Dateien, URLs & Datenstrukturen** | WELMEC 7.2 | [`src/interfaces/IPublicKeyInfo.ts`](../src/interfaces/IPublicKeyInfo.ts), [`src/interfaces/IURL.ts`](../src/interfaces/IURL.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/PublicKeyFiles.tests.ts`](../tests/PublicKeyFiles.tests.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts), [`tests/data-structures.test.ts`](../tests/data-structures.test.ts) |
| **Aufruf-Isolation, 64-Bit-Grenzen, Energie-Plausibilität (1500 kWh / BSM / negative Deltas) & Zählerschlüssel-Konflikte im Merge** | PTB-A 50.7, WELMEC 7.2 | [`src/chargy.ts`](../src/chargy.ts) (`RecordIndex`, `hasInplausibleChargingSessionTotalEnergyMeasurement`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`SetUInt64D`, `SetInt64D`), [`validationRules.json`](../validationRules.json) | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) (Parallel-Importe, CTR-Merge), [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (`signed-negative-scale.alfen`), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (`-1` vs. `2^64-1`, BSM- & Negativ-Delta-Plausibilität, Meter-Key-Konflikt) |
| **Gepackter Consumer-Test (`NodeNext` & Chromium E2E)** | WELMEC 7.2, EU CRA Anh. I | [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs), [`tests/browser/consumer.mts`](../tests/browser/consumer.mts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) | Installiert das reale `npm pack`-Tarball ohne Quellcode-Alias, kompiliert & startet strikten `NodeNext`-Consumer (`skipLibCheck: false`) und prüft Alfen/SAFE-XML, OCMF+PublicKey, QR-PNG, PDF/A-3 (`pdfjs-dist`) sowie Ed25519/ML-DSA-65 im echten Chromium-Browser |
| **Systematische Branch-Abdeckung & CI-Schwellwerte im Kern & CTR-EV** | PTB-A 50.7, EU CRA Anh. I, EU NIS2 Art. 21(2)(f) | 13 Kernmodule (`src/ASN1.ts`, `src/SignatureCrypto.ts`, `src/ACrypt.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts`, `src/DocumentSignatures.ts`, `src/OCMF.ts`, `src/MeterKeyVerification.ts`, `src/LiveLinkPublicKeys.ts`, `src/PTBContainer.ts`, `src/PCDF.ts`, `src/SAFE_XML.ts`, `src/LiveSessionContinuity.ts`) + 9 CTR-EV-Module (`src/EVSignaturePolicy.ts`, `src/ScheduledReadingVerification.ts`, `src/EnergyQuantities.ts`, `src/EVConfirmationVerification.ts`, `src/EVMeasurementVerification.ts`, `src/EVReconciliation.ts`, `src/EVClockAlignment.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVDualCTRMerge.ts`), [`vitest.config.ts`](../vitest.config.ts) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/EVGoldenFixturesAndCoverage.tests.ts`](../tests/EVGoldenFixturesAndCoverage.tests.ts) — **22 verbindliche per-File-Branch-Schwellwerte** (Kern: 82–95 %; CTR-EV/mCBOR/COSE: 72–85 %), automatisch erzwungen in CI (`npm run test:coverage`); 513 Tests in 45 Node-Suites, 8 Bundle-/SBOM-Tests und 8 gepackte Chromium-Browser-Tests |

---

## 6. Kryptografie-Inventar, Schlüssellängen & bewusste Einschränkungen

### 6.1 Signaturverfahren & Kurven

| Verfahren / Kurve | Standard / OID | Schlüssellänge (Public) | Signaturlänge | Hash | Implementierung | Einstufung & Verwendungszweck |
|---|---|---|---|---|---|---|
| **ECDSA `secp192r1` (P-192)** | SEC 2 / FIPS 186-4 (`1.2.840.10045.3.1.1`) | 192 Bit (25 B komp. / 49 B unkomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Eichrecht-Bestand (Legacy)** — Alfen, EDL40, EMHCrypt01, Mennekes, GDFCrypt01, PCDF; **in OCMF gesperrt** |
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

1. **Legacy-Schlüssellängen unter 128 Bit Sicherheitsniveau (`secp192r1`, `secp224k1`):**
   - `secp192r1` (~96 Bit Sicherheitsniveau) und `secp224k1` (~112 Bit) entsprechen nicht mehr heutigen BSI-TR-02102-1-Empfehlungen für Neugeräte, sind aber für die **gesetzlich vorgeschriebene Verifikation von Bestands-Ladeeinrichtungen** mit gültiger PTB-Baumusterprüfbescheinigung zwingend erforderlich.
   - In **OCMF** werden `ECDSA-secp192k1-SHA256` und `ECDSA-secp192r1-SHA256` bewusst **abgelehnt** (`VerificationResult.UnknownSignatureFormat`, siehe [`src/OCMF.ts`](../src/OCMF.ts#L2136-L2141)).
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
| `npm run verify` | `typecheck && lint && test && build` | Vollständige statische Analyse (`tsc`, `eslint --max-warnings=0`), Node-Tests (41 Suites, 423 Tests), Bundle-Tests (7), gepackter `NodeNext`- & Browser-Consumer-Test (Chromium, 7 Tests inkl. PDF/A-3 & QR-PNG) und Build |
| `npm run verify:reproducible` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) | Führt **zwei saubere Clean-Builds inkl. `npm pack`** nacheinander aus, vergleicht **alle 14 veröffentlichten Dateien sowie das unkomprimierte `.tar` und komprimierte `.tgz` Byte-für-Byte** (SHA-512) und schreibt `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA256SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt` sowie `artifacts/build-manifest.json` |
| `npm run verify:cross-os` | [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs) | Vergleicht mehrere `build-manifest.json`-Dateien aus unabhängigen Betriebssystem-Builds (Linux, Windows, macOS) auf 100 % Byte-Identität aller 14 veröffentlichten Dateien sowie der `.tar`- und `.tgz`-Tarball-Hashes und erzeugt JSON-/Markdown-Berichte |
| `npm run checksums` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) (`--checksums-only`) | Erzeugt die Prüfsummendateien über den aktuellen Build-Stand inkl. Tarball ohne zweiten Build-Durchlauf |
| `npm run sbom` | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs) | Erzeugt deterministische SBOMs in **CycloneDX 1.6** (`artifacts/sbom.cdx.json`) und **SPDX 2.3** (`artifacts/sbom.spdx.json`) direkt aus `package.json` und `package-lock.json` (unterstützt `SOURCE_DATE_EPOCH`) |
| `npm run sbom:validate` | [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs) | Validiert `artifacts/sbom.cdx.json` und `artifacts/sbom.spdx.json` **100 % offline** gegen die SHA-256-gepinnten offiziellen Schemas in `schemas/` (Ajv 8, Strict Mode; optional `--remote` für hashgeprüften Online-Abruf) |

### 7.2 CI-Verankerung ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Neben der Multi-OS/Multi-Node-Testmatrix (`ubuntu-latest` Node 22.18 & 26, `windows-latest` Node 24) sichern drei dedizierte Supply-Chain-Jobs bei jedem Push und Pull Request die Reproduzierbarkeit:

1. **`supply-chain-audit` (`ubuntu-latest`, Node 22.18):**
   - `npm ci` (strikte Lockfile-Installation)
   - `npm run verify:reproducible` (Zwei-Pass-Build- & Tarball-Determinismus über alle 14 veröffentlichten Dateien + `npm pack`-Tarball)
   - Unabhängige Gegenprüfung via GNU coreutils: `sha256sum -c artifacts/SHA256SUMS.txt`, `sha512sum -c artifacts/SHA512SUMS.txt`, `sha256sum -c artifacts/TARBALL-SHA256SUMS.txt`, `sha512sum -c artifacts/TARBALL-SHA512SUMS.txt`
   - Deterministische SBOM-Generierung mit `SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom` und anschließender Byte-Vergleich (`cmp -s`) über eine zweite Generierung
   - `npm run sbom:validate` (Offline-Validierung gegen die SHA-256-gepinnten offiziellen Schemas für CycloneDX 1.6 und SPDX 2.3 in `schemas/`)
   - `npm run test:coverage` (Erzwingung aller 13 per-File-Branch-Coverage-Gates)
   - `npm audit --omit=dev --audit-level=high` zur Prüfung der Produktions-Abhängigkeiten auf bekannte Schwachstellen
   - Upload aller Audit-Artefakte (`sbom.cdx.json`, `sbom.spdx.json`, `SHA256SUMS.txt`, `SHA512SUMS.txt`, `TARBALL-SHA256SUMS.txt`, `TARBALL-SHA512SUMS.txt`, `build-manifest.json`) als Workflow-Artifact `audit-supply-chain-artifacts`
2. **`reproducible-build-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest`, jeweils Node 22.18 & `TZ=UTC`):**
   - Führt auf allen drei Betriebssystemen unabhängig `npm ci` + `npm run verify:reproducible` aus und lädt pro Plattform `build-manifest.json` sowie alle SHA-256/SHA-512-Manifeste hoch
3. **`reproducible-build-compare` (`ubuntu-latest`, nach `reproducible-build-matrix`):**
   - Vergleicht `SHA256SUMS.txt` und `SHA512SUMS.txt` direkt per `cmp -s` zwischen Linux, Windows und macOS
   - Prüft über `scripts/compare-cross-os-builds.mjs --github-summary` die Byte-Identität aller 14 veröffentlichten Dateien sowie des unkomprimierten `.tar`- und komprimierten `.tgz`-Tarballs über alle drei Betriebssysteme, schreibt die Hash-Vergleichstabelle in die GitHub Actions Step Summary und lädt `cross-os-reproducibility-report.json` / `.md` als Artifact `cross-os-reproducibility-report` hoch

### 7.3 Schritt-für-Schritt-Prüfablauf für Auditoren (PTB / CRA / NIS2)

Ein externer Prüfer kann einen Release-Stand auf einer sauberen Maschine (auch vollständig offline nach einmaligem `npm ci`) wie folgt unabhängig nachprüfen:

```bash
# 1. Exakten Git-Commit auschecken und Integrität prüfen
git checkout <release-tag-or-commit>
git status

# 2. Gepinnte Abhängigkeiten exakt gemäß package-lock.json installieren
npm ci

# 3. Vollständige Verifikation (Typprüfung, ESLint --max-warnings=0, Node-/Bundle-/Browser-Tests)
npm run verify

# 4. Per-File-Branch-Coverage-Gates prüfen (13 Kernmodule)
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

Die resultierenden SHA-512-Werte von `dist/node/index.js`, `dist/browser/index.js` und dem `.tgz`-Tarball können direkt gegen die im Release-Protokoll bzw. in der Baumusterprüfbescheinigung dokumentierten Hashes abgeglichen werden.

---

## 8. Software-Identifikation, PTB-Freeze & Änderungsklassifizierung

### 8.1 Änderungsklassifizierung (WELMEC 7.2 / PTB-Freeze)

Da die kryptografischen Prüfsummen einer zugelassenen Transparenzsoftware Bestandteil der eichrechtlichen Dokumentation sind, erfolgen **keine stillen automatischen Updates**. Jede Änderung wird anhand der Schichtenklassifizierung (Abschnitt 2.2) eindeutig bewertet:

| Änderungsart | Betroffene Pfade | Eichrechtliche Auswirkung | Erforderliche Maßnahme |
|---|---|---|---|
| **Typ 1 — Eichrechtlich relevant** | Quelldateien in **Schicht A** (`src/OCMF.ts`, `src/ASN1.ts`, `src/SignatureCrypto.ts`, Format-Verifizierer, `src/MeterKeyVerification.ts`, metrologische Kern-Interfaces) | Verändert den *Legally Relevant Core* und damit die SHA-512-Prüfsumme der eingefrorenen Prüfkern-Artefakte | Neue eindeutig versionierte Freigabe, aktualisierte `SHA512SUMS.txt` + SBOM, Änderungsbewertung / Nachtragsanzeige bei der zuständigen Benannten Stelle (PTB) vor Einsatz in zertifizierter Transparenzsoftware |
| **Typ 2 — Container-/Convenience- oder Sicherheits-Härtung** | **Schicht B** (`src/chargy.ts` Archiv-Limits, `src/pdfjs/*`, `src/qrcode/*`, `i18n.json`) oder **Schicht C** (Experimental) | Verändert nicht die mathematische Verifikationslogik einzelner Messwerte; ändert jedoch die Gesamt-Bundle-Prüfsumme von `dist/` | Neue versionierte Freigabe mit vollständigem `git diff`-Nachweis (unveränderte Schicht-A-Dateien nachweisbar via `git diff <old-tag>..<new-tag> -- <Schicht-A-Pfade>`), aktualisierte SBOM & `SHA512SUMS.txt` |
| **Typ 3 — Nicht-Laufzeit-Änderung** | `tests/**`, `scripts/**`, `.github/**`, `documentation/**` | Keine Änderung an `dist/node/index.js`, `dist/browser/index.js` oder `dist/index.d.ts` (identische Bundle-Hashes!) | Verifizierbar durch unveränderte SHA-512-Hashes der `dist/`-Dateien |

### 8.2 Koordinierte Schwachstellenbehandlung
- **Meldeweg:** Ausschließlich vertraulich über GitHub Private Vulnerability Reporting oder PGP-verschlüsselt an `info@graphdefined.com` (Key ID `0xC6CBE6A4`, Fingerprint `3CD0 09F4 0008 616A 91D0 7646 2DD3 B48B C6CB E6A4`, Details siehe [`SECURITY.md`](../SECURITY.md)).
- **Transparenz gegenüber Betreibern:** Sicherheitskorrekturen erscheinen als klar versionierte Releases mit dokumentiertem `git diff`, SBOM-Diff und aktualisierten Prüfsummen — unter ausdrücklicher Berücksichtigung eichrechtlicher Re-Zertifizierungszyklen.

---

## 9. Transparente Offenlegung: Bekannte Einschränkungen & Abgrenzungen

Für eine objektive Audit-Bewertung werden bekannte Abgrenzungen und bewusste Nicht-Ziele explizit dokumentiert:

| Punkt | Aktueller Stand | Bewertung & Begründung |
|---|---|---|
| **3 übersprungene Alt-Tests in [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts)** | `test.skip` für 3 Tests gegen die ältere Legacy-Fixture `ptb-simple.json` / `ptb-simple-signature_invalid.json` | Der aktuelle PTB-Container-Codepfad ist durch den aktiven Test gegen `ptb-ocmf-testdata-01.json`, den Schema-Fehler-Test sowie [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) mit **89,55 % Branch-Coverage** (`src/PTBContainer.ts`, CI-Gate ≥ 85 %) abgesichert; kein Blindfleck in der Verifikationslogik. |
| **Module mit niedriger Testabdeckung außerhalb des primären Prüffokus** | `src/GDFCrypt01.ts` (~7 % Branch), `src/OCPI.ts` (~16 % Branch), `src/XMLContainer.ts` (0 %), `src/QIDigital_*.ts` (Typ-Prototypen) | `OCPI.ts` und `XMLContainer.ts` gehören zu Schicht B (Container ohne eigenen Signaturvertrauensgewinn), `QIDigital_*.ts` zu Schicht C (reine Datenmodell-Prototypen). `GDFCrypt01.ts` ist ein seltener Bestands-Verifizierer; für reale GDF-Baumusterprüfungen sollten vorab Hersteller-Referenz-Fixtures ergänzt werden. |
| **Plausibilitätsgrenze `1500 kWh` in [`validationRules.json`](../validationRules.json)** | Angehoben von `500 kWh` auf `1500 kWh` | Notwendig für Schwerlast-/E-LKW-Ladevorgänge (MCS); greift ausschließlich als nachgelagerte Plausibilitätswarnung (`InplausibleMeasurement`) und beeinflusst niemals das kryptografische Signaturergebnis. |
| **Schicht-C-Erweiterungen (`ML-DSA`, `EdDSA`, `LiveLink`, `BET-Tarif`)** | Vollständig getestet (inkl. Chromium E2E), aber ausdrücklich als **Schicht C (Experimental)** klassifiziert | Kein Gegenstand einer klassischen MID-/PTB-Bestandsprüfung; klar getrennt, damit Prüfstellen den MID-Scope eindeutig auf Schicht A begrenzen können. |
