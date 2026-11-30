# Audit-Leitfaden für ChargyCore.TS (PTB / EU MID & EU CRA)

Dieses Dokument ist der zentrale Audit-Leitfaden für die Bibliothek **`@open-charging-cloud/chargy-core`** (`ChargyCore.TS`). Es richtet sich an Prüfstellen der **Physikalisch-Technischen Bundesanstalt (PTB)** (insbesondere Arbeitsgruppe 8.51 Metrologiesoftware / Fachbereich 2.3) sowie an Konformitätsbewertungsstellen im Umfeld der Cybersicherheit.

> **Regulatorischer Hinweis (Doppel-Scope):** Die PTB bewertet gesetzlich ausschließlich die Konformität nach Mess- und Eichrecht (**EU MID 2014/32/EU**, **MessEG/MessEV**, **WELMEC 7.2**, **PTB-A 50.7**). Um ein maximales Maß an Nachvollziehbarkeit, Härtung und Lieferkettentransparenz sicherzustellen, ist dieser Leitfaden bewusst so aufgebaut, **als würde die PTB zusätzlich eine Konformitätsbewertung nach dem EU Cyber Resilience Act (Verordnung (EU) 2024/2847 — EU CRA)** für ein **kritisches Produkt mit digitalen Elementen** (Anhang IV / wesentliche Cybersicherheitsanforderungen nach Anhang I Teil I & II sowie technische Dokumentation nach Anhang VII) durchführen.

---

## 1. Prüfgegenstand & Normativer Rahmen

| Merkmal | Wert |
|---|---|
| Paketname | `@open-charging-cloud/chargy-core` |
| Aktuelle Version | `0.19.1` (siehe [`package.json`](../package.json)) |
| Lizenz | `AGPL-3.0-only` ([`LICENSE`](../LICENSE)) |
| Ziel-Laufzeiten | Node.js `>= 22.18` (`dist/node/index.js`) & Browser-ESM (`dist/browser/index.js`), 100 % DOM- und HTML-frei |
| Sprache / Build | TypeScript 6 (`strict: true`, `noImplicitAny`, `strictNullChecks`), `tsup` + `tsc`, ESLint `strictTypeChecked` (`--max-warnings=0`) |
| Sicherheitsrichtlinie | [`SECURITY.md`](../SECURITY.md) (GitHub Private Vulnerability Reporting + PGP `0xC6CBE6A4`) |

### Normative Referenzen
1. **Mess- und Eichrecht (EU MID & national):**
   - Richtlinie 2014/32/EU (MID), Anhang I (Grundlegende Anforderungen an Messgeräte und zugehörige Software)
   - MessEG / MessEV (Eichrecht für Ladeeinrichtungen in der Elektromobilität)
   - **WELMEC 7.2** (Softwareanforderungen: Risikoklasse C/D, Softwaretrennung, Software-Identifikation, Schutz gegen unzulässige Beeinflussung)
   - **PTB-A 50.7** (Anforderungen an elektronische und softwaregesteuerte Messgeräte und Zusatzeinrichtungen, insb. Transparenzsoftware Abschnitt 3.1.1.3 Buchstabe B)
2. **Cybersicherheit (hypothetischer EU-CRA-Prüfmaßstab für kritische Produkte):**
   - **EU CRA (Verordnung (EU) 2024/2847)**, Anhang I Teil I (Wesentliche Sicherheitsanforderungen an Entwurf, Entwicklung und Herstellung)
   - **EU CRA**, Anhang I Teil II (Anforderungen an die Behandlung von Schwachstellen, SBOM, koordinierte Offenlegung)
   - **EU CRA**, Anhang VII (Inhalt der technischen Dokumentation)

---

## 2. Softwaretrennung & Schichtenmodell (WELMEC 7.2 / PTB-A 50.7 / EU CRA)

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
        LR["Legally Relevant Core (Signaturprüfung, Hashbildung, Parsing signierter Messwerte, Plausibilität)"]
        CC["Container & Convenience Layer (ZIP/TAR/GZIP/BZIP2, PDF/A-3, QR-Code, URLs, I18N)"]
        EXP["Experimental / Extensions (PQC ML-DSA, LiveLink, COSE, BET-Tarif, QI-Digital)"]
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
Diese Module bilden den engeren Prüfgegenstand gemäß WELMEC 7.2 / PTB-A 50.7. Jede Änderung in dieser Schicht verändert die kryptografische oder metrologische Bewertung und erfordert eine erneute Prüfung/Hash-Freigabe.

| Bereich | Quelldateien | Verantwortung |
|---|---|---|
| **Kryptografie & Kodierung** | `src/SignatureCrypto.ts`, `src/ASN1.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts` | Signaturverifikation (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), strikte Zero-Dependency ASN.1-DER-Dekodierung (SPKI & `ECDSA-Sig-Value`), Legacy-`secp224k1`, kanonisches JSON (RFC 8785) |
| **Abstrakte Prüferbasis & Detailmodell** | `src/ACrypt.ts`, `src/MeasurementDetails.ts` | Kurven-Instanziierung, gemeinsame Verifikations- und Detailmodell-Builder (`BuildMeasurementDetails`), DOM-freie Ausgabe (`IMeasurementDetailModel`) |
| **Signierte Messwertformate** | `src/OCMF.ts`, `src/Alfen.ts`, `src/BSMCrypt01.ts`, `src/chargeIT.ts`, `src/chargePoint.ts`, `src/EDL40.ts`, `src/EMHCrypt01.ts`, `src/GDFCrypt01.ts`, `src/Mennekes.ts`, `src/PCDF.ts` | Parsing der signierten Nutzdaten, Rekonstruktion der Hash-Eingabe, kryptografische Signaturprüfung, Messwert- und Statusauswertung |
| **Eichrechtliche Hüllformate & Plausibilität** | `src/SAFE_XML.ts`, `src/PTBContainer.ts`, `src/MeterKeyVerification.ts`, `validationRules.json` | SAFE-XML-Verarbeitung, PTB-OCMF-Container, autoritative Zählerschlüssel-Bindung, Plausibilitätsregeln (Energie-/Zeit-/Leistungsgrenzen) |
| **Metrologische Datenmodelle & Hilfsfunktionen** | `src/interfaces/IChargeTransparencyRecord.ts`, `src/interfaces/chargyInterfaces.ts`, `src/interfaces/chargyLib.ts` | Unverfälschte Datenstrukturen (`IChargeTransparencyRecord`, `IChargingSession`, `IMeasurement`, `IMeasurementValue`, Verifikationsergebnisse), UTC-Zeitparsing, sichere Typprüfer, Hash-Helfer |

#### Schicht B — Container- & Convenience-Layer (nicht-metrologische Vorverarbeitung)
Diese Module extrahieren oder normalisieren Eingabedaten, **bevor** sie an Schicht A übergeben werden. Sie beeinflussen das kryptografische Prüfergebnis **nicht** positiv — manipulierte Container führen höchstens zu einem Parse-Fehler (Fail-Closed), niemals zu einer fälschlich gültigen Signatur. Gleichzeitig sind sie wegen ihrer Exponiertheit gegenüber nicht vertrauenswürdigen Eingaben ein zentraler Fokus der **EU-CRA-Prüfung**.

| Bereich | Quelldateien | Verantwortung & Sicherheitsgrenzen |
|---|---|---|
| **Format-Erkennung & Archiv-Entpackung** | `src/chargy.ts`, `src/XMLContainer.ts`, `src/OCPI.ts` | Erkennung von JSON/XML/OCMF/PCDF/ZIP/TAR/GZIP/BZIP2/PDF/A-3; harte DoS-Grenzen: `MAX_ARCHIVE_NESTING_DEPTH = 5`, `MAX_ARCHIVE_ENTRIES = 1000`, `MAX_DECOMPRESSED_BYTES = 50 MiB`; `resolveURLs = false` als sicherer Default |
| **PDF/A-3-Anhang-Extraktion** | `src/pdfjs/browser.ts`, `src/pdfjs/node.ts`, `src/pdfjs/runtime.ts` | Extraktion eingebetteter `.chargy`-, `.xml`-, `.json`- und `.csv`-Anhänge aus PDF/A-3-Rechnungen über `pdfjs-dist` (`#pdfjs-runtime`, saubere Trennung Browser vs. Node-Legacy) |
| **QR-Code-Extraktion** | `src/qrCodeReader.ts`, `src/qrcode/browser.ts`, `src/qrcode/node.ts`, `src/qrcode/runtime.ts`, `src/qrcode/types.ts` | Dekodierung von QR-Code-Bildern (PNG/JPEG/SVG) über `jsqr` (`#qrcode-runtime`, optional `@napi-rs/canvas` / `pngjs` / `jpeg-js` in Node) |
| **Schlüsseldateien, URLs & Lokalisierung** | `src/interfaces/IPublicKeyInfo.ts`, `src/interfaces/IURL.ts`, `i18n.json`, `src/index.ts`, `src/declarations.d.ts` | Erkennung separater Public-Key-Dateien, URL-Validierung (`is-url-superb`), mehrsprachige Meldungstexte |

#### Schicht C — Experimental / Erweiterungen
Diese Module implementieren neue Standards, Forschungs- und Pilotfunktionen (z. B. Post-Quantum-Kryptografie, Live-Transparenz, Preis-/Tarif-Bindung, QI-Digital), für die **noch keine abschließende PTB-Baumusterprüfbescheinigung** vorausgesetzt wird. Sie sind sauber gekapselt und beeinträchtigen keinen der bestehenden Eichrechts-Prüfpfade.

| Bereich | Quelldateien | Status & Abgrenzung |
|---|---|---|
| **Post-Quantum & EdDSA in OCMF / JSON** | `src/SignatureCrypto.ts` (`ML-DSA-44/65/87`, `Ed25519*`, `Ed448*`), `src/OCMF.ts` | Chargy-Erweiterung über OCMF-Basisstandard hinaus; nutzt `@noble/post-quantum` (FIPS 204) und `@noble/curves` |
| **Charge Transparency LiveLink & COSE-Schlüssel** | `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/LiveSessionContinuity.ts`, `src/interfaces/IChargeTransparencyLiveLink.ts` | Dokument-Signaturen auf LiveLink-JSON, COSE_Key (RFC 9052 via `@vanaheimr/cose` & `@vanaheimr/metrological-cbor`), CPO-Schlüsselrotation & Live-Sitzungskontinuität |
| **Tarif- & Preisbindung** | `src/SessionPriceContext.ts`, `src/OCMF_BET_TariffTextExtension.ts` | Auswertung der Bonner-Eichrechtstage-Tariftext-Erweiterung (BET) und Sitzungs-Preisbindung |
| **QI-Digital (DCC / DCoC / DCoA)** | `src/QIDigital_DCC.ts`, `src/QIDigital_DCoC.ts`, `src/QIDigital_DCoA.ts` | Prototypische Datenmodelle für Digitale Kalibrierscheine und Konformitätserklärungen |

---

## 3. EU-CRA-Konformitätsbewertung (Hypothetischer Prüfmaßstab für kritische Produkte)

Unter der Annahme, dass `ChargyCore.TS` als sicherheitskritische kryptografische Prüfbibliothek im Sinne von **Anhang IV EU CRA** bewertet wird, ordnet die folgende Matrix die wesentlichen Anforderungen aus **EU CRA Anhang I** den technischen Kontrollen und Nachweisen zu:

| EU-CRA-Anforderung | Technische Umsetzung in `ChargyCore.TS` | Nachweis / Verifikation |
|---|---|---|
| **Anhang I Teil I (1) — Security-by-Design, keine bekannten ausnutzbaren Schwachstellen** | Kein `elliptic` (CVE-belastet), kein `asn1.js`, kein `moment`; stattdessen auditierte `@noble/*`-Bibliotheken, eigener strikter Zero-Dependency ASN.1-DER-Parser (`src/ASN1.ts`), lockfile-gepinnte Abhängigkeiten | `npm audit --omit=dev --audit-level=high` in CI (`supply-chain-audit`); [`package-lock.json`](../package-lock.json) |
| **Anhang I Teil I (2)(a)/(b) — Auslieferung mit sicherer Standardkonfiguration** | `resolveURLs = false` per Default (keine impliziten Netzwerkzugriffe); keine stillen Fallbacks bei unbekannten Kurven/Algorithmen; strikte Fail-Closed-Ablehnung | [`src/chargy.ts`](../src/chargy.ts#L104-L120), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) |
| **Anhang I Teil I (2)(e)/(f) — Schutz der Integrität & Vertraulichkeit** | Verifikationspfade arbeiten rein lesend auf öffentlichen Schlüsseln; keine privaten Schlüssel im Verifikationsfluss; kanonische JSON-Serialisierung (RFC 8785); striktes EdDSA (`zip215: false`) | [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts) |
| **Anhang I Teil I (2)(g)/(i) — Verfügbarkeit & DoS-Härtung (Ressourcenlimits)** | Harte Grenzen bei Archiv-Entpackung: Schachtelungstiefe `<= 5`, Einträge `<= 1000`, entpackte Gesamtgröße `<= 50 MiB`; Abbruch bereits während Streaming-Dekompression | [`src/chargy.ts`](../src/chargy.ts#L73-L75), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) |
| **Anhang I Teil I (2)(j) — Minimierung der Angriffsfläche** | 100 % DOM-/HTML-freier Kern (kein XSS-Sink, kein `innerHTML`, kein `eval`, keine impliziten Netzwerk-Fetches); strikte TypeScript- & ESLint-Prüfung (`--max-warnings=0`) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`eslint.config.js`](../eslint.config.js) |
| **Anhang I Teil II (1) — SBOM in gebräuchlichem, maschinenlesbarem Format** | Deterministische Erzeugung von **CycloneDX 1.6** (`sbom.cdx.json`) **und** **SPDX 2.3** (`sbom.spdx.json`) inkl. PURLs, Lizenzen, Abhängigkeitsgraph und SHA-512-Hashes | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs), CI-Job `supply-chain-audit` |
| **Anhang I Teil II (2)/(5) — Koordinierte Schwachstellenbehandlung** | Vertrauliche Meldung über GitHub Private Vulnerability Reporting sowie PGP-verschlüsselte E-Mail (`0xC6CBE6A4`); klare Support-Versionstabelle und Hinweis auf PTB-Zertifizierungszyklen | [`SECURITY.md`](../SECURITY.md) |
| **Anhang I Teil II (8) / WELMEC 7.2 — Integritäts- & Reproduzierbarkeitsnachweis** | Deterministischer Zwei-Pass-Build mit Byte-für-Byte-Hash-Vergleich über alle 99 Ausgabedateien sowie `SHA256SUMS.txt` & `SHA512SUMS.txt` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

---

## 4. Traceability Matrix (Anforderung / Format → Code → Positive & Negative Tests)

### 4.1 Signierte Messwert- & Containerformate

| Format / Bereich | Schicht | Quelldatei(en) & zentrale Symbole | Positive Testfälle (gültige Nachweise) | Negative & Randfall-Testfälle (Manipulation / Ablehnung) |
|---|---|---|---|---|
| **OCMF (v0.1 – v1.4)** | A | [`src/OCMF.ts`](../src/OCMF.ts) (`OCMF`, `OCMFv1_x`, `TryToParseOCMFDocument`, `VerifySignature`, `BuildMeasurementDetails`) | [`tests/OCMF.tests.ts`](../tests/OCMF.tests.ts), [`tests/OCMFVersions.tests.ts`](../tests/OCMFVersions.tests.ts), [`tests/OCMFSessionIdentity.tests.ts`](../tests/OCMFSessionIdentity.tests.ts), [`tests/OCMFTariffText.tests.ts`](../tests/OCMFTariffText.tests.ts) | [`tests/OCMFDiagnostics.tests.ts`](../tests/OCMFDiagnostics.tests.ts), [`tests/OCMFErrorPropagation.tests.ts`](../tests/OCMFErrorPropagation.tests.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) (unbekannte/abgelehnte Kurven, fehlerhafte Payload/Signatur, Fehlerfortpflanzung) |
| **OCMF Moderne & PQC-Signaturen (Ed25519, Ed448, ML-DSA)** | C | [`src/OCMF.ts`](../src/OCMF.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) (`getSignatureSuite`) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (Ed25519, Ed448, ML-DSA-44/65/87, SHA-384/SHA-512) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (manipulierte Payload, falscher Schlüssel, ungültige Kodierung, abgelehnte Brainpool-/192-Bit-Kurven) |
| **ALFEN (inkl. SAFE XML & QR-PNG)** | A | [`src/Alfen.ts`](../src/Alfen.ts) (`Alfen`, `AlfenCrypt01`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (SAFE-XML, QR-Code PNG, gültige `secp192r1`-Signaturen) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (unplausible Messwerte `1 MWh`, manipulierte Signatur/Nutzdaten) |
| **BAUER BSMCrypt01** | A | [`src/BSMCrypt01.ts`](../src/BSMCrypt01.ts) (`BSMCrypt01`) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (54 Tests: `secp256r1`, Statusbits, Zählerstände) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (manipulierte Felder, ungültige Signatur, fehlende Pflichtfelder) |
| **chargeIT (Alt & Neu)** | A | [`src/chargeIT.ts`](../src/chargeIT.ts) (`ChargeIT`) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (EMH, BSM, Alfen in chargeIT-Hülle) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (ungültige Signatur, defekte/unvollständige Container) |
| **ChargePoint (`secp224k1` / `secp256r1`)** | A | [`src/chargePoint.ts`](../src/chargePoint.ts) (`ChargePoint`, `ChargePointCrypt01`), [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) (Off-Curve-Punkte, ungültige Signaturen, falsche Schlüssel) |
| **EDL40 / ISA-EDL40** | A | [`src/EDL40.ts`](../src/EDL40.ts) (`EDL40Crypt01`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (SML-Rohdaten, PDF/A-3, `secp192r1`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (Signaturfehler, beschädigte Nutzdaten) |
| **EMHCrypt01** | A | [`src/EMHCrypt01.ts`](../src/EMHCrypt01.ts) (`EMHCrypt01`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (320-Byte-Struktur, `secp192r1`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (fehlerhafte Signatur / Statusflags) |
| **Mennekes EDL40 XML** | A | [`src/Mennekes.ts`](../src/Mennekes.ts) (`Mennekes`, `MennekesCrypt01`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (XML & PDF/A-3, `secp192r1`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (ungültige Signatur, fehlerhafte XML-Struktur) |
| **PCDF (Porsche Charging Data Format)** | A | [`src/PCDF.ts`](../src/PCDF.ts) (`PCDF`, `PCDFCrypt01`) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (DC-Ladevorgang, Signaturprüfung) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (manipulierte Felder, ungültige Signatur/Header) |
| **SAFE XML & KEBA** | A | [`src/SAFE_XML.ts`](../src/SAFE_XML.ts) (`SAFEXML`), [`src/XMLContainer.ts`](../src/XMLContainer.ts) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts), [`tests/SAFE_withChargyExtensions.tests.ts`](../tests/SAFE_withChargyExtensions.tests.ts), [`tests/KEBA.tests.ts`](../tests/KEBA.tests.ts) (inkl. PDF/A-3) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts) (fehlerhafte XML-Namespaces, manipulierte Nutzdaten) |
| **PTB OCMF Container** | A | [`src/PTBContainer.ts`](../src/PTBContainer.ts) (`PTB`) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts) (fehlendes/ungültiges OCMF-Paar) |
| **OCPI CDR Container** | B | [`src/OCPI.ts`](../src/OCPI.ts) (`OCPI`) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) |
| **Zählerschlüssel-Bindung (POI → Core)** | A | [`src/MeterKeyVerification.ts`](../src/MeterKeyVerification.ts) (`verifyOCMFSessionWithMeterKey`, `verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) (Schlüsselkonflikt, fremder Zähler, manipulierte Messwerte, abgelaufene Zuordnung) |
| **OCMF BET Tariftext-Erweiterung** | C | [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts), [`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) (ungültige Tarifsyntax, Dezimalgenauigkeit) |
| **Charge Transparency LiveLink, Dokument-Signaturen & COSE-Schlüssel** | C | [`src/DocumentSignatures.ts`](../src/DocumentSignatures.ts), [`src/LiveLinkPublicKeys.ts`](../src/LiveLinkPublicKeys.ts), [`src/LiveSessionContinuity.ts`](../src/LiveSessionContinuity.ts) | [`tests/ChargeTransparencyLiveLink.tests.ts`](../tests/ChargeTransparencyLiveLink.tests.ts), [`tests/DocumentSignatures.tests.ts`](../tests/DocumentSignatures.tests.ts), [`tests/LiveLinkPublicKeys.tests.ts`](../tests/LiveLinkPublicKeys.tests.ts), [`tests/LiveSessionContinuity.tests.ts`](../tests/LiveSessionContinuity.tests.ts), [`tests/LiveCPOAuthority.tests.ts`](../tests/LiveCPOAuthority.tests.ts) | Dieselben Test-Suites prüfen explizit: unregistrierte COSE-Kurven, Schlüsselwechsel ohne Co-Signatur, manipulierte Dokument-Signaturen, unbekannte Key-IDs, fehlerhafte Kodierungen |

### 4.2 Querschnitts-, Sicherheits- & WELMEC-/CRA-Anforderungen

| Anforderung | Normbezug | Quelldatei(en) | Positive & Negative Testfälle |
|---|---|---|---|
| **Strikte ASN.1-DER-Dekodierung** | PTB-A 50.7, EU CRA Anh. I | [`src/ASN1.ts`](../src/ASN1.ts) (`decodeDERSubjectPublicKeyInfo`, `decodeDERECDSASignature`) | [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (gültige SPKI/ECDSA-DER; Ablehnung von Trailing-Bytes, nicht-minimalen Längen, Indefinite-Length, negativen/überflüssigen Null-Integern, nicht-minimalen OIDs) |
| **Kanonisches JSON & Signatur-Primitiven** | WELMEC 7.2, EU CRA Anh. I | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) | [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/CryptoUtils.test.ts`](../tests/CryptoUtils.test.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (RFC 8785 Sortierung/Zahlenformat, ECDSA/EdDSA/ML-DSA Sign+Verify, Ablehnung ungültiger Schlüssel/Signaturen) |
| **Archiv-Bombenschutz & Ressourcenlimits** | EU CRA Anh. I Teil I (2)(g)/(i) | [`src/chargy.ts`](../src/chargy.ts#L73-L75) (`MAX_ARCHIVE_NESTING_DEPTH`, `MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`) | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) (GZIP-Bombe > 50 MiB, ZIP > 1000 Einträge, Schachtelungstiefe > 5) |
| **DOM-/HTML-Freiheit des Kerns** | WELMEC 7.2 (Softwaretrennung), EU CRA Anh. I | [`src/ACrypt.ts`](../src/ACrypt.ts), [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) (kein `innerHTML`/`document.createElement`/`requestFullscreen` in `dist/node/index.js`), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) |
| **Zeitstempel & Zeitzonen-Korrektheit** | PTB-A 50.7 (Zeitangaben) | [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseUTC`, `parseTimestamp`, `formatDuration`) | [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts) (UTC, Offsets, Sommerzeit, ungültige Datumsstrings) |
| **Public-Key-Dateien, URLs & Datenstrukturen** | WELMEC 7.2 | [`src/interfaces/IPublicKeyInfo.ts`](../src/interfaces/IPublicKeyInfo.ts), [`src/interfaces/IURL.ts`](../src/interfaces/IURL.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/PublicKeyFiles.tests.ts`](../tests/PublicKeyFiles.tests.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts), [`tests/data-structures.test.ts`](../tests/data-structures.test.ts) |
| **Systematische Branch-Abdeckung im Kern** | PTB-A 50.7, EU CRA Anh. I | `src/ASN1.ts`, `src/SignatureCrypto.ts`, `src/ACrypt.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts`, `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/PTBContainer.ts`, `src/PCDF.ts`, `src/SAFE_XML.ts`, `src/Alfen.ts`, `src/EMHCrypt01.ts`, `src/Mennekes.ts`, `src/chargePoint.ts` | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) — 85–98,5 % Branch-Coverage in allen 11 zentralen Krypto-/ASN.1-/Trust-Modulen (396 Tests in 39 Node-Suites, plus 5 Bundle- und 2 Chromium-Browser-Tests) |

---

## 5. Kryptografie-Inventar, Schlüssellängen & bewusste Einschränkungen

### 5.1 Signaturverfahren & Kurven

| Verfahren / Kurve | Standard / OID | Schlüssellänge (Public) | Signaturlänge | Hash | Implementierung | Einstufung & Verwendungszweck |
|---|---|---|---|---|---|---|
| **ECDSA `secp192r1` (P-192)** | SEC 2 / FIPS 186-4 (`1.2.840.10045.3.1.1`) | 192 Bit (25 B komp. / 49 B unkomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts#L23-L33)) | **Eichrecht-Bestand (Legacy)** — Alfen, EDL40, EMHCrypt01, Mennekes, GDFCrypt01, PCDF; **in OCMF gesperrt** |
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

### 5.2 Hash-Funktionen & Kanonisierung

| Primitiv | Ausgabelänge | Implementierung | Einsatz |
|---|---|---|---|
| **SHA-256** | 256 Bit (32 B) | Web Crypto / `@noble/hashes/sha2.js` | Standard-Hash für Messwert-Payloads (OCMF, EMH, BSM, EDL40, Mennekes, Alfen, PCDF, ChargePoint), Key-ID-Ableitung, Prüfsummen |
| **SHA-384** | 384 Bit (48 B) | Web Crypto / `@noble/hashes/sha2.js` | P-384-Erweiterung (OCMF, ChargePoint, Alfen, Dokument-Signaturen) |
| **SHA-512** | 512 Bit (64 B) | Web Crypto / `@noble/hashes/sha2.js` | P-521-Erweiterung, Dokument-Signaturen, PTB-/Release-Integritätshashes |
| **RFC 8785 Canonical JSON** | variabel | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts) (`canonicalJSONBytes`) | Deterministische Byte-Darstellung für JSON-Dokument-Signaturen |

### 5.3 Bewusste Einschränkungen, Legacy-Risiken & Fail-Closed-Entscheidungen

1. **Legacy-Schlüssellängen unter 128 Bit Sicherheitsniveau (`secp192r1`, `secp224k1`):**
   - `secp192r1` (~96 Bit Sicherheitsniveau) und `secp224k1` (~112 Bit) entsprechen nicht mehr heutigen BSI-TR-02102-1-Empfehlungen für Neugeräte, sind aber für die **gesetzlich vorgeschriebene Verifikation von Bestands-Ladeeinrichtungen** mit gültiger PTB-Baumusterprüfbescheinigung zwingend erforderlich.
   - In **OCMF** werden `ECDSA-secp192k1-SHA256` und `ECDSA-secp192r1-SHA256` bewusst **abgelehnt** (`VerificationResult.UnknownSignatureFormat`, siehe [`src/OCMF.ts`](../src/OCMF.ts#L2135-L2140)).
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
7. **Keine implizite PKI-/Vertrauensentscheidung im Core:**
   - `ChargyCore.TS` verifiziert ausschließlich die mathematische Konsistenz zwischen Nutzdaten, Signatur und öffentlichem Schlüssel. Ob ein öffentlicher Schlüssel tatsächlich zu einer bestimmten Ladestation oder einem vertrauenswürdigen Betreiber gehört, prüfen der Endnutzer (Abgleich mit Zähler-Aufdruck) oder explizite Vertrauensanker in `ChargyGUI.TS` / `@open-charging-cloud/wwcp-poi`.
8. **Signierfunktionen ausschließlich für Tests / Werkzeuge:**
   - `SignatureSuite.sign` / `generateSignatureKeyPair` (`src/SignatureCrypto.ts`) und `signJSONMessage` (`src/interfaces/CryptoUtils.ts`) werden im gesamten Messwert-Verifikationspfad **nicht aufgerufen**; sie dienen deterministischen Testvektoren und nachgelagerten Signierwerkzeugen.

---

## 6. SBOM, Checksummen & Reproducible-Build-Prüfung

Für eine lückenlose Nachvollziehbarkeit sowohl im PTB-Einfrierprozess (Software-Identifikation über SHA-512) als auch für EU CRA Anhang I Teil II (maschinenlesbare SBOM & Lieferkettenintegrität) stehen reproduzierbare, Zero-Dependency-Skripte direkt im Repository bereit und laufen automatisch in GitHub Actions.

### 6.1 Lokale & CI-Befehle

| Befehl | Skript | Zweck |
|---|---|---|
| `npm run verify` | `typecheck && lint && test && build` | Vollständige statische Analyse (`tsc`, `eslint --max-warnings=0`), Node-Tests (39 Suites, 396 Tests), Bundle-Tests (5), Browser-Tests (Chromium, 2) und Build |
| `npm run verify:reproducible` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) | Führt **zwei saubere Clean-Builds** nacheinander aus, vergleicht **jede einzelne Ausgabedatei Byte-für-Byte** (SHA-512) und schreibt `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt` sowie `artifacts/build-manifest.json` |
| `npm run checksums` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) (`--checksums-only`) | Erzeugt die Prüfsummendateien über den aktuellen Build-Stand ohne zweiten Build-Durchlauf |
| `npm run sbom` | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs) | Erzeugt deterministische SBOMs in **CycloneDX 1.6** (`artifacts/sbom.cdx.json`) und **SPDX 2.3** (`artifacts/sbom.spdx.json`) direkt aus `package.json` und `package-lock.json` (unterstützt `SOURCE_DATE_EPOCH`) |

### 6.2 CI-Verankerung ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Neben der Multi-OS/Multi-Node-Testmatrix (`ubuntu-latest` Node 22.18 & 26, `windows-latest` Node 24) führt der Job **`supply-chain-audit`** bei jedem Push und Pull Request aus:

1. `npm ci` (strikte Lockfile-Installation)
2. `npm run verify:reproducible` (Zwei-Pass-Build-Determinismus über alle Build-Artefakte in `dist/` + veröffentlichte JSON-Dateien)
3. Unabhängige Gegenprüfung via GNU coreutils: `sha256sum -c artifacts/SHA256SUMS.txt && sha512sum -c artifacts/SHA512SUMS.txt`
4. Deterministische SBOM-Generierung mit `SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom` und anschließender Byte-Vergleich (`cmp -s`) über eine zweite Generierung
5. `npm audit --omit=dev --audit-level=high` zur Prüfung der Produktions-Abhängigkeiten auf bekannte Schwachstellen
6. Upload aller Audit-Artefakte (`sbom.cdx.json`, `sbom.spdx.json`, `SHA256SUMS.txt`, `SHA512SUMS.txt`, `build-manifest.json`) als Workflow-Artifact `audit-supply-chain-artifacts`

### 6.3 Schritt-für-Schritt-Prüfablauf für Auditoren (PTB / Benannte Stelle)

Ein externer Prüfer kann einen Release-Stand auf einer sauberen Maschine (auch vollständig offline nach einmaligem `npm ci`) wie folgt unabhängig nachprüfen:

```bash
# 1. Exakten Git-Commit auschecken und Integrität prüfen
git checkout <release-tag-or-commit>
git status

# 2. Gepinnte Abhängigkeiten exakt gemäß package-lock.json installieren
npm ci

# 3. Vollständige Verifikation (Typprüfung, ESLint --max-warnings=0, Node-/Bundle-/Browser-Tests)
npm run verify

# 4. Zwei-Pass-Reproduzierbarkeit prüfen und SHA-256/SHA-512-Prüfsummen erzeugen
npm run verify:reproducible

# 5. Prüfsummen mit Systemwerkzeugen gegenprüfen
sha256sum -c artifacts/SHA256SUMS.txt
sha512sum -c artifacts/SHA512SUMS.txt

# 6. Deterministische SBOMs (CycloneDX 1.6 & SPDX 2.3) erzeugen
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom
```

Die resultierenden SHA-512-Werte von `dist/node/index.js` und `dist/browser/index.js` (sowie der gesamten `artifacts/SHA512SUMS.txt`) können direkt gegen die im Release-Protokoll bzw. in der Baumusterprüfbescheinigung dokumentierten Hashes abgeglichen werden.

---

## 7. Schwachstellenbehandlung & Freeze-Prozess

- **Meldeweg:** Ausschließlich vertraulich über GitHub Private Vulnerability Reporting oder PGP-verschlüsselt an `info@graphdefined.com` (Key ID `0xC6CBE6A4`, Details siehe [`SECURITY.md`](../SECURITY.md)).
- **Eingefrorene Prüfständer (PTB-Freeze):** Da die kryptografischen Prüfsummen einer zugelassenen Transparenzsoftware Bestandteil der eichrechtlichen Dokumentation sind, erfolgen **keine stillen automatischen Updates**. Sicherheitskorrekturen führen stets zu einer neuen, eindeutig versionierten Freigabe mit aktualisierter SBOM und neuer `SHA512SUMS.txt`, sodass Änderungen zwischen Baumuster-Versionen über `git diff`, SBOM-Diff und Traceability Matrix vollständig nachvollziehbar bleiben.
