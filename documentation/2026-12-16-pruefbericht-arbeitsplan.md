# Arbeitsplan für signierte Prüfberichte in den Chargy-Apps und das Whitepaper dazu

Stand 16. Dezember 2026. Grundlage sind ChargyCore.TS 0.23.0, chargy-gui 0.8.1 und ChargyWebApp 1.6.0.

**Ziel:** Statt eines grünen Hakens gibt eine Chargy-App einen vollständig nachvollziehbaren Prüfbericht aus. Er kapselt die geprüften Originaldaten, die Prüfregeln, das Ergebnis, die Identität der prüfenden Software mit ihren Hashes, einen unabhängig signierten Zeitstempel und die Signatur der App. Ein Mitarbeiter einer Eichbehörde kann den Bericht zusätzlich selbst signieren. Der Use Case wird zuerst als englisches Whitepaper beschrieben.

## 0. Befund: was es schon gibt und was fehlt

Vorhanden in ChargyCore.TS:

- **Verification Report v1 bis v4** (`src/VerificationReport*.ts`, [VerificationReport.md](VerificationReport.md)): JSON, mCBOR und COSE_Sign1. Nur ein frisches Ergebnis desselben Laufs ist signierbar.
- **Verification Evidence Package** (`.vep`, [VerificationEvidencePackage.md](VerificationEvidencePackage.md)): ZIP mit Originaldateien, Prüfregeln, Bericht, Entscheidungsprotokoll, optionalem Build-Manifest und SBOM, signiertem Manifest. Ein Prüfer kann es offline nachrechnen (`reproduceEvidencePackage`).
- **Langzeitarchiv** (`.vepl`, [LongTermVerification.md](LongTermVerification.md)): unabhängige COSE-Zeitstempel, gepinnte RFC-3161-Token, Zeitquoren und Erneuerung. Das ursprüngliche VEP bleibt bytegleich.
- **Software-Audit-Paket** ([SoftwareAudit.md](SoftwareAudit.md)): signiertes Dossier für einen Build von ChargyCore.TS.

Vorhanden in ChargyGUI.TS: `VerificationReview` (`src/verificationEvidence.ts`) erzeugt, öffnet, exportiert und rechnet VEPs nach. `src/longTermReview.ts` zeigt Langzeitbewertungen an.

Es fehlt:

1. **Die Apps nutzen nichts davon.** ChargyWebApp, ChargyDesktopApp und ChargyMobileApp haben keinen Aufruf von `VerificationReview`.
2. **Identität der App.** Der Bericht nennt nur `software: { name, version }` von chargy-core. Version und Hashes der App, des GUI-Pakets und des ausgelieferten Bundles stehen nirgends.
3. **Signaturschlüssel der App.** Core signiert mit einem übergebenen COSE-Schlüssel. Woher eine App im Browser diesen Schlüssel nimmt und was seine Signatur aussagt, ist nicht festgelegt.
4. **Zeitstempel aus der App heraus.** Core macht bewusst keinen Netzwerkzugriff. Der Weg App → Zeitstempeldienst → Archiv fehlt.
5. **Signatur des Behördenmitarbeiters.** Es gibt kein Format für eine zusätzliche Signatur einer Person über ein fertiges Paket.
6. **Lesbare Fassung.** Es gibt kein druckbares, archivierbares Dokument für die Akte.
7. **Whitepaper.** Der Use Case ist nirgends zusammenhängend beschrieben.

## 1. Offene Entscheidungen

Diese fünf Punkte bestimmen Pakete 3 bis 7. Das Whitepaper (Paket 2) kann sie als Varianten gegenüberstellen, bevor sie entschieden sind.

- [ ] **E1 Schlüssel der WebApp.** Eine Seite im Browser kann keinen Schlüssel besitzen, der den Betreiber der Seite ausweist. Varianten:
  - (a) Installationsschlüssel: nicht exportierbarer WebCrypto-Schlüssel in IndexedDB. Er belegt nur „dieselbe Installation“. *Empfehlung*, klar so benannt.
  - (b) Signaturdienst auf dem Server: er müsste das Paket selbst nachrechnen, sonst signiert er ungeprüfte Behauptungen.
  - (c) keine App-Signatur im Browser, nur Zeitstempel und Personensignatur.
- [ ] **E2 Zeitstempeldienst.** RFC 3161 gegen Urdr (`TimeStampService`) oder einen eIDAS-QTSP, oder die COSE-Zeitautorität aus Core. Es geht nur ein Hash hinaus. Der Aufruf braucht eine ausdrückliche Zustimmung, weil Chargy sonst offline prüft.
- [ ] **E3 Personensignatur.** Format: eigenes COSE-Dokument über den SHA-512 des unveränderten Pakets, analog zur Hülle des Langzeitarchivs. Schlüssel: Smartcard oder PKCS#11 im Desktop, Keystore oder Secure Enclave mobil, wahlweise qualifizierte Signatur (PAdES) über das PDF.
- [ ] **E4 Lesbare Fassung.** PDF/A-3 mit eingebettetem `.vep` (`D:\Coding\PDF-A3` als Grundlage) oder eine Druckansicht aus HTML. *Empfehlung:* PDF/A-3, weil Akte und maschinenlesbarer Beleg eine Datei bleiben.
- [ ] **E5 Titel und Ort des Whitepapers.** Vorschlag: Ordner `ChargyVerificationReports/` im Whitepapers-Repo, Titel „Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy“, im Index unter „2.2 EVQI End-to-End Security“ mit dem Zusatz (EU MID).

## 2. Whitepaper (englisch, Concept paper)

Ort: `D:\Coding\OpenChargingTechnology\Whitepapers`. Kopf wie bei „Chargy in the Vehicle“: Status, Version, Point of contact, Prototype.

- [ ] Gliederung abstimmen:
  1. Summary
  2. The problem: a green tick is not a record (was eine Behörde heute in die Akte legen kann)
  3. Roles: driver, operator, verifier, calibration officer, court expert, archive
  4. What the report states and what it does not (Signatur ≠ Schlüsselberechtigung ≠ Abrechnungsrichtigkeit)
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
- [x] Fassung 0.1 schreiben (16. Dezember 2026, `ChargyVerificationReports/README.md`, Whitepapers `66c7407`). Gebautes und Geplantes strikt trennen, wie in den anderen Papieren.
- [x] Rechtliche Aussagen (Beweiswert, eIDAS-Stufen, Aufbewahrung) als Fragen an Eichbehörden und PTB kennzeichnen, nicht als Feststellungen (Abschnitt 12).
- [x] Eintrag im `README.md` des Repos (unter 2.2, Whitepapers `66c7407`).
- **Achtung:** Der Link auf `TSP-over-OCPP.md` zeigt auf ein noch nicht committetes Papier. Die Aussagen zu Gesetzen und Normen in den Abschnitten 11 und 12 sind noch nicht gegen die Texte geprüft.
- **Abnahme:** Ein Leser ohne Chargy-Kenntnis kann nach Abschnitt 10 den Ablauf nacherzählen und nach Abschnitt 4 sagen, was der Bericht nicht belegt. Jede Aussage „ist gebaut“ verweist auf Code oder Test.

## 3. Core: Identität der prüfenden Anwendung

- [x] Format für die Anwendungsidentität festlegen: Name, Version, Commit, Hashes der ausgelieferten Dateien (SHA-256 und SHA-512), Versionen von chargy-core, chargy-gui und wwcp-poi, Laufzeitumgebung.
- [x] Ablageort entscheiden: neues Artefakt `software/application.json` im VEP (Manifest v2) oder neues Feld im Bericht (v5). *Entschieden:* Artefakt im VEP mit Manifest v2. Die Berichte v1 bis v4 und Pakete ohne Anwendungsidentität bleiben bytegleich.
- [x] Der Decoder prüft Format und Hash. Er behauptet nicht, dass die Angaben stimmen.
- **Abnahme:** VEP mit Anwendungsidentität erzeugen, öffnen, nachrechnen. Negativtests für veränderten Hash, fehlendes Pflichtfeld und unbekannte Manifestversion. Alte VEPs v1 bleiben lesbar.

Umgesetzt am 16. Dezember 2026 in `src/ApplicationIdentity.ts` und `src/VerificationEvidencePackage.ts`, Anforderung `CHARGY-VEP-002`, Tests in `tests/ApplicationIdentity.tests.ts`, Schemas `verification-evidence-package-v2.schema.json` und `application-identity-v1.schema.json`, Dokumentation in [VerificationEvidencePackage.md](VerificationEvidencePackage.md#application-identity-in-manifest-v2). Chargy Core trägt sich selbst mit der Version ein, die den Bericht erzeugt hat, und lehnt eine abweichende Angabe ab. Decoder bis 0.23.0 lehnen v2-Pakete ab.

## 4. Core: zusätzliche Signaturen über ein fertiges Paket

- [x] „Endorsement“ als eigenes COSE_Sign1-Dokument: Digest des unveränderten Pakets, Rolle (application, officer), Aussage („selbst nachgerechnet mit Software X“ oder „zur Kenntnis genommen“), optional Name der Behörde und Aktenzeichen.
- [x] Mehrere Endorsements nebeneinander zulassen. Hülle so wählen, dass sie mit dem Langzeitarchiv kombinierbar ist und ein Zeitstempel die Endorsements mit abdeckt. *Entschieden:* Einträge `endorsements/NNNN.cose` in der Zeitstempelkette des `.vepl`, gemeinsam nummeriert mit den Zeitstempeln.
- [x] Prüfung: lokal ausgewählter Schlüssel je Rolle, getrennte Ergebnisse je Signatur. Ein Endorsement macht ein Paket nie gültiger.
- **Abnahme:** Paket mit App- und Personensignatur. Negativtests für falsches Paket, vertauschte Rolle, unbekannten Schlüssel und nachträglich verändertes VEP.

Umgesetzt am 16. Dezember 2026 in `src/EvidenceEndorsementFormat.ts`, `src/EvidenceEndorsements.ts` und `src/EvidenceTimestamps.ts`, Anforderung `CHARGY-ENDORSE-001`, Tests in `tests/EvidenceEndorsements.tests.ts`, Schema `evidence-endorsement-v1.schema.json`, Dokumentation in [EvidenceEndorsements.md](EvidenceEndorsements.md). Die Aussage heißt `replayed` („selbst nachgerechnet“) oder `acknowledged` („zur Kenntnis genommen, nicht nachgerechnet“). `replayed` setzt das Ergebnisobjekt eines lokalen `reproduceEvidencePackage` für genau dieses Paket voraus und hält auch ein negatives Ergebnis fest. Jeder spätere Zeitstempel deckt ein Endorsement mit ab, deshalb kann die Behörde nach dem ersten Zeitstempel signieren. Ein Endorsement-Schlüssel darf nicht zugleich Zeitautorität sein. Ketten ohne Endorsements bleiben unverändert, Decoder bis 0.23.0 lehnen Ketten mit Endorsements ab. Damit ist auch die Grundlage für Paket 7 gelegt: Die Personensignatur setzt eine Nachrechnung voraus oder sagt ausdrücklich, dass keine stattfand.

## 5. GUI: Bericht erzeugen, ansehen, exportieren

- [ ] Vorhandenes `VerificationReview` um Anwendungsidentität, Endorsements und Zeitstempelanforderung erweitern.
- [ ] Ansicht „Prüfbericht“: Eingaben mit Hashes, Entscheidungen je Messwert, Softwareidentität, Zeiten, Signaturen mit ihrer jeweiligen Aussage, Grenzen des Berichts.
- [ ] Export: `.vep`, `.vepl`, Bericht als JSON und lesbare Fassung nach E4.
- [ ] Texte in Deutsch und Englisch.
- **Abnahme:** Tests gegen die Fixtures aus Core. Ein in der GUI erzeugtes Paket wird mit einer getrennt installierten Core-Version nachgerechnet.

## 6. WebApp: Use Case anbinden

- [ ] Build schreibt die Hashes des Bundles und das Build-Manifest in die Auslieferung (SBOM gibt es schon).
- [ ] Knopf „Prüfbericht erstellen“ nach einer Prüfung. Installationsschlüssel nach E1 mit sichtbarem Fingerprint.
- [ ] Zeitstempel nach E2 mit Zustimmung. Ohne Zustimmung entsteht ein Bericht ohne unabhängige Zeit, klar so beschriftet.
- [ ] Vorhandenen Bericht per Drag & Drop öffnen und nachrechnen.
- [ ] Neue Screenshot-Suite `docs:screenshots:verification-report` nach den Regeln in `AGENTS.md`: echte App, öffentliche Testschlüssel, feste Uhr, keine injizierten Ergebnisse.
- **Abnahme:** Durchgängiger Playwright-Lauf: Datei laden, Bericht erzeugen, exportieren, in frischem Profil öffnen und nachrechnen. Der Fall „Prüfung ungültig“ erzeugt ebenfalls einen Bericht.

## 7. Desktop und Mobile: Signatur des Behördenmitarbeiters

- [ ] Desktop: Schlüsselzugriff nach E3 im Hauptprozess, nie im Renderer. Anzeige dessen, was signiert wird, vor der Signatur.
- [ ] Mobile: Schlüssel im Keystore oder in der Secure Enclave, Freigabe per Biometrie.
- [ ] Die Personensignatur setzt ein erfolgreiches lokales Nachrechnen voraus oder nennt ausdrücklich, dass keines stattfand.
- **Abnahme:** Ein mit der WebApp erzeugtes Paket wird im Desktop geöffnet, nachgerechnet, signiert und in der WebApp mit beiden Signaturen angezeigt.

## 8. Abschluss

- [ ] Dokumentation in Core (`VerificationEvidencePackage.md`, neue Seite zum Use Case), GUI und WebApp nachziehen.
- [ ] Whitepaper auf den gebauten Stand bringen, Status und Version anheben.
- [ ] Releases in der Reihenfolge Core → GUI → WebApp → Desktop → Mobile.
- [ ] Rückmeldung einer Eichbehörde zum Ablauf und zur lesbaren Fassung einholen.

## Reihenfolge

Paket 2 (Whitepaper 0.1) zuerst, parallel E1 bis E5 klären. Danach 3 und 4 in Core, dann 5, dann 6. Paket 7 hängt an E3 und kann nach 4 beginnen.
