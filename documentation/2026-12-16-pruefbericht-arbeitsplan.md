# Arbeitsplan für signierte Prüfberichte in den Chargy-Apps und das Whitepaper dazu

Stand 17. Dezember 2026. Begonnen am 16. Dezember auf Grundlage von ChargyCore.TS 0.23.0, chargy-gui 0.8.1 und ChargyWebApp 1.6.0. ChargyCore.TS 0.24.0 mit Anwendungsidentität und Endorsements ist getaggt (`v0.24.0`, `cfe382c`), aber noch nicht auf npm veröffentlicht.

**Ziel:** Statt eines grünen Hakens gibt eine Chargy-App einen vollständig nachvollziehbaren Prüfbericht aus. Er kapselt die geprüften Originaldaten, die Prüfregeln, das Ergebnis, die Identität der prüfenden Software mit ihren Hashes, die Signatur eines Prüfdienstes, der das Paket mit einer unabhängigen Implementierung nachgerechnet hat, und einen unabhängig signierten Zeitstempel. Ein Mitarbeiter einer Eichbehörde kann den Bericht zusätzlich selbst signieren. Der Use Case wird zuerst als englisches Whitepaper beschrieben.

## 0. Befund: was es schon gibt und was fehlt

Vorhanden in ChargyCore.TS:

- **Verification Report v1 bis v4** (`src/VerificationReport*.ts`, [VerificationReport.md](VerificationReport.md)): JSON, mCBOR und COSE_Sign1. Nur ein frisches Ergebnis desselben Laufs ist signierbar.
- **Verification Evidence Package** (`.vep`, [VerificationEvidencePackage.md](VerificationEvidencePackage.md)): ZIP mit Originaldateien, Prüfregeln, Bericht, Entscheidungsprotokoll, optionalem Build-Manifest und SBOM, signiertem Manifest. Ein Prüfer kann es offline nachrechnen (`reproduceEvidencePackage`).
- **Langzeitarchiv** (`.vepl`, [LongTermVerification.md](LongTermVerification.md)): unabhängige COSE-Zeitstempel, gepinnte RFC-3161-Token, Zeitquoren und Erneuerung. Das ursprüngliche VEP bleibt bytegleich.
- **Software-Audit-Paket** ([SoftwareAudit.md](SoftwareAudit.md)): Dossier für einen Build von ChargyCore.TS. Die Signatur im Release-Workflow ist seit 0.24.0 optional.

Vorhanden in ChargyGUI.TS: `VerificationReview` (`src/verificationEvidence.ts`) erzeugt, öffnet, exportiert und rechnet VEPs nach. `src/longTermReview.ts` zeigt Langzeitbewertungen an.

Vorhanden in ChargyCore.NET: Prüfung von Ladedatensätzen, abgeglichen mit ChargyCore.TS bis 0.22.2 und über ChargyConformanceTests verglichen. Berichte, Nachweispakete und Endorsements fehlen dort.

Es fehlte am 16. Dezember:

1. **Die Apps nutzen nichts davon.** ChargyWebApp, ChargyDesktopApp und ChargyMobileApp haben keinen Aufruf von `VerificationReview`.
2. **Identität der App.** Der Bericht nennt nur `software: { name, version }` von chargy-core. Version und Hashes der App, des GUI-Pakets und des ausgelieferten Bundles stehen nirgends.
3. **Signaturschlüssel der App.** Core signiert mit einem übergebenen COSE-Schlüssel. Woher eine App im Browser diesen Schlüssel nimmt und was seine Signatur aussagt, ist nicht festgelegt.
4. **Zeitstempel aus der App heraus.** Core macht bewusst keinen Netzwerkzugriff. Der Weg App → Zeitstempeldienst → Archiv fehlt.
5. **Signatur des Behördenmitarbeiters.** Es gibt kein Format für eine zusätzliche Signatur einer Person über ein fertiges Paket.
6. **Lesbare Fassung.** Es gibt kein druckbares, archivierbares Dokument für die Akte.
7. **Whitepaper.** Der Use Case ist nirgends zusammenhängend beschrieben.

Stand 17. Dezember: Punkte 2 und 5 sind in Core gelöst (Pakete 3 und 4), Punkt 3 ist mit E1 entschieden und im Format vorbereitet, Punkt 7 hat eine Fassung 0.1.

## 1. Entscheidungen

Diese Punkte bestimmen die Pakete 3 bis 9. Das Whitepaper (Paket 2) stellt offene Punkte als Varianten gegenüber.

- [x] **E1 Schlüssel der WebApp.** Eine Seite im Browser kann keinen Schlüssel besitzen, der den Betreiber der Seite ausweist. *Entschieden am 17. Dezember:* Die WebApp signiert nicht selbst. Ein Prüfdienst rechnet das Paket nach und signiert (frühere Variante b). Ablauf:
  1. Das Eichamt prüft einen Datensatz in der WebApp.
  2. Es fordert per Knopf einen Prüfbericht an.
  3. Die WebApp erzeugt das Paket lokal, unsigniert und mit ihrer Anwendungsidentität, und sendet es nach Einwilligung (E6) an den Prüfdienst.
  4. Der Prüfdienst rechnet mit einer eigenen Implementierung nach, z. B. ChargyCore.NET, und ergänzt seine Identität und sein Ergebnis.
  5. Stimmen die Befunde überein (`findingsMatch` und `policyMatches`), signiert er ein Endorsement mit der Rolle `service`. Bei Abweichung signiert er nicht und gibt die Unterschiede zurück.

  Betreiber des Prüfdienstes ist GraphDefined als Open-Source-Dienstleister. Die Signatur ist damit die Aussage eines Dritten, nicht der Behörde. Der öffentliche Schlüssel des Dienstes muss über einen getrennten Kanal bekannt sein. Die frühere Variante (a), ein Installationsschlüssel im Browser, belegt nur „dieselbe Installation“ und entfällt für die WebApp. Rolle `application` bleibt für Desktop und Mobile möglich.
- [ ] **E2 Zeitstempeldienst.** *Teilweise entschieden am 17. Dezember:* Zeitinstanz ist die PTB. Offen: Protokoll (RFC 3161 oder COSE-Zeitautorität aus Core), ob der Prüfdienst den Zeitstempel nach dem Signieren holt oder die WebApp, und wie Langzeiterneuerung organisiert wird. Die PTB muss einen eigenen Schlüssel verwenden. Core lehnt eine Zeitinstanz ab, deren Schlüssel ein Endorsement in der Kette signiert hat, seit 0.24.0 auch eine RFC-3161-TSA. Holt der Prüfdienst den Zeitstempel, deckt die Einwilligung nach E6 auch diesen Schritt ab; holt ihn die WebApp, geht nur ein Hash hinaus und die Zustimmung bleibt eigens nötig.
- [ ] **E3 Personensignatur.** Format: Endorsement mit der Rolle `officer` (Paket 4). Offen ist der Schlüssel: Smartcard oder PKCS#11 im Desktop, Keystore oder Secure Enclave mobil, wahlweise qualifizierte Signatur (PAdES) über das PDF.
- [ ] **E4 Lesbare Fassung.** PDF/A-3 mit eingebettetem `.vep` (`D:\Coding\PDF-A3` als Grundlage) oder eine Druckansicht aus HTML. *Empfehlung:* PDF/A-3, weil Akte und maschinenlesbarer Beleg eine Datei bleiben.
- [ ] **E5 Titel und Ort des Whitepapers.** Vorschlag: Ordner `ChargyVerificationReports/` im Whitepapers-Repo, Titel „Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy“, im Index unter „2.2 EVQI End-to-End Security“ mit dem Zusatz (EU MID).
- [ ] **E6 Einwilligung und Datenhaltung beim Prüfdienst.** Anders als beim Zeitstempel verlässt das ganze Paket mit den Originaldatensätzen den Rechner der Behörde. Festzulegen: Text der Einwilligung mit Betreiber und Zweck, Löschung nach dem Signieren oder eine bestimmte Frist, keine personenbezogenen Daten in Logs, Rechtsgrundlage und Auftragsverarbeitung gegenüber der Behörde, Standort der Server. Ohne Einwilligung entsteht ein Bericht ohne Dienstsignatur, klar so beschriftet.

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
- [ ] Fassung 0.2: Prüfdienst nach E1 in den Abschnitten 3, 8 und 10, Rolle `service` und unabhängige Implementierung in Abschnitt 9, PTB als Zeitinstanz in Abschnitt 7, Upload und Einwilligung nach E6 in Abschnitt 12, Betreiber als Dritter und nur schlüsselbezogene Unabhängigkeitsprüfung in Abschnitt 13.
- **Achtung:** Der Link auf `TSP-over-OCPP.md` zeigt auf ein noch nicht committetes Papier. Die Aussagen zu Gesetzen und Normen in den Abschnitten 11 und 12 sind noch nicht gegen die Texte geprüft.
- **Abnahme:** Ein Leser ohne Chargy-Kenntnis kann nach Abschnitt 10 den Ablauf nacherzählen und nach Abschnitt 4 sagen, was der Bericht nicht belegt. Jede Aussage „ist gebaut“ verweist auf Code oder Test.

## 3. Core: Identität der prüfenden Anwendung

- [x] Format für die Anwendungsidentität festlegen: Name, Version, Commit, Hashes der ausgelieferten Dateien (SHA-256 und SHA-512), Versionen von chargy-core, chargy-gui und wwcp-poi, Laufzeitumgebung.
- [x] Ablageort entscheiden: neues Artefakt `software/application.json` im VEP (Manifest v2) oder neues Feld im Bericht (v5). *Entschieden:* Artefakt im VEP mit Manifest v2. Die Berichte v1 bis v4 und Pakete ohne Anwendungsidentität bleiben bytegleich.
- [x] Der Decoder prüft Format und Hash. Er behauptet nicht, dass die Angaben stimmen.
- **Abnahme:** VEP mit Anwendungsidentität erzeugen, öffnen, nachrechnen. Negativtests für veränderten Hash, fehlendes Pflichtfeld und unbekannte Manifestversion. Alte VEPs v1 bleiben lesbar.

Umgesetzt am 16. Dezember 2026 in `src/ApplicationIdentity.ts` und `src/VerificationEvidencePackage.ts`, Anforderung `CHARGY-VEP-002`, Tests in `tests/ApplicationIdentity.tests.ts`, Schemas `verification-evidence-package-v2.schema.json` und `application-identity-v1.schema.json`, Dokumentation in [VerificationEvidencePackage.md](VerificationEvidencePackage.md#application-identity-in-manifest-v2). Chargy Core trägt sich selbst mit der Version ein, die den Bericht erzeugt hat, und lehnt eine abweichende Angabe ab. Decoder bis 0.23.0 lehnen v2-Pakete ab. Enthalten in 0.24.0.

## 4. Core: zusätzliche Signaturen über ein fertiges Paket

- [x] „Endorsement“ als eigenes COSE_Sign1-Dokument: Digest des unveränderten Pakets, Rolle (application, service, officer), Aussage („selbst nachgerechnet mit Software X“ oder „zur Kenntnis genommen“), optional Name der Behörde und Aktenzeichen.
- [x] Mehrere Endorsements nebeneinander zulassen. Hülle so wählen, dass sie mit dem Langzeitarchiv kombinierbar ist und ein Zeitstempel die Endorsements mit abdeckt. *Entschieden:* Einträge `endorsements/NNNN.cose` in der Zeitstempelkette des `.vepl`, gemeinsam nummeriert mit den Zeitstempeln.
- [x] Prüfung: lokal ausgewählter Schlüssel je Rolle, getrennte Ergebnisse je Signatur. Ein Endorsement macht ein Paket nie gültiger.
- [x] Prüfdienst nach E1: Rolle `service`, Nachrechnung durch eine andere Implementierung, Befundvergleich ohne Softwareangabe.
- **Abnahme:** Paket mit App- und Personensignatur. Negativtests für falsches Paket, vertauschte Rolle, unbekannten Schlüssel und nachträglich verändertes VEP.

Umgesetzt am 16. Dezember 2026 in `src/EvidenceEndorsementFormat.ts`, `src/EvidenceEndorsements.ts` und `src/EvidenceTimestamps.ts`, Anforderung `CHARGY-ENDORSE-001`, Tests in `tests/EvidenceEndorsements.tests.ts`, Schema `evidence-endorsement-v1.schema.json`, Dokumentation in [EvidenceEndorsements.md](EvidenceEndorsements.md). Die Aussage heißt `replayed` („selbst nachgerechnet“) oder `acknowledged` („zur Kenntnis genommen, nicht nachgerechnet“). `replayed` setzt das Ergebnisobjekt eines lokalen `reproduceEvidencePackage` für genau dieses Paket voraus und hält auch ein negatives Ergebnis fest. Jeder spätere Zeitstempel deckt ein Endorsement mit ab, deshalb kann die Behörde nach dem ersten Zeitstempel signieren. Ein Endorsement-Schlüssel darf nicht zugleich Zeitautorität sein. Ketten ohne Endorsements bleiben unverändert, Decoder bis 0.23.0 lehnen Ketten mit Endorsements ab. Damit ist auch die Grundlage für Paket 9 gelegt: Die Personensignatur setzt eine Nachrechnung voraus oder sagt ausdrücklich, dass keine stattfand.

Erweitert am 16. und 17. Dezember 2026 für den Prüfdienst, vor der Veröffentlichung von 0.24.0, deshalb ohne Formatbruch:

- Neue Rolle `service` für einen entfernten Dienst, der für seinen Betreiber signiert.
- `replay.implementation` nennt Name und Version der nachrechnenden Implementierung, z. B. ChargyCore.NET. `replay.application` enthält die vollständige Identität der nachrechnenden Anwendung, die diese Implementierung als Komponente aufführen muss.
- `replay.policySha256` hält die verwendeten Prüfregeln fest, `replay.manifestSignature` ob das Manifest authentifiziert war (`unsigned` bei einem Paket aus der WebApp).
- `findingsMatch` in `reproduceEvidencePackage` und im Endorsement: Die Berichte sind gleich bis auf `software`. Ein Bericht nennt die erzeugende Software, eine andere Implementierung kann ihn deshalb nie bytegleich reproduzieren.
- Die Unabhängigkeitsprüfung erfasst auch RFC-3161-TSAs, die per Zertifikat im Zeitquorum gepinnt sind. Sie vergleicht Schlüssel, keine Organisationen.

## 5. GUI: Bericht erzeugen, ansehen, exportieren

- [x] Vorhandenes `VerificationReview` um Anwendungsidentität, Endorsements und Zeitstempelanforderung erweitern.
- [x] Ansicht „Prüfbericht“: Eingaben mit Hashes, Entscheidungen je Messwert, Softwareidentität, Zeiten, Signaturen mit ihrer jeweiligen Aussage, Grenzen des Berichts.
- [ ] Export: `.vep`, `.vepl`, Bericht als JSON und lesbare Fassung nach E4. *Stand:* `.vep`, `.vepl`, JSON, mCBOR und Entscheidungsprotokoll umgesetzt. Die lesbare Fassung wartet auf E4.
- [x] Texte in Deutsch und Englisch.
- [ ] An das endgültige Format von 0.24.0 anpassen: `replay.core` → `replay.implementation`, `replay.application.name` → `replay.application.application.name`, eigene Beschriftung für die Rolle `service`, `findingsMatch` und `manifestSignature` anzeigen.
- **Abnahme:** Tests gegen die Fixtures aus Core. Ein in der GUI erzeugtes Paket wird mit einer getrennt installierten Core-Version nachgerechnet. *Offen:* die Nachrechnung mit einer getrennt installierten Core-Version, sobald Core 0.24.0 veröffentlicht ist.

Umgesetzt am 16. Dezember 2026 in ChargyGUI.TS (`src/verificationEvidence.ts`, `src/verificationReviewView.ts`, Tests `tests/verificationEndorsements.test.ts` und `tests/verificationReview.browser.ts`, Audit-Abschnitt 5.5). `VerificationReview` öffnet auch `.vepl`, zeigt die Anwendungsidentität und liefert für Endorsement und Zeitstempel jeweils ein neues Review derselben Prüfung. Die Ansicht leitet die Aussage aus der Nachrechnung in der Ansicht ab: `replayed` mit Ergebnis, sonst `acknowledged`. Rolle, Schlüssel und Texte wählt der Host. Für einen Zeitstempel gehen nur Hashes hinaus, die Zustimmung holt der Host ein (E2). Die GUI braucht Core 0.24.0.

## 6. Prüfdienst

Betrieb durch GraphDefined nach E1. Code als Open Source, Ort noch festzulegen.

- [ ] Schnittstelle: Paket annehmen, nachrechnen, bei übereinstimmenden Befunden die Kette mit dem Endorsement zurückgeben, sonst die Unterschiede (`differences`) ohne Signatur. Größen- und Ratenbegrenzung.
- [ ] Nachrechnung mit ChargyCore.NET (Paket 7). Bis dahin ist ChargyCore.TS als Übergang möglich; die Signatur belegt dann nur, dass der Browser nicht manipuliert war, nicht die Unabhängigkeit der Implementierung. Das Endorsement nennt die Implementierung in jedem Fall.
- [ ] Eigene Prüfregeln und Schlüsselvertrauen des Dienstes, unabhängig vom Paket. `policyMatches` muss gelten.
- [ ] Signaturschlüssel in einem HSM, Veröffentlichung des öffentlichen Schlüssels und seines Fingerprints über einen getrennten Kanal, Schlüsselwechsel und Widerruf.
- [ ] Zeitstempel der PTB nach E2, mit eigenem Schlüssel der PTB.
- [ ] Datenhaltung nach E6.
- **Abnahme:** Ein unsigniertes Paket aus der WebApp wird angenommen, nachgerechnet und mit Rolle `service` signiert zurückgegeben. Ein Paket mit veränderten Befunden wird nicht signiert. Die WebApp prüft das Endorsement mit dem bekannten Dienstschlüssel.

## 7. ChargyCore.NET: unabhängige Nachrechnung

- [ ] Bericht v4 in kanonischer Form erzeugen, so dass er bis auf `software` bytegleich zu ChargyCore.TS ist.
- [ ] VEP v1 und v2 lesen, Prüfregeln aus dem archivierten Policy-JSON übernehmen, nachrechnen und `reportMatches`, `policyMatches` und `findingsMatch` wie Core bestimmen.
- [ ] Endorsement im Format v1 erzeugen (COSE_Sign1, kanonisches Metrological CBOR) und an die Kette anhängen.
- [ ] Gemeinsame Testvektoren in ChargyConformanceTests: dieselben Pakete in TS und .NET nachrechnen, kanonische Berichte ohne `software` vergleichen, von .NET erzeugte Endorsements mit ChargyCore.TS prüfen.
- **Abnahme:** Für jedes Paket des Korpus liefert ChargyCore.NET `findingsMatch` gleich ChargyCore.TS, und `verifyEvidenceEndorsements` in ChargyCore.TS akzeptiert die von .NET signierten Endorsements.

## 8. WebApp: Use Case anbinden

- [ ] Build schreibt die Hashes des Bundles und das Build-Manifest in die Auslieferung (SBOM gibt es schon).
- [ ] Knopf „Prüfbericht erstellen“ nach einer Prüfung. Das Paket entsteht lokal und unsigniert mit der Anwendungsidentität der WebApp.
- [ ] Upload an den Prüfdienst nach E6 mit Einwilligung. Anzeige des zurückgegebenen Endorsements mit dem fest hinterlegten Dienstschlüssel und seinem Fingerprint. Ohne Einwilligung oder bei Abweichung entsteht ein Bericht ohne Dienstsignatur, klar so beschriftet.
- [ ] Zeitstempel nach E2.
- [ ] Vorhandenen Bericht per Drag & Drop öffnen und nachrechnen.
- [ ] Neue Screenshot-Suite `docs:screenshots:verification-report` nach den Regeln in `AGENTS.md`: echte App, öffentliche Testschlüssel, feste Uhr, keine injizierten Ergebnisse.
- **Abnahme:** Durchgängiger Playwright-Lauf: Datei laden, Bericht erzeugen, an einen Test-Prüfdienst senden, signiert zurückerhalten, exportieren, in frischem Profil öffnen und nachrechnen. Der Fall „Prüfung ungültig“ erzeugt ebenfalls einen Bericht.

## 9. Desktop und Mobile: Signatur des Behördenmitarbeiters

- [ ] Desktop: Schlüsselzugriff nach E3 im Hauptprozess, nie im Renderer. Anzeige dessen, was signiert wird, vor der Signatur.
- [ ] Mobile: Schlüssel im Keystore oder in der Secure Enclave, Freigabe per Biometrie.
- [ ] Die Personensignatur setzt ein erfolgreiches lokales Nachrechnen voraus oder nennt ausdrücklich, dass keines stattfand.
- **Abnahme:** Ein mit der WebApp erzeugtes und vom Prüfdienst signiertes Paket wird im Desktop geöffnet, nachgerechnet, signiert und in der WebApp mit beiden Signaturen angezeigt.

## 10. Abschluss

- [ ] Dokumentation in Core (`VerificationEvidencePackage.md`, neue Seite zum Use Case), GUI und WebApp nachziehen. Der Ablauf des Prüfdienstes steht schon in [EvidenceEndorsements.md](EvidenceEndorsements.md#service-flow).
- [ ] Whitepaper auf den gebauten Stand bringen, Status und Version anheben.
- [ ] Releases in der Reihenfolge Core → GUI → ChargyCore.NET → Prüfdienst → WebApp → Desktop → Mobile. Core 0.24.0 ist getaggt.
- [ ] Rückmeldung einer Eichbehörde und der PTB zum Ablauf, zum Prüfdienst und zur lesbaren Fassung einholen.

## Reihenfolge

Erledigt: Whitepaper 0.1, Pakete 3 und 4, Paket 5 bis auf Formatanpassung und lesbare Fassung. Als Nächstes Core 0.24.0 veröffentlichen und die GUI anpassen. Parallel E2 und E6 klären und Whitepaper 0.2 schreiben. Danach Paket 7 (ChargyCore.NET), dann 6 (Prüfdienst), dann 8 (WebApp). Paket 9 hängt an E3 und kann jederzeit beginnen.
