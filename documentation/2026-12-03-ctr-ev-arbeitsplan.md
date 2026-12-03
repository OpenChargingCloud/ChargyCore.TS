# Arbeitsplan für CTR‑EV und Metrological CBOR

Grundlage ist das Review von `c5cd6df` vom 3. Dezember 2026. Die Pakete sind einzeln überprüfbar. Jeder Fehlerfall erhält zuerst einen Regressionstest mit fachlich begründetem Sollwert. Die bestehende Suite für klassische CTRs läuft bei jeder Änderung mit.

## 1. Paket und öffentlichen Import reparieren

- [x] Die öffentlichen EV-Typen auf den benannten `Decimal`-Export umstellen. Den gepackten Consumer mit `NodeNext` und `skipLibCheck: false` einschließlich einer EV-Funktion kompilieren und ausführen. Anschließend den vorhandenen Chromium-Test ausführen.
- [x] Im JSON-Importer den CTR-Basiskontext sowohl als String als auch als Element eines Kontextarrays erkennen. Zusätzliche Kontexte zulassen. Einen fremden Kontext ohne CTR-Basiskontext weiterhin der passenden Formaterkennung überlassen.
- [x] Eingelesene EV-Prüfergebnisse an der Grenze zwischen Eingangsdokument und Ergebnisobjekt verwerfen. Originaldaten für die Signaturprüfung bewahren. Abgeleitete Felder ausschließlich aus dem aktuellen Lauf veröffentlichen.
- **Abnahme:** Dieselbe Sitzung als JSON-Datei mit einfachem Kontext und mit beiden Kontexten importieren. Beide liefern dieselben neu berechneten EV-Befunde. Ein CTR mit gespeichertem Prüfergebnis und ohne EV-Belege liefert kein EV-Prüfergebnis. Die bisher sieben TS2709-Fehler im gepackten Consumer entfallen.

Lokal abgenommen mit `npm run verify` am 3. Dezember 2026. 438 Node-Tests bestanden, drei übersprungen. Alle sieben Bundle-Tests und acht Chromium-Tests bestanden. Der gepackte NodeNext-Consumer kompiliert und prüft denselben signierten EV-Beleg wie Chromium.

## 2. Signaturumfang und Berechtigung pro Beleg festlegen

- [x] Für Messwert, Uhrvergleich, Bestätigung, Ableseauftrag und Stationsgegensignatur jeweils die zu signierenden Felder, zulässigen Ausschlüsse, Schlüsselverwendungen und Rollen festlegen. Diese Regeln an den EV-Einstiegspunkten anwenden. Den allgemeinen JCS-Verifizierer für bestehende Formate weiterverwenden.
- [x] Mathematische Gültigkeit, Bindung des Schlüssels an den Aussteller und Berechtigung für diesen Beleg getrennt ausweisen. Die bloße Schlüsselangabe im CTR begründet keine vertrauenswürdige Zuordnung. Explizite Fahrzeug-, Zähler- und Schlüsselreferenzen eindeutig auflösen. Bei widersprüchlicher ID-Belegung beide Quellen benennen.
- [x] Sitzung, Serienidentität, Messrichtung und Zähler durch den signierten Inhalt oder einen nachweislich signierten Elternbeleg binden. Bei einer Gegenzeichnung muss die ursprüngliche EV-Signatur mit abgedeckt sein. Für bestehende Einzelwertsignaturen die tatsächlich nachweisbare Aussage erhalten. Falls neue signierte Felder nötig sind, einen versionierten Signaturumfang dokumentieren.
- **Abnahme:** Positive Referenzbelege für EV und Station. Separate Negativtests für falsche Rolle, falschen Zähler, mehrdeutige Schlüssel-ID, ausgeschlossenen Messwert, fehlende Bindung an die Sitzung und Gegenzeichnung ohne Bezug zur EV-Signatur. Eine mathematisch gültige Signatur darf in diesen Fällen keine autorisierte Messung bescheinigen.

Das [CTR-EV-JCS-Profil v1](CTR_EV_JCS.md) dokumentiert den signierten Kontext und die Schlüsselberechtigungen. Die lokale Abnahme umfasst 451 bestandene Node-Tests, drei übersprungene Tests, sieben bestandene Bundle-Tests und acht bestandene Chromium-Tests. Der gepackte NodeNext-Consumer, Typecheck, Lint, Build und die bestehenden Coverage-Schwellen bestehen.

## 3. Größen, Skalierung und Zählerdifferenzen vereinheitlichen

- [x] Eine gemeinsame Umrechnung für Stationsablesung, Bestätigung, Dual-CTR und Energiebilanz aus den vorhandenen Regeln ableiten. Rohwerte, `scale`, `alreadyScaled`, codierte Einheiten und bereits normalisierte ältere EDL40-/PCDF-Daten berücksichtigen. Bei BSM auch unterschiedliche Skalen der beiden Ablesungen prüfen.
- [x] Pro Messreihe die erwartete physikalische Größe prüfen. Energie in Wh, kWh und J gemeinsam verarbeiten, Leistungswerte in einem Energieregister als Dimensionsfehler melden und das abgeleitete Delta unterdrücken.
- [x] Mantisse und Zehnerexponent bis zur Differenz exakt erhalten. Für nicht endliche Dezimaldarstellungen wie 1 J in kWh eine feste Ausgaberegel definieren. Vergleiche und Toleranzentscheidungen vor der Ausgaberundung treffen. Messunsicherheit und Abdeckungsfaktor für die spätere Bilanz erhalten.
- **Abnahme:** Handberechnete Vektoren für gemischte Energieeinheiten, positive und negative Skalierung, bereits skalierte Daten sowie zwei große Zählerstände mit genau 1 Wh Differenz. Die Reihe `1 kWh → 2 kW` liefert einen Fehler und kein Energiedelta.

Die Verifikation vergleicht und subtrahiert Energien in Joule. Das Serienergebnis enthält das exakte `deltaJoules`. Bei der Ausgabe in kWh bleiben endliche Dezimaldarstellungen exakt. Periodische Ergebnisse werden auf 34 signifikante Stellen gerundet (Half-even). Der ursprüngliche Messwert einschließlich Unsicherheit und Abdeckungsfaktor bleibt erhalten.

Lokal abgenommen am 3. Dezember 2026 mit `npm run verify` und dem separaten Coverage-Lauf. 466 Node-Tests bestanden, drei wurden übersprungen. Alle sieben Bundle-Tests und acht Chromium-Tests bestanden.

## 4. Bestätigungen, Uhren und Ableseaufträge an ihre Belege binden

- [x] Für `stationReadingRef` den bezeichneten Originalbeleg über Zähler, Register, Pagination, Zeitpunkt und gegebenenfalls Trigger auflösen. `rawPayloadHash` über die für das jeweilige Quellformat definierten Originalbytes prüfen. Fehlende Originalbytes, unbekanntes Hashverfahren und abweichenden Hash getrennt melden. Für EV-Referenzen alle vorhandenen Identitätsmerkmale konsistent prüfen.
- [x] `clockReference`, Uhrenidentitäten und explizite `clockComparisonSeriesId` auswerten. Nur passende Uhrvergleiche für die Umrechnung heranziehen. Bei fehlender Zuordnung die Zeitlage als ungeklärt ausweisen. Messunsicherheit, erkannte Uhrsprünge und Abdeckung des Zielzeitpunkts bei der Toleranzentscheidung berücksichtigen.
- [x] Ableseaufträge über die angegebene Request- oder Pagination-ID zuordnen und zusätzlich das Zeitfenster prüfen. Fehlen explizite Referenzen, eine zeitliche Zuordnung nur nach dokumentierten Eindeutigkeitsregeln akzeptieren. Ein Missed-Ereignis muss dem betreffenden Auftrag zuordenbar sein.
- **Abnahme:** Gleicher Zahlenwert bei falschem Hash, falschem Register oder falschem Zeitpunkt ergibt keinen bestätigten Treffer. Zwei Aufträge im selben Zeitfenster, falsche explizite ID, unbekannte Uhr und ein Uhrsprung bekommen jeweils einen eigenen Test. Die zulässige Zeitgrenze wird knapp darunter, genau darauf und knapp darüber geprüft.

Für `rawPayloadHash` gilt `sha256:`, `sha384:` oder `sha512:` mit hexadezimalem Digest. `OCMF` bezeichnet den vollständigen ursprünglichen UTF-8-Datensatz, `OCMF-PAYLOAD` dessen unveränderten JSON-Nutzlasttext. Bei `EDL40` einschließlich ISA wird der aus dem ursprünglichen SML gebildete Signaturblock gehasht, bei `PCDF` der vom Parser ermittelte signierte UTF-8-Nutzlasttext. Ohne Formatangabe ist genau ein erkennbares Originalformat erforderlich. Fehlende Originalbytes lassen `stationReadingMatched` offen. Der Hashvergleich und die Prüfung der Zählersignatur liefern getrennte Aussagen.

Eine zeitliche Ersatzzuordnung gilt je Seite nur für einen einzelnen Messwert, der genau einem Auftrag zugeordnet werden kann. Explizite Request- und Pagination-IDs müssen zusammenpassen. Für die Umrechnung müssen die Zeitpunkte innerhalb desselben kontinuierlichen Abschnitts des Uhrvergleichs liegen. Als Unsicherheitsgrenze dient der größere Wert aus eingebetteter und separat deklarierter Offsetunsicherheit, zwischen zwei Stützstellen der größere Endpunktwert. Die obere Abweichungsgrenze darf das Zeitfenster gerade erreichen. Bei UTC über die EV-Uhr sind Synchronisationsangabe und geschätzte UTC-Unsicherheit erforderlich.

Lokal abgenommen mit `npm run verify` und dem separaten Coverage-Lauf. 496 Node-Tests bestanden, drei wurden übersprungen. Alle sieben Bundle-Tests und acht Chromium-Tests bestanden.

## 5. Dual-CTR und Energiebilanz aus geprüften Einzelbelegen ableiten

- [x] Stations- und Fahrzeugoriginal vor dem Merge unabhängig prüfen. Für gleiche Bestätigungs-ID den signierten Inhalt vergleichen. Identische Belege mit zusätzlicher Gegenzeichnung zusammenführen. Abweichenden Inhalt mit beiden Fassungen und deren Herkunft erhalten. Ausgelassene Ablehnungen nach ihrer nachgewiesenen Authentizität bewerten.
- [x] Sitzungen eindeutig zuordnen. Mehrere mögliche Sitzungen an derselben EVSE als mehrdeutig melden. Den Status für fehlende, unsignierte, widersprüchliche und ungültige Evidenz bis zum Vergleichsergebnis propagieren.
- [x] Die in `evReconciliation` referenzierten Stations-, EV- und Hilfszähler sowie das gemeinsame Messintervall verwenden. Für Bezug und Rückspeisung je eine Bilanzgleichung mit Vorzeichen, Messpunkten und zulässigen Verlusttermen dokumentieren. Residuum und Urteil aus den verfügbaren Messwerten und begründeten Unsicherheiten berechnen. Einen deklarierten Befund separat danebenstellen. Bei fehlender Grundlage die offene Größe nennen.
- **Abnahme:** Zwei unabhängig signierte CTRs mit gleicher Confirmation-ID und den Entscheidungen `accepted` und `rejected` ergeben einen Konflikt mit beiden Originalen. Weitere Vektoren decken ausschließlich unsignierte Evidenz, zwei Zähler pro Richtung, Nebenverbrauch, Rückspeisung und ein fälschlich deklariertes `withinTolerance` ab.

Bilanzgleichungen (exakt in Joule vor Ausgaberundung über das gemeinsame beobachtete Intervall `[begin, end]`):
- **Bezug (`charge`):** `Residuum = (E_Station − E_EV) − E_Nebenverbrauch (nur BMS) − E_Kabelverlust (außer referenceMeter) − E_OBC-Verlust (nur BMS)`
- **Rückspeisung (`discharge` / V2G):** `Residuum = (E_EV − E_Station) − E_Nebenverbrauch (nur BMS) − E_Kabelverlust (außer referenceMeter) − E_OBC-Verlust (nur BMS)`
- `withinTolerance` erfordert `|Residuum| <= Unsicherheitsgrenze`; ein direkter Widerspruch zwischen deklariertem `withinTolerance` und berechnetem `deviation` erzeugt `RECONCILIATION_VERDICT_MISMATCH` (`error` / `invalid`). Uhr-Alignment in `verifyEVReconciliation` ordnet bei nicht-null Offset-Unsicherheit eindeutig innerhalb `±uncertaintyMs` zu.

## 6. mCBOR-Drahtformat und COSE absichern

- [x] Die Tag-44252-Zuordnung nach Objekttyp und Schemapfad festlegen. Unter anderem Messwerte, Zeitintervalle, SoC und relative Unsicherheit aufnehmen. Freitext, IDs, Schlüssel und Signaturbytes bewahren. Ungültige metrologische Pflichtfelder am konkreten Pfad melden. Für Felder mit mehreren erlaubten Darstellungen, etwa Uptime, jede Variante ausdrücklich spezifizieren.
- [x] Den Vertrag für bereits JCS-signierte JSON-Daten definieren. Wenn mCBOR die ursprüngliche lexikalische Form verändert, muss eine weiterhin als prüfbar ausgewiesene JCS-Signatur auf die ursprünglichen Bytes zurückführbar sein. Andernfalls die Konvertierung mit einem eindeutigen Ergebnis beenden.
- [x] Beim COSE-Lesen auch verzögert ausgewertete Header und Gegensignaturen in die strukturierte Fehlerbehandlung einbeziehen. Den tatsächlich verifizierten eingebetteten oder separat mitgelieferten Payload durch denselben mCBOR-Dekoder und die passende Objektprüfung führen. Primärsignatur und jede relevante Gegenzeichnung getrennt ausweisen.
- **Abnahme:** Feste Bytevektoren mit dokumentierter, vom Chargy-Encoder unabhängiger Herkunft für Tag 44252, COSE_Sign1 und Stationsgegenzeichnung. Am Schemapfad den tatsächlichen CBOR-Typ prüfen. Gegenproben umfassen einen als Text codierten Pflichtmesswert, metrologisch aussehenden Freitext, nichtkanonische JCS-Eingabe, Detached Payload und fehlerhafte Gegenzeichnungsheader.

## 7. SBOM und Freigabe prüfen

- [x] Laufzeitabhängigkeiten einschließlich optionaler Pakete ausgehend vom Root-Paket und Lockfile auflösen. Für `pngjs` sowohl die Komponente als auch ihre Beziehung zum Root-Paket prüfen. Hashbezeichner getrennt nach SPDX und CycloneDX ausgeben. Beide Artefakte gegen das jeweilige Schema validieren und den bestehenden Determinismusvergleich beibehalten.
- [x] Nach den fachlichen Regressionstests die Branch-Coverage der EV-Module erneut messen. Für Merge, mCBOR/COSE, Einheiten- und Statusentscheidungen die noch fehlenden Zweige einzeln bewerten und erreichte Mindestwerte in CI festhalten.
- [x] `documentation/AUDIT.md` und `documentation/AUDIT.de.md` um die neuen EV-/mCBOR-Module, das CTR-EV-JCS-Profil v1 und die zusätzlichen Coverage-Gates nachführen.
- **Freigabe:** `npm run verify`, `npm run test:coverage`, die bisherigen Reproduzierbarkeitsprüfungen und die neuen SBOM-Prüfungen bestehen. Der gepackte Node- und Browser-Consumer importiert mindestens einen signierten CTR‑EV über den öffentlichen Dateieinstieg. Die Ausgabe belegt Signierer, Messwertbindung und fachliches Urteil anhand derselben Fixture.

## Reihenfolge

Paket 1 stellt den ausführbaren Referenzpfad her. Schlüsselprüfung (2), Größenrechnung (3) und Drahtformat (6) lassen sich anschließend getrennt bearbeiten. Der Belegabgleich (4) nutzt die Ergebnisse aus 2 und 3. Der Dual-CTR-Vergleich (5) baut auf 4 auf. Die SBOM-Korrektur kann unabhängig beginnen; die gemeinsame Freigabe folgt nach allen Paketen.
