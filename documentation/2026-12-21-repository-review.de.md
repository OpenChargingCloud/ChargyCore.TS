# ChargyCore.TS – Technischer Review vom 21. Dezember 2026

## Prüfumfang

Geprüft wurde die Windows-Arbeitskopie auf Basis von `a3f3564` mit der Paketversion
`0.26.0`. Sie enthält bereits lokale Änderungen an der DCC-Prüfung, am
Verification Report v6 und am Decision Log v2 sowie die Umstellung auf Node 24.
Der Commit allein reproduziert diesen Stand nicht. Die Ergebnisse sind eine
technische Bestandsaufnahme und keine Aussage zur regulatorischen Konformität.

**Für externe Prüfer ist ein einzelner Prüffall gut nachvollziehbar.** Der
größte verbleibende Aufwand liegt darin, die Vollständigkeit des übergebenen
Quellstands und die Auswahl der nachgewiesenen Testfälle zu beurteilen.

## Ergebnisse der lokalen Prüfung

| Prüfung | Ergebnis |
|---|---|
| Node 24.11.0 mit npm 11.6.1 | TypeScript und ESLint bestanden. 798 Node-Tests in 67 Suiten, 25 Bundle-Tests und 22 Chromium-Tests bestanden. |
| Node 26.12.1 mit npm 12.0.2 | Dieselben 798 Node-Tests bestanden. |
| Abdeckung unter Node 24 | 88,88 % Zeilen und 81,40 % Zweige. Die 48 modulspezifischen Mindestwerte wurden eingehalten. Diese Messung enthält keine Browserabdeckung. |
| Lieferkette | Beide SBOMs waren bei festem `SOURCE_DATE_EPOCH` wiederholbar und bestanden die Schema-Prüfung. `npm audit` meldete vor und nach dem Update null bekannte Schwachstellen. |
| Paket | Zwei Builds unter Node 24 lieferten byteidentische Ergebnisse. npm 11 und 12 verpackten denselben finalen Build identisch. Für alle 43 Dateien wurden die Originalbytes, SHA-256 und SHA-512 gegen das Tarball geprüft. |

Beim ersten Vergleich enthielt das npm-11-Paket zusätzlich
`documentation/README.md`. npm 12 und das Build-Manifest erfassten nur 42
Dateien. Die Datei ist jetzt explizit in beiden Inventaren enthalten.
[Der Build](../scripts/verify-reproducible-build.mjs) prüft die Namen und
Größen aus `npm pack --json` gegen das Manifest. In einer isolierten Probe
wurden ein zusätzliches und ein fehlendes Paketmitglied jeweils abgewiesen.
Die Linux- und macOS-Läufe der CI wurden lokal nicht ausgeführt.

## Was sich bereits gut prüfen lässt

| Prüfziel | Einstieg und beobachtetes Verhalten |
|---|---|
| Herkunft eines Urteils | [VerificationReport.ts](../src/VerificationReport.ts) kopiert Eingaben vor der Verarbeitung und bindet ihre Hashes an den Bericht. [VerificationReportCose.ts](../src/VerificationReportCose.ts) akzeptiert zum Signieren nur lokal frisch erzeugte Berichte. Ein archivierter Bericht lässt sich mit den Originaldateien erneut prüfen. |
| Schlüsselvertrauen | [MeterKeyTrust.ts](../src/MeterKeyTrust.ts) trennt mathematische Gültigkeit von der Zuordnung am Messzeitpunkt. [ImportIsolation.tests.ts](../tests/ImportIsolation.tests.ts) prüft unter anderem kollidierende Schlüssel-IDs, getrennte Container und Importreihenfolgen. |
| Metrologische Entscheidung | [EnergyQuantities.ts](../src/EnergyQuantities.ts) vereinheitlicht die Energiedarstellung. [MeasurementUncertainty.ts](../src/MeasurementUncertainty.ts) vergleicht die quadrierte Marge mit der skalierten Varianz in rationaler Arithmetik. Die Entscheidung bleibt von einer späteren Rundung der Wurzel unabhängig. |
| Softwaretrennung | Die [Modulregeln](software-boundaries.json) erfassen 85 Quelldateien in 15 Schichten. Vier Dateien enthalten ausschließlich Typdeklarationen. Der [Prüfer](../scripts/software-boundaries.mjs) untersucht Laufzeitimporte einschließlich dynamischer Importe und beider Plattformadapter. Indirekte Zugriffe über Bibliotheken brauchen weiterhin eine gesonderte Prüfung. |
| Reproduzierbarkeit | Die [Matrix](Traceability.de.md) verbindet 69 Anforderungen mit zehn Bedrohungen und den tatsächlich ausgeführten Tests. Die 14 [Invarianten](invariants.json) enthalten 2.944 generierte und 26 feste Fälle. Seed, Fallzahlen und Generatorversion werden geprüft. |

## Priorisierte Verbesserungen

### 1. Vollständigkeit lokaler Audit-Vorschauen vor der Übergabe prüfen

Die Funktion `snapshot()` in [software-audit.mjs](../scripts/software-audit.mjs)
übernimmt alle von Git erfassten Dateien und nur ausgewählte neue Dateien.
Im geprüften Stand fehlen dadurch im Quellteil einer Vorschau die beiden neuen
Dateien `schemas/verification-report-v6.schema.json` und
`schemas/verification-decision-log-v2.schema.json`. Beide sind bereits im
npm-Paket enthalten. Der Befund betrifft die lokale Vorschau. Die Freigabe
setzt einen sauberen, getaggten Stand voraus.

**Abnahme:** In einem Test mit einem neuen, noch unversionierten Schema muss
die Vorschau entweder den in `package.json` deklarierten Pfad mit identischem
Hash enthalten oder vor dem Signieren mit dem Dateinamen abbrechen. Auch neue
in der Matrix referenzierte Testdateien und Vektoren prüfen. Beliebige lokale
Dateien und private Schlüssel müssen ausgeschlossen bleiben.

### 2. Testauswahl für fachlich kritische Entscheidungen sichtbar machen

Die 409 bestätigten Verknüpfungen entsprechen 394 verschiedenen Paaren aus
Datei und Testtitel bei insgesamt 798 bestandenen Node-Tests. Die Differenz
zeigt die Auswahl der Matrix. Sie ist kein Maß für die Korrektheit der Software.
Bei [BSMCrypt01.tests.ts](../tests/BSMCrypt01.tests.ts) sind drei von 54 Titeln
direkt verknüpft, bei [EnergyNormalization.tests.ts](../tests/EnergyNormalization.tests.ts)
zwei von 32. Bei [DCCVerification.tests.ts](../tests/DCCVerification.tests.ts)
sind alle zehn verknüpft.

**Abnahme:** Die Auswertung listet bisher unzugeordnete Titel je Suite.
Zuerst die Fälle für geänderte BSM-Einheitencodes, Skalen und widersprüchliche
Einheiten zuordnen. Parametrisierte Tests nach Entscheidungsregel gruppieren.
Eine pauschale Pflicht zur Zuordnung jedes technischen Hilfstests ist unnötig.

### 3. Herkunft von Tarif- und Kostenangaben ausdrücklich kennzeichnen

[Alfen.ts](../src/Alfen.ts) übernimmt `chargingTariffs`, `chargingPeriods`
und `totalCosts` aus Containerdaten. Der Adapter vermerkt selbst die fehlende
Validierung. Aus einer gültigen Zählersignatur lässt sich die Richtigkeit dieser
Angaben nicht ableiten.

**Abnahme:** Ein Test ändert ausschließlich den Preis im äußeren Container.
Das Signatururteil über die Messwerte bleibt identisch. Für die Kosten ist
erkennbar, welche Quelle sie liefert und ob eine unabhängige Prüfung erfolgt
ist. Neue Berichtsfelder erfordern eine neue Schemaversion.

### 4. Prüfberichte zwischen Laufzeiten vergleichen

Die [CI](../.github/workflows/ci.yml) vergleicht Paketdateien und Tarball-Hashes
über mehrere Betriebssysteme. Der [Browser-Test](../vitest.browser.config.ts)
läuft mit Chromium. Ein zusätzlicher Vergleich der fachlichen Ausgaben würde
auch Abweichungen zwischen korrekt gebauten Paketen erkennen.

**Abnahme:** Dieselben Originalbytes, Vertrauensanker, Prüfrichtlinien und
Zeitpunkte in Node und Browsern ausführen. Kanonisches JSON, mCBOR und
Entscheidungsprotokoll vergleichen. Bei Abweichungen den ersten JSON Pointer
und die erwarteten und tatsächlichen Werte ausgeben. Die Signaturen separat
verifizieren. Für den unabhängigen .NET-Abgleich eignen sich dieselben
Vektoren in ChargyConformanceTests.

### 5. Änderungen am Importer kleiner und separat prüfbar machen

[chargy.ts](../src/chargy.ts) hat 38 direkte lokale Laufzeitabhängigkeiten
und enthält neben der Formaterkennung unter anderem die Archivextraktion,
die Verarbeitung von Live-Links und die CTR-Zusammenführung. Diese Aufgaben
haben unterschiedliche Prüfgrenzen.

**Abnahme:** Zunächst die Archivextraktion als eigenständiges Modul mit
explizitem Ressourcenbudget isolieren. Verschachtelte Archive müssen weiterhin
dieselben Grenzen einhalten. Vorher und nachher die ursprünglichen Bytes,
Quelldateien, Fehlercodes und sitzungsbezogenen Ergebnisse vergleichen.

## Prüfeinstieg für einen externen Reviewer

1. Einen vollständigen Quellstand und den zugehörigen Prüfschlüssel unabhängig
   beschaffen. Signatur und Version nach [SoftwareAudit.md](SoftwareAudit.md)
   prüfen. Der Release-Workflow erlaubt auch explizit unsignierte Kandidaten.
2. Mit `npm ci --engine-strict` installieren und `npm run audit:verify` ausführen.
   Für eine ausgewählte Anforderung die Testtitel in `artifacts/audit-evidence.json`
   und die Laufzeitabhängigkeiten in `artifacts/module-graph.json` vergleichen.
3. Für einen konkreten Vertrauensfall die Invariante `CHARGY-INV-005` und die
   Einzeltests in [MeterKeyTrust.tests.ts](../tests/MeterKeyTrust.tests.ts)
   heranziehen. Ein Widerruf am Endzeitpunkt muss die erste Ablesung unberührt
   lassen und die letzte als widerrufen kennzeichnen.
4. Mit `npm run verify:reproducible` das Paket erneut erstellen und die
   Dateiliste und Hashes im Build-Manifest prüfen. Für eine Sitzung zusätzlich
   das [Evidenzpaket](VerificationEvidencePackage.md) mit expliziter eigener
   Vertrauenskonfiguration wiederholen.
