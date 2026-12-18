# Verification report flow

Fixtures for applications that show, export and reload verification reports,
and for other implementations such as ChargyCore.NET. They follow the flow of
a web application and a verification service:

1. **Export and reload.** The user views a charging record and exports it with
   its check as a report, an unsigned Verification Evidence Package (`.vep`)
   with the application identity of the web application. Loading it again
   shows the original metadata and findings, and replays the check.
2. **Service.** The web application sends the package to a verification
   service. The service replays it, signs an endorsement, stores its own
   replayed report beside it and adds a time stamp: a time round with one
   time stamp service. The answer is a chain (`.vepl`).

`tests/VerificationReportFlow.tests.ts` creates every file and compares it
byte for byte. After an intended change, including a new Core version, which
every report names, rewrite them:

```sh
CHARGY_UPDATE_FIXTURES=1 npx vitest run tests/VerificationReportFlow.tests.ts
```

`expected.json` lists what an application has to show for each package and
chain, as Core computes it. `keys.json` holds the public test keys of the
service and the time stamp service, the time quorum and the long-term policy.
The meter-key trust is `../VerificationReport/historical.key-policy.json`.
All keys are public TEST keys, all times are simulated.

| File | Case | Expected |
| --- | --- | --- |
| `record.chargy` | The charging record. | |
| `step1-export.vep` | The exported report. | Opens; same findings when loaded again. |
| `step1-deviating.vep` | A report checked without the meter-key trust. | Opens; the findings differ when loaded with the trust; differences listed. |
| `step1-tampered.vep` | The export with one byte of the record changed. | Does not open. |
| `step2-endorsed.vepl` | The service confirms. | Service signature verified, same findings, known release, covered by the time stamp; long-term report v4, preserved. |
| `step2-refused.vepl` | The service replays without the meter-key trust and refuses. | Service signature verified, `findingsMatch: false`; the stored report shows the differences. |
| `step2-unknown-service.vepl` | Signed by a service key the application does not know. | `unknownSigner`. |
| `step2-wrong-package.vepl` | The endorsement of another package. | Does not open. |
| `release-reference.json` | The simulated release manifest the service compared the identity with, published at `https://releases.example.org/chargy-webapp/1.6.0/release.json`. The endorsement names the release and pins this file by digest. | |
