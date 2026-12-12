# Chargy verification report v1

A report records the findings of one offline Chargy Core run over an ordered
list of files. Its context is `https://open.charging.cloud/contexts/ChargyVerificationReport/v1`.
This is a Chargy exchange profile for use with EVQI. The context is an identifier.
The reader needs no schema server, URL resolution or signing service.

## Producer

```ts
import {
    createVerificationReport, serializeVerificationReport,
    encodeVerificationReportToMcbor, signVerificationReportCose,
    type IVerificationReportOptions
} from "@open-charging-cloud/chargy-core";
import type { CoseKey } from "@vanaheimr/cose";

async function issue(data: Uint8Array, options: IVerificationReportOptions,
                     signingKey?: CoseKey) {
    const report = await createVerificationReport([{ name: "session.chargy", data }], options);
    return {
        json: serializeVerificationReport(report),
        mcbor: encodeVerificationReportToMcbor(report),
        cose: signingKey && signVerificationReportCose(report, signingKey)
    };
}
```

Pass `{}` for the default verification rules. The optional `validationRules`
and `evPublicKeys` are copied before verification. Supply `createdAt: new Date()`
only if the report needs an issuance time. The default is `null`. A supplied
time is recorded in UTC with milliseconds and has no independent time attestation.

The producer copies the supplied bytes, hashes them and passes the copies to a
fresh verifier. A path alone is insufficient. Report objects are recursively
frozen. Only a fresh result from the same module instance can be signed using
this API. Parsing a report, cloning it or passing it across a worker boundary
does not preserve this ability. To issue a new signature, verify the files again.
This guard prevents accidental signing of imported claims. Anyone controlling
a signing key can independently construct claims.

## Reviewer

```ts
import {
    verifyVerificationReportCose, reproduceVerificationReport,
    type IVerificationReportOptions
} from "@open-charging-cloud/chargy-core";
import type { CoseKey } from "@vanaheimr/cose";

async function review(signed: Uint8Array, trustedSigner: CoseKey, data: Uint8Array,
                      policy: Omit<IVerificationReportOptions, "createdAt">) {
    const result = verifyVerificationReportCose(signed, trustedSigner);
    if (!result.verified) throw new Error(result.reason);

    const files = [{ name: "session.chargy", data }];
    if (!await reproduceVerificationReport(result.report, files, policy))
        throw new Error("Report differs from local verification");

    return result.report;  // inspect import status, findings and each dimension
}
```

1. Pin an authorized report signer's public key and its COSE algorithm independently.
   On failure the API returns only `verified: false` and a reason. Never retry
   rejected signed input as unsigned data.
2. Repeat the check with the same software version, input names, media types,
   original bytes, order, local rules and EV keys. Reproduction compares the
   entire canonical JSON, reusing the claimed `createdAt`. It can confirm
   failed checks too. Preserve the original files and the build manifest
   separately. The package version alone cannot identify a particular build.
3. Check `importStatus`, rejected inputs, record warnings and errors before
   assessing sessions. Look for expected session and meter IDs, signature
   scope, completeness, time order, plausibility and EV results. An empty
   session list supplies no positive evidence.
4. Establish authorization of each meter key separately. A verified report
   authenticates the signer's statement, including any negative findings.
   It establishes neither meter-key authorization nor billing correctness.

For unsigned exchange, `parseVerificationReport(json)` and
`decodeVerificationReportMcbor(bytes)` validate and freeze the data. Treat
the findings as claims until reproduced. The [JSON Schema](../schemas/verification-report-v1.schema.json)
(Draft 7) is also exported at `@open-charging-cloud/chargy-core/verification-report.schema.json`
and as `verificationReportSchema`. The reader additionally rejects duplicate
JSON members, invalid Unicode, inconsistent reading counts, invalid dates and
mismatched policy digests. Malformed input can throw during parsing or replay.

## Evidence and wire formats

| Field | Interpretation |
|---|---|
| `inputs[]` | Basename, declared media type or `null`, byte length and lowercase SHA-256 of each original file, including rejected files. |
| `policySha256` | SHA-256 of the UTF-8 RFC 8785 serialization of `policy`. The effective total-energy rule contains operator, threshold, unit and warning level, or is `null` if disabled. |
| `policy.evPublicKeysSha256` | SHA-256 of the RFC 8785 bytes of the ordered caller-supplied EV key array. Omission gives `null`. An explicit empty list has its own digest. |
| `importStatus` | `record` for a processed CTR, `unsupported` for other objects such as URLs, or the import error code. Record counts describe the resulting record and can include source diagnostics. |
| `sessions[]` | Session identifiers, legacy status, [verification dimensions](../README.md#session-verification-dimensions), available error codes, EV finding codes and measurement series in verification order. |
| `readings[].ocmf` | For verified OCMF readings, SHA-256 of the raw UTF-8 OCMF document, SHA-256 of its raw payload when available, signature algorithm and SHA-256 of the uncompressed EC point (`04 || X || Y`) when available. These evidence digests use SHA-256 independently of the meter's signature algorithm. |
| `energyDelta`, `readings[].energy` | Decimal text in joules, e.g. `39600000 J` for 11 kWh. Unavailable quantities and non-energy channels yield `null`. The direction distinguishes charge and discharge. |

The JSON writer uses RFC 8785 with no trailing newline. Metrological CBOR
preserves the same data model. Only non-null quantities at
`sessions/*/measurements/*/energyDelta` and
`sessions/*/measurements/*/readings/*/energy` use tag 44252. Identifiers remain
text even if they look like quantities. The decoder requires byte equality
after deterministic re-encoding, including quantity tags.

COSE_Sign1 uses tag 18 with the exact embedded Metrological CBOR payload,
empty external AAD and an empty unprotected map. The protected map contains
exactly the following entries in deterministic encoding.

| Label | Value |
|---|---|
| 1 (`alg`) | The explicit COSE algorithm of the configured key |
| 3 (`content type`) | `application/vnd.openchargingcloud.chargy-verification-report+cbor` (Chargy profile) |
| 4 (`kid`) | Raw SHA-256 COSE Key Thumbprint of the signer's public key (RFC 9679) |

Signatures provide no confidentiality. Although the report omits directory
paths, raw measurement documents and key material, filenames, identifiers,
timestamps, digests and energy values may still identify a charging session.

## Interoperability example

The [input](../tests/fixtures/POISession/completed-session-with-evse-proof.chargy)
has two signed OCMF readings and a delta of 11 kWh. The sample uses the
default policy, no issuance time and the package version recorded in the JSON.

- [Canonical JSON](../tests/fixtures/VerificationReport/ptb.json)
- [Metrological CBOR](../tests/fixtures/VerificationReport/ptb.mcbor)
- [COSE_Sign1 with ES384](../tests/fixtures/VerificationReport/ptb.cose)
- [Test public COSE_Key](../tests/fixtures/VerificationReport/signer-public.cose), load with `CoseKey.parse(bytes)`

The disposable signer is a test key. The sample carries no PTB endorsement.
From a repository checkout run `npm run test:node -- tests/VerificationReport.tests.ts`.
The tests compare both serializations byte for byte and independently verify
the COSE Sig_structure with Node/OpenSSL. When the package version changes,
the test compares the frozen vector with the live report after accounting
for the version field. Production replay always compares the full version.
