# CTR-EV JCS signature context, version 1

Chargy verifies each JCS signature over the receipt's original JSON fields. The versioned `signatureContext` extends this payload with the identity of the receipt and its enclosing session. This profile applies to CTR-EV JSON signatures. COSE has a separate verifier.

## Signing

Build the session and series metadata first. Set `sample.signatureContext = createEVSignatureContext("measurement", session, series)` before signing the sample. For a clock sample use `"clockComparison"` and its clock series. For other receipts pass the receipt kind and the session. Countersign the same receipt after attaching the primary signatures.

The context contains numeric `version: 1`, `receipt`, the enclosing session's `@id` as `sessionId`, and the session's `electricVehicleId` and `chargingStationId` when present. The relevant signer's party ID must be available to establish authority. For a series, `seriesHash` is `sha256:` followed by lowercase hex over the UTF-8 JCS representation of all top-level series properties except `values`, `verificationResult`, and `evVerificationResult`. This binds the measurement's meter, direction, OBIS, measuring point and other series metadata. For clock comparisons it binds the series ID and clock identities.

| Receipt | Required signed receipt fields in addition to the context | Signer and required key usage |
|---|---|---|
| Measurement | `timestamp`, `value` | EV, `signEVMeasurements` |
| Clock comparison | `timestamp`, `offset`, `phase` | EV, `signClockComparisons` |
| Confirmation | `@id`, `timestamp`, `decision`, `stationReadingRef` | EV, `signEVConfirmations` |
| Scheduled reading | `@id`, `issuedAt`, `issuerRole`, `targetRole`, `reason`, `targetTimestamp`, `clockReference`, `maxTimeDeviation` | Issuer identified by `issuerRole`, `scheduleReadings` |
| Control Pilot event | `timestamp`, `code`, `data` | Issuer identified by `data.issuerRole`, `signCPEvents` |
| Station countersignature | Fields of the primary receipt and its nonempty `signatures` array | Station, `countersignEV` |

All other present payload fields are covered as well, including errors and warnings when supplied. A primary signature can exclude `signatures`, `stationCountersignatures`, `result`, and `verificationResult`. A scheduled reading request can additionally exclude `acknowledgement` and `fulfillment`, which may arrive later. For countersignatures the signature-array exclusion is limited to `stationCountersignatures`. The specific exclusions used by each signature are available in its verification result.

## Verifying

Pass independently provisioned keys through the EV verifier's `publicKeys` option or the sixth argument of the `Chargy` constructor. Use an explicit, case-sensitive `id`, the session party ID as `subject`, the public key's algorithm and encoding, the permitted `keyUsage`, and its `certificateRole`. A station requires `station`. EV roles are `iso15118-20-vehicle`, `iso15118-2-contract`, `iso15118-20-contract`, `oem-measurement`, and `ephemeral-delegated`. Assign the applicable usage independently for each role. An EV measurement key can be restricted to specific `energyMeterIds` in the trusted configuration. Without that restriction, its measurement usage applies to the vehicle's meters. An explicit meter `publicKeyIds` list further restricts the choice.

The caller supplies the verified identity and role of a key. Chargy does not validate certificate chains through this API. A key discovered solely in the document can establish mathematical validity. It cannot grant its own permissions.

Each signature has a cryptographic result and a corresponding `assessments[index]`. The latter reports the payload properties selected for verification, the session/series binding, issuer binding, authorization and findings. An older sample may return `allValid` and `unproven` together. The EV verdict then carries a warning. A contradictory context, forbidden exclusion or unauthorized pinned key produces an error. For standalone clock and measurement calls, supply the enclosing `session` in the options to check the binding.
