# Open Charge Metering Format (OCMF)

The Chargy Transparency Software supports the [Open Charge Metering Format (OCMF)](https://github.com/SAFE-eV/OCMF-Open-Charge-Metering-Format) from the legacy version __v0.1__ through __v1.4__.

Standalone OCMF documents use the `.ocmf` file extension in Chargy fixtures and exports. This allows operating systems and applications to associate the format directly with Chargy instead of treating it as generic text.

## Supported Versions

All OCMF 1.x versions are backward compatible and use the same structural
parser. Chargy additionally recognizes the relevant fields introduced by each
minor version:

| Version | Relevant format additions handled by Chargy |
|---------|---------------------------------------------|
| `0.1` | Legacy `VI`/`VV` gateway aliases and string-based `IS` values. |
| `1.0` | Base 1.x payload, transaction pagination, meter and user assignment. |
| `1.1` | Ad-hoc charging and tariff text in `TT`. |
| `1.2` | Cable loss compensation in `LC` and cumulative reading loss in `CL`. |
| `1.3` | EVSE charge-controller firmware in `CF`. |
| `1.4` | Unified IEC 62056-6-1 OBIS representation. |

`FV` has cardinality `0..1` and is therefore genuinely optional. If it is
missing, Chargy parses the payload with the generic OCMF parser and retains the
format version as unknown. It does not insert a version into the signed payload
or claim a concrete version based only on optional feature fields. Legacy and
version-specific fields are still mapped normally.

The version matrix is covered by deterministic randomized test data. Each
supported version is signed and tested once with its `FV` value and once with
the same semantic data but without `FV`:

```text
tests/fixtures/OCMF/versionTestData.ts
tests/OCMFVersions.tests.ts
```

### Bonn Calibration-Law Days Tariff Extension

The Bonn Calibration-Law Days defined a structured interpretation for selected
OCMF `TT` values. Fields are separated by semicolons and monetary parameters
are expressed in euro cents:

| Profile | Format | Interpretation |
|---------|--------|----------------|
| `001` | `001;EUR;W;X;Y;Z` | `W` cents start fee, `X` cents/kWh, plus `Y` cents/minute blocking fee beginning with minute `Z`. |
| `002` | `002;EUR;W;X;Y` | `W` cents start fee, `X` cents/kWh, plus `Y` cents/minute blocking fee after charging ends. |
| `003` | `003;EUR;W;X` | `W` cents start fee plus `X` cents/minute. |

Chargy parses these forms into `IOCMFBonnTariff001`,
`IOCMFBonnTariff002` or `IOCMFBonnTariff003`. The parsed structure is retained
as `CTR.ocmf.tariffTextInterpretation`, while the unmodified `TT` remains in
`CTR.ocmf.tariffText`.

#### Recording a tariff change

A Bonn tariff text names **one** tariff, which is all a document needs until
the tariff changes during a session — and OCMF expects that it can, because it
reserves a reading reason for exactly that case (`TX` = `T`). Chargy therefore
reads an extended form: the tariffs that have metered something so far,
separated by a vertical bar and in the order they took effect.

```text
001;EUR;0;35;0;0
001;EUR;0;35;0;0|001;EUR;0;25;0;0
001;EUR;0;35;0;0|001;EUR;0;25;0;0|001;EUR;0;35;0;0
```

| Property | Meaning |
|----------|---------|
| Last entry | The tariff in effect at the document's last reading. |
| Earlier entries | The history that led there, oldest first. |
| Growth | The list only grows, so the newest document carries the whole history and no earlier one is needed. |
| Repetition | Entries are tariff **periods**, not distinct tariffs. A tariff that comes back is written again rather than referenced, so the position in the list is what pairs an entry with a `TX` = `T` reading. |

A document whose tariff never changes writes a list of one, which is
byte-identical to the plain single-tariff form — so this extension costs
nothing where it is not needed, and every existing document keeps its meaning.

`parseOCMFBonnTariffTexts()` reads such a field into an array;
`parseOCMFBonnTariffText()` reads a single entry and rejects a list.

A boundary reading — the one carrying `TX` = `T` — still closes the interval
metered under the *previous* tariff, so it is the last document of that tariff
and its list is one entry shorter than that of the document after it.

**The vertical bar is also the OCMF envelope separator.** `TT` lives inside the
JSON payload, and Chargy reads the payload by tracking the brace depth of the
JSON rather than by splitting the envelope on bars, so a bar in this field
reaches the parser intact. A reader that does split must take the payload
between the **first** and the **last** bar, never by counting them.

**`TT` is not part of the key documents are grouped by.** Documents from before
and after a tariff change belong to one charging session. Grouping by `TT`
split them into two, and since only the first group is returned, every reading
metered under a later tariff was dropped without a word.

The corresponding CTR `IChargingTariff` uses the original `TT` as its `@id`:

| Bonn value | CTR price component |
|------------|---------------------|
| Start fee | `FLAT`, converted from cents to EUR. |
| Energy fee | `ENERGY`, converted to EUR/kWh. |
| Time fee | `TIME`, converted from cents/minute to EUR/hour, with a 60-second step. |
| Blocking fee | `PARKING_TIME`, converted from cents/minute to EUR/hour, with a 60-second step. |

For profile `001`, `Z` is converted to a tariff restriction of
`min_duration = Z * 60` seconds. For profile `002`, the `PARKING_TIME`
component expresses that the blocking price applies after charging has ended.

Chargy exposes the generated tariff through `CTR.chargingTariffs`, and links it
from the charging session through both `tariffId` and `chargingTariffs`.
Unrecognized free-form `TT` strings remain valid tariff identifiers but do not
receive generated tariff elements.

### Charge Point Assignment

Chargy maps the signed `CT`/`CI` assignment into the standard CTR session
fields:

| `CT` | `CI` format | CTR mapping |
|------|-------------|-------------|
| `EVSEID` | EVSE identifier | `chargingSession.EVSEId` |
| `CBIDC` | `<chargeBoxId> <connectorId>` | `chargingSession.chargingStationId` and `chargingSession.ConnectorId` |

An empty `CI` is treated as no assignment. Signed OCMF identifiers take
precedence over conflicting unsigned metadata from a surrounding container;
container identifiers only fill fields that are absent from OCMF.

From OCMF 1.3 onward, `CF` identifies the charge-controller firmware. When a
charging station can be resolved through `CBIDC` or surrounding container
metadata, Chargy maps it to `chargingStation.firmware.version`. The signed `CF`
value takes precedence over a container firmware version and is additionally
retained as `CTR.ocmf.controllerFirmwareVersion`.

From OCMF 1.2 onward, `LC` describes the charging cable used for loss
compensation. Chargy maps it to `chargingSession.Connector.cable` as follows:

| OCMF | `ICable` |
|------|----------|
| `LN` | `lossCompensation` |
| `LI` | `lossCompensationId` |
| `LR` | `resistance` |
| `LU` | `resistanceUnit` |

Existing unsigned cable metadata such as `length` is retained, while the signed
loss-compensation fields take precedence.

## Parsing OCMF documents

The general structure of an OCMF document is the following:

```
OCMF|<payload>|<signature>
```

Our OCMF parser understands OCMF data on a singe line or on multiple lines. Even within the embedded JSON you can use newline characters, e.g. to pretty print the JSON document:

```
OCMF|{"FV":"1.0","GI":"SEAL AG","GS":"1850006a","GV":"1.34","PG":"T9289","MV":"Carlo Gavazzi","MM":"EM340-DIN.AV2.3.X.S1.PF","MS":"******240084S","MF":"B4","IS":true,"IL":"TRUSTED","IF":["OCCP_AUTH"],"IT":"ISO14443","ID":"56213C05","RD":[{"TM":"2019-06-26T08:57:44,337+0000 U","TX":"B","RV":268.978,"RI":"1-b:1.8.0","RU":"kWh","RT":"AC","EF":"","ST":"G"}]}|{"SD":"304402201455BF1082C9EB8B1272D7FA838EB44286B03AC96E8BAFC5E79E30C5B3E1B872022006286CA81AEE0FAFCB1D6A137FFB2C0DD014727E2AEC149F30CD5A7E87619139"}
```

```
OCMF|
{"FV":"1.0","GI":"SEAL AG","GS":"1850006a","GV":"1.34","PG":"T9289","MV":"Carlo Gavazzi","MM":"EM340-DIN.AV2.3.X.S1.PF","MS":"******240084S","MF":"B4","IS":true,"IL":"TRUSTED","IF":["OCCP_AUTH"],"IT":"ISO14443","ID":"56213C05","RD":[{"TM":"2019-06-26T08:57:44,337+0000 U","TX":"B","RV":268.978,"RI":"1-b:1.8.0","RU":"kWh","RT":"AC","EF":"","ST":"G"}]}|
{"SD":"304402201455BF1082C9EB8B1272D7FA838EB44286B03AC96E8BAFC5E79E30C5B3E1B872022006286CA81AEE0FAFCB1D6A137FFB2C0DD014727E2AEC149F30CD5A7E87619139"}
```

```
OCMF|
{
    "FV": "1.0",
    "GI": "SEAL AG",
    "GS": "1850006a",
    "GV": "1.34",
    "PG": "T9289",
    "MV": "Carlo Gavazzi",
    "MM": "EM340-DIN.AV2.3.X.S1.PF",
    "MS": "******240084S",
    "MF": "B4",
    "IS": true,
    "IL": "TRUSTED",
    "IF": [
        "OCCP_AUTH"
    ],
    "IT": "ISO14443",
    "ID": "56213C05",
    "RD": [
        {
            "TM": "2019-06-26T08:57:44,337+0000 U",
            "TX": "B",
            "RV": 268.978,
            "RI": "1-b:1.8.0",
            "RU": "kWh",
            "RT": "AC",
            "EF": "",
            "ST": "G"
        }
    ]
}|
{
    "SD": "304402201455BF1082C9EB8B1272D7FA838EB44286B03AC96E8BAFC5E79E30C5B3E1B872022006286CA81AEE0FAFCB1D6A137FFB2C0DD014727E2AEC149F30CD5A7E87619139"
}
```

Multiple OCMF documents within e.g. a single text document are possible, e.g. for individual signed START and STOP meter values of a charging session. But a single OCMF document having a valid START and STOP meter value and just a single signature can already be a valid charge transparency record (_see also:_ [Limitations](#limitations)):

```
OCMF|<payload1>|<signature1>
OCMF|<payload2>|<signature2>
```

A file can also hold several charging sessions. Chargy orders the documents by
their signed counter `PG` and makes each transaction, from its begin to its end
reading, a session of its own. Documents that cannot be read are not left out
without a notice: the result has the error `OCMF_RECORDS_UNREADABLE`. When
several records are combined, `CTR.ocmf` keeps only the statements that are the
same in all of them.

```
OCMF|
<payload1>|
<signature1>
OCMF|
<payload2>|
<signature2>
```

### Separate public key files

An OCMF document does not contain the public key of its meter. Load the key files
together with the documents, as PEM, as DER or, with `publicKey` in the file name,
in hexadecimal form. Any number of documents and keys can be loaded at once.

- **The signature decides which key belongs to a document.** Chargy tries every
  key. The file names and the order of the files do not matter.
- **One key can serve several documents** of the same meter.
- **When no key fits,** the reading is refused with `Verification_SignatureMismatch`,
  or with the error for an unusable key. When more than one key was tried, it also has
  `Verification_NoSuppliedKeyFits`. Either the right key is missing or the data was
  changed. Nobody can tell the two apart without the right key.
- **Keys from an archive** are only tried on the documents in the same archive.
- **A fitting key is not a trusted one.** It proves that the data was not changed
  since it was signed with this key, not that the key belongs to the meter. See
  [Meter-key evidence](../Usage.md#meter-key-evidence).

The effort is limited: when the number of keys times the number of documents is
above 2,000 (`MAX_KEY_ATTEMPTS`), only the key with the name of the document is
used, such as `a_publicKey.txt` for `a.ocmf`.

An unusable key is not reported as an invalid signature:

| Key | Status | Error |
|-----|--------|-------|
| can be read, but not used for this algorithm | `InvalidPublicKey` | `Verification_PublicKeyDecodingFailed` |
| text in no known encoding | `UnknownPublicKeyFormat` | `Verification_PublicKeyDecodingFailed` |
| empty or missing | `PublicKeyNotFound` | none |

The same goes for a signature that cannot be checked:

| Signature | Status | Error |
|-----------|--------|-------|
| unknown algorithm `SA` or encoding `SE` | `UnknownSignatureFormat` | `Verification_UnknownSignatureFormat` |
| cannot be read | `InvalidSignature` | `Verification_SignatureMalformed` |

The signature data `SD` has to be a text that can be read completely in its encoding:

- **Hexadecimal**, also when `SE` is missing or empty: an even number of digits in
  capital or small letters. White space at the beginning and at the end is ignored.
- **Base64** (`SE` is `base64`): the characters of RFC 4648 section 4 with the padding
  `=`. White space is ignored everywhere, so the text may have several lines.
- White space is a space, tab, carriage return or line feed. A composite signature
  must not contain any.

Anything else cannot be read, even when the rest would be a valid signature: other
characters, a single digit at the end, Base64 without its padding or with the
characters `-` and `_`, or a list of bytes instead of a text. The details of such a
reading show the signature only within the plain text.


## Differences to the Specification

1. The specification defines that the `|` separator must not appear within the OCMF payload or signature sections. Despite this, Chargy is cautious about relying on vendors to remember this rule, particularly since the `|` character frequently appears in the free text section of charging tariffs. As a precaution, Chargy employs a stateful parser capable of handling the `|` character within the OCMF payload and signature sections.

2. The specification isn't clear on the correct handling of an empty `Identification Flags` (`IF`) property. Although the _Identification Flags_ array is __optional__, the expectation is that if it's empty, it should be sent as such rather than being omitted. However, it appears that vendors tend to remove this property altogether when it's empty. Therefore Chargy has to tread this property as ___optional___ when parsing OCMF documents.

3. The specification includes `ECDSA-secp384r1-SHA256` and `ECDSA-brainpool384r1-SHA256` algorithms. However, within the cryptographic community, there's a consensus that pairing these elliptic curves with the `SHA256` hash algorithm is not as secure as advertised. The concern arises because the 256-bit output of SHA256 is significantly smaller than the 384-bit block size of the ECC algorithms making the hash algorithm the weakest part of the entire algorithm. Chargy has implemented these algorithms to maintain interoperability, but it also supports the more secure pairings of `ECDSA-secp384r1-SHA384` and `ECDSA-brainpool384r1-SHA384` to address these severe security concerns.

4. `ISO 15118-20` specifies `SHA512` and `secp521r1` as the standard algorithms. Given this standard, it is reasonable to also support these algorithms in the context of the calibration law. Consequently, Chargy extends the OCMF specification to include `ECDSA-secp521r1-SHA512` signatures.

5. Chargy additionally defines algorithm-agile OCMF extensions for modern Edwards-curve and post-quantum signatures. These identifiers are not part of the upstream OCMF specification:

   | `SA` identifier | Public key | Signature | Signed input |
   | --- | ---: | ---: | --- |
   | `EdDSA-Ed25519` | 32 bytes | 64 bytes | Original OCMF payload bytes |
   | `EdDSA-Ed448` | 57 bytes | 114 bytes | Original OCMF payload bytes |
   | `ML-DSA-44` | 1312 bytes | 2420 bytes | Original OCMF payload bytes |
   | `ML-DSA-65` | 1952 bytes | 3309 bytes | Original OCMF payload bytes |
   | `ML-DSA-87` | 2592 bytes | 4627 bytes | Original OCMF payload bytes |

   The signature uses `SM: "application/octet-stream"`; `SD` contains the raw signature bytes encoded according to `SE` (`hex` or `base64`). OCMF verification receives the public keys as raw encoded bytes. EdDSA and ML-DSA sign the exact original OCMF payload directly using their standardized internal message processing, so Chargy does not apply an additional external digest.

   Deterministically re-signed examples based on the payload of `BET_TariffTextExtension/001/001-01.ocmf` are included as `001-01_Ed25519.ocmf`, `001-01_Ed448.ocmf`, and `001-01_ML-DSA-65.ocmf`. Each example has both a `*.publicKey.hex` raw-key fixture and a standards-compliant `*.publicKey.pem` SubjectPublicKeyInfo representation. Ed25519 and Ed448 use the algorithm identifiers defined by RFC 8410; ML-DSA uses the identifiers and raw-key BIT STRING encoding defined by RFC 9881. AlgorithmIdentifier parameters are absent in all three formats.

### Hybrid OCMF signatures

Chargy verifies the following **OCMF extensions**. The `SA` identifiers
select [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) composite
signatures. These identifiers are specific to Chargy’s OCMF profile.

| OCMF `SA` | Post-quantum component | Classical component | Payload prehash |
|---|---|---|---|
| `MLDSA44-Ed25519-SHA512` | ML-DSA-44 | Ed25519 | SHA-512 |
| `MLDSA65-Ed25519-SHA512` | ML-DSA-65 | Ed25519 | SHA-512 |
| `MLDSA65-ECDSA-P384-SHA512` | ML-DSA-65 | ECDSA P-384/SHA-384 | SHA-512 |
| `MLDSA87-ECDSA-P384-SHA512` | ML-DSA-87 | ECDSA P-384/SHA-384 | SHA-512 |
| `MLDSA87-Ed448-SHAKE256` | ML-DSA-87 | Ed448 | SHAKE256, 64 bytes |

Both components must verify over the same domain-separated representative
of the **original UTF-8 OCMF payload**, with an empty application context.
The composite key and signature each place the ML-DSA bytes first. The
classical component uses raw EdDSA or an uncompressed P-384 point and a DER
ECDSA signature. Encode `SD` as hex or Base64 according to `SE`.
The verifier rejects a missing, invalid or substituted component.

Direct OCMF verification and explicitly authorized meter-key bindings
support all five profiles. Standalone P-521 uses `SA=ECDSA-secp521r1-SHA512`
and the meter-key algorithm `ECDSA-secp521r1`. Keys of older meters use
`ECDSA-secp192k1` and `ECDSA-secp192r1`, always with SHA-256. Their sessions
get the warning `Verification_OutdatedCryptography`.

Since WWCP/POI 0.8.0, [current and historical inclusion proofs](../VerificationReport.md#hybrid-meter-key-evidence)
can authorize the complete composite key for a meter. The identifier is
SHA-256 over the entire DER SubjectPublicKeyInfo, including the algorithm OID
and both public keys in order. Separate authorizations for the two components
never establish authority for their combination.


## Limitations

1. OCMF defines a container format designed to encapsulate multiple meter values, rather than focusing on individual signed meter values. Consequently, the OCMF signature serves to authenticate the entire container of meter values as a single entity, ___even when the individual meter values have very different timestamps___, instead of validating each meter value independently. This distinction has significant implications for its integration within EV roaming protocols such as OICP or OCPI. These protocols require that each charging session explicitly provides a START and STOP meter value, with each being digitally signed independently. Also for security reasons it is recommended not to group meter values of very different timestamps within a single OCMF document!

2. As OCMF does not define a __canonical format__ for the JSON serialization of the payload, we have to use the original payload _(ocmfRAWPayload)_ for calculating the signature. This means that non-functional JSON whitespaces can break the signature calculation and therefore inhibit a meaningful interoperability of the signature verification process with other data formats! While Chargy is capable of converting between the OCMF format and other Charge Transparency Formats, this conversion is only possible if the original digital signature was created using the canonical JSON representation of the OCMF payload.  This is a ___major design flaw___ in the OCMF standard!    
Some vendors for instance use a JSON serialization format like `OCMF|{"FV" : "1.0", "GI" : "SEAL AG", ...`.
This practice results in the previously mentioned interoperability issues. 
