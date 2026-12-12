# XML Containers

Beside the SAFE e.V. XML container there is another XML container without any namespaces. Unfortunately the creator/maintainer of this format is unknown, therefore it is currently not known which of the following properties of the data format are *mandatory* and which are *optional*.

## Single Meter Value Version

This single-value example illustrates the encoding. ChargyCore requires a
multi-value session for the EDL XML profile described below.

This XML data structure seems to be send via e.g. `OCPI` within the `signed_data` -> `signed_values` JSON array. In case of `OCPI` a lot of data is therefore redundant.

```
<?xml version="1.0" encoding="UTF-8" ?>
<signedMeterValue>
    <publicKey encoding="base64">wicwx2PPIlghxs5u/0K7DaYQmRo0XR2rpU8/OK+RyHTruvnTjll92gKkRfLmQIPc</publicKey>
    <meterValueSignature encoding="base64">GKC2AzlJPmYz8mhzf+BPesislFn+K3hbeCqtF50NLyy++p81QZ47iUdNO+pEJ41dAl8=</meterValueSignature>
    <signatureMethod>ECDSA192SHA256</signatureMethod>
    <encodingMethod>EDL</encodingMethod>
    <encodedMeterValue encoding="base64">CQFFTUgAAJZV1F7uV2MIjDnwAncCAAABAAERAP8e//+udQMAAAAAAl8EOyX6GG2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF3uV2MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</encodedMeterValue>
</signedMeterValue>
```

## Multiple Meter Value Version

ChargyCore implements the narrow profile observed in this example. The root
must be a namespace-free `signedMeterValues` with at least two direct
`signedMeterValue` children. Each entry supplies the five fields shown here.
The binary fields accept canonical base64 or hex with XML whitespace.
The methods are `EDL` and `ECDSA192SHA256`. SAFE XML and EDL40 SML have
separate decoders.

The public key contains the two 24-byte P-192 coordinates. The signature
contains 24-byte r and s followed by the two logbook bytes at offsets 39–40.
The trailing bytes must match. EMHCrypt01 verifies SHA-256 truncated to
192 bits over all 320 bytes. Offsets 41–168 are the full binary authorization
field, exposed as hex under the distinct `EDL-XML+json` session context.
Bytes 173–319 must be zero. The meter, key, OBIS register, scale, unit
(code 30), authorization and authorization time must agree across the session.

The explicit zero offset preserves the meter's wall-clock count for
reconstruction. The meter supplies no time zone. The derived session identifier
uses the meter and page numbers. Neither it nor the empty station identifier
establishes station identity. The included key alone cannot authorize a meter.
Two signatures alone do not prove a complete charging session.
The [regression vector](../../tests/fixtures/format-audit/edl.xml) is a copy
of this example. Node/OpenSSL checks the original binary messages independently.

This XML data structure seems to be provided by some CPOs and EMPs within their user portals and combines at least the start and stop metering value.

```
<?xml version="1.0" encoding="UTF-8" ?>
<signedMeterValues>
    <signedMeterValue>
        <publicKey encoding="base64">wicwx2PPIlghxs5u/0K7DaYQmRo0XR2rpU8/OK+RyHTruvnTjll92gKkRfLmQIPc</publicKey>
        <meterValueSignature encoding="base64">GKC2AzlJPmYz8mhzf+BPesislFn+K3hbeCqtF50NLyy++p81QZ47iUdNO+pEJ41dAl8=</meterValueSignature>
        <signatureMethod>ECDSA192SHA256</signatureMethod>
        <encodingMethod>EDL</encodingMethod>
        <encodedMeterValue encoding="base64">CQFFTUgAAJZV1F7uV2MIjDnwAncCAAABAAERAP8e//+udQMAAAAAAl8EOyX6GG2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF3uV2MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</encodedMeterValue>
    </signedMeterValue>
    <signedMeterValue>
        <publicKey encoding="base64">wicwx2PPIlghxs5u/0K7DaYQmRo0XR2rpU8/OK+RyHTruvnTjll92gKkRfLmQIPc</publicKey>
        <meterValueSignature encoding="base64">jZgwXdnaNOyfXIoGt0Loixv3LJ09LVK6LBi3k3ta1dihx4nH6SL8CaRVYSIWVLa/Al8=</meterValueSignature>
        <signatureMethod>ECDSA192SHA256</signatureMethod>
        <encodingMethod>EDL</encodingMethod>
        <encodedMeterValue encoding="base64">CQFFTUgAAJZV1LAKWGMI3VXwAngCAAABAAERAP8e/0kQeQMAAAAAAl8EOyX6GG2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF3uV2MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</encodedMeterValue>
    </signedMeterValue>
</signedMeterValues>
```
