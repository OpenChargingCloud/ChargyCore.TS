# Offline time vectors

The base is a signed VEP containing the Alfen negative-scale fixture. The ES384
manifest key uses the public test scalar from `tests/TimeQuorum.tests.ts`.
Both requests are the exact canonical output of `timeRoundBytes` for this base,
empty targets and no previous rounds. Keep the JSON bytes without a trailing
newline. OpenSSL 3.5.9 produced both independent time responses. The example
certificates are self-signed, restricted to timestamping and trusted only for
these tests. Neither private TSA key is part of the repository.

`endorsing-tsa.der` is a third self-signed P-256 leaf of the same profile. Its
private key is the public test scalar of 32 bytes `0x0b` from
`tests/EvidenceEndorsements.tests.ts`, which signs an endorsement with it to
show that such a TSA is rejected as time authority. It issued no tokens.
OpenSSL 3.5.9 produced it from that scalar:

```sh
printf '30310201010420%sa00a06082a8648ce3d030107' "$(printf '0b%.0s' $(seq 32))" | xxd -r -p > key.der
openssl ec -inform DER -in key.der -out key.pem
openssl req -x509 -new -key key.pem -config tsa.cnf -sha256 -not_before 20261217000000Z \
    -not_after 20361217000000Z -set_serial 0x0b0b0b0b -outform DER -out endorsing-tsa.der
```

`tsa.cnf` sets `CN = ChargyEndorsingTestTSA`, `basicConstraints = critical,CA:FALSE`,
`keyUsage = critical,digitalSignature`, `extendedKeyUsage = critical,timeStamping`
and `subjectKeyIdentifier = hash`. ECDSA makes every run produce different
signature bytes.

| Input | Query digest | Signature | Signed accuracy | Outward bound |
| --- | --- | --- | --- | --- |
| `request.json` | SHA-384 | RSA-2048 with SHA-256 | 500 ms + 1 µs | 501 ms |
| `ec-request.json` | SHA-512 | P-256 with SHA-256 | 1 s + 20 ms | 1020 ms |

Run from this directory with a temporary output directory. Both commands
must print `Verification: OK` when the test leaves are valid. The SHA-384
query generated with `openssl ts -query -data request.json -sha384 -no_nonce -cert`
must match `request.tsq` byte for byte.

```sh
tmp=$(mktemp -d)
openssl x509 -inform DER -in tsa.der -out "$tmp/tsa.pem"
openssl ts -verify -data request.json -in response.tsr -CAfile "$tmp/tsa.pem"
openssl x509 -inform DER -in ec-tsa.der -out "$tmp/ec-tsa.pem"
openssl ts -verify -data ec-request.json -in ec-response.tsr -CAfile "$tmp/ec-tsa.pem"
```

The test policy OID is `1.2.3.4.1`. Both responses use SHA-256 for
SigningCertificateV2. To inspect the time, serial, TSA name and imprint use
`openssl ts -reply -in response.tsr -text`. The library also accepts the
standalone CMS token from `openssl ts -reply -in response.tsr -token_out`.
A fresh issuance has different time and signature bytes.
