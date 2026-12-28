# Security Policy

The following document gives you an overview of the security policy of the ChargyCore library (`@open-charging-cloud/chargy-core`).

## Supported Versions

The following versions are actively supported for security updates:

| Version   | Supported          |
| --------- | ------------------ |
| >= 0.28.0 | :white_check_mark: |
| < 0.28.0  | :x:                |

Versions before 0.28.0 do not compare every reading shown by a charge
transparency record read as JSON with its signed data. An edited record can
therefore show another unit, scale, time or meter, and for ChargePoint also
another value, as validly signed. In OCMF sessions this applies to the value of
the last reading when its signed document was removed. A calibration certificate
(DCC) can also stall these versions for minutes.
Versions before 0.23.0 take the station reading uncertainty and the declared
cable and OBC loss estimates for EV reconciliation from the unsigned charge
transparency record, so an edited record can set the reconciliation verdict.
Versions before 0.22.2 also take the verification status an EDL40 or PCDF
document carries in a charge transparency record read as JSON at face value,
and do not compare a BSM reading's displayed value with its signed RCR in such
a record. A forged record can therefore show a changed meter value as validly
signed. Versions before 0.21.1 do the same for OCMF sessions, even without any
signature. See [`CHANGELOG.md`](CHANGELOG.md), 0.28.0, 0.23.0, 0.22.2 and 0.21.1.
Please upgrade to 0.28.0 or later.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, please use GitHub's private vulnerability reporting ("Report a vulnerability" in the Security tab of this repository) or send an encrypted report via email to `info@graphdefined.com` (PGP Key ID `0xC6CBE6A4`, Fingerprint `3CD0 09F4 0008 616A 91D0 7646 2DD3 B48B C6CB E6A4`).

Please include as much detail as possible to help reproduce and assess the issue (affected format or module, minimal input sample, expected vs. actual behavior).

Vulnerabilities will be fixed as soon as possible, but remember that the transparency software built on this library has to be certified by German regulators (e.g. PTB) to remain a lawful software under the German calibration law (*Eichrecht*). Release and certification cycles can take days, weeks, or months.
