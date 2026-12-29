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

## How a Fix is Released

A commit in this public repository reveals the problem it solves. Users need a fixed version before the details are known, so a security fix is released in this order:

1. **Assess.** Reproduce the problem on the latest release and determine the affected versions, formats and applications. State what an attacker needs, and whether loading an original file of a manufacturer is affected or only an edited charge transparency record.
2. **Fix in private.** Work in the temporary private fork of a draft GitHub advisory, or in a local branch that is not pushed. Check whether ChargyCore.NET and ChargyCore.RS have the same problem and tell their maintainers in private.
3. **Publish the library.** Push the commit and the tag together with the release on npm. The changelog names the affected formats, the severity and the fixed version, but no instructions and no test data that reproduce the problem.
4. **Publish the applications.** Release Chargy GUI and the web, desktop and mobile applications with the fixed library.
5. **Publish the details.** Publish the advisory with the affected version range, and request a CVE if one is justified. Add the regression tests with their manipulated files, and complete the changelog and the table above.

Steps 3 to 5 should follow each other within days. If a problem is already public or exploited, publish the advisory at once and name a workaround.

For problems that do not endanger the result of a verification, the normal release process is sufficient.

Vulnerabilities will be fixed as soon as possible, but remember that the transparency software built on this library has to be certified by German regulators (e.g. PTB) to remain a lawful software under the German calibration law (*Eichrecht*). Release and certification cycles can take days, weeks, or months.
