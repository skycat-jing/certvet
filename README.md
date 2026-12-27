# certvet

Static review of X.509 certificate files without contacting any server. It
reads PEM bundles and DER files, decodes the certificate with a small built-in
ASN.1 reader, and points at the things that quietly go wrong in a certificate
inventory: expired or soon-to-expire leaves, SHA-1 and MD5 signatures, RSA
keys under 2048 bits, P-192/P-224 curves, DSA keys, leaf validity longer than
398 days, a CA that cannot sign certificates, wildcard SANs, a leaf without a
SAN or keyUsage, and self-signed leaves.

Standard library only. No OpenSSL command line, no `cryptography` package.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `cert-expired` | high | `notAfter` is before the evaluation time. |
| `weak-signature-algorithm` | high | Signed with MD2, MD5 or SHA-1. |
| `rsa-key-too-small` | high | RSA key is smaller than 2048 bits (adjust with `--min-rsa-bits`). |
| `cert-not-yet-valid` | medium | `notBefore` is in the future. |
| `cert-expiring-soon` | medium | Expires within `--warn-days` (default 30). |
| `weak-ec-curve` | medium | EC key uses P-192, P-224, secp192k1 or secp224k1. |
| `dsa-key` | medium | DSA public key. |
| `validity-too-long` | medium | Leaf certificate valid for more than 398 days (CA/B Forum limit). |
| `ca-without-keycert-sign` | medium | `CA:TRUE` but keyUsage has no `keyCertSign`. |
| `wildcard-san` | low | SAN contains a `*.` DNS name. |
| `missing-san` | low | Leaf certificate has no subjectAltName entries. |
| `missing-key-usage` | low | Leaf certificate has no keyUsage extension. |
| `self-signed-leaf` | low | Leaf certificate has the same issuer and subject. |

CA certificates (`basicConstraints CA:TRUE`) are exempt from the leaf-only
rules (`validity-too-long`, `missing-san`, `missing-key-usage`,
`self-signed-leaf`).

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m certvet --help
```

## Usage

```console
$ certvet /etc/ssl/certs
$ certvet fullchain.pem
$ certvet bundle.pem --format json
$ certvet certs/ --fail-on medium --warn-days 45
$ certvet old.pem --now 2026-12-27T00:00:00Z
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--warn-days N` - report certificates expiring within N days. Default `30`.
- `--min-rsa-bits N` - minimum accepted RSA key size. Default `2048`.
- `--now ISO8601` - evaluate expiry against this time instead of the current UTC
  time. Useful for reproducible reports.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable certificate.

A file may hold a single certificate or a PEM bundle; every
`BEGIN CERTIFICATE` block is checked on its own and reported with the line
number it starts on. Files with a `.pem`, `.crt`, `.cer`, `.cert` or `.der`
suffix are picked up when a directory is given. Raw DER files are accepted too.

## Example

`examples/` holds an expired legacy certificate (`expired_weak.pem`: RSA 1024,
SHA-1, wildcard SAN, no keyUsage), a clean leaf (`clean_rsa.pem`) and one that
expires on 2027-01-05 (`expiring.pem`).

```console
$ certvet examples --now 2026-12-27T00:00:00Z
HIGH expired_weak.pem:1           cert-expired
       expired on 2025-06-01T00:00:00Z (574 day(s) ago)
       subject: legacy.example.com
HIGH expired_weak.pem:1           rsa-key-too-small
       RSA key is 1024 bits (minimum 2048)
       subject: legacy.example.com
HIGH expired_weak.pem:1           weak-signature-algorithm
       signed with sha1WithRSA
       subject: legacy.example.com
MED  expiring.pem:1               cert-expiring-soon
       expires on 2027-01-05T00:00:00Z (in 9 day(s), warning window 30)
       subject: soon.example.com
LOW  expired_weak.pem:1           missing-key-usage
       leaf certificate has no keyUsage extension
       subject: legacy.example.com
LOW  expired_weak.pem:1           wildcard-san
       wildcard DNS name in SAN: *.example.com
       subject: legacy.example.com

summary: 3 high, 1 medium, 2 low in 3 certificate(s) from 3 file(s)
$ echo $?
1
```

```console
$ certvet examples/clean_rsa.pem --now 2026-12-27T00:00:00Z
certvet: no findings in 1 certificate(s) from 1 file(s)
```

## Limits

certvet checks one certificate at a time. It does not verify signatures, build
or validate a chain, check revocation (CRL/OCSP), parse CSRs or private keys,
or talk to a directory service. Use it as a first pass over a certificate
bundle or an inventory dump; confirm trust with your TLS stack.

The parser covers what these checks need: version, serial, signature
algorithm, validity, subject CN/O, public key algorithm and size, SAN,
basicConstraints, keyUsage and extendedKeyUsage. Unusual encodings raise a
clear error for that file and the rest of the run continues.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

The fixtures in `tests/fixtures/` are throwaway certificates generated with a
test CA for this repository; none of the keys are used anywhere.
