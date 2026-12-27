"""X.509 certificate parsing for certvet, built on the small DER reader."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from .der import (
    DerError,
    decode_bit_string,
    decode_boolean,
    decode_integer,
    decode_oid,
    parse_children,
    read_tlv,
)

PEM_BLOCK = re.compile(
    r"-----BEGIN (X509 |TRUSTED )?CERTIFICATE-----\r?\n(.*?)\r?\n-----END (?:X509 |TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


class CertificateError(ValueError):
    pass


SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.2": "md2WithRSA",
    "1.2.840.113549.1.1.4": "md5WithRSA",
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.14": "sha224WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

PUBLIC_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
}

CURVES = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

KEY_USAGE_BITS = [
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
]

EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
}

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
OID_COMMON_NAME = "2.5.4.3"
OID_ORGANIZATION = "2.5.4.10"


@dataclass
class Certificate:
    version: int
    serial: int
    signature_oid: str
    signature_name: str
    not_before: datetime
    not_after: datetime
    key_type: str
    key_bits: int
    curve_name: str = ""
    san_dns: List[str] = field(default_factory=list)
    san_ips: List[str] = field(default_factory=list)
    san_other: int = 0
    is_ca: bool = False
    key_usage: Optional[List[str]] = None
    extended_key_usage: Optional[List[str]] = None
    common_name: str = ""
    organization: str = ""
    self_signed: bool = False
    line: int = 0

    @property
    def label(self) -> str:
        if self.common_name:
            return self.common_name
        if self.organization:
            return self.organization
        return f"serial {self.serial:x}"


def _parse_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii", errors="replace").strip()
    if tag == 0x17:  # UTCTime
        if not text.endswith("Z") or len(text) < 11:
            raise CertificateError("unsupported UTCTime format")
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    elif tag == 0x18:  # GeneralizedTime
        if not text.endswith("Z") or len(text) < 13:
            raise CertificateError("unsupported GeneralizedTime format")
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise CertificateError("unexpected time tag")
    month = int(rest[0:2])
    day = int(rest[2:4])
    hour = int(rest[4:6])
    minute = int(rest[6:8])
    second = int(rest[8:10])
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def _parse_name(raw: bytes) -> Tuple[str, str]:
    """Return (commonName, organization) from a DER-encoded Name."""
    common_name = ""
    organization = ""
    try:
        rdns = parse_children(raw)
        for _set_tag, set_value in rdns:
            for _seq_tag, attr in parse_children(set_value):
                parts = parse_children(attr)
                if len(parts) < 2:
                    continue
                oid = decode_oid(parts[0][1])
                text = parts[1][1].decode("utf-8", errors="replace")
                if oid == OID_COMMON_NAME and not common_name:
                    common_name = text
                elif oid == OID_ORGANIZATION and not organization:
                    organization = text
    except DerError:
        pass
    return common_name, organization


def _parse_key(spki_value: bytes) -> Tuple[str, int, str]:
    """Return (key_type, key_bits, curve_name) from SubjectPublicKeyInfo."""
    parts = parse_children(spki_value)
    if len(parts) < 2:
        raise CertificateError("truncated SubjectPublicKeyInfo")
    alg_parts = parse_children(parts[0][1])
    key_oid = decode_oid(alg_parts[0][1])
    key_type = PUBLIC_KEY_ALGORITHMS.get(key_oid, key_oid)
    _unused, key_bytes = decode_bit_string(parts[1][1])

    curve_name = ""
    bits = 0
    if key_type == "RSA":
        try:
            _seq_tag, seq_value, _ = read_tlv(key_bytes, 0)
            rsa_parts = parse_children(seq_value)
            modulus = decode_integer(rsa_parts[0][1])
            bits = abs(modulus).bit_length()
        except (DerError, IndexError):
            bits = 0
    elif key_type == "EC":
        if len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
            curve_oid = decode_oid(alg_parts[1][1])
            curve_name = CURVES.get(curve_oid, curve_oid)
        bits = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521}.get(curve_name, 0)
    elif key_type == "DSA":
        try:
            if len(alg_parts) > 1 and alg_parts[1][0] == 0x30:
                params = parse_children(alg_parts[1][1])
                bits = decode_integer(params[0][1]).bit_length()
        except (DerError, IndexError):
            bits = 0
    elif key_type in ("Ed25519", "X25519"):
        bits = 256
    elif key_type in ("Ed448", "X448"):
        bits = 456
    return key_type, bits, curve_name


def _parse_extensions(ext_value: bytes) -> Tuple[bool, Optional[List[str]], Optional[List[str]], List[str], List[str], int]:
    """Parse the Extensions wrapper and return the fields certvet cares about."""
    is_ca = False
    key_usage: Optional[List[str]] = None
    extended_key_usage: Optional[List[str]] = None
    san_dns: List[str] = []
    san_ips: List[str] = []
    san_other = 0

    seq_tag, seq_value, _ = read_tlv(ext_value, 0)
    if seq_tag != 0x30:
        raise CertificateError("extensions wrapper is not a SEQUENCE")
    for _tag, ext in parse_children(seq_value):
        parts = parse_children(ext)
        if len(parts) < 2:
            continue
        oid = decode_oid(parts[0][1])
        extn_value = parts[-1][1]
        if oid == OID_BASIC_CONSTRAINTS:
            try:
                _bc_tag, bc_value, _ = read_tlv(extn_value, 0)
                inner = parse_children(bc_value)
                if inner and inner[0][0] == 0x01:
                    is_ca = decode_boolean(inner[0][1])
            except DerError:
                pass
        elif oid == OID_KEY_USAGE:
            try:
                _ku_tag, ku_value, _ = read_tlv(extn_value, 0)
                _unused, bits = decode_bit_string(ku_value)
                names: List[str] = []
                for index, name in enumerate(KEY_USAGE_BITS):
                    byte_index = index // 8
                    if byte_index >= len(bits):
                        break
                    if bits[byte_index] & (0x80 >> (index % 8)):
                        names.append(name)
                key_usage = names
            except DerError:
                pass
        elif oid == OID_EXT_KEY_USAGE:
            try:
                _seq_tag, eku_value, _ = read_tlv(extn_value, 0)
                extended_key_usage = [EKU_NAMES.get(decode_oid(v), decode_oid(v)) for _t, v in parse_children(eku_value)]
            except DerError:
                pass
        elif oid == OID_SUBJECT_ALT_NAME:
            try:
                _seq_tag, san_value, _ = read_tlv(extn_value, 0)
                for tag, value in parse_children(san_value):
                    if tag == 0x82:
                        san_dns.append(value.decode("ascii", errors="replace"))
                    elif tag == 0x87:
                        san_ips.append(value.hex())
                    else:
                        san_other += 1
            except DerError:
                pass
    return is_ca, key_usage, extended_key_usage, san_dns, san_ips, san_other


def parse_certificate(der: bytes) -> Certificate:
    """Parse one DER-encoded X.509 certificate."""
    try:
        outer_tag, outer_value, _ = read_tlv(der, 0)
        if outer_tag != 0x30:
            raise CertificateError("certificate is not a SEQUENCE")
        top = parse_children(outer_value)
        if len(top) < 3 or top[0][0] != 0x30:
            raise CertificateError("certificate does not have three parts")
        tbs = parse_children(top[0][1])

        index = 0
        version = 1
        if tbs and tbs[0][0] == 0xA0:
            version = decode_integer(parse_children(tbs[0][1])[0][1]) + 1
            index = 1
        if len(tbs) < index + 6:
            raise CertificateError("truncated TBSCertificate")

        serial = decode_integer(tbs[index][1])
        issuer_raw = tbs[index + 2][1]
        validity_parts = parse_children(tbs[index + 3][1])
        not_before = _parse_time(validity_parts[0][0], validity_parts[0][1])
        not_after = _parse_time(validity_parts[1][0], validity_parts[1][1])
        subject_raw = tbs[index + 4][1]
        key_type, key_bits, curve_name = _parse_key(tbs[index + 5][1])

        sig_parts = parse_children(top[1][1])
        signature_oid = decode_oid(sig_parts[0][1])

        is_ca = False
        key_usage: Optional[List[str]] = None
        extended_key_usage: Optional[List[str]] = None
        san_dns: List[str] = []
        san_ips: List[str] = []
        san_other = 0
        for tag, value in tbs[index + 6:]:
            if tag == 0xA3:
                (is_ca, key_usage, extended_key_usage, san_dns, san_ips, san_other) = _parse_extensions(value)

        common_name, organization = _parse_name(subject_raw)
        return Certificate(
            version=version,
            serial=serial,
            signature_oid=signature_oid,
            signature_name=SIGNATURE_ALGORITHMS.get(signature_oid, signature_oid),
            not_before=not_before,
            not_after=not_after,
            key_type=key_type,
            key_bits=key_bits,
            curve_name=curve_name,
            san_dns=san_dns,
            san_ips=san_ips,
            san_other=san_other,
            is_ca=is_ca,
            key_usage=key_usage,
            extended_key_usage=extended_key_usage,
            common_name=common_name,
            organization=organization,
            self_signed=issuer_raw == subject_raw,
        )
    except (DerError, IndexError, ValueError) as exc:
        if isinstance(exc, CertificateError):
            raise
        raise CertificateError(str(exc)) from exc


def parse_pem(text: str) -> List[Tuple[bytes, int]]:
    """Return (der, start_line) for every certificate PEM block in text."""
    blocks: List[Tuple[bytes, int]] = []
    for match in PEM_BLOCK.finditer(text):
        body = "".join(match.group(2).split())
        line = text.count("\n", 0, match.start()) + 1
        try:
            der = base64.b64decode(body, validate=True)
        except ValueError as exc:
            raise CertificateError(f"line {line}: invalid base64: {exc}") from exc
        blocks.append((der, line))
    return blocks
