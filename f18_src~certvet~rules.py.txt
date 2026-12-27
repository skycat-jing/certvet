"""Rules for certvet: certificate hygiene checks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .x509 import Certificate

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "cert-expired": "high",
    "weak-signature-algorithm": "high",
    "rsa-key-too-small": "high",
    "cert-not-yet-valid": "medium",
    "cert-expiring-soon": "medium",
    "weak-ec-curve": "medium",
    "dsa-key": "medium",
    "validity-too-long": "medium",
    "ca-without-keycert-sign": "medium",
    "wildcard-san": "low",
    "missing-san": "low",
    "missing-key-usage": "low",
    "self-signed-leaf": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

WEAK_SIGNATURES = {
    "md2WithRSA",
    "md5WithRSA",
    "sha1WithRSA",
    "ecdsa-with-SHA1",
    "dsa-with-SHA1",
}

WEAK_CURVES = {"P-192", "P-224", "secp192k1", "secp224k1"}

# Public TLS certificates may not be valid for more than 398 days (CA/B Forum).
MAX_LEAF_VALIDITY_DAYS = 398
MIN_RSA_BITS = 2048


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, cert: Certificate) -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=cert.line,
        subject=cert.label,
    )


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def analyse_certificate(
    cert: Certificate,
    now: Optional[datetime] = None,
    warn_days: int = 30,
    min_rsa_bits: int = MIN_RSA_BITS,
) -> List[Finding]:
    if now is None:
        now = datetime.now(timezone.utc)
    findings: List[Finding] = []

    if now > cert.not_after:
        days = (now - cert.not_after).days
        findings.append(_finding("cert-expired", f"expired on {_iso(cert.not_after)} ({days} day(s) ago)", cert))
    elif now < cert.not_before:
        findings.append(_finding("cert-not-yet-valid", f"not valid until {_iso(cert.not_before)}", cert))
    elif (cert.not_after - now).total_seconds() <= warn_days * 86400:
        days = max(0, (cert.not_after - now).days)
        findings.append(
            _finding(
                "cert-expiring-soon",
                f"expires on {_iso(cert.not_after)} (in {days} day(s), warning window {warn_days})",
                cert,
            )
        )

    if cert.signature_name in WEAK_SIGNATURES:
        findings.append(
            _finding("weak-signature-algorithm", f"signed with {cert.signature_name}", cert)
        )

    if cert.key_type == "RSA" and cert.key_bits and cert.key_bits < min_rsa_bits:
        findings.append(
            _finding("rsa-key-too-small", f"RSA key is {cert.key_bits} bits (minimum {min_rsa_bits})", cert)
        )

    if cert.key_type == "EC" and cert.curve_name in WEAK_CURVES:
        findings.append(_finding("weak-ec-curve", f"EC curve {cert.curve_name} is too small", cert))

    if cert.key_type == "DSA":
        findings.append(_finding("dsa-key", f"DSA key is {cert.key_bits} bits; DSA is deprecated", cert))

    if not cert.is_ca:
        days = (cert.not_after - cert.not_before).days
        if days > MAX_LEAF_VALIDITY_DAYS:
            findings.append(
                _finding(
                    "validity-too-long",
                    f"leaf certificate is valid for {days} days (maximum {MAX_LEAF_VALIDITY_DAYS})",
                    cert,
                )
            )

    if cert.is_ca and cert.key_usage is not None and "keyCertSign" not in cert.key_usage:
        findings.append(
            _finding(
                "ca-without-keycert-sign",
                "CA certificate keyUsage does not include keyCertSign",
                cert,
            )
        )

    if any(name.startswith("*.") for name in cert.san_dns):
        wildcards = ", ".join(name for name in cert.san_dns if name.startswith("*."))
        findings.append(_finding("wildcard-san", f"wildcard DNS name in SAN: {wildcards}", cert))

    if not cert.is_ca and not cert.san_dns and not cert.san_ips and cert.san_other == 0:
        findings.append(_finding("missing-san", "leaf certificate has no subjectAltName entries", cert))

    if not cert.is_ca and cert.key_usage is None:
        findings.append(_finding("missing-key-usage", "leaf certificate has no keyUsage extension", cert))

    if not cert.is_ca and cert.self_signed:
        findings.append(_finding("self-signed-leaf", "leaf certificate is self-signed and not publicly trusted", cert))

    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )
