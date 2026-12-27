import os
import unittest
from datetime import datetime, timezone

from certvet.rules import RULE_SEVERITY, analyse_certificate, sort_findings
from certvet.x509 import Certificate, parse_certificate, parse_pem

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)

COMMON_NAMES = {
    "clean_rsa": "clean.example.com",
    "clean_ec": "ec.example.com",
    "expired_weak": "legacy.example.com",
    "notyet": "future.example.com",
    "expiring": "soon.example.com",
    "long_validity": "long.example.com",
    "ca_no_keycertsign": "Broken CA",
    "ca_ok": "Good CA",
    "missing_san": "noname.example.com",
    "weak_curve": "weakcurve.example.com",
    "dsa": "dsa.example.com",
    "selfsigned": "self.example.com",
}


def load(name):
    with open(os.path.join(FIXTURES, "certs.pem"), "r", encoding="utf-8") as handle:
        text = handle.read()
    common_name = COMMON_NAMES[name]
    for der, _line in parse_pem(text):
        cert = parse_certificate(der)
        if cert.common_name == common_name:
            return cert
    raise AssertionError(f"fixture {name} not found")


def rules_for(name, **kwargs):
    kwargs.setdefault("now", NOW)
    return [f.rule for f in analyse_certificate(load(name), **kwargs)]


class RuleTests(unittest.TestCase):
    def test_clean_certificates_have_no_findings(self):
        self.assertEqual(rules_for("clean_rsa"), [])
        self.assertEqual(rules_for("clean_ec"), [])
        self.assertEqual(rules_for("ca_ok"), [])

    def test_expired_weak(self):
        rules = rules_for("expired_weak")
        self.assertEqual(
            sorted(rules),
            sorted(
                [
                    "cert-expired",
                    "rsa-key-too-small",
                    "weak-signature-algorithm",
                    "missing-key-usage",
                    "wildcard-san",
                ]
            ),
        )

    def test_not_yet_valid(self):
        self.assertEqual(rules_for("notyet"), ["cert-not-yet-valid"])

    def test_expiring_soon_window(self):
        self.assertEqual(rules_for("expiring"), ["cert-expiring-soon"])
        self.assertEqual(rules_for("expiring", warn_days=5), [])
        self.assertEqual(rules_for("expiring", warn_days=10), ["cert-expiring-soon"])

    def test_long_validity(self):
        self.assertEqual(rules_for("long_validity"), ["validity-too-long"])

    def test_ca_without_keycert_sign(self):
        self.assertEqual(rules_for("ca_no_keycertsign"), ["ca-without-keycert-sign"])

    def test_missing_san(self):
        self.assertEqual(rules_for("missing_san"), ["missing-san"])

    def test_self_signed_leaf(self):
        self.assertEqual(rules_for("selfsigned"), ["self-signed-leaf"])

    def test_weak_curve(self):
        self.assertEqual(rules_for("weak_curve"), ["weak-ec-curve"])

    def test_dsa(self):
        self.assertEqual(rules_for("dsa"), ["dsa-key"])

    def test_min_rsa_bits_option(self):
        rules = rules_for("clean_rsa", min_rsa_bits=4096)
        self.assertEqual(rules, ["rsa-key-too-small"])
        rules = rules_for("expired_weak", min_rsa_bits=1024)
        self.assertNotIn("rsa-key-too-small", rules)

    def test_finding_fields(self):
        findings = analyse_certificate(load("expired_weak"), now=NOW)
        finding = [f for f in findings if f.rule == "cert-expired"][0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.subject, "legacy.example.com")
        self.assertIn("2025-06-01", finding.message)
        payload = finding.as_dict()
        self.assertEqual(payload["rule"], "cert-expired")

    def test_unknown_key_type_without_bits_is_not_reported(self):
        cert = Certificate(
            version=3,
            serial=1,
            signature_oid="1.2.840.113549.1.1.11",
            signature_name="sha256WithRSA",
            not_before=datetime(2026, 6, 1, tzinfo=timezone.utc),
            not_after=datetime(2027, 6, 1, tzinfo=timezone.utc),
            key_type="RSA",
            key_bits=0,
            is_ca=False,
            key_usage=["digitalSignature"],
            san_dns=["example.com"],
            common_name="example.com",
        )
        self.assertEqual(analyse_certificate(cert, now=NOW), [])

    def test_every_rule_has_a_severity(self):
        self.assertTrue(all(sev in ("low", "medium", "high") for sev in RULE_SEVERITY.values()))

    def test_sort_findings_high_first(self):
        findings = analyse_certificate(load("expired_weak"), now=NOW)
        ordered = sort_findings(findings)
        self.assertEqual([f.severity for f in ordered], ["high", "high", "high", "low", "low"])


if __name__ == "__main__":
    unittest.main()
