import os
import unittest
from datetime import datetime, timezone

from certvet.x509 import CertificateError, parse_certificate, parse_pem

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
BUNDLE = os.path.join(FIXTURES, "certs.pem")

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


def bundle_text():
    with open(BUNDLE, "r", encoding="utf-8") as handle:
        return handle.read()


def load_all():
    return [parse_certificate(der) for der, _ in parse_pem(bundle_text())]


def load(name):
    common_name = COMMON_NAMES[name]
    for cert in load_all():
        if cert.common_name == common_name:
            return cert
    raise AssertionError(f"fixture {name} not found")


class PemTests(unittest.TestCase):
    def test_bundle_blocks(self):
        blocks = parse_pem(bundle_text())
        self.assertEqual(len(blocks), 12)
        self.assertEqual(blocks[0][1], 2)
        self.assertTrue(blocks[0][0].startswith(b"\x30"))

    def test_line_number_of_second_block(self):
        blocks = parse_pem(bundle_text())
        self.assertGreater(blocks[1][1], blocks[0][1])
        self.assertEqual(blocks[1][1] - blocks[0][1], 22)

    def test_no_block(self):
        self.assertEqual(parse_pem("not a certificate"), [])

    def test_invalid_base64(self):
        text = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
        with self.assertRaises(CertificateError):
            parse_pem(text)


class CertificateTests(unittest.TestCase):
    def test_clean_rsa(self):
        cert = load("clean_rsa")
        self.assertEqual(cert.version, 3)
        self.assertEqual(cert.key_type, "RSA")
        self.assertEqual(cert.key_bits, 2048)
        self.assertEqual(cert.signature_name, "sha256WithRSA")
        self.assertEqual(cert.common_name, "clean.example.com")
        self.assertEqual(cert.organization, "")
        self.assertFalse(cert.is_ca)
        self.assertFalse(cert.self_signed)
        self.assertEqual(cert.san_dns, ["clean.example.com"])
        self.assertEqual(cert.key_usage, ["digitalSignature", "keyEncipherment"])
        self.assertEqual(cert.extended_key_usage, ["serverAuth"])
        self.assertEqual(cert.not_before, datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual(cert.not_after, datetime(2027, 12, 1, tzinfo=timezone.utc))

    def test_clean_ec(self):
        cert = load("clean_ec")
        self.assertEqual(cert.key_type, "EC")
        self.assertEqual(cert.key_bits, 256)
        self.assertEqual(cert.curve_name, "P-256")

    def test_expired_weak(self):
        cert = load("expired_weak")
        self.assertEqual(cert.key_type, "RSA")
        self.assertEqual(cert.key_bits, 1024)
        self.assertEqual(cert.signature_name, "sha1WithRSA")
        self.assertEqual(cert.san_dns, ["*.example.com"])
        self.assertIsNone(cert.key_usage)
        self.assertIsNone(cert.extended_key_usage)
        self.assertEqual(cert.not_after, datetime(2025, 6, 1, tzinfo=timezone.utc))

    def test_ca_flag(self):
        self.assertTrue(load("ca_ok").is_ca)
        self.assertTrue(load("ca_no_keycertsign").is_ca)
        self.assertNotIn("keyCertSign", load("ca_no_keycertsign").key_usage)
        self.assertIn("keyCertSign", load("ca_ok").key_usage)

    def test_self_signed(self):
        self.assertTrue(load("selfsigned").self_signed)
        self.assertFalse(load("clean_rsa").self_signed)

    def test_weak_curve(self):
        cert = load("weak_curve")
        self.assertEqual(cert.curve_name, "P-192")
        self.assertEqual(cert.key_bits, 192)

    def test_dsa(self):
        cert = load("dsa")
        self.assertEqual(cert.key_type, "DSA")
        self.assertEqual(cert.key_bits, 2048)

    def test_missing_san(self):
        cert = load("missing_san")
        self.assertEqual(cert.san_dns, [])
        self.assertEqual(cert.san_other, 0)

    def test_garbage_der(self):
        with self.assertRaises(CertificateError):
            parse_certificate(b"\x30\x03\x02\x01\x01")
        with self.assertRaises(CertificateError):
            parse_certificate(b"\x04\x00")


if __name__ == "__main__":
    unittest.main()
