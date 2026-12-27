import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from certvet.cli import main
from certvet.x509 import parse_pem

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
BUNDLE = os.path.join(os.path.dirname(__file__), "fixtures", "certs.pem")
NOW = "2026-12-27T00:00:00Z"

COMMON_NAMES = {
    "clean_rsa": "clean.example.com",
    "expired_weak": "legacy.example.com",
    "expiring": "soon.example.com",
    "missing_san": "noname.example.com",
}


def pem_block(common_name):
    with open(BUNDLE, "r", encoding="utf-8") as handle:
        text = handle.read()
    from certvet.x509 import parse_certificate

    for der, _line in parse_pem(text):
        cert = parse_certificate(der)
        if cert.common_name == common_name:
            body = base64.encodebytes(der).decode("ascii")
            return f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n"
    raise AssertionError(f"certificate {common_name} not found")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write_cert(self, name, suffix=".pem", prefix=""):
        handle, path = tempfile.mkstemp(suffix=suffix)
        data = prefix + pem_block(COMMON_NAMES[name])
        os.write(handle, data.encode("utf-8"))
        os.close(handle)
        self.addCleanup(os.unlink, path)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([EXAMPLES, "--now", NOW])
        self.assertEqual(code, 1)
        self.assertIn("cert-expired", out)
        self.assertIn("weak-signature-algorithm", out)
        self.assertIn("cert-expiring-soon", out)

    def test_clean_example_exit_zero(self):
        code, out, _ = self.run_cli([os.path.join(EXAMPLES, "clean_rsa.pem"), "--now", NOW])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLES, "--now", NOW, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_low(self):
        path = self.write_cert("missing_san")
        code, _, _ = self.run_cli([path, "--now", NOW])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--now", NOW, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        path = self.write_cert("expired_weak")
        code, out, _ = self.run_cli([path, "--now", NOW, "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(payload["certificates_scanned"], 1)
        self.assertEqual(payload["summary"]["high"], 3)
        self.assertTrue(any(f["rule"] == "wildcard-san" for f in payload["findings"]))

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("cert-expired", out)
        self.assertIn("weak-signature-algorithm", out)

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/cert.pem"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_non_certificate_file(self):
        handle, path = tempfile.mkstemp(suffix=".pem")
        os.write(handle, b"hello")
        os.close(handle)
        self.addCleanup(os.unlink, path)
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("no certificate found", err)

    def test_broken_pem_reports_error(self):
        handle, path = tempfile.mkstemp(suffix=".pem")
        os.write(handle, b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
        os.close(handle)
        self.addCleanup(os.unlink, path)
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("invalid base64", err)

    def test_bundle_reports_second_block_line(self):
        first = pem_block(COMMON_NAMES["clean_rsa"])
        second = pem_block(COMMON_NAMES["expiring"])
        handle, path = tempfile.mkstemp(suffix=".pem")
        os.write(handle, ("note\n" + first + "\n" + second).encode("utf-8"))
        os.close(handle)
        self.addCleanup(os.unlink, path)
        code, out, _ = self.run_cli([path, "--now", NOW])
        self.assertEqual(code, 0)
        self.assertIn("cert-expiring-soon", out)
        lines = [line for line in out.splitlines() if "cert-expiring-soon" in line]
        self.assertEqual(len(lines), 1)
        expected_line = 2 + first.count("\n") + 1
        self.assertIn(f":{expected_line} ", lines[0])

    def test_der_file(self):
        with open(BUNDLE, "r", encoding="utf-8") as handle:
            der = parse_pem(handle.read())[0][0]
        handle, path = tempfile.mkstemp(suffix=".der")
        os.write(handle, der)
        os.close(handle)
        self.addCleanup(os.unlink, path)
        code, out, _ = self.run_cli([path, "--now", NOW])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_warn_days_and_min_rsa_bits(self):
        path = self.write_cert("clean_rsa")
        code, out, _ = self.run_cli([path, "--now", NOW, "--min-rsa-bits", "4096"])
        self.assertEqual(code, 1)
        self.assertIn("rsa-key-too-small", out)
        path = self.write_cert("expiring")
        code, out, _ = self.run_cli([path, "--now", NOW, "--warn-days", "5"])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_bundle_counts_every_certificate(self):
        code, out, _ = self.run_cli([BUNDLE, "--now", NOW, "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(payload["certificates_scanned"], 12)
        self.assertGreater(payload["summary"]["high"], 0)


if __name__ == "__main__":
    unittest.main()
