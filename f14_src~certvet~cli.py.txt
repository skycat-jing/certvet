"""Command line entry point for certvet."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from .der import DerError
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_certificate, sort_findings
from .x509 import CertificateError, parse_certificate, parse_pem

CERT_SUFFIXES = (".pem", ".crt", ".cer", ".cert", ".der")


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, _dirs, files in os.walk(target):
                for name in sorted(files):
                    if name.lower().endswith(CERT_SUFFIXES):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def parse_now(text: str) -> datetime:
    value = text.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def load_certificates(path: str) -> List[Tuple[object, int]]:
    """Return (Certificate, line) pairs for every certificate in a file."""
    with open(path, "rb") as handle:
        data = handle.read()
    certs: List[Tuple[object, int]] = []
    text = data.decode("utf-8", errors="replace")
    if "-----BEGIN" in text:
        for der, line in parse_pem(text):
            cert = parse_certificate(der)
            cert.line = line
            certs.append((cert, line))
        if certs:
            return certs
    if data[:1] == b"\x30":
        cert = parse_certificate(data)
        certs.append((cert, 1))
    return certs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certvet",
        description=(
            "Static review of X.509 PEM certificates: expiry, weak signature "
            "algorithms, small keys, wildcard SANs and CA constraints."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="certificate files or a directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="report certificates expiring within this many days (default: 30)",
    )
    parser.add_argument(
        "--min-rsa-bits",
        type=int,
        default=2048,
        help="minimum accepted RSA key size (default: 2048)",
    )
    parser.add_argument(
        "--now",
        default="",
        help="ISO 8601 time to evaluate expiry against (default: current UTC time)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    now = parse_now(args.now) if args.now else datetime.now(timezone.utc)
    targets = expand_targets(args.targets)
    if not targets:
        print("certvet: no certificate files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    certs_scanned = 0
    for path in targets:
        try:
            certs = load_certificates(path)
        except OSError as exc:
            print(f"certvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        except (CertificateError, DerError) as exc:
            print(f"certvet: {path}: {exc}", file=sys.stderr)
            continue
        if not certs:
            print(f"certvet: {path}: no certificate found", file=sys.stderr)
            continue
        files_scanned += 1
        for cert, _line in certs:
            certs_scanned += 1
            for finding in analyse_certificate(
                cert, now=now, warn_days=args.warn_days, min_rsa_bits=args.min_rsa_bits
            ):
                finding.source = os.path.basename(path)
                findings.append(finding)

    if certs_scanned == 0:
        print("certvet: no readable certificates", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, certs_scanned))
    else:
        print(render_text(findings, files_scanned, certs_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
