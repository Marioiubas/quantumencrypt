#!/usr/bin/env python3
"""Offline tests for check_report.py (no OpenSSL, no network)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_report.py")


def row(verdict, op="keyGen", provider="external:openssl35", detail=None):
    r = {"provider": provider, "vector_set": "ML-KEM keyGen", "operation": op,
         "parameter_set": "ML-KEM-768", "tg_id": 1, "tc_id": 1, "verdict": verdict}
    if detail is not None:
        r["detail"] = detail
    return r


def check(results, *args):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "kat.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"results": results}, f)
        return subprocess.run([sys.executable, "-I", SCRIPT, path, *args], capture_output=True, text=True)


class CheckReport(unittest.TestCase):
    def test_passes_and_pre_hash_skips_are_fine(self):
        r = check([row("pass"), row("pass"), row("skip", "sigGen external pre-hash deterministic", detail="no HashML-DSA")],
                  "--min-pass", "2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2 of 3", r.stdout)

    def test_a_failure_fails(self):
        r = check([row("pass"), row("fail", detail="k differs")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("failed", r.stderr)

    def test_a_skip_other_than_pre_hash_fails(self):
        r = check([row("pass"), row("skip", "encapsulation", detail="not here")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("other than pre-hash", r.stderr)

    def test_too_few_passes_fail(self):
        r = check([row("pass")], "--min-pass", "2")
        self.assertEqual(r.returncode, 1)
        self.assertIn("expected at least 2", r.stderr)

    def test_no_harness_rows_fail(self):
        r = check([row("pass", provider="aws-lc-rs")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("no results", r.stderr)

    def test_other_providers_are_ignored(self):
        r = check([row("pass"), row("fail", provider="aws-lc-rs"), row("skip", provider="rustcrypto", detail="x")])
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
