#!/usr/bin/env python3
"""Tests for scripts/check_policy_packs.py.

Run: python3 scripts/tests/test_check_policy_packs.py   (needs jsonschema and referencing)

The checker must pass the committed example timeline packs in normal mode,
fail them with --release while any verified_by is empty, and fail a pack
that lacks a source URL, a retrieved date, a quoted sentence, a verified_by
key, the 'mapping, not legal advice' header or the UNREVIEWED label, or that
does not match the published rule schema. Malformed and oversized input
fails cleanly, and nothing is ever fetched.
"""

import contextlib
import glob
import importlib.util
import io
import os
import re
import socket
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "scripts", "check_policy_packs.py")
PACK_DIR = os.path.join(REPO, "examples", "policies")
PACKS = ["cnsa-2.0.toml", "eu-pqc-roadmap.toml", "nist-ir-8547.toml"]

# Import the script as a module without leaving __pycache__ in scripts/.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("check_policy_packs", SCRIPT)
check_policy_packs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_policy_packs)

GOOD = """\
# Example pack for the checker's tests.
# Mapping, not legal advice; verify against source.
schema_version = 1
name = "Test pack (UNREVIEWED)"

[[rule]]
id = "test-rule"
description = "No RSA after 2030"
match = { family = ["rsa"] }
after = 2030-12-31
severity = "medium"
source = "https://example.org/standard.pdf"
retrieved = 2026-12-07
quote = "RSA will be deprecated after 2030."
verified_by = ""
"""


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = check_policy_packs.main(argv)
    return code, out.getvalue(), err.getvalue()


class Packs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, text, name="pack.toml"):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def assert_fails(self, text, needle, release=False):
        path = self.write(text)
        code, out, err = run(([] if not release else ["--release"]) + [path])
        self.assertEqual(code, 1, out + err)
        self.assertIn(needle, out + err)
        self.assertIn("INVALID", out)
        self.assertNotIn("Traceback", out + err)

    # -- the committed packs ------------------------------------------------

    def test_the_committed_packs_are_the_three_examples(self):
        found = sorted(os.path.basename(p) for p in glob.glob(os.path.join(PACK_DIR, "*.toml")))
        self.assertEqual(found, PACKS)

    def test_committed_packs_pass_in_normal_mode(self):
        code, out, err = run([])
        self.assertEqual(code, 0, out + err)
        for name in PACKS:
            self.assertIn(name, out)

    def test_committed_packs_fail_with_release_while_verified_by_is_empty(self):
        code, out, err = run(["--release"])
        self.assertEqual(code, 1, out + err)
        self.assertIn("verified_by", out)
        for name in PACKS:
            self.assertIn(name, out)

    def test_every_committed_entry_has_a_url_a_quote_and_an_empty_verified_by(self):
        for name in PACKS:
            with open(os.path.join(PACK_DIR, name), "rb") as fh:
                pack = tomllib.load(fh)
            self.assertTrue(pack["rule"], name)
            for rule in pack["rule"]:
                where = f"{name}: {rule['id']}"
                self.assertTrue(rule["source"].startswith("https://"), where)
                self.assertTrue(rule["quote"].strip(), where)
                self.assertIn("retrieved", rule, where)
                # Filled in by a person, never by a tool or an agent.
                self.assertEqual(rule["verified_by"], "", where)
                self.assertIn("after", rule, f"{where}: every pack entry is dated")

    def test_committed_packs_carry_the_disclaimer_and_avoid_claims(self):
        for name in PACKS:
            with open(os.path.join(PACK_DIR, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("mapping, not legal advice; verify against source", text.lower(), name)
            for word in ["compliant", "compliance", "certified", "audited", "fips validated"]:
                self.assertIsNone(re.search(word, text, re.IGNORECASE), f"{name} says {word!r}")

    # -- the checker --------------------------------------------------------

    def test_a_good_pack_passes_and_a_verified_one_passes_release(self):
        path = self.write(GOOD)
        code, out, err = run([path])
        self.assertEqual(code, 0, out + err)
        code, out, err = run(["--release", path])
        self.assertEqual(code, 1, out + err)
        self.assertIn("test-rule", out)
        verified = GOOD.replace('verified_by = ""', 'verified_by = "A. Person, 2027-01-15"').replace(" (UNREVIEWED)", "")
        code, out, err = run(["--release", self.write(verified, "verified.toml")])
        self.assertEqual(code, 0, out + err)

    def test_whitespace_verified_by_does_not_count_as_verified(self):
        self.assert_fails(GOOD.replace('verified_by = ""', 'verified_by = "  "'), "verified_by", release=True)

    def test_missing_source_fails(self):
        self.assert_fails(GOOD.replace('source = "https://example.org/standard.pdf"\n', ""), "source")

    def test_http_source_fails(self):
        self.assert_fails(GOOD.replace("https://example.org", "http://example.org"), "https")

    def test_missing_or_empty_quote_fails(self):
        self.assert_fails(GOOD.replace('quote = "RSA will be deprecated after 2030."\n', ""), "quote")
        self.assert_fails(GOOD.replace('"RSA will be deprecated after 2030."', '"   "'), "quote")

    def test_missing_retrieved_fails(self):
        self.assert_fails(GOOD.replace("retrieved = 2026-12-07\n", ""), "retrieved")

    def test_retrieved_in_the_future_fails(self):
        self.assert_fails(GOOD.replace("retrieved = 2026-12-07", "retrieved = 2999-01-01"), "retrieved")

    def test_missing_verified_by_key_fails(self):
        self.assert_fails(GOOD.replace('verified_by = ""\n', ""), "verified_by")

    def test_undated_entry_fails(self):
        self.assert_fails(GOOD.replace("after = 2030-12-31\n", ""), "after")

    def test_missing_disclaimer_fails(self):
        self.assert_fails(GOOD.replace("# Mapping, not legal advice; verify against source.\n", ""), "legal advice")

    def test_disclaimer_must_be_in_the_header(self):
        moved = GOOD.replace("# Mapping, not legal advice; verify against source.\n", "") + "# Mapping, not legal advice; verify against source.\n"
        self.assert_fails(moved, "legal advice")

    def test_unverified_pack_without_unreviewed_label_fails(self):
        self.assert_fails(GOOD.replace(" (UNREVIEWED)", ""), "UNREVIEWED")

    def test_unknown_key_fails_against_the_schema(self):
        self.assert_fails(GOOD.replace('verified_by = ""', 'verified_by = ""\nverified = true'), "schema")

    def test_bad_enum_value_fails_against_the_schema(self):
        self.assert_fails(GOOD.replace('severity = "medium"', 'severity = "urgent"'), "schema")

    def test_pack_without_rules_fails(self):
        self.assert_fails(GOOD.split("[[rule]]")[0], "no rules")

    def test_duplicate_ids_fail(self):
        rule = "[[rule]]" + GOOD.split("[[rule]]")[1]
        self.assert_fails(GOOD + "\n" + rule, "duplicate")

    def test_malformed_toml_fails_cleanly(self):
        self.assert_fails(GOOD + "\n[[rule]\nid = \n", "TOML")

    def test_non_utf8_fails_cleanly(self):
        path = os.path.join(self.tmp.name, "latin1.toml")
        with open(path, "wb") as fh:
            fh.write(GOOD.encode("utf-8") + b"# \xff\xfe\n")
        code, out, err = run([path])
        self.assertEqual(code, 1, out + err)
        self.assertIn("UTF-8", out)

    def test_oversized_pack_is_refused_unread(self):
        big = GOOD + "#" * (check_policy_packs.MAX_PACK_BYTES + 1) + "\n"
        self.assert_fails(big, "larger than")

    def test_missing_file_is_a_setup_error(self):
        code, out, err = run([os.path.join(self.tmp.name, "absent.toml")])
        self.assertEqual(code, 2, out + err)
        self.assertNotIn("Traceback", out + err)

    def test_empty_directory_is_a_setup_error(self):
        code, out, err = run(["--dir", self.tmp.name])
        self.assertEqual(code, 2, out + err)

    def test_works_without_network(self):
        def no_network(*args, **kwargs):
            raise AssertionError("the checker tried to use the network")

        with mock.patch.object(socket.socket, "connect", no_network), mock.patch.object(
            socket, "create_connection", no_network
        ), mock.patch.object(socket, "getaddrinfo", no_network):
            code, out, err = run([])
        self.assertEqual(code, 0, out + err)


if __name__ == "__main__":
    unittest.main()
