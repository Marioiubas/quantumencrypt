#!/usr/bin/env python3
"""Tests for scripts/build_openssl.sh that need neither network nor a compiler.

Run: python3 tools/interop/openssl/test_build_openssl.py

The build script must verify the pinned SHA-256 before it extracts anything,
refuse pins that are not an OpenSSL 3.5.x release, and never delete or build
into a directory that is not its own. Each case points the script at a local
tarball (AEGISQ_OPENSSL35_TARBALL) and a temporary pins file and prefix, so
nothing is downloaded and nothing outside the temporary directory changes.
"""

import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SCRIPT = os.path.join(REPO, "scripts", "build_openssl.sh")
PINS = os.path.join(REPO, "tools", "interop", "PINS.toml")


def fake_tarball(path, top="openssl-3.5.10"):
    """A small .tar.gz whose only file is <top>/MARKER."""
    with tarfile.open(path, "w:gz") as tar:
        data = b"not openssl\n"
        info = tarfile.TarInfo(f"{top}/MARKER")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class BuildOpensslTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.tarball = os.path.join(self.dir, "openssl.tar.gz")
        self.sha = fake_tarball(self.tarball)
        self.prefix = os.path.join(self.dir, "prefix")
        self.work = os.path.join(self.dir, "work")
        os.mkdir(self.work)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, version="3.5.10", sha256=None):
        pins = os.path.join(self.dir, "PINS.toml")
        with open(pins, "w") as f:
            f.write(f'[openssl]\nversion = "{version}"\nsha256 = "{sha256 or self.sha}"\n')
        env = {
            "PATH": os.environ["PATH"],
            "HOME": self.dir,
            "TMPDIR": self.work,
            "AEGISQ_OPENSSL35_PINS": pins,
            "AEGISQ_OPENSSL35_TARBALL": self.tarball,
            "AEGISQ_OPENSSL35_PREFIX": self.prefix,
        }
        return subprocess.run(["bash", SCRIPT], env=env, capture_output=True, text=True, timeout=60)

    def extracted(self):
        return [os.path.join(d, f) for d, _, files in os.walk(self.work) for f in files if f == "MARKER"]

    def test_tampered_hash_fails_before_extraction(self):
        # One hex digit changed: the pin no longer matches the tarball.
        tampered = ("0" if self.sha[0] != "0" else "1") + self.sha[1:]
        r = self.run_script(sha256=tampered)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("SHA-256 mismatch", r.stderr)
        self.assertNotIn("extracting", r.stderr)
        self.assertEqual(self.extracted(), [])
        self.assertFalse(os.path.exists(self.prefix), "nothing may be installed")
        self.assertEqual(r.stdout, "", "no prefix is printed on failure")

    def test_matching_hash_is_extracted(self):
        # Positive control for the case above: with the right pin the script
        # gets past verification and extraction, then stops because the fake
        # tarball has no Configure script.
        r = self.run_script()
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("SHA-256 ok", r.stderr)
        self.assertIn("extracting", r.stderr)
        self.assertIn("no Configure", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_refuses_a_version_outside_3_5(self):
        for version in ["3.0.13", "3.6.0", "3.5", "3.5.1;rm", "3.5.x"]:
            with self.subTest(version=version):
                r = self.run_script(version=version)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("not an OpenSSL 3.5.x release", r.stderr)
                self.assertEqual(self.extracted(), [])

    def test_refuses_a_malformed_hash(self):
        for sha in ["abc", "g" * 64, self.sha.upper() + "0"]:
            with self.subTest(sha=sha):
                r = self.run_script(sha256=sha)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("64 lowercase hex", r.stderr)
                self.assertEqual(self.extracted(), [])

    def test_refuses_a_prefix_it_does_not_own(self):
        os.mkdir(self.prefix)
        keep = os.path.join(self.prefix, "someone-elses-file")
        with open(keep, "w") as f:
            f.write("keep me\n")
        r = self.run_script()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not an AegisQ OpenSSL build", r.stderr)
        self.assertTrue(os.path.exists(keep), "the script must not delete a prefix it does not own")
        self.assertEqual(self.extracted(), [])

    def test_checked_in_pin_is_well_formed(self):
        with open(PINS, "rb") as f:
            pin = tomllib.load(f)["openssl"]
        self.assertRegex(pin["version"], r"^3\.5\.[0-9]+$")
        self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(set(pin), {"version", "sha256"})


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main()
