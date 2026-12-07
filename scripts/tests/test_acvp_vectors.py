#!/usr/bin/env python3
"""Tests for the trimming rule in scripts/acvp_vectors.py.

Run: python3 scripts/tests/test_acvp_vectors.py   (standard library only)

The embedded vector subset must keep `cargo test` fast. For ML-KEM and
ML-DSA every test group keeps a few cases. For SLH-DSA (FIPS 205), whose
small ('s') parameter sets are slow to sign with, the rule is:
  * every fast ('f') group keeps its per-group cases;
  * each vector set keeps exactly one 's' case per hash family (SHA2 and
    SHAKE), from the first 's' group of that family that is not a pre-hash
    group; every other 's' group is dropped;
  * for sigVer, that one 's' case is a valid signature, so the full hypertree
    verification runs.
Trimming never changes a value, and never touches the network.
"""

import copy
import importlib.util
import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "scripts", "acvp_vectors.py")

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("acvp_vectors", SCRIPT)
acvp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acvp)

FAMILIES = ("SHA2", "SHAKE")
LEVELS = ("128", "192", "256")


def no_network(*_args, **_kwargs):
    raise AssertionError("trimming attempted network access")


def case(tc, size=1, **extra):
    t = {"tcId": tc, "message": "ab" * size}
    t.update(extra)
    return t


def slh_set(mode):
    """A synthetic SLH-DSA vector set shaped like the ACVP files."""
    groups = []
    tg = 0
    tc = 0
    for speed in ("f", "s"):
        for fam in FAMILIES:
            for level in LEVELS:
                variants = [{}] if mode == "keyGen" else [{"preHash": "preHash", "signatureInterface": "external"}, {"preHash": "pure", "signatureInterface": "external"}, {"preHash": "none", "signatureInterface": "internal"}]
                for v in variants:
                    tg += 1
                    tests = []
                    for i in range(6):
                        tc += 1
                        extra = {"testPassed": i % 2 == 0} if mode == "sigVer" else {}
                        tests.append(case(tc, size=10 - i, **extra))
                    groups.append(dict(tgId=tg, testType="AFT", parameterSet=f"SLH-DSA-{fam}-{level}{speed}", tests=tests, **v))
    return {"algorithm": "SLH-DSA", "mode": mode, "revision": "FIPS205", "testGroups": groups}


class SlhDsaTrim(unittest.TestCase):
    def trimmed(self, mode, n=1):
        doc = slh_set(mode)
        return doc, acvp.select(f"SLH-DSA-{mode}-FIPS205", copy.deepcopy(doc), n)

    def test_every_fast_group_keeps_its_cases(self):
        for mode in ("keyGen", "sigGen", "sigVer"):
            doc, out = self.trimmed(mode, 2)
            fast_in = [g["tgId"] for g in doc["testGroups"] if g["parameterSet"].endswith("f")]
            fast_out = [g for g in out["testGroups"] if g["parameterSet"].endswith("f")]
            self.assertEqual([g["tgId"] for g in fast_out], fast_in, mode)
            for g in fast_out:
                self.assertEqual(len(g["tests"]), 2, (mode, g["tgId"]))

    def test_one_small_case_per_hash_family(self):
        for mode in ("keyGen", "sigGen", "sigVer"):
            _, out = self.trimmed(mode)
            small = [g for g in out["testGroups"] if g["parameterSet"].endswith("s")]
            self.assertEqual(sorted(g["parameterSet"].split("-")[2] for g in small), sorted(FAMILIES), mode)
            for g in small:
                self.assertEqual(len(g["tests"]), 1, (mode, g["tgId"]))
                self.assertNotEqual(g.get("preHash"), "preHash", (mode, g["tgId"]))
                # The first such group of its family: the cheapest level.
                self.assertTrue(g["parameterSet"].endswith("-128s"), (mode, g["parameterSet"]))

    def test_small_sigver_case_is_a_valid_signature(self):
        _, out = self.trimmed("sigVer", 2)
        for g in out["testGroups"]:
            if g["parameterSet"].endswith("s"):
                self.assertIs(g["tests"][0]["testPassed"], True, g["tgId"])

    def test_values_are_never_changed(self):
        for mode in ("keyGen", "sigGen", "sigVer"):
            doc, out = self.trimmed(mode, 2)
            originals = {t["tcId"]: t for g in doc["testGroups"] for t in g["tests"]}
            for g in out["testGroups"]:
                for t in g["tests"]:
                    self.assertEqual(t, originals[t["tcId"]])

    def test_ml_sets_keep_every_group(self):
        doc = {"algorithm": "ML-DSA", "mode": "keyGen", "revision": "FIPS204", "testGroups": []}
        for tg, p in enumerate(("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"), 1):
            doc["testGroups"].append({"tgId": tg, "testType": "AFT", "parameterSet": p, "tests": [case(tg * 10 + i, size=5 - i) for i in range(4)]})
        out = acvp.select("ML-DSA-keyGen-FIPS204", copy.deepcopy(doc), 2)
        self.assertEqual([len(g["tests"]) for g in out["testGroups"]], [2, 2, 2])

    def test_trim_writes_manifest_without_network(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst, mock.patch.object(socket, "socket", no_network), mock.patch.object(acvp, "SETS", {"SLH-DSA-sigGen-FIPS205": 1}):
            with open(os.path.join(src, "SLH-DSA-sigGen-FIPS205.json"), "w") as f:
                json.dump(slh_set("sigGen"), f)
            with mock.patch("sys.stdout"):
                acvp.trim(type("A", (), {"src": src, "out": dst})())
            with open(os.path.join(dst, "MANIFEST.json")) as f:
                m = json.load(f)
            kept = m["sets"]["SLH-DSA-sigGen-FIPS205"]["kept_tcIds"]
            with open(os.path.join(dst, "SLH-DSA-sigGen-FIPS205.json")) as f:
                out = json.load(f)
            self.assertEqual(sorted(kept), sorted(str(g["tgId"]) for g in out["testGroups"]))
            self.assertEqual(sum(len(v) for v in kept.values()), 18 + 2)  # 6 'f' levels x 3 interfaces, plus 2 's'

    def test_the_real_sets_are_listed(self):
        for name in ("SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigGen-FIPS205", "SLH-DSA-sigVer-FIPS205"):
            self.assertIn(name, acvp.SETS)


if __name__ == "__main__":
    unittest.main()
