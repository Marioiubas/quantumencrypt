#!/usr/bin/env python3
"""Tests for the labelled corpus tools: scripts/corpus.py and scripts/corpus_eval.py.

Run: python3 scripts/tests/test_corpus.py   (standard library only, offline)

corpus.py must fetch only what MANIFEST.toml pins: an archive whose SHA-256
differs is refused before anything is extracted, and an archive that tries to
write outside its directory, holds links, or is too large fails with an error
rather than a traceback. corpus_eval.py must match findings to labels the
documented way, and its gate must fail when a detection disappears (the
negative control for "removing one rule makes the gate fail").

These tests never touch the network: archives are built in a temporary
directory and fetched with --mirror, and a stub stands in for `aegisq`.
"""

import hashlib
import importlib.util
import io
import json
import os
import socket
import sys
import tarfile
import tempfile
import textwrap
import unittest
import urllib.error
import urllib.request
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

sys.dont_write_bytecode = True


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "scripts", f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


corpus_eval = load("corpus_eval")
corpus = corpus_eval.corpus  # one module, so CorpusError is one class


def no_network(*_a, **_k):
    raise AssertionError("tests must not open network connections")


def make_tar(path, files, extra=None):
    """files: {name: bytes}. extra(tar) may add hostile members."""
    with tarfile.open(path, "w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            t.addfile(info, io.BytesIO(data))
        if extra:
            extra(t)
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def manifest_text(repos):
    out = ["schema_version = 1", ""]
    for r in repos:
        out.append("[[repo]]")
        for k, v in r.items():
            out.append(f"{k} = {json.dumps(v)}")
        out.append("")
    return "\n".join(out)


def repo_entry(rid, sha, split="train", archive_name=None, fmt="tar.gz", root="pkg", language="rust"):
    return {
        "id": rid,
        "language": language,
        "split": split,
        "url": f"https://example.invalid/{archive_name or rid + '.tar.gz'}",
        "sha256": sha,
        "format": fmt,
        "root": root,
        "upstream": f"https://example.invalid/{rid}",
        "version": "1.0.0",
        "license": "MIT",
    }


class Fixture(unittest.TestCase):
    """A temporary corpus: a manifest, a mirror of archives and a cache."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.mirror = os.path.join(self.dir, "mirror")
        self.cache = os.path.join(self.dir, "cache")
        self.corpus_dir = os.path.join(self.dir, "corpus")
        for d in (self.mirror, self.cache, self.corpus_dir, os.path.join(self.corpus_dir, "labels"),
                  os.path.join(self.corpus_dir, "holdout")):
            os.makedirs(d, exist_ok=True)
        self.manifest = os.path.join(self.corpus_dir, "MANIFEST.toml")
        patcher = mock.patch.object(socket, "create_connection", no_network)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def write_manifest(self, repos):
        with open(self.manifest, "w") as f:
            f.write(manifest_text(repos))

    def add_tar(self, rid, files, extra=None):
        return make_tar(os.path.join(self.mirror, f"{rid}.tar.gz"), files, extra)

    def fetch(self, **kw):
        m = corpus.load_manifest(self.manifest)
        return corpus.fetch(m, self.cache, mirror=self.mirror, **kw)


class ManifestTests(Fixture):
    def five(self, sha="0" * 64):
        return [repo_entry(f"r{i}", sha, split="holdout" if i == 0 else "train") for i in range(5)]

    def test_valid_manifest_loads(self):
        self.write_manifest(self.five())
        m = corpus.load_manifest(self.manifest)
        self.assertEqual([r["id"] for r in m["repos"]], ["r0", "r1", "r2", "r3", "r4"])

    def test_rejects_bad_entries(self):
        cases = {
            "unknown key": lambda r: r.update(extra="x"),
            "short sha": lambda r: r.update(sha256="abc"),
            "upper-case sha": lambda r: r.update(sha256="A" * 64),
            "plain http": lambda r: r.update(url="http://example.invalid/x.tar.gz"),
            "bad split": lambda r: r.update(split="test"),
            "bad format": lambda r: r.update(format="rar"),
            "escaping root": lambda r: r.update(root="../x"),
            "absolute root": lambda r: r.update(root="/x"),
            "bad id": lambda r: r.update(id="Bad Id"),
            "bad language": lambda r: r.update(language="cobol"),
            "bad commit": lambda r: r.update(commit="xyz"),
        }
        for what, mutate in cases.items():
            with self.subTest(what):
                repos = self.five()
                mutate(repos[1])
                self.write_manifest(repos)
                with self.assertRaises(corpus.CorpusError):
                    corpus.load_manifest(self.manifest)

    def test_rejects_duplicate_ids_and_missing_holdout(self):
        repos = self.five()
        repos[2]["id"] = "r1"
        self.write_manifest(repos)
        with self.assertRaisesRegex(corpus.CorpusError, "duplicate"):
            corpus.load_manifest(self.manifest)
        repos = self.five()
        repos[0]["split"] = "train"
        self.write_manifest(repos)
        with self.assertRaisesRegex(corpus.CorpusError, "held out"):
            corpus.load_manifest(self.manifest)

    def write_with_fraction(self, repos, fraction):
        text = manifest_text(repos).replace("schema_version = 1\n", f"schema_version = 1\nholdout_fraction = {fraction}\n", 1)
        with open(self.manifest, "w") as f:
            f.write(text)

    def test_declared_holdout_fraction(self):
        # A manifest may declare a larger held-out share (the AI corpus holds out
        # its application packages); the count must still be within one entry.
        repos = [repo_entry(f"r{i}", "0" * 64, split="holdout" if i < 5 else "train") for i in range(10)]
        self.write_manifest(repos)
        with self.assertRaisesRegex(corpus.CorpusError, "held out"):
            corpus.load_manifest(self.manifest)
        self.write_with_fraction(repos, "0.5")
        self.assertEqual(len(corpus.load_manifest(self.manifest)["repos"]), 10)
        # Declared, the count is still checked against it, and only one held-out entry is not enough.
        repos[1]["split"] = repos[2]["split"] = repos[3]["split"] = "train"
        self.write_with_fraction(repos, "0.5")
        with self.assertRaisesRegex(corpus.CorpusError, "held out"):
            corpus.load_manifest(self.manifest)

    def test_rejects_bad_holdout_fraction(self):
        repos = self.five()
        for bad in ("0.1", "0.7", "1", "\"0.5\"", "true", "nan"):
            with self.subTest(bad):
                self.write_with_fraction(repos, bad)
                with self.assertRaisesRegex(corpus.CorpusError, "holdout_fraction"):
                    corpus.load_manifest(self.manifest)

    def test_rejects_malformed_toml_cleanly(self):
        with open(self.manifest, "w") as f:
            f.write("schema_version = 1\n[[repo]\nid = ")
        with self.assertRaises(corpus.CorpusError):
            corpus.load_manifest(self.manifest)


class FetchTests(Fixture):
    def setup_one(self, files, extra=None, **kw):
        sha = self.add_tar("r0", files, extra)
        repos = [repo_entry("r0", sha, split="holdout", **kw)] + [
            repo_entry(f"r{i}", "0" * 64) for i in range(1, 5)]
        self.write_manifest(repos)
        return sha

    def test_fetch_verifies_and_extracts(self):
        sha = self.setup_one({"pkg/src/a.rs": b"fn main() {}\n", "pkg/README": b"x"})
        self.fetch(only=["r0"])
        m = corpus.load_manifest(self.manifest)
        repo = m["by_id"]["r0"]
        root = corpus.scan_root(self.cache, repo)
        with open(os.path.join(root, "src", "a.rs"), "rb") as f:
            self.assertEqual(f.read(), b"fn main() {}\n")
        self.assertTrue(corpus.is_verified(self.cache, repo))
        self.assertEqual(corpus.verified_sha256(self.cache, repo), sha)

    def test_fetch_is_reproducible(self):
        self.setup_one({"pkg/b.js": b"1", "pkg/a/c.js": b"2"})
        self.fetch(only=["r0"])
        repo = corpus.load_manifest(self.manifest)["by_id"]["r0"]
        first = corpus.tree_digest(corpus.scan_root(self.cache, repo))
        # A second fetch from an empty cache gives the same tree, byte for byte.
        corpus.remove_tree(os.path.join(self.cache, "r0"))
        self.fetch(only=["r0"])
        self.assertEqual(corpus.tree_digest(corpus.scan_root(self.cache, repo)), first)

    def test_sha_mismatch_is_refused_before_extraction(self):
        self.setup_one({"pkg/a.rs": b"fn a() {}"})
        # Replace the archive with different content under the same name.
        make_tar(os.path.join(self.mirror, "r0.tar.gz"), {"pkg/a.rs": b"fn evil() {}"})
        with self.assertRaisesRegex(corpus.CorpusError, "SHA-256"):
            self.fetch(only=["r0"])
        self.assertFalse(os.path.exists(os.path.join(self.cache, "r0", "tree")))
        repo = corpus.load_manifest(self.manifest)["by_id"]["r0"]
        self.assertFalse(corpus.is_verified(self.cache, repo))

    def test_cached_archive_that_was_tampered_with_is_refetched_or_refused(self):
        self.setup_one({"pkg/a.rs": b"fn a() {}"})
        self.fetch(only=["r0"])
        repo = corpus.load_manifest(self.manifest)["by_id"]["r0"]
        # Tamper with the extracted tree: the stamp no longer matches.
        with open(os.path.join(corpus.scan_root(self.cache, repo), "a.rs"), "ab") as f:
            f.write(b"// added")
        self.assertFalse(corpus.is_verified(self.cache, repo))
        self.fetch(only=["r0"])
        self.assertTrue(corpus.is_verified(self.cache, repo))

    def test_hostile_archives_fail_cleanly(self):
        def symlink(t):
            i = tarfile.TarInfo("pkg/link")
            i.type = tarfile.SYMTYPE
            i.linkname = "/etc/passwd"
            t.addfile(i)

        def hardlink(t):
            i = tarfile.TarInfo("pkg/hard")
            i.type = tarfile.LNKTYPE
            i.linkname = "pkg/a.rs"
            t.addfile(i)

        def device(t):
            i = tarfile.TarInfo("pkg/dev")
            i.type = tarfile.CHRTYPE
            t.addfile(i)

        cases = {
            "parent traversal": ({"pkg/../../escape.rs": b"x"}, None),
            "absolute path": ({"/tmp/escape.rs": b"x"}, None),
            "backslash path": ({"pkg\\..\\escape.rs": b"x"}, None),
            "symlink": ({"pkg/a.rs": b"x"}, symlink),
            "hard link": ({"pkg/a.rs": b"x"}, hardlink),
            "device": ({"pkg/a.rs": b"x"}, device),
        }
        for what, (files, extra) in cases.items():
            with self.subTest(what):
                self.setup_one(files, extra)
                with self.assertRaises(corpus.CorpusError):
                    self.fetch(only=["r0"])
                self.assertFalse(os.path.exists(os.path.join(self.dir, "escape.rs")))
                self.assertFalse(os.path.exists(os.path.join(self.cache, "r0", "tree")))

    def test_size_and_member_caps(self):
        self.setup_one({"pkg/big.bin": b"\0" * 4096, "pkg/a": b"1", "pkg/b": b"2"})
        with mock.patch.object(corpus, "MAX_TOTAL_BYTES", 1024):
            with self.assertRaisesRegex(corpus.CorpusError, "bytes"):
                self.fetch(only=["r0"])
        with mock.patch.object(corpus, "MAX_MEMBERS", 2):
            with self.assertRaisesRegex(corpus.CorpusError, "members"):
                self.fetch(only=["r0"])
        with mock.patch.object(corpus, "MAX_ARCHIVE_BYTES", 10):
            with self.assertRaisesRegex(corpus.CorpusError, "larger"):
                self.fetch(only=["r0"])

    def test_corrupt_archive_fails_cleanly(self):
        path = os.path.join(self.mirror, "r0.tar.gz")
        with open(path, "wb") as f:
            f.write(b"\x1f\x8b\x08\x00not really gzip")
        with open(path, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.write_manifest([repo_entry("r0", sha, split="holdout")] + [
            repo_entry(f"r{i}", "0" * 64) for i in range(1, 5)])
        with self.assertRaises(corpus.CorpusError):
            self.fetch(only=["r0"])

    def test_zip_archives(self):
        path = os.path.join(self.mirror, "r0.zip")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("pkg/Main.java", "class Main {}\n")
        with open(path, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.write_manifest([repo_entry("r0", sha, split="holdout", archive_name="r0.zip", fmt="zip")] + [
            repo_entry(f"r{i}", "0" * 64) for i in range(1, 5)])
        self.fetch(only=["r0"])
        repo = corpus.load_manifest(self.manifest)["by_id"]["r0"]
        self.assertTrue(os.path.isfile(os.path.join(corpus.scan_root(self.cache, repo), "Main.java")))

        with zipfile.ZipFile(path, "w") as z:
            z.writestr("../escape.java", "x")
        with open(path, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.write_manifest([repo_entry("r0", sha, split="holdout", archive_name="r0.zip", fmt="zip")] + [
            repo_entry(f"r{i}", "0" * 64) for i in range(1, 5)])
        with self.assertRaises(corpus.CorpusError):
            self.fetch(only=["r0"])

    def test_missing_root_fails(self):
        self.setup_one({"other/a.rs": b"x"})
        with self.assertRaisesRegex(corpus.CorpusError, "root"):
            self.fetch(only=["r0"])


class DownloadRetryTests(Fixture):
    """A registry that rate-limits (HTTP 429) or fails transiently is retried
    with pauses; other HTTP errors fail at once. urlopen is a stub."""

    URL = "https://registry.example/pkg.tar.gz"

    def urlopen(self, statuses):
        calls = []

        def fake(url, timeout=None):
            calls.append(url)
            code = statuses[len(calls) - 1] if len(calls) <= len(statuses) else 200
            if code != 200:
                raise urllib.error.HTTPError(url, code, "stub", {}, None)
            return io.BytesIO(b"archive bytes")
        return fake, calls

    def run_download(self, statuses):
        fake, calls = self.urlopen(statuses)
        pauses = []
        dest = os.path.join(self.dir, "out.part")
        with mock.patch.object(urllib.request, "urlopen", fake):
            try:
                corpus.download(self.URL, dest, sleep=pauses.append)
            finally:
                self.calls, self.pauses = calls, pauses
        with open(dest, "rb") as f:
            return f.read()

    def test_rate_limit_is_retried(self):
        self.assertEqual(self.run_download([429, 503]), b"archive bytes")
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.pauses, list(corpus.RETRY_PAUSES[:2]))

    def test_persistent_rate_limit_fails_cleanly(self):
        n = len(corpus.RETRY_PAUSES) + 1
        with self.assertRaisesRegex(corpus.CorpusError, "429"):
            self.run_download([429] * n)
        self.assertEqual(len(self.calls), n)

    def test_not_found_is_not_retried(self):
        with self.assertRaisesRegex(corpus.CorpusError, "404"):
            self.run_download([404])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.pauses, [])


# ---------------------------------------------------------------------------
# corpus_eval.py

NAMES = {
    "RSA": "Rsa", "RSA-1024": "Rsa", "RSA-2048": "Rsa", "SHA-1": "Sha1", "SHA-256": "Sha2",
    "SHA-384": "Sha2", "ECDSA-P256": "Ecdsa", "ECDSA": "Ecdsa", "ECDH-P256": "Ecdh", "MD5": "Md5",
    "AES-256-GCM": "Aes",
}


def finding(path, line, name, usage="unknown", detector="d", asset="algorithm"):
    return {
        "asset": {"type": asset},
        "algorithm": {"name": name, "family": NAMES.get(name, "other").lower()} if name else None,
        "usage": usage,
        "location": {"path": path, "line": line},
        "detector": detector,
    }


def label(file, line, algorithm, usage="unknown", **kw):
    d = {"file": file, "line": line, "algorithm": algorithm, "usage": usage}
    d.update(kw)
    return d


class MatchTests(unittest.TestCase):
    def evaluate(self, labels, findings, files=("a.rs",)):
        return corpus_eval.evaluate({"files": list(files), "labels": labels}, findings, NAMES)

    def test_exact_family_fp_fn(self):
        labels = [
            label("a.rs", 3, "RSA-2048", "authentication"),   # exact match
            label("a.rs", 5, "RSA-2048"),                     # family match (size unknown)
            label("a.rs", 7, "SHA-256", "integrity"),         # missed
        ]
        findings = [
            finding("a.rs", 3, "RSA-2048", "authentication"),
            finding("a.rs", 5, "RSA"),
            finding("a.rs", 9, "MD5"),                          # false positive
            finding("b.rs", 1, "MD5"),                          # outside the labelled files: ignored
            finding("a.rs", 4, None, asset="library"),          # not an algorithm finding: ignored
        ]
        r = self.evaluate(labels, findings)
        c = r["counts"]["rust"]
        self.assertEqual((c["tp"], c["fp"], c["fn"], c["exact"], c["usage_agree"]), (2, 1, 1, 1, 2))
        self.assertEqual(c["labels"], 3)

    def test_line_range_and_wrong_line(self):
        labels = [label("a.rs", 10, "RSA-2048", end_line=12)]
        r = self.evaluate(labels, [finding("a.rs", 12, "RSA-2048")])
        self.assertEqual(r["counts"]["rust"]["tp"], 1)
        r = self.evaluate(labels, [finding("a.rs", 13, "RSA-2048")])
        self.assertEqual((r["counts"]["rust"]["tp"], r["counts"]["rust"]["fp"]), (0, 1))

    def test_wrong_family_is_a_miss_and_a_false_positive(self):
        r = self.evaluate([label("a.rs", 1, "ECDSA-P256")], [finding("a.rs", 1, "ECDH-P256")])
        c = r["counts"]["rust"]
        self.assertEqual((c["tp"], c["fp"], c["fn"]), (0, 1, 1))

    def test_exact_matches_are_preferred(self):
        labels = [label("a.rs", 1, "SHA-256"), label("a.rs", 1, "SHA-384")]
        findings = [finding("a.rs", 1, "SHA-384"), finding("a.rs", 1, "SHA-256")]
        c = self.evaluate(labels, findings)["counts"]["rust"]
        self.assertEqual((c["tp"], c["exact"]), (2, 2))

    def test_optional_labels_and_duplicates(self):
        labels = [label("a.rs", 1, "ECDSA-P256"), label("a.rs", 1, "SHA-256", optional=True)]
        findings = [finding("a.rs", 1, "ECDSA-P256"), finding("a.rs", 1, "ECDSA-P256", detector="other"),
                    finding("a.rs", 1, "SHA-256")]
        c = self.evaluate(labels, findings)["counts"]["rust"]
        # The optional hash neither counts as found nor as a false positive;
        # the second report of the same occurrence is a duplicate, not a false positive.
        self.assertEqual((c["labels"], c["tp"], c["fp"], c["fn"], c["duplicates"], c["optional_hit"]),
                         (1, 1, 0, 0, 1, 1))
        c = self.evaluate(labels, [finding("a.rs", 1, "ECDSA-P256")])["counts"]["rust"]
        self.assertEqual((c["fn"], c["optional_hit"]), (0, 0))

    def test_languages_by_extension(self):
        labels = [label("a.js", 1, "MD5"), label("b.mjs", 1, "MD5"), label("c.rs", 1, "MD5")]
        findings = [finding("a.js", 1, "MD5"), finding("c.rs", 1, "MD5")]
        r = self.evaluate(labels, findings, files=("a.js", "b.mjs", "c.rs"))
        self.assertEqual(r["counts"]["javascript"]["tp"], 1)
        self.assertEqual(r["counts"]["javascript"]["fn"], 1)
        self.assertEqual(r["counts"]["rust"]["tp"], 1)

    def test_metrics(self):
        m = corpus_eval.metrics({"tp": 3, "fp": 1, "fn": 1, "exact": 2, "usage_agree": 1, "labels": 4})
        self.assertAlmostEqual(m["precision"], 0.75)
        self.assertAlmostEqual(m["recall"], 0.75)
        m = corpus_eval.metrics({"tp": 0, "fp": 0, "fn": 0, "exact": 0, "usage_agree": 0, "labels": 0})
        self.assertIsNone(m["precision"])
        self.assertIsNone(m["recall"])


class LabelFileTests(Fixture):
    def write(self, name, text):
        p = os.path.join(self.dir, name)
        with open(p, "w") as f:
            f.write(textwrap.dedent(text))
        return p

    def tree(self):
        root = os.path.join(self.dir, "tree")
        os.makedirs(os.path.join(root, "src"), exist_ok=True)
        with open(os.path.join(root, "src", "a.rs"), "w") as f:
            f.write("line 1\nline 2\nline 3\n")
        return root

    def good(self):
        return """
            schema_version = 1
            repo = "r1"
            files = ["src/a.rs"]

            [[label]]
            file = "src/a.rs"
            line = 2
            algorithm = "SHA-256"
            usage = "integrity"
        """

    def test_valid(self):
        labels = corpus_eval.load_labels(self.write("l.toml", self.good()), "r1", NAMES, self.tree())
        self.assertEqual(len(labels["labels"]), 1)

    def test_invalid_label_files_fail_cleanly(self):
        root = self.tree()
        cases = {
            "unknown algorithm": ('"SHA-256"', '"SHA-257"'),
            "line past the end": ("line = 2", "line = 9"),
            "line zero": ("line = 2", "line = 0"),
            "end before start": ("line = 2", "line = 2\nend_line = 1"),
            "unknown usage": ('"integrity"', '"vibes"'),
            "file not in scope": ('file = "src/a.rs"', 'file = "src/b.rs"'),
            "unknown key": ("line = 2", "line = 2\ncolour = 1"),
            "wrong repo": ('repo = "r1"', 'repo = "r2"'),
            "scope file missing": ('files = ["src/a.rs"]', 'files = ["src/a.rs", "src/gone.rs"]'),
            "escaping path": ('files = ["src/a.rs"]', 'files = ["src/a.rs", "../x.rs"]'),
            "not toml": ("schema_version = 1", "schema_version = = 1"),
        }
        for what, (old, new) in cases.items():
            with self.subTest(what):
                text = self.good().replace(old, new, 1)
                with self.assertRaises(corpus.CorpusError):
                    corpus_eval.load_labels(self.write("l.toml", text), "r1", NAMES, root)

    def test_duplicate_label_rejected(self):
        text = self.good() + textwrap.dedent("""
            [[label]]
            file = "src/a.rs"
            line = 2
            algorithm = "SHA-256"
            usage = "integrity"
        """)
        with self.assertRaisesRegex(corpus.CorpusError, "duplicate"):
            corpus_eval.load_labels(self.write("l.toml", text), "r1", NAMES, self.tree())

    def test_names_from_the_classification_snapshot(self):
        names = corpus_eval.load_names(os.path.join(REPO, "crates", "aegisq-core", "tests", "snapshots",
                                                    "classification.txt"))
        self.assertEqual(names["RSA-2048"], "Rsa")
        self.assertEqual(names["ECDSA-P256"], "Ecdsa")
        self.assertEqual(names["ML-KEM-768"], "MlKem")
        self.assertNotIn("banana", names)


class GateTests(unittest.TestCase):
    def report(self, **langs):
        return {"splits": {"train": {"languages": {
            lang: dict(corpus_eval.metrics(c), **c) for lang, c in langs.items()}}}}

    def counts(self, tp, fp, fn, exact=None, usage=None):
        return {"labels": tp + fn, "tp": tp, "fp": fp, "fn": fn, "exact": tp if exact is None else exact,
                "usage_agree": tp if usage is None else usage, "duplicates": 0, "optional_hit": 0}

    def test_no_change_and_improvement_pass(self):
        base = self.report(rust=self.counts(5, 2, 3))
        self.assertEqual(corpus_eval.regressions(base, base), [])
        better = self.report(rust=self.counts(6, 1, 2))
        self.assertEqual(corpus_eval.regressions(base, better), [])

    def test_each_regression_is_caught(self):
        base = self.report(rust=self.counts(5, 2, 3))
        for what, cur in {
            "recall": self.counts(4, 2, 4),
            "precision": self.counts(5, 3, 3),
            "exact": self.counts(5, 2, 3, exact=4),
            "usage": self.counts(5, 2, 3, usage=4),
        }.items():
            with self.subTest(what):
                problems = corpus_eval.regressions(base, self.report(rust=cur))
                self.assertTrue(any(what in p for p in problems), problems)

    def test_missing_language_is_a_regression(self):
        base = self.report(rust=self.counts(5, 2, 3), javascript=self.counts(1, 0, 0))
        problems = corpus_eval.regressions(base, self.report(rust=self.counts(5, 2, 3)))
        self.assertTrue(any("javascript" in p for p in problems), problems)


STUB = '''
import json, os, sys
args = sys.argv[1:]
assert args[0] == "scan", args
root = args[1]
out = args[args.index("--output") + 1]
drop = os.environ.get("STUB_DROP_DETECTOR", "")
findings = []
for rel in sorted(os.listdir(os.path.join(root, "src"))):
    for n, line in enumerate(open(os.path.join(root, "src", rel)), 1):
        for name, det in (("RSA-2048", "rsa.rule"), ("SHA-256", "sha.rule")):
            if name in line and det != drop:
                findings.append({"asset": {"type": "algorithm"}, "algorithm": {"name": name, "family": "x"},
                                 "usage": "unknown", "location": {"path": "src/" + rel, "line": n},
                                 "detector": det})
        # An over-matching rule: a finding on an unlabelled line.
        if os.environ.get("STUB_OVERMATCH") and "let x" in line:
            findings.append({"asset": {"type": "algorithm"}, "algorithm": {"name": "MD5", "family": "x"},
                             "usage": "unknown", "location": {"path": "src/" + rel, "line": n},
                             "detector": "overbroad.rule"})
json.dump({"tool": "aegisq", "version": "0.0.0-stub", "findings": findings}, open(out, "w"))
'''


class EndToEndTests(Fixture):
    """corpus.py fetch, then corpus_eval.py against a stub scanner: the gate
    passes on the baseline and fails when one rule's findings disappear or a
    rule starts reporting false positives."""

    def setUp(self):
        super().setUp()
        repos = []
        for i in range(5):
            rid = f"r{i}"
            sha = self.add_tar(rid, {f"pkg/src/m{i}.rs": b"let k = RSA-2048;\nlet h = SHA-256;\nlet x = 1;\n"})
            repos.append(repo_entry(rid, sha, split="holdout" if i == 4 else "train"))
            sub = "holdout" if i == 4 else "labels"
            with open(os.path.join(self.corpus_dir, sub, f"{rid}.toml"), "w") as f:
                f.write(textwrap.dedent(f"""\
                    schema_version = 1
                    repo = "{rid}"
                    files = ["src/m{i}.rs"]

                    [[label]]
                    file = "src/m{i}.rs"
                    line = 1
                    algorithm = "RSA-2048"
                    usage = "authentication"

                    [[label]]
                    file = "src/m{i}.rs"
                    line = 2
                    algorithm = "SHA-256"
                    usage = "integrity"
                """))
        self.write_manifest(repos)
        self.fetch()
        self.stub = os.path.join(self.dir, "aegisq_stub.py")
        with open(self.stub, "w") as f:
            f.write(STUB)
        self.baseline = os.path.join(self.corpus_dir, "BASELINE.json")
        self.names = os.path.join(REPO, "crates", "aegisq-core", "tests", "snapshots", "classification.txt")

    def run_eval(self, *extra, env=None):
        argv = ["--manifest", self.manifest, "--cache", self.cache, "--baseline", self.baseline,
                "--aegisq", f"{sys.executable} -I {self.stub}", "--names", self.names, *extra]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or {}), redirect_stdout(out), redirect_stderr(err):
            code = corpus_eval.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_gate(self):
        code, out, _ = self.run_eval("--update-baseline")
        self.assertEqual(code, 0, out)
        with open(self.baseline) as f:
            base = json.load(f)
        self.assertEqual(base["splits"]["train"]["languages"]["rust"]["recall"], 1.0)
        self.assertEqual(base["splits"]["holdout"]["languages"]["rust"]["tp"], 2)
        # The baseline holds aggregates only: no holdout file names, and the
        # per-repository breakdown covers training repositories alone.
        self.assertNotIn("m4.rs", json.dumps(base))
        self.assertEqual(sorted(base["repos"]), ["r0", "r1", "r2", "r3"])

        code, out, _ = self.run_eval()
        self.assertEqual(code, 0, out)
        self.assertIn("rust", out)
        self.assertIn("precision", out)

        # Negative control: removing one rule makes the gate fail.
        code, out, err = self.run_eval(env={"STUB_DROP_DETECTOR": "sha.rule"})
        self.assertEqual(code, 1, out + err)
        self.assertIn("regression", (out + err).lower())
        # Holdout details stay hidden unless asked for.
        self.assertNotIn("m4.rs", out + err)
        code, out, err = self.run_eval("--details", "--show-holdout", env={"STUB_DROP_DETECTOR": "sha.rule"})
        self.assertEqual(code, 1)
        self.assertIn("m4.rs", out + err)

        # Negative control for precision: a rule that over-matches makes the
        # gate fail although recall is unchanged.
        code, out, err = self.run_eval(env={"STUB_OVERMATCH": "1"})
        self.assertEqual(code, 1, out + err)
        self.assertIn("precision fell", out + err)
        self.assertNotIn("recall fell", out + err)

    def test_changed_labels_need_a_new_baseline(self):
        self.assertEqual(self.run_eval("--update-baseline")[0], 0)
        path = os.path.join(self.corpus_dir, "labels", "r0.toml")
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(text.replace('usage = "integrity"', 'usage = "unknown"'))
        code, out, err = self.run_eval()
        self.assertEqual(code, 1)
        self.assertIn("--update-baseline", out + err)

    def test_unfetched_corpus_is_an_error_not_a_skip(self):
        self.assertEqual(self.run_eval("--update-baseline")[0], 0)
        corpus.remove_tree(os.path.join(self.cache, "r2"))
        code, out, err = self.run_eval()
        self.assertEqual(code, 2)
        self.assertIn("corpus.py fetch", out + err)

    def test_scanner_failure_is_an_error(self):
        code, out, err = self.run_eval("--update-baseline")
        self.assertEqual(code, 0)
        argv = ["--manifest", self.manifest, "--cache", self.cache, "--baseline", self.baseline,
                "--aegisq", f"{sys.executable} -c 'import sys; sys.exit(3)'", "--names", self.names]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(corpus_eval.main(argv), 2)


class CommittedCorpusTests(unittest.TestCase):
    """The committed manifest, labels and baseline are well formed (offline)."""

    def test_manifest_labels_and_baseline(self):
        d = os.path.join(REPO, "tests", "corpus")
        m = corpus.load_manifest(os.path.join(d, "MANIFEST.toml"))
        names = corpus_eval.load_names(os.path.join(REPO, "crates", "aegisq-core", "tests", "snapshots",
                                                    "classification.txt"))
        for repo in m["repos"]:
            path = corpus_eval.labels_path(d, repo)
            self.assertTrue(os.path.isfile(path), path)
            # Without the fetched tree, check everything but line numbers.
            labels = corpus_eval.load_labels(path, repo["id"], names, None)
            self.assertTrue(labels["labels"], repo["id"])
        with open(os.path.join(d, "BASELINE.json")) as f:
            base = json.load(f)
        self.assertEqual(base["labels_sha256"], corpus_eval.labels_digest(d, m))
        holdout = [r for r in m["repos"] if r["split"] == "holdout"]
        self.assertTrue(holdout)
        for r in holdout:
            self.assertIn(os.sep + "holdout" + os.sep, corpus_eval.labels_path(d, r))


if __name__ == "__main__":
    unittest.main()
