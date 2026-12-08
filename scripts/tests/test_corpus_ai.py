#!/usr/bin/env python3
"""Tests for the AI corpus gate: scripts/corpus_eval_ai.py (experimental, UNREVIEWED).

Run: python3 scripts/tests/test_corpus_ai.py   (standard library only, offline)

corpus_eval_ai.py must match `ai_assets` to labels the documented way (kind
and line, optional labels absorbing, duplicates, provider agreement), refuse
malformed label files with an error rather than a traceback, and its gate
must fail when one detector's assets disappear or a detector over-matches
(the negative control for "removing one AI rule makes the gate fail"). It
must never print a credential value.

These tests never touch the network: archives are built in a temporary
directory and fetched with --mirror (through the fixture of
scripts/tests/test_corpus.py), and a stub stands in for `aegisq`.
"""

import importlib.util
import io
import json
import os
import sys
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

sys.dont_write_bytecode = True


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load("corpus_eval_ai", os.path.join(REPO, "scripts", "corpus_eval_ai.py"))
corpus = ev.corpus
_tc = load("test_corpus_fixture", os.path.join(HERE, "test_corpus.py"))
CorpusFixture = _tc.Fixture
repo_entry = _tc.repo_entry
del _tc

CANARY = "zqx-canary-value-7f3e"


def labelset(files, *labels):
    return {"files": list(files), "labels": [
        dict({"end_line": lab.get("end_line", lab["line"]), "provider": None, "optional": False}, **lab)
        for lab in labels]}


def asset(path, line, kind, provider=None, detector="d"):
    return {"kind": kind, "provider": provider, "location": {"path": path, "line": line}, "detector": detector,
            "name": "x"}


class MatchingTests(unittest.TestCase):
    def test_kind_and_line_match_and_misses(self):
        ls = labelset(["a.py"],
                      {"file": "a.py", "line": 3, "kind": "ai-endpoint", "provider": "openai"},
                      {"file": "a.py", "line": 5, "kind": "ai-sdk", "provider": "openai"})
        res = ev.evaluate(ls, [asset("a.py", 3, "ai-endpoint", "openai"),
                               asset("a.py", 5, "ai-model"),          # wrong kind: FP, and line 5 is missed
                               asset("b.py", 1, "ai-sdk", "openai")])  # out of scope: not counted
        k = res["kinds"]
        self.assertEqual((k["ai-endpoint"]["tp"], k["ai-endpoint"]["fp"], k["ai-endpoint"]["fn"]), (1, 0, 0))
        self.assertEqual((k["ai-sdk"]["tp"], k["ai-sdk"]["fn"]), (0, 1))
        self.assertEqual(k["ai-model"]["fp"], 1)
        self.assertEqual(res["languages"]["python"]["labels"], 2)
        self.assertNotIn("b.py", json.dumps(res))

    def test_line_ranges_optional_labels_and_duplicates(self):
        ls = labelset(["mcp.json"],
                      {"file": "mcp.json", "line": 4, "end_line": 7, "kind": "mcp-server"},
                      {"file": "mcp.json", "line": 9, "kind": "ai-credential", "optional": True})
        res = ev.evaluate(ls, [asset("mcp.json", 6, "mcp-server"), asset("mcp.json", 7, "mcp-server"),
                               asset("mcp.json", 9, "ai-credential"), asset("mcp.json", 9, "ai-credential")])
        c = res["kinds"]
        self.assertEqual((c["mcp-server"]["tp"], c["mcp-server"]["fp"], c["mcp-server"]["duplicates"]), (1, 0, 1))
        self.assertEqual((c["ai-credential"]["fp"], c["ai-credential"]["optional_hit"],
                          c["ai-credential"]["duplicates"], c["ai-credential"]["labels"]), (0, 1, 1, 0))
        self.assertEqual(res["languages"]["config"]["tp"], 1)

    def test_provider_agreement(self):
        ls = labelset(["a.go"],
                      {"file": "a.go", "line": 1, "kind": "ai-endpoint", "provider": "google-vertex"},
                      {"file": "a.go", "line": 2, "kind": "ai-endpoint", "provider": "Azure_OpenAI"},
                      {"file": "a.go", "line": 3, "kind": "ai-model"})
        res = ev.evaluate(ls, [asset("a.go", 1, "ai-endpoint", "google"), asset("a.go", 2, "ai-endpoint", "azure-openai"),
                               asset("a.go", 3, "ai-model", "openai")])
        c = res["kinds"]["ai-endpoint"]
        self.assertEqual((c["tp"], c["provider_labels"], c["provider_agree"]), (2, 2, 1))
        self.assertEqual(res["kinds"]["ai-model"]["provider_labels"], 0)
        self.assertIn(("provider", "a.go", 1, "ai-endpoint", "google-vertex found as google"), res["outcomes"])

    def test_metrics_and_regressions(self):
        def report(**kinds):
            return {"splits": {"train": {"kinds": {k: dict(v, **ev.metrics(v)) for k, v in kinds.items()},
                                         "languages": {}, "total": ev.zero()}}}

        def counts(tp, fp, fn, agree=0):
            return dict(ev.zero(), labels=tp + fn, tp=tp, fp=fp, fn=fn, provider_agree=agree)

        base = report(**{"ai-sdk": counts(4, 1, 2, 3)})
        self.assertEqual(ev.regressions(base, report(**{"ai-sdk": counts(4, 1, 2, 3)})), [])
        self.assertEqual(ev.regressions(base, report(**{"ai-sdk": counts(6, 0, 0, 5)})), [])
        for cur, what in ((counts(3, 1, 3, 3), "recall fell"), (counts(4, 3, 2, 3), "precision fell"),
                          (counts(4, 1, 2, 2), "provider agreement fell")):
            problems = ev.regressions(base, report(**{"ai-sdk": cur}))
            self.assertTrue(any(what in p for p in problems), (what, problems))
        self.assertTrue(any("no longer measured" in p for p in ev.regressions(base, report())))


class LabelFileTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "tree")
        os.makedirs(self.root)
        with open(os.path.join(self.root, "a.py"), "w") as f:
            f.write("x = 1\ny = 2\n")

    def check(self, body, root=True):
        path = os.path.join(self.tmp.name, "r.toml")
        with open(path, "w") as f:
            f.write('schema_version = 1\nrepo = "r"\nfiles = ["a.py"]\n\n' + textwrap.dedent(body))
        return ev.load_labels(path, "r", self.root if root else None)

    def test_valid(self):
        ls = self.check('[[label]]\nfile = "a.py"\nline = 2\nkind = "ai-sdk"\nprovider = "openai"\n')
        self.assertEqual(ls["labels"][0]["provider"], "openai")

    def test_invalid_label_files_fail_cleanly(self):
        for body, what in (
                ('[[label]]\nfile = "a.py"\nline = 2\nkind = "ai-crystal-ball"\n', "kind must be"),
                ('[[label]]\nfile = "a.py"\nline = 3\nkind = "ai-sdk"\n', "past the end"),
                ('[[label]]\nfile = "b.py"\nline = 1\nkind = "ai-sdk"\n', "not listed"),
                ('[[label]]\nfile = "a.py"\nline = 1\nkind = "ai-sdk"\nprovider = ""\n', "provider"),
                ('[[label]]\nfile = "a.py"\nline = 1\nkind = "ai-sdk"\nvalue = "sk-x"\n', "unknown keys"),
                ('[[label]]\nfile = "a.py"\nline = 2\nend_line = 1\nkind = "ai-sdk"\n', "not a range"),
                ('[[label]]\nfile = "a.py"\nline = 1\nkind = "ai-sdk"\n[[label]]\nfile = "a.py"\nline = 1\n'
                 'kind = "ai-sdk"\n', "duplicate"),
                ('[[label]\n', "")):
            with self.assertRaises(corpus.CorpusError, msg=body) as cm:
                self.check(body)
            self.assertIn(what, str(cm.exception))


STUB = '''
import json, os, sys
args = sys.argv[1:]
assert args[0] == "scan" and "--ai" in args, args
root = args[1]
out = args[args.index("--output") + 1]
drop = os.environ.get("STUB_DROP_DETECTOR", "")
assets = []
for d, _, files in os.walk(root):
    for f in sorted(files):
        rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
        for n, line in enumerate(open(os.path.join(d, f)), 1):
            for marker, kind, provider, det in (("api.openai.com", "ai-endpoint", "openai", "endpoint.openai"),
                                                ("openai>=", "ai-sdk", "openai", "manifest.openai"),
                                                ("sk-xxxx", "ai-credential", "openai", "credential.placeholder")):
                if marker in line and det != drop:
                    assets.append({"kind": kind, "provider": provider, "name": marker, "detector": det,
                                   "evidence": "''' + CANARY + '''", "location": {"path": rel, "line": n}})
            if os.environ.get("STUB_OVERMATCH") and "x = 1" in line:
                assets.append({"kind": "ai-model", "name": "m", "detector": "overbroad",
                               "location": {"path": rel, "line": n}})
json.dump({"tool": "aegisq", "version": "0.0.0-stub", "findings": [], "ai_assets": assets}, open(out, "w"))
'''


class EndToEndTests(CorpusFixture):
    """corpus.py fetch, then corpus_eval_ai.py against a stub scanner: the gate
    passes on the baseline and fails when one detector's assets disappear or
    a detector starts reporting false positives."""

    def setUp(self):
        super().setUp()
        for sub in ("labels", "holdout"):
            os.makedirs(os.path.join(self.corpus_dir, sub, "ai"), exist_ok=True)
        repos = []
        for i in range(5):
            rid = f"ai-r{i}"
            split = "holdout" if i == 4 else "train"
            sha = self.add_tar(rid, {f"pkg/app{i}.py": b'BASE = "https://api.openai.com/v1"\nx = 1\n',
                                     "pkg/pyproject.toml": b'dependencies = [\n    "openai>=1",\n]\n'})
            repos.append(repo_entry(rid, sha, split=split, language="python"))
            with open(os.path.join(self.corpus_dir, "holdout" if split == "holdout" else "labels", "ai",
                                   f"{rid}.toml"), "w") as f:
                f.write(textwrap.dedent(f"""\
                    schema_version = 1
                    repo = "{rid}"
                    files = ["app{i}.py", "pyproject.toml"]

                    [[label]]
                    file = "app{i}.py"
                    line = 1
                    kind = "ai-endpoint"
                    provider = "openai"

                    [[label]]
                    file = "pyproject.toml"
                    line = 2
                    kind = "ai-sdk"
                    provider = "openai"
                """))
        self.write_manifest(repos)
        with redirect_stdout(io.StringIO()):
            self.fetch()
        self.synthetic = os.path.join(self.dir, "synthetic")
        os.makedirs(self.synthetic)
        with open(os.path.join(self.synthetic, "neg.py"), "w") as f:
            f.write('# https://api.openai.com is mentioned in a comment\nKEY = "sk-xxxxxxxx"\n')
        with open(os.path.join(self.corpus_dir, "labels", "ai", f"{ev.SYNTHETIC_ID}.toml"), "w") as f:
            f.write(textwrap.dedent(f"""\
                schema_version = 1
                repo = "{ev.SYNTHETIC_ID}"
                files = ["neg.py"]

                [[label]]
                file = "neg.py"
                line = 2
                kind = "ai-credential"
                optional = true
            """))
        self.stub = os.path.join(self.dir, "aegisq_stub.py")
        with open(self.stub, "w") as f:
            f.write(STUB)
        self.baseline = os.path.join(self.corpus_dir, "AI_BASELINE.json")

    def run_eval(self, *extra, env=None, aegisq=None):
        argv = ["--manifest", self.manifest, "--cache", self.cache, "--baseline", self.baseline,
                "--synthetic", self.synthetic, "--aegisq", aegisq or f"{sys.executable} -I {self.stub}", *extra]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env or {}), redirect_stdout(out), redirect_stderr(err):
            code = ev.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_gate(self):
        code, out, err = self.run_eval("--update-baseline")
        self.assertEqual(code, 0, out + err)
        with open(self.baseline) as f:
            base = json.load(f)
        train = base["splits"]["train"]
        self.assertEqual(train["kinds"]["ai-sdk"]["recall"], 1.0)
        self.assertEqual(train["kinds"]["ai-endpoint"]["fp"], 1)  # the comment in the synthetic negative
        self.assertEqual(train["kinds"]["ai-credential"]["optional_hit"], 1)  # the placeholder
        self.assertEqual(base["splits"]["holdout"]["total"]["tp"], 2)
        self.assertNotIn("app4.py", json.dumps(base))
        self.assertEqual(sorted(base["repos"]), ["ai-r0", "ai-r1", "ai-r2", "ai-r3", ev.SYNTHETIC_ID])

        code, out, err = self.run_eval("--details")
        self.assertEqual(code, 0, out + err)
        self.assertIn("ai-endpoint", out)
        self.assertNotIn(CANARY, out + err)

        # Negative control: removing one detector makes the gate fail.
        code, out, err = self.run_eval(env={"STUB_DROP_DETECTOR": "manifest.openai"})
        self.assertEqual(code, 1, out + err)
        self.assertIn("train/ai-sdk: recall fell", err)
        self.assertNotIn("app4.py", out + err)
        code, out, err = self.run_eval("--details", "--show-holdout", env={"STUB_DROP_DETECTOR": "manifest.openai"})
        self.assertEqual(code, 1)
        self.assertIn("ai-r4: missed", out)
        self.assertNotIn(CANARY, out + err)

        # Negative control for precision.
        code, out, err = self.run_eval(env={"STUB_OVERMATCH": "1"})
        self.assertEqual(code, 1, out + err)
        self.assertIn("precision fell", err)
        self.assertNotIn("recall fell", err)

    def test_changed_inputs_need_a_new_baseline(self):
        self.assertEqual(self.run_eval("--update-baseline")[0], 0)
        with open(os.path.join(self.synthetic, "neg.py"), "a") as f:
            f.write("# changed\n")
        code, out, err = self.run_eval()
        self.assertEqual(code, 1)
        self.assertIn("--update-baseline", err)

    def test_unfetched_corpus_is_an_error_not_a_skip(self):
        self.assertEqual(self.run_eval("--update-baseline")[0], 0)
        corpus.remove_tree(os.path.join(self.cache, "ai-r2"))
        code, out, err = self.run_eval()
        self.assertEqual(code, 2)
        self.assertIn("corpus.py --manifest", err)

    def test_scanner_failure_and_a_build_without_ai_are_errors(self):
        code, _, err = self.run_eval("--update-baseline", aegisq=f"{sys.executable} -c 'import sys; sys.exit(3)'")
        self.assertEqual(code, 2, err)
        no_ai = f"{sys.executable} -c \"import sys; sys.stderr.write('unexpected argument --ai'); sys.exit(2)\""
        code, _, err = self.run_eval("--update-baseline", aegisq=no_ai)
        self.assertEqual(code, 2, err)
        self.assertIn("experimental-ai", err)
        crypto_only = f"{sys.executable} -c \"import json, sys; a = sys.argv[1:]; " \
                      f"json.dump({{'findings': []}}, open(a[a.index('--output') + 1], 'w'))\""
        code, _, err = self.run_eval("--update-baseline", aegisq=crypto_only)
        self.assertEqual(code, 2, err)
        self.assertIn("ai_assets", err)

    def test_reserved_synthetic_id(self):
        m = corpus.load_manifest(self.manifest)
        repos = [dict(r) for r in m["repos"]]
        repos[0]["id"] = ev.SYNTHETIC_ID
        self.write_manifest(repos)
        code, _, err = self.run_eval()
        self.assertEqual(code, 2)
        self.assertIn("reserved", err)


class CommittedCorpusTests(unittest.TestCase):
    """The committed AI manifest, labels, synthetic negatives and baseline are well formed (offline)."""

    def test_manifest_labels_and_baseline(self):
        d = os.path.join(REPO, "tests", "corpus")
        m = corpus.load_manifest(os.path.join(d, "AI_MANIFEST.toml"))
        crypto = corpus.load_manifest(os.path.join(d, "MANIFEST.toml"))
        self.assertFalse({r["id"] for r in m["repos"]} & {r["id"] for r in crypto["repos"]})
        for repo in m["repos"]:
            self.assertTrue(repo["id"].startswith("ai-"), repo["id"])
            path = ev.labels_path(d, repo)
            self.assertTrue(os.path.isfile(path), path)
            ev.load_labels(path, repo["id"], None)  # line numbers need the fetched tree
        synthetic = ev.labels_path(d, {"id": ev.SYNTHETIC_ID, "split": "train"})
        ev.load_labels(synthetic, ev.SYNTHETIC_ID, ev.DEFAULT_SYNTHETIC)
        with open(os.path.join(d, "AI_BASELINE.json")) as f:
            base = json.load(f)
        self.assertEqual(base["labels_sha256"], ev.labels_digest(d, m, ev.DEFAULT_SYNTHETIC))
        holdout = [r for r in m["repos"] if r["split"] == "holdout"]
        self.assertTrue(holdout)
        for r in holdout:
            self.assertIn(os.sep + "holdout" + os.sep, ev.labels_path(d, r))
            self.assertNotIn(r["id"], base["repos"])


if __name__ == "__main__":
    unittest.main()
