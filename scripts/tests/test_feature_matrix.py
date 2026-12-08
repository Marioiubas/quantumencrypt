#!/usr/bin/env python3
"""Tests for scripts/feature_matrix.py, which names the experimental features
scripts/verify.sh builds and tests together (docs/PLAN_2.0.md, W1-07-ci).

Run: python3 scripts/tests/test_feature_matrix.py   (standard library only, offline)

The script reads `cargo metadata` JSON and prints every `experimental-*`
feature of a workspace package, sorted and comma-separated. A gate that
builds nothing did not pass, so it fails (exit 2) when the package is
missing or has no experimental feature, when a feature name is not the
plain `experimental-<word>[-<word>...]` shape, and when `default` turns an
experimental feature on, directly or through another feature: new features
start off by default (PLAN_2.0, "Stability and wording rules").
"""

import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
SCRIPT = REPO / "scripts" / "feature_matrix.py"

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("feature_matrix", SCRIPT)
fm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fm)


def metadata(features, name="aegisq-cli", member=True):
    """A minimal `cargo metadata --no-deps` document with one package."""
    pkg_id = f"path+file:///w/crates/{name}#1.1.0-dev"
    other_id = "path+file:///w/crates/aegisq-core#1.1.0-dev"
    return {
        "packages": [
            {"name": "aegisq-core", "id": other_id, "features": {"experimental-core": []}},
            {"name": name, "id": pkg_id, "features": features},
        ],
        "workspace_members": [other_id] + ([pkg_id] if member else []),
    }


def run(argv, doc):
    """Run main() with the metadata document on stdin."""
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    sys.stdin = io.StringIO(json.dumps(doc))
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = fm.main(argv)
            except SystemExit as e:
                code = e.code
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


CLI = {
    "default": ["ast", "probe", "bench"],
    "ast": [],
    "probe": ["dep:aegisq-probe"],
    "bench": ["dep:aegisq-bench"],
    "experimental-signing": ["aegisq-report/signing"],
    "experimental-data-policy": [],
    "experimental-ai": ["aegisq-discovery/ai"],
}


class SelectTest(unittest.TestCase):
    def test_lists_every_experimental_feature_sorted(self):
        code, out, err = run([], metadata(CLI))
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "experimental-ai,experimental-data-policy,experimental-signing\n")

    def test_qualified_names_for_workspace_wide_cargo_calls(self):
        code, out, err = run(["--qualified"], metadata(CLI))
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out,
            "aegisq-cli/experimental-ai,aegisq-cli/experimental-data-policy,aegisq-cli/experimental-signing\n",
        )

    def test_other_packages_features_are_not_listed(self):
        # aegisq-core's experimental-core belongs to another package.
        code, out, _ = run([], metadata(CLI))
        self.assertEqual(code, 0)
        self.assertNotIn("experimental-core", out)

    def test_non_experimental_features_are_not_listed(self):
        code, out, _ = run([], metadata(CLI))
        self.assertEqual(code, 0)
        for name in ("ast", "probe", "bench", "default"):
            self.assertNotIn(name, out.split(","))

    def test_package_option(self):
        code, out, err = run(["--package", "aegisq-core"], metadata(CLI))
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "experimental-core\n")


class RefuseTest(unittest.TestCase):
    def assert_refused(self, argv, doc, needle):
        code, out, err = run(argv, doc)
        self.assertEqual(code, 2, (out, err))
        self.assertEqual(out, "", "nothing on stdout when refused")
        self.assertIn(needle, err)

    def test_no_experimental_feature_is_an_error_not_an_empty_gate(self):
        self.assert_refused([], metadata({"default": ["ast"], "ast": []}), "no experimental-* feature")

    def test_missing_package(self):
        self.assert_refused(["--package", "aegisq-nope"], metadata(CLI), "aegisq-nope")

    def test_package_outside_the_workspace(self):
        self.assert_refused([], metadata(CLI, member=False), "aegisq-cli")

    def test_default_must_not_enable_an_experimental_feature(self):
        features = dict(CLI, default=["ast", "experimental-ai"])
        self.assert_refused([], metadata(features), "experimental-ai")

    def test_default_must_not_enable_one_through_another_feature(self):
        features = dict(CLI, default=["ast", "probe"], probe=["dep:aegisq-probe", "experimental-signing"])
        self.assert_refused([], metadata(features), "experimental-signing")

    def test_cycles_in_the_feature_graph_terminate(self):
        features = dict(CLI, default=["a"], a=["b"], b=["a"])
        code, _, err = run([], metadata(features))
        self.assertEqual(code, 0, err)

    def test_odd_feature_names_are_refused(self):
        for bad in ["experimental-", "experimental-AI", "experimental-ai;rm", "experimental-a b", "experimental--x"]:
            with self.subTest(bad=bad):
                self.assert_refused([], metadata(dict(CLI, **{bad: []})), "feature name")

    def test_malformed_metadata(self):
        for doc in ["not json", "[]", '{"packages": 3}', '{"packages": [], "workspace_members": []}']:
            with self.subTest(doc=doc):
                out, err = io.StringIO(), io.StringIO()
                old = sys.stdin
                sys.stdin = io.StringIO(doc)
                try:
                    with redirect_stdout(out), redirect_stderr(err):
                        try:
                            code = fm.main([])
                        except SystemExit as e:
                            code = e.code
                finally:
                    sys.stdin = old
                self.assertEqual(code, 2, err.getvalue())
                self.assertEqual(out.getvalue(), "")

    def test_metadata_file_option(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "metadata.json"
            path.write_text(json.dumps(metadata(CLI)))
            code, out, err = run(["--metadata", str(path)], {"packages": []})
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "experimental-ai,experimental-data-policy,experimental-signing\n")


class RepositoryTest(unittest.TestCase):
    """The committed workspace and scripts/verify.sh."""

    def test_this_workspace_has_an_experimental_feature_off_by_default(self):
        try:
            raw = subprocess.run(
                ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--no-deps"],
                cwd=REPO,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest(f"cargo metadata unavailable: {e}")
        code, out, err = run([], json.loads(raw))
        self.assertEqual(code, 0, err)
        self.assertIn("experimental-signing", out.strip().split(","))

    def test_verify_sh_runs_the_matrix(self):
        verify = (REPO / "scripts" / "verify.sh").read_text()
        self.assertIn("python3 scripts/tests/test_feature_matrix.py", verify)
        self.assertIn("scripts/feature_matrix.py", verify)
        # Default features plus every experimental feature: clippy and the tests.
        self.assertIn('--all-targets --features "$experimental" -- -D warnings', verify)
        self.assertIn('cargo test --locked --workspace --features "$experimental"', verify)
        # Without default features plus every experimental feature, and the
        # pure-Rust check over that build.
        self.assertIn('--no-default-features --features "$experimental" -- -D warnings', verify)
        self.assertIn('--no-default-features --features "$experimental_cli" -e normal --locked', verify)
        # MSRV with every experimental feature.
        self.assertIn('cargo +1.90 check --locked --workspace --all-targets --features "$experimental"', verify)


if __name__ == "__main__":
    unittest.main()
