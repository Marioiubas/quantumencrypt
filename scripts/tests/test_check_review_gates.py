#!/usr/bin/env python3
"""Tests for scripts/check_review_gates.py.

Run: python3 scripts/tests/test_check_review_gates.py   (standard library only)

The check compares the SHA-256 of every gated path with the human review
ledger (docs/reviews/LEDGER.toml). It must:
  * warn and exit 0 on a mismatch in normal mode, and exit 1 with --release;
  * treat a malformed, oversized or missing ledger as a problem, never crash;
  * never open a path named in the ledger, and never touch the network.
"""

import contextlib
import hashlib
import importlib.util
import io
import os
import re
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "scripts", "check_review_gates.py")
LEDGER = os.path.join(REPO, "docs", "reviews", "LEDGER.toml")
GATES_DOC = os.path.join(REPO, "docs", "REVIEW_GATES.md")

# Import the script as a module without leaving __pycache__ in scripts/.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("check_review_gates", SCRIPT)
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)


def no_network(*_args, **_kwargs):
    raise AssertionError("check_review_gates.py attempted network access")


@contextlib.contextmanager
def network_disabled():
    with mock.patch.object(socket.socket, "connect", no_network), mock.patch.object(
        socket, "create_connection", no_network
    ), mock.patch.object(socket, "getaddrinfo", no_network):
        yield


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class FixtureRepo:
    """A temporary repository holding every gated path, with known contents."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="aegisq-gates-test-")
        self.contents = {}
        for item in gates.GATED:
            data = f"contents of {item.path}\n".encode()
            self.write(item.path, data)
        os.makedirs(os.path.join(self.root, "docs", "reviews"))

    def write(self, rel, data):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        self.contents[rel] = data

    def ledger_path(self):
        return os.path.join(self.root, "docs", "reviews", "LEDGER.toml")

    def write_ledger(self, text):
        data = text.encode() if isinstance(text, str) else text
        with open(self.ledger_path(), "wb") as fh:
            fh.write(data)

    def entry(self, item, digest=None, **overrides):
        fields = {
            "path": f'"{item.path}"',
            "sha256": f'"{digest or sha256(self.contents[item.path])}"',
            "gate": f'"{item.gate}"',
            "reviewer": '"A. Reviewer"',
            "date": "2027-01-15",
            "scope": '"whole file"',
        }
        fields.update(overrides)
        body = "".join(f"{k} = {v}\n" for k, v in fields.items() if v is not None)
        return "[[review]]\n" + body + "\n"

    def full_ledger(self):
        return "# owner-only\n\n" + "".join(self.entry(item) for item in gates.GATED)

    def cleanup(self):
        shutil.rmtree(self.root)


class CheckReviewGatesTest(unittest.TestCase):
    def setUp(self):
        self.repo = FixtureRepo()

    def tearDown(self):
        self.repo.cleanup()

    def run_main(self, *argv, repo=None, env=None):
        args = ["--repo", repo or self.repo.root, *argv]
        out, err = io.StringIO(), io.StringIO()
        environ = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        environ.update(env or {})
        with network_disabled(), mock.patch.dict(os.environ, environ, clear=True), contextlib.redirect_stdout(
            out
        ), contextlib.redirect_stderr(err):
            code = gates.main(args)
        return code, out.getvalue() + err.getvalue()

    # --- Matching ---------------------------------------------------------

    def test_every_gated_path_reviewed_passes_in_both_modes(self):
        self.repo.write_ledger(self.repo.full_ledger())
        for mode in ([], ["--release"]):
            code, output = self.run_main(*mode)
            self.assertEqual(code, 0, output)
            self.assertNotIn("warning:", output)
            self.assertNotIn("error:", output)
            self.assertIn(f"{len(gates.GATED)} of {len(gates.GATED)}", output)

    def test_changed_file_warns_in_normal_mode_and_fails_with_release(self):
        self.repo.write_ledger(self.repo.full_ledger())
        changed = gates.GATED[0]
        self.repo.write(changed.path, b"changed after the review\n")

        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn("warning:", output)
        self.assertIn(changed.path, output)
        self.assertIn("changed since", output)
        self.assertIn("A. Reviewer", output)

        code, output = self.run_main("--release")
        self.assertEqual(code, 1, output)
        self.assertIn("error:", output)
        self.assertIn(changed.path, output)

    def test_unreviewed_path_warns_and_fails_with_release(self):
        missing = gates.GATED[-1]
        ledger = "".join(self.repo.entry(item) for item in gates.GATED if item is not missing)
        self.repo.write_ledger(ledger)
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn(missing.path, output)
        self.assertIn("no human review", output)
        self.assertEqual(self.run_main("--release")[0], 1)

    def test_entry_under_the_wrong_gate_does_not_count(self):
        item = next(i for i in gates.GATED if i.gate == "G-CRYPTO")
        other = "G-SEC"
        ledger = "".join(
            self.repo.entry(i, gate=f'"{other}"') if i is item else self.repo.entry(i) for i in gates.GATED
        )
        self.repo.write_ledger(ledger)
        code, output = self.run_main("--release")
        self.assertEqual(code, 1, output)
        self.assertIn(item.path, output)

    def test_old_entries_for_a_reviewed_path_are_history_not_problems(self):
        item = gates.GATED[0]
        old = self.repo.entry(item, digest="0" * 64, date="2026-01-01")
        self.repo.write_ledger(old + self.repo.full_ledger())
        code, output = self.run_main("--release")
        self.assertEqual(code, 0, output)

    def test_missing_gated_path_is_a_problem(self):
        self.repo.write_ledger(self.repo.full_ledger())
        os.remove(os.path.join(self.repo.root, gates.GATED[0].path))
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn("missing", output)
        self.assertEqual(self.run_main("--release")[0], 1)

    def test_entry_for_an_ungated_path_is_never_opened(self):
        outside = os.path.join(self.repo.root, "secret.txt")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("do not read\n")
        ledger = self.repo.full_ledger() + self.repo.entry(
            gates.GATED[0], path='"../../etc/passwd"'
        ) + self.repo.entry(gates.GATED[0], path='"secret.txt"')
        self.repo.write_ledger(ledger)
        real_open = open
        opened = []

        def tracking_open(path, *args, **kwargs):
            opened.append(os.path.abspath(path))
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", tracking_open):
            code, output = self.run_main("--release")
        # Stale or foreign entries are reported but are not a missing review.
        self.assertEqual(code, 0, output)
        self.assertIn("not a gated path", output)
        self.assertNotIn(os.path.abspath(outside), opened)
        self.assertFalse(any(p.endswith("passwd") for p in opened), opened)

    # --- Malformed ledgers fail cleanly -----------------------------------

    def assert_ledger_problem(self, ledger_bytes, needle):
        self.repo.write_ledger(ledger_bytes)
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn("warning:", output)
        self.assertIn(needle, output)
        self.assertNotIn("Traceback", output)
        code, output = self.run_main("--release")
        self.assertEqual(code, 1, output)
        self.assertIn(needle, output)
        self.assertNotIn("Traceback", output)

    def test_invalid_toml(self):
        self.assert_ledger_problem("[[review]\npath = \n", "LEDGER.toml")

    def test_non_utf8_ledger(self):
        self.assert_ledger_problem(b"# \xff\xfe\n", "LEDGER.toml")

    def test_oversized_ledger(self):
        with mock.patch.object(gates, "MAX_LEDGER_BYTES", 16):
            self.assert_ledger_problem(self.repo.full_ledger(), "larger than")

    def test_missing_ledger(self):
        code, output = self.run_main()
        self.assertEqual(code, 0, output)
        self.assertIn("LEDGER.toml", output)
        self.assertEqual(self.run_main("--release")[0], 1)

    def test_review_is_not_an_array_of_tables(self):
        self.assert_ledger_problem('review = "yes"\n', "review")

    def test_unknown_top_level_key(self):
        self.assert_ledger_problem(self.repo.full_ledger() + 'approved = true\n', "approved")

    def test_bad_entries_are_rejected_and_do_not_count(self):
        item = gates.GATED[0]
        rest = "".join(self.repo.entry(i) for i in gates.GATED[1:])
        cases = [
            (self.repo.entry(item, sha256='"abc"'), "sha256"),
            (self.repo.entry(item, sha256=f'"{"G" * 64}"'), "sha256"),
            (self.repo.entry(item, reviewer=None), "reviewer"),
            (self.repo.entry(item, reviewer='""'), "reviewer"),
            (self.repo.entry(item, gate='"G0"'), "gate"),
            (self.repo.entry(item, gate='"G-WHATEVER"'), "gate"),
            (self.repo.entry(item, path="5"), "path"),
            (self.repo.entry(item, date='"soon"'), "date"),
            (self.repo.entry(item, date=None), "date"),
            (self.repo.entry(item, approved="true"), "approved"),
        ]
        for bad, needle in cases:
            with self.subTest(needle=needle, entry=bad):
                self.assert_ledger_problem(bad + rest, needle)
                # The malformed entry is ignored, so its path is unreviewed.
                self.assertIn(item.path, self.run_main()[1])

    # --- The repository's own files ----------------------------------------

    def test_real_ledger_parses_with_owner_only_header(self):
        # The owner adds entries; this only checks that every entry is
        # well-formed and names a gated path, never what the entries say.
        with open(LEDGER, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("only the owner", text.lower())
        ledger, problems = gates.load_ledger(LEDGER)
        self.assertEqual(problems, [])
        gated = {(g.path, g.gate) for g in gates.GATED}
        for entry in ledger:
            self.assertIn((entry.path, entry.gate), gated, entry.path)

    def test_real_repository_warns_only_in_normal_mode(self):
        code, output = self.run_main(repo=REPO)
        self.assertEqual(code, 0, output)
        self.assertIn("warning:", output)
        code, output = self.run_main("--release", repo=REPO)
        self.assertEqual(code, 1, output)

    def test_every_gated_path_exists_in_the_repository(self):
        for item in gates.GATED:
            self.assertTrue(os.path.isfile(os.path.join(REPO, item.path)), item.path)

    def test_review_gates_doc_lists_exactly_the_gated_paths(self):
        with open(GATES_DOC, encoding="utf-8") as fh:
            doc = fh.read()
        listed = set(re.findall(r"^\| `(G-[A-Z]+)` \| `([^`]+)` \|", doc, re.M))
        self.assertEqual(listed, {(i.gate, i.path) for i in gates.GATED})

    def test_list_prints_gate_hash_and_path(self):
        code, output = self.run_main("--list")
        self.assertEqual(code, 0, output)
        for item in gates.GATED:
            self.assertIn(f"{item.gate}  {sha256(self.repo.contents[item.path])}  {item.path}", output)

    def test_github_annotations_only_on_github_actions(self):
        code, output = self.run_main(env={"GITHUB_ACTIONS": "true"})
        self.assertEqual(code, 0, output)
        self.assertIn("::warning", output)
        code, output = self.run_main("--release", env={"GITHUB_ACTIONS": "true"})
        self.assertIn("::error", output)
        code, output = self.run_main()
        self.assertNotIn("::warning", output)

    def test_script_never_uses_the_network(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        for banned in ["urllib", "urlopen", "requests", "http.client", "socket", "subprocess"]:
            self.assertNotIn(banned, text)

    def test_unknown_argument_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(io.StringIO()):
            gates.main(["--frobnicate"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
