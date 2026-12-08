#!/usr/bin/env python3
"""Tests for scripts/synth_repo.py, the synthetic repository behind the scan
performance bound (docs/PERFORMANCE.md).

Run: python3 scripts/tests/test_synth_repo.py   (standard library only, offline)

The generator must write exactly the number of lines asked for, in several
languages, byte for byte the same on every run with the same seed (the
workload a bound is measured on must not drift), without anything that looks
like a private key, and it must refuse to write into a directory that is not
empty. `measure` must parse GNU time's -v output, check the scan's report and
fail (exit 1) when a bound is exceeded; it is tested here with stand-ins for
`aegisq` and `/usr/bin/time`, so no build is needed.
"""

import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("synth_repo", REPO / "scripts" / "synth_repo.py")
synth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(synth)

# The SHA-256 of the default 50,000-line tree (seed 1). The perf smoke and the
# bound in docs/PERFORMANCE.md are measured on this exact workload: a change
# to the generator must change this pin in the same commit, and the bound must
# be measured again.
PINNED_50K = "5c52ab87254628d82e8263e8e0464f17856d844a53c4e99510aedbb5a53198f6"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = synth.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


def tree(root):
    """{relative path: bytes} of every file under root."""
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(pathlib.Path(root).rglob("*")) if p.is_file()}


class GenerateTest(unittest.TestCase):
    def generate(self, lines, seed=1):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        out = os.path.join(d, "repo")
        summary = synth.generate(out, lines, seed)
        return out, summary

    def test_writes_exactly_the_lines_asked_for(self):
        for n in [1, 7, 999, 12_345, 50_000]:
            out, summary = self.generate(n)
            files = tree(out)
            self.assertEqual(sum(b.count(b"\n") for b in files.values()), n, n)
            self.assertEqual(summary["lines"], n)
            self.assertEqual(summary["files"], len(files))
            self.assertEqual(summary["bytes"], sum(len(b) for b in files.values()))
            for path, b in files.items():
                self.assertTrue(b.endswith(b"\n"), f"{path} does not end with a newline")

    def test_is_deterministic_and_the_seed_changes_it(self):
        a, sa = self.generate(20_000)
        b, sb = self.generate(20_000)
        self.assertEqual(tree(a), tree(b))
        self.assertEqual(sa, sb)
        _, sc = self.generate(20_000, seed=2)
        self.assertNotEqual(sa["sha256"], sc["sha256"])

    def test_the_50k_workload_is_pinned(self):
        _, summary = self.generate(50_000)
        self.assertEqual(summary["sha256"], PINNED_50K, "the generator changed: re-pin and re-measure (docs/PERFORMANCE.md)")

    def test_covers_every_parsed_language_and_the_config_kinds(self):
        out, summary = self.generate(50_000)
        exts = {pathlib.PurePosixPath(p).suffix or pathlib.PurePosixPath(p).name for p in tree(out)}
        for want in [".py", ".java", ".go", ".ts", ".tsx", ".js", ".cs", ".rs", ".conf", "sshd_config", ".toml", ".json", ".txt", ".mod"]:
            self.assertIn(want, exts)
        self.assertGreater(summary["crypto_lines"], 50_000 // 100)
        self.assertLess(summary["crypto_lines"], 50_000 // 10)
        self.assertEqual(sum(summary["lines_by_kind"].values()), 50_000)

    def test_files_stay_below_the_syntax_size_cap_and_hold_no_private_key(self):
        out, _ = self.generate(50_000)
        for path, b in tree(out).items():
            self.assertLess(len(b), 256 * 1024, path)
            self.assertNotIn(b"PRIVATE KEY", b, path)
            self.assertNotIn(b"-----BEGIN", b, path)


class CliTest(unittest.TestCase):
    def test_generate_prints_a_summary(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = run(["generate", "--lines", "500", os.path.join(d, "r")])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["lines"], 500)

    def test_refuses_a_directory_that_is_not_empty(self):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "keep").write_text("x\n")
            code, _, err = run(["generate", "--lines", "10", d])
            self.assertEqual(code, 2)
            self.assertIn("not empty", err)
            self.assertEqual(os.listdir(d), ["keep"])

    def test_refuses_a_line_count_out_of_range(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ["0", "-5", "x", str(synth.MAX_LINES + 1)]:
                code, _, _ = run(["generate", "--lines", bad, os.path.join(d, "r")])
                self.assertEqual(code, 2, bad)
                self.assertFalse(os.path.exists(os.path.join(d, "r")))


TIME_V = textwrap.dedent(
    """\
    \tCommand being timed: "aegisq scan repo"
    \tUser time (seconds): 3.50
    \tSystem time (seconds): 0.25
    \tPercent of CPU this job got: 98%
    \tElapsed (wall clock) time (h:mm:ss or m:ss): {wall}
    \tAverage shared text size (kbytes): 0
    \tMaximum resident set size (kbytes): {rss}
    \tExit status: {status}
    """
)


class ParseTimeTest(unittest.TestCase):
    def test_parses_gnu_time_verbose_output(self):
        t = synth.parse_time_v(TIME_V.format(wall="0:03.81", rss="123456", status="0"))
        self.assertEqual(t, {"wall_seconds": 3.81, "user_seconds": 3.5, "system_seconds": 0.25, "max_rss_kib": 123456, "exit_status": 0})
        self.assertEqual(synth.parse_time_v(TIME_V.format(wall="1:02:03.5", rss="1", status="0"))["wall_seconds"], 3723.5)
        self.assertEqual(synth.parse_time_v(TIME_V.format(wall="12:00.00", rss="1", status="1"))["wall_seconds"], 720.0)

    def test_rejects_output_without_the_fields(self):
        with self.assertRaises(ValueError):
            synth.parse_time_v("Command exited with non-zero status 1\n")


STUB_AEGISQ = """\
import json, os, sys
args = sys.argv[1:]
repo = args[args.index("scan") + 1]
out = args[args.index("--output") + 1]
files = sum(len(f) for _, _, f in os.walk(repo))
total = int(os.environ.get("STUB_FINDINGS", "40"))
json.dump({"version": "0.0.0-stub", "summary": {"total": total},
           "stats": {"files_scanned": files - int(os.environ.get("STUB_MISSED", "0")),
                     "syntax_analysed": 3, "syntax_fallbacks": 0}}, open(out, "w"))
sys.exit(int(os.environ.get("STUB_EXIT", "0")))
"""

STUB_TIME = """\
import subprocess, sys, os
args = sys.argv[1:]
assert args[0] == "-v" and args[1] == "-o", args
log, cmd = args[2], args[3:]
code = subprocess.call(cmd)
with open(log, "w") as f:
    f.write("\\tUser time (seconds): 1.00\\n\\tSystem time (seconds): 0.10\\n")
    f.write("\\tElapsed (wall clock) time (h:mm:ss or m:ss): " + os.environ.get("STUB_WALL", "0:02.00") + "\\n")
    f.write("\\tMaximum resident set size (kbytes): " + os.environ.get("STUB_RSS", "51200") + "\\n")
    f.write("\\tExit status: %d\\n" % code)
sys.exit(code)
"""


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        d = pathlib.Path(self.dir.name)
        for name, body in [("aegisq", STUB_AEGISQ), ("time", STUB_TIME)]:
            p = d / name
            p.write_text(f"#!{sys.executable}\n" + body)
            p.chmod(0o755)
        self.base = ["measure", "--aegisq", str(d / "aegisq"), "--time", str(d / "time"), "--lines", "2000"]
        self.env = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self.env)))

    def measure(self, *extra, **env):
        os.environ.clear()
        os.environ.update(self.env)
        os.environ.update({k: str(v) for k, v in env.items()})
        record = pathlib.Path(self.dir.name, "record.json")
        if record.exists():
            record.unlink()
        self.runs = getattr(self, "runs", 0) + 1
        work = pathlib.Path(self.dir.name, f"work{self.runs}")
        code, out, err = run(self.base + ["--work", str(work), "--record", str(record), *extra])
        return code, (json.loads(record.read_text()) if record.exists() else None), err

    def test_records_time_memory_and_the_report(self):
        code, rec, err = self.measure("--max-seconds", "10", "--max-rss-mib", "100")
        self.assertEqual(code, 0, err)
        self.assertEqual(rec["lines"], 2000)
        self.assertEqual(rec["wall_seconds"], 2.0)
        self.assertEqual(rec["max_rss_kib"], 51200)
        self.assertEqual(rec["max_rss_mib"], 50.0)
        self.assertEqual(rec["findings"], 40)
        self.assertEqual(rec["files_scanned"], rec["files"])
        self.assertTrue(rec["within_bounds"])
        self.assertIn("machine", rec)

    def test_a_bound_exceeded_fails_with_exit_1(self):
        code, rec, err = self.measure("--max-seconds", "1")
        self.assertEqual(code, 1)
        self.assertFalse(rec["within_bounds"])
        self.assertIn("wall time", err)
        code, rec, err = self.measure("--max-rss-mib", "10")
        self.assertEqual(code, 1)
        self.assertIn("peak RSS", err)

    def test_a_failed_or_incomplete_scan_fails(self):
        code, _, err = self.measure(STUB_EXIT=3)
        self.assertEqual(code, 1)
        self.assertIn("exit status 3", err)
        code, _, err = self.measure(STUB_MISSED=1)
        self.assertEqual(code, 1)
        self.assertIn("files", err)
        code, _, err = self.measure(STUB_FINDINGS=0)
        self.assertEqual(code, 1)
        self.assertIn("findings", err)


if __name__ == "__main__":
    unittest.main()
