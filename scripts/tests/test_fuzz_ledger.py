#!/usr/bin/env python3
"""Tests for fuzz/ledger.py, the fuzz run-hours ledger behind fuzz/STATUS.md.

Run: python3 scripts/tests/test_fuzz_ledger.py   (standard library only, offline)

`sum` must turn a run's per-target records into a ledger and refuse anything
that is not a record; `status` must accumulate hours per target over many
ledgers, count a ledger given twice once, show every target (also those not
fuzzed yet) and every crashed run; `run` must keep new inputs out of
fuzz/corpus/ and fail when a target crashes. The committed fuzz/STATUS.md
must be what `status` makes of the committed ledgers in fuzz/ledgers/.
`run` is tested with stand-in fuzz binaries, so no nightly toolchain is needed.
"""

import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("ledger", REPO / "fuzz" / "ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = ledger.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


def record(d, target, seconds, status=0):
    rec = {"target": target, "seconds": seconds, "exit_status": status, "event": "schedule", "commit": "ab" * 32}
    pathlib.Path(d, f"run-time-{target}.json").write_text(json.dumps(rec) + "\n")


class SumTest(unittest.TestCase):
    def test_sums_the_records_of_a_run(self):
        with tempfile.TemporaryDirectory() as d:
            record(d, "jar", 1800)
            record(d, "oci", 1795, status=77)
            code, out, err = run(["sum", d, "--run-id", "42", "--event", "schedule", "--commit", "c" * 64])
            self.assertEqual(code, 0, err)
            led = json.loads(pathlib.Path(d, "fuzz-run-hours.json").read_text())
            self.assertEqual(led, json.loads(out))
            self.assertEqual(led["targets"], {"jar": {"seconds": 1800, "exit_status": 0}, "oci": {"seconds": 1795, "exit_status": 77}})
            self.assertEqual(led["total_cpu_hours"], 0.999)
            self.assertEqual((led["run_id"], led["event"], led["commit"]), ("42", "schedule", "c" * 64))

    def test_refuses_what_is_not_a_record(self):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "run-time-x.json").write_text('{"target": "x", "seconds": "a lot", "exit_status": 0}')
            code, _, err = run(["sum", d, "--commit", "c"])
            self.assertEqual(code, 2)
            self.assertIn("not a run-time record", err)


def led(run_id, targets, event="schedule"):
    return {"commit": "d" * 64, "event": event, "run_id": run_id, "targets": targets, "total_cpu_hours": 0}


class StatusTest(unittest.TestCase):
    def write(self, d, name, data):
        p = pathlib.Path(d, name)
        p.write_text(json.dumps(data))
        return str(p)

    def test_accumulates_hours_and_crashes_per_target(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.write(d, "a.json", led("1", {"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 0}}))
            b = self.write(d, "b.json", led("2", {"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 1}}))
            dup = self.write(d, "b-again.json", led("2", {"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 1}}))
            old = self.write(d, "old.json", led("0", {"retired_target": {"seconds": 60, "exit_status": 0}}, event="push"))
            code, out, err = run(["status", a, b, dup, old])
            self.assertEqual(code, 0, err)
            rows = {l.split("|")[1].strip(): [c.strip() for c in l.split("|")[2:-1]] for l in out.splitlines() if l.startswith("| `")}
            self.assertEqual(rows["`jar`"][:4], ["24.00", "100%", "2", "0"])
            self.assertEqual(rows["`oci`"][:4], ["1.00", "4%", "2", "1"])
            self.assertIn("schedule 2", rows["`oci`"][4])
            self.assertEqual(rows["`retired_target (no longer a target)`"][:2], ["0.02", "0%"])
            # Every target of fuzz_targets/ is listed, fuzzed or not.
            for t in ledger.all_targets():
                self.assertIn(f"`{t}`", rows)
            self.assertIn("- Ledgers: 3 ", out)
            self.assertIn("1 of ", out)
            self.assertIn("Runs that crashed or failed: 1", out)

    def test_refuses_what_is_not_a_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            bad = self.write(d, "bad.json", {"targets": []})
            code, _, err = run(["status", bad])
            self.assertEqual(code, 2)
            self.assertIn("not a fuzz-run-hours ledger", err)

    def test_the_committed_status_is_current(self):
        ledgers = sorted(str(p) for p in (REPO / "fuzz" / "ledgers").glob("*.json"))
        self.assertTrue(ledgers, "fuzz/ledgers/ holds no ledger")
        code, out, err = run(["status", *ledgers])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            (REPO / "fuzz" / "STATUS.md").read_text(),
            out,
            "fuzz/STATUS.md is stale: python3 -I fuzz/ledger.py status --write fuzz/STATUS.md fuzz/ledgers/*.json",
        )


STUB_FUZZER = """\
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
pathlib.Path(os.environ["STUB_LOG"], name + ".argv").write_text(json.dumps(args))
corpora = [a for a in args if not a.startswith("-")]
pathlib.Path(corpora[0], "new-input").write_bytes(b"x")
print("Done 1234 runs in 5 second(s)")
if name == os.environ.get("STUB_CRASH"):
    prefix = [a for a in args if a.startswith("-artifact_prefix=")][0].split("=", 1)[1]
    pathlib.Path(prefix + "crash-1").write_bytes(b"boom")
    sys.exit(77)
"""


class RunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bins = pathlib.Path(self.tmp.name, "bin")
        self.bins.mkdir()
        for t in ["jar", "oci"]:
            p = self.bins / t
            p.write_text(f"#!{sys.executable}\n" + STUB_FUZZER)
            p.chmod(0o755)

    def go(self, out, crash=""):
        import os

        os.environ["STUB_LOG"] = str(self.bins)
        os.environ["STUB_CRASH"] = crash
        self.addCleanup(lambda: (os.environ.pop("STUB_LOG", None), os.environ.pop("STUB_CRASH", None)))
        return run(["run", "--seconds", "7", "--jobs", "2", "--bin-dir", str(self.bins), "--target", "jar", "--target", "oci", "--out", out])

    def test_runs_each_target_into_the_run_directory(self):
        before = sorted(p.name for p in (REPO / "fuzz" / "corpus" / "jar").iterdir())
        out = pathlib.Path(self.tmp.name, "run")
        code, _, err = self.go(str(out))
        self.assertEqual(code, 0, err)
        argv = json.loads((self.bins / "jar.argv").read_text())
        self.assertIn("-max_total_time=7", argv)
        corpora = [a for a in argv if not a.startswith("-")]
        self.assertEqual(corpora, [str(out / "corpus" / "jar"), str(REPO / "fuzz" / "corpus" / "jar")])
        self.assertTrue((out / "corpus" / "jar" / "new-input").exists())
        self.assertEqual(sorted(p.name for p in (REPO / "fuzz" / "corpus" / "jar").iterdir()), before)
        led = json.loads((out / "fuzz-run-hours.json").read_text())
        self.assertEqual(sorted(led["targets"]), ["jar", "oci"])
        self.assertEqual(led["event"], "local")
        # The fuzzing time libFuzzer reports, not the wall time of the run.
        self.assertEqual(led["targets"]["jar"]["seconds"], 5)

    def test_fuzzing_seconds_come_from_the_last_libfuzzer_summary(self):
        self.assertEqual(ledger.fuzzed_seconds(b"Compiling x\nDone 9 runs in 3 second(s)\nDone 99 runs in 361 second(s)\n"), 361)
        self.assertIsNone(ledger.fuzzed_seconds(b"error: could not compile\n"))

    def test_a_crash_fails_the_run_and_keeps_the_input(self):
        out = pathlib.Path(self.tmp.name, "run")
        code, _, err = self.go(str(out), crash="oci")
        self.assertEqual(code, 1)
        self.assertIn("oci", err)
        self.assertEqual((out / "artifacts" / "oci" / "crash-1").read_bytes(), b"boom")
        self.assertEqual(json.loads((out / "fuzz-run-hours.json").read_text())["targets"]["oci"]["exit_status"], 77)

    def test_refuses_an_unknown_target(self):
        code, _, err = run(["run", "--seconds", "1", "--target", "nope", "--out", self.tmp.name])
        self.assertEqual(code, 2)
        self.assertIn("unknown targets: nope", err)


if __name__ == "__main__":
    unittest.main()
