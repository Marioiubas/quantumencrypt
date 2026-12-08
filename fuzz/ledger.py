#!/usr/bin/env python3
"""The fuzz run-hours ledger: run a local campaign, sum a run, write STATUS.md.

    python3 -I fuzz/ledger.py run --seconds 300 --jobs 3 --out /tmp/aegisq-fuzz-run
    python3 -I fuzz/ledger.py sum RUN_DIR                  # -> RUN_DIR/fuzz-run-hours.json
    python3 -I fuzz/ledger.py status LEDGER.json... [--write fuzz/STATUS.md]

A run leaves one run-time-<target>.json per target, the same record the fuzz
workflow writes ({"target", "seconds", "exit_status", "event", "commit"}).
`sum` turns them into a ledger, fuzz-run-hours.json, which the workflow
uploads as an artefact and `run` writes next to its records. `status` reads
any number of ledgers (downloaded artefacts and local runs; the same ledger
given twice counts once) and regenerates fuzz/STATUS.md: per target, the
accumulated fuzzing time, the runs, the open crashes (runs that did not exit
0), and the progress towards the 24 CPU-hours per target that 1.0 needs.

Each target is fuzzed by one libFuzzer process (one core), so a target's
seconds are its CPU-seconds. They are the fuzzing time libFuzzer reports
("Done N runs in S second(s)"), so the time `cargo fuzz run` spends building
is not counted; wall time is used only when the log has no such line. `run` fuzzes up to --jobs targets at a time
with `cargo +nightly fuzz run`, or with the binaries in --bin-dir; new
corpus inputs go into the run directory, never into fuzz/corpus/, and crash
inputs into <run>/artifacts/<target>/. Standard library only.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time

FUZZ = pathlib.Path(__file__).resolve().parent
ROOT = FUZZ.parent
GOAL_HOURS = 24.0
RECORD_KEYS = {"target", "seconds", "exit_status"}


def all_targets(fuzz_dir=FUZZ):
    return sorted(p.stem for p in (fuzz_dir / "fuzz_targets").glob("*.rs"))


def commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


DONE = re.compile(rb"^Done \d+ runs in (\d+) second", re.M)


def fuzzed_seconds(log):
    """The fuzzing seconds of the last libFuzzer summary in a log, or None."""
    found = DONE.findall(log)
    return int(found[-1]) if found else None


def fuzz_one(target, seconds, out, bin_dir, rev):
    grown = out / "corpus" / target
    artifacts = out / "artifacts" / target
    grown.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    flags = [f"-max_total_time={seconds}", "-print_final_stats=1", f"-artifact_prefix={artifacts}/"]
    corpora = [str(grown), str(FUZZ / "corpus" / target)]
    if bin_dir:
        cmd = [str(pathlib.Path(bin_dir) / target), *flags, *corpora]
    else:
        cmd = ["cargo", "+nightly", "fuzz", "run", target, *corpora, "--", *flags]
    start = time.monotonic()
    with open(out / f"{target}.log", "wb") as log:
        status = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=False).returncode
    seconds = fuzzed_seconds((out / f"{target}.log").read_bytes())
    if seconds is None:
        seconds = int(time.monotonic() - start)
    record = {"target": target, "seconds": seconds, "exit_status": status, "event": "local", "commit": rev}
    (out / f"run-time-{target}.json").write_text(json.dumps(record, sort_keys=True) + "\n")
    return record


def run(args):
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    targets = args.target or all_targets()
    unknown = sorted(set(targets) - set(all_targets()))
    if unknown:
        print(f"error: unknown targets: {', '.join(unknown)}", file=sys.stderr)
        return 2
    rev = commit()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(fuzz_one, t, args.seconds, out, args.bin_dir, rev) for t in targets]
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            print(f"{r['target']}: {r['seconds']} s, exit status {r['exit_status']}", flush=True)
    ledger = summarise(out, run_id=f"local-{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}", event="local", rev=rev)
    (out / "fuzz-run-hours.json").write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    failed = [t for t, r in ledger["targets"].items() if r["exit_status"] != 0]
    if failed:
        print(f"error: crashed or failed: {', '.join(failed)} (inputs in {out}/artifacts/)", file=sys.stderr)
        return 1
    return 0


def summarise(run_dir, run_id, event, rev):
    """The ledger of one run, from its run-time-*.json records."""
    runs = []
    for p in sorted(pathlib.Path(run_dir).glob("run-time-*.json")):
        r = json.loads(p.read_text())
        if not RECORD_KEYS <= set(r) or not isinstance(r["seconds"], int) or not isinstance(r["exit_status"], int):
            raise ValueError(f"{p}: not a run-time record")
        runs.append(r)
    return {
        "commit": rev,
        "event": event,
        "run_id": str(run_id),
        "targets": {r["target"]: {"seconds": r["seconds"], "exit_status": r["exit_status"]} for r in runs},
        "total_cpu_hours": round(sum(r["seconds"] for r in runs) / 3600, 3),
    }


def load_ledgers(paths):
    """Ledgers from files, each counted once (by content)."""
    seen, out = set(), []
    for p in paths:
        text = pathlib.Path(p).read_text()
        key = hashlib.sha256(text.encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        led = json.loads(text)
        if not isinstance(led.get("targets"), dict) or "commit" not in led:
            raise ValueError(f"{p}: not a fuzz-run-hours ledger")
        out.append(led)
    return out


def status(ledgers, targets):
    """fuzz/STATUS.md for these ledgers."""
    acc = {t: {"seconds": 0, "runs": 0, "crashes": 0, "last": None} for t in targets}
    for led in ledgers:
        for t, r in led["targets"].items():
            a = acc.setdefault(t, {"seconds": 0, "runs": 0, "crashes": 0, "last": None, "retired": True})
            a["seconds"] += int(r["seconds"])
            a["runs"] += 1
            if r["exit_status"] != 0:
                a["crashes"] += 1
                a["last"] = f"{led['event']} {led['run_id']} at {led['commit'][:12]}"
    total = sum(a["seconds"] for a in acc.values()) / 3600
    reached = sum(1 for t in targets if acc[t]["seconds"] >= GOAL_HOURS * 3600)
    names = ", ".join(sorted({"{} {}".format(led["event"], led["run_id"]) for led in ledgers})) or "none"
    lines = [
        "# Fuzzing status",
        "",
        "Generated by `python3 -I fuzz/ledger.py status --write fuzz/STATUS.md LEDGER...` from the `fuzz-run-hours` ledgers of the",
        "fuzz workflow's artefacts and of local runs (`fuzz/ledger.py run`). Do not edit by hand. Each target is fuzzed by one",
        "libFuzzer process, so its hours are CPU-hours. 1.0 needs at least "
        f"{GOAL_HOURS:g} CPU-hours per target with no open crash (docs/PLAN_1.0.md, 09-02).",
        "",
        f"- Ledgers: {len(ledgers)} ({names})",
        f"- Total: {total:.2f} CPU-hours over {len(targets)} targets; {reached} of {len(targets)} have reached {GOAL_HOURS:g} hours",
        f"- Runs that crashed or failed: {sum(a['crashes'] for a in acc.values())} (each must be fixed with a regression input before the target counts)",
        "",
        "| Target | CPU-hours | Of the goal | Runs | Crashed runs | Last crash |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for t in sorted(acc):
        a = acc[t]
        hours = a["seconds"] / 3600
        name = f"{t} (no longer a target)" if a.get("retired") else t
        lines.append(f"| `{name}` | {hours:.2f} | {min(hours / GOAL_HOURS, 1):.0%} | {a['runs']} | {a['crashes']} | {a['last'] or ''} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="fuzz every target (or --target) locally and write a ledger")
    r.add_argument("--seconds", type=int, required=True)
    r.add_argument("--jobs", type=int, default=1)
    r.add_argument("--out", required=True, help="run directory: grown corpora, logs, crash inputs, records, ledger")
    r.add_argument("--bin-dir", help="directory of built fuzz binaries (default: cargo +nightly fuzz run)")
    r.add_argument("--target", action="append", help="fuzz only this target (repeatable)")
    s = sub.add_parser("sum", help="write RUN_DIR/fuzz-run-hours.json from its run-time records")
    s.add_argument("run_dir")
    s.add_argument("--run-id", default="")
    s.add_argument("--event", default="local")
    s.add_argument("--commit", default="")
    st = sub.add_parser("status", help="regenerate fuzz/STATUS.md from ledgers")
    st.add_argument("ledgers", nargs="*")
    st.add_argument("--write", help="write here instead of stdout")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "run":
            if args.seconds < 1 or args.jobs < 1:
                print("error: --seconds and --jobs must be positive", file=sys.stderr)
                return 2
            return run(args)
        if args.cmd == "sum":
            ledger = summarise(args.run_dir, args.run_id, args.event, args.commit or commit())
            text = json.dumps(ledger, indent=2, sort_keys=True) + "\n"
            (pathlib.Path(args.run_dir) / "fuzz-run-hours.json").write_text(text)
            print(text, end="")
            return 0
        text = status(load_ledgers(args.ledgers), all_targets())
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.write:
        pathlib.Path(args.write).write_text(text)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
