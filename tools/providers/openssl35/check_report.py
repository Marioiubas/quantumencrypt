#!/usr/bin/env python3
"""Check an `aegisq bench kat --format json` report for the OpenSSL 3.5 harness.

    check_report.py REPORT [--min-pass N]

`aegisq bench kat` already exits 1 when any case fails. This adds what an exit
status cannot show: that the harness (`external:openssl35`) completed its
handshake and ran, with at least N passing cases (default 1), no failures, and
skips only for pre-hash cases (HashML-DSA and HashSLH-DSA, which OpenSSL 3.5
does not implement; see README.md). A harness that answered everything
"unsupported" would otherwise leave the run green.

Exit status: 0 if the report meets all of that, 1 if not, 2 on usage errors.
"""

import argparse
import json
import sys

PROVIDER = "external:openssl35"


def problems(report, min_pass):
    rows = [r for r in report.get("results", []) if r.get("provider") == PROVIDER]
    passed = sum(1 for r in rows if r.get("verdict") == "pass")
    out = []
    if not rows:
        out.append(f"no results from {PROVIDER} (did the handshake fail?)")
    for r in rows:
        verdict, op = r.get("verdict"), r.get("operation", "")
        where = f"{r.get('vector_set')} {op} {r.get('parameter_set')} tc {r.get('tc_id')}"
        if verdict == "fail":
            out.append(f"failed: {where}: {r.get('detail')}")
        elif verdict == "skip" and "pre-hash" not in op:
            out.append(f"skipped other than pre-hash: {where}: {r.get('detail')}")
        elif verdict not in ("pass", "fail", "skip"):
            out.append(f"unknown verdict {verdict!r}: {where}")
    if passed < min_pass:
        out.append(f"{PROVIDER} passed {passed} cases, expected at least {min_pass}")
    return passed, len(rows), out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("report")
    ap.add_argument("--min-pass", type=int, default=1)
    args = ap.parse_args(argv)
    with open(args.report, encoding="utf-8") as f:
        report = json.load(f)
    passed, total, found = problems(report, args.min_pass)
    for p in found[:50]:
        print(f"check_report: {p}", file=sys.stderr)
    if found:
        return 1
    print(f"check_report: {PROVIDER}: {passed} of {total} cases passed, the rest skipped as pre-hash")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
