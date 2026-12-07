#!/usr/bin/env python3
"""Fetch NIST ACVP test vectors at a pinned commit, and trim them for the repository.

    python3 scripts/acvp_vectors.py fetch --out /tmp/acvp
    python3 scripts/acvp_vectors.py trim --src /tmp/acvp --out crates/aegisq-bench/vectors

`fetch` downloads `internalProjection.json` (prompts and expected results in
one file) for each vector set and checks its SHA-256 against the manifest
when one is given. `trim` keeps a few test cases per test group, chosen
deterministically (smallest first, keeping both valid and invalid cases where
a group has them, and an empty-context case where it has one), and writes
MANIFEST.json describing exactly what was kept. SLH-DSA's small ('s')
parameter sets are slow to sign with, so each SLH-DSA vector set keeps only
one 's' case per hash family (see `select`); its fast ('f') groups are
trimmed like every other group.

Run the full sets with: aegisq bench kat --vectors /tmp/acvp
Standard library only.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.request

REPO = "https://github.com/usnistgov/ACVP-Server"
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
RAW = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{name}/internalProjection.json"

# Vector set -> test cases kept per group when trimming.
SETS = {
    "ML-KEM-keyGen-FIPS203": 3,
    "ML-KEM-encapDecap-FIPS203": 3,
    "ML-DSA-keyGen-FIPS204": 2,
    "ML-DSA-sigGen-FIPS204": 1,
    "ML-DSA-sigVer-FIPS204": 2,
    "SLH-DSA-keyGen-FIPS205": 2,
    "SLH-DSA-sigGen-FIPS205": 1,
    "SLH-DSA-sigVer-FIPS205": 2,
}

SELECTION = (
    "per test group: smallest cases first, keeping a valid and an invalid case where the group has both, "
    "and an empty-context case where the group has one; for SLH-DSA, every fast ('f') group is trimmed that way, "
    "and of the small ('s') groups only the first non-pre-hash group of each hash family (SHA2, SHAKE) is kept, "
    "with one case (a valid one where the group has testPassed)"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(args):
    os.makedirs(args.out, exist_ok=True)
    expected = {}
    if args.manifest:
        with open(args.manifest) as f:
            m = json.load(f)
        if m["source"]["commit"] != args.commit:
            sys.exit(f"manifest pins commit {m['source']['commit']}, not {args.commit}")
        expected = {name: s["source_sha256"] for name, s in m["sets"].items()}
    for name in SETS:
        url = RAW.format(commit=args.commit, name=name)
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read()
        digest = sha256(data)
        if name in expected and expected[name] != digest:
            sys.exit(f"{name}: SHA-256 {digest} does not match the manifest ({expected[name]})")
        with open(os.path.join(args.out, f"{name}.json"), "wb") as f:
            f.write(data)
        print(f"{name}: {len(data)} bytes, sha256 {digest}")


def pick(tests, n):
    """Smallest cases first; where tests carry testPassed, keep both outcomes;
    where some cases have an empty context string, keep one of them too (some
    providers, such as aws-lc-rs, can only verify with an empty context)."""
    ranked = sorted(tests, key=lambda t: (len(json.dumps(t, sort_keys=True)), t["tcId"]))
    chosen = []
    if any(t.get("context") for t in tests):
        empty = next((t for t in ranked if t.get("context") == ""), None)
        if empty is not None:
            chosen.append(empty)
    if any("testPassed" in t for t in tests):
        for want in (True, False):
            hit = next((t for t in ranked if t.get("testPassed") is want), None)
            if hit is not None and hit not in chosen and not any(c.get("testPassed") is want for c in chosen):
                chosen.append(hit)
    for t in ranked:
        if len(chosen) >= n:
            break
        if t not in chosen:
            chosen.append(t)
    return sorted(chosen, key=lambda t: t["tcId"])


def is_small_slh(group):
    """An SLH-DSA small ('s') parameter set, e.g. SLH-DSA-SHA2-128s."""
    return group["parameterSet"].startswith("SLH-DSA-") and group["parameterSet"].endswith("s")


def pick_one_small(tests):
    """The smallest case; a valid one where the group has testPassed."""
    ranked = sorted(tests, key=lambda t: (len(json.dumps(t, sort_keys=True)), t["tcId"]))
    if any("testPassed" in t for t in tests):
        ranked = [t for t in ranked if t.get("testPassed") is True] or ranked
    return ranked[:1]


def select(name, doc, n):
    """Trim the vector set `name` in place and return it. Groups left with no
    case (SLH-DSA 's' groups beyond one per hash family) are dropped."""
    families_done = set()
    groups = []
    for g in doc["testGroups"]:
        if is_small_slh(g):
            family = g["parameterSet"].split("-")[2]
            if family in families_done or g.get("preHash") == "preHash":
                continue
            families_done.add(family)
            g["tests"] = pick_one_small(g["tests"])
        else:
            g["tests"] = pick(g["tests"], n)
        groups.append(g)
    doc["testGroups"] = groups
    return doc


def trim(args):
    os.makedirs(args.out, exist_ok=True)
    manifest = {
        "source": {
            "repository": REPO,
            "commit": COMMIT,
            "file": "gen-val/json-files/<set>/internalProjection.json",
        },
        "notice": "Trimmed by AegisQ: only the test cases listed here were kept; no values were changed. See NOTICE.md.",
        "selection": SELECTION,
        "sets": {},
    }
    total = 0
    for name, n in SETS.items():
        with open(os.path.join(args.src, f"{name}.json"), "rb") as f:
            raw = f.read()
        doc = select(name, json.loads(raw), n)
        kept = {str(g["tgId"]): [t["tcId"] for t in g["tests"]] for g in doc["testGroups"]}
        out = json.dumps(doc, separators=(",", ":"), sort_keys=False).encode() + b"\n"
        with open(os.path.join(args.out, f"{name}.json"), "wb") as f:
            f.write(out)
        total += len(out)
        manifest["sets"][name] = {
            "source_sha256": sha256(raw),
            "trimmed_sha256": sha256(out),
            "per_group": n,
            "kept_tcIds": kept,
        }
        print(f"{name}: kept {sum(len(v) for v in kept.values())} cases, {len(out)} bytes")
    with open(os.path.join(args.out, "MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=1)
        f.write("\n")
    print(f"total {total} bytes")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--out", required=True)
    f.add_argument("--commit", default=COMMIT)
    f.add_argument("--manifest", help="verify downloads against this MANIFEST.json")
    f.set_defaults(func=fetch)
    t = sub.add_parser("trim")
    t.add_argument("--src", required=True)
    t.add_argument("--out", required=True)
    t.set_defaults(func=trim)
    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
