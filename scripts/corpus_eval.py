#!/usr/bin/env python3
"""Measure AegisQ's precision and recall on the labelled corpus, and gate on no regression.

    python3 scripts/corpus.py fetch                     # once; verified by SHA-256
    cargo build --release -p aegisq-cli
    python3 scripts/corpus_eval.py                      # compare with tests/corpus/BASELINE.json
    python3 scripts/corpus_eval.py --update-baseline    # after a reviewed improvement or label change
    python3 scripts/corpus_eval.py --details            # list misses and false positives (training split)

For every repository in tests/corpus/MANIFEST.toml, `aegisq scan` runs over the
extracted tree (with --include-vendored, --no-suppressions and --reproducible)
and its algorithm findings in the labelled files are matched against the
labels in tests/corpus/labels/<id>.toml, or tests/corpus/holdout/<id>.toml for
held-out repositories. Matching, per file:

  * a finding matches a label when its line is within the label's lines
    (`line`, or `line` to `end_line`) and its algorithm has the same family in
    the classification table, so "RSA" (size unknown) matches a label
    "RSA-2048"; it is *exact* when the names are equal. Exact matches are
    paired first;
  * a further finding of an already matched occurrence is a duplicate, and a
    finding that matches a label marked `optional` (for example the hash
    inside a signature scheme's name) is neither credited nor penalised;
  * every other finding in a labelled file is a false positive, and every
    unmatched label a miss. Findings in files a label file does not list are
    not counted.

Per split and language it prints labels, true positives, false positives,
misses, precision, recall, exact matches and usage agreement. Without
--update-baseline it exits 1 when any of precision, recall, exact matches or
usage agreement falls below tests/corpus/BASELINE.json for any split and
language, or when the manifest or labels changed since the baseline was
written. It never gates on an absolute threshold. Exit 2 means a usage,
cache or scanner error; an unfetched repository is an error, never a skip.

Held-out labels are not printed (only their aggregates are) unless
--show-holdout is given: sessions that write detection rules must not see
them. Standard library only; Python 3.11+.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CORPUS_DIR = os.path.join(REPO, "tests", "corpus")
DEFAULT_BASELINE = os.path.join(CORPUS_DIR, "BASELINE.json")
DEFAULT_NAMES = os.path.join(REPO, "crates", "aegisq-core", "tests", "snapshots", "classification.txt")
DEFAULT_AEGISQ = os.path.join(REPO, "target", "release", "aegisq")

sys.dont_write_bytecode = True  # leave no scripts/__pycache__ behind
_spec = importlib.util.spec_from_file_location("corpus", os.path.join(HERE, "corpus.py"))
corpus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(corpus)
CorpusError = corpus.CorpusError

USAGES = {"key-establishment", "data-encryption", "authentication", "transaction-signing",
          "code-or-document-signing", "integrity", "unknown"}
EXTENSIONS = {
    ".rs": "rust", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
    ".py": "python", ".java": "java", ".go": "go", ".cs": "csharp",
}
COUNT_KEYS = ("labels", "tp", "fp", "fn", "exact", "usage_agree", "duplicates", "optional_hit")
LABEL_KEYS = {"file", "line", "end_line", "algorithm", "usage", "optional", "note"}
MAX_LABEL_FILE = 4 * 1024 * 1024
MAX_REPORT = 256 * 1024 * 1024


def language_of(path):
    return EXTENSIONS.get(os.path.splitext(path)[1].lower(), "other")


def norm_family(f):
    return re.sub(r"[^a-z0-9]", "", str(f).lower())


def load_names(path):
    """Canonical algorithm name -> family, from the classification snapshot."""
    names = {}
    in_table = False
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("## "):
                    in_table = line.strip() == "## Algorithms"
                    continue
                if in_table and "|" in line:
                    cols = [c.strip() for c in line.split("|")]
                    names[cols[0]] = cols[1]
    except OSError as e:
        raise CorpusError(f"{path}: {e}") from None
    if not names:
        raise CorpusError(f"{path}: no algorithm table")
    return names


def labels_path(corpus_dir, repo):
    sub = "holdout" if repo["split"] == "holdout" else "labels"
    return os.path.join(corpus_dir, sub, f"{repo['id']}.toml")


def labels_digest(corpus_dir, manifest):
    """SHA-256 over the manifest and every label file, so a baseline is only
    compared with the labels it was computed from."""
    h = hashlib.sha256()
    paths = [manifest["path"]] + [labels_path(corpus_dir, r) for r in sorted(manifest["repos"], key=lambda r: r["id"])]
    for p in paths:
        with open(p, "rb") as f:
            data = f.read()
        h.update(os.path.basename(p).encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return h.hexdigest()


def count_lines(path):
    with open(path, "rb") as f:
        data = f.read()
    return data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)


def load_labels(path, repo_id, names, root):
    """Load and check a label file. With root (the extracted tree), also check
    that every scoped file exists and every line is inside its file."""
    try:
        if os.path.getsize(path) > MAX_LABEL_FILE:
            raise CorpusError(f"{path}: larger than {MAX_LABEL_FILE} bytes")
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise CorpusError(f"{path}: {e}") from None
    unknown = set(doc) - {"schema_version", "repo", "files", "label"}
    if unknown:
        raise CorpusError(f"{path}: unknown keys {sorted(unknown)}")
    if doc.get("schema_version") != 1:
        raise CorpusError(f"{path}: schema_version must be 1")
    if doc.get("repo") != repo_id:
        raise CorpusError(f"{path}: repo must be {repo_id!r}")
    files = doc.get("files")
    if not isinstance(files, list) or not files or not all(isinstance(x, str) for x in files):
        raise CorpusError(f"{path}: files must be a non-empty list of paths")
    files = [corpus.safe_relpath(x, f"{path}: files") for x in files]
    if len(set(files)) != len(files):
        raise CorpusError(f"{path}: a file is listed twice")
    lengths = {}
    if root is not None:
        for rel in files:
            p = os.path.join(root, *rel.split("/"))
            if not os.path.isfile(p):
                raise CorpusError(f"{path}: {rel} is not in the extracted tree")
            lengths[rel] = count_lines(p)
    raw = doc.get("label", [])
    if not isinstance(raw, list):
        raise CorpusError(f"{path}: label must be an array of tables")
    labels, seen = [], set()
    for i, lab in enumerate(raw):
        where = f"{path}: label #{i + 1}"
        if not isinstance(lab, dict):
            raise CorpusError(f"{where}: not a table")
        extra = set(lab) - LABEL_KEYS
        if extra:
            raise CorpusError(f"{where}: unknown keys {sorted(extra)}")
        for k in ("file", "line", "algorithm", "usage"):
            if k not in lab:
                raise CorpusError(f"{where}: missing {k}")
        f = lab["file"]
        if f not in files:
            raise CorpusError(f"{where}: {f!r} is not listed in files")
        line, end = lab["line"], lab.get("end_line", lab["line"])
        if not (isinstance(line, int) and isinstance(end, int)) or isinstance(line, bool) or isinstance(end, bool):
            raise CorpusError(f"{where}: line and end_line must be integers")
        if line < 1 or end < line:
            raise CorpusError(f"{where}: lines {line}-{end} are not a range")
        if f in lengths and end > lengths[f]:
            raise CorpusError(f"{where}: line {end} is past the end of {f} ({lengths[f]} lines)")
        if lab["algorithm"] not in names:
            raise CorpusError(f"{where}: {lab['algorithm']!r} is not an algorithm name in the classification table")
        if lab["usage"] not in USAGES:
            raise CorpusError(f"{where}: usage must be one of {sorted(USAGES)}")
        opt = lab.get("optional", False)
        if not isinstance(opt, bool):
            raise CorpusError(f"{where}: optional must be true or false")
        if "note" in lab and not isinstance(lab["note"], str):
            raise CorpusError(f"{where}: note must be a string")
        key = (f, line, lab["algorithm"])
        if key in seen:
            raise CorpusError(f"{where}: duplicate label {f}:{line} {lab['algorithm']}")
        seen.add(key)
        labels.append({"file": f, "line": line, "end_line": end, "algorithm": lab["algorithm"],
                       "usage": lab["usage"], "optional": opt})
    return {"files": files, "labels": labels}


def zero():
    return dict.fromkeys(COUNT_KEYS, 0)


def add(into, c):
    for k in COUNT_KEYS:
        into[k] += c[k]


def metrics(c):
    p = c["tp"] + c["fp"]
    r = c["tp"] + c["fn"]
    return {"precision": round(c["tp"] / p, 6) if p else None, "recall": round(c["tp"] / r, 6) if r else None}


def evaluate(labelset, findings, names):
    """Match one repository's findings with its labels. Returns counts per
    language and a list of outcomes (for --details)."""
    scope = set(labelset["files"])

    def family(name, fallback=None):
        return norm_family(names[name]) if name in names else norm_family(fallback or name)

    by_file = {}
    for f in findings:
        alg = f.get("algorithm")
        loc = f.get("location") or {}
        if (f.get("asset") or {}).get("type") != "algorithm" or not alg or loc.get("path") not in scope:
            continue
        if not isinstance(loc.get("line"), int):
            continue
        by_file.setdefault(loc["path"], []).append({
            "line": loc["line"], "name": alg.get("name"), "family": family(alg.get("name"), alg.get("family")),
            "usage": f.get("usage"), "detector": f.get("detector")})
    labels_by_file = {}
    for lab in labelset["labels"]:
        labels_by_file.setdefault(lab["file"], []).append(dict(
            lab, end_line=lab.get("end_line", lab["line"]), optional=lab.get("optional", False),
            family=family(lab["algorithm"]), hit=None))

    counts, outcomes = {}, []
    for path in sorted(scope):
        c = counts.setdefault(language_of(path), zero())
        labs = sorted(labels_by_file.get(path, []), key=lambda x: (x["line"], x["algorithm"]))
        req = [x for x in labs if not x["optional"]]
        opt = [x for x in labs if x["optional"]]
        fnds = sorted(by_file.get(path, []), key=lambda x: (x["line"], x["name"] or "", x["detector"] or ""))
        c["labels"] += len(req)

        def inside(lab, fnd):
            return lab["line"] <= fnd["line"] <= lab["end_line"]

        left = []
        for fnd in fnds:  # exact pairs first
            lab = next((x for x in req if x["hit"] is None and inside(x, fnd) and x["algorithm"] == fnd["name"]), None)
            if lab:
                lab["hit"], lab["exact"] = fnd, True
            else:
                left.append(fnd)
        rest = []
        for fnd in left:  # then same family
            lab = next((x for x in req if x["hit"] is None and inside(x, fnd) and x["family"] == fnd["family"]), None)
            if lab:
                lab["hit"], lab["exact"] = fnd, False
            else:
                rest.append(fnd)
        for fnd in rest:
            if any(x["hit"] is not None and inside(x, fnd) and x["family"] == fnd["family"] for x in req):
                c["duplicates"] += 1
                continue
            lab = next((x for x in opt if inside(x, fnd) and x["family"] == fnd["family"]), None)
            if lab:
                if lab["hit"] is None:
                    lab["hit"] = fnd
                    c["optional_hit"] += 1
                else:
                    c["duplicates"] += 1
                continue
            c["fp"] += 1
            outcomes.append(("false positive", path, fnd["line"], fnd["name"], fnd["detector"]))
        for lab in req:
            if lab["hit"] is None:
                c["fn"] += 1
                outcomes.append(("missed", path, lab["line"], lab["algorithm"], lab["usage"]))
                continue
            c["tp"] += 1
            c["exact"] += lab["exact"]
            c["usage_agree"] += lab["hit"]["usage"] == lab["usage"]
            if not lab["exact"]:
                outcomes.append(("found as", path, lab["line"], lab["algorithm"], lab["hit"]["name"]))
    return {"counts": counts, "outcomes": outcomes}


def run_scan(aegisq, root, out):
    cmd = shlex.split(aegisq) + ["scan", root, "--format", "json", "--output", out,
                                 "--include-vendored", "--no-suppressions", "--reproducible"]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CorpusError(f"cannot run {cmd[0]}: {e}") from None
    if r.returncode != 0:
        tail = r.stderr.decode(errors="replace").strip().splitlines()[-3:]
        raise CorpusError(f"`{' '.join(cmd[:3])} ...` exited {r.returncode}: {' / '.join(tail)}")
    try:
        if os.path.getsize(out) > MAX_REPORT:
            raise CorpusError(f"{out}: report larger than {MAX_REPORT} bytes")
        with open(out, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as e:
        raise CorpusError(f"scanner report for {root}: {e}") from None
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise CorpusError(f"scanner report for {root} has no findings list")
    return report


def build_report(per_repo, digest, version):
    splits = {}
    for rid, (repo, res) in sorted(per_repo.items()):
        s = splits.setdefault(repo["split"], {"languages": {}, "total": zero()})
        for lang, c in res["counts"].items():
            add(s["languages"].setdefault(lang, zero()), c)
            add(s["total"], c)
    out = {
        "schema_version": 1,
        "description": ("Precision and recall of `aegisq scan` on tests/corpus, written by scripts/corpus_eval.py "
                        "--update-baseline. CI fails when any split and language falls below these values."),
        "aegisq_version": version,
        "labels_sha256": digest,
        "splits": {},
        "repos": {},
    }
    for name in sorted(splits):
        s = splits[name]
        out["splits"][name] = {
            "languages": {lang: dict(c, **metrics(c)) for lang, c in sorted(s["languages"].items())},
            "total": dict(s["total"], **metrics(s["total"])),
        }
    for rid, (repo, res) in sorted(per_repo.items()):
        if repo["split"] == "holdout":
            # Held-out repositories appear only inside the split aggregates.
            continue
        tot = zero()
        for c in res["counts"].values():
            add(tot, c)
        out["repos"][rid] = dict(tot, split=repo["split"], **metrics(tot))
    return out


def regressions(base, cur):
    problems = []
    for split, sb in sorted(base.get("splits", {}).items()):
        sc = cur.get("splits", {}).get(split, {}).get("languages", {})
        for lang, b in sorted(sb.get("languages", {}).items()):
            c = sc.get(lang)
            if c is None:
                problems.append(f"{split}/{lang}: no longer measured")
                continue
            for k in ("precision", "recall"):
                if b.get(k) is not None and (c.get(k) is None or c[k] < b[k] - 1e-9):
                    problems.append(f"{split}/{lang}: {k} fell from {b[k]:.4f} to "
                                    f"{'none' if c.get(k) is None else format(c[k], '.4f')}")
            for k, what in (("exact", "exact matches"), ("usage_agree", "usage agreement")):
                if c.get(k, 0) < b.get(k, 0):
                    problems.append(f"{split}/{lang}: {what} fell from {b[k]} to {c.get(k, 0)}")
    return problems


def fmt(v):
    return "-" if v is None else f"{v:.3f}"


def print_table(report, out):
    print(f"{'split':8} {'language':11} {'labels':>6} {'tp':>5} {'fp':>5} {'fn':>5} {'precision':>9} "
          f"{'recall':>7} {'exact':>6} {'usage':>6} {'dup':>4}", file=out)
    for split, s in report["splits"].items():
        rows = list(s["languages"].items()) + [("all", s["total"])]
        for lang, c in rows:
            print(f"{split:8} {lang:11} {c['labels']:6} {c['tp']:5} {c['fp']:5} {c['fn']:5} {fmt(c['precision']):>9} "
                  f"{fmt(c['recall']):>7} {c['exact']:6} {c['usage_agree']:6} {c['duplicates']:4}", file=out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", default=corpus.DEFAULT_MANIFEST)
    p.add_argument("--cache", default=None, help="the cache corpus.py fetched into")
    p.add_argument("--baseline", default=DEFAULT_BASELINE)
    p.add_argument("--aegisq", default=os.environ.get("AEGISQ_BIN", DEFAULT_AEGISQ),
                   help="the aegisq command (default target/release/aegisq, or $AEGISQ_BIN)")
    p.add_argument("--names", default=DEFAULT_NAMES, help="the classification snapshot (canonical names)")
    p.add_argument("--update-baseline", action="store_true", help="write the baseline instead of comparing")
    p.add_argument("--details", action="store_true", help="list misses and false positives")
    p.add_argument("--show-holdout", action="store_true", help="include held-out repositories in --details")
    a = p.parse_args(argv)
    cache = a.cache or corpus.default_cache()
    corpus_dir = os.path.dirname(os.path.abspath(a.manifest))
    try:
        m = corpus.load_manifest(a.manifest)
        names = load_names(a.names)
        digest = labels_digest(corpus_dir, m)
        per_repo, version = {}, None
        with tempfile.TemporaryDirectory() as tmp:
            for repo in m["repos"]:
                if not corpus.is_verified(cache, repo):
                    raise CorpusError(f"{repo['id']} is not fetched or does not match the manifest in {cache}; "
                                      f"run: python3 scripts/corpus.py fetch")
                root = corpus.scan_root(cache, repo)
                labels = load_labels(labels_path(corpus_dir, repo), repo["id"], names, root)
                report = run_scan(a.aegisq, root, os.path.join(tmp, f"{repo['id']}.json"))
                version = report.get("version", version)
                per_repo[repo["id"]] = (repo, evaluate(labels, report["findings"], names))
    except CorpusError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    report = build_report(per_repo, digest, version)
    print_table(report, sys.stdout)
    if a.details:
        for rid, (repo, res) in sorted(per_repo.items()):
            if repo["split"] == "holdout" and not a.show_holdout:
                continue
            for kind, path, line, x, y in res["outcomes"]:
                print(f"{rid}: {kind:14} {path}:{line} {x} ({y})")
    if a.update_baseline:
        with open(a.baseline, "w") as f:
            json.dump(report, f, indent=1)
            f.write("\n")
        print(f"wrote {a.baseline}")
        return 0
    try:
        with open(a.baseline) as f:
            base = json.load(f)
    except (OSError, ValueError) as e:
        print(f"error: baseline {a.baseline}: {e}", file=sys.stderr)
        return 2
    if base.get("labels_sha256") != digest:
        print("corpus gate: the manifest or labels changed since the baseline was written; rerun with "
              "--update-baseline and commit BASELINE.json with the label change", file=sys.stderr)
        return 1
    problems = regressions(base, report)
    if problems:
        print("corpus gate: regression from tests/corpus/BASELINE.json:", file=sys.stderr)
        for x in problems:
            print(f"  {x}", file=sys.stderr)
        print("rerun with --details to list misses and false positives", file=sys.stderr)
        return 1
    print("corpus gate: no regression from the baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
