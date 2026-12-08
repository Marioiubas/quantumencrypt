#!/usr/bin/env python3
"""Measure `aegisq scan --ai` on the labelled AI corpus, and gate on no regression (experimental, UNREVIEWED).

    python3 scripts/corpus.py --manifest tests/corpus/AI_MANIFEST.toml fetch   # once; verified by SHA-256
    cargo build --release -p aegisq-cli --features experimental-ai
    python3 scripts/corpus_eval_ai.py                     # compare with tests/corpus/AI_BASELINE.json
    python3 scripts/corpus_eval_ai.py --update-baseline   # after a reviewed improvement or label change
    python3 scripts/corpus_eval_ai.py --details           # list misses and false positives (training split)

For every package in tests/corpus/AI_MANIFEST.toml, and for the synthetic
negatives in tests/corpus/ai-synthetic/, `aegisq scan --ai` runs over the tree
(with --include-vendored, --no-suppressions and --reproducible) and the
`ai_assets` in the labelled files are matched against the labels in
tests/corpus/labels/ai/<id>.toml, or tests/corpus/holdout/ai/<id>.toml for
held-out packages. Matching, per file:

  * an asset matches a label when its kind equals the label's kind and its
    line is within the label's lines (`line`, or `line` to `end_line`);
  * a further asset of an already matched label is a duplicate, and an asset
    that matches a label marked `optional` (an import, a reference, a
    placeholder key) is neither credited nor penalised;
  * every other asset in a labelled file is a false positive, and every
    unmatched required label a miss. Assets in files a label file does not
    list are not counted.

Per split it prints labels, true positives, false positives, misses,
precision, recall and provider agreement (true positives whose provider equals
the label's, where the label names one) by kind and by language. Without
--update-baseline it exits 1 when precision, recall or provider agreement
falls below tests/corpus/AI_BASELINE.json for any split and kind or language,
or when the manifest, labels or synthetic files changed since the baseline was
written. It never gates on an absolute threshold. Exit 2 means a usage, cache
or scanner error; an unfetched package is an error, never a skip.

Held-out labels are not printed (only their aggregates are) unless
--show-holdout is given. No credential value is ever printed: an asset is
shown by kind, provider, path and line only. Standard library only; Python
3.11+.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CORPUS_DIR = os.path.join(REPO, "tests", "corpus")
DEFAULT_MANIFEST = os.path.join(CORPUS_DIR, "AI_MANIFEST.toml")
DEFAULT_BASELINE = os.path.join(CORPUS_DIR, "AI_BASELINE.json")
DEFAULT_SYNTHETIC = os.path.join(CORPUS_DIR, "ai-synthetic")
DEFAULT_AEGISQ = os.path.join(REPO, "target", "release", "aegisq")
SYNTHETIC_ID = "synthetic-negatives"

sys.dont_write_bytecode = True  # leave no scripts/__pycache__ behind
_spec = importlib.util.spec_from_file_location("corpus", os.path.join(HERE, "corpus.py"))
corpus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(corpus)
CorpusError = corpus.CorpusError

KINDS = ("ai-sdk", "agent-framework", "vector-db", "mcp-server", "ai-endpoint", "ai-model", "ai-credential")
EXTENSIONS = {
    ".rs": "rust", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
    ".py": "python", ".java": "java", ".go": "go", ".cs": "csharp",
}
COUNT_KEYS = ("labels", "tp", "fp", "fn", "provider_labels", "provider_agree", "duplicates", "optional_hit")
LABEL_KEYS = {"file", "line", "end_line", "kind", "provider", "optional", "note"}
MAX_LABEL_FILE = 4 * 1024 * 1024
MAX_REPORT = 256 * 1024 * 1024


def language_of(path):
    """The language of a source file; manifests and configuration are "config"."""
    return EXTENSIONS.get(os.path.splitext(path)[1].lower(), "config")


def norm_provider(p):
    return "".join(ch for ch in (p or "").lower() if ch.isalnum())


def labels_path(corpus_dir, repo):
    sub = "holdout" if repo["split"] == "holdout" else "labels"
    return os.path.join(corpus_dir, sub, "ai", f"{repo['id']}.toml")


def synthetic_files(root):
    out = []
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            out.append(os.path.relpath(p, root).replace(os.sep, "/"))
    return sorted(out)


def labels_digest(corpus_dir, manifest, synthetic_root):
    """SHA-256 over the manifest, every label file and the synthetic files, so
    a baseline is only compared with the inputs it was computed from."""
    h = hashlib.sha256()
    repos = sorted(manifest["repos"], key=lambda r: r["id"]) + [{"id": SYNTHETIC_ID, "split": "train"}]
    paths = [manifest["path"]] + [labels_path(corpus_dir, r) for r in repos]
    for p in paths:
        with open(p, "rb") as f:
            data = f.read()
        h.update(os.path.basename(p).encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    for rel in synthetic_files(synthetic_root):
        with open(os.path.join(synthetic_root, *rel.split("/")), "rb") as f:
            data = f.read()
        h.update(b"synthetic/" + rel.encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return h.hexdigest()


def count_lines(path):
    with open(path, "rb") as f:
        data = f.read()
    return data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)


def load_labels(path, repo_id, root):
    """Load and check an AI label file. With root (the extracted tree), also
    check that every scoped file exists and every line is inside its file."""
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
                raise CorpusError(f"{path}: {rel} is not in the tree")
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
        for k in ("file", "line", "kind"):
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
        if lab["kind"] not in KINDS:
            raise CorpusError(f"{where}: kind must be one of {list(KINDS)}")
        provider = lab.get("provider")
        if provider is not None and (not isinstance(provider, str) or not provider):
            raise CorpusError(f"{where}: provider must be a non-empty string")
        opt = lab.get("optional", False)
        if not isinstance(opt, bool):
            raise CorpusError(f"{where}: optional must be true or false")
        if "note" in lab and not isinstance(lab["note"], str):
            raise CorpusError(f"{where}: note must be a string")
        key = (f, line, lab["kind"])
        if key in seen:
            raise CorpusError(f"{where}: duplicate label {f}:{line} {lab['kind']}")
        seen.add(key)
        labels.append({"file": f, "line": line, "end_line": end, "kind": lab["kind"],
                       "provider": provider, "optional": opt})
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


def evaluate(labelset, assets):
    """Match one package's AI assets with its labels. Returns counts by kind
    and by language, and a list of outcomes (for --details)."""
    scope = set(labelset["files"])
    by_file = {}
    for a in assets:
        if not isinstance(a, dict):
            continue
        loc = a.get("location") or {}
        if loc.get("path") not in scope or not isinstance(loc.get("line"), int) or a.get("kind") not in KINDS:
            continue
        by_file.setdefault(loc["path"], []).append({
            "line": loc["line"], "kind": a["kind"], "provider": a.get("provider"), "detector": a.get("detector")})
    labels_by_file = {}
    for lab in labelset["labels"]:
        labels_by_file.setdefault(lab["file"], []).append(dict(lab, hit=None))

    by_kind, by_lang, outcomes = {}, {}, []

    def bucket(kind, path):
        return by_kind.setdefault(kind, zero()), by_lang.setdefault(language_of(path), zero())

    for path in sorted(scope):
        by_lang.setdefault(language_of(path), zero())
        labs = sorted(labels_by_file.get(path, []), key=lambda x: (x["line"], x["kind"]))
        req = [x for x in labs if not x["optional"]]
        opt = [x for x in labs if x["optional"]]
        for x in req:
            for c in bucket(x["kind"], path):
                c["labels"] += 1
        fnds = sorted(by_file.get(path, []), key=lambda x: (x["line"], x["kind"], x["provider"] or "", x["detector"] or ""))

        def inside(lab, fnd):
            return lab["kind"] == fnd["kind"] and lab["line"] <= fnd["line"] <= lab["end_line"]

        for fnd in fnds:
            lab = next((x for x in req if x["hit"] is None and inside(x, fnd)), None)
            if lab:
                lab["hit"] = fnd
                continue
            if any(x["hit"] is not None and inside(x, fnd) for x in req):
                for c in bucket(fnd["kind"], path):
                    c["duplicates"] += 1
                continue
            lab = next((x for x in opt if inside(x, fnd)), None)
            if lab:
                for c in bucket(fnd["kind"], path):
                    if lab["hit"] is None:
                        c["optional_hit"] += 1
                    else:
                        c["duplicates"] += 1
                lab["hit"] = lab["hit"] or fnd
                continue
            for c in bucket(fnd["kind"], path):
                c["fp"] += 1
            outcomes.append(("false positive", path, fnd["line"], fnd["kind"], fnd["provider"] or "-"))
        for lab in req:
            cs = bucket(lab["kind"], path)
            if lab["hit"] is None:
                for c in cs:
                    c["fn"] += 1
                outcomes.append(("missed", path, lab["line"], lab["kind"], lab["provider"] or "-"))
                continue
            agree = lab["provider"] is not None and norm_provider(lab["provider"]) == norm_provider(lab["hit"]["provider"])
            for c in cs:
                c["tp"] += 1
                c["provider_labels"] += lab["provider"] is not None
                c["provider_agree"] += agree
            if lab["provider"] is not None and not agree:
                outcomes.append(("provider", path, lab["line"], lab["kind"],
                                 f"{lab['provider']} found as {lab['hit']['provider'] or '-'}"))
    return {"kinds": by_kind, "languages": by_lang, "outcomes": outcomes}


def run_scan(aegisq, root, out):
    cmd = shlex.split(aegisq) + ["scan", root, "--ai", "--format", "json", "--output", out,
                                 "--include-vendored", "--no-suppressions", "--reproducible"]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CorpusError(f"cannot run {cmd[0]}: {e}") from None
    if r.returncode != 0:
        tail = r.stderr.decode(errors="replace").strip().splitlines()[-3:]
        hint = " (build it with --features experimental-ai)" if b"--ai" in r.stderr else ""
        raise CorpusError(f"`{' '.join(cmd[:3])} --ai ...` exited {r.returncode}{hint}: {' / '.join(tail)}")
    try:
        if os.path.getsize(out) > MAX_REPORT:
            raise CorpusError(f"{out}: report larger than {MAX_REPORT} bytes")
        with open(out, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as e:
        raise CorpusError(f"scanner report for {root}: {e}") from None
    if not isinstance(report, dict) or not isinstance(report.get("ai_assets"), list):
        raise CorpusError(f"scanner report for {root} has no ai_assets list (was --ai honoured?)")
    return report


def build_report(per_repo, digest, version):
    splits = {}
    for rid, (repo, res) in sorted(per_repo.items()):
        s = splits.setdefault(repo["split"], {"kinds": {}, "languages": {}, "total": zero()})
        for kind, c in res["kinds"].items():
            add(s["kinds"].setdefault(kind, zero()), c)
            add(s["total"], c)
        for lang, c in res["languages"].items():
            add(s["languages"].setdefault(lang, zero()), c)
    out = {
        "schema_version": 1,
        "description": ("Precision and recall of `aegisq scan --ai` (experimental, UNREVIEWED) on the AI corpus "
                        "in tests/corpus, written by scripts/corpus_eval_ai.py --update-baseline. CI fails when "
                        "any split and kind or language falls below these values."),
        "aegisq_version": version,
        "labels_sha256": digest,
        "splits": {},
        "repos": {},
    }

    def row(c):
        return dict(c, **metrics(c))

    for name in sorted(splits):
        s = splits[name]
        out["splits"][name] = {
            "kinds": {k: row(c) for k, c in sorted(s["kinds"].items())},
            "languages": {k: row(c) for k, c in sorted(s["languages"].items())},
            "total": row(s["total"]),
        }
    for rid, (repo, res) in sorted(per_repo.items()):
        if repo["split"] == "holdout":
            continue  # held-out packages appear only inside the split aggregates
        tot = zero()
        for c in res["kinds"].values():
            add(tot, c)
        out["repos"][rid] = dict(tot, split=repo["split"], **metrics(tot))
    return out


def regressions(base, cur):
    problems = []
    for split, sb in sorted(base.get("splits", {}).items()):
        for dim in ("kinds", "languages"):
            sc = cur.get("splits", {}).get(split, {}).get(dim, {})
            for name, b in sorted(sb.get(dim, {}).items()):
                c = sc.get(name)
                if c is None:
                    problems.append(f"{split}/{name}: no longer measured")
                    continue
                for k in ("precision", "recall"):
                    if b.get(k) is not None and (c.get(k) is None or c[k] < b[k] - 1e-9):
                        problems.append(f"{split}/{name}: {k} fell from {b[k]:.4f} to "
                                        f"{'none' if c.get(k) is None else format(c[k], '.4f')}")
                if c.get("provider_agree", 0) < b.get("provider_agree", 0):
                    problems.append(f"{split}/{name}: provider agreement fell from {b['provider_agree']} "
                                    f"to {c.get('provider_agree', 0)}")
    return problems


def fmt(v):
    return "-" if v is None else f"{v:.3f}"


def print_table(report, out):
    print(f"{'split':8} {'by':5} {'name':16} {'labels':>6} {'tp':>4} {'fp':>4} {'fn':>4} {'precision':>9} "
          f"{'recall':>7} {'provider':>8} {'dup':>4}", file=out)
    for split, s in report["splits"].items():
        rows = [("kind", k, c) for k, c in s["kinds"].items()] + [("lang", k, c) for k, c in s["languages"].items()]
        rows.append(("all", "all", s["total"]))
        for by, name, c in rows:
            print(f"{split:8} {by:5} {name:16} {c['labels']:6} {c['tp']:4} {c['fp']:4} {c['fn']:4} "
                  f"{fmt(c['precision']):>9} {fmt(c['recall']):>7} {c['provider_agree']:>8} {c['duplicates']:4}",
                  file=out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", default=DEFAULT_MANIFEST)
    p.add_argument("--cache", default=None, help="the cache corpus.py fetched into")
    p.add_argument("--synthetic", default=DEFAULT_SYNTHETIC, help="the synthetic negatives (in this repository)")
    p.add_argument("--baseline", default=DEFAULT_BASELINE)
    p.add_argument("--aegisq", default=os.environ.get("AEGISQ_BIN", DEFAULT_AEGISQ),
                   help="the aegisq command, built with experimental-ai (default target/release/aegisq, or $AEGISQ_BIN)")
    p.add_argument("--update-baseline", action="store_true", help="write the baseline instead of comparing")
    p.add_argument("--details", action="store_true", help="list misses, false positives and provider disagreements")
    p.add_argument("--show-holdout", action="store_true", help="include held-out packages in --details")
    a = p.parse_args(argv)
    cache = a.cache or corpus.default_cache()
    corpus_dir = os.path.dirname(os.path.abspath(a.manifest))
    try:
        m = corpus.load_manifest(a.manifest)
        if any(r["id"] == SYNTHETIC_ID for r in m["repos"]):
            raise CorpusError(f"{a.manifest}: the id {SYNTHETIC_ID!r} is reserved for the synthetic negatives")
        if not os.path.isdir(a.synthetic):
            raise CorpusError(f"{a.synthetic}: no synthetic negatives directory")
        digest = labels_digest(corpus_dir, m, a.synthetic)
        per_repo, version = {}, None
        targets = []
        for repo in m["repos"]:
            if not corpus.is_verified(cache, repo):
                raise CorpusError(f"{repo['id']} is not fetched or does not match the manifest in {cache}; run: "
                                  f"python3 scripts/corpus.py --manifest {os.path.relpath(a.manifest, REPO)} fetch")
            targets.append((repo, corpus.scan_root(cache, repo)))
        targets.append(({"id": SYNTHETIC_ID, "split": "train"}, a.synthetic))
        with tempfile.TemporaryDirectory() as tmp:
            for repo, root in targets:
                labels = load_labels(labels_path(corpus_dir, repo), repo["id"], root)
                report = run_scan(a.aegisq, root, os.path.join(tmp, f"{repo['id']}.json"))
                version = report.get("version", version)
                per_repo[repo["id"]] = (repo, evaluate(labels, report["ai_assets"]))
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
        print("AI corpus gate: the manifest, labels or synthetic files changed since the baseline was written; "
              "rerun with --update-baseline and commit AI_BASELINE.json with the change", file=sys.stderr)
        return 1
    problems = regressions(base, report)
    if problems:
        print("AI corpus gate: regression from tests/corpus/AI_BASELINE.json:", file=sys.stderr)
        for x in problems:
            print(f"  {x}", file=sys.stderr)
        print("rerun with --details to list misses and false positives", file=sys.stderr)
        return 1
    print("AI corpus gate: no regression from the baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
