#!/usr/bin/env python3
"""Pick the fuzz targets a change touches, for the push-time smoke run.

    cargo metadata --format-version 1 --no-deps --locked > metadata.json
    git diff --name-only BEFORE HEAD | python3 -I fuzz/select_targets.py metadata.json
    python3 -I fuzz/select_targets.py --all metadata.json
    python3 -I fuzz/select_targets.py --self-test

Prints a JSON list of target names. A target is picked when a changed path
lies in the crate its entry point lives in (fuzz_targets/<target>.rs calls
aegisq_<crate>::fuzz::...), in any workspace crate that crate depends on, in
its own fuzz_targets/<target>.rs or fuzz/corpus/<target>/, in a file outside
its crate that its entry point embeds (EMBEDS), or anywhere that affects every
target (the root or fuzz Cargo.toml and Cargo.lock, other files under fuzz/
except Markdown and the run-hours ledger tooling, NO_TARGET). With --all, or when the changed paths are unknown (an empty
input), every target is picked.
"""

import json
import pathlib
import re
import sys

FUZZ = pathlib.Path(__file__).resolve().parent
ROOT = FUZZ.parent
ENTRY = re.compile(r"\b(aegisq_[a-z_]+)::fuzz::")
EVERY_TARGET = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml"}
# Files under fuzz/ that no target builds or reads: the run-hours ledger
# tooling and its ledgers (fuzz/ledger.py, fuzz/ledgers/).
NO_TARGET = ("fuzz/ledger.py", "fuzz/ledgers/")
# Paths outside its crate whose files a target's entry point embeds
# (include_bytes!): the TEST ONLY signing fixtures.
EMBEDS = {"attest_verify": ["crates/aegisq-cli/tests/fixtures/signing/"]}


def targets(fuzz_dir=FUZZ):
    """{target: package name} from fuzz_targets/*.rs."""
    out = {}
    for src in sorted((fuzz_dir / "fuzz_targets").glob("*.rs")):
        m = ENTRY.search(src.read_text())
        if not m:
            raise SystemExit(f"{src}: no aegisq_<crate>::fuzz:: entry point")
        out[src.stem] = m.group(1).replace("_", "-")
    return out


def crate_dirs(metadata, root=ROOT):
    """{package name: (its directory relative to root, [path dependency names])}."""
    out = {}
    for pkg in metadata["packages"]:
        rel = pathlib.Path(pkg["manifest_path"]).resolve().parent.relative_to(root).as_posix()
        # Dev-dependencies are not linked into the fuzz targets.
        deps = [d["name"] for d in pkg["dependencies"] if d.get("path") and d.get("kind") != "dev"]
        out[pkg["name"]] = (rel, deps)
    return out


def closure(name, crates):
    """The package and every workspace package it depends on."""
    seen, todo = set(), [name]
    while todo:
        n = todo.pop()
        if n in seen or n not in crates:
            continue
        seen.add(n)
        todo.extend(crates[n][1])
    return seen


def select(changed, metadata, fuzz_dir=FUZZ, root=ROOT):
    all_targets = targets(fuzz_dir)
    changed = [c.strip() for c in changed if c.strip()]
    if not changed:
        return sorted(all_targets)
    crates = crate_dirs(metadata, root)
    picked = set()
    for t, pkg in all_targets.items():
        dirs = [crates[p][0] + "/" for p in closure(pkg, crates)] + EMBEDS.get(t, [])
        own = [f"fuzz/fuzz_targets/{t}.rs", f"fuzz/corpus/{t}/"]
        for c in changed:
            if c in EVERY_TARGET or c in {"fuzz/Cargo.toml", "fuzz/Cargo.lock"}:
                picked.add(t)
            elif c.startswith("fuzz/fuzz_targets/") or c.startswith("fuzz/corpus/"):
                if any(c == o or c.startswith(o) for o in own):
                    picked.add(t)
            elif c.startswith("fuzz/") and not c.endswith(".md") and not c.startswith(NO_TARGET):
                picked.add(t)
            elif any(c.startswith(d) for d in dirs):
                picked.add(t)
    return sorted(picked)


def self_test():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        fuzz = root / "fuzz"
        (fuzz / "fuzz_targets").mkdir(parents=True)
        (fuzz / "fuzz_targets" / "pem.rs").write_text("fuzz_target!(|d: &[u8]| aegisq_discovery::fuzz::fuzz_pem(d));")
        (fuzz / "fuzz_targets" / "ssh.rs").write_text("fuzz_target!(|d: &[u8]| aegisq_probe::fuzz::fuzz_ssh_server(d));")
        (fuzz / "fuzz_targets" / "rules.rs").write_text("fuzz_target!(|d: &[u8]| aegisq_policy::fuzz::fuzz_rules(d));")

        def pkg(name, deps):
            return {
                "name": name,
                "manifest_path": str(root / "crates" / name / "Cargo.toml"),
                "dependencies": [{"name": d, "path": str(root / "crates" / d)} for d in deps] + [{"name": "serde"}],
            }

        meta = {
            "packages": [
                pkg("aegisq-core", []),
                pkg("aegisq-discovery", ["aegisq-core"]),
                pkg("aegisq-probe", ["aegisq-core", "aegisq-discovery"]),
                pkg("aegisq-policy", ["aegisq-core"]),
            ]
        }
        cases = [
            ([], ["pem", "rules", "ssh"]),
            (["README.md"], []),
            (["crates/aegisq-core/src/lib.rs"], ["pem", "rules", "ssh"]),
            (["crates/aegisq-discovery/src/material.rs"], ["pem", "ssh"]),
            (["crates/aegisq-probe/src/ssh.rs"], ["ssh"]),
            (["crates/aegisq-policy/src/rules.rs"], ["rules"]),
            (["crates/aegisq-policyx/src/a.rs"], []),
            (["fuzz/corpus/ssh/seed-x"], ["ssh"]),
            (["fuzz/fuzz_targets/pem.rs"], ["pem"]),
            (["fuzz/README.md"], []),
            (["fuzz/STATUS.md", "fuzz/ledger.py", "fuzz/ledgers/local-20261208T000000Z.json"], []),
            (["fuzz/seed_corpus.py"], ["pem", "rules", "ssh"]),
            (["fuzz/Cargo.lock"], ["pem", "rules", "ssh"]),
            (["Cargo.lock"], ["pem", "rules", "ssh"]),
            (["docs/ARCHITECTURE.md", "crates/aegisq-policy/src/fuzz.rs"], ["rules"]),
        ]
        for changed, want in cases:
            got = select(changed, meta, fuzz, root)
            assert got == want, f"{changed}: got {got}, want {want}"
        # A file a target embeds from outside its crate (EMBEDS).
        (fuzz / "fuzz_targets" / "attest_verify.rs").write_text("fuzz_target!(|d: &[u8]| aegisq_report::fuzz::fuzz_attest_verify(d));")
        meta["packages"].append(pkg("aegisq-report", ["aegisq-core"]))
        got = select(["crates/aegisq-cli/tests/fixtures/signing/before.json"], meta, fuzz, root)
        assert got == ["attest_verify"], got
    print("select_targets: self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return
    every = "--all" in argv
    args = [a for a in argv if a != "--all"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    metadata = json.loads(pathlib.Path(args[0]).read_text())
    changed = [] if every else sys.stdin.read().splitlines()
    print(json.dumps(select(changed, metadata)))


if __name__ == "__main__":
    main(sys.argv[1:])
