#!/usr/bin/env python3
"""Compare the gated paths with the human review ledger (advisory).

Usage:
    python3 scripts/check_review_gates.py [--release] [--repo DIR] [--ledger FILE]
    python3 scripts/check_review_gates.py --list

Every path in GATED below (the classification snapshot, not algorithm.rs, and
the files behind the G-SEC gate) is hashed with SHA-256 and looked up in
docs/reviews/LEDGER.toml, which only the repository owner edits. A gated path
counts as reviewed when the ledger has an entry with the same path, gate and
SHA-256. See docs/REVIEW_GATES.md.

This check is a signal, not the enforcement: the owner's repository rules
and the release environment are. In normal mode it prints a warning for each
problem and exits 0, so CI stays green. With --release every problem is an
error and the exit status is 1. --list prints `<gate>  <sha256>  <path>` for
each gated path, which is what a ledger entry records.

The ledger is parsed with the standard library (tomllib, Python 3.11+), is
read only up to MAX_LEDGER_BYTES, and a path named in it is compared as a
string and never opened. Nothing here touches the network.

Exit status: 0 ok (or problems in normal mode), 1 problems with --release,
2 usage error.
"""

import argparse
import datetime
import hashlib
import os
import sys
from collections import namedtuple

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_REL = os.path.join("docs", "reviews", "LEDGER.toml")
MAX_LEDGER_BYTES = 1024 * 1024
MAX_GATED_BYTES = 64 * 1024 * 1024

GatedPath = namedtuple("GatedPath", "gate path why")

# Keep in step with the table in docs/REVIEW_GATES.md (a test checks).
GATED = (
    GatedPath(
        "G-CRYPTO",
        "crates/aegisq-core/tests/snapshots/classification.txt",
        "what AegisQ calls hybrid-pq or quantum-resistant",
    ),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/material.rs", "certificate and key parsing; private keys by header only"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/mod.rs", "untrusted source into the tree-sitter C parsers"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/python.rs", "Python grammar: node kinds and constant bindings"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/java.rs", "Java grammar: node kinds and constant bindings"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/go.rs", "Go grammar: node kinds and constant bindings"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/typescript.rs", "TS/TSX/JS grammars: node kinds, constant bindings, option bags"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/csharp.rs", "C# grammar: node kinds and constant bindings"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/rust.rs", "Rust grammar: node kinds and constant bindings"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ast/wrappers.rs", "One-level wrapper following: candidates, substitution, bounds"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/binary/elf_pe.rs", "ELF/PE reader: tables and read-only data only, caps, PEM header only"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/binary/archive.rs", "in-memory zip walker: limits, no extraction, no decryption"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/binary/jar.rs", "class-file constant pool, nesting, key stores by magic only"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/binary/oci.rs", "tar/gzip walker and image manifests: limits, links never followed"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/kms/terraform.rs", "Terraform .tf and state: attribute allow-list, tfstate opt-in"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/kms/cli_json.rs", "cloud CLI KMS exports: field allow-list, typed visitors, bounds"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ai/mcp.rs", "MCP configuration: field allow-list, launcher flag tables, bounds"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ai/user_configs.rs", "per-user MCP files outside the scanned tree: fixed paths, no links"),
    GatedPath("G-SEC", "crates/aegisq-discovery/src/ai/callsite.rs", "AI SDK call sites: route resolution, gateway host equality"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/allow.rs", "probe allow-list semantics"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/lib.rs", "probe network behaviour"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/tls.rs", "TLS handshakes with untrusted servers"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/ssh.rs", "SSH banner and KEXINIT parser"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/legacy.rs", "TLS 1.0/1.1 ClientHello bytes and ServerHello reader"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/socks.rs", "SOCKS5 client: credentials, bounded replies"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/starttls/mod.rs", "STARTTLS framework and SMTP reply reader"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/starttls/smtp.rs", "SMTP STARTTLS exchange: bytes sent"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/starttls/ldap.rs", "LDAP StartTLS request and BER reader"),
    GatedPath("G-SEC", "crates/aegisq-probe/src/starttls/postgres.rs", "PostgreSQL SSLRequest exchange"),
    GatedPath("G-SEC", "crates/aegisq-bench/src/acvp.rs", "ACVP vector parser"),
    GatedPath("G-SEC", "crates/aegisq-report/src/diff.rs", "report parser for aegisq diff"),
    GatedPath("G-SEC", "crates/aegisq-bench/src/providers/external.rs", "out-of-process provider protocol and child process"),
    GatedPath("G-SEC", "crates/aegisq-report/src/cbom_in.rs", "CBOM reader for diff and policy check; key-material values never read"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/rules.rs", "policy rule parser and the private-key waiver invariant"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/data/format.rs", "data-policy parser: unknown keys, caps, exact hosts, waiver placement"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/data/resolve.rs", "data-policy resolver: closed list, merge, outcome-based tightening check"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/data/engine.rs", "data-policy decision engine: classification, flows, built-in invariants, modes"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/data/fixture.rs", "policy test fixture parser: caps, credential-shape refusal"),
    GatedPath("G-SEC", "crates/aegisq-policy/src/data/replay.rs", "policy test replay: coverage, baseline loosening gate"),
    GatedPath("G-CRYPTO", "crates/aegisq-report/src/attest.rs", "in-toto statements, SSHSIG verification and allowed signers"),
    GatedPath("G-CRYPTO", "crates/aegisq-cli/src/cmd/attest.rs", "attest, verify and diff --require-signed"),
)

GATES = ("G-SEC", "G-CRYPTO")
REQUIRED = ("path", "sha256", "gate", "reviewer", "date")
OPTIONAL = ("scope", "notes", "verified_by")

Entry = namedtuple("Entry", "path sha256 gate reviewer date")


def is_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def read_bounded(path, limit):
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} is larger than {limit} bytes")
    return data


def load_ledger(path):
    """Return (entries, problems). Never raises on bad input."""
    if tomllib is None:
        return [], ["Python 3.11 or later is needed to read the ledger (tomllib)"]
    try:
        text = read_bounded(path, MAX_LEDGER_BYTES).decode("utf-8")
        data = tomllib.loads(text)
    except FileNotFoundError:
        return [], [f"{path} does not exist; it should exist, with only the owner adding entries"]
    except (OSError, ValueError, UnicodeDecodeError) as err:
        # tomllib.TOMLDecodeError is a ValueError.
        return [], [f"cannot read {path}: {err}"]

    problems = [f"{path}: unknown top-level key `{k}` (only [[review]] tables are allowed)" for k in data if k != "review"]
    reviews = data.get("review", [])
    if not isinstance(reviews, list) or not all(isinstance(r, dict) for r in reviews):
        return [], problems + [f"{path}: `review` must be an array of tables ([[review]])"]

    entries = []
    for n, raw in enumerate(reviews, 1):
        where = f"{path}: [[review]] #{n}"
        bad = [f"{where}: unknown field `{k}`" for k in raw if k not in REQUIRED + OPTIONAL]
        bad += [f"{where}: missing `{k}`" for k in REQUIRED if k not in raw]
        if bad:
            problems += bad
            continue
        if not isinstance(raw["path"], str) or not raw["path"]:
            bad.append(f"{where}: `path` must be a non-empty string")
        if not is_sha256(raw["sha256"]):
            bad.append(f"{where}: `sha256` must be 64 lowercase hex digits")
        if raw["gate"] not in GATES:
            bad.append(f"{where}: `gate` must be one of {', '.join(GATES)} (G0 needs no review)")
        if not isinstance(raw["reviewer"], str) or not raw["reviewer"].strip():
            bad.append(f"{where}: `reviewer` must name a person")
        date = raw["date"]
        if not isinstance(date, datetime.date) or isinstance(date, datetime.datetime):
            bad.append(f"{where}: `date` must be a TOML date such as 2027-01-31")
        if bad:
            problems += bad
            continue
        entries.append(Entry(raw["path"], raw["sha256"], raw["gate"], raw["reviewer"].strip(), date.isoformat()))
    return entries, problems


def hash_file(root, rel):
    data = read_bounded(os.path.join(root, rel), MAX_GATED_BYTES)
    return hashlib.sha256(data).hexdigest()


def check(root, ledger_path):
    """Return (reviewed, problems, notes)."""
    entries, problems = load_ledger(ledger_path)
    notes = []
    reviewed = 0
    gated_paths = {g.path for g in GATED}
    for item in GATED:
        try:
            digest = hash_file(root, item.path)
        except (OSError, ValueError) as err:
            problems.append(f"{item.path} ({item.gate}): gated path missing or unreadable: {err}")
            continue
        same_path = [e for e in entries if e.path == item.path and e.gate == item.gate]
        if any(e.sha256 == digest for e in same_path):
            reviewed += 1
        elif same_path:
            last = max(same_path, key=lambda e: e.date)
            problems.append(
                f"{item.path} ({item.gate}): changed since the review by {last.reviewer} on {last.date}; "
                f"no human review of sha256 {digest}"
            )
        else:
            problems.append(f"{item.path} ({item.gate}, {item.why}): no human review recorded for sha256 {digest}")
    for e in entries:
        if e.path not in gated_paths:
            notes.append(f"ledger entry for `{e.path}` ({e.reviewer}, {e.date}) is not a gated path; ignored")
    return reviewed, problems, notes


def annotate(level, message):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level} title=review gates::{message}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--release", action="store_true", help="treat every problem as an error (exit 1)")
    parser.add_argument("--repo", default=REPO, help="repository root (default: this script's repository)")
    parser.add_argument("--ledger", help="ledger file (default: <repo>/docs/reviews/LEDGER.toml)")
    parser.add_argument("--list", action="store_true", help="print `<gate>  <sha256>  <path>` for each gated path")
    args = parser.parse_args(argv)
    root = args.repo
    ledger = args.ledger or os.path.join(root, LEDGER_REL)

    if args.list:
        status = 0
        for item in GATED:
            try:
                print(f"{item.gate}  {hash_file(root, item.path)}  {item.path}")
            except (OSError, ValueError) as err:
                print(f"error: {item.path}: {err}", file=sys.stderr)
                status = 1
        return status

    reviewed, problems, notes = check(root, ledger)
    level = "error" if args.release else "warning"
    for p in problems:
        print(f"{level}: {p}", file=sys.stderr)
        annotate(level, p)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    print(
        f"review gates: {reviewed} of {len(GATED)} gated paths have a matching human review in the ledger"
        + ("" if args.release else " (advisory; --release makes problems fatal)")
    )
    if problems and args.release:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
