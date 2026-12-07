#!/usr/bin/env python3
"""Check the example regulatory timeline packs in examples/policies/.

Usage:
    python3 scripts/check_policy_packs.py [--release] [--dir DIR] [--schema FILE] [PACK.toml ...]

Requires: Python 3.11+ and pip install -r scripts/requirements.txt (jsonschema, referencing)

The packs are `aegisq policy check` rule files (docs/POLICY.md) that map
published transition timelines to rules. They are examples, never loaded by
default, and every entry must be traceable to its source. For each pack
(every *.toml in --dir, examples/policies/ by default, or the files named)
this checks that:
  - the file is at most 1 MiB of UTF-8 TOML (the cap `aegisq policy check`
    applies) and is valid against schemas/aegisq-policy-rules.v1.schema.json;
  - its header comment says 'mapping, not legal advice; verify against source';
  - it has at least one rule, and rule ids are unique;
  - every rule is dated (`after`) and has an https `source`, a `retrieved`
    date that is not in the future, a non-empty `quote` of the source
    sentence, and a `verified_by` key;
  - while any `verified_by` is empty, the pack's `name` says UNREVIEWED, so
    every `policy check` output is labelled.
With --release it also fails while any `verified_by` is empty: a person, not
a tool, fills it in after checking the entry against its source.

Nothing is fetched: the source links are for people.

Exit status: 0 every pack passes, 1 a pack fails a check, 2 usage or setup
error (an unreadable file, no packs found, a missing or malformed schema).
"""

import argparse
import datetime
import glob
import json
import os
import sys
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DIR = os.path.join(REPO, "examples", "policies")
DEFAULT_SCHEMA = os.path.join(REPO, "schemas", "aegisq-policy-rules.v1.schema.json")
# The cap `aegisq policy check` applies to rule files.
MAX_PACK_BYTES = 1024 * 1024
MAX_SCHEMA_BYTES = 8 * 1024 * 1024
DISCLAIMER = "mapping, not legal advice; verify against source"
UNREVIEWED = "UNREVIEWED"


class SetupError(Exception):
    """A schema or an input cannot be used; exit status 2."""


def read_bounded(path, limit):
    """At most limit + 1 bytes of path, so an oversized file is never read whole."""
    try:
        with open(path, "rb") as fh:
            return fh.read(limit + 1)
    except OSError as err:
        raise SetupError(f"cannot read {path}: {err}") from err


def load_schema(path, jsonschema):
    data = read_bounded(path, MAX_SCHEMA_BYTES)
    if len(data) > MAX_SCHEMA_BYTES:
        raise SetupError(f"schema {path} is larger than {MAX_SCHEMA_BYTES} bytes")
    try:
        schema = json.loads(data)
    except ValueError as err:
        raise SetupError(f"schema {path} is not JSON: {err}") from err
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as err:
        raise SetupError(f"schema {path} is not a valid JSON Schema: {err.message}") from err
    return schema


def header(text):
    """The comment lines before the first line of TOML."""
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            break
        lines.append(stripped.lstrip("#").strip())
    return " ".join(lines)


def as_json(value):
    """TOML values as the JSON the rule schema describes (dates as strings)."""
    if isinstance(value, dict):
        return {k: as_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [as_json(v) for v in value]
    if isinstance(value, datetime.datetime):
        return value.isoformat()  # the schema rejects it: a date with a time
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    return value


def check_rule(rule, today, release):
    """Problems with one rule's provenance (the schema has checked its shape)."""
    problems = []
    rid = rule.get("id", "<no id>")
    if "after" not in rule:
        problems.append(f"rule {rid}: no `after` date; every entry of a timeline pack is dated")
    source = rule.get("source")
    if not source:
        problems.append(f"rule {rid}: no `source` URL")
    elif not source.startswith("https://") or len(source) <= len("https://"):
        problems.append(f"rule {rid}: `source` must be an https link")
    retrieved = rule.get("retrieved")
    if retrieved is None:
        problems.append(f"rule {rid}: no `retrieved` date")
    elif isinstance(retrieved, datetime.date) and not isinstance(retrieved, datetime.datetime) and retrieved > today:
        problems.append(f"rule {rid}: `retrieved` {retrieved} is in the future")
    quote = rule.get("quote")
    if not isinstance(quote, str) or not quote.strip():
        problems.append(f"rule {rid}: no `quote` of the source sentence")
    if "verified_by" not in rule:
        problems.append(f'rule {rid}: no `verified_by` key (write verified_by = "" until a person has checked it)')
    elif release and not str(rule["verified_by"]).strip():
        problems.append(f"rule {rid}: `verified_by` is empty; a person must check the entry against its source before a release")
    return problems


def check_pack(path, validator, today, release):
    """Problems with one pack, and the number of its unverified rules."""
    data = read_bounded(path, MAX_PACK_BYTES)
    if len(data) > MAX_PACK_BYTES:
        return [f"the file is larger than {MAX_PACK_BYTES} bytes"], 0
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ["the file is not UTF-8"], 0
    try:
        pack = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        return [f"not valid TOML: {err}"], 0

    problems = []
    if DISCLAIMER not in header(text).lower():
        problems.append(f"the header comment must say '{DISCLAIMER}'")
    for err in sorted(validator.iter_errors(as_json(pack)), key=lambda e: list(map(str, e.absolute_path))):
        where = "/".join(map(str, err.absolute_path)) or "<root>"
        problems.append(f"schema: {where}: {err.message}")

    rules = pack.get("rule") if isinstance(pack.get("rule"), list) else []
    rules = [r for r in rules if isinstance(r, dict)]
    if not rules:
        problems.append("the pack has no rules")
    seen = set()
    for rule in rules:
        rid = rule.get("id")
        if rid in seen:
            problems.append(f"duplicate rule id {rid}")
        seen.add(rid)
        problems.extend(check_rule(rule, today, release))

    unverified = sum(1 for r in rules if not str(r.get("verified_by", "")).strip())
    if unverified and UNREVIEWED not in str(pack.get("name", "")):
        problems.append(f"{unverified} rule(s) are unverified, so the pack's `name` must say {UNREVIEWED}")
    return problems, unverified


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("packs", nargs="*", metavar="PACK.toml", help="packs to check (default: every *.toml in --dir)")
    parser.add_argument("--dir", default=DEFAULT_DIR, help="directory of packs (default: examples/policies)")
    parser.add_argument("--schema", default=DEFAULT_SCHEMA, help="the rule file schema (default: schemas/aegisq-policy-rules.v1.schema.json)")
    parser.add_argument("--release", action="store_true", help="also fail while any verified_by is empty")
    args = parser.parse_args(argv)

    try:
        import jsonschema
        from referencing import Registry
    except ImportError:
        print("error: pip install -r scripts/requirements.txt (jsonschema, referencing)", file=sys.stderr)
        return 2

    paths = args.packs or sorted(glob.glob(os.path.join(args.dir, "*.toml")))
    if not paths:
        print(f"error: no packs (*.toml) in {args.dir}", file=sys.stderr)
        return 2
    try:
        schema = load_schema(args.schema, jsonschema)
        # An empty registry: a reference outside the schema is never fetched.
        validator = jsonschema.Draft202012Validator(schema, registry=Registry(), format_checker=jsonschema.FormatChecker())
        for path in paths:
            if not os.path.isfile(path):
                raise SetupError(f"cannot read {path}: not a file")
    except SetupError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    today = datetime.date.today()
    failed = 0
    for path in paths:
        name = os.path.relpath(path, REPO) if os.path.abspath(path).startswith(REPO + os.sep) else path
        try:
            problems, unverified = check_pack(path, validator, today, args.release)
        except SetupError as err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        if problems:
            for p in problems:
                print(f"  {name}: {p}")
            print(f"INVALID: {name} ({len(problems)} problem(s))")
            failed += 1
        else:
            note = f", {unverified} not yet verified by a person" if unverified else ", every entry verified"
            print(f"OK: {name}{note}")
    if failed:
        print(f"{failed} pack(s) failed" + (" (--release requires every verified_by to be filled in by a person)" if args.release else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
