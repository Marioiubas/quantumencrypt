#!/usr/bin/env python3
"""Validate AegisQ native JSON against the published AegisQ JSON Schemas.

Usage:
    python3 scripts/validate_report.py REPORT.json [MORE.json ...] [--kind KIND] [--schema-dir DIR]

Requires: pip install -r scripts/requirements.txt (jsonschema, referencing)

Each file is one of AegisQ's native JSON formats, recognised by its content
(or named with --kind):
  report  `aegisq scan --format json`, `aegisq probe --format json`
          -> schemas/aegisq-report.v1.schema.json; a report with the AI
          fields of `aegisq scan --ai` (`ai_assets`, `ai_summary`;
          experimental, UNREVIEWED) is also validated against
          schemas/experimental/aegisq-report-ai.v1.schema.json
  diff    `aegisq diff --format json`  -> schemas/aegisq-diff.v1.schema.json;
          a diff with the `ai` field of reports with AI assets
          (experimental, UNREVIEWED) is also validated against
          schemas/experimental/aegisq-diff-ai.v1.schema.json
  bench   `aegisq bench kat|sizes --format json`
          -> schemas/aegisq-bench.v1.schema.json
  policy  `aegisq policy check --format json`
          -> schemas/aegisq-policy-check.v1.schema.json
  inventory
          `aegisq scan --inventory-feed FILE` (JSON Lines, one record per
          line; experimental, UNREVIEWED) -> every line against
          schemas/experimental/aegisq-inventory.v1.schema.json

The schemas are generated from the Rust types (a drift test keeps them
current) and are read from --schema-dir, which defaults to schemas/ in this
repository. They are self-contained: nothing is ever downloaded, and a schema
that refers to another document is refused. Input and schema files are read
with a size cap.

Exit status: 0 every file is valid, 1 a file is invalid or is not AegisQ JSON,
2 usage or setup error (unreadable file, input that is not JSON, a missing or
malformed schema).
"""

import argparse
import json
import os
import sys

KINDS = {
    "report": "aegisq-report.v1.schema.json",
    "diff": "aegisq-diff.v1.schema.json",
    "bench": "aegisq-bench.v1.schema.json",
    "policy": "aegisq-policy-check.v1.schema.json",
    "inventory": "experimental/aegisq-inventory.v1.schema.json",
}
# Formats written as JSON Lines (one document per line) rather than one document.
JSON_LINES = ("inventory",)
# The AI fields of a report (`aegisq scan --ai`), published apart from the
# report schema, under experimental/, while AI discovery is experimental.
AI_SCHEMA = "experimental/aegisq-report-ai.v1.schema.json"
AI_FIELDS = ("ai_assets", "ai_summary")
# The same for the `ai` field of a diff (`aegisq diff` of `--ai` reports).
DIFF_AI_SCHEMA = "experimental/aegisq-diff-ai.v1.schema.json"
DIFF_AI_FIELDS = ("ai",)
# Kind -> (extra schema, fields whose presence calls for it).
EXTRA_SCHEMAS = {"report": (AI_SCHEMA, AI_FIELDS), "diff": (DIFF_AI_SCHEMA, DIFF_AI_FIELDS)}
DEFAULT_SCHEMA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas")
# Inputs larger than this are refused rather than parsed.
MAX_REPORT_BYTES = 256 * 1024 * 1024
MAX_SCHEMA_BYTES = 8 * 1024 * 1024


class SetupError(Exception):
    """A schema or an input cannot be used; exit status 2."""


def read_bounded(path, limit):
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise SetupError(f"{path} is larger than {limit} bytes")
    return data


def is_feed_record(doc):
    return isinstance(doc, dict) and doc.get("record") in ("crypto", "ai") and "fingerprint" in doc and "schema_version" in doc


def parse_json_lines(data):
    """Every non-empty line of a JSON Lines file, parsed; ValueError if one is not JSON."""
    records = []
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError as err:
            raise ValueError(f"line {number}: {err}") from err
    return records


def detect_kind(doc):
    """The format of a parsed document, or None when it is not AegisQ JSON."""
    if isinstance(doc, list):
        return "inventory" if doc and all(is_feed_record(r) for r in doc) else None
    if not isinstance(doc, dict):
        return None
    fmt = doc.get("format")
    if isinstance(fmt, str) and fmt.startswith("aegisq-bench-"):
        return "bench"
    if doc.get("tool") == "aegisq" and fmt == "aegisq-policy-check":
        return "policy"
    if doc.get("tool") == "aegisq" and {"before", "after", "entries"} <= doc.keys():
        return "diff"
    if doc.get("tool") == "aegisq" and "findings" in doc:
        return "report"
    return None


def external_refs(node):
    """Every $ref in a schema that does not point inside the same document."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#"):
            yield ref
        for value in node.values():
            yield from external_refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from external_refs(value)


def load_schema(schema_dir, kind, jsonschema):
    return load_schema_file(schema_dir, KINDS[kind], jsonschema)


def load_schema_file(schema_dir, name, jsonschema):
    path = os.path.join(schema_dir, name)
    try:
        schema = json.loads(read_bounded(path, MAX_SCHEMA_BYTES))
    except OSError as err:
        raise SetupError(f"cannot read schema {path}: {err}") from err
    except ValueError as err:
        raise SetupError(f"schema {path} is not JSON: {err}") from err
    refs = sorted(set(external_refs(schema)))
    if refs:
        raise SetupError(f"schema {path} refers to other documents ({', '.join(refs)}); AegisQ schemas are self-contained")
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as err:
        raise SetupError(f"schema {path} is not a valid JSON Schema: {err.message}") from err
    return schema


def describe(kind, doc):
    if kind == "report":
        ai = doc.get("ai_assets")
        extra = f", {len(ai)} AI assets" if isinstance(ai, list) else ""
        return f"AegisQ report ({len(doc.get('findings', []))} findings{extra})"
    if kind == "diff":
        return f"AegisQ diff ({len(doc.get('entries', []))} entries)"
    if kind == "policy":
        return f"AegisQ policy check ({len(doc.get('entries', []))} entries)"
    if kind == "inventory":
        ai = sum(1 for r in doc if isinstance(r, dict) and r.get("record") == "ai")
        return f"AegisQ inventory feed ({len(doc)} records, {ai} AI)"
    return f"AegisQ bench report ({doc.get('format')})"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reports", nargs="+", metavar="REPORT")
    parser.add_argument("--kind", choices=sorted(KINDS), help="format of every file (default: recognised from the content)")
    parser.add_argument("--schema-dir", default=DEFAULT_SCHEMA_DIR, help="directory holding the aegisq-*.v1.schema.json files")
    args = parser.parse_args(argv)

    try:
        import jsonschema
        from referencing import Registry
    except ImportError:
        print("error: pip install -r scripts/requirements.txt (jsonschema, referencing)", file=sys.stderr)
        return 2

    schemas = {}
    invalid = 0
    for path in args.reports:
        try:
            data = read_bounded(path, MAX_REPORT_BYTES)
            if args.kind in JSON_LINES:
                doc = parse_json_lines(data)
            else:
                try:
                    doc = json.loads(data)
                except ValueError:
                    if args.kind:
                        raise
                    # Not one document: perhaps JSON Lines (an inventory feed).
                    doc = parse_json_lines(data)
                    if detect_kind(doc) is None:
                        raise
                if not args.kind and is_feed_record(doc):
                    doc = [doc]  # a feed of one record
        except (OSError, ValueError, SetupError) as err:
            print(f"error: {path}: {err}", file=sys.stderr)
            return 2
        kind = args.kind or detect_kind(doc)
        if kind is None:
            hint = " (it looks like a CBOM: use scripts/validate_cbom.py)" if isinstance(doc, dict) and "bomFormat" in doc else ""
            print(f"INVALID: {path} is not AegisQ native JSON (report, diff, bench, policy check or inventory feed){hint}")
            invalid += 1
            continue
        try:
            if kind not in schemas:
                schemas[kind] = load_schema(args.schema_dir, kind, jsonschema)
        except SetupError as err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        checks = [(KINDS[kind], schemas[kind])]
        extra, fields = EXTRA_SCHEMAS.get(kind, (None, ()))
        if extra and any(field in doc for field in fields):
            try:
                if extra not in schemas:
                    schemas[extra] = load_schema_file(args.schema_dir, extra, jsonschema)
            except SetupError as err:
                print(f"error: {err}", file=sys.stderr)
                return 2
            checks.append((extra, schemas[extra]))
        names = " and ".join(name for name, _ in checks)
        problems = []
        for _, schema in checks:
            # An empty registry: a reference that is not inside the schema
            # cannot be resolved, and is never fetched.
            validator = jsonschema.Draft202012Validator(schema, registry=Registry())
            if kind in JSON_LINES:
                # Each line is validated on its own, against the record schema.
                for number, record in enumerate(doc, 1):
                    problems += [
                        f"record {number}: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                        for e in validator.iter_errors(record)
                    ]
            else:
                problems += [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(doc)]
        if problems:
            for p in problems:
                print(f"schema: {p}")
            print(f"INVALID: {len(problems)} problem(s) in {path} against {names}")
            invalid += 1
            continue
        print(f"OK: {path} is a valid {describe(kind, doc)} against {names}")
    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main())
