#!/usr/bin/env python3
"""Validate an AegisQ CBOM against the vendored CycloneDX 1.6 JSON schema.

The release SBOM (scripts/release.py) is checked with the same code.

Usage:
    python3 scripts/validate_cbom.py bank.cbom.json [--schema-dir DIR]

Requires: pip install -r scripts/requirements.txt (jsonschema, referencing)

The CycloneDX schemas (bom-1.6, spdx, jsf-0.82) are read from --schema-dir,
which defaults to the copies vendored in schemas/cyclonedx/. Nothing is ever
downloaded. Every schema must match its SHA-256 in the directory's SHA256SUMS
file, or the validator refuses to run.

Beyond schema validity it checks AegisQ's own invariants:
  * bom-refs are unique,
  * every dependency ref points at an existing component (or at the
    component the document describes, metadata.component),
  * no related-crypto-material component carries a `value` (no key material).
Exit status: 0 valid, 1 invalid, 2 usage or setup error (including a schema
whose hash does not match).
"""

import argparse
import hashlib
import json
import os
import sys

FILES = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
DEFAULT_SCHEMA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "cyclonedx")
SUMS = "SHA256SUMS"
# A CBOM larger than this is refused rather than parsed.
MAX_CBOM_BYTES = 256 * 1024 * 1024
MAX_SCHEMA_BYTES = 8 * 1024 * 1024


class SetupError(Exception):
    """The schemas or the input cannot be used; exit status 2."""


def read_bounded(path, limit):
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise SetupError(f"{path} is larger than {limit} bytes")
    return data


def read_sums(schema_dir):
    path = os.path.join(schema_dir, SUMS)
    try:
        text = read_bounded(path, 64 * 1024).decode("utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise SetupError(f"cannot read {SUMS} in {schema_dir}: {err}") from err
    sums = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        valid_digest = len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
        valid_name = name and name == os.path.basename(name) and name not in (".", "..")
        if not sep or not valid_digest or not valid_name:
            raise SetupError(f"{SUMS} line {n} is not `<sha256>  <file name>`: {line!r}")
        if name in sums:
            raise SetupError(f"{SUMS} lists {name} twice")
        sums[name] = digest
    return sums


def load_schemas(schema_dir):
    """Load the schemas, refusing any whose SHA-256 differs from SHA256SUMS."""
    sums = read_sums(schema_dir)
    schemas = {}
    for name in FILES:
        if name not in sums:
            raise SetupError(f"{name} is not listed in {os.path.join(schema_dir, SUMS)}")
        path = os.path.join(schema_dir, name)
        try:
            data = read_bounded(path, MAX_SCHEMA_BYTES)
        except OSError as err:
            raise SetupError(f"cannot read schema {name}: {err}") from err
        actual = hashlib.sha256(data).hexdigest()
        if actual != sums[name]:
            raise SetupError(f"SHA-256 mismatch for {path}: expected {sums[name]}, found {actual}")
        try:
            schemas[name] = json.loads(data)
        except ValueError as err:
            raise SetupError(f"schema {name} is not JSON: {err}") from err
    return schemas


def walk_components(components):
    for comp in components if isinstance(components, list) else []:
        if not isinstance(comp, dict):
            continue
        yield comp
        yield from walk_components(comp.get("components"))


def invariant_problems(bom):
    if not isinstance(bom, dict):
        return ["the document is not a JSON object"]
    problems = []
    components = list(walk_components(bom.get("components")))
    # The component the document describes (metadata.component, as an SBOM
    # from cargo-cyclonedx has) defines bom-refs that dependencies may name.
    metadata = bom.get("metadata")
    described = list(walk_components([metadata.get("component")])) if isinstance(metadata, dict) else []
    seen = set()
    for comp in described + components:
        ref = comp.get("bom-ref")
        if not ref:
            continue
        if ref in seen:
            problems.append(f"duplicate bom-ref: {ref}")
        seen.add(ref)
    dependencies = bom.get("dependencies")
    for dep in dependencies if isinstance(dependencies, list) else []:
        if not isinstance(dep, dict):
            continue
        refs = [dep.get("ref")]
        for key in ("dependsOn", "provides"):
            value = dep.get(key)
            refs.extend(value if isinstance(value, list) else [])
        for ref in refs:
            if not isinstance(ref, str) or ref not in seen:
                problems.append(f"dangling dependency ref: {ref}")
    for comp in components:
        crypto = comp.get("cryptoProperties")
        props = crypto.get("relatedCryptoMaterialProperties") if isinstance(crypto, dict) else None
        if isinstance(props, dict) and "value" in props:
            problems.append(f"key material value present in {comp.get('bom-ref')}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cbom")
    parser.add_argument("--schema-dir", default=DEFAULT_SCHEMA_DIR, help="directory with the schemas and SHA256SUMS")
    args = parser.parse_args(argv)

    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        print("error: pip install -r scripts/requirements.txt (jsonschema, referencing)", file=sys.stderr)
        return 2

    try:
        schemas = load_schemas(args.schema_dir)
        bom = json.loads(read_bounded(args.cbom, MAX_CBOM_BYTES))
    except (OSError, ValueError, SetupError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    registry = Registry()
    for schema in schemas.values():
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    validator = jsonschema.Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)

    problems = [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(bom)]
    problems += invariant_problems(bom)

    if problems:
        for p in problems:
            print(p)
        print(f"INVALID: {len(problems)} problem(s) in {args.cbom}")
        return 1
    count = len(list(walk_components(bom.get("components"))))
    print(f"OK: {args.cbom} is valid CycloneDX {bom.get('specVersion')} ({count} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
