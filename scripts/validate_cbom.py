#!/usr/bin/env python3
"""Validate an AegisQ CBOM against the official CycloneDX 1.6 JSON schema.

Usage:
    python3 scripts/validate_cbom.py bank.cbom.json [--schema-dir DIR]

Requires: pip install jsonschema referencing

The CycloneDX schemas (bom-1.6, spdx, jsf-0.82) are downloaded once from the
CycloneDX specification repository into --schema-dir (default:
~/.cache/aegisq/cyclonedx) if they are not already there.

Beyond schema validity it checks AegisQ's own invariants:
  * bom-refs are unique,
  * every dependency ref points at an existing component,
  * no related-crypto-material component carries a `value` (no key material).
Exit status: 0 valid, 1 invalid, 2 usage or setup error.
"""

import argparse
import json
import os
import sys
import urllib.request

BASE = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
FILES = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


def load_schemas(schema_dir):
    os.makedirs(schema_dir, exist_ok=True)
    schemas = {}
    for name in FILES:
        path = os.path.join(schema_dir, name)
        if not os.path.exists(path):
            print(f"downloading {name} ...", file=sys.stderr)
            with urllib.request.urlopen(BASE + name, timeout=30) as resp:
                data = resp.read()
            json.loads(data)  # refuse to cache anything that is not JSON
            with open(path, "wb") as fh:
                fh.write(data)
        with open(path, encoding="utf-8") as fh:
            schemas[name] = json.load(fh)
    return schemas


def walk_components(components):
    for comp in components or []:
        yield comp
        yield from walk_components(comp.get("components"))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cbom")
    parser.add_argument("--schema-dir", default=os.path.expanduser("~/.cache/aegisq/cyclonedx"))
    args = parser.parse_args()

    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        print("error: pip install jsonschema referencing", file=sys.stderr)
        return 2

    try:
        schemas = load_schemas(args.schema_dir)
        with open(args.cbom, encoding="utf-8") as fh:
            bom = json.load(fh)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    registry = Registry()
    for schema in schemas.values():
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    validator = jsonschema.Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)

    problems = [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(bom)]

    components = list(walk_components(bom.get("components")))
    refs = [c.get("bom-ref") for c in components if c.get("bom-ref")]
    seen = set()
    for ref in refs:
        if ref in seen:
            problems.append(f"duplicate bom-ref: {ref}")
        seen.add(ref)
    for dep in bom.get("dependencies", []):
        for ref in [dep.get("ref")] + dep.get("dependsOn", []) + dep.get("provides", []):
            if ref not in seen:
                problems.append(f"dangling dependency ref: {ref}")
    for comp in components:
        props = (comp.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
        if "value" in props:
            problems.append(f"key material value present in {comp.get('bom-ref')}")

    if problems:
        for p in problems:
            print(p)
        print(f"INVALID: {len(problems)} problem(s) in {args.cbom}")
        return 1
    print(f"OK: {args.cbom} is valid CycloneDX {bom.get('specVersion')} ({len(components)} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
