#!/usr/bin/env python3
"""Print the experimental features of a workspace package, for the feature matrix.

    cargo metadata --locked --format-version 1 --no-deps | python3 scripts/feature_matrix.py
    cargo metadata ... | python3 scripts/feature_matrix.py --qualified
    python3 scripts/feature_matrix.py --metadata metadata.json --package aegisq-cli

Reads `cargo metadata` JSON (stdin, or --metadata FILE) and prints every
`experimental-*` feature of --package (default aegisq-cli), sorted and
comma-separated on one line; with --qualified each is written
`<package>/<feature>`, as `cargo --workspace --features` needs.
scripts/verify.sh builds and tests the workspace with all of them together,
with and without default features (docs/PLAN_2.0.md, W1-07-ci), so a feature
added later joins the matrix without editing the script.

Exit 2, with nothing on stdout, when the package is not a workspace member,
when it has no experimental feature (a gate that builds nothing did not
pass), when a feature name is not `experimental-<word>[-<word>...]` in
lowercase ASCII letters and digits, or when `default` enables an
experimental feature, directly or through other features of the package:
new features start off by default (docs/PLAN_2.0.md, "Stability and
wording rules").

Standard library only; nothing is fetched.
"""

import argparse
import json
import re
import sys

PREFIX = "experimental-"
NAME = re.compile(r"experimental-[a-z0-9]+(?:-[a-z0-9]+)*\Z")


class Refused(Exception):
    pass


def load(text):
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise Refused(f"cargo metadata is not JSON: {e}") from None
    if not isinstance(doc, dict):
        raise Refused("cargo metadata is not a JSON object")
    packages, members = doc.get("packages"), doc.get("workspace_members")
    if not isinstance(packages, list) or not isinstance(members, list):
        raise Refused("cargo metadata has no packages or workspace_members list")
    return packages, set(m for m in members if isinstance(m, str))


def package_features(packages, members, name):
    for pkg in packages:
        if isinstance(pkg, dict) and pkg.get("name") == name and pkg.get("id") in members:
            features = pkg.get("features")
            if not isinstance(features, dict) or not all(
                isinstance(k, str) and isinstance(v, list) for k, v in features.items()
            ):
                raise Refused(f"package {name}: features is not a map of lists")
            return features
    raise Refused(f"package {name} is not a workspace member")


def enabled_by_default(features):
    """Every feature of the package that `default` turns on, transitively."""
    seen, stack = set(), ["default"]
    while stack:
        feature = stack.pop()
        if feature in seen or feature not in features:
            continue
        seen.add(feature)
        for item in features[feature]:
            # `dep:x` and `other-crate/feature` are not features of this package.
            if isinstance(item, str) and ":" not in item and "/" not in item:
                stack.append(item)
    return seen


def experimental(features, package):
    names = sorted(f for f in features if f.startswith(PREFIX))
    for name in names:
        if not NAME.match(name):
            raise Refused(f"package {package}: feature name {name!r} is not experimental-<word>[-<word>...]")
    if not names:
        raise Refused(f"package {package} has no experimental-* feature")
    on = sorted(enabled_by_default(features).intersection(names))
    if on:
        raise Refused(f"package {package}: default enables {', '.join(on)}; experimental features must be off by default")
    return names


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--metadata", help="cargo metadata JSON file (default: stdin)")
    ap.add_argument("--package", default="aegisq-cli", help="workspace package (default: aegisq-cli)")
    ap.add_argument("--qualified", action="store_true", help="print <package>/<feature>")
    args = ap.parse_args(argv)
    try:
        if args.metadata:
            with open(args.metadata, encoding="utf-8") as f:
                text = f.read()
        else:
            text = sys.stdin.read()
        packages, members = load(text)
        names = experimental(package_features(packages, members, args.package), args.package)
    except (Refused, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.qualified:
        names = [f"{args.package}/{n}" for n in names]
    print(",".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
