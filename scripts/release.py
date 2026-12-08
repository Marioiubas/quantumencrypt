#!/usr/bin/env python3
"""Build, package and check AegisQ release artefacts (docs/RELEASING.md).

.github/workflows/release.yml runs every step that produces an artefact
through this script, so a local run exercises the same code as the workflow:

  version                     print the workspace version
  check-tag --tag vX.Y.Z      the tag must name the workspace version
  build --target T --out DIR  `cargo auditable build --locked --release` for T
                              (SOURCE_DATE_EPOCH, --remap-path-prefix), then a
                              deterministic archive of the binary, README,
                              CHANGELOG and licences
  extras --aegisq BIN --out DIR
                              the JSON schemas, shell completions and man pages
                              (from BIN), AegisQ's own CBOM (BIN scanning this
                              source tree) and one CycloneDX SBOM per release
                              target (cargo-cyclonedx), each validated offline
                              against the vendored CycloneDX 1.6 schema
  sums DIR / check-sums DIR   write or verify DIR/SHA256SUMS (sha256sum -c format)
  check-dist --version V DIR  DIR holds exactly the artefacts of a release
  compare A B                 are two builds byte-identical (reproducibility)
  notes --version V --output FILE
                              the CHANGELOG section of V, for the draft release
  local --out DIR             the local dry run: build x86_64-unknown-linux-gnu,
                              the extras and SHA256SUMS, then verify them

Needs: Python 3.11+, cargo with cargo-auditable (build) and cargo-cyclonedx
(extras), and scripts/requirements.txt (extras validates the CBOM and SBOMs).
Missing tools are errors, never skips. Nothing here fetches anything; cargo
builds with --locked.

Exit status: 0 success, 1 a check failed (tag, sums, comparison, validation,
build), 2 usage error.
"""

import argparse
import collections
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

Target = collections.namedtuple("Target", "pure_rust archive exe")

# The release matrix (docs/PLAN_1.0.md 09-03). Linux GNU builds carry every
# default feature (tree-sitter, probe, bench: C code from tree-sitter and
# AWS-LC); the others are the pure-Rust scanner (--no-default-features).
TARGETS = {
    "x86_64-unknown-linux-gnu": Target(False, "tar.gz", "aegisq"),
    "aarch64-unknown-linux-gnu": Target(False, "tar.gz", "aegisq"),
    "x86_64-unknown-linux-musl": Target(True, "tar.gz", "aegisq"),
    "aarch64-apple-darwin": Target(True, "tar.gz", "aegisq"),
    "x86_64-pc-windows-msvc": Target(True, "zip", "aegisq.exe"),
}

# Copied next to the binary in every archive.
PACKAGED_DOCS = ("CHANGELOG.md", "LICENSE-APACHE", "LICENSE-MIT", "README.md")

# AegisQ's own CBOM covers the code that is built into the binary and its
# dependency manifests: test fixtures, examples (which hold deliberately weak
# and private-key fixtures), fuzz corpora, docs and helper scripts are left out.
SELF_CBOM_EXCLUDES = ("examples/**", "tests/**", "**/tests/**", "fuzz/**", "docs/**", "tools/**", "scripts/**", "schemas/**")

COMPLETIONS = (("bash", "aegisq.bash"), ("zsh", "_aegisq"), ("fish", "aegisq.fish"), ("powershell", "_aegisq.ps1"), ("elvish", "aegisq.elv"))

# What the build paths of the checkout, the target directory and CARGO_HOME
# become in binaries and SBOMs.
REMAP = {"root": "/aegisq", "target": "/target", "cargo": "/cargo"}

NOTES_FOOTER = """
---

This is a draft created by the release workflow; the owner reviews and publishes it. Before relying on an artefact, check it against SHA256SUMS and its build provenance (`sha256sum -c SHA256SUMS`, then `gh attestation verify <file> --repo <owner>/<repo>`), as described in docs/RELEASING.md. AegisQ is an assessment tool: it is not an audit, not FIPS 140-3 validation and not legal advice.
"""

SUMS = "SHA256SUMS"
SBOM_STEM = "aegisq-release-sbom"


class ReleaseError(Exception):
    """A release step or check failed (exit status 1)."""


# --- names -----------------------------------------------------------------


def target_info(target):
    try:
        return TARGETS[target]
    except KeyError:
        raise ReleaseError(f"unknown release target {target!r}; known: {', '.join(sorted(TARGETS))}") from None


def archive_name(version, target):
    return f"aegisq-{version}-{target}.{target_info(target).archive}"


def sbom_name(version, target):
    target_info(target)
    return f"aegisq-{version}-{target}.sbom.cdx.json"


def self_cbom_name(version):
    return f"aegisq-{version}.cbom.cdx.json"


def extra_names(version):
    return {
        "schemas": f"aegisq-{version}-schemas.tar.gz",
        "completions": f"aegisq-{version}-completions.tar.gz",
        "man": f"aegisq-{version}-man.tar.gz",
    }


def expected_artefacts(version):
    """Every file a release carries besides SHA256SUMS."""
    names = [archive_name(version, t) for t in TARGETS] + [sbom_name(version, t) for t in TARGETS]
    names += [self_cbom_name(version)] + list(extra_names(version).values())
    return sorted(names)


# --- version, tag, date --------------------------------------------------------


def workspace_version(manifest):
    with open(manifest, "rb") as fh:
        data = tomllib.load(fh)
    version = data.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise ReleaseError(f"{manifest} has no [workspace.package] version")
    return version


TAG_RE = re.compile(r"v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)")


def check_tag(tag, version):
    """A release tag is exactly v<workspace version>, and never a -dev version."""
    m = TAG_RE.fullmatch(tag)
    if not m:
        raise ReleaseError(f"tag {tag!r} is not v<major>.<minor>.<patch>[-<pre-release>]")
    if m.group(1) != version:
        raise ReleaseError(f"tag {tag} does not match the workspace version {version} (expected v{version})")
    if "dev" in version.partition("-")[2].split("."):
        raise ReleaseError(f"version {version} is a development version; set the release version before tagging")


def source_date_epoch(environ, root):
    """SOURCE_DATE_EPOCH from the environment, else the commit time of HEAD."""
    value = environ.get("SOURCE_DATE_EPOCH")
    if value is None:
        try:
            value = subprocess.run(
                ["git", "-C", root, "log", "-1", "--format=%ct"], check=True, capture_output=True, text=True
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as err:
            raise ReleaseError(f"SOURCE_DATE_EPOCH is unset and the commit time of {root} cannot be read: {err}") from err
    if not re.fullmatch(r"[0-9]{1,12}", value or ""):
        raise ReleaseError(f"SOURCE_DATE_EPOCH must be a whole number of seconds, got {value!r}")
    return int(value)


# --- build -----------------------------------------------------------------


def build_command(target):
    info = target_info(target)
    cmd = ["cargo", "auditable", "build", "--locked", "--release", "--target", target, "-p", "aegisq-cli", "--bin", "aegisq"]
    if info.pure_rust:
        cmd.append("--no-default-features")
    return cmd


def remaps(root, target_dir, cargo_home):
    """(path, replacement) pairs, shortest path first: rustc applies the
    last matching --remap-path-prefix, so a more specific path wins."""
    pairs = [(root, REMAP["root"]), (target_dir, REMAP["target"]), (cargo_home, REMAP["cargo"])]
    return sorted(pairs, key=lambda p: len(p[0]))


def build_env(environ, root, target_dir, cargo_home, epoch, target):
    info = target_info(target)
    env = dict(environ)
    # Only these flags reach rustc: a caller's RUSTFLAGS (target-cpu=native,
    # say) would make the binary differ from the published one.
    for name in ("RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(name, None)
    pairs = remaps(root, target_dir, cargo_home)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(f"--remap-path-prefix={path}={new}" for path, new in pairs)
    env["SOURCE_DATE_EPOCH"] = str(epoch)
    if not info.pure_rust:
        # tree-sitter and AWS-LC are C; their __FILE__ strings get the same mapping.
        maps = " ".join(f"-ffile-prefix-map={path}={new}" for path, new in pairs)
        for name in ("CFLAGS", "CXXFLAGS"):
            env[name] = f"{environ[name]} {maps}" if environ.get(name) else maps
    return env


def run(cmd, **kwargs):
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError as err:
        raise ReleaseError(f"{cmd[0]} not found: {err}") from err
    except subprocess.CalledProcessError as err:
        raise ReleaseError(f"{' '.join(cmd[:3])} failed with exit status {err.returncode}") from err


def cargo_target_dir(root):
    if os.environ.get("CARGO_TARGET_DIR"):
        return os.path.abspath(os.environ["CARGO_TARGET_DIR"])
    out = run(["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=root, capture_output=True).stdout
    return json.loads(out)["target_directory"]


def cargo_home():
    return os.path.abspath(os.environ.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo"))


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_unchanged(path, before):
    if file_sha256(path) != before:
        raise ReleaseError(f"{os.path.basename(path)} changed during the build; release builds use the committed lockfile")


def build(target, out_dir, root=ROOT, epoch=None):
    info = target_info(target)
    version = workspace_version(os.path.join(root, "Cargo.toml"))
    epoch = source_date_epoch(os.environ, root) if epoch is None else epoch
    target_dir = cargo_target_dir(root)
    lock = os.path.join(root, "Cargo.lock")
    before = file_sha256(lock)
    env = build_env(os.environ, root, target_dir, cargo_home(), epoch, target)
    run(build_command(target), cwd=root, env=env)
    check_unchanged(lock, before)
    binary = os.path.join(target_dir, target, "release", info.exe)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, archive_name(version, target))
    package(binary, root, out, f"aegisq-{version}-{target}", info.archive, info.exe, epoch)
    print(f"{file_sha256(out)}  {out}")
    return out, binary


# --- deterministic archives --------------------------------------------------


def _tar_info(name, mode, size, epoch, kind=tarfile.REGTYPE):
    ti = tarfile.TarInfo(name)
    ti.type, ti.mode, ti.size, ti.mtime = kind, mode, size, epoch
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    return ti


def _write_tar_gz(out, entries, epoch):
    """entries: (name, data or None for a directory, mode), written sorted."""
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data, mode in sorted(entries, key=lambda e: e[0]):
                if data is None:
                    tar.addfile(_tar_info(name, mode, 0, epoch, tarfile.DIRTYPE))
                else:
                    tar.addfile(_tar_info(name, mode, len(data), epoch), io.BytesIO(data))
    with open(out, "wb") as fh:
        fh.write(raw.getvalue())


def _write_zip(out, entries, epoch):
    # Zip timestamps start in 1980.
    stamp = time.gmtime(max(epoch, 315532800))[:6]
    with zipfile.ZipFile(out, "w") as zf:
        for name, data, mode in sorted(entries, key=lambda e: e[0]):
            if data is None:
                info = zipfile.ZipInfo(name + "/", date_time=stamp)
                info.external_attr = (0o040000 | mode) << 16
                info.create_system = 3
                zf.writestr(info, b"")
            else:
                info = zipfile.ZipInfo(name, date_time=stamp)
                info.external_attr = (0o100000 | mode) << 16
                info.create_system = 3
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def _read(path):
    if os.path.islink(path) or not os.path.isfile(path):
        raise ReleaseError(f"{path} is not a regular file")
    with open(path, "rb") as fh:
        return fh.read()


def package(binary, src_root, out, dirname, archive, exe_name, epoch):
    """Archive the binary and PACKAGED_DOCS under dirname/, byte-for-byte
    repeatable: sorted entries, fixed times, owners and modes."""
    entries = [(dirname, None, 0o755), (f"{dirname}/{exe_name}", _read(binary), 0o755)]
    for doc in PACKAGED_DOCS:
        entries.append((f"{dirname}/{doc}", _read(os.path.join(src_root, doc)), 0o644))
    if archive == "zip":
        _write_zip(out, entries, epoch)
    elif archive == "tar.gz":
        _write_tar_gz(out, entries, epoch)
    else:
        raise ReleaseError(f"unknown archive format {archive!r}")


def tar_tree(tree, out, prefix, epoch):
    """A deterministic .tar.gz of the regular files under tree, below prefix/."""
    entries = [(prefix, None, 0o755)]
    for dirpath, dirnames, filenames in os.walk(tree):
        dirnames.sort()
        rel = os.path.relpath(dirpath, tree)
        for d in dirnames:
            path = os.path.join(dirpath, d)
            if os.path.islink(path):
                raise ReleaseError(f"{path} is a symbolic link")
            entries.append((posix_join(prefix, rel, d), None, 0o755))
        for f in filenames:
            entries.append((posix_join(prefix, rel, f), _read(os.path.join(dirpath, f)), 0o644))
    _write_tar_gz(out, entries, epoch)


def posix_join(*parts):
    return "/".join(p.replace(os.sep, "/") for p in parts if p not in ("", "."))


# --- SHA256SUMS ----------------------------------------------------------------


def _listable(dist):
    names = []
    for name in sorted(os.listdir(dist)):
        path = os.path.join(dist, name)
        if name == SUMS:
            continue
        if os.path.islink(path) or not os.path.isfile(path):
            raise ReleaseError(f"{path} is not a regular file; release directories hold artefacts only")
        names.append(name)
    return names


def write_sums(dist):
    lines = [f"{file_sha256(os.path.join(dist, name))}  {name}\n" for name in _listable(dist)]
    if not lines:
        raise ReleaseError(f"{dist} holds no artefacts")
    with open(os.path.join(dist, SUMS), "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(lines)
    return lines


def read_sums(dist):
    path = os.path.join(dist, SUMS)
    try:
        with open(path, "rb") as fh:
            data = fh.read(1 << 20)
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise ReleaseError(f"cannot read {path}: {err}") from err
    sums = {}
    for n, line in enumerate(text.splitlines(), 1):
        digest, sep, name = line.partition("  ")
        if (
            not sep
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not name
            or name != os.path.basename(name)
            or "/" in name
            or "\\" in name
            or name in (".", "..", SUMS)
        ):
            raise ReleaseError(f"{SUMS} line {n} is not `<sha256>  <file name>`: {line[:120]!r}")
        if name in sums:
            raise ReleaseError(f"{SUMS} lists {name} twice")
        sums[name] = digest
    if not sums:
        raise ReleaseError(f"{SUMS} is empty")
    return sums


def check_dist(dist, version):
    """dist holds exactly the release's artefacts (and possibly SHA256SUMS)."""
    present = set(_listable(dist))
    expected = set(expected_artefacts(version))
    problems = [f"missing {n}" for n in sorted(expected - present)] + [f"unexpected {n}" for n in sorted(present - expected)]
    if problems:
        raise ReleaseError(f"{dist}: " + "; ".join(problems))


def check_sums(dist):
    """Every file is listed, every listed file exists, every hash matches."""
    sums = read_sums(dist)
    present = set(_listable(dist))
    problems = [f"{name}: not listed in {SUMS}" for name in sorted(present - set(sums))]
    for name, digest in sorted(sums.items()):
        if name not in present:
            problems.append(f"{name}: listed in {SUMS} but missing")
        elif file_sha256(os.path.join(dist, name)) != digest:
            problems.append(f"{name}: SHA-256 differs from {SUMS}")
    if problems:
        raise ReleaseError("; ".join(problems))
    return sums


# --- SBOMs, CBOM, extras -----------------------------------------------------


def sbom_command(root, target):
    cmd = [
        "cargo",
        "cyclonedx",
        "--manifest-path",
        os.path.join(root, "crates", "aegisq-cli", "Cargo.toml"),
        "-f",
        "json",
        "--spec-version",
        "1.6",
        "--target",
        target,
        "--override-filename",
        SBOM_STEM,
    ]
    if target_info(target).pure_rust:
        cmd.append("--no-default-features")
    return cmd


def _path_forms(root):
    fwd = root.replace("\\", "/")
    forms = [fwd if fwd.startswith("/") else "/" + fwd, fwd, root]
    # Longest first, so the URL form (file:///D:/...) loses its extra slash.
    return sorted(set(forms), key=len, reverse=True)


def strip_build_paths(text, roots):
    """Replace the build machine's paths in a JSON document: each of roots is
    a path (which becomes REMAP["root"]) or a (path, replacement) pair."""
    pairs = sorted(((r, REMAP["root"]) if isinstance(r, str) else tuple(r) for r in roots), key=lambda p: len(p[0]), reverse=True)

    def clean(value):
        if isinstance(value, str):
            for root, new in pairs:
                for form in _path_forms(root):
                    value = value.replace(form, new)
            return value
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, dict):
            return {clean(k): clean(v) for k, v in value.items()}
        return value

    cleaned = json.dumps(clean(json.loads(text)), indent=2, ensure_ascii=False) + "\n"
    for root, _ in pairs:
        if any(form in cleaned for form in _path_forms(root) if form not in ("/",)):
            raise ReleaseError(f"a build path ({root}) is still in the document")
    return cleaned


def _validator():
    path = os.path.join(ROOT, "scripts", "validate_cbom.py")
    spec = importlib.util.spec_from_file_location("validate_cbom", path)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    try:
        import jsonschema  # noqa: F401  (validate_cbom imports it in main)
        import referencing  # noqa: F401
    except ImportError as err:
        raise ReleaseError("pip install -r scripts/requirements.txt (jsonschema, referencing) to validate the CBOM and SBOMs") from err
    return module


def validate_cyclonedx(path):
    if _validator().main([path]) != 0:
        raise ReleaseError(f"{path} is not valid CycloneDX 1.6 (above)")


def sbom(target, out, root=ROOT, epoch=None):
    """cargo-cyclonedx's SBOM of aegisq-cli for target, with build paths removed."""
    epoch = source_date_epoch(os.environ, root) if epoch is None else epoch
    lock = os.path.join(root, "Cargo.lock")
    before = file_sha256(lock)
    crates = os.path.join(root, "crates")
    written = [os.path.join(crates, c, SBOM_STEM + ".json") for c in sorted(os.listdir(crates))]
    try:
        run(sbom_command(root, target), cwd=root, env=dict(os.environ, SOURCE_DATE_EPOCH=str(epoch)))
        check_unchanged(lock, before)
        with open(os.path.join(crates, "aegisq-cli", SBOM_STEM + ".json"), encoding="utf-8") as fh:
            text = fh.read()
    finally:
        # cargo-cyclonedx writes one file per workspace member; only the CLI's is kept.
        for path in written:
            if os.path.isfile(path):
                os.remove(path)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(strip_build_paths(text, [root, (cargo_home(), REMAP["cargo"])]))
    validate_cyclonedx(out)


def self_cbom_command(aegisq, src, cbom_out, json_out):
    cmd = [aegisq, "scan", src, "--reproducible"]
    for glob in SELF_CBOM_EXCLUDES:
        cmd += ["--exclude", glob]
    return cmd + ["--cbom", cbom_out, "--format", "json", "--output", json_out]


def extras(aegisq, out_dir, root=ROOT, epoch=None, sbom_targets=None):
    version = workspace_version(os.path.join(root, "Cargo.toml"))
    epoch = source_date_epoch(os.environ, root) if epoch is None else epoch
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
    names = extra_names(version)
    os.makedirs(out_dir, exist_ok=True)
    outputs = []
    with tempfile.TemporaryDirectory(prefix="aegisq-release-") as stage:
        schemas = os.path.join(stage, "schemas")
        os.makedirs(schemas)
        for name in sorted(os.listdir(os.path.join(root, "schemas"))):
            if re.fullmatch(r"aegisq-[a-z-]+\.v[0-9]+\.schema\.json", name):
                shutil.copyfile(os.path.join(root, "schemas", name), os.path.join(schemas, name))
        if not os.listdir(schemas):
            raise ReleaseError("no schemas/aegisq-*.schema.json found")
        outputs.append(os.path.join(out_dir, names["schemas"]))
        tar_tree(schemas, outputs[-1], f"aegisq-{version}-schemas", epoch)

        completions = os.path.join(stage, "completions")
        os.makedirs(completions)
        for shell, file_name in COMPLETIONS:
            run([aegisq, "generate", "completions", shell, "--output", os.path.join(completions, file_name)], env=env)
        outputs.append(os.path.join(out_dir, names["completions"]))
        tar_tree(completions, outputs[-1], f"aegisq-{version}-completions", epoch)

        man = os.path.join(stage, "man")
        run([aegisq, "generate", "man", "--out-dir", man], env=env)
        outputs.append(os.path.join(out_dir, names["man"]))
        tar_tree(man, outputs[-1], f"aegisq-{version}-man", epoch)

        cbom = os.path.join(out_dir, self_cbom_name(version))
        run(self_cbom_command(aegisq, root, cbom, os.path.join(stage, "self.json")), env=env, stdout=subprocess.DEVNULL)
        validate_cyclonedx(cbom)
        outputs.append(cbom)

    for target in sbom_targets or sorted(TARGETS):
        out = os.path.join(out_dir, sbom_name(version, target))
        sbom(target, out, root=root, epoch=epoch)
        outputs.append(out)
    for path in outputs:
        print(f"{file_sha256(path)}  {path}")
    return outputs


# --- notes -------------------------------------------------------------------


def release_notes(changelog, version):
    with open(changelog, encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    if not m or not m.group(1).strip():
        raise ReleaseError(f"{changelog} has no `## [{version}]` section; finalise the CHANGELOG before tagging")
    return m.group(1).strip() + "\n" + NOTES_FOOTER


# --- command line ------------------------------------------------------------


def compare(a, b):
    for path in (a, b):
        if not os.path.isfile(path):
            print(f"error: {path} is not a file", file=sys.stderr)
            return 2
    ha, hb = file_sha256(a), file_sha256(b)
    print(f"{ha}  {a}\n{hb}  {b}")
    if ha == hb:
        print("reproducible: the two builds are byte-identical")
        return 0
    print("NOT reproducible: the two builds differ (non-gating; see docs/RELEASING.md)")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check-tag", help="the tag must be v<workspace version>")
    p.add_argument("--tag", required=True)
    p.add_argument("--manifest", default=os.path.join(ROOT, "Cargo.toml"))

    p = sub.add_parser("version", help="print the workspace version")
    p.add_argument("--manifest", default=os.path.join(ROOT, "Cargo.toml"))

    p = sub.add_parser("build", help="build and archive one target")
    p.add_argument("--target", required=True, choices=sorted(TARGETS))
    p.add_argument("--out", required=True)

    p = sub.add_parser("extras", help="schemas, completions, man pages, self-CBOM and SBOMs")
    p.add_argument("--aegisq", required=True, help="a built aegisq that runs here")
    p.add_argument("--out", required=True)
    p.add_argument("--sbom-target", action="append", choices=sorted(TARGETS), help="SBOM only these targets (default: all)")

    p = sub.add_parser("sums", help=f"write DIR/{SUMS}")
    p.add_argument("dir")
    p = sub.add_parser("check-sums", help=f"verify DIR/{SUMS} lists exactly the files in DIR")
    p.add_argument("dir")

    p = sub.add_parser("check-dist", help="DIR holds exactly the artefacts of VERSION")
    p.add_argument("--version", required=True)
    p.add_argument("dir")

    p = sub.add_parser("compare", help="are two builds byte-identical")
    p.add_argument("a")
    p.add_argument("b")

    p = sub.add_parser("notes", help="the CHANGELOG section of VERSION, for the draft release")
    p.add_argument("--version", required=True)
    p.add_argument("--changelog", default=os.path.join(ROOT, "CHANGELOG.md"))
    p.add_argument("--output", required=True)

    p = sub.add_parser("local", help="the local dry run for x86_64-unknown-linux-gnu")
    p.add_argument("--out", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "check-tag":
            version = workspace_version(args.manifest)
            check_tag(args.tag, version)
            print(f"tag {args.tag} names version {version}")
        elif args.command == "version":
            print(workspace_version(args.manifest))
        elif args.command == "build":
            build(args.target, args.out)
        elif args.command == "extras":
            extras(os.path.abspath(args.aegisq), args.out, sbom_targets=args.sbom_target)
        elif args.command == "sums":
            for line in write_sums(args.dir):
                print(line, end="")
        elif args.command == "check-sums":
            sums = check_sums(args.dir)
            print(f"OK: {len(sums)} files match {os.path.join(args.dir, SUMS)}")
        elif args.command == "check-dist":
            check_dist(args.dir, args.version)
            print(f"OK: {args.dir} holds the {len(expected_artefacts(args.version))} artefacts of {args.version}")
        elif args.command == "compare":
            return compare(args.a, args.b)
        elif args.command == "notes":
            with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(release_notes(args.changelog, args.version))
        elif args.command == "local":
            out = os.path.abspath(args.out)
            if os.path.exists(out) and os.listdir(out):
                raise ReleaseError(f"{out} is not empty")
            _, binary = build("x86_64-unknown-linux-gnu", out)
            extras(binary, out)
            for line in write_sums(out):
                print(line, end="")
            print(f"OK: {len(check_sums(out))} files in {out} match {SUMS}")
    except ReleaseError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
