#!/usr/bin/env python3
"""Fetch the labelled corpus pinned in tests/corpus/MANIFEST.toml into a cache.

    python3 scripts/corpus.py fetch [--cache DIR] [--mirror DIR] [--only ID ...]
    python3 scripts/corpus.py check            # the manifest alone, offline
    python3 scripts/corpus.py path ID          # print the directory to scan

Each manifest entry pins a source archive of a public repository or package
by URL and SHA-256. `fetch` downloads it (or copies it from --mirror, a
directory of archives named like the URL's last path segment), refuses it
before extraction when its SHA-256 differs from the manifest, and extracts it
into <cache>/<id>/tree. Extraction is bounded and refuses absolute paths,
`..`, backslashes, links and device files, so a hostile archive fails with an
error rather than writing outside the cache. A stamp records the archive's
SHA-256 and a digest of the extracted tree; `corpus_eval.py` refuses a tree
whose stamp does not match, so an edited checkout is never evaluated.

The cache defaults to $AEGISQ_CORPUS_CACHE or ~/.cache/aegisq/corpus. Only
this script touches the network; `aegisq scan` never does. Standard library
only; Python 3.11+ (tomllib).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_MANIFEST = os.path.join(REPO, "tests", "corpus", "MANIFEST.toml")

# Bounds on what one archive may hold. A corpus entry that needs more is the
# wrong entry: pick a smaller repository or package.
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_MEMBERS = 20000
TIMEOUT = 120
# Registries rate-limit (Maven Central answers 429 to bursts): retry these
# statuses a few times with a growing pause. The SHA-256 check is unchanged.
RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRY_PAUSES = (2, 5, 10, 20)

LANGUAGES = {"rust", "javascript", "typescript", "python", "java", "go", "csharp"}
SPLITS = {"train", "holdout"}
FORMATS = {"tar.gz", "zip"}
REQUIRED = {"id", "language", "split", "url", "sha256", "format", "root", "upstream", "version", "license"}
OPTIONAL = {"commit", "path_in_vcs", "note"}
HOLDOUT_FRACTION = 0.2  # the default; a manifest may declare holdout_fraction
MAX_HOLDOUT_FRACTION = 0.6


class CorpusError(Exception):
    """A manifest, label file, archive or cache problem, reported without a traceback."""


def default_cache():
    return os.environ.get("AEGISQ_CORPUS_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "aegisq", "corpus")


def safe_relpath(p, what):
    """A relative path with `/` separators that stays inside its directory."""
    if not isinstance(p, str) or not p:
        raise CorpusError(f"{what}: empty path")
    if "\\" in p or "\0" in p or p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise CorpusError(f"{what}: {p!r} is not a relative path with / separators")
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if not parts or any(x == ".." for x in parts):
        raise CorpusError(f"{what}: {p!r} leaves its directory")
    return "/".join(parts)


def load_manifest(path):
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise CorpusError(f"{path}: {e}") from None
    if doc.get("schema_version") != 1:
        raise CorpusError(f"{path}: schema_version must be 1")
    unknown = set(doc) - {"schema_version", "repo", "holdout_fraction"}
    if unknown:
        raise CorpusError(f"{path}: unknown keys {sorted(unknown)}")
    # A manifest may hold out more than the default fifth (never less), e.g. the
    # AI corpus, whose application packages with call sites are all held out.
    fraction = doc.get("holdout_fraction", HOLDOUT_FRACTION)
    if (isinstance(fraction, bool) or not isinstance(fraction, float)
            or not HOLDOUT_FRACTION <= fraction <= MAX_HOLDOUT_FRACTION):
        raise CorpusError(f"{path}: holdout_fraction must be a decimal from "
                          f"{HOLDOUT_FRACTION} to {MAX_HOLDOUT_FRACTION}")
    repos = doc.get("repo")
    if not isinstance(repos, list) or not repos:
        raise CorpusError(f"{path}: no [[repo]] entries")
    by_id = {}
    for i, r in enumerate(repos):
        where = f"{path}: repo #{i + 1}"
        if not isinstance(r, dict):
            raise CorpusError(f"{where}: not a table")
        missing = REQUIRED - set(r)
        extra = set(r) - REQUIRED - OPTIONAL
        if missing:
            raise CorpusError(f"{where}: missing {sorted(missing)}")
        if extra:
            raise CorpusError(f"{where}: unknown keys {sorted(extra)}")
        for k, v in r.items():
            if not isinstance(v, str):
                raise CorpusError(f"{where}: {k} must be a string")
        rid = r["id"]
        where = f"{path}: repo {rid!r}"
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", rid):
            raise CorpusError(f"{where}: id must be lower-case letters, digits and '-'")
        if rid in by_id:
            raise CorpusError(f"{where}: duplicate id")
        if r["language"] not in LANGUAGES:
            raise CorpusError(f"{where}: language must be one of {sorted(LANGUAGES)}")
        if r["split"] not in SPLITS:
            raise CorpusError(f"{where}: split must be one of {sorted(SPLITS)}")
        if r["format"] not in FORMATS:
            raise CorpusError(f"{where}: format must be one of {sorted(FORMATS)}")
        if not re.fullmatch(r"[0-9a-f]{64}", r["sha256"]):
            raise CorpusError(f"{where}: sha256 must be 64 lower-case hex digits")
        if "commit" in r and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", r["commit"]):
            raise CorpusError(f"{where}: commit must be a full git object id")
        for k in ("url", "upstream"):
            if not re.fullmatch(r"https://[^\s/]+/\S*", r[k]):
                raise CorpusError(f"{where}: {k} must be an https URL")
        r["root"] = safe_relpath(r["root"], f"{where}: root")
        by_id[rid] = r
    n = len(repos)
    holdout = sum(1 for r in repos if r["split"] == "holdout")
    if holdout < 1 or abs(holdout - fraction * n) >= 1:
        raise CorpusError(f"{path}: {holdout} of {n} repositories are held out; about "
                          f"{fraction:.0%} must be (at least one)")
    return {"path": path, "repos": repos, "by_id": by_id}


def archive_name(repo):
    name = repo["url"].rstrip("/").rsplit("/", 1)[-1]
    return safe_relpath(name, f"repo {repo['id']}: url")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root):
    """SHA-256 over every file's relative path and content, in sorted order."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            h.update(rel.encode() + b"\0")
            h.update(sha256_file(p).encode() + b"\n")
    return h.hexdigest()


def remove_tree(path):
    if os.path.lexists(path):
        shutil.rmtree(path)


def repo_dir(cache, repo):
    return os.path.join(cache, repo["id"])


def scan_root(cache, repo):
    return os.path.join(repo_dir(cache, repo), "tree", *repo["root"].split("/"))


def stamp_path(cache, repo):
    return os.path.join(repo_dir(cache, repo), "VERIFIED.json")


def read_stamp(cache, repo):
    try:
        with open(stamp_path(cache, repo)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def verified_sha256(cache, repo):
    s = read_stamp(cache, repo)
    return s.get("sha256") if isinstance(s, dict) else None


def is_verified(cache, repo):
    """The extracted tree is the manifest's archive, unmodified."""
    s = read_stamp(cache, repo)
    tree = os.path.join(repo_dir(cache, repo), "tree")
    if not isinstance(s, dict) or s.get("sha256") != repo["sha256"] or not os.path.isdir(tree):
        return False
    return s.get("tree_sha256") == tree_digest(tree)


def download(url, dest, sleep=time.sleep):
    if not url.startswith("https://"):
        raise CorpusError(f"{url}: only https URLs are fetched")
    for pause in RETRY_PAUSES:
        try:
            return download_once(url, dest)
        except urllib.error.HTTPError as e:
            if e.code not in RETRY_STATUSES:
                raise CorpusError(f"{url}: {e}") from None
            print(f"{url}: HTTP {e.code}, retrying in {pause} s", file=sys.stderr)
            sleep(pause)
    try:
        return download_once(url, dest)
    except OSError as e:
        raise CorpusError(f"{url}: {e}") from None


def download_once(url, dest):
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT) as r, open(dest, "wb") as out:
            total = 0
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise CorpusError(f"{url}: larger than {MAX_ARCHIVE_BYTES} bytes")
                out.write(chunk)
    except urllib.error.HTTPError:
        raise
    except OSError as e:
        raise CorpusError(f"{url}: {e}") from None


def obtain(repo, dest, mirror):
    """Put the archive at dest, from the mirror if it has one, else the URL."""
    name = archive_name(repo)
    if mirror:
        src = os.path.join(mirror, name)
        if os.path.isfile(src):
            if os.path.getsize(src) > MAX_ARCHIVE_BYTES:
                raise CorpusError(f"{src}: larger than {MAX_ARCHIVE_BYTES} bytes")
            shutil.copyfile(src, dest)
            return src
    download(repo["url"], dest)
    return repo["url"]


class Budget:
    def __init__(self, where):
        self.where = where
        self.members = 0
        self.bytes = 0

    def member(self, size):
        self.members += 1
        if self.members > MAX_MEMBERS:
            raise CorpusError(f"{self.where}: more than {MAX_MEMBERS} members")
        if size > MAX_FILE_BYTES:
            raise CorpusError(f"{self.where}: a member is larger than {MAX_FILE_BYTES} bytes")
        self.bytes += size
        if self.bytes > MAX_TOTAL_BYTES:
            raise CorpusError(f"{self.where}: more than {MAX_TOTAL_BYTES} bytes uncompressed")


def write_member(dest_root, rel, reader, size):
    target = os.path.join(dest_root, *rel.split("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.lexists(target):
        raise CorpusError(f"{rel}: appears twice in the archive")
    written = 0
    with open(target, "wb") as out:
        while True:
            chunk = reader.read(1 << 20)
            if not chunk:
                break
            written += len(chunk)
            if written > size or written > MAX_FILE_BYTES:
                raise CorpusError(f"{rel}: longer than its header says")
            out.write(chunk)
    os.chmod(target, 0o644)


def extract_tar(archive, dest_root, where):
    budget = Budget(where)
    try:
        with tarfile.open(archive, "r:gz") as t:
            for m in t:
                if m.type in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                    continue
                rel = safe_relpath(m.name, f"{where}: member")
                if m.isdir():
                    budget.member(0)
                    os.makedirs(os.path.join(dest_root, *rel.split("/")), exist_ok=True)
                    continue
                if not m.isreg():
                    raise CorpusError(f"{where}: {rel!r} is a link or special file; only files and directories are extracted")
                budget.member(m.size)
                f = t.extractfile(m)
                if f is None:
                    raise CorpusError(f"{where}: cannot read {rel!r}")
                write_member(dest_root, rel, f, m.size)
    except (tarfile.TarError, EOFError, OSError, ValueError) as e:
        raise CorpusError(f"{where}: not a readable tar.gz archive ({e})") from None


def extract_zip(archive, dest_root, where):
    budget = Budget(where)
    try:
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                rel = safe_relpath(info.filename, f"{where}: member")
                mode = info.external_attr >> 16
                if info.is_dir():
                    budget.member(0)
                    os.makedirs(os.path.join(dest_root, *rel.split("/")), exist_ok=True)
                    continue
                if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                    raise CorpusError(f"{where}: {rel!r} is a link or special file; only files and directories are extracted")
                budget.member(info.file_size)
                with z.open(info) as f:
                    write_member(dest_root, rel, f, info.file_size)
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, NotImplementedError) as e:
        raise CorpusError(f"{where}: not a readable zip archive ({e})") from None


def fetch_one(repo, cache, mirror=None, log=print):
    rdir = repo_dir(cache, repo)
    if is_verified(cache, repo):
        log(f"{repo['id']}: cached, sha256 {repo['sha256']}")
        return
    os.makedirs(rdir, exist_ok=True)
    stamp = stamp_path(cache, repo)
    if os.path.exists(stamp):
        os.remove(stamp)
    remove_tree(os.path.join(rdir, "tree"))
    archive = os.path.join(rdir, archive_name(repo))
    if not (os.path.isfile(archive) and sha256_file(archive) == repo["sha256"]):
        tmp = archive + ".part"
        try:
            source = obtain(repo, tmp, mirror)
            digest = sha256_file(tmp)
            if digest != repo["sha256"]:
                raise CorpusError(f"{repo['id']}: SHA-256 of {source} is {digest}, the manifest pins "
                                  f"{repo['sha256']}; refusing it")
            os.replace(tmp, archive)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    if os.path.getsize(archive) > MAX_ARCHIVE_BYTES:
        raise CorpusError(f"{repo['id']}: archive larger than {MAX_ARCHIVE_BYTES} bytes")
    staging = tempfile.mkdtemp(prefix="tree.", dir=rdir)
    try:
        where = f"{repo['id']} ({archive_name(repo)})"
        if repo["format"] == "tar.gz":
            extract_tar(archive, staging, where)
        else:
            extract_zip(archive, staging, where)
        root = os.path.join(staging, *repo["root"].split("/"))
        if not os.path.isdir(root):
            raise CorpusError(f"{where}: the archive has no root directory {repo['root']!r}")
        tree = os.path.join(rdir, "tree")
        os.replace(staging, tree)
    except BaseException:
        remove_tree(staging)
        raise
    with open(stamp, "w") as f:
        json.dump({"id": repo["id"], "sha256": repo["sha256"], "tree_sha256": tree_digest(tree)}, f, indent=1)
        f.write("\n")
    log(f"{repo['id']}: sha256 {repo['sha256']} verified, extracted to {scan_root(cache, repo)}")


def fetch(manifest, cache, mirror=None, only=None, log=print):
    ids = only or [r["id"] for r in manifest["repos"]]
    for rid in ids:
        if rid not in manifest["by_id"]:
            raise CorpusError(f"no repo {rid!r} in {manifest['path']}")
        fetch_one(manifest["by_id"][rid], cache, mirror, log)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", default=DEFAULT_MANIFEST)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download, verify and extract every pinned archive")
    f.add_argument("--cache", default=None)
    f.add_argument("--mirror", help="a directory of already downloaded archives; still verified by SHA-256")
    f.add_argument("--only", nargs="+", metavar="ID")
    sub.add_parser("check", help="check the manifest (offline)")
    pa = sub.add_parser("path", help="print the directory corpus_eval.py scans for ID")
    pa.add_argument("id")
    pa.add_argument("--cache", default=None)
    a = p.parse_args(argv)
    try:
        m = load_manifest(a.manifest)
        if a.cmd == "fetch":
            fetch(m, a.cache or default_cache(), a.mirror, a.only)
        elif a.cmd == "check":
            held = [r["id"] for r in m["repos"] if r["split"] == "holdout"]
            print(f"{len(m['repos'])} repositories, {len(held)} held out")
        else:
            if a.id not in m["by_id"]:
                raise CorpusError(f"no repo {a.id!r}")
            print(scan_root(a.cache or default_cache(), m["by_id"][a.id]))
    except CorpusError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
