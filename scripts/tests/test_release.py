#!/usr/bin/env python3
"""Tests for scripts/release.py, the release artefact builder.

Run: python3 scripts/tests/test_release.py

Offline and without cargo: the build and SBOM commands are checked as the
argument lists release.py would run, and packaging, SHA256SUMS, tag checks
and the reproducibility comparison run on small files in a temporary
directory. The workflow that calls the script is checked by
crates/aegisq-cli/tests/release_workflow.rs, and docs/RELEASING.md describes
the local dry run that runs every step for real.
"""

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "scripts", "release.py")

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("release", SCRIPT)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

EPOCH = 1765000000


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aegisq-release-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, rel, data=b"x", mode=None):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode())
        if mode is not None:
            os.chmod(path, mode)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = release.main(list(argv))
        return code, out.getvalue() + err.getvalue()


class TargetsTest(unittest.TestCase):
    def test_the_five_release_targets(self):
        self.assertEqual(
            sorted(release.TARGETS),
            sorted(
                [
                    "x86_64-unknown-linux-gnu",
                    "aarch64-unknown-linux-gnu",
                    "x86_64-unknown-linux-musl",
                    "aarch64-apple-darwin",
                    "x86_64-pc-windows-msvc",
                ]
            ),
        )

    def test_linux_gnu_builds_have_every_feature_and_the_rest_are_pure_rust(self):
        full = {t for t, info in release.TARGETS.items() if not info.pure_rust}
        self.assertEqual(full, {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"})

    def test_windows_is_a_zip_with_an_exe(self):
        win = release.TARGETS["x86_64-pc-windows-msvc"]
        self.assertEqual((win.archive, win.exe), ("zip", "aegisq.exe"))
        for name, info in release.TARGETS.items():
            if name != "x86_64-pc-windows-msvc":
                self.assertEqual((info.archive, info.exe), ("tar.gz", "aegisq"), name)

    def test_artefact_names(self):
        self.assertEqual(
            release.archive_name("1.0.0-rc.1", "x86_64-unknown-linux-gnu"), "aegisq-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz"
        )
        self.assertEqual(release.archive_name("1.0.0", "x86_64-pc-windows-msvc"), "aegisq-1.0.0-x86_64-pc-windows-msvc.zip")
        self.assertEqual(release.sbom_name("1.0.0", "aarch64-apple-darwin"), "aegisq-1.0.0-aarch64-apple-darwin.sbom.cdx.json")
        self.assertEqual(release.self_cbom_name("1.0.0"), "aegisq-1.0.0.cbom.cdx.json")

    def test_unknown_target_is_refused(self):
        with self.assertRaises(release.ReleaseError):
            release.target_info("riscv64gc-unknown-linux-gnu")


class BuildCommandTest(unittest.TestCase):
    def test_full_build_command(self):
        cmd = release.build_command("x86_64-unknown-linux-gnu")
        self.assertEqual(cmd[:3], ["cargo", "auditable", "build"])
        for arg in ["--locked", "--release", "--target", "x86_64-unknown-linux-gnu", "-p", "aegisq-cli", "--bin", "aegisq"]:
            self.assertIn(arg, cmd)
        self.assertNotIn("--no-default-features", cmd)

    def test_pure_rust_build_command(self):
        for target in ["x86_64-unknown-linux-musl", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"]:
            cmd = release.build_command(target)
            self.assertIn("--no-default-features", cmd, target)
            self.assertIn("--locked", cmd, target)

    def test_build_environment_remaps_paths_and_pins_the_date(self):
        root = os.path.join(os.sep, "work", "my checkout")
        env = release.build_env(
            {"PATH": "/bin", "CFLAGS": "-O2", "RUSTFLAGS": "-C target-cpu=native"},
            root=root,
            target_dir=os.path.join(root, "target"),
            cargo_home=os.path.join(os.sep, "home", "u", ".cargo"),
            epoch=EPOCH,
            target="x86_64-unknown-linux-gnu",
        )
        self.assertEqual(env["SOURCE_DATE_EPOCH"], str(EPOCH))
        flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
        # Encoded flags keep a path with a space in one argument.
        self.assertIn(f"--remap-path-prefix={root}=/aegisq", flags)
        self.assertIn(f"--remap-path-prefix={os.path.join(root, 'target')}=/target", flags)
        self.assertIn(f"--remap-path-prefix={os.path.join(os.sep, 'home', 'u', '.cargo')}=/cargo", flags)
        # The target directory sits inside the checkout, so its more specific
        # mapping comes later (rustc applies the last match).
        self.assertGreater(flags.index(f"--remap-path-prefix={os.path.join(root, 'target')}=/target"), flags.index(f"--remap-path-prefix={root}=/aegisq"))
        # RUSTFLAGS from the caller's environment never reaches a release build.
        self.assertNotIn("RUSTFLAGS", env)
        self.assertNotIn("target-cpu=native", env["CARGO_ENCODED_RUSTFLAGS"])
        # C code (tree-sitter, AWS-LC) gets the same remapping, after the caller's flags.
        self.assertTrue(env["CFLAGS"].startswith("-O2 "), env["CFLAGS"])
        self.assertIn(f"-ffile-prefix-map={os.path.join(os.sep, 'home', 'u', '.cargo')}=/cargo", env["CFLAGS"])
        self.assertEqual(env["PATH"], "/bin")

    def test_pure_rust_targets_get_no_c_flags(self):
        env = release.build_env({}, root="/w", target_dir="/w/target", cargo_home="/c", epoch=EPOCH, target="x86_64-pc-windows-msvc")
        self.assertNotIn("CFLAGS", env)
        self.assertNotIn("CXXFLAGS", env)

    def test_sbom_command(self):
        cmd = release.sbom_command("/w", "x86_64-unknown-linux-musl")
        self.assertEqual(cmd[:2], ["cargo", "cyclonedx"])
        for arg in ["--spec-version", "1.6", "--target", "x86_64-unknown-linux-musl", "--no-default-features", "-f", "json"]:
            self.assertIn(arg, cmd)
        self.assertIn(os.path.join("/w", "crates", "aegisq-cli", "Cargo.toml"), cmd)
        self.assertNotIn("--no-default-features", release.sbom_command("/w", "aarch64-unknown-linux-gnu"))

    def test_self_cbom_scans_the_shipped_code_only(self):
        cmd = release.self_cbom_command("/bin/aegisq", "/src", "/out/x.cdx.json", "/out/x.json")
        self.assertEqual(cmd[:3], ["/bin/aegisq", "scan", "/src"])
        self.assertIn("--reproducible", cmd)
        excluded = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--exclude"]
        for glob in ["examples/**", "tests/**", "**/tests/**", "fuzz/**", "docs/**", "tools/**", "scripts/**"]:
            self.assertIn(glob, excluded)
        self.assertNotIn("crates/**", excluded)


class VersionTest(Tmp):
    def test_workspace_version(self):
        path = self.write("Cargo.toml", '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "1.0.0-rc.1"\n')
        self.assertEqual(release.workspace_version(path), "1.0.0-rc.1")

    def test_the_repository_version_is_read(self):
        version = release.workspace_version(os.path.join(REPO, "Cargo.toml"))
        self.assertRegex(version, r"^\d+\.\d+\.\d+")

    def test_missing_version_is_an_error(self):
        path = self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        with self.assertRaises(release.ReleaseError):
            release.workspace_version(path)

    def test_tag_must_name_the_workspace_version(self):
        release.check_tag("v1.0.0-rc.1", "1.0.0-rc.1")
        release.check_tag("v0.9.0", "0.9.0")
        for tag, version in [
            ("v1.0.0", "1.0.0-rc.1"),
            ("1.0.0", "1.0.0"),
            ("v1.0.0 ", "1.0.0"),
            ("refs/tags/v1.0.0", "1.0.0"),
            ("v0.9.0-dev", "0.9.0-dev"),
        ]:
            with self.assertRaises(release.ReleaseError, msg=(tag, version)):
                release.check_tag(tag, version)

    def test_check_tag_command(self):
        cargo = self.write("Cargo.toml", '[workspace.package]\nversion = "0.9.0"\n')
        code, out = self.run_main("check-tag", "--tag", "v0.9.0", "--manifest", cargo)
        self.assertEqual(code, 0, out)
        code, out = self.run_main("check-tag", "--tag", "v0.9.1", "--manifest", cargo)
        self.assertEqual(code, 1, out)
        self.assertIn("v0.9.0", out)

    def test_epoch_from_the_environment_must_be_a_number(self):
        self.assertEqual(release.source_date_epoch({"SOURCE_DATE_EPOCH": "1765000000"}, self.tmp), EPOCH)
        for bad in ["", "-1", "1e9", "12a", " 5"]:
            with self.assertRaises(release.ReleaseError, msg=bad):
                release.source_date_epoch({"SOURCE_DATE_EPOCH": bad}, self.tmp)


class PackagingTest(Tmp):
    def stage(self):
        binary = self.write("bin/aegisq", b"\x7fELF fake binary", mode=0o700)
        for name in release.PACKAGED_DOCS:
            self.write(f"src/{name}", f"{name} text\n")
        return binary, os.path.join(self.tmp, "src")

    def test_tarball_layout_and_metadata(self):
        binary, src = self.stage()
        out = os.path.join(self.tmp, "a.tar.gz")
        release.package(binary, src, out, "aegisq-1.0.0-x86_64-unknown-linux-gnu", "tar.gz", "aegisq", EPOCH)
        with tarfile.open(out) as tar:
            members = tar.getmembers()
            names = [m.name for m in members]
            self.assertEqual(names, sorted(names))
            self.assertIn("aegisq-1.0.0-x86_64-unknown-linux-gnu/aegisq", names)
            for doc in release.PACKAGED_DOCS:
                self.assertIn(f"aegisq-1.0.0-x86_64-unknown-linux-gnu/{doc}", names)
            for m in members:
                self.assertEqual((m.uid, m.gid, m.uname, m.gname, m.mtime), (0, 0, "", "", EPOCH), m.name)
                self.assertFalse(m.issym() or m.islnk(), m.name)
                self.assertTrue(m.name.startswith("aegisq-1.0.0-x86_64-unknown-linux-gnu/") or m.isdir())
            mode = {m.name: m.mode for m in members}
            self.assertEqual(mode["aegisq-1.0.0-x86_64-unknown-linux-gnu/aegisq"], 0o755)
            self.assertEqual(mode["aegisq-1.0.0-x86_64-unknown-linux-gnu/README.md"], 0o644)
            self.assertEqual(tar.extractfile("aegisq-1.0.0-x86_64-unknown-linux-gnu/aegisq").read(), b"\x7fELF fake binary")
        with open(out, "rb") as fh:
            header = fh.read(10)
        # gzip header: no file name, mtime zero.
        self.assertEqual(header[3] & 0x08, 0)
        self.assertEqual(header[4:8], b"\0\0\0\0")

    def test_packaging_is_byte_for_byte_repeatable(self):
        binary, src = self.stage()
        a, b = os.path.join(self.tmp, "a.tar.gz"), os.path.join(self.tmp, "b.tar.gz")
        release.package(binary, src, a, "aegisq-x", "tar.gz", "aegisq", EPOCH)
        os.utime(binary, (EPOCH + 999, EPOCH + 999))
        release.package(binary, src, b, "aegisq-x", "tar.gz", "aegisq", EPOCH)
        self.assertEqual(sha256(a), sha256(b))
        za, zb = os.path.join(self.tmp, "a.zip"), os.path.join(self.tmp, "b.zip")
        release.package(binary, src, za, "aegisq-x", "zip", "aegisq.exe", EPOCH)
        release.package(binary, src, zb, "aegisq-x", "zip", "aegisq.exe", EPOCH)
        self.assertEqual(sha256(za), sha256(zb))

    def test_zip_layout(self):
        binary, src = self.stage()
        out = os.path.join(self.tmp, "a.zip")
        release.package(binary, src, out, "aegisq-1.0.0-x86_64-pc-windows-msvc", "zip", "aegisq.exe", EPOCH)
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertEqual(names, sorted(names))
            self.assertIn("aegisq-1.0.0-x86_64-pc-windows-msvc/aegisq.exe", names)
            self.assertEqual(zf.read("aegisq-1.0.0-x86_64-pc-windows-msvc/aegisq.exe"), b"\x7fELF fake binary")
            self.assertIsNone(zf.testzip())

    def test_tree_tarball(self):
        self.write("tree/b.json", "{}")
        self.write("tree/a/c.1", "page")
        out = os.path.join(self.tmp, "t.tar.gz")
        release.tar_tree(os.path.join(self.tmp, "tree"), out, "aegisq-1.0.0-man", EPOCH)
        with tarfile.open(out) as tar:
            names = [m.name for m in tar.getmembers() if m.isfile()]
        self.assertEqual(names, ["aegisq-1.0.0-man/a/c.1", "aegisq-1.0.0-man/b.json"])

    def test_tree_tarball_refuses_symlinks(self):
        self.write("tree/a", "x")
        try:
            os.symlink("/etc/passwd", os.path.join(self.tmp, "tree", "link"))
        except (OSError, NotImplementedError):
            self.skipTest("no symlinks on this platform")
        with self.assertRaises(release.ReleaseError):
            release.tar_tree(os.path.join(self.tmp, "tree"), os.path.join(self.tmp, "t.tar.gz"), "x", EPOCH)


class SumsTest(Tmp):
    def dist(self):
        d = os.path.join(self.tmp, "dist")
        os.makedirs(d)
        for name, data in [("b.tar.gz", b"bbb"), ("a.zip", b"aaa"), ("x.cdx.json", b"{}")]:
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(data)
        return d

    def test_sums_are_sorted_and_sha256sum_compatible(self):
        d = self.dist()
        release.write_sums(d)
        with open(os.path.join(d, "SHA256SUMS"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertEqual([l.split("  ")[1] for l in lines], ["a.zip", "b.tar.gz", "x.cdx.json"])
        self.assertEqual(lines[0], hashlib.sha256(b"aaa").hexdigest() + "  a.zip")
        release.check_sums(d)

    def test_tampered_missing_and_unlisted_files_fail(self):
        d = self.dist()
        release.write_sums(d)
        with open(os.path.join(d, "a.zip"), "wb") as fh:
            fh.write(b"tampered")
        with self.assertRaisesRegex(release.ReleaseError, "a.zip"):
            release.check_sums(d)
        release.write_sums(d)
        os.remove(os.path.join(d, "b.tar.gz"))
        with self.assertRaisesRegex(release.ReleaseError, "b.tar.gz"):
            release.check_sums(d)
        release.write_sums(d)
        with open(os.path.join(d, "extra.bin"), "wb") as fh:
            fh.write(b"not listed")
        with self.assertRaisesRegex(release.ReleaseError, "extra.bin"):
            release.check_sums(d)

    def test_malformed_sums_fail_cleanly(self):
        d = self.dist()
        for text in ["nonsense\n", "abc  a.zip\n", ("0" * 64) + "  ../a.zip\n", ("0" * 64) + " a.zip\n", "\x00\xff"]:
            with open(os.path.join(d, "SHA256SUMS"), "w", encoding="utf-8", errors="surrogateescape") as fh:
                fh.write(text)
            with self.assertRaises(release.ReleaseError, msg=text):
                release.check_sums(d)

    def test_duplicate_listing_fails(self):
        d = self.dist()
        release.write_sums(d)
        with open(os.path.join(d, "SHA256SUMS"), "a", encoding="utf-8") as fh:
            fh.write(hashlib.sha256(b"aaa").hexdigest() + "  a.zip\n")
        with self.assertRaisesRegex(release.ReleaseError, "twice"):
            release.check_sums(d)

    def test_subdirectories_are_refused(self):
        d = self.dist()
        os.makedirs(os.path.join(d, "nested"))
        with self.assertRaises(release.ReleaseError):
            release.write_sums(d)

    def test_sums_commands(self):
        d = self.dist()
        code, out = self.run_main("sums", d)
        self.assertEqual(code, 0, out)
        code, out = self.run_main("check-sums", d)
        self.assertEqual(code, 0, out)
        with open(os.path.join(d, "x.cdx.json"), "wb") as fh:
            fh.write(b"[]")
        code, out = self.run_main("check-sums", d)
        self.assertEqual(code, 1, out)


class DistTest(Tmp):
    def test_expected_artefacts(self):
        names = release.expected_artefacts("1.0.0")
        self.assertEqual(len(names), 14)
        for target in release.TARGETS:
            self.assertIn(release.archive_name("1.0.0", target), names)
            self.assertIn(release.sbom_name("1.0.0", target), names)
        for name in ["aegisq-1.0.0.cbom.cdx.json", "aegisq-1.0.0-schemas.tar.gz", "aegisq-1.0.0-completions.tar.gz", "aegisq-1.0.0-man.tar.gz"]:
            self.assertIn(name, names)

    def fill(self, version="1.0.0", skip=(), extra=()):
        d = os.path.join(self.tmp, "dist")
        os.makedirs(d, exist_ok=True)
        for name in list(release.expected_artefacts(version)) + list(extra):
            if name not in skip:
                self.write(os.path.join("dist", name), name)
        return d

    def test_complete_set_passes(self):
        d = self.fill()
        release.check_dist(d, "1.0.0")
        release.write_sums(d)
        release.check_dist(d, "1.0.0")
        code, out = self.run_main("check-dist", "--version", "1.0.0", d)
        self.assertEqual(code, 0, out)

    def test_missing_or_extra_artefact_fails(self):
        d = self.fill(skip=[release.archive_name("1.0.0", "aarch64-apple-darwin")])
        with self.assertRaisesRegex(release.ReleaseError, "aarch64-apple-darwin"):
            release.check_dist(d, "1.0.0")
        d = self.fill(extra=["stray.txt"])
        with self.assertRaisesRegex(release.ReleaseError, "stray.txt"):
            release.check_dist(d, "1.0.0")
        code, out = self.run_main("check-dist", "--version", "1.0.0", d)
        self.assertEqual(code, 1, out)

    def test_version_command(self):
        cargo = self.write("Cargo.toml", '[workspace.package]\nversion = "1.2.3-rc.4"\n')
        code, out = self.run_main("version", "--manifest", cargo)
        self.assertEqual((code, out), (0, "1.2.3-rc.4\n"))


class CompareTest(Tmp):
    def test_identical_and_different_builds(self):
        a = self.write("a/aegisq.tar.gz", b"same")
        b = self.write("b/aegisq.tar.gz", b"same")
        code, out = self.run_main("compare", a, b)
        self.assertEqual(code, 0, out)
        self.assertIn("reproducible", out)
        c = self.write("c/aegisq.tar.gz", b"different")
        code, out = self.run_main("compare", a, c)
        self.assertEqual(code, 1, out)
        self.assertIn("NOT reproducible", out)
        self.assertIn(hashlib.sha256(b"different").hexdigest(), out)

    def test_missing_input_is_a_usage_error(self):
        code, out = self.run_main("compare", os.path.join(self.tmp, "nope"), os.path.join(self.tmp, "nope2"))
        self.assertEqual(code, 2, out)


class SbomTest(Tmp):
    def test_build_paths_are_removed_from_the_sbom(self):
        root = "/home/runner/work/aegisq/aegisq-src"
        text = json.dumps(
            {"metadata": {"component": {"bom-ref": f"path+file://{root}/crates/aegisq-cli#1.0.0"}}, "x": f"{root}\\crates"}
        )
        cleaned = release.strip_build_paths(text, [root])
        self.assertNotIn(root, cleaned)
        self.assertIn("path+file:///aegisq/crates/aegisq-cli#1.0.0", cleaned)

    def test_cargo_home_gets_its_own_replacement(self):
        text = json.dumps({"src": "/root/.cargo/registry/src/x", "crate": "/w/src/crates/a"})
        cleaned = json.loads(release.strip_build_paths(text, ["/w/src", ("/root/.cargo", "/cargo")]))
        self.assertEqual(cleaned, {"src": "/cargo/registry/src/x", "crate": "/aegisq/crates/a"})

    def test_windows_style_root_is_removed_too(self):
        root = "D:\\a\\q\\aegisq-src"
        text = json.dumps({"ref": "path+file:///D:/a/q/aegisq-src/crates/aegisq-cli#1.0.0", "p": root + "\\crates"})
        cleaned = release.strip_build_paths(text, [root])
        self.assertNotIn("aegisq-src", cleaned)

    def test_lockfile_change_is_refused(self):
        lock = self.write("Cargo.lock", "version = 4\n")
        before = release.file_sha256(lock)
        release.check_unchanged(lock, before)
        self.write("Cargo.lock", "version = 4\n# changed\n")
        with self.assertRaisesRegex(release.ReleaseError, "Cargo.lock"):
            release.check_unchanged(lock, before)


class NotesTest(Tmp):
    CHANGELOG = (
        "# Changelog\n\n## [Unreleased]\n\nnext\n\n## [1.0.0-rc.1] - 2027-01-02\n\nThe candidate.\n\n### Added\n\n- a\n\n"
        "## [0.9.0] - 2026-12-20\n\nold\n"
    )

    def test_the_version_section_is_extracted(self):
        path = self.write("CHANGELOG.md", self.CHANGELOG)
        notes = release.release_notes(path, "1.0.0-rc.1")
        self.assertIn("The candidate.", notes)
        self.assertIn("- a", notes)
        self.assertNotIn("old", notes)
        self.assertNotIn("next", notes)
        self.assertIn("docs/RELEASING.md", notes)

    def test_a_version_without_a_section_is_an_error(self):
        path = self.write("CHANGELOG.md", self.CHANGELOG)
        with self.assertRaises(release.ReleaseError):
            release.release_notes(path, "1.0.0")
        with self.assertRaises(release.ReleaseError):
            release.release_notes(path, "1.0.0-rc")


class WordingTest(unittest.TestCase):
    def test_no_claims_in_the_release_text(self):
        notes_tail = release.NOTES_FOOTER.lower()
        for word in ["quantum-safe", "compliant", "fips validated", "certified", "audited"]:
            self.assertNotIn(word, notes_tail)
        with open(SCRIPT, encoding="utf-8") as fh:
            script = fh.read().lower()
        self.assertNotIn("quantum-safe", script)


class OfflineTest(unittest.TestCase):
    def test_release_script_never_fetches(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            script = fh.read()
        for banned in ["urllib", "urlopen", "requests", "http.client", "socket"]:
            self.assertNotIn(banned, script)


if __name__ == "__main__":
    unittest.main()
