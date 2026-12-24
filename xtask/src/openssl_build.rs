//! `cargo xtask openssl-build`: build the pinned OpenSSL 3.5 LTS release for
//! the interoperability and known-answer tests (formerly
//! scripts/build_openssl.sh). It is a test peer only: AegisQ never links to
//! it.
//!
//! The version and the tarball's SHA-256 are pinned in tools/interop/PINS.toml.
//! The tarball is downloaded from the OpenSSL GitHub release and its SHA-256
//! is checked before anything is extracted; a mismatch stops the build. The
//! build is configured with no-docs and no-tests, an rpath to its own lib/,
//! and OPENSSLDIR under the prefix. Every run of the result uses an explicit
//! PATH, LD_LIBRARY_PATH, OPENSSL_CONF and OPENSSL_MODULES, and the command
//! checks that `openssl version` reports the pinned 3.5.x, so a system
//! OpenSSL cannot be picked up in its place. It only replaces a prefix that
//! is empty or holds an earlier build of its own.

use crate::common::{repo, TempDir};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const USAGE: &str = "usage: cargo xtask openssl-build

Build (or reuse) the pinned OpenSSL 3.5 for the interoperability tests and
print its install prefix:

    export AEGISQ_OPENSSL35=\"$(cargo xtask openssl-build)/bin/openssl\"

Environment:
  AEGISQ_OPENSSL35_PREFIX   install prefix (default ~/.cache/aegisq/openssl-3.5)
  AEGISQ_OPENSSL35_PINS     pins file (default tools/interop/PINS.toml)
  AEGISQ_OPENSSL35_TARBALL  use this local tarball instead of downloading
                            (still checked against the pinned SHA-256)

Output: the prefix on stdout (one line); progress and errors on stderr.
Exit status: 0 when the pinned build is installed and checked.";

/// The tarball is about 50 MB; anything far larger is not it.
const TARBALL_LIMIT: u64 = 256 << 20;
const STAMP_FILE: &str = ".aegisq-openssl35";

pub struct Opts {
    pub pins: PathBuf,
    pub prefix: PathBuf,
    pub tarball: Option<PathBuf>,
    /// Where the temporary work directory (download, extraction, build) goes.
    pub work_in: PathBuf,
}

pub fn main(args: Vec<String>) -> u8 {
    match args.first().map(String::as_str) {
        None => {}
        Some("-h" | "--help") => {
            println!("{USAGE}");
            return 0;
        }
        Some(a) => {
            eprintln!("openssl-build: unknown argument: {a}\n{USAGE}");
            return 2;
        }
    }
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = env("HOME").or_else(|| env("USERPROFILE")).unwrap_or_default();
    let mut prefix = env("AEGISQ_OPENSSL35_PREFIX").unwrap_or_else(|| home.join(".cache/aegisq/openssl-3.5"));
    if prefix.is_relative() {
        prefix = std::env::current_dir().unwrap_or_default().join(prefix);
    }
    let opts = Opts {
        pins: env("AEGISQ_OPENSSL35_PINS").unwrap_or_else(|| repo().join("tools/interop/PINS.toml")),
        prefix,
        tarball: env("AEGISQ_OPENSSL35_TARBALL"),
        work_in: std::env::temp_dir(),
    };
    match build(&opts, &mut std::io::stderr()) {
        Ok(prefix) => {
            println!("{}", prefix.display());
            0
        }
        Err(e) => {
            eprintln!("openssl-build: error: {e}");
            1
        }
    }
}

/// The pinned (version, sha256), checked: a 3.5.x release and 64 lowercase
/// hex digits.
pub fn read_pins(path: &Path) -> Result<(String, String), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("pins file not found: {} ({e})", path.display()))?;
    let doc: toml::Table = text.parse().map_err(|e| format!("{}: {e}", path.display()))?;
    let table = doc.get("openssl").and_then(|t| t.as_table()).ok_or_else(|| format!("{}: no [openssl] table", path.display()))?;
    let field = |k: &str| table.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let (version, sha256) = (field("version"), field("sha256"));
    let patch = version.strip_prefix("3.5.").unwrap_or("");
    if patch.is_empty() || !patch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("pinned version '{version}' is not an OpenSSL 3.5.x release"));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("pinned sha256 must be 64 lowercase hex digits, got '{sha256}'"));
    }
    Ok((version, sha256))
}

/// Runs the installed openssl with nothing inherited from the caller.
fn run_openssl(prefix: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new(prefix.join("bin/openssl"))
        .args(args)
        .env_clear()
        .env("PATH", prefix.join("bin"))
        .env("LD_LIBRARY_PATH", prefix.join("lib"))
        .env("OPENSSL_CONF", prefix.join("ssl/openssl.cnf"))
        .env("OPENSSL_MODULES", prefix.join("lib/ossl-modules"))
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string())
}

/// The installed build reports exactly the pinned version, for the binary
/// and for the library it loaded ("(Library: ...)"), and its OPENSSLDIR is
/// the prefix's own.
fn check_install(prefix: &Path, version: &str, log: &mut dyn Write) -> bool {
    let (Some(reported), Some(dir)) = (run_openssl(prefix, &["version"]), run_openssl(prefix, &["version", "-d"])) else {
        return false;
    };
    let ok = reported.starts_with(&format!("OpenSSL {version} "))
        && dir == format!("OPENSSLDIR: \"{}\"", prefix.join("ssl").display())
        && (!reported.contains("Library:") || reported.contains(&format!("(Library: OpenSSL {version} ")));
    if !ok {
        let _ = writeln!(log, "openssl-build: installed build reports '{reported}', {dir}");
    }
    ok
}

fn is_nonempty_dir(p: &Path) -> bool {
    fs::read_dir(p).map(|mut d| d.next().is_some()).unwrap_or(true)
}

/// Runs a build step with its output on standard error (standard output
/// carries only the prefix).
fn step(cmd: &mut Command) -> Result<(), String> {
    let shown = format!("{cmd:?}");
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| format!("{shown}: {e}"))?;
    let mut err = std::io::stderr();
    let _ = err.write_all(&out.stdout);
    let _ = err.write_all(&out.stderr);
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{shown}: {}", out.status))
    }
}

/// Whether `prefix` holds the OpenSSL pinned in `pins`, as [`build`] left
/// it: its stamp names the version and the tarball's SHA-256, and the
/// installed program reports that version.
pub fn check_pinned(prefix: &Path, pins: &Path) -> Result<(), String> {
    let (version, sha256) = read_pins(pins)?;
    let stamp = fs::read_to_string(prefix.join(STAMP_FILE)).unwrap_or_default();
    if stamp.trim_end_matches('\n') != format!("openssl {version} {sha256}") {
        return Err(format!("{} is not the pinned OpenSSL {version} built by cargo xtask openssl-build", prefix.display()));
    }
    match run_openssl(prefix, &["version"]) {
        Some(v) if v.starts_with(&format!("OpenSSL {version} ")) => Ok(()),
        v => Err(format!("{}/bin/openssl reports '{}', not OpenSSL {version}", prefix.display(), v.unwrap_or_default())),
    }
}

/// Builds (or reuses) the pinned OpenSSL into `opts.prefix` and returns it.
pub fn build(opts: &Opts, log: &mut dyn Write) -> Result<PathBuf, String> {
    let say = |log: &mut dyn Write, m: &str| {
        let _ = writeln!(log, "openssl-build: {m}");
    };
    let (version, sha256) = read_pins(&opts.pins)?;
    let url = format!("https://github.com/openssl/openssl/releases/download/openssl-{version}/openssl-{version}.tar.gz");
    let stamp = format!("openssl {version} {sha256}");
    let prefix = &opts.prefix;
    let stamp_file = prefix.join(STAMP_FILE);

    // Reuse an earlier build of the same pin.
    if fs::read_to_string(&stamp_file).is_ok_and(|s| s.trim_end_matches('\n') == stamp) && check_install(prefix, &version, log) {
        say(log, &format!("reusing OpenSSL {version} in {}", prefix.display()));
        return Ok(prefix.clone());
    }
    // Never delete a directory this command did not create.
    if prefix.exists() && !stamp_file.is_file() && is_nonempty_dir(prefix) {
        return Err(format!(
            "{} exists and is not an AegisQ OpenSSL build; set AEGISQ_OPENSSL35_PREFIX to an empty or new directory",
            prefix.display()
        ));
    }

    let work = TempDir::try_new_in(&opts.work_in, "openssl-build").map_err(|e| format!("work directory: {e}"))?;
    let tarball = match &opts.tarball {
        Some(t) => fs::read(t).map_err(|e| format!("tarball not found: {} ({e})", t.display()))?,
        None => {
            say(log, &format!("downloading {url}"));
            crate::fetch::https_get(&url, TARBALL_LIMIT)?
        }
    };
    let name =
        opts.tarball.as_ref().and_then(|t| t.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or("openssl.tar.gz".into());
    let actual: String = Sha256::digest(&tarball).iter().map(|b| format!("{b:02x}")).collect();
    if actual != sha256 {
        return Err(format!("SHA-256 mismatch for {name}: pinned {sha256}, got {actual}; refusing to extract"));
    }
    say(log, &format!("SHA-256 ok ({sha256})"));

    say(log, "extracting");
    let src_root = work.0.join("src");
    fs::create_dir(&src_root).map_err(|e| format!("{}: {e}", src_root.display()))?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tarball[..]));
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.unpack(&src_root).map_err(|e| format!("extracting {name}: {e}"))?;
    let src = src_root.join(format!("openssl-{version}"));
    if !src.join("Configure").is_file() {
        return Err(format!("no Configure in openssl-{version}/ of the tarball"));
    }

    if prefix.exists() {
        fs::remove_dir_all(prefix).map_err(|e| format!("{}: {e}", prefix.display()))?;
    }
    fs::create_dir_all(prefix).map_err(|e| format!("{}: {e}", prefix.display()))?;
    // Marks the prefix as this command's from the start, so a failed build
    // can be replaced by the next run.
    fs::write(&stamp_file, format!("incomplete {stamp}\n")).map_err(|e| format!("{}: {e}", stamp_file.display()))?;
    say(log, &format!("building OpenSSL {version} into {}", prefix.display()));
    let p = prefix.display();
    step(Command::new("perl").arg("Configure").current_dir(&src).args([
        format!("--prefix={p}"),
        format!("--openssldir={p}/ssl"),
        "--libdir=lib".into(),
        "no-docs".into(),
        "no-tests".into(),
        format!("-Wl,-rpath,{p}/lib"),
    ]))?;
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    step(Command::new("make").arg(format!("-j{jobs}")).current_dir(&src))?;
    step(Command::new("make").args(["install_sw", "install_ssldirs"]).current_dir(&src))?;
    if !check_install(prefix, &version, log) {
        return Err(format!("the build in {} does not report OpenSSL {version}", prefix.display()));
    }
    fs::write(&stamp_file, format!("{stamp}\n")).map_err(|e| format!("{}: {e}", stamp_file.display()))?;
    say(log, &format!("installed {}", run_openssl(prefix, &["version"]).unwrap_or_default()));
    Ok(prefix.clone())
}

#[cfg(test)]
mod tests {
    // Formerly tools/interop/openssl/test_build_openssl.py: the build must
    // verify the pinned SHA-256 before it extracts anything, refuse pins that
    // are not an OpenSSL 3.5.x release, and never delete or build into a
    // directory that is not its own. Each case uses a local tarball and a
    // temporary pins file, prefix and work directory, so nothing is
    // downloaded or compiled and nothing outside the temporary directory
    // changes.
    use super::*;

    struct Case {
        dir: TempDir,
        tarball: PathBuf,
        sha: String,
    }

    impl Case {
        fn new() -> Case {
            let dir = TempDir::new("openssl-build-test");
            let tarball = dir.0.join("openssl.tar.gz");
            // A small .tar.gz whose only file is openssl-3.5.10/MARKER.
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
            let data = b"not openssl\n";
            let mut h = tar::Header::new_ustar();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "openssl-3.5.10/MARKER", &data[..]).unwrap();
            let gz = b.into_inner().unwrap().finish().unwrap();
            fs::write(&tarball, &gz).unwrap();
            let sha = Sha256::digest(&gz).iter().map(|b| format!("{b:02x}")).collect();
            fs::create_dir(dir.0.join("work")).unwrap();
            Case { dir, tarball, sha }
        }

        fn prefix(&self) -> PathBuf {
            self.dir.0.join("prefix")
        }

        /// The build's result and what it logged.
        fn run(&self, version: &str, sha256: Option<&str>) -> (Result<PathBuf, String>, String) {
            let pins = self.dir.0.join("PINS.toml");
            fs::write(&pins, format!("[openssl]\nversion = \"{version}\"\nsha256 = \"{}\"\n", sha256.unwrap_or(&self.sha))).unwrap();
            let opts = Opts { pins, prefix: self.prefix(), tarball: Some(self.tarball.clone()), work_in: self.dir.0.join("work") };
            let mut log = Vec::new();
            let r = build(&opts, &mut log);
            (r, String::from_utf8(log).unwrap())
        }

        /// Every MARKER file extracted under the work directory.
        fn extracted(&self) -> Vec<PathBuf> {
            let mut found = Vec::new();
            let mut stack = vec![self.dir.0.join("work")];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.file_name().is_some_and(|n| n == "MARKER") {
                        found.push(p);
                    }
                }
            }
            found
        }
    }

    #[test]
    fn a_tampered_hash_fails_before_extraction() {
        let c = Case::new();
        // One hex digit changed: the pin no longer matches the tarball.
        let tampered = format!("{}{}", if c.sha.starts_with('0') { "1" } else { "0" }, &c.sha[1..]);
        let (r, log) = c.run("3.5.10", Some(&tampered));
        assert!(r.as_ref().unwrap_err().contains("SHA-256 mismatch"), "{r:?}");
        assert!(!log.contains("extracting"), "{log}");
        assert!(c.extracted().is_empty());
        assert!(!c.prefix().exists(), "nothing may be installed");
    }

    #[test]
    fn a_matching_hash_is_extracted() {
        // Positive control for the case above: with the right pin the build
        // gets past verification and extraction, then stops because the fake
        // tarball has no Configure script.
        let c = Case::new();
        let (r, log) = c.run("3.5.10", None);
        assert!(log.contains("SHA-256 ok") && log.contains("extracting"), "{log}");
        assert!(r.as_ref().unwrap_err().contains("no Configure"), "{r:?}");
        assert!(!c.prefix().exists(), "nothing is installed before Configure is found");
        // The work directory is removed afterwards.
        assert!(c.extracted().is_empty());
        assert_eq!(fs::read_dir(c.dir.0.join("work")).unwrap().count(), 0);
    }

    #[test]
    fn a_version_outside_3_5_is_refused() {
        let c = Case::new();
        for version in ["3.0.13", "3.6.0", "3.5", "3.5.1;rm", "3.5.x", "3.5.", " 3.5.1"] {
            let (r, _) = c.run(version, None);
            assert!(r.as_ref().unwrap_err().contains("not an OpenSSL 3.5.x release"), "{version}: {r:?}");
            assert!(c.extracted().is_empty());
        }
    }

    #[test]
    fn a_malformed_hash_is_refused() {
        let c = Case::new();
        let long = format!("{}0", c.sha.to_uppercase());
        for sha in ["abc", &"g".repeat(64), &c.sha.to_uppercase(), &long] {
            let (r, _) = c.run("3.5.10", Some(sha));
            assert!(r.as_ref().unwrap_err().contains("64 lowercase hex"), "{sha}: {r:?}");
            assert!(c.extracted().is_empty());
        }
    }

    #[test]
    fn a_prefix_it_does_not_own_is_left_alone() {
        let c = Case::new();
        fs::create_dir(c.prefix()).unwrap();
        let keep = c.prefix().join("someone-elses-file");
        fs::write(&keep, "keep me\n").unwrap();
        let (r, _) = c.run("3.5.10", None);
        assert!(r.as_ref().unwrap_err().contains("not an AegisQ OpenSSL build"), "{r:?}");
        assert!(keep.exists(), "a prefix it does not own must not be deleted");
        assert!(c.extracted().is_empty());
    }

    #[test]
    fn an_unfinished_build_of_its_own_is_not_reused() {
        // A stamp that says incomplete is this command's own prefix: the
        // build may replace it, and does not reuse it.
        let c = Case::new();
        fs::create_dir(c.prefix()).unwrap();
        fs::write(c.prefix().join(STAMP_FILE), format!("incomplete openssl 3.5.10 {}\n", c.sha)).unwrap();
        let (r, log) = c.run("3.5.10", None);
        assert!(!log.contains("reusing"), "{log}");
        assert!(r.as_ref().unwrap_err().contains("no Configure"), "{r:?}");
    }

    #[test]
    fn the_checked_in_pin_is_well_formed() {
        let path = repo().join("tools/interop/PINS.toml");
        read_pins(&path).unwrap();
        let doc: toml::Table = fs::read_to_string(&path).unwrap().parse().unwrap();
        let keys: Vec<&String> = doc["openssl"].as_table().unwrap().keys().collect();
        assert_eq!(keys, ["sha256", "version"]);
    }

    #[test]
    fn usage_errors_exit_2() {
        assert_eq!(main(vec!["--prefix".into()]), 2);
    }
}
