//! The output contract: `--reproducible` / SOURCE_DATE_EPOCH, `schema_version`,
//! lenient reading of older reports, output-file permissions, and golden files.
//!
//! Golden files live in `tests/golden/`. After an intended output change,
//! regenerate them with `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test reproducible`
//! and review the diff like any other code change.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// 2026-01-01T00:00:00Z: a fixed, meaningful clock for golden files, so
/// certificate lifetimes are measured from a realistic date.
const GOLDEN_EPOCH: &str = "1767225600";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

/// Run aegisq from the repository root, so paths in reports are relative.
/// SOURCE_DATE_EPOCH is removed unless the test sets it.
fn aegisq(args: &[&str], epoch: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH");
    if let Some(e) = epoch {
        c.env("SOURCE_DATE_EPOCH", e);
    }
    c.output().expect("run aegisq")
}

fn ok(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn scan(example: &str, format: &str, extra: &[&str], epoch: Option<&str>) -> String {
    let path = format!("examples/{example}");
    let mut args = vec!["scan", path.as_str(), "--format", format];
    args.extend_from_slice(extra);
    ok(&aegisq(&args, epoch))
}

#[test]
fn two_reproducible_runs_are_byte_identical() {
    for format in ["json", "sarif", "cbom"] {
        let a = scan("simulated-bank", format, &["--reproducible"], None);
        let b = scan("simulated-bank", format, &["--reproducible"], None);
        assert!(!a.is_empty());
        assert_eq!(a, b, "--format {format} differs between two --reproducible runs");
    }
}

#[test]
fn reproducible_fixes_the_clock_and_derives_the_serial_from_content() {
    let out = aegisq(&["scan", "examples/simulated-bank", "--reproducible", "--format", "cbom"], None);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let cbom: Value = serde_json::from_str(&ok(&out)).unwrap();
    // Without SOURCE_DATE_EPOCH the clock is the Unix epoch, and the user is told so.
    assert_eq!(cbom["metadata"]["timestamp"], "1970-01-01T00:00:00Z");
    assert!(stderr.contains("SOURCE_DATE_EPOCH"), "{stderr}");
    // A name-based UUIDv8 (RFC 9562), not a random v4.
    let serial = cbom["serialNumber"].as_str().unwrap();
    let uuid = serial.strip_prefix("urn:uuid:").expect("urn:uuid: prefix");
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "8", "{serial} is not a version 8 UUID");
    assert!(matches!(&uuid[19..20], "8" | "9" | "a" | "b"), "{serial} has the wrong variant");

    // Different content, different serial.
    let other: Value = serde_json::from_str(&scan("syntax-cases", "cbom", &["--reproducible"], None)).unwrap();
    assert_ne!(other["serialNumber"], cbom["serialNumber"]);

    // Without --reproducible the serial stays random (CycloneDX: unique per BOM).
    let a: Value = serde_json::from_str(&scan("syntax-cases", "cbom", &[], None)).unwrap();
    let b: Value = serde_json::from_str(&scan("syntax-cases", "cbom", &[], None)).unwrap();
    assert_ne!(a["serialNumber"], b["serialNumber"]);
    assert_eq!(&a["serialNumber"].as_str().unwrap()[9 + 14..9 + 15], "4");
}

#[test]
fn source_date_epoch_sets_the_clock_and_implies_reproducible() {
    let r: Value = serde_json::from_str(&scan("simulated-bank", "json", &[], Some(GOLDEN_EPOCH))).unwrap();
    assert_eq!(r["generated"], "2026-01-01T00:00:00Z");
    let a = scan("simulated-bank", "cbom", &[], Some(GOLDEN_EPOCH));
    let b = scan("simulated-bank", "cbom", &["--reproducible"], Some(GOLDEN_EPOCH));
    assert_eq!(a, b);
    let cbom: Value = serde_json::from_str(&a).unwrap();
    assert_eq!(cbom["metadata"]["timestamp"], "2026-01-01T00:00:00Z");

    // An empty value counts as unset.
    let r: Value = serde_json::from_str(&scan("syntax-cases", "json", &[], Some(""))).unwrap();
    assert_ne!(r["generated"], "1970-01-01T00:00:00Z");
}

#[test]
fn malformed_source_date_epoch_is_a_usage_error() {
    for bad in ["yesterday", "-1", "1.5", "99999999999999999999", " 12"] {
        let out = aegisq(&["scan", "examples/syntax-cases", "--format", "json"], Some(bad));
        assert_eq!(out.status.code(), Some(2), "SOURCE_DATE_EPOCH={bad:?}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("SOURCE_DATE_EPOCH"), "SOURCE_DATE_EPOCH={bad:?}");
    }
}

#[test]
fn reports_carry_schema_version_and_tool_version() {
    let r: Value = serde_json::from_str(&scan("syntax-cases", "json", &["--reproducible"], None)).unwrap();
    assert_eq!(r["schema_version"], "1");
    assert_eq!(r["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn diff_reads_a_pre_0_4_report_and_emits_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = golden_dir().join("pre-0.4/syntax-cases.json");
    let raw: Value = serde_json::from_str(&std::fs::read_to_string(&legacy).unwrap()).unwrap();
    assert!(raw.get("schema_version").is_none(), "the fixture must predate schema_version");

    let now = dir.path().join("now.json");
    ok(&aegisq(&["scan", "examples/syntax-cases", "--reproducible", "--json", now.to_str().unwrap()], None));
    let out = ok(&aegisq(&["diff", legacy.to_str().unwrap(), now.to_str().unwrap(), "--format", "json"], None));
    let d: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(d["schema_version"], "1");
    assert_eq!(d["before"]["subject"], "syntax-cases");
    assert!(d["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("different AegisQ versions")));

    // --reproducible is accepted by diff, whose output is already deterministic.
    let again = aegisq(&["diff", legacy.to_str().unwrap(), now.to_str().unwrap(), "--format", "json", "--reproducible"], None);
    assert_eq!(ok(&again), out);
}

#[test]
fn diff_refuses_an_unknown_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let mut r: Value = serde_json::from_str(&scan("syntax-cases", "json", &["--reproducible"], None)).unwrap();
    r["schema_version"] = Value::String("2".into());
    let future = dir.path().join("future.json");
    std::fs::write(&future, r.to_string()).unwrap();
    let out = aegisq(&["diff", future.to_str().unwrap(), future.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("schema_version"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(unix)]
#[test]
fn output_files_are_created_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let main = p("main.json");
    let (cbom, sarif, md, json) = (p("r.cbom.json"), p("r.sarif"), p("r.md"), p("r.json"));
    ok(&aegisq(
        &[
            "scan",
            "examples/syntax-cases",
            "-f",
            "json",
            "-o",
            main.to_str().unwrap(),
            "--cbom",
            cbom.to_str().unwrap(),
            "--sarif",
            sarif.to_str().unwrap(),
            "--markdown",
            md.to_str().unwrap(),
            "--json",
            json.to_str().unwrap(),
        ],
        None,
    ));
    let diff_out = p("diff.md");
    ok(&aegisq(&["diff", json.to_str().unwrap(), main.to_str().unwrap(), "-f", "markdown", "-o", diff_out.to_str().unwrap()], None));
    for f in [&main, &cbom, &sarif, &md, &json, &diff_out] {
        let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} has mode {mode:o}", f.display());
    }
}

#[cfg(unix)]
#[test]
fn output_never_follows_a_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "keep me").unwrap();
    let link = dir.path().join("report.json");
    std::os::unix::fs::symlink(&victim, &link).unwrap();

    for args in [
        vec!["scan", "examples/syntax-cases", "-f", "json", "-o", link.to_str().unwrap()],
        vec!["scan", "examples/syntax-cases", "--cbom", link.to_str().unwrap()],
    ] {
        let out = aegisq(&args, None);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("symbolic link"), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
    }
    // A dangling link is refused too, and nothing is created at its target.
    let target = dir.path().join("created-through-link.json");
    let dangling = dir.path().join("dangling.json");
    std::os::unix::fs::symlink(&target, &dangling).unwrap();
    let out = aegisq(&["scan", "examples/syntax-cases", "--json", dangling.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(!target.exists());
}

// The golden files record the default build (with syntax analysis); the
// pure-Rust build reports line-rule results and different stats.
#[cfg(feature = "ast")]
mod golden {
    use super::*;

    /// Replace what legitimately changes between releases (the tool version, and
    /// the CBOM serial, which is derived from content that includes it), so the
    /// golden files only change when the output itself does. The replacement is
    /// textual, so everything else, field order and whitespace included, is
    /// compared byte for byte.
    fn normalise(format: &str, text: &str) -> String {
        let v: Value = serde_json::from_str(text).unwrap();
        let version = env!("CARGO_PKG_VERSION");
        // The one place each format records the tool version.
        let at = match format {
            "json" => &v["version"],
            "sarif" => &v["runs"][0]["tool"]["driver"]["version"],
            "cbom" => &v["metadata"]["tools"]["components"][0]["version"],
            _ => unreachable!(),
        };
        assert_eq!(at, version);
        let needle = format!("\"version\": \"{version}\"");
        assert_eq!(text.matches(&needle).count(), 1, "{format}: the tool version must appear exactly once");
        let mut out = without_place(&text.replace(&needle, "\"version\": \"<AEGISQ_VERSION>\""));
        if format == "cbom" {
            let serial = v["serialNumber"].as_str().unwrap();
            assert!(serial.starts_with("urn:uuid:") && serial.len() == 45, "{serial}");
            assert_eq!(out.matches(serial).count(), 1);
            out = out.replace(serial, "urn:uuid:<CONTENT_DERIVED>");
        }
        out
    }

    /// Without the place of the example in its repository, which a source
    /// archive without `.git` does not have. tests/diff_scope.rs tests it.
    fn without_place(text: &str) -> String {
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut out = String::new();
        let mut i = 0;
        while i < lines.len() {
            if lines.get(i + 1).is_some_and(|l| l.contains("\"aegisq:coverage.targetPath\"")) {
                i += 4; // `{`, the name, the value, `},`
            } else {
                if !lines[i].contains("\"target_path\": ") {
                    out.push_str(lines[i]);
                } else if !lines[i].trim_end().ends_with(',') {
                    // The last member: the one before it has no comma then.
                    assert_eq!(out.split_off(out.len() - 2), ",\n");
                    out.push('\n');
                }
                i += 1;
            }
        }
        out
    }

    /// What the normalisation leaves out must not break the text around it.
    #[test]
    fn golden_reports_are_json() {
        let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
        let mut seen = 0;
        for dir in ["", "ai", "experimental-helpers"] {
            for file in std::fs::read_dir(golden.join(dir)).unwrap() {
                let path = file.unwrap().path();
                if path.extension().is_some_and(|e| e == "json" || e == "sarif") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    serde_json::from_str::<Value>(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                    seen += 1;
                }
            }
        }
        assert!(seen >= 10, "{seen}");
    }

    /// The examples whose reports differ with helper following
    /// (`experimental-helpers`, docs/DISCOVERY_ACCURACY_REPORT.md section 7
    /// step 5b): a build with the feature is checked against their own
    /// pinned goldens, so both behaviours stay pinned.
    const HELPER_EXAMPLES: &[&str] = &["syntax-cases"];

    fn experimental_golden_dir(example: &str) -> PathBuf {
        if cfg!(feature = "experimental-helpers") && HELPER_EXAMPLES.contains(&example) {
            golden_dir().join("experimental-helpers")
        } else {
            golden_dir()
        }
    }

    fn check_golden(example: &str) {
        let update = std::env::var_os("AEGISQ_UPDATE_GOLDEN").is_some();
        for (format, ext) in [("json", "json"), ("sarif", "sarif"), ("cbom", "cdx.json")] {
            let got = normalise(format, &scan(example, format, &["--reproducible"], Some(GOLDEN_EPOCH)));
            let path = experimental_golden_dir(example).join(format!("{example}.{ext}"));
            if update {
                std::fs::write(&path, &got).unwrap();
                continue;
            }
            let want = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e} (set AEGISQ_UPDATE_GOLDEN=1 to create it)", path.display()));
            assert!(
                got == want,
                "{} differs from the golden file; if the change is intended, regenerate with AEGISQ_UPDATE_GOLDEN=1 and review the diff",
                path.display()
            );
        }
    }

    #[test]
    fn golden_simulated_bank() {
        check_golden("simulated-bank");
    }

    #[test]
    fn golden_syntax_cases() {
        check_golden("syntax-cases");
    }
}
