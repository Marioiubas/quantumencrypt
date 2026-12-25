//! Replays the fuzz corpora on stable Rust.
//!
//! `fuzz/` is a cargo-fuzz project outside the workspace (it needs a nightly
//! toolchain). Each of its targets is a one-line wrapper around a
//! `#[doc(hidden)] pub fn fuzz_*` entry point in the crate that owns the
//! parser, and each entry point checks its own invariants (no panic, evidence
//! redacted, private keys never suppressed or waived, the allow-list exact,
//! ...). This test feeds every committed input in `fuzz/corpus/<target>/`,
//! seeds and crash regressions alike, through the same entry points, so a
//! regression fails `cargo test` on every push without a nightly toolchain.
//!
//! It also keeps the pieces in step: every target has a corpus directory, a
//! `fuzz/fuzz_targets/<target>.rs` that calls its entry point, and a `[[bin]]`
//! in `fuzz/Cargo.toml`, and nothing exists that is not in [`targets`].
//!
//! Targets of `aegisq-probe` and `aegisq-bench` are replayed only with the
//! `probe` and `bench` features (on by default), and those of
//! `experimental-signing` only with that feature (off by default); without
//! them they are still checked for consistency.

use std::fs;
use std::panic;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Entry = fn(&[u8]);

struct Target {
    /// The cargo-fuzz target name, which is also its corpus directory.
    name: &'static str,
    /// The entry point's path, as the fuzz target spells it.
    entry: &'static str,
    /// `None` when the crate is not built (a feature is off).
    run: Option<Entry>,
}

const fn target(name: &'static str, entry: &'static str, run: Option<Entry>) -> Target {
    Target { name, entry, run }
}

#[cfg(feature = "probe")]
fn probe_entries() -> [Option<Entry>; 6] {
    [
        Some(aegisq_probe::fuzz::fuzz_ssh_server),
        Some(aegisq_probe::fuzz::fuzz_allow_list),
        Some(aegisq_probe::fuzz::fuzz_smtp_reply),
        Some(aegisq_probe::fuzz::fuzz_server_hello),
        Some(aegisq_probe::fuzz::fuzz_ldap_ber),
        Some(aegisq_probe::fuzz::fuzz_socks_reply),
    ]
}

#[cfg(not(feature = "probe"))]
fn probe_entries() -> [Option<Entry>; 6] {
    [None; 6]
}

#[cfg(feature = "bench")]
fn bench_entries() -> [Option<Entry>; 2] {
    [Some(aegisq_bench::fuzz::fuzz_acvp), Some(aegisq_bench::fuzz::fuzz_external_reply)]
}

#[cfg(not(feature = "bench"))]
fn bench_entries() -> [Option<Entry>; 2] {
    [None, None]
}

#[cfg(feature = "experimental-signing")]
fn signing_entries() -> [Option<Entry>; 2] {
    [Some(aegisq_report::fuzz::fuzz_allowed_signers), Some(aegisq_report::fuzz::fuzz_attest_verify)]
}

#[cfg(not(feature = "experimental-signing"))]
fn signing_entries() -> [Option<Entry>; 2] {
    [None, None]
}

/// Every fuzz target, in the order of fuzz/Cargo.toml.
fn targets() -> Vec<Target> {
    use aegisq_discovery::fuzz as discovery;
    use aegisq_policy::fuzz as policy;
    use aegisq_report::fuzz as report;
    let [probe_ssh, allow_list, smtp_reply, server_hello, ldap_ber, socks_reply] = probe_entries();
    let [acvp, external_reply] = bench_entries();
    let [allowed_signers, attest_verify] = signing_entries();
    vec![
        target("material_pem", "aegisq_discovery::fuzz::fuzz_pem", Some(discovery::fuzz_pem)),
        target("material_der", "aegisq_discovery::fuzz::fuzz_der", Some(discovery::fuzz_der)),
        target("material_ssh_keys", "aegisq_discovery::fuzz::fuzz_ssh_public_keys", Some(discovery::fuzz_ssh_public_keys)),
        target("config_tls", "aegisq_discovery::fuzz::fuzz_config_tls", Some(discovery::fuzz_config_tls)),
        target("config_ssh", "aegisq_discovery::fuzz::fuzz_config_ssh", Some(discovery::fuzz_config_ssh)),
        target("deps_manifest", "aegisq_discovery::fuzz::fuzz_manifest", Some(discovery::fuzz_manifest)),
        target("suppress_apply", "aegisq_discovery::fuzz::fuzz_suppress", Some(discovery::fuzz_suppress)),
        target("probe_ssh", "aegisq_probe::fuzz::fuzz_ssh_server", probe_ssh),
        target("allow_list", "aegisq_probe::fuzz::fuzz_allow_list", allow_list),
        target("acvp_json", "aegisq_bench::fuzz::fuzz_acvp", acvp),
        target("external_reply", "aegisq_bench::fuzz::fuzz_external_reply", external_reply),
        target("snapshot_json", "aegisq_report::fuzz::fuzz_snapshot_json", Some(report::fuzz_snapshot_json)),
        target("cbom_in", "aegisq_report::fuzz::fuzz_cbom_in", Some(report::fuzz_cbom_in)),
        target("attest_allowed_signers", "aegisq_report::fuzz::fuzz_allowed_signers", allowed_signers),
        target("attest_verify", "aegisq_report::fuzz::fuzz_attest_verify", attest_verify),
        target("policy_rules", "aegisq_policy::fuzz::fuzz_rules", Some(policy::fuzz_rules)),
        target("policy_config", "aegisq_policy::fuzz::fuzz_config", Some(policy::fuzz_config)),
        target("data_policy", "aegisq_policy::fuzz::fuzz_data_policy", Some(policy::fuzz_data_policy)),
        target("ast_ts", "aegisq_discovery::fuzz::fuzz_ast_ts", Some(discovery::fuzz_ast_ts)),
        target("ast_csharp", "aegisq_discovery::fuzz::fuzz_ast_csharp", Some(discovery::fuzz_ast_csharp)),
        target("ast_rust", "aegisq_discovery::fuzz::fuzz_ast_rust", Some(discovery::fuzz_ast_rust)),
        target("ast_wrappers", "aegisq_discovery::fuzz::fuzz_ast_wrappers", Some(discovery::fuzz_ast_wrappers)),
        target("jar", "aegisq_discovery::fuzz::fuzz_jar", Some(discovery::fuzz_jar)),
        target("oci", "aegisq_discovery::fuzz::fuzz_oci", Some(discovery::fuzz_oci)),
        target("elf_pe", "aegisq_discovery::fuzz::fuzz_elf_pe", Some(discovery::fuzz_elf_pe)),
        target("hcl", "aegisq_discovery::fuzz::fuzz_hcl", Some(discovery::fuzz_hcl)),
        target("kms_json", "aegisq_discovery::fuzz::fuzz_kms_json", Some(discovery::fuzz_kms_json)),
        target("smtp_reply", "aegisq_probe::fuzz::fuzz_smtp_reply", smtp_reply),
        target("server_hello", "aegisq_probe::fuzz::fuzz_server_hello", server_hello),
        target("ldap_ber", "aegisq_probe::fuzz::fuzz_ldap_ber", ldap_ber),
        target("socks_reply", "aegisq_probe::fuzz::fuzz_socks_reply", socks_reply),
        target("ast_python", "aegisq_discovery::fuzz::fuzz_ast_python", Some(discovery::fuzz_ast_python)),
        target("ast_java", "aegisq_discovery::fuzz::fuzz_ast_java", Some(discovery::fuzz_ast_java)),
        target("ast_go", "aegisq_discovery::fuzz::fuzz_ast_go", Some(discovery::fuzz_ast_go)),
        target("ast_answer", "aegisq_discovery::fuzz::fuzz_ast_answer", Some(discovery::fuzz_ast_answer)),
        target("dotenv", "aegisq_discovery::fuzz::fuzz_dotenv", Some(discovery::fuzz_dotenv)),
        target("ai_endpoint_url", "aegisq_discovery::fuzz::fuzz_ai_endpoint_url", Some(discovery::fuzz_ai_endpoint_url)),
        target("mcp_config", "aegisq_discovery::fuzz::fuzz_mcp_config", Some(discovery::fuzz_mcp_config)),
        target("scan_file", "aegisq_discovery::fuzz::fuzz_scan_file", Some(discovery::fuzz_scan_file)),
        target("redact", "aegisq_discovery::fuzz::fuzz_redact", Some(discovery::fuzz_redact)),
    ]
}

fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz").canonicalize().expect("fuzz/ directory")
}

/// Names in `dir`: subdirectories, or files with extension `ext`, sorted.
fn names(dir: &Path, ext: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter_map(|p| match ext {
            None => p.is_dir().then(|| p.file_name().unwrap().to_string_lossy().into_owned()),
            Some(x) => (p.extension().is_some_and(|e| e == x)).then(|| p.file_stem().unwrap().to_string_lossy().into_owned()),
        })
        .collect();
    out.sort();
    out
}

fn corpus_files(target: &str) -> Vec<PathBuf> {
    let dir = fuzz_dir().join("corpus").join(target);
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

#[test]
fn every_target_has_a_corpus_a_fuzz_target_and_an_entry_point() {
    let fuzz = fuzz_dir();
    let mut expected: Vec<String> = targets().iter().map(|t| t.name.to_string()).collect();
    expected.sort();
    assert_eq!(names(&fuzz.join("corpus"), None), expected, "fuzz/corpus/ directories");
    assert_eq!(names(&fuzz.join("fuzz_targets"), Some("rs")), expected, "fuzz/fuzz_targets/*.rs");

    let manifest = fs::read_to_string(fuzz.join("Cargo.toml")).expect("fuzz/Cargo.toml");
    for t in targets() {
        assert!(!corpus_files(t.name).is_empty(), "fuzz/corpus/{} has no seed inputs", t.name);
        let source = fs::read_to_string(fuzz.join("fuzz_targets").join(format!("{}.rs", t.name))).unwrap();
        assert!(source.contains(&format!("{}(", t.entry)), "fuzz/fuzz_targets/{}.rs does not call {}", t.name, t.entry);
        assert!(source.contains("fuzz_target!"), "fuzz/fuzz_targets/{}.rs is not a libFuzzer target", t.name);
        let bin = format!("[[bin]]\nname = \"{0}\"\npath = \"fuzz_targets/{0}.rs\"\n", t.name);
        assert!(manifest.contains(&bin), "fuzz/Cargo.toml has no [[bin]] for {}", t.name);
    }
}

/// fuzz/ has its own Cargo.lock (it is not a workspace member), which names
/// the version of every AegisQ crate. The fuzz workflow refuses a stale lock,
/// so a version bump must refresh it too: run
/// `cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null`.
#[test]
fn fuzz_lockfile_names_the_workspace_version() {
    let lock = fs::read_to_string(fuzz_dir().join("Cargo.lock")).expect("fuzz/Cargo.lock");
    let mut crates = 0;
    for entry in lock.split("[[package]]").skip(1) {
        let field = |key: &str| entry.lines().find_map(|l| l.strip_prefix(&format!("{key} = \""))).map(|v| v.trim_end_matches('"'));
        let Some(name) = field("name").filter(|n| n.starts_with("aegisq-") && *n != "aegisq-fuzz") else { continue };
        crates += 1;
        assert_eq!(field("version"), Some(env!("CARGO_PKG_VERSION")), "fuzz/Cargo.lock: {name}; refresh it after a version bump");
    }
    assert_eq!(crates, 6, "fuzz/Cargo.lock should name the six AegisQ library crates");
}

#[test]
fn corpus_replays_without_failures() {
    let started = Instant::now();
    let mut failures = Vec::new();
    let mut replayed = 0;
    let mut skipped = Vec::new();
    for t in targets() {
        let Some(run) = t.run else {
            skipped.push(t.name);
            continue;
        };
        for file in corpus_files(t.name) {
            let bytes = fs::read(&file).unwrap();
            replayed += 1;
            if panic::catch_unwind(|| run(&bytes)).is_err() {
                failures.push(file.strip_prefix(fuzz_dir()).unwrap_or(&file).display().to_string());
            }
        }
    }
    let elapsed = started.elapsed();
    eprintln!("replayed {replayed} corpus inputs in {elapsed:.2?}; not built (feature off): {skipped:?}");
    assert!(failures.is_empty(), "corpus inputs that fail their target's checks: {failures:#?}");
    assert!(replayed > 0);
    assert!(elapsed < Duration::from_secs(30), "corpus replay took {elapsed:?}; it must stay under 30 s in the stable test job");
}
