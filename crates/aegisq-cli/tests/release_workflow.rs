//! Checks on `.github/workflows/release.yml` (docs/RELEASING.md): what
//! triggers it, that the required CI jobs gate every build, that only the
//! provenance job can mint an OIDC token or write attestations and only the
//! draft-release job can write to the repository, that both run only for a
//! `v*` tag push and only through the owner-approved `release` environment,
//! that the release is created as a draft, and that every artefact is built
//! by `cargo xtask release` (xtask/src/release.rs), the command the local dry
//! run also uses.
//!
//! The workflow is read as text, line by line, like repo_hygiene.rs does for
//! ci.yml: the checks rely on the workflow's own two-space indentation. They
//! read files only and never touch the network.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repository root")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn workflow() -> String {
    read(".github/workflows/release.yml")
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Lines that are neither blank nor comments.
fn significant(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// The lines below `key:` (at exactly `at` spaces of indentation) that are
/// more indented than it, comments and blank lines dropped. None if absent.
fn block<'a>(lines: &[&'a str], key: &str, at: usize) -> Option<Vec<&'a str>> {
    let start = lines.iter().position(|l| indent(l) == at && significant(l) && l.trim_end() == format!("{}{key}:", " ".repeat(at)))?;
    Some(lines[start + 1..].iter().copied().filter(|l| significant(l)).take_while(|l| indent(l) > at).collect())
}

/// The value of `key: value` directly at indentation `at` in lines.
fn scalar<'a>(lines: &[&'a str], key: &str, at: usize) -> Option<&'a str> {
    lines.iter().filter(|l| indent(l) == at).find_map(|l| {
        let v = l.trim().strip_prefix(key)?.strip_prefix(':')?.trim();
        Some(v.split(" #").next().unwrap_or(v).trim())
    })
}

/// (job id, the job's lines) for each job under `jobs:`.
fn jobs(text: &str) -> Vec<(String, Vec<&str>)> {
    let lines: Vec<&str> = text.lines().collect();
    let body = block(&lines, "jobs", 0).expect("a jobs: section");
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    for line in body {
        if indent(line) == 2 {
            let name = line.trim().strip_suffix(':').unwrap_or_else(|| panic!("job header `{line}`"));
            out.push((name.to_string(), Vec::new()));
        } else {
            out.last_mut().expect("job header first").1.push(line);
        }
    }
    out
}

fn job<'a>(all: &'a [(String, Vec<&'a str>)], name: &str) -> &'a [&'a str] {
    &all.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("release.yml has no `{name}` job")).1
}

/// `scope: level` pairs of a job's `permissions:` block (None if it has none).
fn permissions(job: &[&str]) -> Option<Vec<(String, String)>> {
    let perms = block(job, "permissions", 4)?;
    Some(
        perms
            .iter()
            .map(|l| {
                let (k, v) = l.trim().split_once(':').unwrap_or_else(|| panic!("permission line `{l}`"));
                (k.trim().to_string(), v.split(" #").next().unwrap().trim().to_string())
            })
            .collect(),
    )
}

/// The bodies of every `run:` step of the workflow (block and one-line forms).
fn run_bodies(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut bodies = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start().trim_start_matches("- ");
        let Some(rest) = t.strip_prefix("run:") else { continue };
        let rest = rest.trim();
        if rest == "|" || rest == ">" {
            let at = indent(line);
            let body: Vec<&str> = lines[i + 1..].iter().copied().take_while(|l| l.trim().is_empty() || indent(l) > at).collect();
            bodies.push(body.join("\n"));
        } else {
            bodies.push(rest.to_string());
        }
    }
    bodies
}

const TAG_ONLY: &str = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')";

const TARGETS: [(&str, &str); 5] = [
    ("x86_64-unknown-linux-gnu", "ubuntu-24.04"),
    ("aarch64-unknown-linux-gnu", "ubuntu-24.04-arm"),
    ("x86_64-unknown-linux-musl", "ubuntu-24.04"),
    ("aarch64-apple-darwin", "macos-15"),
    ("x86_64-pc-windows-msvc", "windows-2022"),
];

#[test]
fn block_helpers_follow_indentation() {
    let text = "on:\n  push:\n    tags: [\"v*\"]\n  # note\n  workflow_dispatch:\njobs:\n  a:\n    permissions:\n      contents: read # why\n    steps:\n      - run: echo\n  b:\n    if: x\n";
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(block(&lines, "on", 0).unwrap(), ["  push:", "    tags: [\"v*\"]", "  workflow_dispatch:"]);
    let all = jobs(text);
    assert_eq!(all.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(permissions(job(&all, "a")).unwrap(), [("contents".to_string(), "read".to_string())]);
    assert_eq!(permissions(job(&all, "b")), None);
    assert_eq!(scalar(job(&all, "b"), "if", 4), Some("x"));
    assert_eq!(run_bodies(text), ["echo"]);
    assert_eq!(run_bodies("    - name: x\n      run: |\n        a\n        b\n    - run: c\n"), ["        a\n        b", "c"]);
}

#[test]
fn runs_only_for_v_tags_and_by_hand() {
    let text = workflow();
    let lines: Vec<&str> = text.lines().collect();
    let on = block(&lines, "on", 0).expect("an on: section");
    let events: Vec<&str> = on.iter().filter(|l| indent(l) == 2).map(|l| l.trim()).collect();
    assert_eq!(events, ["push:", "workflow_dispatch:"], "release.yml triggers");
    let push = block(&on, "push", 2).expect("push:");
    assert_eq!(push, [r#"    tags: ["v*"]"#], "push runs for v* tags only, never for branches");
    assert!(!text.contains("pull_request"), "release.yml must not run for pull requests");
}

#[test]
fn default_permissions_are_read_only_and_every_job_states_its_own() {
    let text = workflow();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(block(&lines, "permissions", 0).expect("top-level permissions"), ["  contents: read"]);
    for (name, lines) in jobs(&text) {
        let perms = permissions(&lines).unwrap_or_else(|| panic!("job `{name}` has no permissions block"));
        assert!(perms.iter().any(|(k, v)| k == "contents" && (v == "read" || v == "write")), "{name}: {perms:?}");
    }
    assert!(!text.contains("write-all") && !text.contains("read-all"), "no blanket permissions");
}

#[test]
fn only_the_provenance_job_mints_tokens_and_only_the_draft_job_writes_contents() {
    let text = workflow();
    let all = jobs(&text);
    for (name, lines) in &all {
        let perms = permissions(lines).unwrap();
        let writes: Vec<&str> = perms.iter().filter(|(_, v)| v != "read" && v != "none").map(|(k, _)| k.as_str()).collect();
        let expected: &[&str] = match name.as_str() {
            "provenance" => &["id-token", "attestations"],
            "draft-release" => &["contents"],
            _ => &[],
        };
        assert_eq!(writes, expected, "job `{name}` write permissions");
        for (k, v) in &perms {
            assert!(["read", "write", "none"].contains(&v.as_str()), "{name}: {k}: {v}");
        }
    }
    // Exactly the two scopes the attestation needs, besides reading the repository.
    assert_eq!(
        permissions(job(&all, "provenance")).unwrap(),
        [("contents", "read"), ("id-token", "write"), ("attestations", "write")].map(|(a, b)| (a.to_string(), b.to_string()))
    );
    assert_eq!(permissions(job(&all, "draft-release")).unwrap(), [("contents".to_string(), "write".to_string())]);
}

#[test]
fn signing_and_publishing_need_a_tag_push_and_the_release_environment() {
    let text = workflow();
    let all = jobs(&text);
    for (name, lines) in &all {
        let env = scalar(lines, "environment", 4);
        if name == "provenance" || name == "draft-release" {
            assert_eq!(env, Some("release"), "job `{name}` must use the owner-approved release environment");
            assert_eq!(scalar(lines, "if", 4), Some(TAG_ONLY), "job `{name}` must be skipped in a workflow_dispatch dry run");
        } else {
            assert_eq!(env, None, "only provenance and draft-release use an environment (`{name}`)");
        }
    }
    assert!(scalar(job(&all, "draft-release"), "needs", 4).unwrap().contains("provenance"), "no release without provenance");
}

#[test]
fn the_release_is_created_as_a_draft_and_never_published() {
    let text = workflow();
    let runs = run_bodies(&text);
    let creates: Vec<&String> = runs.iter().filter(|r| r.contains("gh release")).collect();
    assert_eq!(creates.len(), 1, "one gh release call: {creates:#?}");
    let create = creates[0];
    assert!(create.contains("gh release create") && create.contains(" --draft"), "{create}");
    assert!(create.contains("--verify-tag"), "the tag must already exist: {create}");
    for banned in ["--draft=false", "gh release edit", "gh release upload", "gh api"] {
        assert!(!runs.iter().any(|r| r.contains(banned)), "release.yml runs `{banned}`");
    }
    assert!(!text.contains("git tag") && !text.contains("git push"), "the workflow never creates or pushes tags");
}

#[test]
fn every_job_waits_for_the_required_ci_jobs() {
    let text = workflow();
    let all = jobs(&text);
    let gate = job(&all, "gate");
    assert_eq!(scalar(gate, "uses", 4), Some("./.github/workflows/ci.yml"), "the gate re-runs ci.yml on the commit");
    let ci = read(".github/workflows/ci.yml");
    let ci_lines: Vec<&str> = ci.lines().collect();
    let ci_on = block(&ci_lines, "on", 0).expect("ci.yml on:");
    assert!(ci_on.contains(&"  workflow_call:"), "ci.yml must be callable (workflow_call) for the release gate");
    assert!(scalar(job(&all, "build"), "needs", 4).unwrap().contains("gate"), "builds wait for the gate");
    for (name, lines) in &all {
        if name == "gate" || name == "source" {
            continue;
        }
        assert!(scalar(lines, "needs", 4).is_some(), "job `{name}` must depend on the gated build");
    }
}

#[test]
fn the_matrix_builds_the_five_targets_on_their_runners() {
    let text = workflow();
    let script = read("xtask/src/release.rs");
    let all = jobs(&text);
    let build = job(&all, "build").join("\n");
    for (target, runner) in TARGETS {
        let entry = format!("          - target: {target}\n            runner: {runner}\n");
        assert!(build.contains(&entry), "build matrix lacks {target} on {runner}");
        assert!(script.contains(&format!("(\"{target}\", Target {{")), "xtask/src/release.rs lacks {target}");
    }
    assert_eq!(build.matches("          - target: ").count(), TARGETS.len());
}

#[test]
fn artefacts_come_from_the_release_script() {
    let text = workflow();
    let runs = run_bodies(&text).join("\n");
    for step in [
        "cargo xtask release build --target",
        "cargo xtask release extras --aegisq",
        "cargo xtask release sums",
        "cargo xtask release check-sums",
        "cargo xtask release check-dist",
        "cargo xtask release check-tag --tag",
        "cargo xtask release version",
        "cargo xtask release compare",
        "cargo xtask release notes --version",
        "sha256sum --strict -c SHA256SUMS",
    ] {
        assert!(runs.contains(step), "release.yml does not run `{step}`");
    }
    // cargo is only run through the release command, or to install the
    // pinned tools.
    for line in runs.lines().filter(|l| l.contains("cargo ")) {
        let line = line.trim();
        assert!(
            line.starts_with("cargo install --locked") || line.matches("cargo ").count() == line.matches("cargo xtask release ").count(),
            "release.yml runs cargo directly: {line}"
        );
    }
    assert!(!text.contains("python"), "release.yml needs no Python: every step is cargo xtask release");
    let all = jobs(&text);
    let repro = job(&all, "reproducibility");
    assert_eq!(scalar(repro, "continue-on-error", 4), Some("true"), "the reproducibility check is reported, not gating");
}

#[test]
fn provenance_covers_every_listed_artefact() {
    let text = workflow();
    let all = jobs(&text);
    let prov = job(&all, "provenance").join("\n");
    assert!(prov.contains("uses: actions/attest-build-provenance@"), "provenance uses actions/attest-build-provenance");
    assert!(prov.contains("subject-checksums: release/SHA256SUMS"), "every file in SHA256SUMS is a subject");
    assert!(prov.contains("cosign sign-blob"), "the cosign keyless fallback signs SHA256SUMS");
}

#[test]
fn run_steps_take_github_values_from_the_environment_only() {
    // `${{ ... }}` inside a script is expanded before bash sees it, so a tag
    // name or input could inject commands; values go through env: instead.
    for body in run_bodies(&workflow()) {
        assert!(!body.contains("${{"), "expression inside a run step: {body}");
    }
    let text = workflow();
    assert!(!text.contains("secrets."), "release.yml uses no repository secrets");
}

#[test]
fn checkout_matches_the_composite_action() {
    const MARKER: &str = "- name: Check out (SHA-256 repository)";
    let canonical = canonical_checkout();
    let text = workflow();
    let lines: Vec<&str> = text.lines().collect();
    let mut copies = 0;
    for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.contains(MARKER)) {
        let run_at = lines[i + 1..].iter().position(|l| l.trim() == "run: |").map(|p| p + i + 1).expect("run: | after the marker");
        let at = indent(lines[run_at]);
        let body: Vec<&str> = lines[run_at + 1..].iter().copied().take_while(|l| l.trim().is_empty() || indent(l) > at).collect();
        let min = body.iter().filter(|l| !l.trim().is_empty()).map(|l| indent(l)).min().unwrap();
        let body: Vec<String> = body.iter().map(|l| l.get(min..).unwrap_or("").to_string()).collect();
        assert_eq!(body, canonical);
        copies += 1;
    }
    assert_eq!(copies, 1, "only the source job checks out; other jobs build from its archive");
}

fn canonical_checkout() -> Vec<String> {
    let action = read(".github/actions/checkout-sha256/action.yml");
    let lines: Vec<&str> = action.lines().collect();
    let run_at = lines.iter().position(|l| l.trim() == "run: |").expect("run: | in the composite action");
    let at = indent(lines[run_at]);
    let body: Vec<&str> = lines[run_at + 1..].iter().copied().take_while(|l| l.trim().is_empty() || indent(l) > at).collect();
    let min = body.iter().filter(|l| !l.trim().is_empty()).map(|l| indent(l)).min().unwrap();
    let mut out: Vec<String> = body.iter().map(|l| l.get(min..).unwrap_or("").to_string()).collect();
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out
}

#[test]
fn ci_and_verify_run_the_release_command_tests() {
    // The release command's tests are xtask tests, which both gate on.
    for rel in [".github/workflows/ci.yml", "xtask/src/verify.rs"] {
        assert!(read(rel).contains("cargo test --locked -p xtask"), "{rel} does not run the xtask tests");
    }
    for gone in ["scripts/release.py", "scripts/tests/test_release.py"] {
        assert!(!repo_root().join(gone).exists(), "{gone} was replaced by cargo xtask release");
    }
}

#[test]
fn releasing_doc_covers_the_checklist() {
    let doc = read("docs/RELEASING.md");
    for needle in [
        "gh attestation verify",
        "rc.1",
        "SHA-256",
        "cosign",
        "SHA256SUMS",
        "workflow_dispatch",
        "gh run download",
        "cargo xtask release local",
        "release",
        "AEGISQ_PROVENANCE_FALLBACK",
    ] {
        assert!(doc.contains(needle), "docs/RELEASING.md does not mention `{needle}`");
    }
    for claim in ["quantum-safe", "FIPS validated", "certified"] {
        assert!(!doc.to_lowercase().contains(&claim.to_lowercase()), "docs/RELEASING.md says `{claim}`");
    }
}
