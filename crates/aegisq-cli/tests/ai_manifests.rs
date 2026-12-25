//! AI discovery from dependency manifests: `aegisq scan --ai` and `--aibom`
//! (docs/PLAN_2.0.md W1-01; docs/design/aibom.md AI-01, AI-02, AI-07 and
//! AI-08), behind the non-default `experimental-ai` feature.
//!
//! * Without `--ai`, every output is the same as before (the 1.0 golden
//!   files of `reproducible` and `simulated_bank` pin that for the default
//!   build; here, for a tree full of AI packages, the crypto outputs must
//!   not depend on `--ai`).
//! * With it, the AI assets travel in `ai_assets` (JSON), under AQ101 to
//!   AQ107 (SARIF), in their own AIBOM, and in AI sections of the text and
//!   Markdown reports that print the limits of AI discovery.
//! * A report with AI fields is still read by `diff` and `policy check`,
//!   which ignore them.
//!
//! Golden files live in `tests/golden/ai/`; regenerate them with
//! `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --features experimental-ai --test ai_manifests`
//! and review the diff.

#![cfg(feature = "experimental-ai")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURE: &str = "examples/ai-manifests";
/// In a git URL used as a version in `web/package.json`: must reach no output.
const CANARY: &str = "AEGISQCANARY7f3e9a1c";
/// 2026-01-01T00:00:00Z, as for the 1.0 golden files.
const GOLDEN_EPOCH: &str = "1767225600";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", GOLDEN_EPOCH)
        .output()
        .expect("run aegisq")
}

fn ok(args: &[&str]) -> String {
    let out = aegisq(args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn scan(format: &str, extra: &[&str]) -> String {
    let mut args = vec!["scan", FIXTURE, "--format", format];
    args.extend_from_slice(extra);
    ok(&args)
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Every output of one `--ai` scan: (name, text).
fn every_output(dir: &Path) -> Vec<(String, String)> {
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let text = ok(&[
        "scan",
        FIXTURE,
        "--ai",
        "--min-priority",
        "info",
        "--json",
        &p("r.json"),
        "--sarif",
        &p("r.sarif"),
        "--markdown",
        &p("r.md"),
        "--cbom",
        &p("r.cdx.json"),
        "--aibom",
        &p("r.aibom.json"),
    ]);
    let mut outs = vec![("text".to_string(), text)];
    for n in ["r.json", "r.sarif", "r.md", "r.cdx.json", "r.aibom.json"] {
        outs.push((n.to_string(), std::fs::read_to_string(dir.join(n)).unwrap()));
    }
    outs
}

#[test]
fn manifests_of_every_ecosystem_become_ai_assets() {
    let r = json(&scan("json", &["--ai"]));
    let assets = r["ai_assets"].as_array().expect("ai_assets with --ai");
    let got: Vec<(&str, &str, &str)> =
        assets.iter().map(|a| (a["ecosystem"].as_str().unwrap(), a["kind"].as_str().unwrap(), a["name"].as_str().unwrap())).collect();
    for want in [
        ("pypi", "ai-sdk", "openai"),
        ("pypi", "ai-sdk", "anthropic"),
        ("pypi", "agent-framework", "langchain-openai"),
        ("pypi", "vector-db", "qdrant-client"),
        ("pypi", "ai-sdk", "google-genai"),
        ("pypi", "vector-db", "chromadb"),
        ("npm", "ai-sdk", "@anthropic-ai/sdk"),
        ("npm", "agent-framework", "@langchain/openai"),
        ("npm", "agent-framework", "ai"),
        ("npm", "ai-sdk", "openai"),
        ("npm", "ai-sdk", "@aws-sdk/client-bedrock-runtime"),
        ("go", "ai-sdk", "github.com/openai/openai-go"),
        ("go", "vector-db", "github.com/weaviate/weaviate-go-client"),
        ("maven", "agent-framework", "dev.langchain4j:langchain4j-open-ai"),
        ("maven", "ai-sdk", "software.amazon.awssdk:bedrockruntime"),
        ("cargo", "ai-sdk", "async-openai"),
    ] {
        assert!(got.contains(&want), "missing {want:?} in {got:?}");
    }
    assert_eq!(got.len(), 16, "{got:?}");
    // Negative cases: packages that are not AI, and crypto libraries.
    for name in ["requests", "numpy", "react", "github.com/stretchr/testify", "com.google.guava:guava", "serde", "cryptography", "rsa"] {
        assert!(!got.iter().any(|(_, _, n)| *n == name), "{name} reported as an AI asset");
    }
    // The comment above qdrant-client suppresses it; it stays listed.
    let qdrant = assets.iter().find(|a| a["name"] == "qdrant-client").unwrap();
    assert_eq!(qdrant["suppressed"], "approved for the batch-summary job, RISK-311");
    let s = &r["ai_summary"];
    assert_eq!(s["review_status"], "UNREVIEWED");
    assert_eq!(s["total"], 15);
    assert_eq!(s["suppressed"], 1);
}

#[test]
fn ai_packages_never_become_findings_or_cbom_components() {
    let r = json(&scan("json", &["--ai"]));
    let libs: Vec<&str> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["asset"]["name"].as_str().expect("only library findings in this fixture"))
        .collect();
    let mut sorted = libs.clone();
    sorted.sort();
    assert_eq!(sorted, ["cryptography", "github.com/cloudflare/circl", "jose", "org.bouncycastle:bcprov-jdk18on", "rsa"]);
    let cbom = scan("cbom", &["--ai"]);
    for a in r["ai_assets"].as_array().unwrap() {
        let name = a["name"].as_str().unwrap();
        assert!(!cbom.contains(&format!("\"name\": \"{name}\"")), "{name} in the CBOM");
    }
}

#[test]
fn without_ai_every_crypto_output_is_unchanged() {
    for format in ["cbom", "text", "markdown"] {
        let without = scan(format, &[]);
        assert!(!without.contains("AI assets"), "{format} has an AI section without --ai");
        if format == "cbom" {
            assert_eq!(without, scan(format, &["--ai"]), "the CBOM depends on --ai");
        }
    }
    let without = json(&scan("json", &[]));
    assert!(without.get("ai_assets").is_none() && without.get("ai_summary").is_none());
    let mut with = json(&scan("json", &["--ai"]));
    let obj = with.as_object_mut().unwrap();
    assert!(obj.remove("ai_assets").is_some() && obj.remove("ai_summary").is_some());
    assert_eq!(with, without, "the crypto part of the report depends on --ai");

    let sarif = json(&scan("sarif", &[]));
    let ids: Vec<&str> =
        sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["AQ000", "AQ001", "AQ002", "AQ003", "AQ004"]);
    let mut with = json(&scan("sarif", &["--ai"]));
    let run = &mut with["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array_mut().unwrap();
    let ai_ids: Vec<String> = rules.drain(5..).map(|r| r["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ai_ids, ["AQ101", "AQ102", "AQ103", "AQ104", "AQ105", "AQ106", "AQ107"]);
    run["results"].as_array_mut().unwrap().retain(|r| !r["ruleId"].as_str().unwrap().starts_with("AQ1"));
    assert_eq!(with, sarif, "the crypto SARIF depends on --ai");
}

#[test]
fn every_ai_rule_writes_a_fixed_evidence_string() {
    let r = json(&scan("json", &["--ai"]));
    for a in r["ai_assets"].as_array().unwrap() {
        let evidence = a["evidence"].as_str().unwrap();
        let fixed = match a["kind"].as_str().unwrap() {
            "ai-sdk" => "AI SDK package declared in a dependency manifest",
            "agent-framework" => "Agent framework package declared in a dependency manifest",
            "vector-db" => "Vector database client package declared in a dependency manifest",
            other => panic!("unexpected kind {other}"),
        };
        assert_eq!(evidence, fixed);
        assert_eq!(a["detector"], "ai.manifest.dependency");
    }
}

#[test]
fn the_canary_in_a_version_field_reaches_no_output() {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in every_output(dir.path()) {
        assert!(!text.contains(CANARY), "{name} carries the canary");
        // Nor any 8-character piece of it (docs/PLAN_2.0.md, "Canary tests").
        for i in 0..=CANARY.len() - 8 {
            assert!(!text.contains(&CANARY[i..i + 8]), "{name} carries {:?}", &CANARY[i..i + 8]);
        }
        assert!(!text.contains("example.invalid/forks"), "{name} carries the URL");
    }
}

#[test]
fn every_ai_section_prints_the_limits() {
    let dir = tempfile::tempdir().unwrap();
    let outs = every_output(dir.path());
    let get = |n: &str| outs.iter().find(|(name, _)| name == n).unwrap().1.clone();
    for n in ["text", "r.md"] {
        let t = get(n);
        assert!(t.contains("AI assets (experimental, UNREVIEWED)"), "{n}");
        assert!(t.contains("It cannot show the absence of AI use"), "{n}");
        assert!(t.contains("It cannot prevent bypass"), "{n}");
    }
    let aibom = json(&get("r.aibom.json"));
    let limits = aibom["metadata"]["properties"].as_array().unwrap().iter().filter(|p| p["name"] == "aegisq:ai.limit").count();
    assert_eq!(limits, 4);
    // Even when nothing is found.
    let empty = ok(&["scan", "examples/simulated-bank", "--ai"]);
    assert!(empty.contains("AI assets (experimental, UNREVIEWED): 0 found"), "{empty}");
    assert!(empty.contains("It cannot show the absence of AI use"));
}

#[test]
fn reports_with_ai_fields_are_read_by_diff_and_policy_check() {
    let dir = tempfile::tempdir().unwrap();
    let with = dir.path().join("with.json");
    let without = dir.path().join("without.json");
    ok(&["scan", "examples/simulated-bank", "--ai", "--json", with.to_str().unwrap()]);
    ok(&["scan", "examples/simulated-bank", "--json", without.to_str().unwrap()]);
    let with_ai = json(&std::fs::read_to_string(&with).unwrap());
    assert!(with_ai["ai_assets"].is_array());
    // diff ignores the AI fields: the same crypto inventory, no change.
    let d = json(&ok(&["diff", without.to_str().unwrap(), with.to_str().unwrap(), "--format", "json"]));
    for change in ["new", "resolved", "suppressed", "reprioritised"] {
        assert_eq!(d["counts"][change].as_u64().unwrap_or(0), 0, "{change}: {d}");
    }
    assert!(d["counts"]["unchanged"].as_u64().unwrap_or(0) > 0, "{d}");
    // policy check reads it as before (exit 1: the bank's private key is always a violation).
    let policy = "crates/aegisq-cli/tests/policy/archive-key-transport.toml";
    let a = aegisq(&["policy", "check", "--policy", policy, with.to_str().unwrap(), "--as-of", "2027-07-01", "--format", "json"]);
    let b = aegisq(&["policy", "check", "--policy", policy, without.to_str().unwrap(), "--as-of", "2027-07-01", "--format", "json"]);
    assert_eq!(a.status.code(), b.status.code());
    let (mut a, b) = (json(&String::from_utf8_lossy(&a.stdout)), json(&String::from_utf8_lossy(&b.stdout)));
    a["report"] = b["report"].clone();
    assert_eq!(a, b, "policy check depends on the AI fields");
}

#[test]
fn aibom_needs_ai_and_ai_needs_a_path() {
    let dir = tempfile::tempdir().unwrap();
    let aibom = dir.path().join("x.aibom.json");
    let out = aegisq(&["scan", FIXTURE, "--aibom", aibom.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--ai"));
    // --ai works with --image (W1-08b); a directory that is not an image is still refused.
    let out = aegisq(&["scan", "--image", "examples/artefacts", "--ai"]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not an OCI image layout"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!aibom.exists());
}

#[cfg(unix)]
#[test]
fn the_aibom_is_owner_only_and_reproducible() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
    ok(&["scan", FIXTURE, "--ai", "--aibom", a.to_str().unwrap()]);
    ok(&["scan", FIXTURE, "--ai", "--aibom", b.to_str().unwrap()]);
    assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}

/// The golden files record the default build (with syntax analysis): the
/// crypto part of the JSON and SARIF holds stats that differ without it.
#[cfg(feature = "ast")]
mod golden {
    use super::*;

    /// Replace the tool version and the AIBOM serial (derived from content
    /// that includes the version), so the golden files change only when the
    /// output does.
    fn normalise(name: &str, text: &str) -> String {
        let version = env!("CARGO_PKG_VERSION");
        let mut out = text.replace(&format!("\"version\": \"{version}\""), "\"version\": \"<AEGISQ_VERSION>\"");
        out = out.replace(&format!("AegisQ Discovery {version}"), "AegisQ Discovery <AEGISQ_VERSION>");
        out = out.replace(&format!("Generated by AegisQ {version}"), "Generated by AegisQ <AEGISQ_VERSION>");
        if name.ends_with("aibom.json") {
            let serial = json(text)["serialNumber"].as_str().unwrap().to_string();
            out = out.replace(&serial, "urn:uuid:<CONTENT_DERIVED>");
        }
        // The place in the repository, which a source archive does not have.
        // As the last member it takes the comma before it with it.
        if let Some(at) = out.find("\"target_path\": ") {
            let start = out[..at].rfind('\n').unwrap();
            let end = at + out[at..].find('\n').unwrap();
            let last = !out[..end].ends_with(',');
            out.replace_range(if last { start - 1..end } else { start..end }, "");
        }
        assert!(!out.contains(version), "{name}: the tool version appears in an unexpected place");
        out
    }

    #[test]
    fn golden_ai_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let update = std::env::var_os("AEGISQ_UPDATE_GOLDEN").is_some();
        let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/ai");
        for (name, text) in every_output(dir.path()) {
            if name == "r.cdx.json" {
                continue; // The CBOM is the crypto one, pinned above against the run without --ai.
            }
            let file = match name.as_str() {
                "text" => "ai-manifests.txt".to_string(),
                other => other.replacen("r.", "ai-manifests.", 1),
            };
            let got = normalise(&name, &text);
            let path = golden.join(&file);
            if update {
                std::fs::create_dir_all(&golden).unwrap();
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
}
