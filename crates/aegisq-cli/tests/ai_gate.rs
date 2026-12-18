//! The AIBOM gate (docs/PLAN_2.0.md W1-03; docs/design/aibom.md AI-09 and
//! AI-11): AI rule keys and the built-in `aegisq.ai-credential` in
//! `aegisq policy check`, and the JSON Lines inventory feed of
//! `aegisq scan --inventory-feed`, behind the non-default `experimental-ai`
//! feature.
//!
//! * Without the feature, a rule file with AI keys is refused (exit 2), as
//!   AegisQ 1.0 refuses it: the gate fails closed on an older binary.
//! * With it, every AI credential is a violation, an inline `aegisq:ignore`
//!   never clears one, and the approval lists are exact.
//! * The feed has one record per finding and per AI asset, the report's fp1
//!   fingerprints, no evidence, keys from its published schema, owner-only
//!   permissions, and the same bytes on every `--reproducible` run.
//!
//! The canary test over every format, the feed and `policy check` included,
//! is in tests/ai_secrets.rs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(feature = "experimental-ai")]
const FIXTURE: &str = "examples/ai-config";
const AI_RULES: &str = "crates/aegisq-cli/tests/policy/ai-gate.toml";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", "1767225600")
        .output()
        .expect("run aegisq")
}

#[cfg(not(feature = "experimental-ai"))]
#[test]
fn a_rule_file_with_ai_keys_is_refused_without_the_feature() {
    let out = aegisq(&["policy", "check", "--policy", AI_RULES, "tests/compat/v0.8.0/simulated-bank.json", "--format", "json"]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown field"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(feature = "experimental-ai")]
mod with_ai {
    use super::*;
    use serde_json::Value;

    fn ok(args: &[&str]) -> String {
        let out = aegisq(args);
        assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// `scan FIXTURE --ai --reproducible` with the report and the feed.
    fn scan_with_feed(dir: &Path, extra: &[&str]) -> (Value, String) {
        let report = dir.join("r.json");
        let feed = dir.join("r.feed.jsonl");
        let mut args =
            vec!["scan", FIXTURE, "--reproducible", "--json", report.to_str().unwrap(), "--inventory-feed", feed.to_str().unwrap()];
        args.extend_from_slice(extra);
        ok(&args);
        (json(&std::fs::read_to_string(&report).unwrap()), std::fs::read_to_string(&feed).unwrap())
    }

    fn feed_lines(feed: &str) -> Vec<Value> {
        assert!(feed.is_empty() || feed.ends_with('\n'), "the feed ends with a newline");
        feed.lines().map(json).collect()
    }

    // -----------------------------------------------------------------------
    // The inventory feed

    #[test]
    fn the_feed_has_one_record_per_finding_and_asset_with_the_report_fingerprints() {
        let dir = tempfile::tempdir().unwrap();
        let (report, feed) = scan_with_feed(dir.path(), &["--ai"]);
        let records = feed_lines(&feed);
        let findings = report["findings"].as_array().unwrap();
        let assets = report["ai_assets"].as_array().unwrap();
        assert!(!assets.is_empty());
        assert_eq!(records.len(), findings.len() + assets.len());
        let crypto: Vec<&Value> = records.iter().filter(|r| r["record"] == "crypto").collect();
        let ai: Vec<&Value> = records.iter().filter(|r| r["record"] == "ai").collect();
        assert_eq!(crypto.len(), findings.len());
        assert_eq!(ai.len(), assets.len());
        for (r, a) in ai.iter().zip(assets) {
            assert_eq!(r["fingerprint"], a["fingerprint"]);
            assert_eq!(r["kind"], a["kind"]);
            assert_eq!(r["name"], a["name"]);
            assert_eq!(r["path"], a["location"]["path"]);
            assert_eq!(r["line"], a["location"]["line"]);
            assert_eq!(r["subject"], report["subject"]);
            assert_eq!(r["generated"], report["generated"]);
            if let Some(e) = a.get("endpoint") {
                assert_eq!(r["endpoint"]["host"], e["host"]);
                assert!(r["endpoint"].get("scheme").is_none(), "the feed keeps host and port only");
            }
        }
        for (r, f) in crypto.iter().zip(findings) {
            assert_eq!(r["fingerprint"], f["fingerprint"]);
        }
        for r in &records {
            for k in ["evidence", "notes", "env", "headers", "command", "package"] {
                assert!(r.get(k).is_none(), "{k} in a feed record: {r}");
            }
        }
    }

    #[test]
    fn the_feed_follows_its_published_schema() {
        let schema = json(&std::fs::read_to_string(repo().join("schemas/experimental/aegisq-inventory.v1.schema.json")).unwrap());
        let props = schema["properties"].as_object().unwrap();
        let required: Vec<&str> = schema["required"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let dir = tempfile::tempdir().unwrap();
        let (_, feed) = scan_with_feed(dir.path(), &["--ai"]);
        for r in feed_lines(&feed) {
            let obj = r.as_object().unwrap();
            for k in obj.keys() {
                assert!(props.contains_key(k), "{k} is not in the schema");
            }
            for k in &required {
                assert!(obj.contains_key(*k), "{k} is missing: {r}");
            }
            assert_eq!(r["schema_version"], "1");
        }
        // Full validation against the schema is `cargo xtask validate-report`'s job (scripts/verify.sh).
    }

    #[test]
    fn the_feed_is_byte_identical_under_reproducible_and_owner_only() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let (_, one) = scan_with_feed(a.path(), &["--ai"]);
        let (_, two) = scan_with_feed(b.path(), &["--ai"]);
        assert!(!one.is_empty());
        assert_eq!(one, two);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.path().join("r.feed.jsonl")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the feed is sensitive inventory");
        }
    }

    /// PR-outputs-4: `--feed-subject` names the subject of every record, so
    /// two repositories with the same directory name do not share upsert
    /// keys; without it the records say their subject is not explicit.
    #[test]
    fn feed_subject_qualifies_the_upsert_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_, plain) = scan_with_feed(dir.path(), &["--ai"]);
        assert!(feed_lines(&plain).iter().all(|r| r["subject_explicit"] == false));
        let (_, a) = scan_with_feed(dir.path(), &["--ai", "--feed-subject", "orgA/payments"]);
        let (_, b) = scan_with_feed(dir.path(), &["--ai", "--feed-subject", "orgB/payments"]);
        let (a, b) = (feed_lines(&a), feed_lines(&b));
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x["fingerprint"], y["fingerprint"]);
            assert_eq!((x["subject"].as_str(), x["subject_explicit"].as_bool()), (Some("orgA/payments"), Some(true)));
            assert_eq!(y["subject"], "orgB/payments");
        }
        // Checked before any work, and never echoed.
        let x = dir.path().join("x.jsonl");
        let out = aegisq(&["scan", FIXTURE, "--inventory-feed", x.to_str().unwrap(), "--feed-subject", "ZQX\u{1b}[2J"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("ZQX") && !x.exists());
        let out = aegisq(&["scan", FIXTURE, "--feed-subject", "x"]);
        assert_eq!(out.status.code(), Some(2), "needs --inventory-feed");
    }

    #[test]
    fn without_ai_the_feed_holds_the_crypto_inventory_only() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("bank.json");
        let feed = dir.path().join("bank.jsonl");
        ok(&[
            "scan",
            "examples/simulated-bank",
            "--reproducible",
            "--json",
            report.to_str().unwrap(),
            "--inventory-feed",
            feed.to_str().unwrap(),
        ]);
        let report = json(&std::fs::read_to_string(&report).unwrap());
        assert!(report.get("ai_assets").is_none());
        let records = feed_lines(&std::fs::read_to_string(&feed).unwrap());
        assert_eq!(records.len(), report["findings"].as_array().unwrap().len());
        assert!(records.iter().all(|r| r["record"] == "crypto" && r.get("status").is_some() && r.get("usage").is_some()));
    }

    #[cfg(unix)]
    #[test]
    fn the_feed_never_follows_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.path().join("feed.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let out = aegisq(&["scan", FIXTURE, "--ai", "--inventory-feed", link.to_str().unwrap(), "--format", "json"]);
        assert_ne!(out.status.code(), Some(0));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    // -----------------------------------------------------------------------
    // policy check over AI assets

    fn report_of(dir: &Path, root: &str) -> PathBuf {
        let path = dir.join("r.json");
        ok(&["scan", root, "--ai", "--reproducible", "--json", path.to_str().unwrap(), "--format", "json"]);
        path
    }

    fn check(report: &Path, rules: &str, format: &str) -> (Option<i32>, String, String) {
        let out = aegisq(&["policy", "check", "--policy", rules, report.to_str().unwrap(), "--as-of", "2027-01-01", "--format", format]);
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn entries<'a>(doc: &'a Value, rule: &str) -> Vec<&'a Value> {
        doc["entries"].as_array().unwrap().iter().filter(|e| e["rule_id"] == rule).collect()
    }

    #[test]
    fn the_ai_gate_flags_credentials_unapproved_hosts_and_mcp_servers() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_of(dir.path(), FIXTURE);
        let (code, out, err) = check(&report, AI_RULES, "json");
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("experimental, UNREVIEWED"), "{err}");
        let doc = json(&out);
        // Every credential of the fixture is a violation of the built-in rule.
        let creds = entries(&doc, "aegisq.ai-credential");
        let assets = json(&std::fs::read_to_string(&report).unwrap());
        let n = assets["ai_assets"].as_array().unwrap().iter().filter(|a| a["kind"] == "ai-credential").count();
        assert!(n > 0);
        assert_eq!(creds.len(), n);
        assert!(creds.iter().all(|e| e["state"] == "violation" && e["severity"] == "high"));
        // Provider hosts are not approved; the approved internal MCP host and the waived loopback host are not violations.
        let hosts: Vec<(&str, &str)> = entries(&doc, "ai.no-direct-provider")
            .iter()
            .map(|e| (e["finding"]["ai"]["host"].as_str().unwrap(), e["state"].as_str().unwrap()))
            .collect();
        assert!(hosts.contains(&("api.openai.com", "violation")), "{hosts:?}");
        assert!(hosts.contains(&("example-resource.openai.azure.com", "violation")), "{hosts:?}");
        assert!(hosts.contains(&("localhost", "waived")), "{hosts:?}");
        let mcp: Vec<&str> = entries(&doc, "ai.mcp-approved-only")
            .iter()
            .filter(|e| e["state"] == "violation")
            .map(|e| e["finding"]["asset"].as_str().unwrap())
            .collect();
        assert!(!mcp.iter().any(|a| a.ends_with(" github") || a.ends_with(" docs")), "approved servers flagged: {mcp:?}");
        assert!(mcp.iter().any(|a| a.ends_with(" fetch")), "{mcp:?}");
        // No evidence, notes or values in the output.
        assert!(!out.contains("evidence") && !out.contains("notes"), "{out}");

        // Every format names the built-in rule.
        let (_, text, _) = check(&report, AI_RULES, "text");
        assert!(text.contains("aegisq.ai-credential"), "{text}");
        let (_, md, _) = check(&report, AI_RULES, "markdown");
        assert!(md.contains("`aegisq.ai-credential` | deny | high"), "{md}");
        assert!(md.contains("does not show that no AI is used"), "{md}");
        let (_, sarif, _) = check(&report, AI_RULES, "sarif");
        let sarif = json(&sarif);
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["id"] == "aegisq.ai-credential"));
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.iter().filter(|r| r["ruleId"] == "aegisq.ai-credential").count(), n);
    }

    #[test]
    fn a_credential_stays_a_violation_whatever_the_file_says() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::write(
            tree.path().join("app.py"),
            "key = \"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123\"  # aegisq:ignore not a real key\n",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let report = report_of(dir.path(), tree.path().to_str().unwrap());
        // Even a hand-edited report that marks the credential suppressed.
        let mut doc = json(&std::fs::read_to_string(&report).unwrap());
        for a in doc["ai_assets"].as_array_mut().unwrap() {
            a["suppressed"] = Value::String("hidden".into());
        }
        std::fs::write(&report, serde_json::to_string(&doc).unwrap()).unwrap();
        let rules = dir.path().join("rules.toml");
        std::fs::write(&rules, "schema_version = 1\n").unwrap();
        let (code, out, _) = check(&report, rules.to_str().unwrap(), "json");
        assert_eq!(code, Some(1));
        let doc = json(&out);
        let creds = entries(&doc, "aegisq.ai-credential");
        assert_eq!(creds.len(), 1, "{out}");
        assert_eq!(creds[0]["state"], "violation");
        assert!(creds[0]["suppression_reason"].is_null());
        assert!(!out.contains("hidden"));

        // A dated path waiver is the one way to exempt it, and it is listed as waived.
        std::fs::write(
            &rules,
            "schema_version = 1\n[[rule]]\nid = \"fixtures\"\ndescription = \"test keys\"\naction = \"waive\"\npaths = [\"app.py\"]\nmatch = { asset = [\"ai-credential\"] }\nuntil = 2027-06-30\n",
        )
        .unwrap();
        let (code, out, _) = check(&report, rules.to_str().unwrap(), "json");
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(entries(&json(&out), "aegisq.ai-credential")[0]["state"], "waived");
    }

    #[test]
    fn a_wildcard_approval_is_refused_before_anything_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules.toml");
        std::fs::write(&rules, "schema_version = 1\n[ai]\napproved_hosts = [\"*.openai.azure.com\"]\n").unwrap();
        let (code, out, err) = check(Path::new("/nonexistent/report.json"), rules.to_str().unwrap(), "json");
        assert_eq!(code, Some(2), "{err}");
        assert!(out.is_empty());
        assert!(err.contains("wildcards and patterns are never approved"), "{err}");
    }

    #[test]
    fn a_malformed_ai_assets_array_is_an_error_not_a_pass() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_of(dir.path(), FIXTURE);
        let mut doc = json(&std::fs::read_to_string(&report).unwrap());
        doc["ai_assets"] = serde_json::json!([{"kind": "ai-credential"}]);
        std::fs::write(&report, serde_json::to_string(&doc).unwrap()).unwrap();
        let (code, _, err) = check(&report, AI_RULES, "json");
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("ai_assets"), "{err}");
    }

    #[test]
    fn a_report_without_ai_assets_evaluates_as_before() {
        // The bank report of 0.8.0 has no AI assets: AI rules match nothing,
        // the output is that of the same rules without them, and a note says so.
        let bank = "tests/compat/v0.8.0/simulated-bank.json";
        let (code, out, err) = {
            let o = aegisq(&["policy", "check", "--policy", AI_RULES, bank, "--as-of", "2027-01-01", "--format", "json"]);
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        assert_eq!(code, Some(1), "the bank's private key is always a violation: {err}");
        assert!(err.contains("has no AI assets"), "{err}");
        let doc = json(&out);
        assert!(doc["entries"].as_array().unwrap().iter().all(|e| e["rule_id"] == "aegisq.private-key"), "{out}");
    }
}
