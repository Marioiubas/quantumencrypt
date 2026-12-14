//! `aegisq diff` for AI assets, `scan --ai --image`, and `aegisq:ignore` on
//! AI assets inside archive members (docs/PLAN_2.0.md W1-08b, the W1-01
//! follow-ups).
//!
//! * The crypto part of a diff is pinned by golden files of two frozen
//!   compatibility reports (`tests/compat/`): reports without `ai_assets`
//!   diff exactly as before, in every format and in every build.
//! * With `experimental-ai`, a diff of two reports that carry `ai_assets`
//!   adds an `ai` object (JSON) and an AI section (text, Markdown): new,
//!   resolved, suppressed, unsuppressed and changed assets (route, endpoint,
//!   transport or pin). Without the feature the AI fields are ignored, as
//!   before.
//! * `scan --ai --image` runs the AI rules on every layer member; credential
//!   assets inside layers and archives stay unsuppressible, and no key value
//!   reaches any output.
//!
//! Golden files live in `tests/golden/diff/` (crypto) and
//! `tests/golden/ai/diff.*` (AI); regenerate them with
//! `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --features experimental-ai --test ai_diff_archives`
//! and review the diff.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const COMPAT_BEFORE: &str = "tests/compat/v0.4.0/simulated-bank.json";
const COMPAT_AFTER: &str = "tests/compat/v0.8.0/simulated-bank.json";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .current_dir(repo())
        .env("SOURCE_DATE_EPOCH", "1767225600")
        .output()
        .expect("run aegisq")
}

fn ok(args: &[&str]) -> String {
    let out = aegisq(args);
    assert_eq!(out.status.code(), Some(0), "aegisq {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Compare `actual` with the golden file `name`, or rewrite it when
/// AEGISQ_UPDATE_GOLDEN is set.
fn golden(name: &str, actual: &str) {
    let path = golden_dir().join(name);
    if std::env::var_os("AEGISQ_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let want =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e} (set AEGISQ_UPDATE_GOLDEN=1 to create it)", path.display()));
    assert!(
        want == actual,
        "{} differs from the golden file; if the change is intended, regenerate with AEGISQ_UPDATE_GOLDEN=1 and review the diff",
        path.display()
    );
}

/// `diff` of two reports in text, JSON and Markdown.
fn diff_all(before: &str, after: &str, extra: &[&str]) -> Vec<(&'static str, String)> {
    [("txt", "text"), ("json", "json"), ("md", "markdown")]
        .into_iter()
        .map(|(ext, format)| {
            let mut args = vec!["diff", before, after, "--format", format];
            args.extend_from_slice(extra);
            (ext, ok(&args))
        })
        .collect()
}

/// Two reports derived from the frozen compatibility reports, with every
/// kind of crypto change: the identity service's findings are new, the PKI
/// findings resolved, and one SSH finding newly suppressed. With `ai`, the
/// AI fixtures' `ai_assets` are added to each side.
fn crypto_pair(dir: &Path, ai: bool) -> (String, String) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/diff-ai");
    let mut paths = Vec::new();
    for (compat, drop, fixture, name) in
        [(COMPAT_BEFORE, "services/identity/", "before.json", "b.json"), (COMPAT_AFTER, "pki/", "after.json", "a.json")]
    {
        let mut report = json(&std::fs::read_to_string(repo().join(compat)).unwrap());
        let findings = report["findings"].as_array_mut().unwrap();
        findings.retain(|f| !f["location"]["path"].as_str().unwrap().starts_with(drop));
        if compat == COMPAT_AFTER {
            let ssh = findings.iter_mut().find(|f| f["location"]["path"] == "infra/ssh/sshd_config").unwrap();
            ssh["suppressed"] = "legacy jump host, tracked in RISK-7".into();
        }
        if ai {
            let fixture = json(&std::fs::read_to_string(fixtures.join(fixture)).unwrap());
            report["ai_assets"] = fixture["ai_assets"].clone();
        }
        let p = dir.join(name);
        std::fs::write(&p, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        paths.push(p.to_str().unwrap().to_string());
    }
    (paths[0].clone(), paths[1].clone())
}

/// The diff of two reports without `ai_assets` is the 1.0 diff, byte for
/// byte, whatever the build's features (the golden files were written
/// before the AI diff existed).
#[test]
fn crypto_diff_goldens_are_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (b, a) = crypto_pair(dir.path(), false);
    for (ext, out) in diff_all(&b, &a, &[]) {
        golden(&format!("diff/compat-changes.{ext}"), &out);
        assert!(!out.contains("AI assets"), "{ext}: an AI section without ai_assets");
    }
    for (ext, out) in diff_all(COMPAT_BEFORE, COMPAT_AFTER, &["--include-unchanged"]) {
        golden(&format!("diff/compat-v0.4.0-v0.8.0.{ext}"), &out);
    }
}

/// AI fields leave the crypto part of every diff format as it was: without
/// the feature, the output is the 1.0 output; with it, the 1.0 output plus
/// an AI section.
#[test]
fn ai_fields_leave_the_crypto_diff_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (b, a) = crypto_pair(dir.path(), true);
    let (pb, pa) = {
        let plain_dir = dir.path().join("plain");
        std::fs::create_dir(&plain_dir).unwrap();
        crypto_pair(&plain_dir, false)
    };
    let plain = diff_all(&pb, &pa, &["--include-unchanged"]);
    let ai = diff_all(&b, &a, &["--include-unchanged"]);
    for ((ext, plain), (_, ai)) in plain.iter().zip(&ai) {
        if cfg!(feature = "experimental-ai") {
            if *ext == "json" {
                let mut v = json(ai);
                assert!(v.as_object_mut().unwrap().remove("ai").is_some(), "no ai object");
                assert_eq!(v, json(plain));
            } else {
                assert!(ai.len() > plain.len() && ai.contains("AI assets"), "{ext}: no AI section");
            }
        } else {
            assert_eq!(ai, plain, "{ext}: the AI fields changed a diff of a build without experimental-ai");
        }
    }
    // --fail-on-new counts cryptographic findings only, as before.
    let gate = |x: &str, y: &str| aegisq(&["diff", x, y, "--fail-on-new", "info"]).status.code();
    assert_eq!(gate(&b, &a), gate(&pb, &pa));
    assert_eq!(gate(&b, &a), Some(1), "the new identity findings trip the gate");
}

/// Without the feature, `diff` reads a report whatever its `ai_assets`
/// holds, as 1.0 does; with it, an `ai_assets` that is not an array is
/// refused (exit 2).
#[test]
fn a_malformed_ai_assets_is_ignored_only_without_the_feature() {
    let dir = tempfile::tempdir().unwrap();
    let mut r = json(&std::fs::read_to_string(repo().join(COMPAT_AFTER)).unwrap());
    r["ai_assets"] = 42.into();
    let p = dir.path().join("odd.json");
    std::fs::write(&p, r.to_string()).unwrap();
    let out = aegisq(&["diff", COMPAT_AFTER, p.to_str().unwrap()]);
    let want = if cfg!(feature = "experimental-ai") { 2 } else { 0 };
    assert_eq!(out.status.code(), Some(want), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(feature = "experimental-ai")]
mod ai {
    use super::*;
    use std::io::Write;

    const FIXTURES: &str = "crates/aegisq-cli/tests/fixtures/diff-ai";

    #[test]
    fn ai_diff_goldens() {
        let (b, a) = (format!("{FIXTURES}/before.json"), format!("{FIXTURES}/after.json"));
        for (ext, out) in diff_all(&b, &a, &[]) {
            golden(&format!("ai/diff.{ext}"), &out);
        }
        let d = json(&ok(&["diff", &b, &a, "--format", "json"]));
        let counts = &d["ai"]["counts"];
        let n = |c: &str| counts[c].as_u64().unwrap_or_else(|| panic!("no count {c}: {counts}"));
        assert_eq!((n("new"), n("resolved"), n("changed"), n("suppressed"), n("unsuppressed"), n("unchanged")), (2, 1, 2, 1, 1, 2));
        let entry = |name: &str| {
            d["ai"]["entries"].as_array().unwrap().iter().find(|e| e["asset"].as_str().unwrap().ends_with(name)).cloned().unwrap()
        };
        let sdk = entry(" OpenAI");
        assert_eq!(sdk["change"], "changed");
        assert_eq!((sdk["route_before"].as_str(), sdk["route_after"].as_str()), (Some("gateway"), Some("default-provider")));
        assert_eq!(sdk["changed"], serde_json::json!(["route", "endpoint"]));
        assert_eq!(entry(" github")["changed"], serde_json::json!(["pinned"]));
        assert_eq!(entry("api.anthropic.com")["suppression_reason"], "approved by the AI review board");
        assert_eq!(entry(" pinecone")["change"], "resolved");
        // Unchanged assets are counted, and listed only on request.
        assert!(d["ai"]["entries"].as_array().unwrap().iter().all(|e| e["change"] != "unchanged"));
        let all = json(&ok(&["diff", &b, &a, "--format", "json", "--include-unchanged"]));
        assert_eq!(all["ai"]["entries"].as_array().unwrap().len(), 9);
        // The crypto part of the diff is empty: both fixtures have no findings.
        assert_eq!(d["entries"], serde_json::json!([]));
    }

    #[test]
    fn only_one_side_with_ai_assets_is_said() {
        let b = "tests/compat/v0.8.0/simulated-bank.json";
        let a = format!("{FIXTURES}/after.json");
        let d = json(&ok(&["diff", b, &a, "--format", "json"]));
        // Eight assets, one of them suppressed.
        assert_eq!((d["ai"]["counts"]["new"].as_u64(), d["ai"]["counts"]["suppressed"].as_u64()), (Some(7), Some(1)));
        let warned = d["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("Only the later scan ran AI discovery"));
        assert!(warned, "{:#}", d["warnings"]);
    }

    #[test]
    fn unreadable_ai_assets_are_left_out_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = json(&std::fs::read_to_string(repo().join(FIXTURES).join("after.json")).unwrap());
        r["ai_assets"].as_array_mut().unwrap().push(serde_json::json!({"kind": "a-kind-from-the-future", "name": "x"}));
        let p = dir.path().join("future.json");
        std::fs::write(&p, r.to_string()).unwrap();
        let d = json(&ok(&["diff", &format!("{FIXTURES}/after.json"), p.to_str().unwrap(), "--format", "json"]));
        assert_eq!(d["ai"]["counts"]["new"], 0);
        assert!(d["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("1 AI asset")), "{:#}", d["warnings"]);
        // An `ai_assets` that is not an array is refused cleanly (exit 2).
        r["ai_assets"] = serde_json::json!({"kind": "ai-sdk"});
        std::fs::write(&p, r.to_string()).unwrap();
        let out = aegisq(&["diff", &format!("{FIXTURES}/after.json"), p.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty());
    }

    // ------------------------------------------------- images and archives

    /// In an `OPENAI_API_KEY` value in the layers: must reach no output.
    const CANARY: &str = "VQ3KZ8MW2XRT7PLN";

    fn key() -> String {
        format!("sk-proj-{CANARY}{CANARY}")
    }

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_path(name).unwrap();
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    /// `sha256:<hex>` of `bytes`: fixtures carry real digests, as AegisQ
    /// checks each layer against its digest (AQ-09).
    fn sha256_of(bytes: &[u8]) -> String {
        use sha2::Digest;
        format!("sha256:{}", sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    /// An OCI layout tarball holding `layers` (blobs as given).
    fn oci_tarball(layers: &[Vec<u8>]) -> Vec<u8> {
        let digests: Vec<String> = layers.iter().map(|l| sha256_of(l)).collect();
        let descs: Vec<Value> = digests.iter().map(|d| serde_json::json!({"digest": d})).collect();
        let manifest = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "layers": descs})).unwrap();
        let md = sha256_of(&manifest);
        let index = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [{"digest": md}]})).unwrap();
        let mut files: Vec<(String, Vec<u8>)> = vec![("oci-layout".into(), b"{}".to_vec()), ("index.json".into(), index)];
        files.push((format!("blobs/sha256/{}", &md[7..]), manifest));
        for (d, l) in digests.iter().zip(layers) {
            files.push((format!("blobs/sha256/{}", &d[7..]), l.clone()));
        }
        let entries: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
        tar_of(&entries)
    }

    const REQUIREMENTS: &[u8] = b"openai==1.40.0\n# aegisq:ignore batch jobs only\nanthropic==0.30.0\n";

    fn dotenv() -> String {
        format!("# aegisq:ignore test key\nOPENAI_API_KEY={}\n", key())
    }

    /// (path, kind, name, suppressed) of every AI asset of a report.
    fn assets(r: &Value) -> Vec<(String, String, String, Option<String>)> {
        r["ai_assets"]
            .as_array()
            .expect("ai_assets")
            .iter()
            .map(|a| {
                let s = |k: &str| a[k].as_str().unwrap_or_default().to_string();
                (a["location"]["path"].as_str().unwrap().to_string(), s("kind"), s("name"), a["suppressed"].as_str().map(String::from))
            })
            .collect()
    }

    fn check_no_canary(name: &str, text: &str) {
        for i in 0..=CANARY.len() - 8 {
            assert!(!text.contains(&CANARY[i..i + 8]), "{name} carries {:?}", &CANARY[i..i + 8]);
        }
    }

    /// Every output of a `scan --ai` run over `args`, with `diff` of the JSON.
    fn every_output(dir: &Path, args: &[&str]) -> Vec<(String, String)> {
        let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
        let mut all = vec!["scan"];
        all.extend_from_slice(args);
        let (j, s, m, c, b, f) = (p("r.json"), p("r.sarif"), p("r.md"), p("r.cdx.json"), p("r.aibom.json"), p("r.feed.jsonl"));
        all.extend([
            "--ai",
            "--min-priority",
            "info",
            "--json",
            &j,
            "--sarif",
            &s,
            "--markdown",
            &m,
            "--cbom",
            &c,
            "--aibom",
            &b,
            "--inventory-feed",
            &f,
        ]);
        let out = aegisq(&all);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        let mut outs = vec![
            ("text".to_string(), String::from_utf8_lossy(&out.stdout).into_owned()),
            ("stderr".to_string(), String::from_utf8_lossy(&out.stderr).into_owned()),
        ];
        for n in ["r.json", "r.sarif", "r.md", "r.cdx.json", "r.aibom.json", "r.feed.jsonl"] {
            outs.push((n.to_string(), std::fs::read_to_string(dir.join(n)).unwrap()));
        }
        for format in ["text", "json", "markdown"] {
            outs.push((format!("diff {format}"), ok(&["diff", &j, &j, "--include-unchanged", "--format", format])));
        }
        outs
    }

    #[test]
    fn scan_ai_image_finds_ai_assets_in_layers_and_keeps_credentials_unsuppressible() {
        let dir = tempfile::tempdir().unwrap();
        let env = dotenv();
        let layer = gz(&tar_of(&[("app/requirements.txt", REQUIREMENTS), ("app/.env", env.as_bytes())]));
        let image = dir.path().join("svc.oci.tar");
        std::fs::write(&image, oci_tarball(std::slice::from_ref(&layer))).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let outs = every_output(&out, &["--image", image.to_str().unwrap()]);
        let report = json(&outs.iter().find(|(n, _)| n == "r.json").unwrap().1);
        let prefix = format!("svc.oci.tar!{}!app/", sha256_of(&layer));
        let got = assets(&report);
        let find = |file: &str, name: &str| {
            got.iter().find(|a| a.0 == format!("{prefix}{file}") && a.2 == name).unwrap_or_else(|| panic!("no {name} in {file}: {got:?}"))
        };
        assert_eq!(find("requirements.txt", "openai").3, None);
        assert_eq!(find("requirements.txt", "anthropic").3.as_deref(), Some("batch jobs only"));
        let cred = got.iter().find(|a| a.1 == "ai-credential").unwrap_or_else(|| panic!("no credential: {got:?}"));
        assert!(cred.0.starts_with(&prefix), "{cred:?}");
        assert_eq!(cred.3, None, "a credential in a layer was suppressed");
        let cred_notes =
            report["ai_assets"].as_array().unwrap().iter().find(|a| a["kind"] == "ai-credential").unwrap()["notes"].to_string();
        assert!(cred_notes.contains("does not apply to AI credentials"), "{cred_notes}");
        for (name, text) in &outs {
            check_no_canary(name, text);
        }
        // Without --ai the image's crypto scan is unchanged and has no AI fields.
        let plain = json(&ok(&["scan", "--image", image.to_str().unwrap(), "-f", "json", "--min-priority", "info"]));
        assert!(plain.get("ai_assets").is_none());
        assert_eq!(plain["findings"], report["findings"]);
    }

    #[test]
    fn ignore_applies_to_ai_assets_in_archive_members_as_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(tree.join("disk")).unwrap();
        let env = dotenv();
        std::fs::write(tree.join("disk/requirements.txt"), REQUIREMENTS).unwrap();
        std::fs::write(tree.join("disk/.env"), &env).unwrap();
        let members: &[(&str, &[u8])] = &[("requirements.txt", REQUIREMENTS), (".env", env.as_bytes())];
        std::fs::write(tree.join("bundle.tar"), tar_of(members)).unwrap();
        std::fs::write(tree.join("bundle.tar.gz"), gz(&tar_of(members))).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let outs = every_output(&out, &[tree.to_str().unwrap()]);
        let report = json(&outs.iter().find(|(n, _)| n == "r.json").unwrap().1);
        let got = assets(&report);
        // The same (kind, name, suppressed) in each archive as on disk.
        let of = |prefix: &str| {
            let mut v: Vec<_> = got.iter().filter(|a| a.0.starts_with(prefix)).map(|a| (a.1.clone(), a.2.clone(), a.3.clone())).collect();
            v.sort();
            v
        };
        let disk = of("disk/");
        assert!(disk.iter().any(|a| a.1 == "anthropic" && a.2.as_deref() == Some("batch jobs only")), "{disk:?}");
        assert!(disk.iter().any(|a| a.0 == "ai-credential" && a.2.is_none()), "{disk:?}");
        assert_eq!(of("bundle.tar!"), disk);
        assert_eq!(of("bundle.tar.gz!"), disk);
        // --no-suppressions audits members as it does files.
        let audit = json(&ok(&["scan", tree.to_str().unwrap(), "--ai", "-f", "json", "--no-suppressions"]));
        assert!(assets(&audit).iter().all(|a| a.3.is_none()));
        for (name, text) in &outs {
            check_no_canary(name, text);
        }
    }
}
