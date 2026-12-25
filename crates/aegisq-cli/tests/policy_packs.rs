//! The example regulatory timeline packs in examples/policies/
//! (docs/PLAN_1.0.md, 05-04-timeline-packs).
//!
//! Every pack must load with `aegisq policy check` against a fresh scan of
//! examples/simulated-bank, carry a source URL, a retrieved date, a quoted
//! sentence and an empty `verified_by` on every entry, and be labelled
//! UNREVIEWED in every output until a person has verified it. The packs are
//! examples: nothing in AegisQ loads them by default.
//!
//! The bank is scanned with `--exclude 'secrets/**'` so that the exit codes
//! show the packs' deadlines; the private-key fixture would make every check
//! of the whole bank exit 1 (05-02-policy). The partner certificate signed with
//! SHA-1 is left out for the same reason: the NIST pack disallows it today
//! (PACKb-3), which has a test of its own.

use aegisq_policy::rules::{Action, RuleSet};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const PACKS: [&str; 3] =
    ["examples/policies/cnsa-2.0.toml", "examples/policies/eu-pqc-roadmap.toml", "examples/policies/nist-ir-8547.toml"];
const NIST: &str = "examples/policies/nist-ir-8547.toml";
const CNSA: &str = "examples/policies/cnsa-2.0.toml";
const EU: &str = "examples/policies/eu-pqc-roadmap.toml";

const LEGACY: &str = "pki/legacy-partner.pem";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn aegisq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).current_dir(repo()).env_remove("SOURCE_DATE_EPOCH").output().expect("run aegisq")
}

fn expect(args: &[&str], want: i32) -> Output {
    let out = aegisq(args);
    assert_eq!(
        out.status.code(),
        Some(want),
        "aegisq {args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The simulated bank's report without its private-key fixture and its
/// certificate signed with SHA-1.
fn bank() -> &'static str {
    static BANK: OnceLock<(tempfile::TempDir, String)> = OnceLock::new();
    &BANK
        .get_or_init(|| {
            // Held by a static, so never dropped: keep it under the target directory.
            let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
            let path = dir.path().join("bank.json").to_str().unwrap().to_string();
            expect(
                &[
                    "scan",
                    "examples/simulated-bank",
                    "--reproducible",
                    "--exclude",
                    "secrets/**",
                    "--exclude",
                    LEGACY,
                    "--format",
                    "json",
                    "--output",
                    &path,
                ],
                0,
            );
            (dir, path)
        })
        .1
}

fn check(pack: &str, as_of: &str, extra: &[&str], want: i32) -> Value {
    let mut args = vec!["policy", "check", "--policy", pack, bank(), "--as-of", as_of, "--format", "json"];
    args.extend_from_slice(extra);
    let out = expect(&args, want);
    serde_json::from_slice(&out.stdout).expect("policy check JSON")
}

/// (rule id, state) of every entry, for rules of the pack (not the built-in).
fn states(doc: &Value) -> Vec<(String, String)> {
    doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["rule_id"].as_str().unwrap().to_string(), e["state"].as_str().unwrap().to_string()))
        .collect()
}

fn has(doc: &Value, rule: &str, state: &str) -> bool {
    states(doc).iter().any(|(r, s)| r == rule && s == state)
}

fn load(pack: &str) -> RuleSet {
    RuleSet::from_bytes(&std::fs::read(repo().join(pack)).unwrap()).unwrap_or_else(|e| panic!("{pack}: {e}"))
}

// ---------------------------------------------------------------------------
// Acceptance

#[test]
fn every_pack_loads_with_policy_check_against_the_simulated_bank() {
    for pack in PACKS {
        // Before any deadline in the packs: everything is pending, nothing fails.
        let doc = check(pack, "2026-12-07", &[], 0);
        assert_eq!(doc["policy"]["path"], pack);
        assert!(doc["policy"]["rules"].as_array().unwrap().len() >= 3, "{pack}");
        assert_eq!(doc["summary"]["violations"], 0, "{pack}: {:#?}", states(&doc));
        assert!(doc["summary"]["pending"].as_u64().unwrap() > 0, "{pack} matches nothing in the bank");
        // Every format loads it and says it is unreviewed.
        for format in ["text", "markdown", "sarif"] {
            let out = expect(&["policy", "check", "--policy", pack, bank(), "--as-of", "2026-12-07", "--format", format], 0);
            assert!(String::from_utf8_lossy(&out.stdout).contains("UNREVIEWED"), "{pack} {format}");
        }
    }
}

#[test]
fn every_entry_has_a_source_a_quote_a_retrieved_date_and_no_verifier_yet() {
    for pack in PACKS {
        let rules = load(pack);
        assert!(rules.name().unwrap().contains("UNREVIEWED"), "{pack}");
        assert!(rules.description().unwrap().contains("mapping, not legal advice; verify against source"), "{pack}");
        for rule in rules.rules() {
            let id = &rule.id;
            assert_eq!(rule.action, Action::Deny, "{pack} {id}: example packs only set deadlines");
            assert!(rule.after.is_some(), "{pack} {id}: every entry is dated");
            assert!(rule.source.as_deref().is_some_and(|s| s.starts_with("https://")), "{pack} {id}: source");
            assert!(rule.retrieved.is_some(), "{pack} {id}: retrieved");
            assert!(rule.quote.as_deref().is_some_and(|q| !q.trim().is_empty()), "{pack} {id}: quote");
            // Filled in by a person, never by a tool or an agent.
            assert_eq!(rule.verified_by.as_deref(), Some(""), "{pack} {id}: verified_by");
        }
    }
}

#[test]
fn packs_are_never_loaded_by_default() {
    // `--policy` is required: there is no built-in or default rule file.
    let out = expect(&["policy", "check", bank()], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--policy"));
    // No source file refers to the packs.
    let mut stack = vec![repo().join("crates")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "tests" && n != "target") {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(!text.contains("examples/policies"), "{} refers to the example packs", path.display());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The deadlines, as mapped, on the bank

#[test]
fn nist_ir_8547_deprecates_after_2030_and_disallows_after_2035() {
    let doc = check(NIST, "2030-12-31", &[], 0);
    assert!(has(&doc, "nist-ir8547-key-establishment-deprecated", "pending"));
    let doc = check(NIST, "2031-01-01", &[], 1);
    for rule in ["nist-ir8547-key-establishment-deprecated", "nist-ir8547-signatures-deprecated", "nist-ir8547-other-deprecated"] {
        assert!(has(&doc, rule, "violation"), "{rule}: {:#?}", states(&doc));
    }
    assert!(has(&doc, "nist-ir8547-key-establishment-disallowed", "pending"));
    // Deprecation is a medium-severity finding in the pack: --fail-on high
    // passes until disallowance.
    check(NIST, "2031-01-01", &["--fail-on", "high", "--policy-sha256", &sha256(NIST)], 0);
    let doc = check(NIST, "2035-12-31", &["--fail-on", "high"], 0);
    assert!(has(&doc, "nist-ir8547-signatures-disallowed", "pending"));
    let doc = check(NIST, "2036-01-01", &["--fail-on", "high"], 1);
    for rule in ["nist-ir8547-key-establishment-disallowed", "nist-ir8547-signatures-disallowed"] {
        assert!(has(&doc, rule, "violation"), "{rule}");
    }
}

#[test]
fn cnsa_2_0_key_establishment_after_2030_and_everything_after_2031() {
    let doc = check(CNSA, "2031-01-01", &[], 1);
    assert!(has(&doc, "cnsa2-quantum-vulnerable-key-establishment", "violation"));
    assert!(has(&doc, "cnsa2-quantum-vulnerable", "pending"));
    let doc = check(CNSA, "2032-01-01", &[], 1);
    for rule in ["cnsa2-quantum-vulnerable", "cnsa2-aes-256-only", "cnsa2-ml-kem-1024-only"] {
        assert!(has(&doc, rule, "violation"), "{rule}: {:#?}", states(&doc));
    }
    // ML-KEM-768 and the X25519MLKEM768 hybrid are not CNSA 2.0 parameters,
    // nor is AES-128; AES-256 is.
    let mlkem = algorithms(&doc, "cnsa2-ml-kem-1024-only");
    assert!(mlkem.iter().any(|a| a == "ML-KEM-768") && mlkem.iter().any(|a| a == "X25519MLKEM768"), "{mlkem:?}");
    let aes = algorithms(&doc, "cnsa2-aes-256-only");
    assert!(!aes.is_empty() && aes.iter().all(|a| a.starts_with("AES-128")), "{aes:?}");
}

/// PACKb-1: the CBOM of another tool spells names in its own way. A pack
/// matches what they stand for.
#[test]
fn the_cnsa_pack_recognises_the_names_of_other_tools() {
    let dir = tempfile::tempdir().unwrap();
    let cbom = dir.path().join("other.cdx.json");
    let violations = |name: &str, oid: Option<&str>| {
        let mut crypto = serde_json::json!({"assetType": "algorithm"});
        if let Some(oid) = oid {
            crypto["oid"] = oid.into();
        }
        let doc = serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{
            "type": "cryptographic-asset", "bom-ref": "a", "name": name, "cryptoProperties": crypto,
            "evidence": {"occurrences": [{"location": "a.c", "line": 1}]}}]});
        std::fs::write(&cbom, doc.to_string()).unwrap();
        let out = aegisq(&["policy", "check", cbom.to_str().unwrap(), "--policy", CNSA, "--as-of", "2032-01-01", "--format", "json"]);
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code(), doc["summary"]["violations"].as_u64().unwrap() > 0)
    };
    for (name, oid) in [
        ("SHA1", Some("1.3.14.3.2.26")),
        ("SHA1", None),
        ("AES128-GCM", Some("2.16.840.1.101.3.4.1.6")),
        ("AES128-GCM", None),
        ("MLDSA65", None),
        ("ML_KEM_768", None),
        ("DESede", None),
        ("arc4", None),
        ("payload cipher", Some("2.16.840.1.101.3.4.1.2")),
    ] {
        assert_eq!(violations(name, oid), (Some(1), true), "{name} {oid:?}");
    }
    for (name, oid) in [("AES256-GCM", Some("2.16.840.1.101.3.4.1.46")), ("MLKEM1024", None), ("sha384", None), ("ML_DSA_87", None)] {
        assert_eq!(violations(name, oid), (Some(0), false), "{name} {oid:?}");
    }
}

#[test]
fn eu_roadmap_medium_risk_after_2035_and_high_risk_only_in_named_scopes() {
    let doc = check(EU, "2035-12-31", &[], 0);
    assert!(has(&doc, "eu-roadmap-medium-risk", "pending"));
    let doc = check(EU, "2036-01-01", &[], 1);
    assert!(has(&doc, "eu-roadmap-medium-risk", "violation"));
    // The bank names no scope "High-risk ...", so the high-risk rule matches
    // nothing until an organisation names its high-risk scopes.
    assert!(!states(&doc).iter().any(|(r, _)| r == "eu-roadmap-high-risk"));
    let doc = check(EU, "2031-01-01", &[], 0);
    assert_eq!(doc["summary"]["violations"], 0);

    // Edited to name the bank's archive (30-year retention) as high risk, the
    // rule fires there after the end of 2030.
    let dir = tempfile::tempdir().unwrap();
    let edited = dir.path().join("eu.toml");
    let text = std::fs::read_to_string(repo().join(EU)).unwrap();
    assert!(text.contains("scope = \"High-risk*\""));
    std::fs::write(&edited, text.replace("scope = \"High-risk*\"", "scope = \"Archive*\"")).unwrap();
    let edited = edited.to_str().unwrap();
    let doc = check(edited, "2030-12-31", &[], 0);
    assert!(has(&doc, "eu-roadmap-high-risk", "pending"));
    let doc = check(edited, "2031-01-01", &[], 1);
    let hits: Vec<&Value> = doc["entries"].as_array().unwrap().iter().filter(|e| e["rule_id"] == "eu-roadmap-high-risk").collect();
    assert!(!hits.is_empty());
    assert!(hits.iter().all(|e| e["state"] == "violation" && e["finding"]["scope"] == "Archive protection"), "{hits:#?}");
}

/// The states of `pack` on a scan of `files`, with `aegisq.toml` scopes.
fn check_project(pack: &str, as_of: &str, files: &[(&str, &str)]) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let report = dir.path().join("report.json");
    let (root, report) = (dir.path().to_str().unwrap(), report.to_str().unwrap());
    expect(&["scan", root, "--format", "json", "--output", report], 0);
    let out = aegisq(&["policy", "check", "--policy", pack, report, "--as-of", as_of, "--format", "json"]);
    let doc: Value = serde_json::from_slice(&out.stdout).expect("policy check JSON");
    states(&doc)
}

/// PP-F1: a key that is weak today has another status than the
/// quantum-vulnerable one the deadlines match, and used to pass.
#[test]
fn a_weaker_key_does_not_pass_where_a_stronger_one_fails() {
    let sha1_certificate = include_str!("fixtures/rsa2048-sha1-cert.pem");
    let cases: [(&str, &str); 6] = [
        ("cert.pem", sha1_certificate),
        ("k.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"),
        ("k.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"),
        ("K.java", "class K { void k() { KeyPairGenerator.getInstance(\"DSA\"); } }\n"),
        ("nginx.conf", "ssl_ecdh_curve X25519;\n"),
        ("sshd_config", "KexAlgorithms diffie-hellman-group1-sha1\n"),
    ];
    for pack in PACKS {
        for (path, text) in cases {
            let found = check_project(pack, "2036-01-01", &[(path, text)]);
            assert!(found.iter().any(|(_, state)| state == "violation"), "{pack} passes {text}");
        }
        // No version before TLS 1.2 has a post-quantum key exchange.
        let found = check_project(pack, "2036-01-01", &[("nginx.conf", "ssl_protocols TLSv1.1;\n")]);
        assert!(found.iter().any(|(rule, state)| rule.contains("old-protocol") && state == "violation"), "{pack}: {found:?}");
    }
}

/// PACKb-3: NIST disallows these today, whatever the pack says of 2030 and
/// 2035, and `--fail-on high` is the gate its header recommends.
#[test]
fn the_nist_pack_does_not_call_a_key_pending_that_is_disallowed_today() {
    let states = |path: &str, text: &str| check_project(NIST, "2026-12-24", &[(path, text)]);
    for (path, text, rule) in [
        ("k.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", "nist-sp800-131a-weak-signature-key"),
        ("cert.pem", include_str!("fixtures/rsa2048-sha1-cert.pem"), "nist-sp800-131a-weak-signature-key"),
        ("sshd_config", "KexAlgorithms diffie-hellman-group1-sha1\n", "nist-sp800-131a-weak-key-establishment"),
    ] {
        assert!(states(path, text).iter().any(|(r, s)| r == rule && s == "violation"), "{path}: {:?}", states(path, text));
    }
    // RSA-2048 is allowed until its date.
    let found = states("k.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n");
    assert!(!found.is_empty() && found.iter().all(|(_, s)| s == "pending"), "{found:?}");
    // The whole bank fails the gate, for its old partner certificate alone.
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("bank.json");
    let report = report.to_str().unwrap();
    expect(&["scan", "examples/simulated-bank", "--exclude", "secrets/**", "--format", "json", "--output", report], 0);
    let out = expect(&["policy", "check", "--policy", NIST, report, "--as-of", "2026-12-24", "--fail-on", "high", "--format", "json"], 1);
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let hits: Vec<&Value> = doc["entries"].as_array().unwrap().iter().filter(|e| e["state"] == "violation").collect();
    assert!(!hits.is_empty() && hits.iter().all(|e| e["finding"]["path"] == LEGACY), "{hits:#?}");
}

/// PACKb-3, PACKb-4: what the reader of an output or a header has to know.
/// V11-5: a CBOM of another tool does not say what a key is for.
#[test]
fn the_nist_pack_does_not_pass_a_weak_key_of_unknown_use() {
    let dir = tempfile::tempdir().unwrap();
    let cbom = dir.path().join("cbom.json");
    let of_cbom = |component: Value| {
        let doc = serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": component});
        std::fs::write(&cbom, doc.to_string()).unwrap();
        let args = ["policy", "check", "--policy", NIST, cbom.to_str().unwrap(), "--as-of", "2026-12-25", "--fail-on", "high", "--format"];
        let out = aegisq(&[&args[..], &["json"]].concat());
        let doc: Value = serde_json::from_slice(&out.stdout).expect("policy check JSON");
        (out.status.code(), states(&doc))
    };
    let named = |name: &str| {
        of_cbom(
            serde_json::json!([{"type": "cryptographic-asset", "bom-ref": "a", "name": name, "cryptoProperties": {"assetType": "algorithm"}}]),
        )
    };
    for name in [
        "RSA-1024",
        "DH-1024",
        "FFDH-1024",
        "ECDH-P192",
        "P-192",
        "DSA-1024",
        "DSA-768",
        "dsa1024",
        "DSA_1024",
        "DSA-1",
        "DSA-99",
        "DSA-511",
        "DSA-2047",
    ] {
        let (code, found) = named(name);
        assert!(code == Some(1) && found.iter().any(|(r, s)| r.starts_with("nist-sp800-131a") && s == "violation"), "{name}: {found:?}");
    }
    for name in ["RSA-2048", "DH-2048", "FFDH-3072", "ECDH-P256", "P-256", "DSA-2048", "DSA-3072", "DSA"] {
        let (code, found) = named(name);
        assert!(code == Some(0) && !found.is_empty() && found.iter().all(|(_, s)| s == "pending"), "{name}: {found:?}");
    }
    // The size of the key, where the name does not say it.
    let key = |size: u32| {
        let material = serde_json::json!({"type": "public-key", "algorithmRef": "a", "size": size});
        let properties = serde_json::json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material});
        of_cbom(serde_json::json!([
            {"type": "cryptographic-asset", "bom-ref": "a", "name": "DSA", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "bom-ref": "k", "name": "k", "cryptoProperties": properties},
        ]))
    };
    assert_eq!([256, 1024, 2047, 2048].map(|size| key(size).0), [Some(1), Some(1), Some(1), Some(0)]);
}

#[test]
fn the_nist_pack_names_the_weak_ciphers_it_does_not_match() {
    let header = std::fs::read_to_string(repo().join(NIST)).unwrap().replace("\n#", "");
    let left_out = &header[header.find("Left out on purpose").unwrap()..];
    assert!(left_out.contains("3DES, DES, RC4 and MD5: no rule of this pack matches them"));
    // When a rule does, the header has to change.
    let weak = "import hashlib\nh = hashlib.md5(x)\nc = DES3.new(k)\nd = DES.new(k)\ne = ARC4.new(k)\n";
    let found = check_project(NIST, "2040-01-01", &[("a.py", weak)]);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn every_pack_says_that_pending_is_not_allowed_and_that_tls_1_2_passes() {
    for pack in PACKS {
        assert!(load(pack).description().unwrap().contains("Pending does not mean allowed"), "{pack}");
        let header =
            std::fs::read_to_string(repo().join(pack)).unwrap().replace("\n#", "").split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(header.contains("only TLS 1.2") && header.contains("PASSES this pack at any date"), "{pack}");
        // When a scan does report it, the header has to change.
        let found = check_project(pack, "2040-01-01", &[("nginx.conf", "ssl_protocols TLSv1.2;\n")]);
        assert!(found.is_empty(), "{pack}: {found:?}");
    }
}

/// PACKb-2: every name AegisQ knows, against the pack that lists names. The
/// names come from the source of the recogniser, so a new one is tested the
/// day it is added: it is in the suite, or named under "Left out", or a rule
/// of the pack has to match it.
#[test]
fn the_cnsa_pack_matches_every_known_name_it_does_not_name_as_passing() {
    use aegisq_core::{algorithm, AssetKind, Finding, Location, Usage};
    const PASSES: [&str; 33] = [
        // The suite, and hybrids and composites built on it.
        "AES-256*",
        "ML-KEM-1024*",
        "ML-DSA-87*",
        "SHA-384",
        "SHA-512",
        "LMS",
        "XMSS",
        "SecP384r1MLKEM1024",
        "Hybrid-EC-MLKEM1024",
        // Of a size or variant the scan did not see.
        "AES",
        "AES-GCM",
        "AES-ECB",
        "ML-KEM",
        "ML-KEM (*",
        "Hybrid-X25519-MLKEM (*",
        "Hybrid-RSA-MLKEM",
        "ML-DSA",
        "ML-DSA (*",
        "SHA-2 (*",
        "Signature (key-dependent)",
        "Unrecognised *",
        // Message authentication and key derivation.
        "HMAC*",
        "CMAC",
        "GMAC",
        "KMAC",
        "UMAC*",
        "Poly1305",
        "SipHash",
        "HKDF*",
        "PBKDF2*",
        "PBE",
        "PBE-SHA-256",
        "KDF",
    ];
    const HASHES: [&str; 2] = ["ARGON2*", "SCRYPT"];
    let mut known = std::collections::BTreeMap::new();
    for source in [include_str!("../../aegisq-core/src/algorithm/names.rs"), include_str!("../../aegisq-core/src/algorithm.rs")] {
        for literal in source.split('"').filter(|l| l.len() < 60 && !l.contains('\n')) {
            for a in algorithm::identify_all(literal).into_iter().chain(algorithm::identify_suite(literal)) {
                known.insert(a.name.clone(), a);
            }
        }
    }
    assert!(known.len() > 200, "{}", known.len());
    let rules = load(CNSA);
    let at = || Location { path: "a.py".into(), line: Some(1) };
    let list = known.into_values().map(|a| Finding::new(AssetKind::Algorithm, Some(a), Usage::Unknown, at(), "test.rule")).collect();
    let named = |name: &str| {
        PASSES.iter().chain(&HASHES).any(|p| match p.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == *p,
        })
    };
    let mut wrong = Vec::new();
    for f in aegisq_policy::assess_all(list, &aegisq_policy::Policy::default()) {
        let name = f.finding.algorithm.as_ref().unwrap().name.clone();
        if rules.rules().iter().any(|r| r.matches(&f)) == named(&name) {
            wrong.push(name);
        }
    }
    assert!(wrong.is_empty(), "matched and named as passing, or neither: {wrong:?}");
}

/// PP-F2: the rule asked for a usage that no detector reports.
#[test]
fn the_software_upgrade_rule_matches_signatures_in_a_firmware_scope() {
    let scopes = "[[scope]]\nname = \"Firmware signing\"\npaths = [\"fw/**\"]\n";
    let sign = "sig = key.sign(m, ec.ECDSA(hashes.SHA256()))\n";
    let weak = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n";
    let files = [("aegisq.toml", scopes), ("fw/sign.py", sign), ("fw/old.py", weak), ("web/sign.py", sign)];
    let found = check_project(EU, "2031-01-01", &files);
    let hits = |rule: &str| found.iter().filter(|(r, s)| r == rule && s == "violation").count();
    assert_eq!(hits("eu-roadmap-software-upgrades"), 1, "{found:?}");
    assert_eq!(hits("eu-roadmap-software-upgrades-weaker-key"), 1, "{found:?}");
}

/// PP-F3 and PP-F4: what the CNSA 2.0 table leaves out does not pass, and
/// what it lists does.
#[test]
fn the_cnsa_pack_flags_what_the_suite_does_not_hold() {
    let hash = |name: &str| format!("class H {{ void h() {{ MessageDigest.getInstance(\"{name}\"); }} }}\n");
    let oqs = |kind: &str, name: &str| format!("k = oqs.{kind}(\"{name}\")\n");
    let cipher = |name: &str| format!("class C {{ void c() {{ Cipher.getInstance(\"{name}\"); }} }}\n");
    let outside = [
        ("H.java", hash("SHA-1"), "cnsa2-sha-384-or-512"),
        ("H.java", hash("MD5"), "cnsa2-sha-384-or-512"),
        ("H.java", hash("SHA-512/256"), "cnsa2-sha-384-or-512"),
        ("H.java", hash("SHA-512/224"), "cnsa2-sha-384-or-512"),
        ("H.java", hash("SHA3-384"), "cnsa2-no-sha-3"),
        ("C.java", cipher("ChaCha20-Poly1305"), "cnsa2-other-ciphers"),
        ("C.java", cipher("DESede/CBC/PKCS5Padding"), "cnsa2-other-ciphers"),
        ("H.java", hash("RIPEMD128"), "cnsa2-sha-384-or-512"),
        ("H.java", hash("Whirlpool"), "cnsa2-sha-384-or-512"),
        ("C.java", cipher("Skipjack"), "cnsa2-other-ciphers"),
        ("k.py", oqs("Signature", "SLH-DSA-SHA2-256s"), "cnsa2-other-post-quantum"),
        ("k.py", oqs("Signature", "Falcon-1024"), "cnsa2-other-post-quantum"),
        ("k.py", oqs("Signature", "Dilithium5"), "cnsa2-other-post-quantum"),
        ("k.py", oqs("KeyEncapsulation", "Kyber1024"), "cnsa2-other-post-quantum"),
        ("k.py", oqs("Signature", "ML-DSA-65"), "cnsa2-ml-dsa-87-only"),
        ("k.py", oqs("KeyEncapsulation", "ML-KEM-768"), "cnsa2-ml-kem-1024-only"),
    ];
    for (path, text, rule) in &outside {
        let found = check_project(CNSA, "2032-01-01", &[(path, text)]);
        assert!(found.iter().any(|(r, s)| r == rule && s == "violation"), "{text}: {found:?}");
    }
    let inside = [
        ("H.java", hash("SHA-384")),
        ("H.java", hash("SHA-512")),
        ("C.java", cipher("AES_256/GCM/NoPadding")),
        ("k.py", oqs("Signature", "ML-DSA-87")),
        ("k.py", oqs("KeyEncapsulation", "ML-KEM-1024")),
    ];
    for (path, text) in &inside {
        let found = check_project(CNSA, "2032-01-01", &[(path, text)]);
        assert!(found.is_empty(), "{text}: {found:?}");
    }
}

/// The algorithms of the findings a rule matched.
fn algorithms(doc: &Value, rule: &str) -> Vec<String> {
    doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["rule_id"] == rule)
        .filter_map(|e| e["finding"]["algorithm"].as_str().map(str::to_string))
        .collect()
}

fn sha256(pack: &str) -> String {
    aegisq_policy::rules::sha256_hex(&std::fs::read(repo().join(pack)).unwrap())
}

/// PACKb-6: RSA encryption is key establishment or encryption, and falls under
/// the earlier date.
#[test]
fn the_cnsa_pack_dates_rsa_encryption_with_key_establishment() {
    let oaep = "class C { void c() { Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-384AndMGF1Padding\"); } }\n";
    let found = check_project(CNSA, "2031-01-01", &[("C.java", oaep)]);
    assert!(found.contains(&("cnsa2-quantum-vulnerable-key-establishment".into(), "violation".into())), "{found:?}");
}

/// A hint says that a rule is probably mistaken: the rules shipped here are
/// not, whatever the report holds.
#[test]
fn no_example_pack_gets_a_hint_about_its_own_rules() {
    let dir = tempfile::tempdir().unwrap();
    let cbom = dir.path().join("cbom.json");
    std::fs::write(
        &cbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","bom-ref":"a","name":"AES-256-GCM"}]}"#,
    )
    .unwrap();
    let mut packs = 0;
    for pack in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/policies")).unwrap() {
        let pack = pack.unwrap().path();
        if pack.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        packs += 1;
        let out =
            aegisq(&["policy", "check", "--policy", pack.to_str().unwrap(), cbom.to_str().unwrap(), "--as-of", "2026-12-25", "-f", "json"]);
        let doc: Value = serde_json::from_slice(&out.stdout).expect("policy check JSON");
        let hints: Vec<&Value> = doc["unmatched_rules"].as_array().unwrap().iter().filter(|r| !r["hint"].is_null()).collect();
        assert!(hints.is_empty(), "{}: {hints:?}", pack.display());
    }
    assert!(packs >= 3, "{packs}");
}
