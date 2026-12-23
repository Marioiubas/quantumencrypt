//! `cargo xtask fuzz-targets`: pick the fuzz targets a change touches, for
//! the push-time smoke run (formerly fuzz/select_targets.py).
//!
//! ```text
//! cargo metadata --format-version 1 --no-deps --locked > metadata.json
//! git diff --name-only BEFORE HEAD | cargo xtask fuzz-targets metadata.json
//! cargo xtask fuzz-targets --all metadata.json
//! cargo xtask fuzz-targets --self-test
//! ```
//!
//! Prints a JSON list of target names. A target is picked when a changed path
//! lies in the crate its entry point lives in (fuzz_targets/<target>.rs calls
//! aegisq_<crate>::fuzz::...), in any workspace crate that crate depends on, in
//! its own fuzz_targets/<target>.rs or fuzz/corpus/<target>/, in a file outside
//! its crate that its entry point embeds (EMBEDS), or anywhere that affects
//! every target (the root or fuzz Cargo.toml and Cargo.lock,
//! rust-toolchain.toml, vendor/, other files under fuzz/ except Markdown and the
//! run-hours ledgers, NO_TARGET). With --all, or when the changed paths are
//! unknown (an empty input), every target is picked.
//!
//! Exit status: 0 with the list printed; 1 on an unreadable input or a target
//! without an entry point; 2 on a usage error.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::common::{read_capped, repo, TempDir};

const USAGE: &str = "usage: cargo xtask fuzz-targets [--all] METADATA_JSON < CHANGED_PATHS
       cargo xtask fuzz-targets --self-test";

const EVERY_TARGET: [&str; 5] = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "fuzz/Cargo.toml", "fuzz/Cargo.lock"];
/// Files under fuzz/ that no target builds or reads: the run-hours ledger
/// tooling and its ledgers.
const NO_TARGET: [&str; 3] = ["fuzz/ledger.py", "fuzz/ledgers/", "fuzz/WORKERS.toml"];
/// Paths outside its crate whose files a target's entry point embeds
/// (include_bytes!): the TEST ONLY signing fixtures.
const EMBEDS: [(&str, &str); 1] = [("attest_verify", "crates/aegisq-cli/tests/fixtures/signing/")];
const MAX_INPUT: u64 = 64 << 20;

/// The `aegisq_<crate>` of the first `aegisq_<crate>::fuzz::` in `src`.
fn entry_point(src: &str) -> Option<String> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    for (i, _) in src.match_indices("aegisq_") {
        if src[..i].chars().next_back().is_some_and(word) {
            continue;
        }
        let rest = &src[i + "aegisq_".len()..];
        let run = rest.find(|c: char| !(c.is_ascii_lowercase() || c == '_')).unwrap_or(rest.len());
        if run > 0 && rest[run..].starts_with("::fuzz::") {
            return Some(src[i..i + "aegisq_".len() + run].to_string());
        }
    }
    None
}

/// {target: package name} from fuzz_targets/*.rs.
fn targets(fuzz_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let dir = fuzz_dir.join("fuzz_targets");
    let mut out = BTreeMap::new();
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") || !path.is_file() {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        let src = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let Some(krate) = entry_point(&src) else {
            return Err(format!("{}: no aegisq_<crate>::fuzz:: entry point", path.display()));
        };
        out.insert(stem.to_string(), krate.replace('_', "-"));
    }
    Ok(out)
}

/// {package name: (its directory relative to root, [path dependency names])}.
fn crate_dirs(metadata: &Value, root: &Path) -> Result<BTreeMap<String, (String, Vec<String>)>, String> {
    let root = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let packages = metadata.get("packages").and_then(Value::as_array).ok_or("metadata: no packages list")?;
    let mut out = BTreeMap::new();
    for pkg in packages {
        let name = pkg.get("name").and_then(Value::as_str).ok_or("metadata: a package without a name")?;
        let manifest = pkg.get("manifest_path").and_then(Value::as_str).ok_or_else(|| format!("metadata: {name} has no manifest_path"))?;
        let manifest = PathBuf::from(manifest);
        let dir = manifest.parent().ok_or_else(|| format!("metadata: {name}: bad manifest_path"))?;
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let rel = dir.strip_prefix(&root).map_err(|_| format!("{}: not under {}", dir.display(), root.display()))?;
        let rel = rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
        // Dev-dependencies are not linked into the fuzz targets.
        let deps = pkg
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|d| d.get("path").is_some_and(|p| !p.is_null()) && d.get("kind").and_then(Value::as_str) != Some("dev"))
            .filter_map(|d| d.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        out.insert(name.to_string(), (rel, deps));
    }
    Ok(out)
}

/// The package and every workspace package it depends on.
fn closure(name: &str, crates: &BTreeMap<String, (String, Vec<String>)>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![name.to_string()];
    while let Some(n) = todo.pop() {
        if seen.contains(&n) {
            continue;
        }
        let Some((_, deps)) = crates.get(&n) else { continue };
        todo.extend(deps.iter().cloned());
        seen.insert(n);
    }
    seen
}

fn select(changed: &[String], metadata: &Value, fuzz_dir: &Path, root: &Path) -> Result<Vec<String>, String> {
    let all = targets(fuzz_dir)?;
    let changed: Vec<&str> = changed.iter().map(|c| c.trim()).filter(|c| !c.is_empty()).collect();
    if changed.is_empty() {
        return Ok(all.into_keys().collect());
    }
    let crates = crate_dirs(metadata, root)?;
    let mut picked = BTreeSet::new();
    for (t, pkg) in &all {
        let mut dirs: Vec<String> = closure(pkg, &crates).iter().map(|p| format!("{}/", crates[p].0)).collect();
        dirs.extend(EMBEDS.iter().filter(|(e, _)| e == t).map(|(_, d)| d.to_string()));
        let own = [format!("fuzz/fuzz_targets/{t}.rs"), format!("fuzz/corpus/{t}/")];
        for c in &changed {
            let hit = if EVERY_TARGET.contains(c) || c.starts_with("vendor/") {
                true
            } else if c.starts_with("fuzz/fuzz_targets/") || c.starts_with("fuzz/corpus/") {
                own.iter().any(|o| c.starts_with(o.as_str()))
            } else if c.starts_with("fuzz/") {
                !c.ends_with(".md") && !NO_TARGET.iter().any(|n| c.starts_with(n))
            } else {
                dirs.iter().any(|d| c.starts_with(d.as_str()))
            };
            if hit {
                picked.insert(t.clone());
            }
        }
    }
    Ok(picked.into_iter().collect())
}

/// The list as Python's json.dumps wrote it: `["a", "b"]`.
fn json_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| Value::from(s.as_str()).to_string()).collect();
    format!("[{}]", quoted.join(", "))
}

/// The cases the workflow runs before trusting the selection.
fn self_test() -> Result<(), String> {
    let tmp = TempDir::try_new("fuzz-targets").map_err(|e| format!("temporary directory: {e}"))?;
    let root = &tmp.0;
    let fuzz = root.join("fuzz");
    let write = |name: &str, text: &str| -> Result<(), String> {
        let path = fuzz.join("fuzz_targets").join(name);
        std::fs::create_dir_all(path.parent().unwrap_or(&fuzz)).map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    write("pem.rs", "fuzz_target!(|d: &[u8]| aegisq_discovery::fuzz::fuzz_pem(d));")?;
    write("ssh.rs", "fuzz_target!(|d: &[u8]| aegisq_probe::fuzz::fuzz_ssh_server(d));")?;
    write("rules.rs", "fuzz_target!(|d: &[u8]| aegisq_policy::fuzz::fuzz_rules(d));")?;
    let pkg = |name: &str, deps: &[&str]| {
        let mut d: Vec<Value> =
            deps.iter().map(|d| serde_json::json!({"name": d, "path": root.join("crates").join(d).to_string_lossy()})).collect();
        d.push(serde_json::json!({"name": "serde"}));
        serde_json::json!({
            "name": name,
            "manifest_path": root.join("crates").join(name).join("Cargo.toml").to_string_lossy(),
            "dependencies": d,
        })
    };
    let mut meta = serde_json::json!({"packages": [
        pkg("aegisq-core", &[]),
        pkg("aegisq-discovery", &["aegisq-core"]),
        pkg("aegisq-probe", &["aegisq-core", "aegisq-discovery"]),
        pkg("aegisq-policy", &["aegisq-core"]),
    ]});
    let all = ["pem", "rules", "ssh"];
    let cases: &[(&[&str], &[&str])] = &[
        (&[], &all),
        (&["README.md"], &[]),
        (&["crates/aegisq-core/src/lib.rs"], &all),
        (&["crates/aegisq-discovery/src/material.rs"], &["pem", "ssh"]),
        (&["crates/aegisq-probe/src/ssh.rs"], &["ssh"]),
        (&["crates/aegisq-policy/src/rules.rs"], &["rules"]),
        (&["crates/aegisq-policyx/src/a.rs"], &[]),
        (&["vendor/hcl-edit/src/lib.rs"], &all),
        (&["vendored/a.rs"], &[]),
        (&["fuzz/corpus/ssh/seed-x"], &["ssh"]),
        (&["fuzz/fuzz_targets/pem.rs"], &["pem"]),
        (&["fuzz/README.md"], &[]),
        (&["fuzz/STATUS.md", "fuzz/ledger.py", "fuzz/ledgers/local-20261208T000000Z.json", "fuzz/WORKERS.toml"], &[]),
        (&["fuzz/other-file.txt"], &all),
        (&["fuzz/Cargo.lock"], &all),
        (&["Cargo.lock"], &all),
        (&["rust-toolchain.toml"], &all),
        (&["docs/ARCHITECTURE.md", "crates/aegisq-policy/src/fuzz.rs"], &["rules"]),
    ];
    let strings = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    for (changed, want) in cases {
        let got = select(&strings(changed), &meta, &fuzz, root)?;
        if got != strings(want) {
            return Err(format!("{changed:?}: got {got:?}, want {want:?}"));
        }
    }
    // A file a target embeds from outside its crate (EMBEDS).
    write("attest_verify.rs", "fuzz_target!(|d: &[u8]| aegisq_report::fuzz::fuzz_attest_verify(d));")?;
    if let Some(p) = meta.get_mut("packages").and_then(Value::as_array_mut) {
        p.push(pkg("aegisq-report", &["aegisq-core"]));
    }
    let got = select(&strings(&["crates/aegisq-cli/tests/fixtures/signing/before.json"]), &meta, &fuzz, root)?;
    if got != ["attest_verify"] {
        return Err(format!("embeds: got {got:?}"));
    }
    // A target whose file names no entry point stops the selection.
    write("broken.rs", "fuzz_target!(|d: &[u8]| other::fuzz::f(d));")?;
    match select(&[], &meta, &fuzz, root) {
        Err(e) if e.contains("no aegisq_<crate>::fuzz:: entry point") => Ok(()),
        other => Err(format!("a target without an entry point: got {other:?}")),
    }
}

/// The crates `fuzz/Cargo.lock` resolves to a version the workspace's
/// `Cargo.lock` does not hold, as `name: fuzz version (workspace: versions)`.
/// Crates only the fuzz harness uses (libfuzzer-sys, arbitrary) are not
/// compared. An empty list means the fuzz binaries are built from the same
/// dependency versions as the shipped crates.
pub fn lock_drift(workspace_lock: &str, fuzz_lock: &str) -> Result<Vec<String>, String> {
    fn versions(lock: &str, which: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
        let doc: toml::Value = toml::from_str(lock).map_err(|e| format!("{which} Cargo.lock: {e}"))?;
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in doc.get("package").and_then(toml::Value::as_array).ok_or(format!("{which} Cargo.lock has no [[package]]"))? {
            let field = |k: &str| p.get(k).and_then(toml::Value::as_str).ok_or(format!("{which} Cargo.lock: a package without {k}"));
            out.entry(field("name")?.to_string()).or_default().insert(field("version")?.to_string());
        }
        Ok(out)
    }
    let ws = versions(workspace_lock, "workspace")?;
    let mut drift = Vec::new();
    for (name, fuzz_versions) in versions(fuzz_lock, "fuzz")? {
        let Some(ws_versions) = ws.get(&name) else { continue };
        for v in fuzz_versions.difference(ws_versions) {
            let held: Vec<&str> = ws_versions.iter().map(String::as_str).collect();
            drift.push(format!("{name}: {v} (workspace: {})", held.join(", ")));
        }
    }
    Ok(drift)
}

pub fn main(args: Vec<String>) -> u8 {
    if args == ["--self-test"] {
        return match self_test() {
            Ok(()) => {
                println!("fuzz-targets: self-test passed");
                0
            }
            Err(e) => {
                eprintln!("fuzz-targets: self-test failed: {e}");
                1
            }
        };
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return 0;
    }
    let every = args.iter().any(|a| a == "--all");
    let rest: Vec<&String> = args.iter().filter(|a| *a != "--all").collect();
    let [metadata] = rest.as_slice() else {
        eprintln!("{USAGE}");
        return 2;
    };
    if metadata.starts_with('-') {
        eprintln!("error: unknown option {metadata}\n{USAGE}");
        return 2;
    }
    let run = || -> Result<Vec<String>, String> {
        let raw = read_capped(Path::new(metadata.as_str()), MAX_INPUT)?;
        let meta: Value = serde_json::from_slice(&raw).map_err(|e| format!("{metadata}: {e}"))?;
        let mut changed = Vec::new();
        if !every {
            let mut text = String::new();
            std::io::stdin().take(MAX_INPUT + 1).read_to_string(&mut text).map_err(|e| format!("stdin: {e}"))?;
            if text.len() as u64 > MAX_INPUT {
                return Err(format!("stdin is larger than {MAX_INPUT} bytes"));
            }
            changed = text.lines().map(str::to_string).collect();
        }
        let root = repo();
        select(&changed, &meta, &root.join("fuzz"), &root)
    };
    match run() {
        Ok(list) => {
            println!("{}", json_list(&list));
            0
        }
        Err(e) => {
            eprintln!("fuzz-targets: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(pkgs: &[(&str, &str)]) -> String {
        pkgs.iter().map(|(n, v)| format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n\n")).collect()
    }

    #[test]
    fn lock_drift_names_each_shared_crate_at_another_version() {
        let ws = lock(&[("serde", "1.0.230"), ("ecdsa", "0.17.1"), ("rand_core", "0.6.4"), ("rand_core", "0.9.3")]);
        let fuzz = lock(&[("serde", "1.0.229"), ("ecdsa", "0.17.1"), ("rand_core", "0.9.3"), ("libfuzzer-sys", "0.4.10")]);
        assert_eq!(lock_drift(&ws, &fuzz).unwrap(), ["serde: 1.0.229 (workspace: 1.0.230)"]);
        assert_eq!(lock_drift(&ws, &ws).unwrap(), Vec::<String>::new());
        assert!(lock_drift("not toml [", &fuzz).is_err());
        assert!(lock_drift(&ws, "[[package]]\nname = \"x\"\n").is_err());
    }

    #[test]
    fn the_committed_fuzz_lock_does_not_drift_from_the_workspace() {
        let read = |p: &str| std::fs::read_to_string(repo().join(p)).unwrap();
        assert_eq!(lock_drift(&read("Cargo.lock"), &read("fuzz/Cargo.lock")).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_self_test_passes() {
        self_test().unwrap();
    }

    #[test]
    fn entry_points_are_found_as_the_python_regex_found_them() {
        assert_eq!(entry_point("x aegisq_policy::fuzz::f").as_deref(), Some("aegisq_policy"));
        assert_eq!(entry_point("aegisq_a_b::fuzz::f").as_deref(), Some("aegisq_a_b"));
        // A word character before it, or nothing after the underscore, is no match.
        assert_eq!(entry_point("xaegisq_policy::fuzz::f"), None);
        assert_eq!(entry_point("aegisq_::fuzz::f"), None);
        assert_eq!(entry_point("aegisq_Policy::fuzz::f"), None);
        assert_eq!(entry_point("aegisq_policy::other::f"), None);
        // The first match wins.
        assert_eq!(entry_point("aegisq_x::y aegisq_b::fuzz:: aegisq_c::fuzz::").as_deref(), Some("aegisq_b"));
    }

    #[test]
    fn every_real_target_has_an_entry_point_and_a_workspace_crate() {
        let root = repo();
        let all = targets(&root.join("fuzz")).unwrap();
        assert!(!all.is_empty());
        for pkg in all.values() {
            assert!(root.join("crates").join(pkg).join("Cargo.toml").is_file(), "{pkg}");
        }
    }

    #[test]
    fn the_output_is_a_json_list() {
        assert_eq!(json_list(&["a".into(), "b".into()]), r#"["a", "b"]"#);
        assert_eq!(json_list(&[]), "[]");
    }
}
