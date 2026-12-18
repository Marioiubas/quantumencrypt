//! `cargo xtask acvp-vectors`: fetch NIST ACVP test vectors at a pinned
//! commit, and trim them for the repository (formerly scripts/acvp_vectors.py).
//!
//! ```text
//! cargo xtask acvp-vectors fetch --out /tmp/acvp [--manifest crates/aegisq-bench/vectors/MANIFEST.json]
//! cargo xtask acvp-vectors trim --src /tmp/acvp --out crates/aegisq-bench/vectors
//! ```
//!
//! `fetch` downloads `internalProjection.json` (prompts and expected results
//! in one file) for each vector set and checks its SHA-256 against the
//! manifest when one is given; a mismatch fails before the file is written.
//! `trim` keeps a few test cases per test group, chosen deterministically
//! (smallest first, keeping both valid and invalid cases where a group has
//! them, and an empty-context case where it has one), and writes
//! MANIFEST.json describing exactly what was kept. SLH-DSA's small ('s')
//! parameter sets are slow to sign with, so each SLH-DSA vector set keeps
//! only one 's' case per hash family (see `select`); its fast ('f') groups
//! are trimmed like every other group. Trimming never changes a value and
//! never touches the network; its output is byte-identical to the Python
//! script's.
//!
//! Run the full sets with: aegisq bench kat --vectors /tmp/acvp
//!
//! Exit status: 0 done; 1 on a failed download, a digest mismatch or an
//! unreadable set; 2 on a usage error.

use std::collections::BTreeSet;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::common::{hex, read_capped, split_flag};
use crate::fetch::https_get;
use crate::pyjson::{self, Style, COMPACT, DEFAULT, J};

const USAGE: &str = "usage: cargo xtask acvp-vectors fetch --out DIR [--commit SHA] [--manifest MANIFEST.json]
       cargo xtask acvp-vectors trim --src DIR --out DIR";

const REPO: &str = "https://github.com/usnistgov/ACVP-Server";
const COMMIT: &str = "c719d09ba78c58c8a2083f0967c23fafb2e088bc";
const MAX_SET: u64 = 256 << 20;

/// Vector set -> test cases kept per group when trimming.
const SETS: [(&str, usize); 8] = [
    ("ML-KEM-keyGen-FIPS203", 3),
    ("ML-KEM-encapDecap-FIPS203", 3),
    ("ML-DSA-keyGen-FIPS204", 2),
    ("ML-DSA-sigGen-FIPS204", 1),
    ("ML-DSA-sigVer-FIPS204", 2),
    ("SLH-DSA-keyGen-FIPS205", 2),
    ("SLH-DSA-sigGen-FIPS205", 1),
    ("SLH-DSA-sigVer-FIPS205", 2),
];

const SELECTION: &str = "per test group: smallest cases first, keeping a valid and an invalid case where the group has both, \
and an empty-context case where the group has one; for SLH-DSA, every fast ('f') group is trimmed that way, \
and of the small ('s') groups only the first non-pre-hash group of each hash family (SHA2, SHAKE) is kept, \
with one case (a valid one where the group has testPassed)";

fn raw_url(commit: &str, name: &str) -> String {
    format!("https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{name}/internalProjection.json")
}

fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// A commit is a hex object name; anything else could change the URL's path.
fn valid_commit(c: &str) -> bool {
    (7..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_hexdigit())
}

fn fetch(out: &Path, commit: &str, manifest: Option<&Path>) -> Result<(), String> {
    if !valid_commit(commit) {
        return Err(format!("--commit {commit:?} is not a hex commit id"));
    }
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut expected: Vec<(String, String)> = Vec::new();
    if let Some(m) = manifest {
        let doc = pyjson::parse(&read_capped(m, MAX_SET)?).map_err(|e| format!("{}: {e}", m.display()))?;
        let pinned = doc.get("source").and_then(|s| s.get("commit")).and_then(J::as_str).unwrap_or("");
        if pinned != commit {
            return Err(format!("manifest pins commit {pinned}, not {commit}"));
        }
        if let Some(J::Obj(sets)) = doc.get("sets") {
            for (name, s) in sets {
                let digest =
                    s.get("source_sha256").and_then(J::as_str).ok_or_else(|| format!("{}: {name} has no source_sha256", m.display()))?;
                expected.push((name.clone(), digest.to_string()));
            }
        }
    }
    for (name, _) in SETS {
        let data = https_get(&raw_url(commit, name), MAX_SET)?;
        let digest = sha256(&data);
        if let Some((_, want)) = expected.iter().find(|(n, _)| n == name) {
            if *want != digest {
                return Err(format!("{name}: SHA-256 {digest} does not match the manifest ({want})"));
            }
        }
        let path = out.join(format!("{name}.json"));
        std::fs::write(&path, &data).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{name}: {} bytes, sha256 {digest}", data.len());
    }
    Ok(())
}

fn tc_id(t: &J) -> i128 {
    t.get("tcId").and_then(J::as_i128).unwrap_or(i128::MIN)
}

/// Indices of `tests`, smallest case (as `json.dumps(t, sort_keys=True)`)
/// first, then by tcId.
fn ranked(tests: &[J]) -> Vec<usize> {
    let size: Vec<usize> = tests.iter().map(|t| pyjson::dumps(t, Style { sort_keys: true, ..DEFAULT }).len()).collect();
    let mut idx: Vec<usize> = (0..tests.len()).collect();
    idx.sort_by_key(|&i| (size[i], tc_id(&tests[i])));
    idx
}

fn test_passed(t: &J) -> Option<bool> {
    match t.get("testPassed") {
        Some(J::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// Smallest cases first; where tests carry testPassed, keep both outcomes;
/// where some cases have an empty context string, keep one of them too (some
/// providers, such as aws-lc-rs, can only verify with an empty context).
fn pick(tests: Vec<J>, n: usize) -> Vec<J> {
    let ranked = ranked(&tests);
    let mut chosen: Vec<usize> = Vec::new();
    if tests.iter().any(|t| t.get("context").is_some_and(J::truthy)) {
        if let Some(&e) = ranked.iter().find(|&&i| tests[i].get("context") == Some(&J::Str(String::new()))) {
            chosen.push(e);
        }
    }
    if tests.iter().any(|t| t.get("testPassed").is_some()) {
        for want in [true, false] {
            let hit = ranked.iter().copied().find(|&i| test_passed(&tests[i]) == Some(want));
            if let Some(h) = hit {
                if !chosen.contains(&h) && !chosen.iter().any(|&c| test_passed(&tests[c]) == Some(want)) {
                    chosen.push(h);
                }
            }
        }
    }
    for &i in &ranked {
        if chosen.len() >= n {
            break;
        }
        if !chosen.contains(&i) {
            chosen.push(i);
        }
    }
    chosen.sort_by_key(|&i| tc_id(&tests[i]));
    let mut tests: Vec<Option<J>> = tests.into_iter().map(Some).collect();
    chosen.into_iter().filter_map(|i| tests[i].take()).collect()
}

/// The smallest case; a valid one where the group has testPassed.
fn pick_one_small(tests: Vec<J>) -> Vec<J> {
    let mut ranked = ranked(&tests);
    if tests.iter().any(|t| t.get("testPassed").is_some()) {
        let valid: Vec<usize> = ranked.iter().copied().filter(|&i| test_passed(&tests[i]) == Some(true)).collect();
        if !valid.is_empty() {
            ranked = valid;
        }
    }
    let mut tests: Vec<Option<J>> = tests.into_iter().map(Some).collect();
    ranked.into_iter().take(1).filter_map(|i| tests[i].take()).collect()
}

/// Trim a vector set and return it. Groups left with no case (SLH-DSA 's'
/// groups beyond one per hash family) are dropped.
fn select(mut doc: J, n: usize) -> Result<J, String> {
    let Some(J::Arr(groups)) = doc.get_mut("testGroups").map(std::mem::take) else {
        return Err("no testGroups list".into());
    };
    let mut families = BTreeSet::new();
    let mut kept = Vec::new();
    for mut g in groups {
        let set = g.get("parameterSet").and_then(J::as_str).ok_or("a test group without a parameterSet")?.to_string();
        let tests = match g.get_mut("tests").map(std::mem::take) {
            Some(J::Arr(t)) => t,
            _ => return Err(format!("{set}: a test group without a tests list")),
        };
        if set.starts_with("SLH-DSA-") && set.ends_with('s') {
            let family = set.split('-').nth(2).unwrap_or("").to_string();
            if families.contains(&family) || g.get("preHash") == Some(&J::Str("preHash".into())) {
                continue;
            }
            families.insert(family);
            g.set("tests", J::Arr(pick_one_small(tests)));
        } else {
            g.set("tests", J::Arr(pick(tests, n)));
        }
        kept.push(g);
    }
    doc.set("testGroups", J::Arr(kept));
    Ok(doc)
}

fn s(v: &str) -> J {
    J::Str(v.to_string())
}

fn trim(src: &Path, out: &Path, sets: &[(&str, usize)]) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut entries = Vec::new();
    let mut total = 0;
    for &(name, n) in sets {
        let raw = read_capped(&src.join(format!("{name}.json")), MAX_SET)?;
        let doc = select(pyjson::parse(&raw).map_err(|e| format!("{name}: {e}"))?, n).map_err(|e| format!("{name}: {e}"))?;
        let mut kept = Vec::new();
        let mut cases = 0;
        for g in doc.get("testGroups").and_then(J::as_array).into_iter().flatten() {
            let tg = match g.get("tgId") {
                Some(J::Str(x)) => x.clone(),
                Some(J::Int(i)) => i.to_string(),
                Some(J::UInt(u)) => u.to_string(),
                _ => return Err(format!("{name}: a test group without a tgId")),
            };
            let ids: Vec<J> = g
                .get("tests")
                .and_then(J::as_array)
                .into_iter()
                .flatten()
                .map(|t| t.get("tcId").cloned().ok_or_else(|| format!("{name}: a test without a tcId")))
                .collect::<Result<_, _>>()?;
            cases += ids.len();
            kept.push((tg, J::Arr(ids)));
        }
        let text = pyjson::dumps(&doc, COMPACT) + "\n";
        let path = out.join(format!("{name}.json"));
        std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
        total += text.len();
        entries.push((
            name.to_string(),
            J::Obj(vec![
                ("source_sha256".into(), s(&sha256(&raw))),
                ("trimmed_sha256".into(), s(&sha256(text.as_bytes()))),
                ("per_group".into(), J::Int(n as i64)),
                ("kept_tcIds".into(), J::Obj(kept)),
            ]),
        ));
        println!("{name}: kept {cases} cases, {} bytes", text.len());
    }
    let manifest = J::Obj(vec![
        (
            "source".into(),
            J::Obj(vec![
                ("repository".into(), s(REPO)),
                ("commit".into(), s(COMMIT)),
                ("file".into(), s("gen-val/json-files/<set>/internalProjection.json")),
            ]),
        ),
        ("notice".into(), s("Trimmed by AegisQ: only the test cases listed here were kept; no values were changed. See NOTICE.md.")),
        ("selection".into(), s(SELECTION)),
        ("sets".into(), J::Obj(entries)),
    ]);
    let path = out.join("MANIFEST.json");
    std::fs::write(&path, pyjson::dumps(&manifest, Style { indent: Some(1), ..DEFAULT }) + "\n")
        .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("total {total} bytes");
    Ok(())
}

pub fn main(args: Vec<String>) -> u8 {
    let usage = |msg: &str| {
        eprintln!("error: {msg}\n{USAGE}");
        2
    };
    let Some((cmd, rest)) = args.split_first() else { return usage("a command is required") };
    if cmd == "-h" || cmd == "--help" || rest.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return 0;
    }
    let allowed: &[&str] = match cmd.as_str() {
        "fetch" => &["--out", "--commit", "--manifest"],
        "trim" => &["--src", "--out"],
        other => return usage(&format!("unknown command {other}")),
    };
    let mut opts: Vec<(String, String)> = Vec::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(arg);
        if !allowed.contains(&flag.as_str()) {
            return usage(&format!("unrecognized argument: {arg}"));
        }
        let Some(value) = inline.or_else(|| it.next().cloned()) else { return usage(&format!("{flag} expects a value")) };
        opts.retain(|(f, _)| *f != flag);
        opts.push((flag, value));
    }
    let opt = |f: &str| opts.iter().find(|(k, _)| k == f).map(|(_, v)| v.clone());
    let result = match cmd.as_str() {
        "fetch" => {
            let Some(out) = opt("--out") else { return usage("fetch needs --out") };
            let commit = opt("--commit").unwrap_or_else(|| COMMIT.into());
            fetch(Path::new(&out), &commit, opt("--manifest").as_deref().map(Path::new))
        }
        _ => {
            let (Some(src), Some(out)) = (opt("--src"), opt("--out")) else { return usage("trim needs --src and --out") };
            trim(Path::new(&src), Path::new(&out), &SETS)
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("acvp-vectors: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{repo, TempDir};

    const FAMILIES: [&str; 2] = ["SHA2", "SHAKE"];

    fn case(tc: i64, size: usize, extra: Vec<(&str, J)>) -> J {
        let mut v = vec![("tcId".to_string(), J::Int(tc)), ("message".to_string(), s(&"ab".repeat(size)))];
        v.extend(extra.into_iter().map(|(k, x)| (k.to_string(), x)));
        J::Obj(v)
    }

    /// A synthetic SLH-DSA vector set shaped like the ACVP files.
    fn slh_set(mode: &str) -> J {
        let mut groups = Vec::new();
        let (mut tg, mut tc) = (0, 0);
        for speed in ["f", "s"] {
            for fam in FAMILIES {
                for level in ["128", "192", "256"] {
                    let variants: Vec<Vec<(&str, &str)>> = if mode == "keyGen" {
                        vec![vec![]]
                    } else {
                        vec![
                            vec![("preHash", "preHash"), ("signatureInterface", "external")],
                            vec![("preHash", "pure"), ("signatureInterface", "external")],
                            vec![("preHash", "none"), ("signatureInterface", "internal")],
                        ]
                    };
                    for v in variants {
                        tg += 1;
                        let mut tests = Vec::new();
                        for i in 0..6 {
                            tc += 1;
                            let extra = if mode == "sigVer" { vec![("testPassed", J::Bool(i % 2 == 0))] } else { vec![] };
                            tests.push(case(tc, 10 - i as usize, extra));
                        }
                        let mut g = vec![
                            ("tgId".to_string(), J::Int(tg)),
                            ("testType".to_string(), s("AFT")),
                            ("parameterSet".to_string(), s(&format!("SLH-DSA-{fam}-{level}{speed}"))),
                            ("tests".to_string(), J::Arr(tests)),
                        ];
                        g.extend(v.into_iter().map(|(k, x)| (k.to_string(), s(x))));
                        groups.push(J::Obj(g));
                    }
                }
            }
        }
        J::Obj(vec![
            ("algorithm".into(), s("SLH-DSA")),
            ("mode".into(), s(mode)),
            ("revision".into(), s("FIPS205")),
            ("testGroups".into(), J::Arr(groups)),
        ])
    }

    fn groups(doc: &J) -> &Vec<J> {
        doc.get("testGroups").and_then(J::as_array).unwrap()
    }

    fn pset(g: &J) -> &str {
        g.get("parameterSet").and_then(J::as_str).unwrap()
    }

    fn ntests(g: &J) -> usize {
        g.get("tests").and_then(J::as_array).unwrap().len()
    }

    #[test]
    fn every_fast_group_keeps_its_cases() {
        for mode in ["keyGen", "sigGen", "sigVer"] {
            let doc = slh_set(mode);
            let out = select(doc.clone(), 2).unwrap();
            let fast_in: Vec<&J> = groups(&doc).iter().filter(|g| pset(g).ends_with('f')).map(|g| g.get("tgId").unwrap()).collect();
            let fast_out: Vec<&J> = groups(&out).iter().filter(|g| pset(g).ends_with('f')).collect();
            assert_eq!(fast_out.iter().map(|g| g.get("tgId").unwrap()).collect::<Vec<_>>(), fast_in, "{mode}");
            assert!(fast_out.iter().all(|g| ntests(g) == 2), "{mode}");
        }
    }

    #[test]
    fn one_small_case_per_hash_family() {
        for mode in ["keyGen", "sigGen", "sigVer"] {
            let out = select(slh_set(mode), 1).unwrap();
            let small: Vec<&J> = groups(&out).iter().filter(|g| pset(g).ends_with('s')).collect();
            let mut fams: Vec<&str> = small.iter().map(|g| pset(g).split('-').nth(2).unwrap()).collect();
            fams.sort();
            assert_eq!(fams, FAMILIES, "{mode}");
            for g in small {
                assert_eq!(ntests(g), 1);
                assert_ne!(g.get("preHash"), Some(&s("preHash")));
                // The first such group of its family: the cheapest level.
                assert!(pset(g).ends_with("-128s"), "{mode} {}", pset(g));
            }
        }
    }

    #[test]
    fn the_small_sigver_case_is_a_valid_signature() {
        let out = select(slh_set("sigVer"), 2).unwrap();
        for g in groups(&out).iter().filter(|g| pset(g).ends_with('s')) {
            assert_eq!(test_passed(&g.get("tests").and_then(J::as_array).unwrap()[0]), Some(true));
        }
    }

    #[test]
    fn values_are_never_changed() {
        for mode in ["keyGen", "sigGen", "sigVer"] {
            let doc = slh_set(mode);
            let out = select(doc.clone(), 2).unwrap();
            let originals: Vec<&J> = groups(&doc).iter().flat_map(|g| g.get("tests").and_then(J::as_array).unwrap()).collect();
            for t in groups(&out).iter().flat_map(|g| g.get("tests").and_then(J::as_array).unwrap()) {
                assert!(originals.contains(&t), "{mode}: {t:?}");
            }
        }
    }

    #[test]
    fn ml_sets_keep_every_group() {
        let gs = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let tg = i as i64 + 1;
                J::Obj(vec![
                    ("tgId".into(), J::Int(tg)),
                    ("testType".into(), s("AFT")),
                    ("parameterSet".into(), s(p)),
                    ("tests".into(), J::Arr((0..4).map(|k| case(tg * 10 + k, 5 - k as usize, vec![])).collect())),
                ])
            })
            .collect();
        let out = select(J::Obj(vec![("testGroups".into(), J::Arr(gs))]), 2).unwrap();
        assert_eq!(groups(&out).iter().map(ntests).collect::<Vec<_>>(), [2, 2, 2]);
    }

    #[test]
    fn pick_keeps_both_outcomes_and_an_empty_context() {
        let tests = vec![
            case(1, 1, vec![("testPassed", J::Bool(true)), ("context", s("aa"))]),
            case(2, 2, vec![("testPassed", J::Bool(true)), ("context", s(""))]),
            case(3, 9, vec![("testPassed", J::Bool(false)), ("context", s("bb"))]),
            case(4, 1, vec![("testPassed", J::Bool(true)), ("context", s("cc"))]),
        ];
        let ids: Vec<i128> = pick(tests, 3).iter().map(tc_id).collect();
        assert_eq!(ids, [1, 2, 3]);
    }

    #[test]
    fn trim_writes_a_manifest() {
        let src = TempDir::new("acvp-src");
        let dst = TempDir::new("acvp-dst");
        std::fs::write(src.0.join("SLH-DSA-sigGen-FIPS205.json"), pyjson::dumps(&slh_set("sigGen"), DEFAULT)).unwrap();
        trim(&src.0, &dst.0, &[("SLH-DSA-sigGen-FIPS205", 1)]).unwrap();
        let m = pyjson::parse(&std::fs::read(dst.0.join("MANIFEST.json")).unwrap()).unwrap();
        let Some(J::Obj(kept)) = m.get("sets").and_then(|x| x.get("SLH-DSA-sigGen-FIPS205")).and_then(|x| x.get("kept_tcIds")) else {
            panic!("no kept_tcIds")
        };
        let out = pyjson::parse(&std::fs::read(dst.0.join("SLH-DSA-sigGen-FIPS205.json")).unwrap()).unwrap();
        let want: Vec<String> = groups(&out).iter().map(|g| dumps_int(g.get("tgId").unwrap())).collect();
        assert_eq!(kept.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), want);
        // 6 'f' levels x 3 interfaces, plus 2 's'.
        assert_eq!(kept.iter().map(|(_, v)| v.as_array().unwrap().len()).sum::<usize>(), 18 + 2);
    }

    fn dumps_int(v: &J) -> String {
        pyjson::dumps(v, COMPACT)
    }

    /// The committed subset is what trimming its recorded sources gives:
    /// re-trimming the committed files must keep every case (they were
    /// chosen by this rule) and every value.
    #[test]
    fn the_committed_subset_is_a_fixed_point() {
        let dir = repo().join("crates/aegisq-bench/vectors");
        let tmp = TempDir::new("acvp-fixed");
        trim(&dir, &tmp.0, &SETS).unwrap();
        for (name, _) in SETS {
            let file = format!("{name}.json");
            assert_eq!(std::fs::read(dir.join(&file)).unwrap(), std::fs::read(tmp.0.join(&file)).unwrap(), "{name}");
        }
    }

    #[test]
    fn the_pinned_commit_and_urls_are_the_manifests() {
        let m = pyjson::parse(&std::fs::read(repo().join("crates/aegisq-bench/vectors/MANIFEST.json")).unwrap()).unwrap();
        assert_eq!(m.get("source").and_then(|x| x.get("commit")).and_then(J::as_str), Some(COMMIT));
        assert_eq!(m.get("selection").and_then(J::as_str), Some(SELECTION));
        let Some(J::Obj(sets)) = m.get("sets") else { panic!("no sets") };
        assert_eq!(sets.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), SETS.map(|(n, _)| n));
        assert!(raw_url(COMMIT, SETS[0].0).starts_with("https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09b"));
        assert!(valid_commit(COMMIT));
        assert!(!valid_commit("../main") && !valid_commit("abc") && !valid_commit(&"a".repeat(65)));
    }

    #[test]
    fn fetch_refuses_a_commit_the_manifest_does_not_pin_before_any_download() {
        let tmp = TempDir::new("acvp-fetch");
        let manifest = repo().join("crates/aegisq-bench/vectors/MANIFEST.json");
        let err = fetch(&tmp.0, &"0".repeat(40), Some(&manifest)).unwrap_err();
        assert!(err.contains("manifest pins commit"), "{err}");
        let err = fetch(&tmp.0, "not-a-commit", None).unwrap_err();
        assert!(err.contains("not a hex commit id"), "{err}");
    }
}
