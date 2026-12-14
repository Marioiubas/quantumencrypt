//! The embedded vectors match their manifest, and directories load.

use aws_lc_rs::digest::{digest, SHA256};
use serde_json::Value;
use std::path::Path;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn embedded_files_match_manifest() {
    let manifest: Value = serde_json::from_str(include_str!("../vectors/MANIFEST.json")).unwrap();
    assert_eq!(manifest["source"]["commit"], aegisq_bench::EMBEDDED_COMMIT);
    let sets = manifest["sets"].as_object().unwrap();
    assert_eq!(sets.len(), aegisq_bench::EMBEDDED.len());
    for (file, json) in aegisq_bench::EMBEDDED {
        let name = file.trim_end_matches(".json");
        let entry = &sets[name];
        assert_eq!(entry["trimmed_sha256"], hex(digest(&SHA256, json.as_bytes()).as_ref()), "{file} differs from MANIFEST.json");
        let set = aegisq_bench::acvp::VectorSet::from_json(json).unwrap();
        let kept: usize = entry["kept_tcIds"].as_object().unwrap().values().map(|v| v.as_array().unwrap().len()).sum();
        assert_eq!(set.cases(), kept, "{file}");
    }
}

#[test]
fn load_dir_reads_vector_sets_and_ignores_other_json() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let loaded = aegisq_bench::load_dir(&dir).unwrap();
    assert!(loaded.manifest_checked, "the vectors directory has a MANIFEST.json");
    let sets = loaded.sets;
    assert_eq!(sets.len(), aegisq_bench::EMBEDDED.len(), "MANIFEST.json is not a vector set");
    assert_eq!(sets.iter().map(|(_, s)| s.cases()).sum::<usize>(), aegisq_bench::embedded().iter().map(|(_, s)| s.cases()).sum::<usize>());
}

#[test]
fn load_dir_rejects_a_directory_without_vector_sets() {
    let dir = std::env::temp_dir().join(format!("aegisq-bench-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("other.json"), "{}").unwrap();
    let err = aegisq_bench::load_dir(&dir).unwrap_err();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(err.contains("holds no ACVP vector sets"), "{err}");
}

#[test]
fn load_dir_reports_a_malformed_vector_set() {
    let dir = std::env::temp_dir().join(format!("aegisq-bench-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("bad.json"), r#"{"testGroups": 3}"#).unwrap();
    let err = aegisq_bench::load_dir(&dir).unwrap_err();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(err.contains("bad.json"), "{err}");
}
