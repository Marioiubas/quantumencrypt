//! AegisQ Bench: known-answer tests for post-quantum providers.
//!
//! Runs NIST ACVP vector sets (`internalProjection.json`) for ML-KEM
//! (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) against
//! cryptographic providers through the [`provider::Provider`] trait. A
//! trimmed, provenance-pinned subset of the vectors is embedded (see
//! `vectors/NOTICE.md` and `MANIFEST.json`); full sets can be loaded from a
//! directory.
//!
//! [`measure`] backs `aegisq bench sizes`: it cross-checks the published
//! key, ciphertext and signature sizes against the providers' output and
//! counts the bytes of TLS 1.3 handshakes per key-exchange group.
//!
//! Passing known-answer tests shows an implementation computes the right
//! outputs for these inputs. It is not FIPS 140-3 validation, and says
//! nothing about side channels or how the provider is used.

#![forbid(unsafe_code)]

pub mod acvp;
#[doc(hidden)]
pub mod fuzz;
pub mod hex;
pub mod kat;
pub mod measure;
pub mod provider;
pub mod providers;
pub mod schema;
pub mod text;

use acvp::VectorSet;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The embedded vector sets: (file name, JSON).
pub const EMBEDDED: &[(&str, &str)] = &[
    ("ML-KEM-keyGen-FIPS203.json", include_str!("../vectors/ML-KEM-keyGen-FIPS203.json")),
    ("ML-KEM-encapDecap-FIPS203.json", include_str!("../vectors/ML-KEM-encapDecap-FIPS203.json")),
    ("ML-DSA-keyGen-FIPS204.json", include_str!("../vectors/ML-DSA-keyGen-FIPS204.json")),
    ("ML-DSA-sigGen-FIPS204.json", include_str!("../vectors/ML-DSA-sigGen-FIPS204.json")),
    ("ML-DSA-sigVer-FIPS204.json", include_str!("../vectors/ML-DSA-sigVer-FIPS204.json")),
    ("SLH-DSA-keyGen-FIPS205.json", include_str!("../vectors/SLH-DSA-keyGen-FIPS205.json")),
    ("SLH-DSA-sigGen-FIPS205.json", include_str!("../vectors/SLH-DSA-sigGen-FIPS205.json")),
    ("SLH-DSA-sigVer-FIPS205.json", include_str!("../vectors/SLH-DSA-sigVer-FIPS205.json")),
];

/// ACVP-Server commit the embedded vectors come from.
pub const EMBEDDED_COMMIT: &str = "c719d09ba78c58c8a2083f0967c23fafb2e088bc";

pub fn embedded() -> Vec<(String, VectorSet)> {
    EMBEDDED
        .iter()
        .map(|(name, json)| {
            let set = VectorSet::from_json(json).unwrap_or_else(|e| panic!("embedded {name}: {e}"));
            (format!("embedded:{name}"), set)
        })
        .collect()
}

/// The vector sets of a directory, and whether they were checked against
/// its `MANIFEST.json`.
#[derive(Debug)]
pub struct Loaded {
    pub sets: Vec<(String, VectorSet)>,
    /// A `MANIFEST.json` was there, every set it lists was loaded with the
    /// SHA-256 it gives, and there was no other set (AQ-15). Without one,
    /// nothing ties the sets to a source.
    pub manifest_checked: bool,
    /// What was not loaded: `*.json` files that do not look like a vector
    /// set, directories that hold `.json` files, and names that end in
    /// `.json` with other letter case. An emptied or damaged set, or one in
    /// the wrong place, looks the same, so a caller names them.
    pub left_out: Vec<PathBuf>,
}

/// Load every `*.json` vector set in a directory (a file holding
/// `internalProjection.json` content).
///
/// With a `MANIFEST.json` in the directory, the manifest says which sets
/// there are: each one it lists under `sets.<file stem>`, with its SHA-256 as
/// `sha256` (or `trimmed_sha256`, as in the embedded manifest), must be there
/// and match, and a vector set it does not list is an error. The digest is
/// compared before the file's content decides anything, so a set that was
/// removed or emptied cannot drop out of the run unseen.
pub fn load_dir(dir: &Path) -> Result<Loaded, String> {
    let reading = |e: std::io::Error| format!("reading {}: {e}", dir.display());
    let mut entries = Vec::new();
    let mut left_out = Vec::new();
    let any_case = |p: &Path| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("json"));
    for e in std::fs::read_dir(dir).map_err(reading)? {
        let path = e.map_err(reading)?.path();
        if path.is_dir() {
            // One level: sets are not looked for, only not lost in silence.
            let inside = std::fs::read_dir(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            if inside.filter_map(Result::ok).any(|e| any_case(&e.path())) {
                left_out.push(path);
            }
            continue;
        }
        if path.extension().is_some_and(|x| x == "json") && path.file_name().is_some_and(|n| n != "MANIFEST.json") {
            entries.push(path);
        } else if any_case(&path) && path.extension().is_some_and(|x| x != "json") {
            left_out.push(path);
        }
    }
    let manifest_path = dir.join("MANIFEST.json");
    let manifest = match std::fs::read_to_string(&manifest_path) {
        Ok(text) => Some(listed_sets(&text).map_err(|e| format!("{}: {e}", manifest_path.display()))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("reading {}: {e}", manifest_path.display())),
    };
    entries.sort();
    let mut sets = Vec::new();
    for path in &entries {
        let bytes = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let listed = manifest.as_ref().and_then(|m| m.get(&stem));
        if let Some(want) = listed {
            check_digest(want, path, &bytes)?;
        }
        let text = std::str::from_utf8(&bytes);
        if listed.is_none() {
            if !text.is_ok_and(|s| s.contains("\"testGroups\"")) {
                left_out.push(path.clone());
                continue;
            }
            if manifest.is_some() {
                return Err(format!("{} is not listed in MANIFEST.json with a sha256", path.display()));
            }
        }
        let text = text.map_err(|_| format!("{} is not UTF-8", path.display()))?;
        let set = VectorSet::from_json(text).map_err(|e| format!("{}: {e}", path.display()))?;
        sets.push((path.display().to_string(), set));
    }
    for name in manifest.iter().flat_map(|m| m.keys()) {
        let path = dir.join(format!("{name}.json"));
        if !entries.contains(&path) {
            return Err(format!("{} is listed in MANIFEST.json but is not there", path.display()));
        }
    }
    if sets.is_empty() {
        return Err(format!("{} holds no ACVP vector sets (*.json with testGroups)", dir.display()));
    }
    left_out.sort();
    if let (Some(_), Some(path)) = (&manifest, left_out.iter().find(|p| holds_vectors(p))) {
        return Err(format!("{} looks like a vector set and is not one that MANIFEST.json lists", path.display()));
    }
    Ok(Loaded { sets, manifest_checked: manifest.is_some(), left_out })
}

/// Whether `path`, or a file in it, holds something like a vector set.
fn holds_vectors(path: &Path) -> bool {
    let set = |p: &Path| std::fs::read(p).is_ok_and(|b| b.windows(12).any(|w| w == b"\"testGroups\""));
    match std::fs::read_dir(path) {
        Ok(files) => files.filter_map(Result::ok).any(|e| e.path().is_file() && set(&e.path())),
        Err(_) => set(path),
    }
}

/// The sets a manifest lists: file stem and SHA-256.
fn listed_sets(text: &str) -> Result<BTreeMap<String, String>, String> {
    let m: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let sets = m.get("sets").and_then(|s| s.as_object()).filter(|s| !s.is_empty()).ok_or("lists no vector sets under \"sets\"")?;
    sets.iter()
        .map(|(name, entry)| {
            let sha = entry["sha256"].as_str().or_else(|| entry["trimmed_sha256"].as_str());
            Ok((name.clone(), sha.ok_or_else(|| format!("lists {name} without a sha256"))?.to_string()))
        })
        .collect()
}

/// `bytes`, the content of `path`, has the SHA-256 the manifest gives.
fn check_digest(want: &str, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let got: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if !want.eq_ignore_ascii_case(&got) {
        return Err(format!("{} does not match MANIFEST.json (sha256 {got}, listed {want})", path.display()));
    }
    Ok(())
}
