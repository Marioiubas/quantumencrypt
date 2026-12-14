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
use std::path::Path;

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
    /// A `MANIFEST.json` was there, and every set is listed in it with its
    /// SHA-256 (AQ-15). Without one, nothing ties the sets to a source.
    pub manifest_checked: bool,
}

/// Load every `*.json` vector set in a directory (a file holding
/// `internalProjection.json` content). Other JSON files, such as
/// `MANIFEST.json`, are reported as errors only if they look like vector sets.
///
/// With a `MANIFEST.json` in the directory, every set must be listed under
/// `sets.<file stem>` with its SHA-256 as `sha256` (or `trimmed_sha256`, as
/// in the embedded manifest), and the file must match it.
pub fn load_dir(dir: &Path) -> Result<Loaded, String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("reading {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort();
    let manifest = match std::fs::read_to_string(dir.join("MANIFEST.json")) {
        Ok(text) => {
            Some(serde_json::from_str::<serde_json::Value>(&text).map_err(|e| format!("{}: {e}", dir.join("MANIFEST.json").display()))?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("reading {}: {e}", dir.join("MANIFEST.json").display())),
    };
    let mut out = Vec::new();
    for path in entries {
        let s = std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if !s.contains("\"testGroups\"") {
            continue;
        }
        if let Some(m) = &manifest {
            check_listed(m, &path, s.as_bytes())?;
        }
        let set = VectorSet::from_json(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        out.push((path.display().to_string(), set));
    }
    if out.is_empty() {
        return Err(format!("{} holds no ACVP vector sets (*.json with testGroups)", dir.display()));
    }
    Ok(Loaded { sets: out, manifest_checked: manifest.is_some() })
}

/// `path` is listed in the manifest with the SHA-256 of `bytes`.
fn check_listed(manifest: &serde_json::Value, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let entry = &manifest["sets"][&stem];
    let want = entry["sha256"]
        .as_str()
        .or_else(|| entry["trimmed_sha256"].as_str())
        .ok_or_else(|| format!("{} is not listed in MANIFEST.json with a sha256", path.display()))?;
    let got: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if !want.eq_ignore_ascii_case(&got) {
        return Err(format!("{} does not match MANIFEST.json (sha256 {got}, listed {want})", path.display()));
    }
    Ok(())
}
