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

/// Load every `*.json` vector set in a directory (a file holding
/// `internalProjection.json` content). Other JSON files, such as
/// `MANIFEST.json`, are reported as errors only if they look like vector sets.
pub fn load_dir(dir: &Path) -> Result<Vec<(String, VectorSet)>, String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("reading {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort();
    let mut out = Vec::new();
    for path in entries {
        let s = std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if !s.contains("\"testGroups\"") {
            continue;
        }
        let set = VectorSet::from_json(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        out.push((path.display().to_string(), set));
    }
    if out.is_empty() {
        return Err(format!("{} holds no ACVP vector sets (*.json with testGroups)", dir.display()));
    }
    Ok(out)
}
