//! Policy configuration (`aegisq.toml`).
//!
//! ```toml
//! [mosca]
//! data_lifetime_years = 10      # X
//! migration_years = 5           # Y
//! signature_validity_years = 0  # S
//! crqc_cdf = [[5, 0.05], [10, 0.2], [15, 0.45], [20, 0.65], [30, 0.9]]
//!
//! [thresholds]
//! high = 0.30
//! medium = 0.10
//!
//! [[scope]]
//! name = "Payment authorisation"
//! paths = ["services/payments/**"]
//! data_lifetime_years = 7
//! migration_years = 6
//! signature_validity_years = 10
//! ```

use crate::mosca::{CrqcCdf, MoscaInputs};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    mosca: RawMosca,
    #[serde(default)]
    thresholds: RawThresholds,
    #[serde(default)]
    scope: Vec<RawScope>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMosca {
    data_lifetime_years: Option<f64>,
    migration_years: Option<f64>,
    signature_validity_years: Option<f64>,
    crqc_cdf: Option<Vec<(f64, f64)>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThresholds {
    high: Option<f64>,
    medium: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    name: String,
    paths: Vec<String>,
    data_lifetime_years: Option<f64>,
    migration_years: Option<f64>,
    signature_validity_years: Option<f64>,
}

/// A named part of the estate with its own Mosca parameters.
#[derive(Debug, Clone)]
pub struct Scope {
    pub name: String,
    pub patterns: Vec<String>,
    matcher: GlobSet,
    pub inputs: MoscaInputs,
}

impl Scope {
    pub fn matches(&self, rel_path: &str) -> bool {
        self.matcher.is_match(rel_path)
    }
}

/// Probability thresholds that map exposure to priority.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub high: f64,
    pub medium: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds { high: 0.30, medium: 0.10 }
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub defaults: MoscaInputs,
    pub cdf: CrqcCdf,
    /// True when the CDF is the built-in illustrative curve.
    pub cdf_is_default: bool,
    pub thresholds: Thresholds,
    pub scopes: Vec<Scope>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            defaults: MoscaInputs { data_lifetime_years: 10.0, migration_years: 5.0, signature_validity_years: 0.0 },
            cdf: CrqcCdf::default(),
            cdf_is_default: true,
            thresholds: Thresholds::default(),
            scopes: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read policy file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("invalid policy file: {0}")]
    Parse(String),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

/// Policy files (`aegisq.toml`) larger than this are refused unparsed.
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;
/// Longest path pattern of a `[[scope]]`, in characters. The time to build a
/// pattern can grow with the square of its length.
pub const MAX_PATTERN_CHARS: usize = 1024;

fn check_years(name: &str, v: f64) -> Result<f64, ConfigError> {
    if v.is_finite() && (0.0..=200.0).contains(&v) {
        Ok(v)
    } else {
        Err(ConfigError::Invalid(format!("{name} must be between 0 and 200 years, got {v}")))
    }
}

impl Policy {
    /// Read and parse a policy file of at most [`MAX_POLICY_BYTES`].
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        use std::io::Read;
        let io = |e| ConfigError::Io(path.display().to_string(), e);
        let mut bytes = Vec::new();
        std::fs::File::open(path).and_then(|f| f.take(MAX_POLICY_BYTES as u64 + 1).read_to_end(&mut bytes)).map_err(io)?;
        Self::from_bytes(&path.display().to_string(), &bytes)
    }

    /// Parse a policy file already read, refusing one larger than
    /// [`MAX_POLICY_BYTES`] (AQ-08). `name` is for the error only.
    pub fn from_bytes(name: &str, bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(ConfigError::Invalid(format!("{name} is larger than {MAX_POLICY_BYTES} bytes; not read")));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ConfigError::Parse(format!("{name} is not UTF-8")))?;
        Self::from_toml(text)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let mut p = Policy::default();
        if let Some(v) = raw.mosca.data_lifetime_years {
            p.defaults.data_lifetime_years = check_years("data_lifetime_years", v)?;
        }
        if let Some(v) = raw.mosca.migration_years {
            p.defaults.migration_years = check_years("migration_years", v)?;
        }
        if let Some(v) = raw.mosca.signature_validity_years {
            p.defaults.signature_validity_years = check_years("signature_validity_years", v)?;
        }
        if let Some(points) = raw.mosca.crqc_cdf {
            p.cdf = CrqcCdf::new(points).map_err(ConfigError::Invalid)?;
            p.cdf_is_default = false;
        }
        if let Some(h) = raw.thresholds.high {
            p.thresholds.high = h;
        }
        if let Some(m) = raw.thresholds.medium {
            p.thresholds.medium = m;
        }
        let t = p.thresholds;
        if !(0.0..=1.0).contains(&t.high) || !(0.0..=1.0).contains(&t.medium) || t.medium > t.high {
            return Err(ConfigError::Invalid("thresholds must satisfy 0 <= medium <= high <= 1".into()));
        }
        for s in raw.scope {
            let mut b = GlobSetBuilder::new();
            for pat in &s.paths {
                if pat.chars().count() > MAX_PATTERN_CHARS {
                    let what = format!("scope '{}': a path pattern is longer than {MAX_PATTERN_CHARS} characters", s.name);
                    return Err(ConfigError::Invalid(what));
                }
                b.add(Glob::new(pat).map_err(|e| ConfigError::Invalid(format!("scope '{}': {e}", s.name)))?);
            }
            let matcher = b.build().map_err(|e| ConfigError::Invalid(e.to_string()))?;
            let inputs = MoscaInputs {
                data_lifetime_years: check_years("data_lifetime_years", s.data_lifetime_years.unwrap_or(p.defaults.data_lifetime_years))?,
                migration_years: check_years("migration_years", s.migration_years.unwrap_or(p.defaults.migration_years))?,
                signature_validity_years: check_years(
                    "signature_validity_years",
                    s.signature_validity_years.unwrap_or(p.defaults.signature_validity_years),
                )?,
            };
            p.scopes.push(Scope { name: s.name, patterns: s.paths, matcher, inputs });
        }
        Ok(p)
    }

    /// The first scope whose patterns match `rel_path`, if any.
    pub fn scope_for(&self, rel_path: &str) -> Option<&Scope> {
        self.scopes.iter().find(|s| s.matches(rel_path))
    }

    /// Mosca inputs for `rel_path`: its scope's, or the defaults.
    pub fn inputs_for(&self, rel_path: &str) -> MoscaInputs {
        self.scope_for(rel_path).map(|s| s.inputs).unwrap_or(self.defaults)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pattern with a long run of the same text takes time that grows with
    /// the square of its length, and `aegisq.toml` is read from the scanned
    /// tree.
    #[test]
    fn a_scope_pattern_longer_than_the_limit_is_refused_and_not_quoted() {
        let policy = |n: usize| format!("[[scope]]\nname = \"s\"\npaths = [\"{}/**\"]\n", "0".repeat(n - 3));
        assert!(Policy::from_toml(&policy(MAX_PATTERN_CHARS)).is_ok());
        let e = Policy::from_toml(&policy(MAX_PATTERN_CHARS + 1)).unwrap_err().to_string();
        assert_eq!(e, "invalid policy: scope 's': a path pattern is longer than 1024 characters");
    }

    #[test]
    fn parses_full_config() {
        let p = Policy::from_toml(
            r#"
[mosca]
data_lifetime_years = 12
migration_years = 4
crqc_cdf = [[10, 0.5], [20, 1.0]]

[thresholds]
high = 0.5
medium = 0.2

[[scope]]
name = "archive"
paths = ["archive/**"]
data_lifetime_years = 30
"#,
        )
        .unwrap();
        assert_eq!(p.defaults.data_lifetime_years, 12.0);
        assert!(!p.cdf_is_default);
        assert_eq!(p.inputs_for("archive/x/y.py").data_lifetime_years, 30.0);
        assert_eq!(p.inputs_for("archive/x/y.py").migration_years, 4.0);
        assert_eq!(p.inputs_for("src/main.rs").data_lifetime_years, 12.0);
        assert_eq!(p.scope_for("archive/a").unwrap().name, "archive");
    }

    #[test]
    fn empty_config_is_default() {
        let p = Policy::from_toml("").unwrap();
        assert!(p.cdf_is_default);
        assert_eq!(p.thresholds, Thresholds::default());
    }

    #[test]
    fn rejects_invalid_values() {
        assert!(Policy::from_toml("[mosca]\nmigration_years = -1").is_err());
        assert!(Policy::from_toml("[thresholds]\nhigh = 0.1\nmedium = 0.5").is_err());
        assert!(Policy::from_toml("[mosca]\nunknown_key = 1").is_err());
        assert!(Policy::from_toml("[[scope]]\nname='x'\npaths=['[']").is_err());
    }
}
