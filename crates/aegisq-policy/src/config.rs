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
use aegisq_core::untrusted::safe_name;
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
/// At most this many `[[scope]]` tables. The file can come from the scanned
/// tree, and every scope is tried on the path of every finding.
pub const MAX_SCOPES: usize = 256;
/// Path patterns in all scopes together.
pub const MAX_SCOPE_PATTERNS: usize = 4096;
/// Characters in all path patterns together: what building and matching
/// them costs grows with this, however they are spread over scopes.
pub const MAX_SCOPE_PATTERN_CHARS: usize = 128 * 1024;
/// Longest name of a scope, in characters. Every finding in it repeats it.
pub const MAX_SCOPE_NAME: usize = 256;

fn check_years(name: &str, v: f64) -> Result<f64, ConfigError> {
    if v.is_finite() && (0.0..=200.0).contains(&v) {
        Ok(v)
    } else {
        Err(ConfigError::Invalid(format!("{name} must be between 0 and 200 years, got {v}")))
    }
}

/// Why no path in a report can ever match the glob `pattern`, if that is so.
/// Such a pattern is a mistake that silently turns a rule or scope off.
pub(crate) fn impossible_path(pattern: &str) -> Option<&'static str> {
    if pattern.trim().is_empty() {
        Some("is empty")
    } else if pattern.ends_with('/') {
        Some("ends with '/', and the path of a file never does (write 'dir/**' for what is in a directory)")
    } else {
        None
    }
}

/// Why the glob `pattern` probably does not mean what its author wanted, for
/// a warning: it can match only unusual paths (a KMS export named with `./`,
/// a file whose name starts with a space), so it is not refused.
pub fn unlikely_path(pattern: &str) -> Option<&'static str> {
    if pattern.starts_with("./") || pattern.starts_with('/') {
        Some("starts with './' or '/', but the paths of a scan are relative to its root ('src/**')")
    } else if pattern.starts_with('!') {
        Some("starts with '!', which is an ordinary character here and does not negate")
    } else if pattern.trim() != pattern {
        Some("starts or ends with a space")
    } else if pattern.contains("//") {
        Some("has two '/' in a row, and the paths of a scan never do")
    } else if pattern.split('/').any(|part| part == "." || part == "..") {
        Some("has a part '.' or '..', but the paths of a scan are relative to its root and have none")
    } else if pattern.ends_with('}') && pattern.rsplit('{').next().is_some_and(|last| last.contains("/,") || last.ends_with("/}")) {
        Some("has an alternative that ends with '/', and the path of a file never does (write 'dir/**' for what is in a directory)")
    } else {
        None
    }
}

/// A TOML error by its line and scrubbed message: `toml`'s `Display` would
/// print the offending source line, and serde's message may quote a value.
pub(crate) fn toml_message(text: &str, e: &toml::de::Error) -> String {
    let line = |o: usize| text.as_bytes()[..o.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1;
    let at = e.span().map(|s| format!(" (line {})", line(s.start))).unwrap_or_default();
    format!("{}{at}", crate::data::format::scrub(e.message()))
}

/// The matcher of the scope called `name` in errors, which never quote a
/// pattern (`globset`'s own message does).
fn scope_matcher(name: &str, paths: &[String]) -> Result<GlobSet, ConfigError> {
    let refuse = |what: String| ConfigError::Invalid(format!("{name}: {what}"));
    if paths.is_empty() {
        return Err(refuse("paths is an empty list, so the scope matches nothing".into()));
    }
    let bad = || refuse("invalid glob in paths (check its brackets, braces and escapes)".into());
    let mut b = GlobSetBuilder::new();
    for pat in paths {
        if pat.chars().count() > MAX_PATTERN_CHARS {
            return Err(refuse(format!("a path pattern is longer than {MAX_PATTERN_CHARS} characters")));
        }
        if let Some(why) = impossible_path(pat) {
            return Err(refuse(format!("a path pattern {why}")));
        }
        b.add(Glob::new(pat).map_err(|_| bad())?);
    }
    b.build().map_err(|_| bad())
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
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Parse(toml_message(text, &e)))?;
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
        if raw.scope.len() > MAX_SCOPES {
            return Err(ConfigError::Invalid(format!("more than {MAX_SCOPES} scopes")));
        }
        let patterns = || raw.scope.iter().flat_map(|s| &s.paths);
        if patterns().count() > MAX_SCOPE_PATTERNS {
            return Err(ConfigError::Invalid(format!("more than {MAX_SCOPE_PATTERNS} path patterns in all scopes together")));
        }
        if patterns().map(|p| p.chars().count()).sum::<usize>() > MAX_SCOPE_PATTERN_CHARS {
            return Err(ConfigError::Invalid(format!(
                "the path patterns of all scopes together are longer than {MAX_SCOPE_PATTERN_CHARS} characters"
            )));
        }
        for (i, s) in raw.scope.iter().enumerate() {
            if s.name.chars().count() > MAX_SCOPE_NAME {
                return Err(ConfigError::Invalid(format!("scope[{i}]: the name is longer than {MAX_SCOPE_NAME} characters")));
            }
        }
        for s in raw.scope {
            let matcher = scope_matcher(&format!("scope '{}'", safe_name(&s.name)), &s.paths)?;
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

    /// `aegisq.toml` is loaded from the scanned tree, and every finding is
    /// tried against every scope.
    #[test]
    fn the_number_and_the_size_of_scopes_are_bounded() {
        let scopes = |n: usize, paths: &str| format!("[[scope]]\nname = \"s\"\npaths = [{paths}]\n").repeat(n);
        let many = |n: usize, pat: &str| vec![format!("{pat:?}"); n].join(",");
        let err = |text: &str| Policy::from_toml(text).unwrap_err().to_string();
        assert!(Policy::from_toml(&scopes(MAX_SCOPES, "\"a\"")).is_ok());
        assert_eq!(err(&scopes(MAX_SCOPES + 1, "\"a\"")), "invalid policy: more than 256 scopes");
        assert!(err(&scopes(2, &many(MAX_SCOPE_PATTERNS / 2 + 1, "a"))).contains("more than 4096 path patterns"));
        assert!(err(&scopes(2, &many(65, &"a".repeat(1024)))).contains("longer than 131072 characters"));
        let named = |n: usize| format!("[[scope]]\nname = \"{}\"\npaths = [\"a\"]\n", "n".repeat(n));
        assert!(Policy::from_toml(&named(MAX_SCOPE_NAME)).is_ok());
        assert_eq!(err(&named(MAX_SCOPE_NAME + 1)), "invalid policy: scope[0]: the name is longer than 256 characters");
    }

    #[test]
    fn a_scope_that_can_match_nothing_is_refused() {
        for (paths, why) in [("", "empty list"), ("''", "is empty"), ("' '", "is empty"), ("'src/'", "ends with '/'")] {
            let e = Policy::from_toml(&format!("[[scope]]\nname = 's'\npaths = [{paths}]\n")).unwrap_err().to_string();
            assert!(e.starts_with("invalid policy: scope 's': ") && e.contains(why), "{e}");
        }
        // These match unusual paths only: loaded, and worth a warning.
        for p in ["./src/**", "/src/**", "!src/**", " src/**", "src/** "] {
            assert!(Policy::from_toml(&format!("[[scope]]\nname = 's'\npaths = ['{p}']\n")).is_ok());
            assert!(unlikely_path(p).is_some(), "{p}");
        }
        assert_eq!(unlikely_path("src/**"), None);
    }

    /// The text of a file from the scanned tree reaches the terminal and CI
    /// logs through these errors.
    #[test]
    fn errors_quote_neither_the_file_nor_a_glob_nor_control_characters() {
        let marker = "MARKER";
        for text in [
            format!("[mosca]\ndata_lifetime_years = \"{marker}\"\n"),
            format!("[mosca]\n{marker} = 1\n"),
            format!("a = \"{marker}\n"),
            format!("[[scope]]\nname = \"s\"\npaths = [\"[{marker}\"]\n"),
        ] {
            let e = Policy::from_toml(&text).unwrap_err().to_string();
            assert!(!e.contains(marker) && !e.contains('\n'), "{e}");
        }
        let e = Policy::from_toml("[mosca]\n\nx = 1\n").unwrap_err().to_string();
        assert!(e.contains("(line 3)"), "{e}");
        let e = Policy::from_toml("[[scope]]\nname = \"x\\n::error::pwned\\u001b[31m\"\npaths = [\"[\"]\n").unwrap_err().to_string();
        assert!(!e.contains('\n') && !e.contains('\u{1b}'), "{e:?}");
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
