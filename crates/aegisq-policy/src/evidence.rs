//! What a report says about itself that decides how far a gate can trust
//! it: whether its scan was complete, and where its assumptions came from.
//!
//! `aegisq diff` and `aegisq policy check` work on a finished report. A
//! finding that is missing from it is good news only when the scan looked,
//! so both read the report's `coverage` and treat an incomplete one as
//! inconclusive, as `scan --fail-on` does.

use crate::document::Document;
use aegisq_core::untrusted::safe_message;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Reasons kept of an incomplete scan; the rest is counted.
const MAX_REASONS: usize = 16;

/// Whether the scan behind a report analysed everything in its declared
/// scope, as the report says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(from = "RawCoverage")]
#[schemars(!from)]
pub struct EvidenceCoverage {
    /// False when something in the declared scope was not analysed: what is
    /// missing from the report proves nothing about it.
    pub complete: bool,
    /// Why not, one line each; empty for a complete scan.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete_because: Vec<String>,
    /// What the scan was asked to cover, when the report says so in a form
    /// this AegisQ knows. For [`DeclaredScope::missing`] only.
    #[serde(skip)]
    #[schemars(skip)]
    pub scope: Option<DeclaredScope>,
}

/// The scope a scan declared: the flags that decide what it looks at. A
/// complete scan of a smaller scope finds less.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct DeclaredScope {
    include_vendored: bool,
    exclude: Vec<String>,
    include_tfstate: bool,
    syntax_analysis: bool,
    languages_with_rules: Vec<String>,
    /// `None` in a report of AegisQ 1.x, and for a kind that this AegisQ
    /// does not know. The two fields after it are missing there too.
    #[serde(default, deserialize_with = "known_target")]
    target: Option<TargetKind>,
    #[serde(default)]
    target_path: Option<String>,
    /// 0 for a report that does not say.
    #[serde(default)]
    kms_exports: u64,
}

/// What a scan was started on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TargetKind {
    Directory,
    File,
    /// A container image (`--image`).
    Image,
    /// Only the files named with `--kms-export`.
    KmsExports,
    /// The endpoints of an allow-list (`aegisq probe`).
    Endpoints,
}

impl TargetKind {
    const ALL: [Self; 5] = [Self::Directory, Self::File, Self::Image, Self::KmsExports, Self::Endpoints];

    pub fn label(self) -> &'static str {
        match self {
            TargetKind::Directory => "directory",
            TargetKind::File => "file",
            TargetKind::Image => "image",
            TargetKind::KmsExports => "kms-exports",
            TargetKind::Endpoints => "endpoints",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.label() == s)
    }

    /// Whether it is a place in a repository.
    fn has_path(self) -> bool {
        matches!(self, TargetKind::Directory | TargetKind::File)
    }
}

fn known_target<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<TargetKind>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.as_deref().and_then(TargetKind::parse))
}

impl DeclaredScope {
    /// With what a CBOM says of the target beside the statement: the values
    /// of its properties `aegisq:coverage.target`, `.targetPath` and
    /// `.kmsExports`.
    pub fn with_target(self, target: Option<&str>, path: Option<&str>, kms_exports: Option<&str>) -> Self {
        DeclaredScope {
            target: target.and_then(TargetKind::parse).or(self.target),
            target_path: path.map(str::to_string),
            kms_exports: kms_exports.and_then(|n| n.parse().ok()).unwrap_or(0),
            ..self
        }
    }

    /// From the statement of the scope, which is all a CBOM of AegisQ has.
    /// `None` for a statement in other words.
    pub fn from_statement(s: &str) -> Option<Self> {
        const STATE: &str = "Terraform state (without --include-tfstate); ";
        // A probe has targets and none of the flags; the diff looks at what
        // was found at each target.
        let targets = s.split_once(" allow-listed endpoint(s), ").is_some_and(|(n, _)| n.parse::<usize>().is_ok());
        if targets {
            return Some(DeclaredScope { target: Some(TargetKind::Endpoints), ..DeclaredScope::default() });
        }
        let (head, rest) = s.split_once(", except: ")?;
        // The patterns can hold anything, so what follows them is looked for
        // from the end.
        let (left_out, rules) = rest.rsplit_once("version-control and tool-cache directories; ")?;
        let (_, rules) = rules.split_once("Analysed with the rules for source in ")?;
        let (languages, rest) = rules.split_once(" and the configuration, ")?;
        let before_state = left_out.strip_suffix(STATE);
        let excluded = before_state.unwrap_or(left_out);
        let exclude = match excluded {
            "" => Vec::new(),
            e => vec![e.strip_prefix("paths matching --exclude (")?.strip_suffix("); ")?.to_string()],
        };
        Some(DeclaredScope {
            include_vendored: head.ends_with("(--include-vendored)"),
            exclude,
            include_tfstate: before_state.is_none(),
            syntax_analysis: !rest.ends_with("line rules only (--no-syntax)."),
            languages_with_rules: languages.split(", ").map(str::to_string).collect(),
            ..DeclaredScope::default()
        })
    }

    /// The patterns, each part between commas on its own: a statement joins
    /// them with commas.
    fn patterns(&self) -> BTreeSet<&str> {
        self.exclude.iter().flat_map(|p| p.split(", ")).collect()
    }

    /// Whether the scan left out what a flag named, or used line rules only.
    pub fn is_reduced(&self) -> bool {
        !self.exclude.is_empty() || !self.syntax_analysis
    }

    /// What the user of the scan left out with a flag, for whoever reads a
    /// result of it alone: nothing in that result shows it (V11-8). Made of
    /// fixed text and numbers.
    pub fn left_out(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.patterns().len() {
            0 => {}
            n => out.push(format!("the scan left out the files that {n} --exclude pattern(s) match; what they hold was not checked")),
        }
        if !self.syntax_analysis {
            out.push("the scan used line rules only (--no-syntax), which find less than syntax analysis".into());
        }
        out
    }

    /// What is in the scope `earlier` and not in this one, one line each;
    /// empty when this one is as large or larger. A pattern is compared as
    /// text: one the earlier scan did not have may leave out more. Made of
    /// fixed text and numbers.
    pub fn missing(&self, earlier: &DeclaredScope) -> Vec<String> {
        let mut out = Vec::new();
        let (now, then) = (self.patterns(), earlier.patterns());
        let new = now.difference(&then).count();
        if new > 0 {
            out.push(format!("it has {new} --exclude pattern(s) that the earlier scan did not have"));
        }
        if earlier.include_vendored && !self.include_vendored {
            out.push("it was made without --include-vendored".into());
        }
        if earlier.include_tfstate && !self.include_tfstate {
            out.push("it was made without --include-tfstate".into());
        }
        if earlier.syntax_analysis && !self.syntax_analysis {
            out.push("it used line rules only (--no-syntax)".into());
        }
        let known: BTreeSet<&String> = self.languages_with_rules.iter().collect();
        let lost = earlier.languages_with_rules.iter().filter(|l| !known.contains(l)).count();
        if lost > 0 {
            out.push(format!("it had no rules for {lost} source language(s) that the earlier scan had rules for"));
        }
        if earlier.kms_exports > self.kms_exports {
            out.push(format!("it read {} --kms-export file(s) and the earlier scan {}", self.kms_exports, earlier.kms_exports));
        }
        if let (Some(now), Some(then)) = (self.kind(), earlier.kind()) {
            // The exports are counted above, whatever was scanned with them.
            let same = now == then || then == TargetKind::KmsExports || (now, then) == (TargetKind::Directory, TargetKind::File);
            if !same {
                out.push(format!("its target is of another kind ({}, and the earlier one {})", now.label(), then.label()));
            } else if now.has_path() && then.has_path() {
                let elsewhere = |p: &str, q: &str| {
                    let under = now == TargetKind::Directory && (p == "." || q.strip_prefix(p).is_some_and(|r| r.starts_with('/')));
                    p != q && !under
                };
                if let (Some(p), Some(q)) = (&self.target_path, &earlier.target_path) {
                    if elsewhere(p, q) {
                        out.push("its target is not the part of the repository that the earlier scan covered, nor above it".into());
                    }
                }
            }
        }
        out
    }

    /// Why [`DeclaredScope::missing`] cannot tell whether both scans had the
    /// same target; `None` when it can.
    pub fn unknown_target(&self, earlier: &DeclaredScope) -> Option<&'static str> {
        let (Some(now), Some(then)) = (self.kind(), earlier.kind()) else {
            return Some("a report does not say what its scan was started on (it was written before AegisQ recorded it)");
        };
        let placed = |s: &DeclaredScope, k: TargetKind| !k.has_path() || s.target_path.is_some();
        // Nothing to compare with exports, and no place when the kinds differ.
        if !then.has_path() || !now.has_path() || (placed(self, now) && placed(earlier, then)) {
            return None;
        }
        Some("a scan target was not in a repository, so its place in one is not recorded")
    }

    /// The kind of the target. A probe of AegisQ 1.x has no rules for source
    /// and does not name it.
    fn kind(&self) -> Option<TargetKind> {
        self.target.or_else(|| self.languages_with_rules.is_empty().then_some(TargetKind::Endpoints))
    }
}

/// A scope of another form is one that is not known, not an error.
fn declared<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<DeclaredScope>, D::Error> {
    Ok(serde_json::from_value(serde_json::Value::deserialize(d)?).ok())
}

/// The `evidence_status` of a report whose scan was complete.
const COMPLETE_STATUS: &str = "complete-for-declared-scope";

/// The `coverage` of a native report, as far as it is read.
#[derive(Deserialize)]
struct RawCoverage {
    complete: bool,
    #[serde(default)]
    evidence_status: Option<String>,
    #[serde(default)]
    coverage_failures: Vec<RawFailure>,
    #[serde(default, deserialize_with = "declared")]
    scope: Option<DeclaredScope>,
}

#[derive(Deserialize)]
struct RawFailure {
    #[serde(default)]
    detail: String,
}

impl From<RawCoverage> for EvidenceCoverage {
    fn from(r: RawCoverage) -> Self {
        let failures = r.coverage_failures.into_iter().map(|f| f.detail);
        EvidenceCoverage { scope: r.scope, ..EvidenceCoverage::with_status(r.complete, r.evidence_status.as_deref(), failures) }
    }
}

impl EvidenceCoverage {
    /// A report that calls itself complete and lists failures is read as
    /// incomplete.
    pub fn new(complete: bool, failures: impl IntoIterator<Item = String>) -> Self {
        let mut because: Vec<String> = Vec::new();
        let mut more = 0;
        for f in failures {
            if because.len() < MAX_REASONS {
                let reason = safe_message(&f);
                because.push(if reason.trim().is_empty() { "a failure the report does not describe".into() } else { reason });
            } else {
                more += 1;
            }
        }
        if more > 0 {
            because.push(format!("and {more} more"));
        }
        EvidenceCoverage { complete: complete && because.is_empty(), incomplete_because: because, scope: None }
    }

    /// [`EvidenceCoverage::new`], for a report that also gives its
    /// `evidence_status`. One that calls its scan complete and its evidence
    /// anything but complete is read as incomplete (U9b-5).
    pub fn with_status(complete: bool, status: Option<&str>, failures: impl IntoIterator<Item = String>) -> Self {
        let contradiction = complete && status.is_some_and(|s| s != COMPLETE_STATUS);
        let said = contradiction.then(|| "the report calls its scan complete, but not its evidence".to_string());
        EvidenceCoverage::new(complete, said.into_iter().chain(failures))
    }

    /// The coverage of a CBOM, from the values of its properties
    /// `aegisq:coverage.complete`, `.evidenceStatus` and `.failure`; `None`
    /// when it does not say. Anything but `true` is incomplete, and so is a
    /// CBOM that gives only a reason, or a status that is not complete.
    pub fn from_properties<'a>(
        complete: impl IntoIterator<Item = &'a str>,
        status: impl IntoIterator<Item = &'a str>,
        failures: impl IntoIterator<Item = &'a str>,
    ) -> Option<Self> {
        let complete: Vec<&str> = complete.into_iter().collect();
        let odd = status.into_iter().find(|s| *s != COMPLETE_STATUS);
        let failures: Vec<String> = failures.into_iter().map(str::to_string).collect();
        if complete.is_empty() && odd.is_none() && failures.is_empty() {
            return None;
        }
        let complete = !complete.is_empty() && complete.iter().all(|v| *v == "true");
        Some(EvidenceCoverage::with_status(complete, odd, failures))
    }

    /// The reasons in one line, for a message.
    pub fn why(&self) -> String {
        match self.incomplete_because.is_empty() {
            true => "the report gives no reason".into(),
            false => self.incomplete_because.join("; "),
        }
    }
}

/// Where the `aegisq.toml` of a scan came from. Its scopes name the parts of
/// the tree that a rule's `scope` selects, so whoever writes it decides what
/// such a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyOrigin {
    /// A file outside the scanned tree, named with `--config`.
    NamedFile,
    /// A file in the scanned tree: the author of a change under review can
    /// edit it in the same change.
    ScannedTree,
}

impl PolicyOrigin {
    pub fn label(self) -> &'static str {
        match self {
            PolicyOrigin::NamedFile => "named-file",
            PolicyOrigin::ScannedTree => "scanned-tree",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [PolicyOrigin::NamedFile, PolicyOrigin::ScannedTree].into_iter().find(|o| o.label() == s)
    }
}

/// Where a report says its `aegisq.toml` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OriginClaim {
    /// It does not say: it was scanned without a file, or written before
    /// AegisQ 1.1 or by another tool.
    #[default]
    Absent,
    /// It says something this AegisQ does not know, so nothing it can vouch
    /// for.
    Unknown,
    Known(PolicyOrigin),
}

/// What a report says about itself beside its findings, for a gate that has
/// to know how far to trust it. Nothing here comes from the findings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Claims {
    pub origin: OriginClaim,
    /// The names of the scopes the scan had, when the report lists them (a
    /// native one does, a CBOM does not).
    pub scopes: Option<Vec<String>>,
    /// Where the report contradicts itself, for people. Made of fixed text
    /// and numbers.
    pub contradictions: Vec<String>,
}

#[derive(Deserialize)]
struct RawClaims {
    #[serde(default)]
    policy_origin: Option<String>,
}

#[derive(Deserialize)]
struct RawAssumptions {
    assumptions: RawScopes,
}

#[derive(Deserialize)]
struct RawScopes {
    scopes: Vec<RawScope>,
}

#[derive(Deserialize)]
struct RawScope {
    name: String,
}

#[derive(Deserialize)]
struct RawSummary {
    #[serde(default)]
    summary: Option<RawTotal>,
}

#[derive(Deserialize)]
struct RawTotal {
    /// The findings that count: the suppressed ones are beside them.
    #[serde(default)]
    total: Option<u64>,
    #[serde(default)]
    suppressed: u64,
}

#[derive(Deserialize)]
struct RawBom {
    #[serde(default)]
    metadata: Option<RawMetadata>,
    #[serde(default)]
    components: Vec<RawComponent>,
}

#[derive(Deserialize)]
struct RawMetadata {
    #[serde(default)]
    properties: Vec<RawProperty>,
    #[serde(default)]
    component: Option<RawComponent>,
}

#[derive(Deserialize)]
struct RawComponent {
    #[serde(rename = "bom-ref", default)]
    bom_ref: Option<String>,
    #[serde(default)]
    properties: Vec<RawProperty>,
    #[serde(default)]
    components: Vec<RawComponent>,
}

#[derive(Deserialize)]
struct RawProperty {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
struct RawIdentity {
    #[serde(default)]
    algorithm: Option<String>,
}

const OCCURRENCE_IDENTITY: &str = "aegisq:occurrenceIdentity";

impl Claims {
    /// Read the claims of `bytes`, a report or CBOM that was read already
    /// and holds `findings` findings. What cannot be read here is said, not
    /// refused.
    pub fn read(bytes: &[u8], findings: usize) -> Claims {
        let mut out = Claims::default();
        let (Ok(kind), Ok(raw)) = (Document::of(bytes), serde_json::from_slice::<RawClaims>(bytes)) else {
            out.contradictions.push("what the report says about itself cannot be read".into());
            return out;
        };
        let origin = |s: Option<String>| match s {
            None => OriginClaim::Absent,
            Some(s) => PolicyOrigin::parse(&s).map_or(OriginClaim::Unknown, OriginClaim::Known),
        };
        if kind == Document::Cbom {
            out.read_cbom(bytes, findings, origin);
            return out;
        }
        out.origin = origin(raw.policy_origin);
        out.scopes =
            serde_json::from_slice::<RawAssumptions>(bytes).ok().map(|a| a.assumptions.scopes.into_iter().map(|s| s.name).collect());
        match serde_json::from_slice::<RawSummary>(bytes) {
            Ok(s) => {
                let total = s.summary.and_then(|s| s.total.map(|n| n.saturating_add(s.suppressed)));
                if total.is_none() {
                    // Every report of AegisQ has one, so it was taken out, and
                    // findings may have been as well (U9A-6).
                    out.contradictions.push(
                        "the report does not say how many findings its scan had, as every report of AegisQ does: whether some were \
                         taken out of it is not known"
                            .into(),
                    );
                }
                out.counted(total, findings);
            }
            Err(_) => out.contradictions.push("the report's summary cannot be read".into()),
        }
        out
    }

    /// A summary that counts another number of findings than the report
    /// holds, the suppressed ones included: it was changed after the scan
    /// (V8-6). A CBOM of AegisQ gives every finding an occurrence, so there a
    /// component without one, which is a finding as well, was added too.
    fn counted(&mut self, total: Option<u64>, findings: usize) {
        let what = match total.map(|n| n.cmp(&(findings as u64))) {
            Some(std::cmp::Ordering::Greater) => "findings may have been taken out of it",
            Some(std::cmp::Ordering::Less) => "findings may have been added to it, or the summary changed",
            _ => return,
        };
        let n = total.unwrap_or_default();
        self.contradictions.push(format!("the report's summary counts {n} finding(s) and the report has {findings}: {what}"));
    }

    fn read_cbom(&mut self, bytes: &[u8], findings: usize, origin: impl Fn(Option<String>) -> OriginClaim) {
        let Ok(bom) = serde_json::from_slice::<RawBom>(bytes) else {
            self.contradictions.push("what the CBOM says about itself cannot be read".into());
            return;
        };
        let (properties, described) = bom.metadata.map(|m| (m.properties, m.component)).unwrap_or_default();
        let values = |name: &str| -> Vec<String> {
            properties.iter().filter(|p| p.name == name).map(|p| p.value.clone().unwrap_or_default()).collect()
        };
        self.origin = origin(values("aegisq:policy.origin").into_iter().next());
        let count = |name: &str| values(name).first().map(|v| v.parse::<u64>());
        match (count("aegisq:summary.findings"), count("aegisq:summary.suppressed")) {
            (Some(Err(_)), _) | (_, Some(Err(_))) => {
                self.contradictions.push("the CBOM's count of its findings is not a number".into());
            }
            (n, suppressed) => {
                let suppressed = suppressed.and_then(Result::ok).unwrap_or_default();
                self.counted(n.and_then(Result::ok).map(|n| n.saturating_add(suppressed)), findings);
            }
        }
        let mut todo: Vec<&RawComponent> = bom.components.iter().chain(&described).collect();
        let mut refs = std::collections::HashSet::new();
        let mut named = Vec::new();
        while let Some(c) = todo.pop() {
            refs.extend(c.bom_ref.as_deref());
            let ids = c.properties.iter().filter(|p| p.name == OCCURRENCE_IDENTITY).filter_map(|p| p.value.as_deref());
            named.extend(ids.filter_map(|v| serde_json::from_str::<RawIdentity>(v).ok()?.algorithm));
            todo.extend(&c.components);
        }
        let lost = named.iter().filter(|a| !refs.contains(a.as_str())).count();
        if lost > 0 {
            self.contradictions.push(format!(
                "{lost} finding(s) of the CBOM name an algorithm that is no component of it; rules on algorithms cannot match them"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// U78b-4: what a smaller scope left out. That the statement is the one
    /// `aegisq scan` writes is tested in aegisq-cli.
    #[test]
    fn a_smaller_scope_says_what_is_missing() {
        let of = |exclude: &[&str], vendored: bool, tfstate: bool, syntax: bool, languages: &[&str]| DeclaredScope {
            include_vendored: vendored,
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
            include_tfstate: tfstate,
            syntax_analysis: syntax,
            languages_with_rules: languages.iter().map(|s| s.to_string()).collect(),
            ..DeclaredScope::default()
        };
        let all = of(&[], true, true, true, &["Go", "Python"]);
        let some = of(&["gen/**", "a, b"], false, false, false, &["Go"]);
        assert_eq!(some.missing(&all).len(), 5, "{:?}", some.missing(&all));
        assert!(some.missing(&all)[0].contains("3 --exclude"), "{:?}", some.missing(&all));
        assert!(all.missing(&some).is_empty() && all.missing(&all).is_empty() && some.missing(&some).is_empty());
        // The same patterns in another order, and joined as a CBOM has them.
        assert!(of(&["a, b, gen/**"], false, false, false, &["Go"]).missing(&some).is_empty());
        for odd in ["", "all of it", "every file, except: paths matching --exclude (x"] {
            assert_eq!(DeclaredScope::from_statement(odd), None, "{odd}");
        }
        // A scope that cannot be read is not known; the report still is.
        for scope in ["3", "{}", r#"{"exclude": 1}"#, "null"] {
            let c: EvidenceCoverage = serde_json::from_str(&format!(r#"{{"complete": true, "scope": {scope}}}"#)).unwrap();
            assert!(c.complete && c.scope.is_none(), "{scope}");
        }
    }

    /// V8-1: a scan of a part, or of fewer exports, covers less.
    #[test]
    fn another_target_covers_less_or_is_not_known() {
        let of = |kind: &str, path: Option<&str>, exports: u32| {
            DeclaredScope { languages_with_rules: vec!["Go".into()], ..DeclaredScope::default() }.with_target(
                Some(kind),
                path,
                Some(&exports.to_string()),
            )
        };
        let dir = |p: &str| of("directory", Some(p), 0);
        let file = |p: &str| of("file", Some(p), 0);
        let (kms, image) = (of("kms-exports", None, 2), of("image", None, 0));
        // (later, earlier, whether it covers less, whether it is unknown)
        for (now, then, less, unknown) in [
            (dir("."), dir("."), false, false),
            (dir("."), dir("docs"), false, false),
            (dir("a"), dir("a/b"), false, false),
            (dir("docs"), dir("."), true, false),
            (dir("a/b"), dir("a"), true, false),
            (dir("a"), dir("ab"), true, false),
            (dir("a"), dir("b"), true, false),
            (dir("a"), file("a/x.py"), false, false),
            (file("a"), file("a/x.py"), true, false),
            (file("a.py"), file("a.py"), false, false),
            (file("a.py"), dir("."), true, false),
            (image.clone(), image.clone(), false, false),
            (image.clone(), dir("."), true, false),
            (dir("."), image.clone(), true, false),
            (dir("."), of("directory", Some("."), 1), true, false),
            (of("directory", Some("."), 2), kms.clone(), false, false),
            (of("directory", Some("."), 1), kms.clone(), true, false),
            (kms.clone(), kms.clone(), false, false),
            (kms.clone(), dir("."), true, false),
            (of("directory", None, 0), dir("."), false, true),
            (dir("."), of("directory", None, 0), false, true),
            (of("directory", None, 0), of("directory", None, 0), false, true),
            (dir("."), of("moon", Some("."), 0), false, true),
            (of("endpoints", None, 0), dir("."), true, false),
        ] {
            let missing = now.missing(&then);
            assert_eq!((!missing.is_empty(), now.unknown_target(&then).is_some()), (less, unknown), "{now:?} {then:?} {missing:?}");
        }
        // The native report, and one without the fields.
        let read = |more: &str| {
            let scope = r#""include_vendored": false, "exclude": [], "include_tfstate": false, "syntax_analysis": true"#;
            let c = format!(r#"{{"complete": true, "scope": {{{scope}, "languages_with_rules": ["Go"]{more}}}}}"#);
            serde_json::from_str::<EvidenceCoverage>(&c).unwrap().scope.unwrap()
        };
        let old = read("");
        let new = read(r#", "target": "directory", "target_path": "docs", "kms_exports": 0"#);
        assert!(new.missing(&old).is_empty() && new.unknown_target(&old).is_some() && old.unknown_target(&old).is_some());
        assert_eq!(new, DeclaredScope { syntax_analysis: true, ..dir("docs") });
    }

    #[test]
    fn coverage_is_read_from_a_report_and_fails_closed() {
        let read = |s: &str| serde_json::from_str::<EvidenceCoverage>(s);
        assert!(read(r#"{"complete": true, "coverage_failures": [], "scope": {}}"#).unwrap().complete);
        let c =
            read(r#"{"complete": false, "coverage_failures": [{"kind": "x", "count": 1, "detail": "1 file\u001b[2J not read"}]}"#).unwrap();
        assert!(!c.complete);
        assert_eq!(c.incomplete_because, ["1 file [2J not read"]);
        // A failure listed under `complete: true` counts.
        assert!(!read(r#"{"complete": true, "coverage_failures": [{"detail": "x"}]}"#).unwrap().complete);
        assert!(read(r#"{"coverage_failures": []}"#).is_err(), "coverage that does not say");
        // U9b-5: a status that says otherwise, and a failure without a text.
        let c = read(r#"{"complete": true, "evidence_status": "inconclusive"}"#).unwrap();
        assert!(!c.complete && c.why().contains("complete, but not its evidence"), "{c:?}");
        assert!(read(r#"{"complete": true, "evidence_status": "complete-for-declared-scope"}"#).unwrap().complete);
        assert!(read(r#"{"complete": true, "evidence_status": null}"#).unwrap().complete);
        let c = read(r#"{"complete": false, "coverage_failures": [{"detail": " "}, {}]}"#).unwrap();
        assert_eq!(c.incomplete_because, ["a failure the report does not describe"; 2]);
        let many = EvidenceCoverage::new(false, (0..100).map(|i| i.to_string()));
        assert_eq!(many.incomplete_because.len(), MAX_REASONS + 1);
        assert_eq!(many.incomplete_because.last().unwrap(), "and 84 more");
    }
}
