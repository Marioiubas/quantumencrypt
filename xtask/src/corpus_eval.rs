//! `cargo xtask corpus-eval` and `cargo xtask corpus-eval-ai`: measure `aegisq
//! scan` on the labelled corpus and gate on no regression (formerly
//! scripts/corpus_eval.py and scripts/corpus_eval_ai.py).
//!
//! ```text
//! cargo xtask corpus fetch                      # once; verified by SHA-256
//! cargo build --release -p aegisq-cli
//! cargo xtask corpus-eval                       # compare with tests/corpus/BASELINE.json
//! cargo xtask corpus-eval --update-baseline     # after a reviewed improvement or label change
//! cargo xtask corpus-eval --details             # list misses and false positives (training split)
//!
//! cargo xtask corpus --manifest tests/corpus/AI_MANIFEST.toml fetch
//! cargo build --release -p aegisq-cli --features experimental-ai
//! cargo xtask corpus-eval-ai                    # compare with tests/corpus/AI_BASELINE.json
//! ```
//!
//! **Algorithms** (`corpus-eval`). For every repository in
//! tests/corpus/MANIFEST.toml, `aegisq scan` runs over the extracted tree (with
//! --include-vendored, --no-suppressions and --reproducible) and its algorithm
//! findings in the labelled files are matched against the labels in
//! tests/corpus/labels/<id>.toml, or tests/corpus/holdout/<id>.toml for
//! held-out repositories. Matching, per file:
//!
//! * a finding matches a label when its line is within the label's lines
//!   (`line`, or `line` to `end_line`) and its algorithm has the same family in
//!   the classification table, so "RSA" (size unknown) matches a label
//!   "RSA-2048"; it is *exact* when the names are equal. Exact matches are
//!   paired first;
//! * a further finding of an already matched occurrence is a duplicate, and a
//!   finding that matches a label marked `optional` (for example the hash
//!   inside a signature scheme's name) is neither credited nor penalised;
//! * every other finding in a labelled file is a false positive, and every
//!   unmatched label a miss. Findings in files a label file does not list are
//!   not counted.
//!
//! Per split and language it prints labels, true positives, false positives,
//! misses, precision, recall, exact matches and usage agreement.
//!
//! **AI assets** (`corpus-eval-ai`, experimental, UNREVIEWED). For every
//! package in tests/corpus/AI_MANIFEST.toml, and for the synthetic negatives in
//! tests/corpus/ai-synthetic/, `aegisq scan --ai` runs over the tree and the
//! `ai_assets` in the labelled files are matched against the labels in
//! tests/corpus/labels/ai/<id>.toml (holdout/ai/ for held-out packages): an
//! asset matches a label when its kind equals the label's kind and its line is
//! within the label's lines; duplicates, optional labels, false positives and
//! misses count as above. Per split it prints the same counts with provider
//! agreement (true positives whose provider equals the label's, where the label
//! names one) by kind and by language. No credential value is ever printed: an
//! asset is shown by kind, provider, path and line only.
//!
//! Without --update-baseline each exits 1 when precision, recall, or the
//! agreement counts fall below the baseline for any split and language (or
//! kind), or when the manifest, labels or synthetic files changed since the
//! baseline was written. Neither gates on an absolute threshold. Exit 2 means
//! a usage, cache or scanner error; an unfetched repository is an error, never
//! a skip. Held-out and calibration labels are not printed (only their
//! aggregates are) unless --show-holdout is given: sessions that write
//! detection rules must not see them. Calibration labels live in
//! `calibration/<id>.toml` beside the manifest. The baselines are the files the Python scripts wrote, byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::common::{hex, py_str, read_capped, repo, split_flag, truthy, TempDir};
use crate::corpus::{self, join_rel, load_toml, py_list, py_repr, safe_relpath, CResult};
use crate::pyjson::{self, Style, DEFAULT, J};

/// writeln! that ignores a closed pipe (as print does not).
macro_rules! w {
    ($dst:expr, $($arg:tt)*) => {{
        let _ = writeln!($dst, $($arg)*);
    }};
}

const MAX_LABEL_FILE: u64 = 4 * 1024 * 1024;
const MAX_REPORT: u64 = 256 * 1024 * 1024;
const SCAN_TIMEOUT: Duration = Duration::from_secs(1800);
const SYNTHETIC_ID: &str = "synthetic-negatives";

const USAGES: [&str; 7] =
    ["authentication", "code-or-document-signing", "data-encryption", "integrity", "key-establishment", "transaction-signing", "unknown"];
const KINDS: [&str; 7] = ["ai-sdk", "agent-framework", "vector-db", "mcp-server", "ai-endpoint", "ai-model", "ai-credential"];

/// Counts in the order of the mode's `keys` (positions 0-3, 6 and 7 are the
/// same in both modes).
type Counts = [i64; 8];
const LABELS: usize = 0;
const TP: usize = 1;
const FP: usize = 2;
const FN: usize = 3;
const DUP: usize = 6;
const OPT_HIT: usize = 7;

struct Mode {
    ai: bool,
    keys: [&'static str; 8],
    /// The breakdowns of a split, in report order; the first also makes the
    /// split's and each repository's total.
    groups: &'static [&'static str],
    /// Counts that must not fall, and how a regression names them.
    agree: &'static [(&'static str, &'static str)],
    baseline: &'static str,
    description: &'static str,
    gate: &'static str,
    changed: &'static str,
    usage: &'static str,
}

const ALGORITHMS: Mode = Mode {
    ai: false,
    keys: ["labels", "tp", "fp", "fn", "exact", "usage_agree", "duplicates", "optional_hit"],
    groups: &["languages"],
    agree: &[("exact", "exact matches"), ("usage_agree", "usage agreement")],
    baseline: "BASELINE.json",
    description: "Precision and recall of `aegisq scan` on tests/corpus, written by `cargo xtask corpus-eval \
                  --update-baseline`. CI fails when any split and language falls below these values.",
    gate: "corpus gate",
    changed: "the manifest or labels changed since the baseline was written; rerun with --update-baseline and \
              commit BASELINE.json with the label change",
    usage: "usage: cargo xtask corpus-eval [--manifest M] [--cache DIR] [--baseline B] [--aegisq CMD] [--names N]
                              [--update-baseline] [--details] [--show-holdout]",
};

const AI: Mode = Mode {
    ai: true,
    keys: ["labels", "tp", "fp", "fn", "provider_labels", "provider_agree", "duplicates", "optional_hit"],
    groups: &["kinds", "languages"],
    agree: &[("provider_agree", "provider agreement")],
    baseline: "AI_BASELINE.json",
    description: "Precision and recall of `aegisq scan --ai` (experimental, UNREVIEWED) on the AI corpus in \
                  tests/corpus, written by `cargo xtask corpus-eval-ai --update-baseline`. CI fails when any split \
                  and kind or language falls below these values.",
    gate: "AI corpus gate",
    changed: "the manifest, labels or synthetic files changed since the baseline was written; rerun with \
              --update-baseline and commit AI_BASELINE.json with the change",
    usage: "usage: cargo xtask corpus-eval-ai [--manifest M] [--cache DIR] [--synthetic DIR] [--baseline B]
                                 [--aegisq CMD] [--update-baseline] [--details] [--show-holdout]",
};

fn corpus_dir() -> PathBuf {
    repo().join("tests/corpus")
}

/// The language of a file by its extension (Python's os.path.splitext,
/// lower-cased); `other` names any other file.
pub fn language_of(path: &str, other: &'static str) -> &'static str {
    let base = path.rsplit('/').next().unwrap_or(path);
    let start = base.len() - base.trim_start_matches('.').len();
    let ext = match base[start..].rfind('.') {
        Some(i) => base[start + i..].to_lowercase(),
        None => return other,
    };
    match ext.as_str() {
        ".rs" => "rust",
        ".js" | ".mjs" | ".cjs" | ".jsx" => "javascript",
        ".ts" | ".mts" | ".cts" | ".tsx" => "typescript",
        ".py" => "python",
        ".java" => "java",
        ".go" => "go",
        ".cs" => "csharp",
        ".c" | ".h" => "c",
        _ => other,
    }
}

/// A family name reduced to lower-case letters and digits.
pub fn norm_family(f: &str) -> String {
    f.to_lowercase().chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect()
}

/// A provider name reduced to its letters and digits, lower-cased.
pub fn norm_provider(p: Option<&str>) -> String {
    p.unwrap_or("").to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Canonical algorithm name -> family, from the classification snapshot.
pub fn load_names(path: &Path) -> CResult<BTreeMap<String, String>> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut names = BTreeMap::new();
    let mut in_table = false;
    for line in text.split_inclusive('\n') {
        if line.starts_with("## ") {
            in_table = line.trim() == "## Algorithms";
            continue;
        }
        if in_table && line.contains('|') {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            names.insert(cols[0].to_string(), cols[1].to_string());
        }
    }
    if names.is_empty() {
        return Err(format!("{}: no algorithm table", path.display()));
    }
    Ok(names)
}

fn labels_path(corpus_dir: &Path, id: &str, split: &str, ai: bool) -> PathBuf {
    let mut p = corpus_dir.join(match split {
        "holdout" => "holdout",
        "calibration" => "calibration",
        _ => "labels",
    });
    if ai {
        p.push("ai");
    }
    p.join(format!("{id}.toml"))
}

fn digest_line(h: &mut Sha256, name: &[u8], path: &Path) -> CResult<()> {
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    h.update(name);
    h.update(b"\0");
    h.update(hex(&Sha256::digest(&data)).as_bytes());
    h.update(b"\n");
    Ok(())
}

fn base_name(path: &Path) -> Vec<u8> {
    path.file_name().map(|n| n.to_string_lossy().into_owned().into_bytes()).unwrap_or_default()
}

/// SHA-256 over the manifest, every label file and (for the AI corpus) the
/// synthetic files, so a baseline is only compared with the inputs it was
/// computed from.
fn labels_digest(corpus_dir: &Path, m: &corpus::Manifest, synthetic: Option<&Path>) -> CResult<String> {
    let mut h = Sha256::new();
    let mut repos: Vec<(&str, &str)> = m.repos.iter().map(|r| (r.id.as_str(), r.split.as_str())).collect();
    repos.sort();
    if synthetic.is_some() {
        repos.push((SYNTHETIC_ID, "train"));
    }
    digest_line(&mut h, &base_name(&m.path), &m.path)?;
    for (id, split) in repos {
        let p = labels_path(corpus_dir, id, split, synthetic.is_some());
        digest_line(&mut h, &base_name(&p), &p)?;
    }
    if let Some(root) = synthetic {
        let mut files = corpus::walk_files(root)?;
        files.sort();
        for rel in files {
            digest_line(&mut h, format!("synthetic/{rel}").as_bytes(), &join_rel(root, &rel))?;
        }
    }
    Ok(hex(&h.finalize()))
}

fn count_lines(path: &Path) -> CResult<i64> {
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let n = data.iter().filter(|&&b| b == b'\n').count() as i64;
    Ok(n + i64::from(!(data.ends_with(b"\n") || data.is_empty())))
}

/// One checked label: `name` is the algorithm (or AI kind), `extra` the usage
/// (or the provider, if the label names one).
#[derive(Clone, Debug)]
struct Label {
    file: String,
    line: i64,
    end: i64,
    name: String,
    extra: Option<String>,
    optional: bool,
    /// The evidence class (algorithm labels only), if the label gives one.
    class: Option<String>,
}

/// The evidence classes a cryptography label may name in `class`
/// (docs/SEMANTIC_DISCOVERY_SPEC.md, section 2). Descriptive: recall is
/// reported per class, and nothing is gated on it.
const CLASSES: &[&str] = &["advertised", "configuration", "direct", "transitive"];

/// The class shown for a label without one.
const UNCLASSIFIED: &str = "unclassified";

struct LabelSet {
    files: Vec<String>,
    labels: Vec<Label>,
}

/// Python's repr of a TOML value in a message.
fn toml_repr(v: Option<&toml::Value>) -> String {
    match v {
        Some(toml::Value::String(s)) => py_repr(s),
        Some(toml::Value::Boolean(b)) => if *b { "True" } else { "False" }.into(),
        Some(other) => other.to_string(),
        None => "None".into(),
    }
}

/// Load and check a label file. With `root` (the extracted tree), also check
/// that every scoped file exists and every line is inside its file.
fn load_labels(
    path: &Path,
    repo_id: &str,
    names: Option<&BTreeMap<String, String>>,
    root: Option<&Path>,
    mode: &Mode,
) -> CResult<LabelSet> {
    let p = path.display();
    let size = fs::metadata(path).map_err(|e| format!("{p}: {e}"))?.len();
    if size > MAX_LABEL_FILE {
        return Err(format!("{p}: larger than {MAX_LABEL_FILE} bytes"));
    }
    let doc = load_toml(path, MAX_LABEL_FILE)?;
    let unknown: BTreeSet<&String> = doc.keys().filter(|k| !["schema_version", "repo", "files", "label"].contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        return Err(format!("{p}: unknown keys {}", py_list(&unknown)));
    }
    if doc.get("schema_version").and_then(toml::Value::as_integer) != Some(1) {
        return Err(format!("{p}: schema_version must be 1"));
    }
    if doc.get("repo").and_then(toml::Value::as_str) != Some(repo_id) {
        return Err(format!("{p}: repo must be {}", py_repr(repo_id)));
    }
    let files = match doc.get("files").and_then(toml::Value::as_array) {
        Some(a) if !a.is_empty() && a.iter().all(toml::Value::is_str) => a,
        _ => return Err(format!("{p}: files must be a non-empty list of paths")),
    };
    let files: Vec<String> =
        files.iter().map(|x| safe_relpath(x.as_str().unwrap_or(""), &format!("{p}: files"))).collect::<CResult<_>>()?;
    if files.iter().collect::<BTreeSet<_>>().len() != files.len() {
        return Err(format!("{p}: a file is listed twice"));
    }
    let mut lengths = BTreeMap::new();
    if let Some(root) = root {
        let missing = if mode.ai { "is not in the tree" } else { "is not in the extracted tree" };
        for rel in &files {
            let f = join_rel(root, rel);
            if !f.is_file() {
                return Err(format!("{p}: {rel} {missing}"));
            }
            lengths.insert(rel.clone(), count_lines(&f)?);
        }
    }
    let raw = match doc.get("label") {
        None => Vec::new(),
        Some(toml::Value::Array(a)) => a.clone(),
        Some(_) => return Err(format!("{p}: label must be an array of tables")),
    };
    let (keys, required): (&[&str], &[&str]) = if mode.ai {
        (&["file", "line", "end_line", "kind", "provider", "optional", "note"], &["file", "line", "kind"])
    } else {
        (&["file", "line", "end_line", "algorithm", "usage", "optional", "note", "class"], &["file", "line", "algorithm", "usage"])
    };
    let mut labels = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, lab) in raw.iter().enumerate() {
        let where_ = format!("{p}: label #{}", i + 1);
        let Some(t) = lab.as_table() else { return Err(format!("{where_}: not a table")) };
        let extra: BTreeSet<&String> = t.keys().filter(|k| !keys.contains(&k.as_str())).collect();
        if !extra.is_empty() {
            return Err(format!("{where_}: unknown keys {}", py_list(&extra)));
        }
        for k in required {
            if !t.contains_key(*k) {
                return Err(format!("{where_}: missing {k}"));
            }
        }
        let file = match t.get("file").and_then(toml::Value::as_str) {
            Some(f) if files.iter().any(|x| x == f) => f.to_string(),
            _ => return Err(format!("{where_}: {} is not listed in files", toml_repr(t.get("file")))),
        };
        let line = t.get("line").and_then(toml::Value::as_integer);
        let end = if t.contains_key("end_line") { t.get("end_line").and_then(toml::Value::as_integer) } else { line };
        let (Some(line), Some(end)) = (line, end) else {
            return Err(format!("{where_}: line and end_line must be integers"));
        };
        if line < 1 || end < line {
            return Err(format!("{where_}: lines {line}-{end} are not a range"));
        }
        if let Some(n) = lengths.get(&file) {
            if end > *n {
                return Err(format!("{where_}: line {end} is past the end of {file} ({n} lines)"));
            }
        }
        let (name, extra) = if mode.ai {
            let kind = t.get("kind").and_then(toml::Value::as_str).filter(|k| KINDS.contains(k));
            let Some(kind) = kind else {
                return Err(format!("{where_}: kind must be one of {}", py_list(KINDS)));
            };
            let provider = match t.get("provider") {
                None => None,
                Some(toml::Value::String(s)) if !s.is_empty() => Some(s.clone()),
                Some(_) => return Err(format!("{where_}: provider must be a non-empty string")),
            };
            (kind.to_string(), provider)
        } else {
            let names = names.expect("the algorithm gate has names");
            let alg = t.get("algorithm").and_then(toml::Value::as_str).filter(|a| names.contains_key(*a));
            let Some(alg) = alg else {
                return Err(format!("{where_}: {} is not an algorithm name in the classification table", toml_repr(t.get("algorithm"))));
            };
            let usage = t.get("usage").and_then(toml::Value::as_str).filter(|u| USAGES.contains(u));
            let Some(usage) = usage else {
                return Err(format!("{where_}: usage must be one of {}", py_list(USAGES)));
            };
            (alg.to_string(), Some(usage.to_string()))
        };
        let optional = match t.get("optional") {
            None => false,
            Some(toml::Value::Boolean(b)) => *b,
            Some(_) => return Err(format!("{where_}: optional must be true or false")),
        };
        if t.get("note").is_some_and(|n| !n.is_str()) {
            return Err(format!("{where_}: note must be a string"));
        }
        let class = match t.get("class") {
            None => None,
            Some(toml::Value::String(c)) if CLASSES.contains(&c.as_str()) => Some(c.clone()),
            Some(_) => return Err(format!("{where_}: class must be one of {}", py_list(CLASSES))),
        };
        if !seen.insert((file.clone(), line, name.clone())) {
            return Err(format!("{where_}: duplicate label {file}:{line} {name}"));
        }
        labels.push(Label { file, line, end, name, extra, optional, class });
    }
    Ok(LabelSet { files, labels })
}

/// A finding (or AI asset) in a labelled file.
struct Found {
    line: i64,
    /// The algorithm name (as a string, if it is one) or the AI kind.
    name: Option<String>,
    /// Printed as Python's str() of the name.
    name_shown: String,
    family: String,
    /// The usage (algorithms) or provider (AI), if a string.
    extra: Option<String>,
    /// The provider printed (`-` when none).
    extra_shown: String,
    detector: String,
    detector_shown: String,
}

struct Outcome {
    kind: &'static str,
    path: String,
    line: i64,
    x: String,
    y: String,
}

/// Each measured repository: id -> (split, evaluation).
type PerRepo = BTreeMap<String, (String, Eval)>;
/// A split's breakdowns (one map per group) and its total.
type SplitCounts = (Vec<BTreeMap<String, Counts>>, Counts);

/// Counts per group (language, or kind and language) and the outcomes.
struct Eval {
    groups: Vec<BTreeMap<String, Counts>>,
    outcomes: Vec<Outcome>,
    /// Required labels and true positives per evidence class (algorithm
    /// labels only; empty for the AI corpus).
    classes: BTreeMap<String, (i64, i64)>,
}

fn as_line(v: Option<&Value>) -> Option<i64> {
    v.and_then(Value::as_i64).filter(|_| v.is_some_and(Value::is_i64) || v.is_some_and(Value::is_u64))
}

fn findings_by_file(items: &[Value], scope: &BTreeSet<&str>, names: Option<&BTreeMap<String, String>>) -> BTreeMap<String, Vec<Found>> {
    let mut by_file: BTreeMap<String, Vec<Found>> = BTreeMap::new();
    for f in items {
        let Some(obj) = f.as_object() else { continue };
        let loc = obj.get("location").filter(|l| truthy(Some(l)));
        let path = loc.and_then(|l| l.get("path")).and_then(Value::as_str);
        let Some(path) = path.filter(|p| scope.contains(p)) else { continue };
        let Some(line) = as_line(loc.and_then(|l| l.get("line"))) else { continue };
        let fnd = match names {
            Some(names) => {
                let alg = obj.get("algorithm").filter(|a| a.is_object() && truthy(Some(a)));
                let asset = obj.get("asset").filter(|a| truthy(Some(a)));
                if asset.and_then(|a| a.get("type")).and_then(Value::as_str) != Some("algorithm") {
                    continue;
                }
                let Some(alg) = alg else { continue };
                let name_v = alg.get("name");
                let name = name_v.and_then(Value::as_str).map(String::from);
                let family = match name.as_deref().and_then(|n| names.get(n)) {
                    Some(fam) => norm_family(fam),
                    None => {
                        let fallback = alg.get("family").filter(|v| truthy(Some(v)));
                        norm_family(&py_str(fallback.or(name_v)))
                    }
                };
                let det = obj.get("detector");
                Found {
                    line,
                    name,
                    name_shown: py_str(name_v),
                    family,
                    extra: obj.get("usage").and_then(Value::as_str).map(String::from),
                    extra_shown: String::new(),
                    detector: det.filter(|d| truthy(Some(d))).and_then(Value::as_str).unwrap_or("").to_string(),
                    detector_shown: py_str(det),
                }
            }
            None => {
                let Some(kind) = obj.get("kind").and_then(Value::as_str).filter(|k| KINDS.contains(k)) else {
                    continue;
                };
                let prov = obj.get("provider").filter(|p| truthy(Some(p)));
                let det = obj.get("detector");
                Found {
                    line,
                    name: Some(kind.to_string()),
                    name_shown: kind.to_string(),
                    family: String::new(),
                    extra: prov.and_then(Value::as_str).map(String::from),
                    extra_shown: prov.map(|p| py_str(Some(p))).unwrap_or_else(|| "-".into()),
                    detector: det.filter(|d| truthy(Some(d))).and_then(Value::as_str).unwrap_or("").to_string(),
                    detector_shown: py_str(det),
                }
            }
        };
        by_file.entry(path.to_string()).or_default().push(fnd);
    }
    by_file
}

struct Slot {
    lab: Label,
    family: String,
    hit: Option<usize>,
    exact: bool,
}

/// Match one repository's algorithm findings with its labels.
fn evaluate(set: &LabelSet, findings: &[Value], names: &BTreeMap<String, String>) -> Eval {
    let scope: BTreeSet<&str> = set.files.iter().map(String::as_str).collect();
    let mut by_file = findings_by_file(findings, &scope, Some(names));
    let mut counts: BTreeMap<String, Counts> = BTreeMap::new();
    let mut outcomes = Vec::new();
    let mut classes: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for path in &scope {
        let c = counts.entry(language_of(path, "other").to_string()).or_default();
        let mut labs: Vec<&Label> = set.labels.iter().filter(|l| l.file == *path).collect();
        labs.sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        let slot = |l: &Label| Slot { lab: l.clone(), family: norm_family(&names[&l.name]), hit: None, exact: false };
        let mut req: Vec<Slot> = labs.iter().filter(|l| !l.optional).map(|l| slot(l)).collect();
        let mut opt: Vec<Slot> = labs.iter().filter(|l| l.optional).map(|l| slot(l)).collect();
        let mut fnds = by_file.remove(*path).unwrap_or_default();
        fnds.sort_by(|a, b| {
            (a.line, a.name.as_deref().unwrap_or(""), &a.detector).cmp(&(b.line, b.name.as_deref().unwrap_or(""), &b.detector))
        });
        c[LABELS] += req.len() as i64;
        let inside = |s: &Slot, f: &Found| s.lab.line <= f.line && f.line <= s.lab.end;
        let mut left = Vec::new();
        for (i, f) in fnds.iter().enumerate() {
            let hit = req.iter_mut().find(|s| s.hit.is_none() && inside(s, f) && Some(&s.lab.name) == f.name.as_ref());
            match hit {
                Some(s) => (s.hit, s.exact) = (Some(i), true),
                None => left.push(i),
            }
        }
        let mut rest = Vec::new();
        for i in left {
            let f = &fnds[i];
            match req.iter_mut().find(|s| s.hit.is_none() && inside(s, f) && s.family == f.family) {
                Some(s) => (s.hit, s.exact) = (Some(i), false),
                None => rest.push(i),
            }
        }
        for i in rest {
            let f = &fnds[i];
            if req.iter().any(|s| s.hit.is_some() && inside(s, f) && s.family == f.family) {
                c[DUP] += 1;
                continue;
            }
            if let Some(s) = opt.iter_mut().find(|s| inside(s, f) && s.family == f.family) {
                if s.hit.is_none() {
                    s.hit = Some(i);
                    c[OPT_HIT] += 1;
                } else {
                    c[DUP] += 1;
                }
                continue;
            }
            c[FP] += 1;
            outcomes.push(Outcome {
                kind: "false positive",
                path: path.to_string(),
                line: f.line,
                x: f.name_shown.clone(),
                y: f.detector_shown.clone(),
            });
        }
        for s in &req {
            let cls = classes.entry(s.lab.class.clone().unwrap_or_else(|| UNCLASSIFIED.into())).or_default();
            cls.0 += 1;
            cls.1 += i64::from(s.hit.is_some());
            let Some(i) = s.hit else {
                c[FN] += 1;
                outcomes.push(Outcome {
                    kind: "missed",
                    path: path.to_string(),
                    line: s.lab.line,
                    x: s.lab.name.clone(),
                    y: s.lab.extra.clone().unwrap_or_default(),
                });
                continue;
            };
            c[TP] += 1;
            c[4] += i64::from(s.exact);
            c[5] += i64::from(fnds[i].extra.is_some() && fnds[i].extra == s.lab.extra);
            if !s.exact {
                outcomes.push(Outcome {
                    kind: "found as",
                    path: path.to_string(),
                    line: s.lab.line,
                    x: s.lab.name.clone(),
                    y: fnds[i].name_shown.clone(),
                });
            }
        }
    }
    Eval { groups: vec![counts], outcomes, classes }
}

/// Match one package's AI assets with its labels.
fn evaluate_ai(set: &LabelSet, assets: &[Value]) -> Eval {
    let scope: BTreeSet<&str> = set.files.iter().map(String::as_str).collect();
    let mut by_file = findings_by_file(assets, &scope, None);
    let mut by_kind: BTreeMap<String, Counts> = BTreeMap::new();
    let mut by_lang: BTreeMap<String, Counts> = BTreeMap::new();
    let mut outcomes = Vec::new();
    let mut bump = |kind: &str, path: &str, k: usize, n: i64| {
        by_kind.entry(kind.to_string()).or_default()[k] += n;
        by_lang.entry(language_of(path, "config").to_string()).or_default()[k] += n;
    };
    for path in &scope {
        let mut labs: Vec<&Label> = set.labels.iter().filter(|l| l.file == *path).collect();
        labs.sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        let slot = |l: &Label| Slot { lab: l.clone(), family: String::new(), hit: None, exact: false };
        let mut req: Vec<Slot> = labs.iter().filter(|l| !l.optional).map(|l| slot(l)).collect();
        let mut opt: Vec<Slot> = labs.iter().filter(|l| l.optional).map(|l| slot(l)).collect();
        bump("", path, LABELS, 0); // the language row exists even with no labels
        for s in &req {
            bump(&s.lab.name, path, LABELS, 1);
        }
        let mut fnds = by_file.remove(*path).unwrap_or_default();
        fnds.sort_by(|a, b| {
            (a.line, &a.name, a.extra.as_deref().unwrap_or(""), &a.detector).cmp(&(
                b.line,
                &b.name,
                b.extra.as_deref().unwrap_or(""),
                &b.detector,
            ))
        });
        let inside = |s: &Slot, f: &Found| Some(&s.lab.name) == f.name.as_ref() && s.lab.line <= f.line && f.line <= s.lab.end;
        for (i, f) in fnds.iter().enumerate() {
            let kind = f.name.clone().unwrap_or_default();
            if let Some(s) = req.iter_mut().find(|s| s.hit.is_none() && inside(s, f)) {
                s.hit = Some(i);
                continue;
            }
            if req.iter().any(|s| s.hit.is_some() && inside(s, f)) {
                bump(&kind, path, DUP, 1);
                continue;
            }
            if let Some(s) = opt.iter_mut().find(|s| inside(s, f)) {
                bump(&kind, path, if s.hit.is_none() { OPT_HIT } else { DUP }, 1);
                s.hit = s.hit.or(Some(i));
                continue;
            }
            bump(&kind, path, FP, 1);
            outcomes.push(Outcome { kind: "false positive", path: path.to_string(), line: f.line, x: kind, y: f.extra_shown.clone() });
        }
        for s in &req {
            let provider = s.lab.extra.as_deref();
            let Some(i) = s.hit else {
                bump(&s.lab.name, path, FN, 1);
                outcomes.push(Outcome {
                    kind: "missed",
                    path: path.to_string(),
                    line: s.lab.line,
                    x: s.lab.name.clone(),
                    y: provider.unwrap_or("-").to_string(),
                });
                continue;
            };
            let agree = provider.is_some() && norm_provider(provider) == norm_provider(fnds[i].extra.as_deref());
            bump(&s.lab.name, path, TP, 1);
            bump(&s.lab.name, path, 4, i64::from(provider.is_some()));
            bump(&s.lab.name, path, 5, i64::from(agree));
            if let (Some(p), false) = (provider, agree) {
                outcomes.push(Outcome {
                    kind: "provider",
                    path: path.to_string(),
                    line: s.lab.line,
                    x: s.lab.name.clone(),
                    y: format!("{p} found as {}", fnds[i].extra_shown),
                });
            }
        }
    }
    // The language-row placeholder above used an empty kind; drop it.
    by_kind.remove("");
    Eval { groups: vec![by_kind, by_lang], outcomes, classes: BTreeMap::new() }
}

/// POSIX shell words (Python's shlex.split).
fn shell_words(s: &str) -> CResult<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut have = false;
    let mut chars = s.chars();
    let unclosed = || "No closing quotation".to_string();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                have = true;
                loop {
                    match chars.next().ok_or_else(unclosed)? {
                        '\'' => break,
                        x => cur.push(x),
                    }
                }
            }
            '"' => {
                have = true;
                loop {
                    match chars.next().ok_or_else(unclosed)? {
                        '"' => break,
                        '\\' => match chars.next().ok_or_else(unclosed)? {
                            x @ ('"' | '\\' | '$' | '`' | '\n') => cur.push(x),
                            x => {
                                cur.push('\\');
                                cur.push(x);
                            }
                        },
                        x => cur.push(x),
                    }
                }
            }
            '\\' => {
                have = true;
                cur.push(chars.next().ok_or_else(|| "No escaped character".to_string())?);
            }
            c if c.is_whitespace() => {
                if have {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            c => {
                have = true;
                cur.push(c);
            }
        }
    }
    if have {
        out.push(cur);
    }
    Ok(out)
}

/// Run `aegisq scan` (with --ai in the AI mode) on a tree and read its report.
fn run_scan(aegisq: &str, root: &Path, out: &Path, ai: bool) -> CResult<Value> {
    let mut cmd = shell_words(aegisq).map_err(|e| format!("cannot run {aegisq}: {e}"))?;
    cmd.push("scan".into());
    cmd.push(root.display().to_string());
    if ai {
        cmd.push("--ai".into());
    }
    cmd.extend(["--format", "json", "--output"].map(String::from));
    cmd.push(out.display().to_string());
    cmd.extend(["--include-vendored", "--no-suppressions", "--reproducible"].map(String::from));
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", cmd[0]))?;
    let mut pipe = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + SCAN_TIMEOUT;
    let status = loop {
        match child.try_wait().map_err(|e| format!("cannot run {}: {e}", cmd[0]))? {
            Some(s) => break s,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot run {}: timed out after {} seconds", cmd[0], SCAN_TIMEOUT.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let stderr = reader.join().unwrap_or_default();
    if !status.success() {
        let text = String::from_utf8_lossy(&stderr);
        let lines: Vec<&str> = text.trim().lines().collect();
        let tail = lines[lines.len().saturating_sub(3)..].join(" / ");
        #[cfg(unix)]
        let code = {
            use std::os::unix::process::ExitStatusExt;
            status.code().or(status.signal().map(|s| -s)).unwrap_or(-1)
        };
        #[cfg(not(unix))]
        let code = status.code().unwrap_or(-1);
        let head = cmd[..3.min(cmd.len())].join(" ");
        if ai {
            let hint = if text.contains("--ai") { " (build it with --features experimental-ai)" } else { "" };
            return Err(format!("`{head} --ai ...` exited {code}{hint}: {tail}"));
        }
        return Err(format!("`{head} ...` exited {code}: {tail}"));
    }
    let raw = read_capped(out, MAX_REPORT).map_err(|_| format!("{}: report larger than {MAX_REPORT} bytes", out.display()))?;
    let report: Value = serde_json::from_slice(&raw).map_err(|e| format!("scanner report for {}: {e}", root.display()))?;
    let list = if ai { "ai_assets" } else { "findings" };
    if !report.get(list).is_some_and(Value::is_array) {
        return Err(if ai {
            format!("scanner report for {} has no ai_assets list (was --ai honoured?)", root.display())
        } else {
            format!("scanner report for {} has no findings list", root.display())
        });
    }
    Ok(report)
}

/// `round(x, 6)` as Python computes it (correctly rounded, half to even on
/// the exact value).
fn round6(x: f64) -> f64 {
    format!("{x:.6}").parse().unwrap_or(x)
}

fn add(into: &mut Counts, c: &Counts) {
    for (a, b) in into.iter_mut().zip(c) {
        *a += b;
    }
}

/// A counts row: the mode's keys, `split` where given, then precision and
/// recall.
fn row(mode: &Mode, c: &Counts, split: Option<&str>) -> J {
    let mut v: Vec<(String, J)> = mode.keys.iter().zip(c).map(|(k, n)| (k.to_string(), J::Int(*n))).collect();
    if let Some(s) = split {
        v.push(("split".into(), J::Str(s.into())));
    }
    let ratio = |n: i64, d: i64| if d != 0 { J::Float(round6(n as f64 / d as f64)) } else { J::Null };
    v.push(("precision".into(), ratio(c[TP], c[TP] + c[FP])));
    v.push(("recall".into(), ratio(c[TP], c[TP] + c[FN])));
    J::Obj(v)
}

fn build_report(mode: &Mode, per_repo: &PerRepo, digest: &str, version: &J) -> J {
    // split -> (one map per group, total)
    let mut splits: BTreeMap<&str, SplitCounts> = BTreeMap::new();
    for (split, res) in per_repo.values() {
        let s = splits.entry(split).or_insert_with(|| (vec![BTreeMap::new(); mode.groups.len()], Counts::default()));
        for (g, group) in res.groups.iter().enumerate() {
            for (name, c) in group {
                add(s.0[g].entry(name.clone()).or_default(), c);
                if g == 0 {
                    add(&mut s.1, c);
                }
            }
        }
    }
    let mut splits_j = Vec::new();
    for (name, (groups, total)) in &splits {
        let mut v: Vec<(String, J)> = mode
            .groups
            .iter()
            .zip(groups)
            .map(|(g, m)| (g.to_string(), J::Obj(m.iter().map(|(k, c)| (k.clone(), row(mode, c, None))).collect())))
            .collect();
        v.push(("total".into(), row(mode, total, None)));
        splits_j.push((name.to_string(), J::Obj(v)));
    }
    let mut repos_j = Vec::new();
    for (rid, (split, res)) in per_repo {
        if split != "train" {
            continue; // held-out and calibration repositories appear only inside the split aggregates
        }
        let mut tot = Counts::default();
        for c in res.groups[0].values() {
            add(&mut tot, c);
        }
        repos_j.push((rid.clone(), row(mode, &tot, Some(split))));
    }
    J::Obj(vec![
        ("schema_version".into(), J::Int(1)),
        ("description".into(), J::Str(mode.description.into())),
        ("aegisq_version".into(), version.clone()),
        ("labels_sha256".into(), J::Str(digest.into())),
        ("splits".into(), J::Obj(splits_j)),
        ("repos".into(), J::Obj(repos_j)),
    ])
}

fn num(v: Option<&J>) -> Option<f64> {
    match v? {
        J::Float(f) => Some(*f),
        J::Int(i) => Some(*i as f64),
        J::UInt(u) => Some(*u as f64),
        _ => None,
    }
}

/// A value as Python's str() prints it in an f-string.
fn py_shown(v: Option<&J>) -> String {
    match v {
        None | Some(J::Null) => "None".into(),
        Some(J::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(J::Str(s)) => s.clone(),
        Some(other) => pyjson::dumps(other, DEFAULT),
    }
}

fn sorted_entries(v: Option<&J>) -> Vec<(&String, &J)> {
    let mut out: Vec<(&String, &J)> = match v {
        Some(J::Obj(o)) => o.iter().map(|(k, v)| (k, v)).collect(),
        _ => Vec::new(),
    };
    out.sort_by(|a, b| a.0.cmp(b.0));
    out
}

fn regressions(mode: &Mode, base: &J, cur: &J) -> Vec<String> {
    let mut problems = Vec::new();
    for (split, sb) in sorted_entries(base.get("splits")) {
        for dim in mode.groups {
            let sc = cur.get("splits").and_then(|s| s.get(split)).and_then(|s| s.get(dim));
            for (name, b) in sorted_entries(sb.get(dim)) {
                let Some(c) = sc.and_then(|s| s.get(name)) else {
                    problems.push(format!("{split}/{name}: no longer measured"));
                    continue;
                };
                for k in ["precision", "recall"] {
                    if let Some(bv) = num(b.get(k)) {
                        let cv = num(c.get(k));
                        if cv.is_none_or(|cv| cv < bv - 1e-9) {
                            let shown = cv.map(|x| format!("{x:.4}")).unwrap_or_else(|| "none".into());
                            problems.push(format!("{split}/{name}: {k} fell from {bv:.4} to {shown}"));
                        }
                    }
                }
                for (k, what) in mode.agree {
                    let cv = c.get(k).and_then(J::as_i128).unwrap_or(0);
                    if cv < b.get(k).and_then(J::as_i128).unwrap_or(0) {
                        problems.push(format!("{split}/{name}: {what} fell from {} to {cv}", py_shown(b.get(k))));
                    }
                }
            }
        }
    }
    problems
}

fn fmt3(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.3}")).unwrap_or_else(|| "-".into())
}

fn int(c: &J, k: &str) -> i128 {
    c.get(k).and_then(J::as_i128).unwrap_or(0)
}

fn print_table(mode: &Mode, report: &J, out: &mut dyn Write) {
    let splits = match report.get("splits") {
        Some(J::Obj(o)) => o,
        _ => return,
    };
    if !mode.ai {
        w!(
            out,
            "{:8} {:11} {:>6} {:>5} {:>5} {:>5} {:>9} {:>7} {:>6} {:>6} {:>4}",
            "split",
            "language",
            "labels",
            "tp",
            "fp",
            "fn",
            "precision",
            "recall",
            "exact",
            "usage",
            "dup"
        );
    } else {
        w!(
            out,
            "{:8} {:5} {:16} {:>6} {:>4} {:>4} {:>4} {:>9} {:>7} {:>8} {:>4}",
            "split",
            "by",
            "name",
            "labels",
            "tp",
            "fp",
            "fn",
            "precision",
            "recall",
            "provider",
            "dup"
        );
    }
    for (split, s) in splits {
        let total = s.get("total").cloned().unwrap_or_default();
        let mut rows: Vec<(&str, &str, &J)> = Vec::new();
        for (dim, by) in mode.groups.iter().zip(["kind", "lang"].iter().skip(usize::from(!mode.ai))) {
            if let Some(J::Obj(o)) = s.get(dim) {
                rows.extend(o.iter().map(|(k, c)| (*by, k.as_str(), c)));
            }
        }
        rows.push(("all", "all", &total));
        for (by, name, c) in rows {
            let (p, r) = (fmt3(num(c.get("precision"))), fmt3(num(c.get("recall"))));
            if !mode.ai {
                w!(
                    out,
                    "{split:8} {name:11} {:6} {:5} {:5} {:5} {p:>9} {r:>7} {:6} {:6} {:4}",
                    int(c, "labels"),
                    int(c, "tp"),
                    int(c, "fp"),
                    int(c, "fn"),
                    int(c, "exact"),
                    int(c, "usage_agree"),
                    int(c, "duplicates")
                );
            } else {
                w!(
                    out,
                    "{split:8} {by:5} {name:16} {:6} {:4} {:4} {:4} {p:>9} {r:>7} {:>8} {:4}",
                    int(c, "labels"),
                    int(c, "tp"),
                    int(c, "fp"),
                    int(c, "fn"),
                    int(c, "provider_agree"),
                    int(c, "duplicates")
                );
            }
        }
    }
}

struct Args {
    manifest: PathBuf,
    cache: Option<PathBuf>,
    baseline: PathBuf,
    aegisq: String,
    names: PathBuf,
    synthetic: PathBuf,
    update: bool,
    details: bool,
    show_holdout: bool,
}

fn parse(args: Vec<String>, mode: &Mode) -> Result<Args, String> {
    let dir = corpus_dir();
    let mut a = Args {
        manifest: dir.join(if mode.ai { "AI_MANIFEST.toml" } else { "MANIFEST.toml" }),
        cache: None,
        baseline: dir.join(mode.baseline),
        aegisq: std::env::var("AEGISQ_BIN").unwrap_or_else(|_| repo().join("target/release/aegisq").display().to_string()),
        names: repo().join("crates/aegisq-core/tests/snapshots/classification.txt"),
        synthetic: dir.join("ai-synthetic"),
        update: false,
        details: false,
        show_holdout: false,
    };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(&arg);
        let mut value = || inline.clone().or_else(|| it.next()).ok_or_else(|| format!("{flag} expects a value"));
        match flag.as_str() {
            "--manifest" => a.manifest = PathBuf::from(value()?),
            "--cache" => a.cache = Some(PathBuf::from(value()?)),
            "--baseline" => a.baseline = PathBuf::from(value()?),
            "--aegisq" => a.aegisq = value()?,
            "--names" if !mode.ai => a.names = PathBuf::from(value()?),
            "--synthetic" if mode.ai => a.synthetic = PathBuf::from(value()?),
            "--update-baseline" if inline.is_none() => a.update = true,
            "--details" if inline.is_none() => a.details = true,
            "--show-holdout" if inline.is_none() => a.show_holdout = true,
            _ => return Err(format!("unrecognized argument: {arg}")),
        }
    }
    Ok(a)
}

fn measure(mode: &Mode, a: &Args) -> CResult<(PerRepo, String, J)> {
    let cache = a.cache.clone().unwrap_or_else(corpus::default_cache);
    let manifest_abs = std::path::absolute(&a.manifest).map_err(|e| format!("{}: {e}", a.manifest.display()))?;
    let corpus_dir = manifest_abs.parent().unwrap_or(Path::new("/")).to_path_buf();
    let m = corpus::load_manifest(&a.manifest)?;
    let names = if mode.ai { None } else { Some(load_names(&a.names)?) };
    let synthetic = if mode.ai {
        if m.repos.iter().any(|r| r.id == SYNTHETIC_ID) {
            return Err(format!("{}: the id {} is reserved for the synthetic negatives", a.manifest.display(), py_repr(SYNTHETIC_ID)));
        }
        if !a.synthetic.is_dir() {
            return Err(format!("{}: no synthetic negatives directory", a.synthetic.display()));
        }
        Some(a.synthetic.as_path())
    } else {
        None
    };
    let digest = labels_digest(&corpus_dir, &m, synthetic)?;
    let fetch_hint = if mode.ai {
        let rel = manifest_abs.strip_prefix(repo()).map(|p| p.display().to_string());
        format!("cargo xtask corpus --manifest {} fetch", rel.unwrap_or_else(|_| a.manifest.display().to_string()))
    } else {
        "cargo xtask corpus fetch".to_string()
    };
    let mut targets: Vec<(String, String, PathBuf)> = Vec::new();
    for r in &m.repos {
        if !corpus::is_verified(&cache, r) {
            return Err(format!("{} is not fetched or does not match the manifest in {}; run: {fetch_hint}", r.id, cache.display()));
        }
        targets.push((r.id.clone(), r.split.clone(), corpus::scan_root(&cache, r)));
    }
    if let Some(root) = synthetic {
        targets.push((SYNTHETIC_ID.into(), "train".into(), root.to_path_buf()));
    }
    let tmp = TempDir::try_new("aegisq-corpus").map_err(|e| format!("temporary directory: {e}"))?;
    let mut per_repo = BTreeMap::new();
    let mut version = J::Null;
    for (id, split, root) in targets {
        let labels = load_labels(&labels_path(&corpus_dir, &id, &split, mode.ai), &id, names.as_ref(), Some(&root), mode)?;
        let report = run_scan(&a.aegisq, &root, &tmp.0.join(format!("{id}.json")), mode.ai)?;
        if let Some(v) = report.get("version") {
            version = to_j(v);
        }
        let res = match &names {
            Some(n) => evaluate(&labels, report["findings"].as_array().map_or(&[], Vec::as_slice), n),
            None => evaluate_ai(&labels, report["ai_assets"].as_array().map_or(&[], Vec::as_slice)),
        };
        per_repo.insert(id, (split, res));
    }
    Ok((per_repo, digest, version))
}

/// Recall per evidence class, when any label names a class: per split, as
/// aggregates only (no package or file is named), so held-out figures show
/// nothing a rule writer may not see. Descriptive; nothing is gated on it.
fn print_classes(per_repo: &PerRepo, out: &mut dyn Write) {
    let mut by_split: BTreeMap<&str, BTreeMap<&str, (i64, i64)>> = BTreeMap::new();
    for (split, res) in per_repo.values() {
        for (class, (labels, tp)) in &res.classes {
            let c = by_split.entry(split.as_str()).or_default().entry(class.as_str()).or_default();
            c.0 += labels;
            c.1 += tp;
        }
    }
    let classified = by_split.values().any(|m| m.keys().any(|k| *k != UNCLASSIFIED));
    if !classified {
        return;
    }
    w!(out, "\nrecall by evidence class (required labels; descriptive, not gated):");
    w!(out, "{:<12}{:<15}{:>7}{:>6}{:>8}", "split", "class", "labels", "TP", "recall");
    for (split, m) in &by_split {
        for (class, (labels, tp)) in m {
            let recall = if *labels > 0 { fmt3(Some(*tp as f64 / *labels as f64)) } else { "-".into() };
            w!(out, "{split:<12}{class:<15}{labels:>7}{tp:>6}{recall:>8}");
        }
    }
}

fn to_j(v: &Value) -> J {
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Number(n) => n.as_i64().map(J::Int).or(n.as_u64().map(J::UInt)).unwrap_or(J::Float(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => J::Str(s.clone()),
        Value::Array(a) => J::Arr(a.iter().map(to_j).collect()),
        Value::Object(o) => J::Obj(o.iter().map(|(k, v)| (k.clone(), to_j(v))).collect()),
    }
}

fn run(mode: &Mode, args: Vec<String>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        w!(out, "{}", mode.usage);
        return 0;
    }
    let a = match parse(args, mode) {
        Ok(a) => a,
        Err(e) => {
            w!(err, "error: {e}\n{}", mode.usage);
            return 2;
        }
    };
    let (per_repo, digest, version) = match measure(mode, &a) {
        Ok(x) => x,
        Err(e) => {
            w!(err, "error: {e}");
            return 2;
        }
    };
    let report = build_report(mode, &per_repo, &digest, &version);
    print_table(mode, &report, out);
    print_classes(&per_repo, out);
    if a.details {
        for (rid, (split, res)) in &per_repo {
            if split != "train" && !a.show_holdout {
                continue;
            }
            for o in &res.outcomes {
                w!(out, "{rid}: {:14} {}:{} {} ({})", o.kind, o.path, o.line, o.x, o.y);
            }
        }
    }
    if a.update {
        let text = pyjson::dumps(&report, Style { indent: Some(1), ..DEFAULT }) + "\n";
        if let Err(e) = fs::write(&a.baseline, text) {
            w!(err, "error: baseline {}: {e}", a.baseline.display());
            return 2;
        }
        w!(out, "wrote {}", a.baseline.display());
        return 0;
    }
    let base = match read_capped(&a.baseline, MAX_REPORT).and_then(|raw| pyjson::parse(&raw)) {
        Ok(b) => b,
        Err(e) => {
            w!(err, "error: baseline {}: {e}", a.baseline.display());
            return 2;
        }
    };
    if base.get("labels_sha256").and_then(J::as_str) != Some(digest.as_str()) {
        w!(err, "{}: {}", mode.gate, mode.changed);
        return 1;
    }
    let problems = regressions(mode, &base, &report);
    if !problems.is_empty() {
        w!(err, "{}: regression from tests/corpus/{}:", mode.gate, mode.baseline);
        for x in problems {
            w!(err, "  {x}");
        }
        w!(err, "rerun with --details to list misses and false positives");
        return 1;
    }
    w!(out, "{}: no regression from the baseline", mode.gate);
    0
}

pub fn main(args: Vec<String>) -> u8 {
    run(&ALGORITHMS, args, &mut std::io::stdout(), &mut std::io::stderr())
}

pub fn main_ai(args: Vec<String>) -> u8 {
    run(&AI, args, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::tests::{entry, make_tar, Fixture};
    use serde_json::json;

    fn names() -> BTreeMap<String, String> {
        [
            ("RSA", "Rsa"),
            ("RSA-1024", "Rsa"),
            ("RSA-2048", "Rsa"),
            ("SHA-1", "Sha1"),
            ("SHA-256", "Sha2"),
            ("SHA-384", "Sha2"),
            ("ECDSA-P256", "Ecdsa"),
            ("ECDSA", "Ecdsa"),
            ("ECDH-P256", "Ecdh"),
            ("MD5", "Md5"),
            ("AES-256-GCM", "Aes"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
    }

    fn finding(path: &str, line: i64, name: Option<&str>, usage: &str, detector: &str, asset: &str) -> Value {
        let fam = name.and_then(|n| names().get(n).cloned()).unwrap_or("other".into()).to_lowercase();
        json!({
            "asset": {"type": asset},
            "algorithm": name.map(|n| json!({"name": n, "family": fam})),
            "usage": usage,
            "location": {"path": path, "line": line},
            "detector": detector,
        })
    }

    fn f(path: &str, line: i64, name: &str) -> Value {
        finding(path, line, Some(name), "unknown", "d", "algorithm")
    }

    fn label(file: &str, line: i64, name: &str, extra: Option<&str>) -> Label {
        Label { file: file.into(), line, end: line, name: name.into(), extra: extra.map(String::from), optional: false, class: None }
    }

    fn set(files: &[&str], labels: Vec<Label>) -> LabelSet {
        LabelSet { files: files.iter().map(|s| s.to_string()).collect(), labels }
    }

    /// (labels, tp, fp, fn, exact/provider_labels, usage/provider_agree, duplicates, optional_hit)
    fn counts(e: &Eval, group: usize, name: &str) -> Counts {
        e.groups[group].get(name).copied().unwrap_or_default()
    }

    #[test]
    fn exact_family_false_positive_and_miss() {
        let labels = vec![
            label("a.rs", 3, "RSA-2048", Some("authentication")),
            label("a.rs", 5, "RSA-2048", Some("unknown")),
            label("a.rs", 7, "SHA-256", Some("integrity")),
        ];
        let findings = [
            finding("a.rs", 3, Some("RSA-2048"), "authentication", "d", "algorithm"),
            f("a.rs", 5, "RSA"),
            f("a.rs", 9, "MD5"),
            f("b.rs", 1, "MD5"),
            finding("a.rs", 4, None, "unknown", "d", "library"),
        ];
        let e = evaluate(&set(&["a.rs"], labels), &findings, &names());
        assert_eq!(counts(&e, 0, "rust"), [3, 2, 1, 1, 1, 2, 0, 0]);
        let shown: Vec<String> = e.outcomes.iter().map(|o| format!("{} {}:{} {} ({})", o.kind, o.path, o.line, o.x, o.y)).collect();
        assert_eq!(shown, ["false positive a.rs:9 MD5 (d)", "found as a.rs:5 RSA-2048 (RSA)", "missed a.rs:7 SHA-256 (integrity)"]);
    }

    #[test]
    fn line_ranges_and_a_wrong_line() {
        let mut l = label("a.rs", 10, "RSA-2048", Some("unknown"));
        l.end = 12;
        let e = evaluate(&set(&["a.rs"], vec![l.clone()]), &[f("a.rs", 12, "RSA-2048")], &names());
        assert_eq!(counts(&e, 0, "rust")[TP], 1);
        let e = evaluate(&set(&["a.rs"], vec![l]), &[f("a.rs", 13, "RSA-2048")], &names());
        assert_eq!(counts(&e, 0, "rust")[TP..=FP], [0, 1]);
    }

    #[test]
    fn a_wrong_family_is_a_miss_and_a_false_positive() {
        let e = evaluate(&set(&["a.rs"], vec![label("a.rs", 1, "ECDSA-P256", Some("unknown"))]), &[f("a.rs", 1, "ECDH-P256")], &names());
        assert_eq!(counts(&e, 0, "rust")[TP..=FN], [0, 1, 1]);
    }

    #[test]
    fn exact_matches_are_preferred() {
        let labels = vec![label("a.rs", 1, "SHA-256", Some("unknown")), label("a.rs", 1, "SHA-384", Some("unknown"))];
        let e = evaluate(&set(&["a.rs"], labels), &[f("a.rs", 1, "SHA-384"), f("a.rs", 1, "SHA-256")], &names());
        let c = counts(&e, 0, "rust");
        assert_eq!((c[TP], c[4]), (2, 2));
    }

    #[test]
    fn optional_labels_and_duplicates() {
        let mut opt = label("a.rs", 1, "SHA-256", Some("unknown"));
        opt.optional = true;
        let labels = vec![label("a.rs", 1, "ECDSA-P256", Some("unknown")), opt];
        let findings =
            [f("a.rs", 1, "ECDSA-P256"), finding("a.rs", 1, Some("ECDSA-P256"), "unknown", "other", "algorithm"), f("a.rs", 1, "SHA-256")];
        let e = evaluate(&set(&["a.rs"], labels.clone()), &findings, &names());
        assert_eq!(counts(&e, 0, "rust"), [1, 1, 0, 0, 1, 1, 1, 1]);
        let e = evaluate(&set(&["a.rs"], labels), &[f("a.rs", 1, "ECDSA-P256")], &names());
        assert_eq!((counts(&e, 0, "rust")[FN], counts(&e, 0, "rust")[OPT_HIT]), (0, 0));
    }

    #[test]
    fn languages_by_extension() {
        let labels = vec![
            label("a.js", 1, "MD5", Some("unknown")),
            label("b.mjs", 1, "MD5", Some("unknown")),
            label("c.rs", 1, "MD5", Some("unknown")),
        ];
        let e = evaluate(&set(&["a.js", "b.mjs", "c.rs"], labels), &[f("a.js", 1, "MD5"), f("c.rs", 1, "MD5")], &names());
        assert_eq!(counts(&e, 0, "javascript")[TP..=FN], [1, 0, 1]);
        assert_eq!(counts(&e, 0, "rust")[TP], 1);
        assert_eq!(language_of("src/jws.c", "other"), "c");
        assert_eq!(language_of("include/cjose.h", "other"), "c");
        assert_eq!(language_of("x/.hidden", "other"), "other");
        assert_eq!(language_of("x/A.TSX", "other"), "typescript");
        assert_eq!(language_of("x.rs/Makefile", "config"), "config");
    }

    #[test]
    fn metrics_are_rounded_as_python_rounds() {
        let r = row(&ALGORITHMS, &[4, 3, 1, 1, 2, 1, 0, 0], None);
        assert_eq!(
            pyjson::dumps(&r, pyjson::COMPACT),
            r#"{"labels":4,"tp":3,"fp":1,"fn":1,"exact":2,"usage_agree":1,"duplicates":0,"optional_hit":0,"precision":0.75,"recall":0.75}"#
        );
        let r = row(&ALGORITHMS, &[0; 8], Some("train"));
        assert!(pyjson::dumps(&r, pyjson::COMPACT).ends_with(r#""split":"train","precision":null,"recall":null}"#));
        // round(2/3, 6) and round(6/7, 6) in Python.
        assert_eq!(pyjson::float_repr(round6(2.0 / 3.0)), "0.666667");
        assert_eq!(pyjson::float_repr(round6(6.0 / 7.0)), "0.857143");
        assert_eq!(pyjson::float_repr(round6(1.0)), "1.0");
    }

    fn ai_label(file: &str, line: i64, end: i64, kind: &str, provider: Option<&str>, optional: bool) -> Label {
        Label { file: file.into(), line, end, name: kind.into(), extra: provider.map(String::from), optional, class: None }
    }

    fn asset(path: &str, line: i64, kind: &str, provider: Option<&str>) -> Value {
        json!({"kind": kind, "provider": provider, "location": {"path": path, "line": line}, "detector": "d", "name": "x"})
    }

    #[test]
    fn ai_assets_match_by_kind_and_line() {
        let labels =
            vec![ai_label("a.py", 3, 3, "ai-endpoint", Some("openai"), false), ai_label("a.py", 5, 5, "ai-sdk", Some("openai"), false)];
        let e = evaluate_ai(
            &set(&["a.py"], labels),
            &[
                asset("a.py", 3, "ai-endpoint", Some("openai")),
                asset("a.py", 5, "ai-model", None),
                asset("b.py", 1, "ai-sdk", Some("openai")),
            ],
        );
        assert_eq!(counts(&e, 0, "ai-endpoint")[TP..=FN], [1, 0, 0]);
        assert_eq!((counts(&e, 0, "ai-sdk")[TP], counts(&e, 0, "ai-sdk")[FN]), (0, 1));
        assert_eq!(counts(&e, 0, "ai-model")[FP], 1);
        assert_eq!(counts(&e, 1, "python")[LABELS], 2);
        assert!(e.outcomes.iter().all(|o| o.path != "b.py"));
    }

    #[test]
    fn ai_line_ranges_optional_labels_and_duplicates() {
        let labels = vec![ai_label("mcp.json", 4, 7, "mcp-server", None, false), ai_label("mcp.json", 9, 9, "ai-credential", None, true)];
        let e = evaluate_ai(
            &set(&["mcp.json"], labels),
            &[
                asset("mcp.json", 6, "mcp-server", None),
                asset("mcp.json", 7, "mcp-server", None),
                asset("mcp.json", 9, "ai-credential", None),
                asset("mcp.json", 9, "ai-credential", None),
            ],
        );
        let m = counts(&e, 0, "mcp-server");
        assert_eq!((m[TP], m[FP], m[DUP]), (1, 0, 1));
        let c = counts(&e, 0, "ai-credential");
        assert_eq!((c[FP], c[OPT_HIT], c[DUP], c[LABELS]), (0, 1, 1, 0));
        assert_eq!(counts(&e, 1, "config")[TP], 1);
    }

    #[test]
    fn ai_provider_agreement() {
        let labels = vec![
            ai_label("a.go", 1, 1, "ai-endpoint", Some("google-vertex"), false),
            ai_label("a.go", 2, 2, "ai-endpoint", Some("Azure_OpenAI"), false),
            ai_label("a.go", 3, 3, "ai-model", None, false),
        ];
        let e = evaluate_ai(
            &set(&["a.go"], labels),
            &[
                asset("a.go", 1, "ai-endpoint", Some("google")),
                asset("a.go", 2, "ai-endpoint", Some("azure-openai")),
                asset("a.go", 3, "ai-model", Some("openai")),
            ],
        );
        let c = counts(&e, 0, "ai-endpoint");
        assert_eq!((c[TP], c[4], c[5]), (2, 2, 1));
        assert_eq!(counts(&e, 0, "ai-model")[4], 0);
        assert!(e.outcomes.iter().any(|o| o.kind == "provider" && o.line == 1 && o.y == "google-vertex found as google"));
    }

    fn report(mode: &Mode, dim: &str, rows: &[(&str, Counts)]) -> J {
        let group = J::Obj(rows.iter().map(|(n, c)| (n.to_string(), row(mode, c, None))).collect());
        let mut split = vec![(dim.to_string(), group)];
        if mode.ai {
            split.push(("languages".into(), J::Obj(vec![])));
        }
        J::Obj(vec![("splits".into(), J::Obj(vec![("train".into(), J::Obj(split))]))])
    }

    fn c(tp: i64, fp: i64, fn_: i64, a: i64, b: i64) -> Counts {
        [tp + fn_, tp, fp, fn_, a, b, 0, 0]
    }

    #[test]
    fn each_regression_is_caught() {
        let m = &ALGORITHMS;
        let base = report(m, "languages", &[("rust", c(5, 2, 3, 5, 5))]);
        assert!(regressions(m, &base, &base).is_empty());
        assert!(regressions(m, &base, &report(m, "languages", &[("rust", c(6, 1, 2, 6, 6))])).is_empty());
        for (what, cur) in
            [("recall", c(4, 2, 4, 4, 4)), ("precision", c(5, 3, 3, 5, 5)), ("exact", c(5, 2, 3, 4, 5)), ("usage", c(5, 2, 3, 5, 4))]
        {
            let p = regressions(m, &base, &report(m, "languages", &[("rust", cur)]));
            assert!(p.iter().any(|x| x.contains(what)), "{what}: {p:?}");
        }
        let p = regressions(m, &base, &report(m, "languages", &[("rust", c(4, 2, 4, 4, 4))]));
        assert_eq!(
            p,
            [
                "train/rust: precision fell from 0.7143 to 0.6667",
                "train/rust: recall fell from 0.6250 to 0.5000",
                "train/rust: exact matches fell from 5 to 4",
                "train/rust: usage agreement fell from 5 to 4",
            ]
        );
        let base = report(m, "languages", &[("rust", c(5, 2, 3, 5, 5)), ("javascript", c(1, 0, 0, 1, 1))]);
        let p = regressions(m, &base, &report(m, "languages", &[("rust", c(5, 2, 3, 5, 5))]));
        assert_eq!(p, ["train/javascript: no longer measured"]);

        let m = &AI;
        let base = report(m, "kinds", &[("ai-sdk", c(4, 1, 2, 0, 3))]);
        assert!(regressions(m, &base, &base).is_empty());
        assert!(regressions(m, &base, &report(m, "kinds", &[("ai-sdk", c(6, 0, 0, 0, 5))])).is_empty());
        for (cur, what) in
            [(c(3, 1, 3, 0, 3), "recall fell"), (c(4, 3, 2, 0, 3), "precision fell"), (c(4, 1, 2, 0, 2), "provider agreement fell")]
        {
            let p = regressions(m, &base, &report(m, "kinds", &[("ai-sdk", cur)]));
            assert!(p.iter().any(|x| x.contains(what)), "{what}: {p:?}");
        }
        assert!(regressions(m, &base, &report(m, "kinds", &[])).iter().any(|x| x.contains("no longer measured")));
    }

    const GOOD: &str = "schema_version = 1\nrepo = \"r1\"\nfiles = [\"src/a.rs\"]\n\n[[label]]\nfile = \"src/a.rs\"\nline = 2\nalgorithm = \"SHA-256\"\nusage = \"integrity\"\n";

    #[test]
    fn label_files_are_checked() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.p("tree/src")).unwrap();
        fs::write(fx.p("tree/src/a.rs"), "line 1\nline 2\nline 3\n").unwrap();
        let (root, path, n) = (fx.p("tree"), fx.p("l.toml"), names());
        let load = |text: &str| {
            fs::write(&path, text).unwrap();
            load_labels(&path, "r1", Some(&n), Some(&root), &ALGORITHMS)
        };
        assert_eq!(load(GOOD).unwrap().labels.len(), 1);
        let cases = [
            ("unknown algorithm", "\"SHA-256\"", "\"SHA-257\"", "'SHA-257' is not an algorithm name in the classification table"),
            ("line past the end", "line = 2", "line = 9", "line 9 is past the end of src/a.rs (3 lines)"),
            ("line zero", "line = 2", "line = 0", "lines 0-0 are not a range"),
            ("end before start", "line = 2", "line = 2\nend_line = 1", "lines 2-1 are not a range"),
            ("unknown usage", "\"integrity\"", "\"vibes\"", "usage must be one of ['authentication', 'code-or-document-signing'"),
            ("file not in scope", "file = \"src/a.rs\"", "file = \"src/b.rs\"", "'src/b.rs' is not listed in files"),
            ("unknown key", "line = 2", "line = 2\ncolour = 1", "unknown keys ['colour']"),
            ("wrong repo", "repo = \"r1\"", "repo = \"r2\"", "repo must be 'r1'"),
            (
                "scope file missing",
                "files = [\"src/a.rs\"]",
                "files = [\"src/a.rs\", \"src/gone.rs\"]",
                "src/gone.rs is not in the extracted tree",
            ),
            ("escaping path", "files = [\"src/a.rs\"]", "files = [\"src/a.rs\", \"../x.rs\"]", "'../x.rs' leaves its directory"),
            ("not toml", "schema_version = 1", "schema_version = = 1", ""),
            ("bool line", "line = 2", "line = true", "line and end_line must be integers"),
            (
                "unknown class",
                "line = 2",
                "line = 2\nclass = \"vibes\"",
                "class must be one of ['advertised', 'configuration', 'direct', 'transitive']",
            ),
            ("class not a string", "line = 2", "line = 2\nclass = 1", "class must be one of"),
        ];
        for (what, old, new, msg) in cases {
            let e = load(&GOOD.replacen(old, new, 1)).err().unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(e.contains(msg), "{what}: {e}");
        }
        let e = load(&format!("{GOOD}\n{}", &GOOD[GOOD.find("[[label]]").unwrap()..])).err().unwrap();
        assert!(e.ends_with("label #2: duplicate label src/a.rs:2 SHA-256"), "{e}");
    }

    #[test]
    fn recall_is_reported_per_evidence_class_as_aggregates_only() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.p("tree/src")).unwrap();
        fs::write(fx.p("tree/src/a.rs"), "1\n2\n3\n4\n").unwrap();
        let path = fx.p("l.toml");
        let text = format!(
            "{GOOD}class = \"transitive\"\n\n[[label]]\nfile = \"src/a.rs\"\nline = 3\nalgorithm = \"MD5\"\nusage = \"integrity\"\nclass = \"direct\"\n\n\
             [[label]]\nfile = \"src/a.rs\"\nline = 4\nalgorithm = \"SHA-1\"\nusage = \"integrity\"\n"
        );
        fs::write(&path, text).unwrap();
        let set = load_labels(&path, "r1", Some(&names()), Some(&fx.p("tree")), &ALGORITHMS).unwrap();
        assert_eq!(set.labels[0].class.as_deref(), Some("transitive"));
        let found = [finding("src/a.rs", 2, Some("SHA-256"), "integrity", "d", "algorithm")];
        let ev = evaluate(&set, &found, &names());
        let want: BTreeMap<String, (i64, i64)> =
            [("direct", (1, 0)), ("transitive", (1, 1)), (UNCLASSIFIED, (1, 0))].into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        assert_eq!(ev.classes, want);
        let mut per_repo = PerRepo::new();
        per_repo.insert("secret-held-out-id".into(), ("holdout".into(), ev));
        let mut out = Vec::new();
        print_classes(&per_repo, &mut out);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("holdout     transitive           1     1   1.000"), "{out}");
        assert!(!out.contains("secret-held-out-id") && !out.contains("src/a.rs"), "{out}");
        // Without any class, nothing is printed: v1 output is unchanged.
        let mut plain = set;
        plain.labels.iter_mut().for_each(|l| l.class = None);
        let mut per_repo = PerRepo::new();
        per_repo.insert("r1".into(), ("train".into(), evaluate(&plain, &found, &names())));
        let mut out = Vec::new();
        print_classes(&per_repo, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn ai_label_files_are_checked() {
        let fx = Fixture::new();
        fs::create_dir_all(fx.p("tree")).unwrap();
        fs::write(fx.p("tree/a.py"), "x = 1\ny = 2\n").unwrap();
        let (root, path) = (fx.p("tree"), fx.p("r.toml"));
        let load = |body: &str| {
            fs::write(&path, format!("schema_version = 1\nrepo = \"r\"\nfiles = [\"a.py\"]\n\n{body}")).unwrap();
            load_labels(&path, "r", None, Some(&root), &AI)
        };
        let ok = load("[[label]]\nfile = \"a.py\"\nline = 2\nkind = \"ai-sdk\"\nprovider = \"openai\"\n").unwrap();
        assert_eq!(ok.labels[0].extra.as_deref(), Some("openai"));
        for (body, what) in [
            ("[[label]]\nfile = \"a.py\"\nline = 2\nkind = \"ai-crystal-ball\"\n", "kind must be one of ['ai-sdk', 'agent-framework',"),
            ("[[label]]\nfile = \"a.py\"\nline = 3\nkind = \"ai-sdk\"\n", "past the end"),
            ("[[label]]\nfile = \"b.py\"\nline = 1\nkind = \"ai-sdk\"\n", "not listed"),
            ("[[label]]\nfile = \"a.py\"\nline = 1\nkind = \"ai-sdk\"\nprovider = \"\"\n", "provider must be a non-empty string"),
            ("[[label]]\nfile = \"a.py\"\nline = 1\nkind = \"ai-sdk\"\nvalue = \"sk-x\"\n", "unknown keys ['value']"),
            ("[[label]]\nfile = \"a.py\"\nline = 2\nend_line = 1\nkind = \"ai-sdk\"\n", "not a range"),
            (
                "[[label]]\nfile = \"a.py\"\nline = 1\nkind = \"ai-sdk\"\n[[label]]\nfile = \"a.py\"\nline = 1\nkind = \"ai-sdk\"\n",
                "duplicate",
            ),
            ("[[label]\n", ""),
        ] {
            let e = load(body).err().unwrap_or_else(|| panic!("{body}: accepted"));
            assert!(e.contains(what), "{body}: {e}");
            assert!(!e.contains("sk-x"), "a label value is never echoed: {e}");
        }
    }

    #[test]
    fn names_come_from_the_classification_snapshot() {
        let n = load_names(&repo().join("crates/aegisq-core/tests/snapshots/classification.txt")).unwrap();
        assert_eq!(n["RSA-2048"], "Rsa");
        assert_eq!(n["ECDSA-P256"], "Ecdsa");
        assert_eq!(n["ML-KEM-768"], "MlKem");
        assert!(!n.contains_key("banana"));
    }

    #[test]
    fn shell_words_split_as_shlex_does() {
        assert_eq!(shell_words(" a 'b c' \"d\\\"e\" f\\ g ''").unwrap(), ["a", "b c", "d\"e", "f g", ""]);
        assert!(shell_words("'open").is_err());
    }

    #[test]
    fn the_committed_corpus_is_well_formed_and_its_baselines_current() {
        let d = corpus_dir();
        let n = load_names(&repo().join("crates/aegisq-core/tests/snapshots/classification.txt")).unwrap();
        let m = corpus::load_manifest(&d.join("MANIFEST.toml")).unwrap();
        let ai = corpus::load_manifest(&d.join("AI_MANIFEST.toml")).unwrap();
        for r in &m.repos {
            let path = labels_path(&d, &r.id, &r.split, false);
            assert!(!load_labels(&path, &r.id, Some(&n), None, &ALGORITHMS).unwrap().labels.is_empty(), "{}", r.id);
            assert_eq!(r.split == "holdout", path.to_string_lossy().contains("/holdout/"));
        }
        for r in &ai.repos {
            assert!(r.id.starts_with("ai-") && m.by_id(&r.id).is_none(), "{}", r.id);
            load_labels(&labels_path(&d, &r.id, &r.split, true), &r.id, None, None, &AI).unwrap();
        }
        // The independent corpus is pinned before it is labelled; its labels
        // and baseline come later (tests/corpus/independent/LABELLING.md).
        let ind = corpus::load_manifest(&d.join("independent/MANIFEST.toml")).unwrap();
        for r in &ind.repos {
            assert!(m.by_id(&r.id).is_none(), "{} is in both corpora", r.id);
            let path = labels_path(&d.join("independent"), &r.id, &r.split, false);
            assert!(path.starts_with(d.join("independent")), "{}", path.display());
        }
        let synthetic = d.join("ai-synthetic");
        load_labels(&labels_path(&d, SYNTHETIC_ID, "train", true), SYNTHETIC_ID, None, Some(&synthetic), &AI).unwrap();
        for (name, manifest, syn) in [("BASELINE.json", &m, None), ("AI_BASELINE.json", &ai, Some(synthetic.as_path()))] {
            let raw = fs::read(d.join(name)).unwrap();
            let base = pyjson::parse(&raw).unwrap();
            assert_eq!(base.get("labels_sha256").and_then(J::as_str), Some(labels_digest(&d, manifest, syn).unwrap().as_str()), "{name}");
            // The file is exactly what --update-baseline writes for its values.
            assert_eq!(pyjson::dumps(&base, Style { indent: Some(1), ..DEFAULT }) + "\n", String::from_utf8(raw).unwrap(), "{name}");
            for r in manifest.repos.iter().filter(|r| r.split == "holdout") {
                assert!(base.get("repos").and_then(|x| x.get(&r.id)).is_none(), "{name}: {} is held out", r.id);
            }
        }
    }

    // --- end to end, with a stub for `aegisq scan` -------------------------

    const CANARY: &str = "zqx-canary-value-7f3e";

    /// A stub scanner: `sh stub.sh REPORTS scan ROOT ... --output OUT ...`
    /// copies the report the test prepared for ROOT.
    const STUB: &str = "reports=$1; root=$3\nwhile [ \"$#\" -gt 0 ] && [ \"$1\" != --output ]; do shift; done\n\
                        key=$(printf %s \"$root\" | tr / _)\ncp \"$reports/$key.json\" \"$2\"\n";

    struct E2e {
        fx: Fixture,
        roots: Vec<PathBuf>,
        ai: bool,
    }

    impl E2e {
        fn files(&self, root: &Path) -> Vec<(String, String)> {
            corpus::walk_files(root).unwrap().into_iter().map(|r| (r.clone(), fs::read_to_string(join_rel(root, &r)).unwrap())).collect()
        }

        /// Write each root's report as the Python stubs computed it.
        fn prepare(&self, drop: &str, overmatch: bool) {
            let reports = self.fx.p("reports");
            let _ = fs::remove_dir_all(&reports);
            fs::create_dir_all(&reports).unwrap();
            for root in &self.roots {
                let mut items = Vec::new();
                for (rel, text) in self.files(root) {
                    for (n, line) in text.lines().enumerate() {
                        let loc = json!({"path": rel, "line": n + 1});
                        if !self.ai {
                            for (name, det) in [("RSA-2048", "rsa.rule"), ("SHA-256", "sha.rule")] {
                                if line.contains(name) && det != drop {
                                    items.push(json!({"asset": {"type": "algorithm"}, "algorithm": {"name": name, "family": "x"},
                                                      "usage": "unknown", "location": loc, "detector": det}));
                                }
                            }
                            if overmatch && line.contains("let x") {
                                items.push(json!({"asset": {"type": "algorithm"}, "algorithm": {"name": "MD5", "family": "x"},
                                                  "usage": "unknown", "location": loc, "detector": "overbroad.rule"}));
                            }
                        } else {
                            for (marker, kind, det) in [
                                ("api.openai.com", "ai-endpoint", "endpoint.openai"),
                                ("openai>=", "ai-sdk", "manifest.openai"),
                                ("sk-xxxx", "ai-credential", "credential.placeholder"),
                            ] {
                                if line.contains(marker) && det != drop {
                                    items.push(json!({"kind": kind, "provider": "openai", "name": marker, "detector": det,
                                                      "evidence": CANARY, "location": loc}));
                                }
                            }
                            if overmatch && line.contains("x = 1") {
                                items.push(json!({"kind": "ai-model", "name": "m", "detector": "overbroad", "location": loc}));
                            }
                        }
                    }
                }
                let report = if self.ai {
                    json!({"tool": "aegisq", "version": "0.0.0-stub", "findings": [], "ai_assets": items})
                } else {
                    json!({"tool": "aegisq", "version": "0.0.0-stub", "findings": items})
                };
                let key = root.display().to_string().replace('/', "_");
                fs::write(reports.join(format!("{key}.json")), report.to_string()).unwrap();
            }
        }

        fn run(&self, extra: &[&str], aegisq: Option<&str>) -> (u8, String, String) {
            let stub = format!("sh {} {}", self.fx.p("stub.sh").display(), self.fx.p("reports").display());
            let mut args: Vec<String> = vec![
                "--manifest".into(),
                self.fx.manifest().display().to_string(),
                "--cache".into(),
                self.fx.p("cache").display().to_string(),
                "--baseline".into(),
                self.fx.p("corpus/BASELINE.json").display().to_string(),
                "--aegisq".into(),
                aegisq.map(String::from).unwrap_or(stub),
            ];
            if self.ai {
                args.extend(["--synthetic".to_string(), self.fx.p("synthetic").display().to_string()]);
            }
            args.extend(extra.iter().map(|s| s.to_string()));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(if self.ai { &AI } else { &ALGORITHMS }, args, &mut out, &mut err);
            (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        }

        fn baseline(&self) -> Value {
            serde_json::from_slice(&fs::read(self.fx.p("corpus/BASELINE.json")).unwrap()).unwrap()
        }
    }

    fn setup(ai: bool) -> E2e {
        let fx = Fixture::new();
        fs::write(fx.p("stub.sh"), STUB).unwrap();
        let mut text = String::new();
        let sub = if ai { "/ai" } else { "" };
        for i in 0..5 {
            let id = if ai { format!("ai-r{i}") } else { format!("r{i}") };
            let split = if i == 4 { "holdout" } else { "train" };
            let (files, labels): (Vec<(String, &[u8])>, String) = if ai {
                (
                    vec![
                        (format!("pkg/app{i}.py"), b"BASE = \"https://api.openai.com/v1\"\nx = 1\n"),
                        ("pkg/pyproject.toml".into(), b"dependencies = [\n    \"openai>=1\",\n]\n"),
                    ],
                    format!(
                        "files = [\"app{i}.py\", \"pyproject.toml\"]\n\n[[label]]\nfile = \"app{i}.py\"\nline = 1\nkind = \"ai-endpoint\"\nprovider = \"openai\"\n\n\
                         [[label]]\nfile = \"pyproject.toml\"\nline = 2\nkind = \"ai-sdk\"\nprovider = \"openai\"\n"
                    ),
                )
            } else {
                (
                    vec![(format!("pkg/src/m{i}.rs"), b"let k = RSA-2048;\nlet h = SHA-256;\nlet x = 1;\n")],
                    format!(
                        "files = [\"src/m{i}.rs\"]\n\n[[label]]\nfile = \"src/m{i}.rs\"\nline = 1\nalgorithm = \"RSA-2048\"\nusage = \"authentication\"\n\n\
                         [[label]]\nfile = \"src/m{i}.rs\"\nline = 2\nalgorithm = \"SHA-256\"\nusage = \"integrity\"\n"
                    ),
                )
            };
            let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), *d)).collect();
            let sha = make_tar(&fx.p(&format!("mirror/{id}.tar.gz")), &refs, &[]);
            text += &entry(&id, &sha, split, &format!("{id}.tar.gz"), "tar.gz");
            let dir = fx.p(&format!("corpus/{}{sub}", if split == "holdout" { "holdout" } else { "labels" }));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{id}.toml")), format!("schema_version = 1\nrepo = \"{id}\"\n{labels}")).unwrap();
        }
        fx.write_manifest(&text);
        let m = corpus::load_manifest(&fx.manifest()).unwrap();
        corpus::fetch(&m, &fx.p("cache"), Some(&fx.p("mirror")), &[], &corpus::LIMITS, &mut |_| {}).unwrap();
        let mut roots: Vec<PathBuf> = m.repos.iter().map(|r| corpus::scan_root(&fx.p("cache"), r)).collect();
        if ai {
            fs::create_dir_all(fx.p("synthetic")).unwrap();
            fs::write(fx.p("synthetic/neg.py"), "# https://api.openai.com is mentioned in a comment\nKEY = \"sk-xxxxxxxx\"\n").unwrap();
            fs::write(
                fx.p(&format!("corpus/labels/ai/{SYNTHETIC_ID}.toml")),
                format!("schema_version = 1\nrepo = \"{SYNTHETIC_ID}\"\nfiles = [\"neg.py\"]\n\n[[label]]\nfile = \"neg.py\"\nline = 2\nkind = \"ai-credential\"\noptional = true\n"),
            )
            .unwrap();
            roots.push(fx.p("synthetic"));
        }
        let e = E2e { fx, roots, ai };
        e.prepare("", false);
        e
    }

    #[cfg(unix)]
    #[test]
    fn the_gate_end_to_end() {
        let e = setup(false);
        let (code, out, err) = e.run(&["--update-baseline"], None);
        assert_eq!(code, 0, "{out}{err}");
        let base = e.baseline();
        assert_eq!(base["splits"]["train"]["languages"]["rust"]["recall"], json!(1.0));
        assert_eq!(base["splits"]["holdout"]["languages"]["rust"]["tp"], json!(2));
        assert!(!base.to_string().contains("m4.rs"));
        assert_eq!(base["repos"].as_object().unwrap().keys().collect::<Vec<_>>(), ["r0", "r1", "r2", "r3"]);
        assert_eq!(base["aegisq_version"], json!("0.0.0-stub"));

        let (code, out, _) = e.run(&[], None);
        assert_eq!(code, 0, "{out}");
        assert!(out.starts_with("split    language    labels    tp    fp    fn precision  recall  exact  usage  dup\n"), "{out}");
        assert!(out.contains("train    rust             8     8     0     0     1.000   1.000      8      0    0\n"), "{out}");
        assert!(out.ends_with("corpus gate: no regression from the baseline\n"));

        // Negative control: removing one rule makes the gate fail.
        e.prepare("sha.rule", false);
        let (code, out, err) = e.run(&[], None);
        assert_eq!(code, 1, "{out}{err}");
        assert!(
            err.contains("corpus gate: regression from tests/corpus/BASELINE.json:\n  holdout/rust: recall fell from 1.0000 to 0.5000\n"),
            "{err}"
        );
        assert!(!(out.clone() + &err).contains("m4.rs"));
        let (code, out, _) = e.run(&["--details", "--show-holdout"], None);
        assert_eq!(code, 1);
        assert!(out.contains("r4: missed         src/m4.rs:2 SHA-256 (integrity)\n"), "{out}");

        // Negative control for precision: an over-matching rule.
        e.prepare("", true);
        let (code, out, err) = e.run(&[], None);
        assert_eq!(code, 1, "{out}{err}");
        assert!(err.contains("precision fell") && !err.contains("recall fell"), "{err}");

        // A label change needs a new baseline.
        e.prepare("", false);
        let r0 = e.fx.p("corpus/labels/r0.toml");
        fs::write(&r0, fs::read_to_string(&r0).unwrap().replace("usage = \"integrity\"", "usage = \"unknown\"")).unwrap();
        let (code, _, err) = e.run(&[], None);
        assert_eq!(code, 1);
        assert!(err.contains("--update-baseline"), "{err}");

        // An unfetched repository is an error, not a skip; so is a failing scanner.
        fs::remove_dir_all(e.fx.p("cache/r2")).unwrap();
        let (code, _, err) = e.run(&[], None);
        assert_eq!(code, 2);
        assert!(err.contains("r2 is not fetched") && err.contains("run: cargo xtask corpus fetch"), "{err}");
        let m = corpus::load_manifest(&e.fx.manifest()).unwrap();
        corpus::fetch(&m, &e.fx.p("cache"), Some(&e.fx.p("mirror")), &[], &corpus::LIMITS, &mut |_| {}).unwrap();
        let (code, _, err) = e.run(&["--update-baseline"], Some("sh -c 'exit 3'"));
        assert_eq!(code, 2);
        assert!(err.contains("` ...` exited 3") || err.contains("exited 3"), "{err}");
        assert_eq!(e.run(&["--bogus"], None).0, 2);
    }

    #[cfg(unix)]
    #[test]
    fn the_ai_gate_end_to_end() {
        let e = setup(true);
        let (code, out, err) = e.run(&["--update-baseline"], None);
        assert_eq!(code, 0, "{out}{err}");
        let base = e.baseline();
        let train = &base["splits"]["train"];
        assert_eq!(train["kinds"]["ai-sdk"]["recall"], json!(1.0));
        assert_eq!(train["kinds"]["ai-endpoint"]["fp"], json!(1));
        assert_eq!(train["kinds"]["ai-credential"]["optional_hit"], json!(1));
        assert_eq!(base["splits"]["holdout"]["total"]["tp"], json!(2));
        assert!(!base.to_string().contains("app4.py"));
        assert_eq!(base["repos"].as_object().unwrap().keys().collect::<Vec<_>>(), ["ai-r0", "ai-r1", "ai-r2", "ai-r3", SYNTHETIC_ID]);

        let (code, out, err) = e.run(&["--details"], None);
        assert_eq!(code, 0, "{out}{err}");
        assert!(out.contains("ai-endpoint") && !(out.clone() + &err).contains(CANARY));

        e.prepare("manifest.openai", false);
        let (code, out, err) = e.run(&[], None);
        assert_eq!(code, 1, "{out}{err}");
        assert!(err.contains("train/ai-sdk: recall fell"), "{err}");
        assert!(!(out.clone() + &err).contains("app4.py"));
        let (code, out, err) = e.run(&["--details", "--show-holdout"], None);
        assert_eq!(code, 1);
        assert!(out.contains("ai-r4: missed") && !(out + &err).contains(CANARY));

        e.prepare("", true);
        let (code, out, err) = e.run(&[], None);
        assert_eq!(code, 1, "{out}{err}");
        assert!(err.contains("precision fell") && !err.contains("recall fell"), "{err}");

        e.prepare("", false);
        let neg = e.fx.p("synthetic/neg.py");
        fs::write(&neg, fs::read_to_string(&neg).unwrap() + "# changed\n").unwrap();
        let (code, _, err) = e.run(&[], None);
        assert_eq!(code, 1);
        assert!(err.contains("synthetic files changed") && err.contains("--update-baseline"), "{err}");
        e.prepare("", false);

        let (code, _, err) = e.run(&["--update-baseline"], Some("sh -c 'exit 3'"));
        assert_eq!(code, 2, "{err}");
        let (code, _, err) = e.run(&["--update-baseline"], Some("sh -c 'echo unexpected argument --ai >&2; exit 2'"));
        assert_eq!(code, 2);
        assert!(err.contains("exited 2 (build it with --features experimental-ai): unexpected argument --ai"), "{err}");
        let crypto_only = "sh -c 'while [ \"$1\" != --output ]; do shift; done; echo \"{\\\"findings\\\": []}\" > \"$2\"' sh";
        let (code, _, err) = e.run(&["--update-baseline"], Some(crypto_only));
        assert_eq!(code, 2);
        assert!(err.contains("has no ai_assets list"), "{err}");

        fs::remove_dir_all(e.fx.p("cache/ai-r2")).unwrap();
        let (code, _, err) = e.run(&[], None);
        assert_eq!(code, 2);
        assert!(err.contains("run: cargo xtask corpus --manifest"), "{err}");

        let text = fs::read_to_string(e.fx.manifest()).unwrap().replacen("id = \"ai-r0\"", &format!("id = \"{SYNTHETIC_ID}\""), 1);
        fs::write(e.fx.manifest(), text).unwrap();
        let (code, _, err) = e.run(&[], None);
        assert_eq!(code, 2);
        assert!(err.contains("is reserved for the synthetic negatives"), "{err}");
    }
}
