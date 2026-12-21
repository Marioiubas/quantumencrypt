//! `cargo xtask corpus-v2-check --base REV [--head REV]`: check that the
//! commits from `--base` to `--head` (default `HEAD`) are a corpus label
//! change of the kind tests/corpus/README.md ("Making version 2") allows,
//! and summarise it for the owner's acceptance review
//! (docs/review/CORPUS_V2_HANDOFF.md).
//!
//! It checks the shape of the change, never the labels' correctness:
//!
//! - only label files of the cryptography corpus (`tests/corpus/labels/*.toml`,
//!   `tests/corpus/holdout/*.toml`), the two baselines and the corpus README
//!   change, and the label files are modified, not added or removed;
//! - `versions/v1/`, the manifests, the AI labels and everything outside
//!   tests/corpus are untouched;
//! - each label file keeps its `schema_version`, `repo` and `files` (the
//!   scope was fixed before labelling);
//! - when any label file changed, `BASELINE.json` changed too.
//!
//! It prints, per training package, the labels added and removed and how
//! many of the added labels name each evidence class; for held-out
//! packages it prints only totals over the split, so that its output can be
//! shown to a rule writer. It does not run AegisQ and it opens no source.
//!
//! Exit status: 0 when the change has the allowed shape, 1 when it does not,
//! 2 on a usage or git error.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const USAGE: &str = "usage: cargo xtask corpus-v2-check --base REV [--head REV]";

const CORPUS: &str = "tests/corpus/";

macro_rules! w {
    ($dst:expr, $($arg:tt)*) => {
        let _ = writeln!($dst, $($arg)*);
    };
}

/// One changed path: git's status letter (A, M, D, R, ...) and the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub status: char,
    pub path: String,
}

/// What a label file's change adds and removes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Delta {
    pub added: usize,
    pub removed: usize,
    /// Added labels per `class` (`unclassified` when absent).
    pub added_by_class: BTreeMap<String, usize>,
    pub optional_added: usize,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub problems: Vec<String>,
    /// Training packages by id.
    pub train: BTreeMap<String, Delta>,
    /// Held-out label files, summed.
    pub holdout: Delta,
    pub holdout_files: usize,
}

/// `label` file kind for a path, if it is one: ("train" | "holdout", id).
fn label_file(path: &str) -> Option<(&'static str, &str)> {
    let rest = path.strip_prefix(CORPUS)?;
    let (split, name) = match rest.strip_prefix("labels/") {
        Some(n) => ("train", n),
        None => ("holdout", rest.strip_prefix("holdout/")?),
    };
    let id = name.strip_suffix(".toml")?;
    (!id.is_empty() && !id.contains('/')).then_some((split, id))
}

fn other_allowed(path: &str) -> bool {
    ["BASELINE.json", "AI_BASELINE.json", "README.md"].iter().any(|f| path.strip_prefix(CORPUS) == Some(f))
}

/// One label as a canonical string (its keys sorted), so that a label is
/// "the same" when every key and value is.
fn canonical(t: &toml::Table) -> String {
    let mut parts: Vec<String> = t.iter().map(|(k, v)| format!("{k}={v}")).collect();
    parts.sort();
    parts.join(";")
}

fn parse(text: &str, what: &str) -> Result<toml::Table, String> {
    text.parse::<toml::Table>().map_err(|e| format!("{what}: not TOML: {e}"))
}

fn labels(doc: &toml::Table) -> Vec<&toml::Table> {
    doc.get("label").and_then(toml::Value::as_array).map(|a| a.iter().filter_map(toml::Value::as_table).collect()).unwrap_or_default()
}

/// Compare one label file before and after.
pub fn diff_labels(old: &str, new: &str, path: &str) -> Result<Delta, String> {
    let (o, n) = (parse(old, &format!("{path} at --base"))?, parse(new, &format!("{path} at --head"))?);
    for key in ["schema_version", "repo", "files"] {
        if o.get(key) != n.get(key) {
            return Err(format!("{path}: {key} changed; the scope and format are fixed before labelling"));
        }
    }
    let mut before: BTreeMap<String, usize> = BTreeMap::new();
    for l in labels(&o) {
        *before.entry(canonical(l)).or_default() += 1;
    }
    let mut d = Delta::default();
    for l in labels(&n) {
        match before.get_mut(&canonical(l)) {
            Some(c) if *c > 0 => *c -= 1,
            _ => {
                d.added += 1;
                let class = l.get("class").and_then(toml::Value::as_str).unwrap_or("unclassified");
                *d.added_by_class.entry(class.to_string()).or_default() += 1;
                d.optional_added += usize::from(l.get("optional").and_then(toml::Value::as_bool) == Some(true));
            }
        }
    }
    d.removed = before.values().sum();
    Ok(d)
}

fn add(into: &mut Delta, d: &Delta) {
    into.added += d.added;
    into.removed += d.removed;
    into.optional_added += d.optional_added;
    for (k, v) in &d.added_by_class {
        *into.added_by_class.entry(k.clone()).or_default() += v;
    }
}

/// Check a list of changes; `read(rev_is_head, path)` returns a file's text.
pub fn check(changes: &[Change], read: &dyn Fn(bool, &str) -> Result<String, String>) -> Summary {
    let mut s = Summary::default();
    let mut labels_changed = false;
    let mut baseline_changed = false;
    for c in changes {
        if let Some((split, id)) = label_file(&c.path) {
            if c.status != 'M' {
                s.problems.push(format!("{}: {} (label files may only be modified, not added, removed or renamed)", c.path, c.status));
                continue;
            }
            labels_changed = true;
            let delta = read(false, &c.path).and_then(|old| read(true, &c.path).and_then(|new| diff_labels(&old, &new, &c.path)));
            match delta {
                Ok(d) if split == "train" => {
                    s.train.insert(id.to_string(), d);
                }
                Ok(d) => {
                    add(&mut s.holdout, &d);
                    s.holdout_files += 1;
                }
                Err(e) => s.problems.push(e),
            }
        } else if other_allowed(&c.path) {
            baseline_changed |= c.path == format!("{CORPUS}BASELINE.json");
            if c.status != 'M' {
                s.problems.push(format!("{}: {} (may only be modified)", c.path, c.status));
            }
        } else {
            s.problems.push(format!("{}: outside what a corpus version 2 commit may change", c.path));
        }
    }
    if labels_changed && !baseline_changed {
        s.problems.push(format!("{CORPUS}BASELINE.json: not regenerated, though labels changed"));
    }
    s
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git").args(args).current_dir(root).stderr(Stdio::piped()).output().map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(out.stdout)
}

/// `git diff --name-status -z` output as changes. A rename or copy names
/// its new path (its status letter is reported, so it is refused).
pub fn parse_name_status(raw: &[u8]) -> Result<Vec<Change>, String> {
    let fields: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|f| !f.is_empty()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < fields.len() {
        let status = fields[i].first().map(|&b| b as char).ok_or("git: empty status")?;
        let paths = if matches!(status, 'R' | 'C') { 2 } else { 1 };
        let Some(p) = fields.get(i + paths) else { return Err("git: truncated --name-status output".into()) };
        out.push(Change { status, path: String::from_utf8_lossy(p).into_owned() });
        i += 1 + paths;
    }
    Ok(out)
}

fn print(s: &Summary, out: &mut dyn Write) {
    let classes = |d: &Delta| d.added_by_class.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    w!(out, "training packages (labels added / removed; added by class):");
    for (id, d) in &s.train {
        w!(out, "  {id:<18} +{:<5} -{:<5} {} (optional {})", d.added, d.removed, classes(d), d.optional_added);
    }
    w!(
        out,
        "held-out label files: {} changed, together +{} -{}; added by class: {} (optional {})",
        s.holdout_files,
        s.holdout.added,
        s.holdout.removed,
        classes(&s.holdout),
        s.holdout.optional_added
    );
}

pub fn run(args: Vec<String>, root: &Path, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (mut base, mut head) = (None, "HEAD".to_string());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                w!(out, "{USAGE}");
                return 0;
            }
            "--base" => base = it.next(),
            "--head" => match it.next() {
                Some(h) => head = h,
                None => {
                    w!(err, "error: --head needs a revision\n{USAGE}");
                    return 2;
                }
            },
            _ => {
                w!(err, "error: unknown argument {a}\n{USAGE}");
                return 2;
            }
        }
    }
    let Some(base) = base else {
        w!(err, "error: --base REV is required\n{USAGE}");
        return 2;
    };
    for rev in [&base, &head] {
        if rev.starts_with('-') {
            w!(err, "error: {rev} is not a revision\n{USAGE}");
            return 2;
        }
    }
    let changes = match git(root, &["diff", "--name-status", "-z", "--no-renames", &base, &head, "--"]).and_then(|r| parse_name_status(&r))
    {
        Ok(c) => c,
        Err(e) => {
            w!(err, "error: {e}");
            return 2;
        }
    };
    let read = |at_head: bool, path: &str| -> Result<String, String> {
        let spec = format!("{}:{path}", if at_head { &head } else { &base });
        git(root, &["show", &spec]).and_then(|b| String::from_utf8(b).map_err(|_| format!("{spec}: not UTF-8")))
    };
    let s = check(&changes, &read);
    print(&s, out);
    if s.problems.is_empty() {
        w!(out, "corpus-v2-check: the change has the allowed shape (labels are not judged here)");
        0
    } else {
        w!(err, "corpus-v2-check: {} problem(s):", s.problems.len());
        for p in &s.problems {
            w!(err, "  {p}");
        }
        1
    }
}

pub fn main(args: Vec<String>) -> u8 {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap_or(Path::new(".")).to_path_buf();
    run(args, &root, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "schema_version = 1\nrepo = \"r\"\nfiles = [\"a.js\"]\n\n[[label]]\nfile = \"a.js\"\nline = 3\nalgorithm = \"SHA-1\"\nusage = \"integrity\"\n";

    fn with(extra: &str) -> String {
        format!("{OLD}\n[[label]]\nfile = \"a.js\"\nline = 9\nalgorithm = \"SHA-1\"\nusage = \"integrity\"\n{extra}")
    }

    fn ch(status: char, path: &str) -> Change {
        Change { status, path: path.into() }
    }

    fn files(old: &'static str, new: String) -> impl Fn(bool, &str) -> Result<String, String> {
        move |head, _| Ok(if head { new.clone() } else { old.to_string() })
    }

    #[test]
    fn added_and_removed_labels_are_counted_by_class() {
        let d = diff_labels(OLD, &with("class = \"transitive\"\n"), "x").unwrap();
        assert_eq!((d.added, d.removed, d.optional_added), (1, 0, 0));
        assert_eq!(d.added_by_class.get("transitive"), Some(&1));
        // Reordering keys is not a change; changing a value is a removal and an addition.
        let reordered = OLD.replace("algorithm = \"SHA-1\"\nusage = \"integrity\"", "usage = \"integrity\"\nalgorithm = \"SHA-1\"");
        assert_eq!(diff_labels(OLD, &reordered, "x").unwrap(), Delta::default());
        let moved = diff_labels(OLD, &OLD.replace("line = 3", "line = 4"), "x").unwrap();
        assert_eq!((moved.added, moved.removed), (1, 1));
        assert_eq!(moved.added_by_class.get("unclassified"), Some(&1));
    }

    #[test]
    fn the_scope_and_format_cannot_change() {
        for (old, new, key) in [
            ("files = [\"a.js\"]", "files = [\"a.js\", \"b.js\"]", "files"),
            ("repo = \"r\"", "repo = \"s\"", "repo"),
            ("schema_version = 1", "schema_version = 2", "schema_version"),
        ] {
            let e = diff_labels(OLD, &OLD.replace(old, new), "p").unwrap_err();
            assert!(e.contains(&format!("{key} changed")), "{e}");
        }
    }

    #[test]
    fn an_allowed_change_passes_and_holdout_is_only_summed() {
        let changes = [
            ch('M', "tests/corpus/labels/node-forge.toml"),
            ch('M', "tests/corpus/holdout/held-a.toml"),
            ch('M', "tests/corpus/holdout/held-b.toml"),
            ch('M', "tests/corpus/BASELINE.json"),
            ch('M', "tests/corpus/AI_BASELINE.json"),
            ch('M', "tests/corpus/README.md"),
        ];
        let s = check(&changes, &files(OLD, with("class = \"direct\"\n")));
        assert!(s.problems.is_empty(), "{:?}", s.problems);
        assert_eq!(s.train["node-forge"].added, 1);
        assert_eq!((s.holdout_files, s.holdout.added), (2, 2));
        let mut out = Vec::new();
        print(&s, &mut out);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("node-forge") && !out.contains("held-a") && !out.contains("held-b"), "{out}");
        assert!(out.contains("held-out label files: 2 changed, together +2 -0; added by class: direct 2"), "{out}");
    }

    #[test]
    fn anything_else_is_a_problem() {
        let cases = [
            (ch('M', "tests/corpus/versions/v1/BASELINE.json"), "outside what"),
            (ch('M', "tests/corpus/MANIFEST.toml"), "outside what"),
            (ch('M', "tests/corpus/labels/ai/ai-openai.toml"), "outside what"),
            (ch('M', "crates/aegisq-discovery/src/source.rs"), "outside what"),
            (ch('A', "tests/corpus/labels/new.toml"), "may only be modified"),
            (ch('D', "tests/corpus/holdout/held-a.toml"), "may only be modified"),
            (ch('D', "tests/corpus/README.md"), "may only be modified"),
        ];
        for (c, msg) in cases {
            let s = check(&[c.clone(), ch('M', "tests/corpus/BASELINE.json")], &files(OLD, OLD.to_string()));
            assert!(s.problems.iter().any(|p| p.contains(msg)), "{c:?}: {:?}", s.problems);
        }
        let s = check(&[ch('M', "tests/corpus/labels/jose.toml")], &files(OLD, with("")));
        assert!(s.problems.iter().any(|p| p.contains("BASELINE.json: not regenerated")), "{:?}", s.problems);
    }

    #[test]
    fn name_status_is_parsed() {
        let raw = b"M\0tests/corpus/README.md\0R100\0a\0b\0A\0c\0";
        let got = parse_name_status(raw).unwrap();
        assert_eq!(got, vec![ch('M', "tests/corpus/README.md"), ch('R', "b"), ch('A', "c")]);
        assert!(parse_name_status(b"R100\0a\0").is_err());
    }

    #[test]
    fn usage_errors() {
        let root = Path::new(".");
        for args in [vec![], vec!["--head", "x"], vec!["--base", "-x"], vec!["--bogus"]] {
            let (mut o, mut e) = (Vec::new(), Vec::new());
            assert_eq!(run(args.into_iter().map(String::from).collect(), root, &mut o, &mut e), 2);
        }
    }
}
