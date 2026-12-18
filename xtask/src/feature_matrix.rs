//! `cargo xtask feature-matrix`: the experimental features of a workspace
//! package, for the feature matrix (docs/PLAN_2.0.md, W1-07-ci).
//!
//!     cargo metadata --locked --format-version 1 --no-deps | cargo xtask feature-matrix
//!     cargo metadata ... | cargo xtask feature-matrix --qualified
//!     cargo xtask feature-matrix --metadata metadata.json --package aegisq-cli
//!
//! Reads `cargo metadata` JSON (stdin, or --metadata FILE) and prints every
//! `experimental-*` feature of --package (default aegisq-cli), sorted and
//! comma-separated on one line; with --qualified each is written
//! `<package>/<feature>`, as `cargo --workspace --features` needs.
//! `cargo xtask verify` (scripts/verify.sh) builds and tests the workspace with all of them
//! together, with and without default features, so a feature added later
//! joins the matrix without editing the script.
//!
//! Exit 2, with nothing on stdout, when the package is not a workspace
//! member, when it has no experimental feature (a gate that builds nothing
//! did not pass), when a feature name is not `experimental-<word>[-<word>...]`
//! in lowercase ASCII letters and digits, or when `default` enables an
//! experimental feature, directly or through other features of the package:
//! new features start off by default (docs/PLAN_2.0.md, "Stability and
//! wording rules").

use std::collections::{BTreeSet, HashSet};
use std::io::Read;

use serde_json::{Map, Value};

const PREFIX: &str = "experimental-";

const HELP: &str = "usage: cargo xtask feature-matrix [--metadata FILE] [--package NAME] [--qualified]

Print the experimental features of a workspace package, for the feature matrix.

options:
  --metadata FILE   cargo metadata JSON file (default: stdin)
  --package NAME    workspace package (default: aegisq-cli)
  --qualified       print <package>/<feature>";

/// Why the input was refused; printed as `error: ...` with exit status 2.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub String);

struct Options {
    metadata: Option<String>,
    package: String,
    qualified: bool,
}

fn parse(args: Vec<String>) -> Result<Option<Options>, Refused> {
    let mut opts = Options { metadata: None, package: "aegisq-cli".into(), qualified: false };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| args.next()).ok_or_else(|| Refused(format!("{name} needs a value")));
        match flag.as_str() {
            "--metadata" => opts.metadata = Some(value("--metadata")?),
            "--package" => opts.package = value("--package")?,
            "--qualified" if inline.is_none() => opts.qualified = true,
            "-h" | "--help" => return Ok(None),
            _ => return Err(Refused(format!("unknown argument: {arg}"))),
        }
    }
    Ok(Some(opts))
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    let opts = match parse(args) {
        Ok(Some(opts)) => opts,
        Ok(None) => {
            println!("{HELP}");
            return 0;
        }
        Err(Refused(why)) => {
            eprintln!("error: {why}\n{HELP}");
            return 2;
        }
    };
    let text = match &opts.metadata {
        Some(path) => std::fs::read_to_string(path).map_err(|e| Refused(format!("{path}: {e}"))),
        None => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map(|_| text).map_err(|e| Refused(format!("stdin: {e}")))
        }
    };
    match text.and_then(|text| select(&text, &opts.package, opts.qualified)) {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(Refused(why)) => {
            eprintln!("error: {why}");
            2
        }
    }
}

/// The line to print for `package` in the metadata document `text`.
pub fn select(text: &str, package: &str, qualified: bool) -> Result<String, Refused> {
    let doc: Value = serde_json::from_str(text).map_err(|e| Refused(format!("cargo metadata is not JSON: {e}")))?;
    let doc = doc.as_object().ok_or_else(|| Refused("cargo metadata is not a JSON object".into()))?;
    let (Some(Value::Array(packages)), Some(Value::Array(members))) = (doc.get("packages"), doc.get("workspace_members")) else {
        return Err(Refused("cargo metadata has no packages or workspace_members list".into()));
    };
    let members: HashSet<&str> = members.iter().filter_map(Value::as_str).collect();
    let features = package_features(packages, &members, package)?;
    let names = experimental(features, package)?;
    let names: Vec<String> = if qualified { names.iter().map(|n| format!("{package}/{n}")).collect() } else { names };
    Ok(names.join(","))
}

fn package_features<'a>(packages: &'a [Value], members: &HashSet<&str>, name: &str) -> Result<&'a Map<String, Value>, Refused> {
    for pkg in packages.iter().filter_map(Value::as_object) {
        let named = pkg.get("name").and_then(Value::as_str) == Some(name);
        let member = pkg.get("id").and_then(Value::as_str).is_some_and(|id| members.contains(id));
        if named && member {
            return match pkg.get("features") {
                Some(Value::Object(f)) if f.values().all(Value::is_array) => Ok(f),
                _ => Err(Refused(format!("package {name}: features is not a map of lists"))),
            };
        }
    }
    Err(Refused(format!("package {name} is not a workspace member")))
}

/// Every feature of the package that `default` turns on, transitively.
fn enabled_by_default(features: &Map<String, Value>) -> HashSet<&str> {
    let mut seen = HashSet::new();
    let mut stack = vec!["default"];
    while let Some(feature) = stack.pop() {
        let Some(items) = features.get(feature).and_then(Value::as_array) else { continue };
        if !seen.insert(feature) {
            continue;
        }
        // `dep:x` and `other-crate/feature` are not features of this package.
        stack.extend(items.iter().filter_map(Value::as_str).filter(|i| !i.contains([':', '/'])));
    }
    seen
}

/// `experimental-<word>[-<word>...]`, words of lowercase ASCII letters and digits.
fn well_formed(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .is_some_and(|rest| rest.split('-').all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())))
}

fn experimental(features: &Map<String, Value>, package: &str) -> Result<Vec<String>, Refused> {
    let names: BTreeSet<&str> = features.keys().map(String::as_str).filter(|f| f.starts_with(PREFIX)).collect();
    if let Some(bad) = names.iter().find(|n| !well_formed(n)) {
        return Err(Refused(format!("package {package}: feature name {bad:?} is not experimental-<word>[-<word>...]")));
    }
    if names.is_empty() {
        return Err(Refused(format!("package {package} has no experimental-* feature")));
    }
    let on: BTreeSet<&str> = enabled_by_default(features).into_iter().filter(|f| names.contains(f)).collect();
    if !on.is_empty() {
        let on: Vec<&str> = on.into_iter().collect();
        return Err(Refused(format!("package {package}: default enables {}; experimental features must be off by default", on.join(", "))));
    }
    Ok(names.into_iter().map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A minimal `cargo metadata --no-deps` document with one package.
    fn metadata(features: Value, name: &str, member: bool) -> String {
        let pkg_id = format!("path+file:///w/crates/{name}#1.1.0-dev");
        let other_id = "path+file:///w/crates/aegisq-core#1.1.0-dev";
        let mut members = vec![json!(other_id)];
        if member {
            members.push(json!(pkg_id));
        }
        json!({
            "packages": [
                {"name": "aegisq-core", "id": other_id, "features": {"experimental-core": []}},
                {"name": name, "id": pkg_id, "features": features},
            ],
            "workspace_members": members,
        })
        .to_string()
    }

    fn cli() -> Value {
        json!({
            "default": ["ast", "probe", "bench"],
            "ast": [],
            "probe": ["dep:aegisq-probe"],
            "bench": ["dep:aegisq-bench"],
            "experimental-signing": ["aegisq-report/signing"],
            "experimental-data-policy": [],
            "experimental-ai": ["aegisq-discovery/ai"],
        })
    }

    fn with(mut base: Value, key: &str, value: Value) -> Value {
        base.as_object_mut().unwrap().insert(key.into(), value);
        base
    }

    fn cli_doc() -> String {
        metadata(cli(), "aegisq-cli", true)
    }

    fn refused(doc: &str, package: &str, needle: &str) {
        match select(doc, package, false) {
            Err(Refused(why)) => assert!(why.contains(needle), "{why:?} lacks {needle:?}"),
            Ok(line) => panic!("accepted: {line}"),
        }
    }

    #[test]
    fn lists_every_experimental_feature_sorted() {
        assert_eq!(select(&cli_doc(), "aegisq-cli", false).unwrap(), "experimental-ai,experimental-data-policy,experimental-signing");
    }

    #[test]
    fn qualified_names_for_workspace_wide_cargo_calls() {
        assert_eq!(
            select(&cli_doc(), "aegisq-cli", true).unwrap(),
            "aegisq-cli/experimental-ai,aegisq-cli/experimental-data-policy,aegisq-cli/experimental-signing"
        );
    }

    #[test]
    fn other_packages_and_plain_features_are_not_listed() {
        let line = select(&cli_doc(), "aegisq-cli", false).unwrap();
        for name in ["experimental-core", "ast", "probe", "bench", "default"] {
            assert!(!line.split(',').any(|n| n == name), "{name} listed");
        }
    }

    #[test]
    fn package_option() {
        assert_eq!(select(&cli_doc(), "aegisq-core", false).unwrap(), "experimental-core");
    }

    #[test]
    fn no_experimental_feature_is_an_error_not_an_empty_gate() {
        let doc = metadata(json!({"default": ["ast"], "ast": []}), "aegisq-cli", true);
        refused(&doc, "aegisq-cli", "no experimental-* feature");
    }

    #[test]
    fn missing_package_and_package_outside_the_workspace() {
        refused(&cli_doc(), "aegisq-nope", "aegisq-nope");
        refused(&metadata(cli(), "aegisq-cli", false), "aegisq-cli", "aegisq-cli is not a workspace member");
    }

    #[test]
    fn default_must_not_enable_an_experimental_feature() {
        let doc = metadata(with(cli(), "default", json!(["ast", "experimental-ai"])), "aegisq-cli", true);
        refused(&doc, "aegisq-cli", "experimental-ai");
    }

    #[test]
    fn default_must_not_enable_one_through_another_feature() {
        let f = with(cli(), "default", json!(["ast", "probe"]));
        let f = with(f, "probe", json!(["dep:aegisq-probe", "experimental-signing"]));
        refused(&metadata(f, "aegisq-cli", true), "aegisq-cli", "experimental-signing");
    }

    #[test]
    fn cycles_in_the_feature_graph_terminate() {
        let f = with(with(with(cli(), "default", json!(["a"])), "a", json!(["b"])), "b", json!(["a"]));
        assert!(select(&metadata(f, "aegisq-cli", true), "aegisq-cli", false).is_ok());
    }

    #[test]
    fn odd_feature_names_are_refused() {
        for bad in ["experimental-", "experimental-AI", "experimental-ai;rm", "experimental-a b", "experimental--x"] {
            let doc = metadata(with(cli(), bad, json!([])), "aegisq-cli", true);
            refused(&doc, "aegisq-cli", "feature name");
        }
    }

    #[test]
    fn features_must_be_a_map_of_lists() {
        refused(&metadata(json!({"experimental-x": "on"}), "aegisq-cli", true), "aegisq-cli", "map of lists");
        refused(&metadata(json!(["experimental-x"]), "aegisq-cli", true), "aegisq-cli", "map of lists");
    }

    #[test]
    fn malformed_metadata() {
        for doc in ["not json", "[]", r#"{"packages": 3}"#, r#"{"packages": [], "workspace_members": []}"#] {
            assert!(select(doc, "aegisq-cli", false).is_err(), "{doc} accepted");
        }
    }

    #[test]
    fn options() {
        let o = parse(vec!["--metadata".into(), "m.json".into(), "--package=x".into(), "--qualified".into()]).unwrap().unwrap();
        assert_eq!((o.metadata.as_deref(), o.package.as_str(), o.qualified), (Some("m.json"), "x", true));
        assert!(parse(vec!["--package".into()]).is_err());
        assert!(parse(vec!["--qualified=yes".into()]).is_err());
        assert!(parse(vec!["--bogus".into()]).is_err());
        assert!(parse(vec!["--help".into()]).unwrap().is_none());
    }

    #[test]
    fn metadata_file_option() {
        let tmp = crate::common::TempDir::new("fm");
        let dir = &tmp.0;
        let path = dir.join("metadata.json");
        std::fs::write(&path, cli_doc()).unwrap();
        let args = vec!["--metadata".into(), path.display().to_string()];
        assert_eq!(main(args), 0);
        assert_eq!(main(vec!["--metadata".into(), dir.join("missing").display().to_string()]), 2);
    }
}
