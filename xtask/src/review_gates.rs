//! `cargo xtask review-gates`: compare the gated paths with the review ledger
//! (advisory).
//!
//!     cargo xtask review-gates [--release] [--repo DIR] [--ledger FILE]
//!     cargo xtask review-gates --list
//!
//! Every path in [`GATED`] (the classification snapshot, not algorithm.rs,
//! and the files behind the G-SEC gate) is hashed with SHA-256 and looked up
//! in docs/reviews/LEDGER.toml, which only the repository owner edits. A
//! gated path counts as reviewed when the ledger has an entry with the same
//! path, gate and SHA-256. Since the owner's decision of 2026-12-23 a review by
//! an AI counts as much as a human one. Its entry says so (`reviewer_kind =
//! "ai"`), and the two are counted apart. See docs/REVIEW_GATES.md.
//!
//! This check is a signal, not the enforcement: the owner's repository rules
//! and the release environment are. In normal mode it prints a warning for
//! each problem and exits 0, so CI stays green. With --release every problem
//! is an error and the exit status is 1. --list prints
//! `<gate>  <sha256>  <path>` for each gated path, which is what a ledger
//! entry records.
//!
//! The ledger is read only up to [`MAX_LEDGER_BYTES`], and a path named in
//! it is compared as a string and never opened: only the paths in [`GATED`]
//! are. Nothing here touches the network or starts a process. This command
//! only reads the ledger; it never writes it.
//!
//! Exit status: 0 ok (or problems in normal mode), 1 problems with
//! --release, 2 usage error.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub const MAX_LEDGER_BYTES: u64 = 1024 * 1024;
const MAX_GATED_BYTES: u64 = 64 * 1024 * 1024;
const LEDGER_REL: &str = "docs/reviews/LEDGER.toml";

/// A path behind a review gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gated {
    pub gate: &'static str,
    pub path: &'static str,
    pub why: &'static str,
}

/// Keep in step with the table in docs/REVIEW_GATES.md (a test checks).
pub const GATED: &[Gated] = &[
    Gated {
        gate: "G-CRYPTO",
        path: "crates/aegisq-core/tests/snapshots/classification.txt",
        why: "what AegisQ calls hybrid-pq or quantum-resistant",
    },
    Gated {
        gate: "G-CRYPTO",
        path: "crates/aegisq-core/tests/snapshots/spellings.txt",
        why: "how names from lists AegisQ did not write are read",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-core/src/untrusted.rs", why: "what is masked or cleaned in untrusted text before output" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-core/src/recognised.rs",
        why: "every algorithm a name or an OID gives, for deny rules and waivers",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/material.rs",
        why: "certificate and key parsing; private keys by header only",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/material/shapes.rs",
        why: "private keys without a PEM header: known by shape, value never kept",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/mod.rs", why: "untrusted source into the tree-sitter C parsers" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ast/process.rs",
        why: "the process of the C parsers, and the check of its answers",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/python.rs", why: "Python grammar: node kinds and constant bindings" },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/java.rs", why: "Java grammar: node kinds and constant bindings" },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/go.rs", why: "Go grammar: node kinds and constant bindings" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ast/typescript.rs",
        why: "TS/TSX/JS grammars: node kinds, constant bindings, option bags",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/csharp.rs", why: "C# grammar: node kinds and constant bindings" },
    Gated { gate: "G-SEC", path: "crates/aegisq-discovery/src/ast/rust.rs", why: "Rust grammar: node kinds and constant bindings" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ast/wrappers.rs",
        why: "One-level wrapper following: candidates, substitution, bounds",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/binary/elf_pe.rs",
        why: "ELF/PE reader: tables and read-only data only, caps, PEM header only",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/binary/archive.rs",
        why: "in-memory zip walker: limits, no extraction, no decryption",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/binary/jar.rs",
        why: "class-file constant pool, nesting, key stores by magic only",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/binary/oci.rs",
        why: "tar/gzip walker and image manifests: limits, symbolic links never followed",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/binary/names.rs",
        why: "names of archive members, and hard links by their own name",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/kms/terraform.rs",
        why: "Terraform .tf and state: attribute allow-list, tfstate opt-in",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/kms/terraform/values.rs",
        why: "key specs in Terraform expressions, and what counts as not analysed",
    },
    Gated {
        gate: "G-SEC",
        path: "vendor/hcl-edit/src/parser/expr.rs",
        why: "HCL expression parser of untrusted .tf files, changed from upstream (vendor/README.md)",
    },
    Gated {
        gate: "G-SEC",
        path: "vendor/hcl-edit/src/parser/template.rs",
        why: "HCL template and heredoc parser of untrusted .tf files, changed from upstream (vendor/README.md)",
    },
    Gated {
        gate: "G-SEC",
        path: "vendor/hcl-edit/src/parser/nesting.rs",
        why: "nesting and work limits of the HCL parser, changed from upstream (vendor/README.md)",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/kms/cli_json.rs",
        why: "cloud CLI KMS exports: field allow-list, typed visitors, bounds",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ai/mcp.rs",
        why: "MCP configuration: field allow-list, launcher flag tables, bounds",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ai/user_configs.rs",
        why: "per-user MCP files outside the scanned tree: fixed paths, no links",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-discovery/src/ai/callsite.rs",
        why: "AI SDK call sites: route resolution, gateway host equality",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/allow.rs", why: "probe allow-list semantics" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/lib.rs", why: "probe network behaviour" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/tls.rs", why: "TLS handshakes with untrusted servers" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/ssh.rs", why: "SSH banner and KEXINIT parser" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/legacy.rs", why: "TLS 1.0/1.1 ClientHello bytes and ServerHello reader" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/tls12.rs", why: "TLS 1.2 ClientHello bytes and ServerHello reader" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/mask.rs", why: "proxy credentials masked in all text from a server" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/socks.rs", why: "SOCKS5 client: credentials, bounded replies" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/starttls/mod.rs", why: "STARTTLS framework and SMTP reply reader" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/starttls/smtp.rs", why: "SMTP STARTTLS exchange: bytes sent" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/starttls/ldap.rs", why: "LDAP StartTLS request and BER reader" },
    Gated { gate: "G-SEC", path: "crates/aegisq-probe/src/starttls/postgres.rs", why: "PostgreSQL SSLRequest exchange" },
    Gated { gate: "G-SEC", path: "crates/aegisq-bench/src/acvp.rs", why: "ACVP vector parser" },
    Gated { gate: "G-SEC", path: "crates/aegisq-report/src/diff.rs", why: "report parser for aegisq diff" },
    Gated { gate: "G-SEC", path: "crates/aegisq-report/src/json_in.rs", why: "bounded JSON reader for native reports and CBOMs" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-bench/src/providers/external.rs",
        why: "out-of-process provider protocol and child process",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-report/src/cbom_in.rs",
        why: "CBOM reader for diff and policy check; key-material values never read",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-policy/src/rules.rs", why: "policy rule parser and the private-key waiver invariant" },
    Gated { gate: "G-SEC", path: "crates/aegisq-policy/src/beside.rs", why: "what a CBOM says beside the name of an algorithm" },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/evidence.rs",
        why: "whether a report says that its scan was complete, for the gates",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/data/format.rs",
        why: "data-policy parser: unknown keys, caps, exact hosts, waiver placement",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/data/resolve.rs",
        why: "data-policy resolver: closed list, merge, outcome-based tightening check",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/data/engine.rs",
        why: "data-policy decision engine: classification, flows, built-in invariants, modes",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/data/flowset.rs",
        why: "sets of flows by which the decision engine matches and covers",
    },
    Gated {
        gate: "G-SEC",
        path: "crates/aegisq-policy/src/data/fixture.rs",
        why: "policy test fixture parser: caps, credential-shape refusal",
    },
    Gated { gate: "G-SEC", path: "crates/aegisq-policy/src/data/replay.rs", why: "policy test replay: coverage, baseline loosening gate" },
    Gated { gate: "G-CRYPTO", path: "crates/aegisq-policy/src/document.rs", why: "which kind of report a signed JSON document is" },
    Gated {
        gate: "G-CRYPTO",
        path: "crates/aegisq-core/src/one_reading.rs",
        why: "whether signed JSON has one reading: repeated keys, keys that differ in case",
    },
    Gated {
        gate: "G-CRYPTO",
        path: "crates/aegisq-report/src/attest.rs",
        why: "in-toto statements, SSHSIG verification and allowed signers",
    },
    Gated { gate: "G-CRYPTO", path: "crates/aegisq-cli/src/cmd/attest.rs", why: "attest, verify and diff --require-signed" },
];

const GATES: [&str; 2] = ["G-SEC", "G-CRYPTO"];
const REQUIRED: [&str; 5] = ["path", "sha256", "gate", "reviewer", "date"];
const OPTIONAL: [&str; 4] = ["reviewer_kind", "scope", "notes", "verified_by"];
/// An entry without `reviewer_kind` is a human's.
const KINDS: [&str; 2] = ["human", "ai"];

/// A well-formed ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub sha256: String,
    pub gate: String,
    pub reviewer: String,
    pub ai: bool,
    pub date: String,
}

const HELP: &str = "usage: cargo xtask review-gates [--release] [--repo DIR] [--ledger FILE] [--list]

Compare the gated paths with the review ledger (advisory).

options:
  --release      treat every problem as an error (exit 1)
  --repo DIR     repository root (default: this repository)
  --ledger FILE  ledger file (default: <repo>/docs/reviews/LEDGER.toml)
  --list         print `<gate>  <sha256>  <path>` for each gated path";

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() as u64 > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    Ok(data)
}

/// Returns (entries, problems). Never fails on bad input.
pub fn load_ledger(path: &Path, limit: u64) -> (Vec<Entry>, Vec<String>) {
    let shown = path.display();
    let data = match read_bounded(path, limit) {
        Ok(data) => data,
        Err(_) if !path.exists() => {
            return (vec![], vec![format!("{shown} does not exist; it should exist, with only the owner adding entries")])
        }
        Err(e) => return (vec![], vec![format!("cannot read {shown}: {e}")]),
    };
    let table = match String::from_utf8(data) {
        Err(e) => return (vec![], vec![format!("cannot read {shown}: not UTF-8: {e}")]),
        Ok(text) => match text.parse::<toml::Table>() {
            Ok(t) => t,
            Err(e) => return (vec![], vec![format!("cannot read {shown}: {}", e.to_string().trim_end())]),
        },
    };
    let mut problems: Vec<String> = table
        .keys()
        .filter(|k| *k != "review")
        .map(|k| format!("{shown}: unknown top-level key `{k}` (only [[review]] tables are allowed)"))
        .collect();
    let reviews = match table.get("review") {
        None => return (vec![], problems),
        Some(toml::Value::Array(a)) if a.iter().all(toml::Value::is_table) => a,
        Some(_) => {
            problems.push(format!("{shown}: `review` must be an array of tables ([[review]])"));
            return (vec![], problems);
        }
    };
    let mut entries = vec![];
    for (n, raw) in reviews.iter().filter_map(toml::Value::as_table).enumerate() {
        let at = format!("{shown}: [[review]] #{}", n + 1);
        let mut bad: Vec<String> = raw
            .keys()
            .filter(|k| !REQUIRED.contains(&k.as_str()) && !OPTIONAL.contains(&k.as_str()))
            .map(|k| format!("{at}: unknown field `{k}`"))
            .collect();
        bad.extend(REQUIRED.iter().filter(|k| !raw.contains_key(**k)).map(|k| format!("{at}: missing `{k}`")));
        if !bad.is_empty() {
            problems.extend(bad);
            continue;
        }
        let text = |k: &str| raw.get(k).and_then(toml::Value::as_str);
        let path = text("path").filter(|p| !p.is_empty());
        if path.is_none() {
            bad.push(format!("{at}: `path` must be a non-empty string"));
        }
        let sha256 = text("sha256").filter(|s| is_sha256(s));
        if sha256.is_none() {
            bad.push(format!("{at}: `sha256` must be 64 lowercase hex digits"));
        }
        let gate = text("gate").filter(|g| GATES.contains(g));
        if gate.is_none() {
            bad.push(format!("{at}: `gate` must be one of {} (G0 needs no review)", GATES.join(", ")));
        }
        let reviewer = text("reviewer").map(str::trim).filter(|r| !r.is_empty());
        if reviewer.is_none() {
            bad.push(format!("{at}: `reviewer` must name the reviewer"));
        }
        let kind = match raw.get("reviewer_kind") {
            None => Some("human"),
            Some(k) => k.as_str().filter(|k| KINDS.contains(k)),
        };
        if kind.is_none() {
            bad.push(format!("{at}: `reviewer_kind` must be one of {}", KINDS.join(", ")));
        }
        // A local date: no time and no offset.
        let date = match raw.get("date") {
            Some(toml::Value::Datetime(d)) if d.time.is_none() && d.offset.is_none() => d.date.map(|d| d.to_string()),
            _ => None,
        };
        if date.is_none() {
            bad.push(format!("{at}: `date` must be a TOML date such as 2027-01-31"));
        }
        match (path, sha256, gate, reviewer, date) {
            (Some(path), Some(sha256), Some(gate), Some(reviewer), Some(date)) if bad.is_empty() => {
                entries.push(Entry {
                    path: path.into(),
                    sha256: sha256.into(),
                    gate: gate.into(),
                    reviewer: reviewer.into(),
                    ai: kind == Some("ai"),
                    date,
                });
            }
            _ => problems.extend(bad),
        }
    }
    (entries, problems)
}

/// The SHA-256 of a gated path; only ever called with a path from [`GATED`].
fn hash_gated(root: &Path, item: &Gated) -> Result<String, String> {
    let data = read_bounded(&root.join(item.path), MAX_GATED_BYTES)?;
    Ok(Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect())
}

/// How many gated paths have a matching review. A path that both a human and
/// an AI reviewed counts as a human's.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Reviewed {
    pub human: usize,
    pub ai: usize,
}

/// Returns (reviewed, problems, notes).
pub fn check(root: &Path, ledger: &Path, limit: u64) -> (Reviewed, Vec<String>, Vec<String>) {
    let (entries, mut problems) = load_ledger(ledger, limit);
    let mut reviewed = Reviewed::default();
    for item in GATED {
        let digest = match hash_gated(root, item) {
            Ok(d) => d,
            Err(e) => {
                problems.push(format!("{} ({}): gated path missing or unreadable: {e}", item.path, item.gate));
                continue;
            }
        };
        let same: Vec<&Entry> = entries.iter().filter(|e| e.path == item.path && e.gate == item.gate).collect();
        let now: Vec<&&Entry> = same.iter().filter(|e| e.sha256 == digest).collect();
        if now.iter().any(|e| !e.ai) {
            reviewed.human += 1;
        } else if !now.is_empty() {
            reviewed.ai += 1;
        } else if let Some(first) = same.first() {
            // The latest review; the first one listed on a tie.
            let last = same.iter().fold(*first, |a, e| if e.date > a.date { e } else { a });
            problems.push(format!(
                "{} ({}): changed since the review by {} on {}; no review of sha256 {digest}",
                item.path, item.gate, last.reviewer, last.date
            ));
        } else {
            problems.push(format!("{} ({}, {}): no review recorded for sha256 {digest}", item.path, item.gate, item.why));
        }
    }
    let notes = entries
        .iter()
        .filter(|e| !GATED.iter().any(|g| g.path == e.path))
        .map(|e| format!("ledger entry for `{}` ({}, {}) is not a gated path; ignored", e.path, e.reviewer, e.date))
        .collect();
    (reviewed, problems, notes)
}

struct Options {
    release: bool,
    list: bool,
    repo: PathBuf,
    ledger: Option<PathBuf>,
}

fn parse(args: Vec<String>) -> Result<Option<Options>, String> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut opts = Options { release: false, list: false, repo, ledger: None };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| args.next()).ok_or(format!("{name} needs a value"));
        match flag.as_str() {
            "--release" if inline.is_none() => opts.release = true,
            "--list" if inline.is_none() => opts.list = true,
            "--repo" => opts.repo = value("--repo")?.into(),
            "--ledger" => opts.ledger = Some(value("--ledger")?.into()),
            "-h" | "--help" => return Ok(None),
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }
    Ok(Some(opts))
}

/// Runs the command with its output streams; `github` is true on GitHub
/// Actions, where problems are also written as annotations.
pub fn run(args: Vec<String>, github: bool, limit: u64, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let opts = match parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            let _ = writeln!(out, "{HELP}");
            return 0;
        }
        Err(why) => {
            let _ = writeln!(err, "error: {why}\n{HELP}");
            return 2;
        }
    };
    if opts.list {
        let mut status = 0;
        for item in GATED {
            match hash_gated(&opts.repo, item) {
                Ok(d) => {
                    let _ = writeln!(out, "{}  {d}  {}", item.gate, item.path);
                }
                Err(e) => {
                    let _ = writeln!(err, "error: {}: {e}", item.path);
                    status = 1;
                }
            }
        }
        return status;
    }
    let ledger = opts.ledger.unwrap_or_else(|| opts.repo.join(LEDGER_REL));
    let (reviewed, problems, notes) = check(&opts.repo, &ledger, limit);
    let level = if opts.release { "error" } else { "warning" };
    for p in &problems {
        let _ = writeln!(err, "{level}: {p}");
        if github {
            let _ = writeln!(out, "::{level} title=review gates::{p}");
        }
    }
    for n in &notes {
        let _ = writeln!(err, "note: {n}");
    }
    let _ = writeln!(
        out,
        "review gates: {} of {} gated paths have a matching review in the ledger ({} human, {} AI){}",
        reviewed.human + reviewed.ai,
        GATED.len(),
        reviewed.human,
        reviewed.ai,
        if opts.release { "" } else { " (advisory; --release makes problems fatal)" }
    );
    u8::from(!problems.is_empty() && opts.release)
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    let github = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true");
    run(args, github, MAX_LEDGER_BYTES, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256(data: &[u8]) -> String {
        Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    /// A temporary repository holding every gated path, with known contents.
    struct Fixture {
        root: PathBuf,
        _dir: crate::common::TempDir,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = crate::common::TempDir::new(&format!("gates-{name}"));
            let f = Fixture { root: dir.0.clone(), _dir: dir };
            for item in GATED {
                f.write(item.path, format!("contents of {}\n", item.path).as_bytes());
            }
            std::fs::create_dir_all(f.root.join("docs/reviews")).unwrap();
            f
        }

        fn write(&self, rel: &str, data: &[u8]) {
            let path = self.root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, data).unwrap();
        }

        fn digest(&self, item: &Gated) -> String {
            sha256(&std::fs::read(self.root.join(item.path)).unwrap())
        }

        fn write_ledger(&self, data: impl AsRef<[u8]>) {
            self.write(LEDGER_REL, data.as_ref());
        }

        /// A ledger entry; `overrides` replace or (with None) drop fields.
        fn entry(&self, item: &Gated, overrides: &[(&str, Option<&str>)]) -> String {
            let digest = format!("\"{}\"", self.digest(item));
            let path = format!("\"{}\"", item.path);
            let gate = format!("\"{}\"", item.gate);
            let mut fields: Vec<(String, Option<String>)> = vec![
                ("path".into(), Some(path)),
                ("sha256".into(), Some(digest)),
                ("gate".into(), Some(gate)),
                ("reviewer".into(), Some("\"A. Reviewer\"".into())),
                ("date".into(), Some("2027-01-15".into())),
                ("scope".into(), Some("\"whole file\"".into())),
            ];
            for (k, v) in overrides {
                match fields.iter_mut().find(|(f, _)| f == k) {
                    Some(slot) => slot.1 = v.map(str::to_string),
                    None => fields.push((k.to_string(), v.map(str::to_string))),
                }
            }
            let body: String = fields.iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{k} = {v}\n"))).collect();
            format!("[[review]]\n{body}\n")
        }

        fn full_ledger(&self) -> String {
            let entries: String = GATED.iter().map(|i| self.entry(i, &[])).collect();
            format!("# owner-only\n\n{entries}")
        }

        fn run(&self, args: &[&str]) -> (u8, String) {
            self.run_with(args, false, MAX_LEDGER_BYTES)
        }

        fn run_with(&self, args: &[&str], github: bool, limit: u64) -> (u8, String) {
            let mut argv = vec!["--repo".to_string(), self.root.display().to_string()];
            argv.extend(args.iter().map(|a| a.to_string()));
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(argv, github, limit, &mut out, &mut err);
            (code, String::from_utf8(out).unwrap() + &String::from_utf8(err).unwrap())
        }

        fn assert_ledger_problem(&self, ledger: impl AsRef<[u8]>, needle: &str) {
            self.write_ledger(ledger);
            let (code, output) = self.run(&[]);
            assert_eq!(code, 0, "{output}");
            assert!(output.contains("warning:") && output.contains(needle), "{needle}: {output}");
            let (code, output) = self.run(&["--release"]);
            assert_eq!(code, 1, "{output}");
            assert!(output.contains(needle), "{needle}: {output}");
        }
    }

    #[test]
    fn every_gated_path_reviewed_passes_in_both_modes() {
        let f = Fixture::new("all");
        f.write_ledger(f.full_ledger());
        for mode in [&[][..], &["--release"][..]] {
            let (code, output) = f.run(mode);
            assert_eq!(code, 0, "{output}");
            assert!(!output.contains("warning:") && !output.contains("error:"), "{output}");
            assert!(output.contains(&format!("{} of {}", GATED.len(), GATED.len())), "{output}");
        }
    }

    /// The owner's decision of 2026-12-23: an AI review counts, and is never
    /// shown as a human one.
    #[test]
    fn an_ai_review_counts_and_is_counted_apart() {
        let f = Fixture::new("ai");
        let ai = ("reviewer_kind", Some("\"ai\""));
        let human = ("reviewer_kind", Some("\"human\""));
        let entries: String = GATED.iter().enumerate().map(|(i, g)| if i == 0 { f.entry(g, &[]) } else { f.entry(g, &[ai]) }).collect();
        // A path that both reviewed counts once.
        f.write_ledger(entries.clone() + &f.entry(&GATED[1], &[human]));
        let (code, output) = f.run(&["--release"]);
        assert_eq!(code, 0, "{output}");
        let n = GATED.len();
        assert!(
            output.contains(&format!("{n} of {n} gated paths have a matching review in the ledger (2 human, {} AI)", n - 2)),
            "{output}"
        );
        // It is bound to the content like any other.
        f.write_ledger(entries);
        f.write(GATED[2].path, b"changed after the review\n");
        assert_eq!(f.run(&["--release"]).0, 1);
    }

    #[test]
    fn changed_file_warns_in_normal_mode_and_fails_with_release() {
        let f = Fixture::new("changed");
        f.write_ledger(f.full_ledger());
        let changed = GATED[0];
        f.write(changed.path, b"changed after the review\n");
        let (code, output) = f.run(&[]);
        assert_eq!(code, 0, "{output}");
        for needle in ["warning:", changed.path, "changed since", "A. Reviewer"] {
            assert!(output.contains(needle), "{needle}: {output}");
        }
        let (code, output) = f.run(&["--release"]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("error:") && output.contains(changed.path), "{output}");
    }

    #[test]
    fn unreviewed_path_warns_and_fails_with_release() {
        let f = Fixture::new("unreviewed");
        let missing = GATED[GATED.len() - 1];
        let ledger: String = GATED.iter().filter(|i| **i != missing).map(|i| f.entry(i, &[])).collect();
        f.write_ledger(ledger);
        let (code, output) = f.run(&[]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains(missing.path) && output.contains("no review recorded"), "{output}");
        assert_eq!(f.run(&["--release"]).0, 1);
    }

    #[test]
    fn entry_under_the_wrong_gate_does_not_count() {
        let f = Fixture::new("wronggate");
        let item = *GATED.iter().find(|i| i.gate == "G-CRYPTO").unwrap();
        let ledger: String =
            GATED.iter().map(|i| if *i == item { f.entry(i, &[("gate", Some("\"G-SEC\""))]) } else { f.entry(i, &[]) }).collect();
        f.write_ledger(ledger);
        let (code, output) = f.run(&["--release"]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains(item.path), "{output}");
    }

    #[test]
    fn old_entries_for_a_reviewed_path_are_history_not_problems() {
        let f = Fixture::new("history");
        let zeros = format!("\"{}\"", "0".repeat(64));
        let old = f.entry(&GATED[0], &[("sha256", Some(&zeros)), ("date", Some("2026-01-01"))]);
        f.write_ledger(old + &f.full_ledger());
        let (code, output) = f.run(&["--release"]);
        assert_eq!(code, 0, "{output}");
    }

    #[test]
    fn the_latest_review_is_named_when_a_path_changed() {
        let f = Fixture::new("latest");
        let zeros = format!("\"{}\"", "0".repeat(64));
        let item = &GATED[0];
        let older = f.entry(item, &[("sha256", Some(&zeros)), ("reviewer", Some("\"Old\"")), ("date", Some("2026-01-01"))]);
        let newer = f.entry(item, &[("sha256", Some(&zeros)), ("reviewer", Some("\"New\"")), ("date", Some("2026-06-01"))]);
        f.write_ledger(newer + &older);
        let (_, output) = f.run(&[]);
        assert!(output.contains("review by New on 2026-06-01"), "{output}");
    }

    #[test]
    fn missing_gated_path_is_a_problem() {
        let f = Fixture::new("missingpath");
        f.write_ledger(f.full_ledger());
        std::fs::remove_file(f.root.join(GATED[0].path)).unwrap();
        let (code, output) = f.run(&[]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("missing"), "{output}");
        assert_eq!(f.run(&["--release"]).0, 1);
    }

    #[test]
    fn entry_for_an_ungated_path_is_a_note_not_a_problem() {
        let f = Fixture::new("ungated");
        f.write("secret.txt", b"do not read\n");
        let ledger = f.full_ledger()
            + &f.entry(&GATED[0], &[("path", Some("\"../../etc/passwd\""))])
            + &f.entry(&GATED[0], &[("path", Some("\"secret.txt\""))]);
        f.write_ledger(ledger);
        let (code, output) = f.run(&["--release"]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("not a gated path"), "{output}");
    }

    #[test]
    fn only_gated_paths_are_ever_opened() {
        // Ledger paths are compared as strings: the only file reads are the
        // ledger itself and hash_gated, which takes a GATED item, not a path.
        let src = include_str!("review_gates.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(body.matches("read_bounded(").count(), 3, "read_bounded: its definition, the ledger and hash_gated");
        assert!(body.contains("fn hash_gated(root: &Path, item: &Gated)"));
        for banned in ["std::net", "TcpStream", "UdpSocket", "std::process", "Command::new", "fs::write", "File::create"] {
            assert!(!body.contains(banned), "{banned}");
        }
    }

    #[test]
    fn invalid_toml() {
        Fixture::new("badtoml").assert_ledger_problem("[[review]\npath = \n", "LEDGER.toml");
    }

    #[test]
    fn non_utf8_ledger() {
        Fixture::new("utf8").assert_ledger_problem(b"# \xff\xfe\n", "LEDGER.toml");
    }

    #[test]
    fn oversized_ledger() {
        let f = Fixture::new("oversized");
        f.write_ledger(f.full_ledger());
        let (code, output) = f.run_with(&[], false, 16);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("warning:") && output.contains("larger than"), "{output}");
        let (code, output) = f.run_with(&["--release"], false, 16);
        assert_eq!(code, 1, "{output}");
    }

    #[test]
    fn missing_ledger() {
        let f = Fixture::new("noledger");
        let (code, output) = f.run(&[]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("LEDGER.toml"), "{output}");
        assert_eq!(f.run(&["--release"]).0, 1);
    }

    #[test]
    fn review_is_not_an_array_of_tables() {
        Fixture::new("notarray").assert_ledger_problem("review = \"yes\"\n", "review");
    }

    #[test]
    fn unknown_top_level_key() {
        let f = Fixture::new("topkey");
        f.assert_ledger_problem(f.full_ledger() + "approved = true\n", "approved");
    }

    #[test]
    fn bad_entries_are_rejected_and_do_not_count() {
        let f = Fixture::new("badentries");
        let item = &GATED[0];
        let rest: String = GATED[1..].iter().map(|i| f.entry(i, &[])).collect();
        let g64 = format!("\"{}\"", "G".repeat(64));
        let cases: Vec<(&str, Option<&str>, &str)> = vec![
            ("sha256", Some("\"abc\""), "sha256"),
            ("sha256", Some(&g64), "sha256"),
            ("reviewer", None, "reviewer"),
            ("reviewer", Some("\"\""), "reviewer"),
            ("gate", Some("\"G0\""), "gate"),
            ("gate", Some("\"G-WHATEVER\""), "gate"),
            ("path", Some("5"), "path"),
            ("date", Some("\"soon\""), "date"),
            ("date", None, "date"),
            ("date", Some("2027-01-15T10:00:00Z"), "date"),
            ("reviewer_kind", Some("\"robot\""), "reviewer_kind"),
            ("reviewer_kind", Some("true"), "reviewer_kind"),
            ("approved", Some("true"), "approved"),
        ];
        for (key, value, needle) in cases {
            let bad = f.entry(item, &[(key, value)]);
            f.assert_ledger_problem(bad + &rest, needle);
            // The malformed entry is ignored, so its path is unreviewed.
            assert!(f.run(&[]).1.contains(item.path), "{key}");
        }
    }

    #[test]
    fn list_prints_gate_hash_and_path() {
        let f = Fixture::new("list");
        let (code, output) = f.run(&["--list"]);
        assert_eq!(code, 0, "{output}");
        for item in GATED {
            assert!(output.contains(&format!("{}  {}  {}", item.gate, f.digest(item), item.path)), "{output}");
        }
    }

    #[test]
    fn github_annotations_only_on_github_actions() {
        let f = Fixture::new("gha");
        let (code, output) = f.run_with(&[], true, MAX_LEDGER_BYTES);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains("::warning"), "{output}");
        assert!(f.run_with(&["--release"], true, MAX_LEDGER_BYTES).1.contains("::error"));
        assert!(!f.run(&[]).1.contains("::warning"));
    }

    #[test]
    fn unknown_argument_is_a_usage_error() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(vec!["--frobnicate".into()], false, MAX_LEDGER_BYTES, &mut out, &mut err), 2);
        assert_eq!(run(vec!["--release=yes".into()], false, MAX_LEDGER_BYTES, &mut out, &mut err), 2);
    }

    // --- The repository's own files ----------------------------------------

    #[test]
    fn real_ledger_parses_with_owner_only_header() {
        // The owner adds entries; this only checks that every entry is
        // well-formed and names a gated path, never what the entries say.
        let path = repo_root().join(LEDGER_REL);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.to_lowercase().contains("only the owner"));
        let (entries, problems) = load_ledger(&path, MAX_LEDGER_BYTES);
        assert_eq!(problems, Vec::<String>::new());
        for e in entries {
            assert!(GATED.iter().any(|g| g.path == e.path && g.gate == e.gate), "{}", e.path);
        }
    }

    #[test]
    fn real_repository_warns_only_in_normal_mode() {
        let root = repo_root().display().to_string();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(vec!["--repo".into(), root.clone()], false, MAX_LEDGER_BYTES, &mut out, &mut err);
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&err).contains("warning:"));
        assert_eq!(run(vec!["--repo".into(), root, "--release".into()], false, MAX_LEDGER_BYTES, &mut out, &mut err), 1);
    }

    #[test]
    fn every_gated_path_exists_in_the_repository() {
        for item in GATED {
            assert!(repo_root().join(item.path).is_file(), "{}", item.path);
        }
    }

    #[test]
    fn review_gates_doc_lists_exactly_the_gated_paths() {
        let doc = std::fs::read_to_string(repo_root().join("docs/REVIEW_GATES.md")).unwrap();
        let mut listed: Vec<(String, String)> = doc
            .lines()
            .filter_map(|l| {
                let rest = l.strip_prefix("| `G-")?;
                let (gate, rest) = rest.split_once("` | `")?;
                let (path, _) = rest.split_once("` |")?;
                gate.bytes().all(|b| b.is_ascii_uppercase()).then(|| (format!("G-{gate}"), path.to_string()))
            })
            .collect();
        listed.sort();
        let mut gated: Vec<(String, String)> = GATED.iter().map(|g| (g.gate.into(), g.path.into())).collect();
        gated.sort();
        assert_eq!(listed, gated);
    }
}
