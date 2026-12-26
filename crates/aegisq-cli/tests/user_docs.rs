//! The user documentation and the 1.0 review packet (workstream 09-04).
//!
//! * `docs/CLI.md` is generated from the `--help` text that
//!   `tests/golden_help/` pins (which `golden_help` keeps equal to what clap
//!   prints for the command definitions), so the reference cannot drift from
//!   the binary. After an intended CLI change, regenerate the golden help
//!   first, then this file:
//!
//!   `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test golden_help`
//!   `AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test user_docs`
//!
//! * The README links every user document and the review packet, and the
//!   relative links in those documents resolve.
//! * `docs/review/1.0-packet.md` lists every G-CRYPTO and G-SEC item with its
//!   review state, every `hybrid-pq` and `quantum-resistant` entry of the
//!   classification snapshot, every timeline-pack entry still unverified, and
//!   the fuzz hours of every target (a block regenerated from
//!   `fuzz/STATUS.md` in update mode).
//!
//! These read files only (no network, no binary), so they give the same
//! answer in every feature set.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const UPDATE_VAR: &str = "AEGISQ_UPDATE_GOLDEN";

/// The help files of the build that also has `experimental-signing`.
const EXPERIMENTAL: &str = "ast+probe+bench+experimental-signing";

/// The help files of the build with every experimental feature.
const ALL_EXPERIMENTAL: &str = "ast+probe+bench+experimental-signing+experimental-ai+experimental-data-policy";

const LATER_HEADING: &str = "Experimental flags (experimental-ai, experimental-data-policy, UNREVIEWED)";

const PACKET: &str = "docs/review/1.0-packet.md";

/// The user documents of 09-04, which the README must link.
const USER_DOCS: &[&str] = &["docs/INSTALL.md", "docs/VERIFYING_RELEASES.md", "docs/CLI.md", "docs/MIGRATING.md", PACKET];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn read(rel: &str) -> String {
    let path = repo().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn updating() -> bool {
    std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1")
}

/// Puts a new file in the place of the old one in one step. Other tests read
/// these documents at the same time and must not see half a file.
fn replace(path: &Path, text: &str) {
    let new = path.with_extension("md.new");
    std::fs::write(&new, text).unwrap();
    std::fs::rename(&new, path).unwrap();
}

// ---------------------------------------------------------------------------
// docs/CLI.md

fn help_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden_help/help")
}

/// `aegisq-bench-kat` for `["bench", "kat"]`, as golden_help names its files.
fn help_name(path: &[String]) -> String {
    std::iter::once("aegisq").chain(path.iter().map(String::as_str)).collect::<Vec<_>>().join("-")
}

/// The pinned help of `path`: the variant's own file when there is one,
/// else the default build's.
fn pinned_help(path: &[String], variant: Option<&str>) -> String {
    let name = help_name(path);
    if let Some(v) = variant {
        let own = help_dir().join(format!("{name}@{v}.txt"));
        if own.is_file() {
            return std::fs::read_to_string(own).unwrap();
        }
    }
    let plain = help_dir().join(format!("{name}.txt"));
    std::fs::read_to_string(&plain)
        .unwrap_or_else(|e| panic!("{}: {e} (regenerate the golden help with {UPDATE_VAR}=1 first)", plain.display()))
}

/// The subcommands listed under "Commands:" in a help text (without `help`),
/// read the way golden_help reads them.
fn subcommands(help: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in help.lines() {
        if line.trim_end() == "Commands:" {
            inside = true;
            continue;
        }
        if inside {
            if !line.starts_with("  ") {
                break;
            }
            if !line.starts_with("   ") {
                let name = line.split_whitespace().next().unwrap();
                if name != "help" {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

/// Every command path under `path`, depth first in the order the help
/// lists them, with its help text.
fn walk(path: Vec<String>, variant: Option<&str>, out: &mut Vec<(Vec<String>, String)>) {
    let help = pinned_help(&path, variant);
    let subs = subcommands(&help);
    out.push((path.clone(), help));
    for sub in subs {
        let mut p = path.clone();
        p.push(sub);
        walk(p, variant, out);
    }
}

fn title(path: &[String]) -> String {
    std::iter::once("aegisq").chain(path.iter().map(String::as_str)).collect::<Vec<_>>().join(" ")
}

/// The anchor GitHub gives a heading of `text` (lower case, punctuation
/// other than `-` and `_` dropped, spaces to `-`).
fn anchor(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c.to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn section(out: &mut String, level: &str, heading: &str, help: &str) {
    assert!(!help.lines().any(|l| l.trim_start().starts_with("```")), "help text of {heading} contains a code fence");
    out.push_str(&format!("{level} {heading}\n\n```text\n{help}"));
    if !help.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("```\n\n");
}

/// docs/CLI.md as generated from the pinned help.
fn cli_md() -> String {
    let mut default = Vec::new();
    walk(vec![], None, &mut default);
    let known: BTreeSet<Vec<String>> = default.iter().map(|(p, _)| p.clone()).collect();

    // With experimental-signing: the commands it adds, and the default
    // commands whose help it changes (not the top level, whose only change
    // is the two commands listed).
    let mut with_signing = Vec::new();
    walk(vec![], Some(EXPERIMENTAL), &mut with_signing);
    let experimental: Vec<(Vec<String>, String, bool)> = with_signing
        .into_iter()
        .filter(|(p, _)| !p.is_empty())
        .filter_map(|(p, help)| {
            if !known.contains(&p) {
                Some((p, help, true))
            } else if default.iter().any(|(q, h)| q == &p && h != &help) {
                Some((p, help, false))
            } else {
                None
            }
        })
        .collect();

    // With every experimental feature: what it adds or changes on top of
    // the experimental-signing build.
    let mut with_all = Vec::new();
    walk(vec![], Some(ALL_EXPERIMENTAL), &mut with_all);
    let signing_known: Vec<(Vec<String>, String)> = {
        let mut v = Vec::new();
        walk(vec![], Some(EXPERIMENTAL), &mut v);
        v
    };
    let later: Vec<(Vec<String>, String, bool)> = with_all
        .into_iter()
        .filter(|(p, _)| !p.is_empty())
        .filter_map(|(p, help)| match signing_known.iter().find(|(q, _)| q == &p) {
            None => Some((p, help, true)),
            Some((_, h)) if h != &help => Some((p, help, false)),
            Some(_) => None,
        })
        .collect();

    let mut o = String::new();
    o.push_str("# Command-line reference\n\n");
    o.push_str(
        "<!-- Generated by crates/aegisq-cli/tests/user_docs.rs from the help text pinned in \
         crates/aegisq-cli/tests/golden_help/help/. Do not edit by hand. -->\n\n",
    );
    o.push_str(
        "This is the `--help` text of every `aegisq` command, exactly as the default build prints it: the features `ast`, \
         `probe` and `bench`, as in `cargo build --release` and the two Linux GNU release archives. It is generated from the \
         help text that the golden tests in `crates/aegisq-cli/tests/golden_help/` pin, which is what clap prints for the \
         command definitions, and `crates/aegisq-cli/tests/user_docs.rs` fails when this file differs from what it \
         generates. After a change to the command line, regenerate both:\n\n",
    );
    o.push_str(
        "```bash\nAEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test golden_help\n\
         AEGISQ_UPDATE_GOLDEN=1 cargo test -p aegisq-cli --test user_docs\n```\n\n",
    );
    o.push_str(
        "The pure-Rust build (`--no-default-features`: the musl, macOS and Windows release archives) has no `probe` or \
         `bench` commands; `scan --no-syntax` is accepted there and changes nothing. The commands, flags, defaults, \
         possible values and exit codes below are covered by the 1.x stability contract ([STABILITY.md](STABILITY.md)); \
         the wording of the help text is not. The commands that only the non-default `experimental-signing` feature adds \
         are at the end: they are outside the contract and UNREVIEWED. Installing: [INSTALL.md](INSTALL.md). Shell \
         completions and man pages are generated from the same command definitions (`aegisq generate`, \
         [STABILITY.md](STABILITY.md#shell-completions-and-man-pages)).\n\n",
    );

    o.push_str("## Contents\n\n");
    for (path, _) in &default {
        let t = title(path);
        o.push_str(&format!("- [`{t}`](#{})\n", anchor(&t)));
    }
    let exp_heading = "Experimental commands (experimental-signing, UNREVIEWED)";
    o.push_str(&format!("- [{exp_heading}](#{})\n", anchor(exp_heading)));
    for (path, _, added) in &experimental {
        let h = experimental_heading(path, *added);
        o.push_str(&format!("  - [{h}](#{})\n", anchor(&h.replace('`', ""))));
    }
    o.push_str(&format!("- [{LATER_HEADING}](#{})\n", anchor(LATER_HEADING)));
    for (path, _, added) in &later {
        let h = later_heading(path, *added);
        o.push_str(&format!("  - [{h}](#{})\n", anchor(&h.replace('`', ""))));
    }
    o.push('\n');

    for (path, help) in &default {
        section(&mut o, "##", &format!("`{}`", title(path)), help);
    }

    o.push_str(&format!("## {exp_heading}\n\n"));
    o.push_str(
        "Built only with `--features experimental-signing`, which no release archive enables. These commands verify \
         signatures made outside AegisQ and write statements for signing outside AegisQ; AegisQ never signs or holds a \
         key. They are outside the stability contract and their output is labelled UNREVIEWED until a human review of \
         the signing design is recorded ([design/signing.md](design/signing.md), \
         [REVIEW_STATUS.md](REVIEW_STATUS.md)).\n\n",
    );
    for (path, help, added) in &experimental {
        section(&mut o, "###", &experimental_heading(path, *added), help);
    }

    o.push_str(&format!("## {LATER_HEADING}\n\n"));
    o.push_str(
        "Built only with `--features experimental-ai` or `--features experimental-data-policy`, which no release archive \
         enables. The help below is that of a build with every experimental feature. These flags and commands are outside \
         the stability contract and their output is labelled UNREVIEWED until a human review is recorded \
         ([REVIEW_STATUS.md](REVIEW_STATUS.md)). Without them, every output is unchanged.\n\n",
    );
    for (path, help, added) in &later {
        section(&mut o, "###", &later_heading(path, *added), help);
    }
    while o.ends_with("\n\n") {
        o.pop();
    }
    o
}

fn later_heading(path: &[String], added: bool) -> String {
    if added {
        format!("`{}`", title(path))
    } else {
        format!("`{}` with experimental-ai and experimental-data-policy", title(path))
    }
}

fn experimental_heading(path: &[String], added: bool) -> String {
    if added {
        format!("`{}`", title(path))
    } else {
        format!("`{}` with experimental-signing", title(path))
    }
}

#[test]
fn subcommand_reader_matches_golden_help() {
    let help = "Usage: x <COMMAND>\n\nCommands:\n  scan   Scan a thing\n         that wraps\n  diff   Compare\n  help   Print this message\n\nOptions:\n  -h, --help  Print help\n";
    assert_eq!(subcommands(help), ["scan", "diff"]);
    assert!(subcommands("Usage: x\n\nOptions:\n  -h, --help  Print help\n").is_empty());
}

#[test]
fn anchors_follow_github() {
    assert_eq!(anchor("aegisq bench kat"), "aegisq-bench-kat");
    assert_eq!(anchor("aegisq diff with experimental-signing"), "aegisq-diff-with-experimental-signing");
    assert_eq!(anchor("Experimental commands (experimental-signing, UNREVIEWED)"), "experimental-commands-experimental-signing-unreviewed");
}

#[test]
fn cli_md_documents_every_command_and_flag() {
    let md = cli_md();
    // Every command the default build has, and the experimental ones.
    for cmd in [
        "aegisq scan",
        "aegisq probe",
        "aegisq bench kat",
        "aegisq bench sizes",
        "aegisq diff",
        "aegisq policy check",
        "aegisq classify",
        "aegisq mosca",
        "aegisq attest",
        "aegisq verify",
    ] {
        assert!(md.contains(&format!("`{cmd}`")), "CLI.md lacks {cmd}");
    }
    // Every long flag of every pinned help file appears in the reference.
    for entry in std::fs::read_dir(help_dir()).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for word in text.split(|c: char| c.is_whitespace() || c == ',' || c == '[' || c == ']' || c == '=') {
            if word.starts_with("--") && word.len() > 2 && !md.contains(word) {
                panic!("{} documents {word}, CLI.md does not", path.display());
            }
        }
    }
    // The exit status the top-level help documents.
    assert!(md.contains("Exit status:\n  0  success"), "CLI.md lacks the exit status");
}

#[test]
fn cli_md_matches_the_pinned_help() {
    let want = cli_md();
    let path = repo().join("docs/CLI.md");
    if updating() {
        replace(&path, &want);
        return;
    }
    let got = std::fs::read_to_string(&path).unwrap_or_default();
    if got != want {
        let first = got.lines().zip(want.lines()).position(|(g, w)| g != w).unwrap_or(got.lines().count().min(want.lines().count()));
        panic!(
            "docs/CLI.md differs from the pinned --help text, first at line {}.\n  in docs/CLI.md: {:?}\n  generated:      {:?}\n\
             Regenerate it with {UPDATE_VAR}=1 cargo test -p aegisq-cli --test user_docs (after the golden help) and commit it.",
            first + 1,
            got.lines().nth(first).unwrap_or("<end of file>"),
            want.lines().nth(first).unwrap_or("<end of file>"),
        );
    }
}

// ---------------------------------------------------------------------------
// Links

/// Relative link targets (`](path)` and `](path#anchor)`) in Markdown,
/// skipping URLs, in-page anchors and code spans.
fn relative_links(md: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in md.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        // Drop code spans so `a](b)` inside backticks is not a link.
        let mut plain = String::new();
        let mut in_code = false;
        for c in line.chars() {
            if c == '`' {
                in_code = !in_code;
            } else if !in_code {
                plain.push(c);
            }
        }
        let mut rest = plain.as_str();
        while let Some(i) = rest.find("](") {
            let after = &rest[i + 2..];
            let Some(end) = after.find(')') else { break };
            let target = &after[..end];
            if !target.is_empty() && !target.starts_with('#') && !target.contains("://") && !target.starts_with("mailto:") {
                out.push(target.split('#').next().unwrap().to_string());
            }
            rest = &after[end..];
        }
    }
    out
}

#[test]
fn link_reader_finds_relative_links_only() {
    let md = "See [a](docs/A.md), [b](B.md#x), [web](https://example.com), [here](#top).\n`[c](code.md)`\n```\n[d](fenced.md)\n```\n";
    assert_eq!(relative_links(md), ["docs/A.md", "B.md"]);
}

#[test]
fn readme_links_every_user_document() {
    let readme = read("README.md");
    let links: BTreeSet<String> = relative_links(&readme).into_iter().collect();
    for doc in USER_DOCS {
        assert!(repo().join(doc).is_file(), "{doc} does not exist");
        assert!(links.contains(*doc), "README.md does not link {doc}");
    }
}

#[test]
fn links_in_the_user_documents_resolve() {
    for doc in USER_DOCS.iter().chain(["README.md"].iter()) {
        let base = repo().join(doc).parent().unwrap().to_path_buf();
        for link in relative_links(&read(doc)) {
            assert!(base.join(&link).exists(), "{doc} links {link}, which does not exist");
        }
    }
}

// ---------------------------------------------------------------------------
// The review packet

/// The packet's lines that mention `needle`.
fn packet_lines<'a>(packet: &'a str, needle: &str) -> Vec<&'a str> {
    packet.lines().filter(|l| l.contains(needle)).collect()
}

/// The review state a packet row must state: none recorded, or a ledger
/// entry.
fn has_state(line: &str) -> bool {
    line.contains("no human review recorded") || line.contains("reviewed (ledger:")
}

/// `(gate, path)` of every row of the gated-path table in REVIEW_GATES.md.
fn gated_paths() -> Vec<(String, String)> {
    let doc = read("docs/REVIEW_GATES.md");
    let mut out = Vec::new();
    for line in doc.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() >= 4 && (cells[1] == "`G-SEC`" || cells[1] == "`G-CRYPTO`") {
            out.push((cells[1].trim_matches('`').to_string(), cells[2].trim_matches('`').to_string()));
        }
    }
    out
}

#[test]
fn packet_lists_every_gated_path_with_its_state() {
    let packet = read(PACKET);
    let paths = gated_paths();
    assert!(paths.len() >= 30, "expected the gated-path table of REVIEW_GATES.md, found {} rows", paths.len());
    for (gate, path) in paths {
        let lines = packet_lines(&packet, &format!("`{path}`"));
        assert!(
            lines.iter().any(|l| l.contains(&gate) && has_state(l)),
            "{PACKET} has no row for {gate} `{path}` that states its review state"
        );
    }
}

#[test]
fn packet_lists_every_gated_component_with_its_state() {
    let status = read("docs/REVIEW_STATUS.md");
    let packet = read(PACKET);
    let mut seen = 0;
    for line in status.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // | Component | Where | What | Gate | On by default | State |
        if cells.len() == 8 && (cells[4].contains("G-SEC") || cells[4].contains("G-CRYPTO")) {
            seen += 1;
            let lines = packet_lines(&packet, cells[1]);
            assert!(
                lines.iter().any(|l| has_state(l)),
                "{PACKET} has no row for the component {:?} that states its review state",
                cells[1]
            );
        }
    }
    assert!(seen >= 8, "expected the component table of REVIEW_STATUS.md, found {seen} gated rows");
}

/// Names of `hybrid-pq` and `quantum-resistant` entries of the snapshot:
/// algorithms by name, KMS key specs by provider and name.
fn pq_classifications() -> (Vec<String>, Vec<(String, String)>) {
    let snap = read("crates/aegisq-core/tests/snapshots/classification.txt");
    let mut section = "";
    let mut algorithms = Vec::new();
    let mut kms = Vec::new();
    for line in snap.lines() {
        if let Some(s) = line.strip_prefix("## ") {
            section = if s.starts_with("Algorithms") {
                "algorithms"
            } else if s.starts_with("kms_names") {
                "kms"
            } else {
                "other"
            };
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let pq = line.contains("hybrid-pq") || line.contains("quantum-resistant");
        match section {
            "algorithms" if pq => algorithms.push(line.split(" | ").next().unwrap().to_string()),
            "kms" if pq => {
                // aws "HMAC_256" -> HMAC-SHA-256 (quantum-resistant)
                let provider = line.split_whitespace().next().unwrap().to_string();
                let name = line.split('"').nth(1).unwrap().to_string();
                kms.push((provider, name));
            }
            _ => {}
        }
    }
    (algorithms, kms)
}

#[test]
fn packet_lists_every_hybrid_and_quantum_resistant_entry() {
    let packet = read(PACKET);
    let (algorithms, kms) = pq_classifications();
    assert!(algorithms.len() >= 70, "expected the snapshot's algorithms, found {}", algorithms.len());
    assert!(kms.len() >= 25, "expected the snapshot's KMS names, found {}", kms.len());
    for name in algorithms {
        assert!(packet.contains(&format!("`{name}`")), "{PACKET} does not list the classification `{name}`");
    }
    for (provider, name) in kms {
        let found = packet_lines(&packet, &format!("`{name}`")).iter().any(|l| l.to_lowercase().contains(&provider));
        assert!(found, "{PACKET} does not list the {provider} KMS key spec `{name}`");
    }
}

/// `(pack file, rule id)` of every example timeline entry whose
/// `verified_by` is empty.
fn unverified_timeline_entries() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let dir = repo().join("examples/policies");
    let mut files: Vec<PathBuf> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "toml")).collect();
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let mut id: Option<String> = None;
        for line in text.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("id = ") {
                id = Some(v.trim_matches('"').to_string());
            }
            if let Some(v) = line.strip_prefix("verified_by = ") {
                if v.trim_matches('"').trim().is_empty() {
                    out.push((file.file_name().unwrap().to_string_lossy().into_owned(), id.clone().expect("verified_by before id")));
                }
            }
        }
    }
    out
}

#[test]
fn packet_lists_every_unverified_timeline_entry() {
    let packet = read(PACKET);
    let entries = unverified_timeline_entries();
    for (file, id) in entries {
        let lines = packet_lines(&packet, &format!("`{id}`"));
        assert!(lines.iter().any(|l| l.contains("not verified")), "{PACKET} does not list {file} entry `{id}` as not verified");
    }
}

/// The packet's fuzz-hours block, generated from fuzz/STATUS.md.
fn fuzz_block() -> String {
    let status = read("fuzz/STATUS.md");
    let mut o = String::new();
    for line in status.lines() {
        if line.starts_with("- Ledgers:")
            || line.starts_with("- Total:")
            || line.starts_with("- Qualified:")
            || line.starts_with("- Runs that crashed")
        {
            o.push_str(line);
            o.push('\n');
        }
    }
    o.push_str("\n| Target | Recorded hours | Qualifying CPU-hours | Of the 24-hour goal | Crashed runs |\n|---|---:|---:|---:|---:|\n");
    let mut rows = 0;
    for line in status.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() == 9 && cells[1].starts_with('`') {
            o.push_str(&format!("| {} | {} | {} | {} | {} |\n", cells[1], cells[2], cells[3], cells[4], cells[6]));
            rows += 1;
        }
    }
    assert!(rows >= 30, "expected the target table of fuzz/STATUS.md, found {rows} rows");
    o
}

const FUZZ_BEGIN: &str = "<!-- BEGIN GENERATED from fuzz/STATUS.md by crates/aegisq-cli/tests/user_docs.rs -->";
const FUZZ_END: &str = "<!-- END GENERATED -->";

#[test]
fn packet_fuzz_hours_match_the_status() {
    let packet = read(PACKET);
    let start = packet.find(FUZZ_BEGIN).unwrap_or_else(|| panic!("{PACKET} lacks the line {FUZZ_BEGIN}"));
    let body_start = start + FUZZ_BEGIN.len() + 1;
    let end = body_start + packet[body_start..].find(FUZZ_END).unwrap_or_else(|| panic!("{PACKET} lacks {FUZZ_END}"));
    let want = format!("\n{}\n", fuzz_block());
    if updating() {
        let new = format!("{}{}{}", &packet[..body_start], want, &packet[end..]);
        replace(&repo().join(PACKET), &new);
        return;
    }
    assert!(
        packet[body_start..end] == want,
        "the fuzz hours in {PACKET} differ from fuzz/STATUS.md; regenerate them with {UPDATE_VAR}=1 cargo test -p aegisq-cli --test user_docs"
    );
}

#[test]
fn packet_has_every_required_part() {
    let packet = read(PACKET);
    let headings: Vec<&str> = packet.lines().filter(|l| l.starts_with("## ")).collect();
    for want in [
        "Review items and their state",
        "Threat model changes since v0.4.0",
        "Classification snapshot",
        "Probe allow-list semantics",
        "Signing design",
        "Timeline packs",
        "Fuzzing",
        "Interop and known-answer-test matrices",
        "Known limitations",
        "Sign-off",
    ] {
        assert!(headings.iter().any(|h| h.contains(want)), "{PACKET} has no section on {want:?}; its sections: {headings:#?}");
    }
    // Every threat-model row added since v0.4.0 is named.
    for row in ["T26", "T27", "T28", "T30", "T31", "T32", "T33", "T34", "T35"] {
        assert!(packet.contains(&format!("| {row} |")), "{PACKET} does not list threat-model row {row}");
    }
    assert!(packet.contains("docs/review/1.0-signoff.md"), "{PACKET} does not name the sign-off file");
}
