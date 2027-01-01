//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.
//!
//! The `ast_*` targets run the tree-sitter path (`ast`) for one family of
//! grammars each (when the crate is built with the `ast` feature): `fuzz_ast_ts`
//! for TypeScript, TSX and JavaScript, `fuzz_ast_csharp` for C#,
//! `fuzz_ast_rust` for Rust, `fuzz_ast_python`, `fuzz_ast_java` and
//! `fuzz_ast_go` for those three, and `fuzz_ast_wrappers` for every parsed
//! grammar with wrapper inputs. `fuzz_ast_answer` reads what the parser
//! process may send back (`ast::process`), and runs no grammar. `fuzz_scan_file`
//! takes one file through the whole scan, `fuzz_redact` text through the rules
//! that mask it. The others run line rules only.

use crate::{ast, binary, deps, material, protocols, suppress, ScanStats};
use aegisq_core::{AssetKind, Finding, KeyMaterialKind, Location, Usage};
use time::macros::datetime;
use time::OffsetDateTime;

/// A fixed "now", so certificate findings do not depend on the clock.
const NOW: OffsetDateTime = datetime!(2026-01-01 0:00 UTC);

/// [`crate::scan_bytes_in`], where a panic is not caught.
fn scan_in(name: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut binary::Session) -> Vec<Finding> {
    crate::with_panics(|| crate::scan_bytes_in(name, bytes, stats, session))
}

/// Lines held to the suppression invariants; longer inputs are still parsed.
const MAX_SYNTHETIC_LINES: usize = 256;

/// A part of `e` that [`aegisq_core::untrusted::redact`] would have masked, so
/// that `e` cannot have passed it. Two checks, both true of every result of
/// `redact` and so never wrong about one:
///
/// - 16 or more hexadecimal characters in a row, with a letter and a digit,
///   are always masked. This does not use the code that it checks.
/// - A run that `mask_secrets` masks alone is masked in any context. This
///   holds only for a whole run, so the runs at a cut edge, next to a mask or
///   next to a backslash are left out, and those with `-` or `_`, which may
///   separate the values of a list. The two digits of `%2f`, `%2b` and `%3d`
///   are not part of the run after them.
fn unredacted(e: &str) -> Option<&str> {
    let hex = |run: &&str| run.len() >= 16 && run.bytes().any(|b| b.is_ascii_digit()) && run.bytes().any(|b| b.is_ascii_alphabetic());
    if let Some(run) = e.split(|c: char| !c.is_ascii_hexdigit()).find(hex) {
        return Some(run);
    }
    let b = e.as_bytes();
    let in_run = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_');
    let mut end = 0;
    while end < b.len() {
        let start = end;
        end += b[start..].iter().take_while(|&&c| in_run(c)).count();
        if end == start {
            end += 1;
            continue;
        }
        let sign = start > 0 && b[start - 1] == b'%' && ["2b", "2B", "2f", "2F", "3d", "3D"].iter().any(|x| e[start..].starts_with(x));
        let start = start + if sign { 2 } else { 0 };
        let whole = start > 0
            && !matches!(b[start - 1], b']' | b'\\')
            && !matches!(b.get(end), Some(b'[' | b'\\' | b'='))
            && !(end + 3 == b.len() && e.ends_with("..."));
        let run = &e[start..end];
        if whole && !run.contains(['-', '_']) && aegisq_core::untrusted::mask_secrets(run) != run {
            return Some(run);
        }
    }
    None
}

/// What every finding from untrusted text must satisfy: evidence is redacted
/// (no control characters, at most 160 characters, no long hexadecimal run)
/// and only private-key findings come from the private-key detector.
fn check_findings(findings: &[Finding]) {
    for f in findings {
        let e = &f.evidence;
        assert!(!e.chars().any(char::is_control), "control character in evidence: {e:?}");
        assert!(e.chars().count() <= 160, "evidence longer than 160 characters: {e:?}");
        assert_eq!(unredacted(e), None, "evidence is not redacted: {e:?}");
        let private = matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. });
        assert_eq!(
            private,
            matches!(f.detector.as_str(), "pem.private-key" | "der.private-key"),
            "private-key finding from detector {}",
            f.detector
        );
    }
}

/// Lines inside PEM private-key blocks that look like key material: 24 or
/// more base64 characters with both letters and digits.
fn private_key_body_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            inside = true;
            continue;
        }
        if line.contains("-----END ") {
            inside = false;
            continue;
        }
        let l = line.trim();
        let base64 = l.len() >= 24 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
        if inside && base64 && l.bytes().any(|b| b.is_ascii_digit()) && l.bytes().any(|b| b.is_ascii_alphabetic()) {
            out.push(l);
        }
    }
    out
}

/// The line of `body` (see [`private_key_body_lines`]) that `shown` holds. It
/// was copied from the key, because it occurs nowhere else in the input.
fn copied<'a>(text: &str, body: &[&'a str], shown: &str) -> Option<&'a str> {
    body.iter().copied().find(|line| shown.contains(line) && text.matches(line).count() == 1)
}

/// `material::scan_pem_text`: PEM certificates, public keys and private-key
/// headers. Nothing from a private key's body may reach its finding.
pub fn fuzz_pem(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let findings = material::scan_pem_text("fuzz.pem", &text, NOW);
    check_findings(&findings);
    check_no_body_leak(&text, &findings);
}

/// No private-key finding carries a line of its key's body.
fn check_no_body_leak(text: &str, findings: &[Finding]) {
    let body = private_key_body_lines(text);
    for f in findings.iter().filter(|f| f.detector == "pem.private-key") {
        let rendered = format!("{} {} {:?} {:?}", f.name(), f.evidence, f.notes, f.algorithm);
        assert_eq!(copied(text, &body, &rendered), None, "a private-key body line reached a finding: {rendered}");
    }
}

/// What every warning about the file `file` and its archive members must
/// satisfy: no control characters; a label (`file`, or `file!member` with
/// each name cut at [`binary::archive::MAX_NAME_BYTES`]) and a message of at
/// most 256 bytes; and, in a message about the file itself, no line of a
/// private key's body in `text` (a tar reader's error used to quote it). A
/// member's name is the archive's own claim, and may be any text.
fn check_warnings(warnings: &[String], file: &str, text: &str) {
    const LABEL: usize = binary::archive::MAX_NAME_BYTES + 8;
    let body = private_key_body_lines(text);
    for w in warnings {
        assert!(!w.chars().any(char::is_control), "control character in a warning: {w:?}");
        let rest = w.strip_prefix(file).unwrap_or_else(|| panic!("a warning about another file: {w:?}"));
        let max = if rest.starts_with(": ") { 256 } else { 256 + 4 * LABEL };
        assert!(rest.len() <= max, "a warning of {} bytes: {w:?}", w.len());
        if rest.starts_with(": ") {
            assert_eq!(copied(text, &body, rest), None, "a private-key body line reached a warning: {w:?}");
        }
    }
}

/// `material::scan_der`: DER certificates and keys.
pub fn fuzz_der(data: &[u8]) {
    let findings = material::scan_der("fuzz.der", data, NOW);
    check_findings(&findings);
}

/// `material::scan_ssh_public_keys`: `authorized_keys`, `known_hosts`, `*.pub`.
pub fn fuzz_ssh_public_keys(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    check_findings(&material::scan_ssh_public_keys("authorized_keys", &text));
}

/// `protocols::read` on nginx, Apache httpd and `openssl.cnf` files.
pub fn fuzz_config_tls(data: &[u8]) {
    check_config(protocols::Dialect::Tls, "nginx.conf", data);
}

/// `protocols::read` on `sshd_config` and `ssh_config`.
pub fn fuzz_config_ssh(data: &[u8]) {
    check_config(protocols::Dialect::Ssh, "sshd_config", data);
}

/// What a scan does with a configuration file. Besides `check_findings`: every
/// finding, and the first setting that is not read, is on a line of the file.
fn check_config(dialect: protocols::Dialect, path: &str, data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let scan = protocols::read(dialect, path, &text);
    check_findings(&scan.findings);
    let lines = text.split('\n').count();
    for f in &scan.findings {
        assert!(f.location.line.is_some_and(|n| (1..=lines).contains(&n)), "line {:?} of {lines}", f.location.line);
    }
    if let Some((n, first)) = scan.unread {
        assert!(n > 0 && (1..=lines).contains(&first), "{n} settings not read, the first on line {first} of {lines}");
    }
}

/// `binary::elf_pe`: an ELF (input starting `\x7fELF`) or PE file's library
/// list, imports and read-only sections. Besides `check_findings`: findings
/// are linked-library, imported-symbol or PEM findings without a line, notes
/// and warnings are bounded and free of control characters, and no line of a
/// private key's body reaches any finding.
pub fn fuzz_elf_pe(data: &[u8]) {
    use crate::binary::{elf_pe, ArtefactKind, Limits, Session};
    let kind = if data.starts_with(b"\x7fELF") { ArtefactKind::Elf } else { ArtefactKind::Pe };
    let mut session = Session::new(NOW, false, Limits::default());
    let findings = elf_pe::scan(kind, "fuzz.bin", data, &mut ScanStats::default(), &mut session).map(|s| s.findings).unwrap_or_default();
    check_findings(&findings);
    check_binary_findings(&String::from_utf8_lossy(data), &findings);
    check_warnings(&session.warnings, "fuzz.bin", &String::from_utf8_lossy(data));
}

/// What every finding from an executable satisfies (see `fuzz_elf_pe`).
fn check_binary_findings(text: &str, findings: &[Finding]) {
    use crate::binary::elf_pe;
    let body = private_key_body_lines(text);
    let detectors = [
        elf_pe::DETECTOR_LIBRARY,
        elf_pe::DETECTOR_SYMBOL,
        "pem.private-key",
        "pem.public-key",
        "der.private-key",
        "der.public-key",
        "x509.certificate",
    ];
    for f in findings {
        assert!(detectors.contains(&f.detector.as_str()), "unexpected detector {}", f.detector);
        assert!(f.location.line.is_none(), "a binary finding with a line");
        for n in &f.notes {
            assert!(!n.chars().any(char::is_control) && n.len() <= 8192, "unbounded or control characters in a note: {n:?}");
        }
        let rendered = format!("{} {} {:?} {:?}", f.name(), f.evidence, f.notes, f.algorithm);
        assert_eq!(copied(text, &body, &rendered), None, "a private-key body line reached a finding: {rendered}");
    }
}

/// The manifest names `deps::scan_manifest` dispatches on.
const MANIFESTS: &[&str] =
    &["Cargo.toml", "package.json", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt"];

/// `deps::scan_manifest`. The first byte picks the manifest kind; the rest
/// is the file.
pub fn fuzz_manifest(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else { return };
    let name = MANIFESTS[pick as usize % MANIFESTS.len()];
    let text = String::from_utf8_lossy(rest);
    let findings = deps::scan_manifest(name, name, &text).expect("a known manifest name");
    check_findings(&findings);
    for f in &findings {
        assert!(matches!(f.asset, AssetKind::Library(_)), "manifest finding that is not a library");
    }
    // The AI package table reads the same manifests (scan --ai): every
    // asset has its kind's fixed evidence, a plain name and a version that
    // looks like one, and never shares a line and name with a crypto finding.
    let assets = crate::ai::manifests::scan_manifest(name, name, &text).expect("a known manifest name");
    for a in &assets {
        assert_eq!(a.evidence, a.kind.manifest_evidence(), "AI evidence that is not the fixed string");
        assert!(crate::ai::manifests::plausible_package_name(&a.name), "AI asset name {:?}", a.name);
        if let Some(v) = &a.version {
            assert!(crate::ai::manifests::plausible_version(v), "AI asset version {v:?}");
        }
        assert!(!a.name.chars().any(char::is_control));
    }
}

/// File names whose detectors run before suppression, for `fuzz_suppress`.
const SUPPRESS_FILES: &[&str] = &["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.pem", "sshd_config", "nginx.conf", "Cargo.toml"];

/// `suppress::apply`. The first byte picks a file kind; the rest is the file.
/// It is scanned with line rules, and every line also gets an algorithm
/// finding and a private-key finding, so each `aegisq:ignore` meets both.
/// Private-key findings are never suppressed, and the count returned is the
/// number of findings marked. `suppress::apply_ai` runs on the same text
/// with an AI asset and an AI credential on every line: credentials are
/// never suppressed and no AI reason keeps a key-shaped value.
pub fn fuzz_suppress(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else { return };
    let name = SUPPRESS_FILES[pick as usize % SUPPRESS_FILES.len()];
    let text = String::from_utf8_lossy(rest);
    let mut stats = ScanStats::default();
    let mut findings = crate::scan_bytes(name, rest, NOW, &mut stats);
    let lines = text.lines().count().min(MAX_SYNTHETIC_LINES);
    for line in 0..=lines + 1 {
        let at = Location { path: name.into(), line: Some(line) };
        findings.push(Finding::new(AssetKind::Algorithm, Some(aegisq_core::algorithm::md5()), Usage::Integrity, at.clone(), "fuzz"));
        findings.push(Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#8".into() },
            None,
            Usage::Unknown,
            at,
            "pem.private-key",
        ));
    }
    let marked = suppress::apply(&text, &mut findings);
    assert_eq!(marked, findings.iter().filter(|f| f.suppressed.is_some()).count());
    for f in &findings {
        if matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. }) {
            assert!(f.suppressed.is_none(), "a private-key finding was suppressed at line {:?}", f.location.line);
        }
        if let Some(reason) = &f.suppressed {
            assert!(!reason.chars().any(char::is_control), "control character in a suppression reason: {reason:?}");
            // W1-19b: the reason ends at its comment's terminator.
            assert!(!reason.contains("*/") && !reason.contains("-->"), "a suppression reason runs past its comment: {reason:?}");
        }
    }
    // `suppress::apply_ai` (PR-ast-2): every line gets an AI asset and an AI
    // credential. Credentials are never suppressed, and no reason on an AI
    // asset matches a credential pattern or keeps a run of 16 or more
    // key-alphabet characters that mixes letters and digits.
    let mut assets = Vec::new();
    for line in 0..=lines + 1 {
        let at = Location { path: name.into(), line: Some(line) };
        assets.push(aegisq_core::AiAsset::new(aegisq_core::AiKind::AiEndpoint, "h", at.clone(), "fuzz", aegisq_core::Confidence::High));
        assets.push(aegisq_core::AiAsset::new(aegisq_core::AiKind::AiCredential, "c", at, "fuzz", aegisq_core::Confidence::High));
    }
    let marked = suppress::apply_ai(&text, &mut assets);
    assert_eq!(marked, assets.iter().filter(|a| a.suppressed.is_some()).count());
    for a in &assets {
        let Some(reason) = &a.suppressed else { continue };
        assert_ne!(a.kind, aegisq_core::AiKind::AiCredential, "an AI credential was suppressed");
        assert!(!reason.chars().any(char::is_control), "control character in a suppression reason: {reason:?}");
        assert!(crate::ai::credentials::value_pattern(reason).is_none(), "a credential pattern in an AI reason: {reason:?}");
        let mut run = String::new();
        for c in reason.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_alphanumeric() || "+/=_-".contains(c) {
                run.push(c);
                continue;
            }
            let mixed = run.chars().any(|c| c.is_ascii_digit()) && run.chars().any(|c| c.is_ascii_alphabetic());
            assert!(!(run.len() >= 16 && mixed), "a key-shaped run in an AI reason: {reason:?}");
            run.clear();
        }
    }
}

/// File names `fuzz_ast_ts` dispatches on: one per grammar of `ast/typescript.rs`.
const TS_FILES: &[&str] = &["fuzz.ts", "fuzz.tsx", "fuzz.js"];

/// Syntax analysis of TypeScript, TSX and JavaScript (`ast::analyze`: the
/// tree-sitter parse, the walks, call and option-bag rendering) and the
/// rules that run on its output. The first byte picks the grammar; the rest
/// is the file. Every rendered line is bounded, its ranges lie inside it on
/// character boundaries and it sits on a line of the file; findings are
/// redacted and located on a line of the file. Without the `ast` feature
/// only the line rules run.
pub fn fuzz_ast_ts(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else { return };
    let name = TS_FILES[pick as usize % TS_FILES.len()];
    let ext = name.rsplit('.').next().unwrap_or_default();
    let grammar = ast::Grammar::for_extension(ext).expect("a TS/JS extension");
    assert!(grammar.is_enabled(), "{name}: grammar not enabled");
    check_syntax_scan(grammar, name, rest);
}

/// What every syntax analysis of a file with `rows` lines must satisfy.
fn check_analysis(a: &ast::Analysis, rows: usize) {
    for (row, calls) in &a.calls {
        assert!(*row < rows, "rendered line at row {row} of a {rows}-line file");
        for c in calls {
            let len = c.text.len();
            assert!(len <= ast::MAX_CALL_TEXT, "rendered line of {len} bytes");
            assert!(c.callee_end <= len, "callee end {} past {len}", c.callee_end);
            for r in c.keys.iter().chain(&c.strings) {
                assert!(r.start <= r.end && r.end <= len, "range {r:?} outside {len} bytes");
                assert!(c.text.is_char_boundary(r.start) && c.text.is_char_boundary(r.end), "range {r:?} splits a character");
                if c.keys.contains(r) {
                    assert!(c.accepts(r.start) || c.strings.iter().any(|s| s.contains(&r.start)), "key {r:?} not accepted");
                }
            }
            assert!(c.resolved.iter().all(|r| r.line >= 1 && r.line <= rows), "constant bound outside the file");
        }
    }
}

/// `ast::analyze` with the C# grammar (tree-sitter-c-sharp), and a `.cs`
/// scan with syntax analysis on, under the same checks as `fuzz_ast_ts`. Without the `ast` feature only the line rules run.
pub fn fuzz_ast_csharp(data: &[u8]) {
    check_syntax_scan(ast::Grammar::CSharp, "Fuzz.cs", data);
}

/// `ast::analyze` with the Rust grammar (tree-sitter-rust), and a `.rs`
/// scan with syntax analysis on, under the same checks as `fuzz_ast_ts`.
/// Without the `ast` feature only the line rules run.
pub fn fuzz_ast_rust(data: &[u8]) {
    check_syntax_scan(ast::Grammar::Rust, "fuzz.rs", data);
}

/// `ast::analyze` with the Python grammar (tree-sitter-python), and a `.py`
/// scan with syntax analysis on, under the same checks as `fuzz_ast_ts`.
/// Without the `ast` feature only the line rules run.
pub fn fuzz_ast_python(data: &[u8]) {
    check_syntax_scan(ast::Grammar::Python, "fuzz.py", data);
}

/// `ast::analyze` with the Java grammar (tree-sitter-java), and a `.java`
/// scan with syntax analysis on, under the same checks as `fuzz_ast_ts`.
/// Without the `ast` feature only the line rules run.
pub fn fuzz_ast_java(data: &[u8]) {
    check_syntax_scan(ast::Grammar::Java, "Fuzz.java", data);
}

/// `ast::analyze` with the Go grammar (tree-sitter-go), and a `.go` scan
/// with syntax analysis on, under the same checks as `fuzz_ast_ts`. Without
/// the `ast` feature only the line rules run.
pub fn fuzz_ast_go(data: &[u8]) {
    check_syntax_scan(ast::Grammar::Go, "fuzz.go", data);
}

/// File names `fuzz_ast_wrappers` dispatches on: one per parsed grammar.
const WRAPPER_FILES: &[&str] = &["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.tsx", "fuzz.js", "Fuzz.cs", "fuzz.rs"];

/// Syntax analysis with wrapper following (`ast/wrappers.rs`) in every
/// parsed grammar. The first byte picks the grammar; the rest is the file. Besides
/// the checks of the other `ast_*` targets, every value substituted into a
/// rendered line, and the wrapper and parameter it is named after, is text
/// of the file (see `check_resolved`). Without the `ast` feature only the
/// line rules run.
pub fn fuzz_ast_wrappers(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else { return };
    let name = WRAPPER_FILES[pick as usize % WRAPPER_FILES.len()];
    let ext = name.rsplit('.').next().unwrap_or_default();
    let grammar = ast::Grammar::for_extension(ext).expect("a parsed extension");
    assert!(grammar.is_enabled(), "{name}: grammar not enabled");
    check_syntax_scan(grammar, name, rest);
}

/// What the parser process sends back (`ast::process`): a crafted file may
/// have taken it over, so its answer is untrusted input. The first byte picks
/// the kind of file, as in `fuzz_ast_wrappers`; the next two (little endian)
/// give the length of the file, which follows; the rest is the answer. The
/// scan takes it or refuses it, and its findings are redacted and lie on a
/// line of the file. Without the `ast` feature only the line rules run.
pub fn fuzz_ast_answer(data: &[u8]) {
    let [pick, low, high, rest @ ..] = data else { return };
    let name = WRAPPER_FILES[*pick as usize % WRAPPER_FILES.len()];
    let (src, answer) = rest.split_at(usize::from(u16::from_le_bytes([*low, *high])).min(rest.len()));
    #[cfg_attr(not(feature = "ast"), allow(unused_mut))]
    let mut session = binary::Session::new(NOW, true, JAR_LIMITS);
    #[cfg(feature = "ast")]
    {
        session.parser = Some(ast::process::Parser::that_answers(answer.to_vec()));
    }
    #[cfg(not(feature = "ast"))]
    let _ = answer;
    session.ai = true;
    // Other targets cover files that are read as something else.
    if binary::archive::holds_zip(src) || binary::jar::key_store(name, src).is_some() || src.starts_with(b"\xca\xfe\xba\xbe") {
        return;
    }
    let mut stats = ScanStats::default();
    let findings = scan_in(name, src, &mut stats, &mut session);
    let rows = crate::file_text(name, src).split('\n').count();
    check_findings(&findings);
    for f in &findings {
        assert!(f.location.line.is_some_and(|l| (1..=rows).contains(&l)), "finding outside the file: {:?}", f.location.line);
    }
    for a in &session.ai_assets {
        assert!(a.location.line.is_none_or(|l| (1..=rows).contains(&l)), "asset outside the file: {:?}", a.location.line);
    }
    assert!(stats.syntax_analysed + stats.syntax_fallbacks <= 1);
}

/// The rules that keep secrets and unsafe characters of a file out of every
/// report (`aegisq_core::untrusted`), and the reader of algorithm names, on
/// the bytes alone. Every other target reaches them only through a finding,
/// which most inputs do not have. The first byte says where the excerpt
/// starts, in 1/256 of the text.
pub fn fuzz_redact(data: &[u8]) {
    use aegisq_core::untrusted;
    let Some((&at, rest)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(rest);
    let start = text.len() * usize::from(at) / 256;
    let check = |e: &str| {
        assert!(e.chars().count() <= untrusted::MAX_EXCERPT, "a long excerpt: {e:?}");
        assert!(!e.chars().any(untrusted::is_unsafe_char), "an unsafe character in {e:?}");
        assert_eq!(unredacted(e), None, "not redacted: {e:?}");
    };
    check(&untrusted::redact(&text));
    check(&untrusted::redact_from(&text, start));
    let context = untrusted::Context::new(&text);
    let mut origin = 0;
    for line in text.split_inclusive('\n').take(16) {
        check(&context.redact(line, origin, 0));
        origin += line.len();
    }
    for shown in [untrusted::safe_name(&text), untrusted::safe_message(&text), untrusted::safe_warning(&text)] {
        assert!(!shown.chars().any(untrusted::is_unsafe_char), "an unsafe character in {shown:?}");
    }
    untrusted::mask_secrets(&text);
    untrusted::markdown_text(&text);
    untrusted::markdown_code(&text);
    untrusted::is_algorithm_text(&text);
    aegisq_core::algorithm::identify_all(&text);
}

/// File names `fuzz_scan_file` picks from: every language with rules, one
/// without, and each kind of configuration, manifest and key file. No
/// Terraform: `fuzz_hcl` reads that.
const SCAN_FILES: &[&str] = &[
    "fuzz.py",
    "Fuzz.java",
    "fuzz.go",
    "fuzz.ts",
    "fuzz.js",
    "Fuzz.cs",
    "fuzz.rs",
    "fuzz.c",
    "fuzz.rb",
    "fuzz.php",
    "Fuzz.sol",
    "Fuzz.kt",
    "fuzz.ipynb",
    "fuzz.sh",
    "fuzz",
    "sshd_config",
    "nginx.conf",
    "fuzz.yaml",
    "fuzz.json",
    "mcp.json",
    ".env",
    "fuzz.txt",
    "package.json",
    "pom.xml",
    "requirements.txt",
    "authorized_keys",
    "fuzz.pem",
    "fuzz.key",
];

/// What the scan says when it caught a fault of its own in one file.
const OWN_FAULT: &str = "a fault in AegisQ";

/// One file through everything a scan does with it: the kind by its name,
/// syntax analysis, line rules, imports, calls that take the name at run
/// time, evidence and its redaction, the AI rules, manifests, configurations,
/// keys and suppressions. The first byte picks the name. The other targets
/// call one parser each, and what stands between them had none: both panics
/// of the seventh candidate, and one and an endless evidence text of the
/// eighth, were there.
///
/// The scan catches a panic in one file, so that it does not lose the
/// others. Here such a panic fails (`OWN_FAULT`), other than one inside the
/// syntax analysis: that is counted as one that took too long, which is no
/// fault. The `ast_*` targets and `tests/cut_short.rs` see it.
pub fn fuzz_scan_file(data: &[u8]) {
    let Some((&pick, src)) = data.split_first() else { return };
    let name = SCAN_FILES[pick as usize % SCAN_FILES.len()];
    // `fuzz_jar` covers files that are read as an artefact.
    if binary::archive::holds_zip(src) || binary::jar::key_store(name, src).is_some() || src.starts_with(b"\xca\xfe\xba\xbe") {
        return;
    }
    let mut session = binary::Session::new(NOW, true, JAR_LIMITS);
    session.honor_suppressions = true;
    session.ai = true;
    let mut stats = ScanStats::default();
    let findings = crate::scan_bytes_in(name, src, &mut stats, &mut session);
    for w in &session.warnings {
        assert!(!w.contains(OWN_FAULT), "a caught panic: {w}");
        assert!(!w.chars().any(char::is_control), "control character in a warning: {w:?}");
    }
    check_findings(&findings);
    let rows = crate::file_text(name, src).split('\n').count();
    for f in &findings {
        assert!(f.location.line.is_none_or(|l| (1..=rows).contains(&l)), "finding outside the file: {:?}", f.location.line);
        let private = matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. });
        assert!(!private || f.suppressed.is_none(), "a private-key finding was suppressed");
    }
    for a in &session.ai_assets {
        assert!(a.location.line.is_none_or(|l| (1..=rows).contains(&l)), "asset outside the file: {:?}", a.location.line);
        assert!(!a.evidence.chars().any(char::is_control) && a.evidence.chars().count() <= 160, "evidence {:?}", a.evidence);
    }
}

/// Every resolved value of a rendered line is text of the file, never made
/// up: a constant's literal, or the literal or constant passed to a wrapper.
/// A note named after a wrapper, `f(p)`, names a function and a parameter
/// that occur in the file too.
fn check_resolved(a: &ast::Analysis, text: &str) {
    for c in a.calls.values().flatten() {
        for r in &c.resolved {
            assert!(text.contains(&r.value), "resolved value {:?} is not in the file", r.value);
            let parts = r.name.strip_suffix(')').and_then(|n| n.split_once('('));
            for part in parts.map_or_else(|| vec![r.name.as_str()], |(f, p)| vec![f, p]) {
                assert!(!part.is_empty() && text.contains(part), "resolved name {:?} is not in the file", r.name);
            }
        }
    }
}

/// String-only matching (`Analysis::string_literal_matches`): every match
/// is text of the file on character boundaries, starts and ends in a string
/// literal, is inert for the other rules, and never lies in a comment.
fn check_string_literal_matches(a: &ast::Analysis, text: &str) {
    static ANY: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"[a-z0-9.:/-]+").expect("valid"));
    for r in a.string_literal_matches(text, &ANY) {
        assert!(r.start < r.end && r.end <= text.len(), "match {r:?} outside {} bytes", text.len());
        assert!(text.is_char_boundary(r.start) && text.is_char_boundary(r.end), "match {r:?} splits a character");
        for i in [r.start, r.end - 1] {
            assert!(a.in_string_literal(i) && a.is_inert(i) && !a.in_comment(i), "offset {i} of match {r:?}");
        }
    }
}

/// The checks shared by the `ast_*` targets: `data` as one file of
/// `grammar` through `ast::analyze` (see `check_analysis` and
/// `check_resolved`) and a scan with syntax analysis on, whose findings pass
/// `check_findings`, lie on a line of the file, and come from at most one
/// analysis or fallback. Input that is a key store or a class file is read as
/// one, whatever the file is called: its findings have no line.
fn check_syntax_scan(grammar: ast::Grammar, name: &str, data: &[u8]) {
    let text = crate::file_text(name, data);
    let rows = text.split('\n').count();
    if let Some(a) = ast::analyze(grammar, &text) {
        check_analysis(&a, rows);
        // Java's `\u0022` is a quote to the analysis.
        check_resolved(&a, &if name.ends_with(".java") { crate::source::java_escapes(&text) } else { (&*text).into() });
        check_string_literal_matches(&a, &text);
    }
    let mut stats = ScanStats::default();
    let findings = crate::scan_bytes_with(name, data, NOW, true, &mut stats);
    if binary::archive::holds_zip(data) {
        // Read as an archive as well, whatever it starts with: the lines are
        // those of its members.
        return check_jar_findings(&findings);
    }
    if binary::jar::key_store(name, data).is_some() {
        check_jar_findings(&findings);
        let first = findings.first().expect("a key store is a finding");
        assert!(first.detector == "jar.keystore" && first.location.line.is_none(), "{findings:?}");
        // PEM headers in it may follow.
        assert!(findings[1..].iter().all(|f| f.detector != "jar.keystore"), "{findings:?}");
        return;
    }
    let mut session = crate::binary::Session::new(NOW, false, JAR_LIMITS);
    if crate::binary::jar::class_file(name, data, &mut session).is_some() {
        check_jar_findings(&findings);
        for f in &findings {
            assert!(f.location.line.is_none(), "class-file finding with a line: {f:?}");
        }
        return;
    }
    check_findings(&findings);
    for f in &findings {
        assert!(f.location.line.is_some_and(|l| (1..=rows).contains(&l)), "finding outside the file: {:?}", f.location.line);
    }
    assert!(stats.syntax_analysed + stats.syntax_fallbacks <= 1);
}

/// Caps for `fuzz_jar`: the default caps scaled down so an iteration stays
/// fast; the depth, entry and ratio logic is the same.
const JAR_LIMITS: binary::Limits = binary::Limits {
    max_decompressed_bytes: 8 * 1024 * 1024,
    max_entries: 2_000,
    max_ratio: 100,
    max_depth: 3,
    max_text_member_bytes: 256 * 1024,
    max_artefact_bytes: 4 * 1024 * 1024,
    max_findings_per_artefact: 500,
    max_findings: 5_000,
    max_finding_bytes_per_artefact: 512 * 1024,
    max_finding_bytes: 4 * 1024 * 1024,
};

/// The in-memory zip walker and the JAR member rules (`binary::jar`): class
/// constant pools, key-store magic, nested archives and text members. Input
/// that starts with `CAFEBABE` is also parsed as a class file on its own.
pub fn fuzz_jar(data: &[u8]) {
    let mut session = binary::Session::new(NOW, false, JAR_LIMITS);
    session.honor_suppressions = true;
    if data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        if let Ok(pool) = binary::jar::ConstantPool::parse(data) {
            check_jar_findings(&binary::jar::class_findings("fuzz.jar!A.class", &pool));
        }
    }
    let mut stats = ScanStats::default();
    let findings = scan_in("fuzz.jar", data, &mut stats, &mut session);
    check_jar_findings(&findings);
    assert_eq!(session.depth, 0, "depth restored after the walk");
    assert!(session.budget.decompressed() <= JAR_LIMITS.max_decompressed_bytes);
    check_warnings(&session.warnings, "fuzz.jar", &String::from_utf8_lossy(data));
    // An executable's own findings are the file's, not a member's.
    if session.handled > 0 && !matches!(binary::sniff(data), Some(binary::ArtefactKind::Elf | binary::ArtefactKind::Pe)) {
        for f in &findings {
            let p = &f.location.path;
            // The archive's own: PEM headers outside its members, and what
            // comes before its first entry.
            assert!(p == "fuzz.jar" || p.starts_with("fuzz.jar!"), "member finding outside the archive: {p:?}");
            assert!(!p.chars().any(char::is_control), "control character in a member path: {p:?}");
        }
    }
}

/// Tar archives, gzip-compressed tar and container images (`binary::oci`):
/// tar headers, GNU long names, PAX records, links, whiteouts, image
/// manifests and layer members, within the same scaled-down limits as
/// [`fuzz_jar`]. Input that starts with the gzip magic is read as a gzip
/// stream, anything else as a tar archive.
pub fn fuzz_oci(data: &[u8]) {
    let mut session = binary::Session::new(NOW, false, JAR_LIMITS);
    session.honor_suppressions = true;
    let mut stats = ScanStats::default();
    let findings = scan_in("fuzz.tar", data, &mut stats, &mut session);
    check_jar_findings(&findings);
    if !data.starts_with(&[0x1f, 0x8b]) {
        // Tar member data is stored as is, so a key body in the input is
        // visible here; it must reach no finding.
        check_no_body_leak(&String::from_utf8_lossy(data), &findings);
    }
    assert_eq!(session.depth, 0, "depth restored after the walk");
    assert!(session.budget.decompressed() <= JAR_LIMITS.max_decompressed_bytes);
    check_warnings(&session.warnings, "fuzz.tar", &String::from_utf8_lossy(data));
    if session.handled > 0 {
        for f in &findings {
            let p = &f.location.path;
            assert!(p == "fuzz.tar" || p.starts_with("fuzz.tar!"), "member finding outside the archive: {p:?}");
            assert!(!p.chars().any(char::is_control), "control character in a member path: {p:?}");
        }
    }
}

/// [`check_findings`] for archive members, where key stores are also
/// private-key findings (`jar.keystore`), reported from their magic only. A
/// private key's evidence is its PEM header line or the key store's format.
fn check_jar_findings(findings: &[Finding]) {
    for f in findings {
        let e = &f.evidence;
        assert!(!e.chars().any(char::is_control), "control character in evidence: {e:?}");
        assert!(e.chars().count() <= 160, "evidence longer than 160 characters: {e:?}");
        assert_eq!(unredacted(e), None, "evidence is not redacted: {e:?}");
        let private = matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. });
        match f.detector.as_str() {
            // A key without a PEM header: a fixed text (`material::shapes`).
            "pem.private-key" if !e.contains("-----BEGIN ") => assert!(private, "evidence {e:?}"),
            "pem.private-key" if e.starts_with("base64 of ") => assert!(private && e.ends_with("PRIVATE KEY-----"), "evidence {e:?}"),
            "pem.private-key" => {
                // The header line; from a binary member (binary::elf_pe),
                // after `<section> at offset 0x<hex>: `, the section only in
                // an executable.
                let header = match e.find("-----BEGIN ") {
                    Some(0) => e.as_str(),
                    Some(i) if e[..i].contains("at offset 0x") && e[..i].ends_with(": ") => &e[i..],
                    _ => panic!("evidence {e:?}"),
                };
                // Whole, or masked in part: a random-looking word of the
                // label, or what follows a header inside the label.
                let whole = header.ends_with("PRIVATE KEY-----") && header.matches("-----").count() == 2;
                assert!(whole || header.contains("[REDACTED]"), "evidence {e:?}");
            }
            "der.private-key" => assert!(private && e.contains(" (DER), ") || e.contains(", DER), "), "evidence {e:?}"),
            "jar.keystore" => assert!(e.ends_with("at offset 0)") && private, "key store evidence {e:?}"),
            d => assert!(!private, "private-key finding from detector {d}"),
        }
    }
}

/// `kms::terraform`: the HCL parser (`hcl::edit`) and the resource
/// allow-list over a `.tf` file, and the same bytes as Terraform state read
/// with `include_tfstate` (through `crate::scan_bytes_in`, so no other rule
/// reads state). Besides `check_findings`: every finding comes from a
/// `terraform.<type>` detector for an allow-listed type, its evidence names
/// only that type's allow-listed attributes, every quoted value in it is a
/// plausible key-spec name, findings from state have no line, and warnings
/// are bounded and free of control characters.
pub fn fuzz_hcl(data: &[u8]) {
    use crate::binary::{Limits, Session};
    use crate::kms::terraform;
    let text = String::from_utf8_lossy(data);
    let mut session = Session::new(NOW, false, Limits::default());
    let tf = terraform::scan("fuzz.tf", "fuzz.tf", &text, &mut session).scanned.map(|s| s.findings).unwrap_or_default();
    check_terraform_findings(&tf, false);
    let json = terraform::scan("fuzz.tf.json", "fuzz.tf.json", &text, &mut session).scanned.map(|s| s.findings).unwrap_or_default();
    check_terraform_findings(&json, true);

    session.include_tfstate = true;
    let mut stats = ScanStats::default();
    let state = scan_in("fuzz.tfstate", data, &mut stats, &mut session);
    check_terraform_findings(&state, true);
    for w in &session.warnings {
        assert!(!w.chars().any(char::is_control) && w.len() <= 256, "unbounded or control characters in a warning: {w:?}");
    }
}

/// `kms::cli_json`: the bytes as a `.json` file (recognised by shape,
/// through `scan_bytes_in`) and as a file named with `--kms-export`
/// (decoded from UTF-8 or UTF-16, through `scan_export`), both into typed
/// structures that name only the allow-listed fields. Besides
/// `check_findings`: findings come only from the three `kms-cli.<provider>`
/// detectors, without a line; evidence is `key <identifier or #n>` followed
/// by that provider's allow-listed fields only, every quoted value is a
/// plausible key-spec name; at most `MAX_KEYS` findings; warnings bounded
/// and free of control characters. Both read as many keys, unless the file
/// starts as something else (`starts_as_another_format`) and the named read
/// finds none in it.
pub fn fuzz_kms_json(data: &[u8]) {
    use crate::binary::{Limits, Session};
    use crate::kms::cli_json;
    let mut session = Session::new(NOW, false, Limits::default());
    let auto = scan_in("fuzz.json", data, &mut ScanStats::default(), &mut session);
    // Other rules also read a `.json` file (manifests, PEM headers), and a
    // zip or tar of this name is walked: a member's export is the member's.
    let auto: Vec<Finding> = auto.into_iter().filter(|f| f.detector.starts_with("kms-cli.") && f.location.path == "fuzz.json").collect();
    check_kms_json_findings(&auto);
    let named = cli_json::scan_export("fuzz.out", data, &mut session).scanned.map(|s| s.findings).unwrap_or_default();
    check_kms_json_findings(&named);
    if !auto.is_empty() && !(named.is_empty() && starts_as_another_format(data)) {
        assert_eq!(auto.len(), named.len(), "auto-detected and named reads disagree");
    }
    let (of_named, of_auto): (Vec<String>, Vec<String>) = session.warnings.into_iter().partition(|w| w.starts_with("fuzz.out"));
    check_warnings(&of_auto, "fuzz.json", "");
    check_warnings(&of_named, "fuzz.out", "");
}

/// Whether the scan reads the start of `data` as a key store, a class file, an
/// executable or a tar. What lies between that and a zip archive is a text of
/// its own to the scan, so an export there is found; as an export named by the
/// user, the file is read from its first byte, and is none. A zip archive
/// does not count: what comes before it starts at the first byte.
fn starts_as_another_format(data: &[u8]) -> bool {
    use crate::binary::{jar, oci, sniff, ArtefactKind, Limits, Session};
    let mut session = Session::new(NOW, false, Limits::default());
    jar::claim("fuzz.json", data, &mut session).is_some()
        || sniff(data).is_some_and(|kind| kind != ArtefactKind::Zip)
        || oci::starts_with_zeros(data)
}

/// What every KMS CLI export finding satisfies (see `fuzz_kms_json`).
fn check_kms_json_findings(findings: &[Finding]) {
    use crate::kms::cli_json::{ALLOWED, MAX_KEYS};
    check_findings(findings);
    assert!(findings.len() <= MAX_KEYS, "{} findings", findings.len());
    for f in findings {
        let (_, allowed) = ALLOWED.iter().find(|(d, _)| *d == f.detector).unwrap_or_else(|| panic!("unexpected detector {}", f.detector));
        assert!(f.location.line.is_none(), "line {:?}", f.location.line);
        // `key <id>: field = value, field = value`, possibly cut at 160 characters.
        let (head, fields) = f.evidence.split_once(": ").unwrap_or((&f.evidence, ""));
        let id = head.strip_prefix("key ").unwrap_or_else(|| panic!("evidence {:?}", f.evidence));
        let id_ok = id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_/#[]".contains(&b)) && id.len() <= 3 * 64 + 2;
        assert!(id_ok, "identifier {id:?} in {:?}", f.evidence);
        let mut pieces = fields.split(" = ");
        let mut before = pieces.next().unwrap_or_default();
        for after in pieces {
            let field = before.rsplit([' ', ',']).next().unwrap_or_default();
            assert!(allowed.contains(&field), "field {field:?} outside the allow-list in {:?}", f.evidence);
            before = after;
        }
        for (i, quoted) in fields.split('"').enumerate() {
            if i % 2 == 1 && !quoted.ends_with("...") {
                let unmasked = quoted.replace("[REDACTED]", "");
                let plausible = unmasked.len() <= 64 && unmasked.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b));
                assert!(plausible, "implausible value {quoted:?} in {:?}", f.evidence);
            }
        }
        for n in &f.notes {
            assert!(!n.chars().any(char::is_control) && n.len() <= 512, "unbounded or control characters in a note: {n:?}");
        }
    }
}

/// What every Terraform finding satisfies (see `fuzz_hcl`).
fn check_terraform_findings(findings: &[Finding], from_state: bool) {
    use crate::kms::terraform::{ALLOWED, MAX_RESOURCES};
    check_findings(findings);
    assert!(findings.len() <= MAX_RESOURCES, "{} findings", findings.len());
    for f in findings {
        let rtype = f.detector.strip_prefix("terraform.").unwrap_or_else(|| panic!("unexpected detector {}", f.detector));
        let (_, allowed) = ALLOWED.iter().find(|(t, _)| *t == rtype).unwrap_or_else(|| panic!("type {rtype} is not allow-listed"));
        assert!(f.evidence.starts_with(rtype), "evidence {:?}", f.evidence);
        assert_eq!(f.location.line.is_none(), from_state, "line {:?}", f.location.line);
        // `<address>: attr = value, attr = value`, possibly cut at 160 characters.
        let mut pieces = f.evidence.split(" = ");
        let mut before = pieces.next().unwrap_or_default();
        for after in pieces {
            let attr = before.rsplit([' ', ',']).next().unwrap_or_default();
            assert!(allowed.contains(&attr), "attribute {attr:?} outside the allow-list in {:?}", f.evidence);
            before = after;
        }
        for (i, quoted) in f.evidence.split('"').enumerate() {
            if i % 2 == 1 && !quoted.ends_with("...") {
                // Evidence redaction can mask a long run inside a plausible name
                // (`ECC_NIST_[REDACTED]`); the mask hides text, it adds none.
                let unmasked = quoted.replace("[REDACTED]", "");
                let plausible = unmasked.len() <= 64 && unmasked.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b));
                assert!(plausible, "implausible value {quoted:?} in {:?}", f.evidence);
            }
        }
        for n in &f.notes {
            assert!(!n.chars().any(char::is_control) && n.len() <= 512, "unbounded or control characters in a note: {n:?}");
        }
    }
}

/// The fixed strings an AI credential asset may carry: its evidence, name,
/// detector and notes come from these tables and nothing else, so no part
/// of a value can reach it (docs/design/aibom.md 3.4).
fn check_ai_credential(a: &aegisq_core::AiAsset) {
    use crate::ai::{credentials, mcp};
    use aegisq_core::AiKind;
    assert_eq!(a.kind, AiKind::AiCredential);
    let evidences: Vec<&str> =
        credentials::PATTERNS.iter().map(|p| p.evidence).chain([credentials::VARIABLE_EVIDENCE, mcp::INLINE_EVIDENCE]).collect();
    assert!(evidences.contains(&a.evidence.as_str()), "credential evidence {:?}", a.evidence);
    let names: Vec<&str> = credentials::PATTERNS
        .iter()
        .map(|p| p.id)
        .chain(credentials::KEY_VARIABLES.iter().map(|(n, _)| *n))
        .chain([mcp::INLINE_ENV_ID, mcp::INLINE_HEADER_ID])
        .collect();
    assert!(names.contains(&a.name.as_str()), "credential name {:?}", a.name);
    assert!(a.detector.starts_with("ai.credential."), "credential detector {:?}", a.detector);
    for n in &a.notes {
        assert!(
            [credentials::PLACEHOLDER_NOTE, credentials::GOOGLE_NOTE, credentials::MORE_NOTE].contains(&n.as_str()),
            "credential note {n:?}"
        );
    }
    assert!(a.endpoint.is_none() && a.version.is_none() && a.purl.is_none() && a.package.is_none() && a.env.is_empty());
}

/// Warnings of the AI rules: bounded, without control characters.
fn check_ai_warnings(warnings: &[String]) {
    for w in warnings {
        assert!(w.len() <= 200 && !w.chars().any(char::is_control), "warning {w:?}");
    }
}

/// `.env` files and the AI credential rules (`ai::credentials`, aibom.md
/// AI-03): every entry has a valid name on a line of the file; every
/// credential asset carries only fixed strings, at most one per line and at
/// most [`crate::ai::credentials::MAX_PER_FILE`]; the same text read as
/// source and as configuration obeys the same rules.
pub fn fuzz_dotenv(data: &[u8]) {
    use crate::ai::credentials;
    let text = String::from_utf8_lossy(data);
    let lines = text.lines().count();
    let entries = credentials::parse_dotenv(&text);
    assert!(entries.len() <= credentials::MAX_DOTENV_ENTRIES);
    let mut last = 0;
    for e in &entries {
        assert!(e.line > last && e.line <= lines, "entry line {} of {lines}", e.line);
        last = e.line;
        assert!(!e.name.is_empty() && e.name.len() <= 128);
        assert!(e.name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')), "name {:?}", e.name);
        let _ = credentials::classify(e.value);
    }
    for (dotenv, quoted) in [(true, false), (false, false), (false, true)] {
        let mut w = Vec::new();
        let found = credentials::scan(".env", &text, dotenv, quoted, &mut w);
        assert!(found.len() <= credentials::MAX_PER_FILE);
        check_ai_warnings(&w);
        let mut seen = std::collections::BTreeSet::new();
        for a in &found {
            check_ai_credential(a);
            let line = a.location.line.expect("a line");
            assert!(line >= 1 && line <= lines.max(1), "line {line} of {lines}");
            assert!(seen.insert(line), "two credentials on line {line}");
        }
    }
}

/// The AI endpoint URL normaliser and the endpoint and model rules
/// (`ai::endpoint`, aibom.md AI-04): a normalised endpoint is a lower-case
/// scheme, a valid host and a non-zero port, normalises to itself again,
/// and its host is text of the input; no userinfo, path, query or fragment
/// survives. Every endpoint asset's host is in the table; every model
/// asset's name is a model identifier; evidence and notes are fixed.
pub fn fuzz_ai_endpoint_url(data: &[u8]) {
    use crate::ai::endpoint;
    use aegisq_core::AiKind;
    let text = String::from_utf8_lossy(data);
    let lower = text.to_ascii_lowercase();
    if let Some(e) = endpoint::normalise(&text) {
        assert!(!e.scheme.is_empty() && e.scheme.len() <= 16 && e.scheme == e.scheme.to_ascii_lowercase());
        assert!(e.port != Some(0));
        assert!(!e.host.is_empty() && e.host.len() <= 253, "host {:?}", e.host);
        assert!(!e.host.contains(['@', '/', '?', '#', '\\', '%', ' ']), "host {:?}", e.host);
        assert!(e.host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | ':' | '[' | ']')));
        assert!(lower.contains(&e.host), "host {:?} is not text of the input", e.host);
        assert_eq!(endpoint::normalise(&e.to_string()).as_ref(), Some(&e), "not idempotent");
    }
    let mut w = Vec::new();
    let mut assets = endpoint::scan_config("fuzz.yaml", &text, true, &mut w);
    assets.extend(endpoint::scan_source("fuzz.rb", &text, None, &mut w));
    check_ai_warnings(&w);
    assert!(assets.len() <= 2 * endpoint::MAX_PER_FILE);
    for a in &assets {
        assert!(a.notes.iter().all(|n| [endpoint::PLAIN_HTTP_NOTE, endpoint::MODEL_NOTE].contains(&n.as_str())), "{:?}", a.notes);
        match a.kind {
            AiKind::AiEndpoint => {
                let fixed = [endpoint::SOURCE_ENDPOINT_EVIDENCE, endpoint::CONFIG_ENDPOINT_EVIDENCE];
                assert!(fixed.contains(&a.evidence.as_str()), "{:?}", a.evidence);
                let port = a.endpoint.as_ref().and_then(|e| e.port);
                let rule = endpoint::lookup(&a.name, port).or_else(|| endpoint::lookup(&a.name, Some(11434)));
                assert_eq!(rule.map(|r| r.provider), a.provider.as_deref(), "host {:?} not in the table", a.name);
                if let Some(e) = &a.endpoint {
                    assert_eq!(e.host, a.name);
                }
            }
            AiKind::AiModel => {
                let fixed = [endpoint::SOURCE_MODEL_EVIDENCE, endpoint::CONFIG_MODEL_EVIDENCE];
                assert!(fixed.contains(&a.evidence.as_str()), "{:?}", a.evidence);
                assert_eq!(endpoint::model_provider(&a.name), a.provider.as_deref(), "model {:?}", a.name);
            }
            other => panic!("endpoint rules produced {other:?}"),
        }
    }
}

/// File names for `fuzz_mcp_config`: the first byte picks one. The last
/// two are read as per-user configurations ([`crate::ai::mcp::scan_user`],
/// W1-09): `~/.claude.json` with Claude Code's projects, and an ordinary
/// user MCP file.
const MCP_FILES: [&str; 6] = [".mcp.json", "mcp.json", "claude_desktop_config.json", "fuzz.json", "~/.claude.json", "~/mcp.json"];

/// MCP client configuration (`ai::mcp`, aibom.md AI-05): the JSONC
/// stripper keeps every offset; every server asset carries only
/// allow-listed, bounded fields (a cleaned name, a command base name
/// that is a plain program name, a plain package name, at most
/// [`crate::ai::mcp::MAX_NAMES`] `env` and `headers` names) and fixed
/// evidence and notes; inline credentials carry only fixed strings;
/// warnings are bounded.
pub fn fuzz_mcp_config(data: &[u8]) {
    use crate::ai::mcp;
    use aegisq_core::AiKind;
    let Some((&first, rest)) = data.split_first() else { return };
    let name = MCP_FILES[first as usize % MCP_FILES.len()];
    let text = String::from_utf8_lossy(rest);
    let (stripped, _) = mcp::strip_jsonc(&text);
    assert_eq!(stripped.len(), text.len());
    assert_eq!(stripped.matches('\n').count(), text.matches('\n').count());
    let mut w = Vec::new();
    let assets = match name {
        "~/.claude.json" => mcp::scan_user(name, &text, true, &mut w),
        "~/mcp.json" => mcp::scan_user(name, &text, false, &mut w),
        _ => match mcp::scan(name, name, &text, &mut w) {
            Some(a) => a,
            None => return,
        },
    };
    check_ai_warnings(&w);
    let lines = text.lines().count();
    let servers = assets.iter().filter(|a| a.kind == AiKind::McpServer).count();
    // A server has an asset for each further package and address.
    assert!(servers <= mcp::MAX_SERVERS * (mcp::MAX_ARGS + 3));
    for a in &assets {
        assert_eq!(a.location.path, name);
        if let Some(l) = a.location.line {
            assert!(l >= 1 && l <= lines.max(1), "line {l} of {lines}");
        }
        if a.kind == AiKind::AiCredential {
            check_ai_credential(a);
            continue;
        }
        assert_eq!(a.kind, AiKind::McpServer);
        assert_eq!(a.evidence, mcp::EVIDENCE);
        assert!(a.name.chars().count() <= 64 && !a.name.chars().any(char::is_control), "name {:?}", a.name);
        if let Some(c) = &a.command {
            let plain = c.chars().all(|ch| ch.is_ascii_alphanumeric() || "._+-".contains(ch));
            assert!(!c.is_empty() && c.len() <= 64 && plain, "command {c:?}");
        }
        if let Some(p) = &a.package {
            assert!(p.len() <= 214 && !p.contains("://") && !p.starts_with('-'), "package {p:?}");
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric() || "@/._-:=+~^[],".contains(c)), "package {p:?}");
        }
        if let Some(v) = &a.version {
            assert!(crate::ai::manifests::plausible_version(v), "version {v:?}");
        }
        assert!(a.env.len() <= mcp::MAX_NAMES && a.headers.len() <= mcp::MAX_NAMES);
        for n in a.env.iter().chain(&a.headers) {
            assert!((1..=128).contains(&n.len()) && n.chars().all(|c| c.is_ascii_graphic()), "name {n:?}");
            assert!(crate::ai::credentials::value_pattern(n).is_none(), "a key as a name");
        }
        for n in &a.notes {
            assert!(mcp::NOTES.contains(&n.as_str()), "note {n:?}");
        }
        if let Some(e) = &a.endpoint {
            assert!(!e.host.contains(['@', '/', '?', '#']), "endpoint {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_takes_any_place_in_a_text() {
        let text = "a = f(password='pw-1', \u{e9} \"0123456789abcdef01\")\n\u{3000}# -k x\n".as_bytes();
        for at in 0..=255 {
            fuzz_redact(&[&[at], text].concat());
        }
        fuzz_redact(b"");
        fuzz_redact(b"\x80");
        fuzz_redact(b"\x80\xff\xfe");
    }

    /// Every name of `SCAN_FILES`, with text that most rules read.
    #[test]
    fn scan_file_takes_every_kind_of_file() {
        let text = "import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore cache\nCiphers aes128-cbc\nOPENAI_API_KEY=x\n\u{e9}\u{3000}\n";
        for pick in 0..SCAN_FILES.len() as u8 {
            fuzz_scan_file(&[&[pick], text.as_bytes()].concat());
        }
        fuzz_scan_file(b"");
        fuzz_scan_file(b"\x00");
        // A file that is read as an artefact is left to `fuzz_jar`.
        fuzz_scan_file(b"\x00\xca\xfe\xba\xbe\0\0\0\x34");
    }

    #[test]
    fn hcl_checks_real_input_and_catches_a_value_outside_the_allow_list() {
        fuzz_hcl(b"resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n  policy = \"x\"\n}\n");
        fuzz_hcl(
            br#"{"version": 4, "resources": [{"mode": "managed", "type": "tls_private_key", "name": "k",
            "instances": [{"attributes": {"algorithm": "RSA", "private_key_pem": "-----BEGIN RSA PRIVATE KEY-----"}}]}]}"#,
        );
        fuzz_hcl(b"resource \"aws_kms_key\" {{{");
        // Found by fuzzing: redaction masks the long run inside a plausible name.
        fuzz_hcl(b"resource \"aws_kms_key\" \"k\" {\n  key_spec = \"ECC_NIST_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\"\n}\n");
        let mut f = Finding::new(
            AssetKind::Algorithm,
            None,
            Usage::Unknown,
            Location { path: "a.tf".into(), line: Some(1) },
            "terraform.aws_kms_key",
        );
        f.evidence = "aws_kms_key.k: policy = \"x\"".into();
        let caught = std::panic::catch_unwind(|| check_terraform_findings(&[f], false));
        assert!(caught.is_err(), "an attribute outside the allow-list must fail the check");
    }

    #[test]
    fn kms_json_checks_real_input_and_catches_a_field_outside_the_allow_list() {
        fuzz_kms_json(br#"{"KeyMetadata": {"KeyId": "mrk-1c2d3e4f00004000800000000000002a", "KeySpec": "RSA_2048", "Plaintext": "x"}}"#);
        fuzz_kms_json(br#"[{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k", "purpose": "MAC", "versionTemplate": {"algorithm": "HMAC_SHA256"}}]"#);
        fuzz_kms_json(
            br#"{"key": {"kty": "EC", "crv": "P-256", "keyOps": ["sign"], "d": "x", "kid": "https://v.vault.azure.net/keys/k"}}"#,
        );
        fuzz_kms_json(b"{\"KeyMetadata\": [[[[");
        fuzz_kms_json(b"\xff\xfe{\0}\0");
        let mut f = Finding::new(AssetKind::Algorithm, None, Usage::Unknown, Location { path: "k.json".into(), line: None }, "kms-cli.aws");
        f.evidence = "key k: KeySpec = \"RSA_2048\", Plaintext = \"x\"".into();
        let caught = std::panic::catch_unwind(|| check_kms_json_findings(&[f]));
        assert!(caught.is_err(), "a field outside the allow-list must fail the check");
    }

    /// Found by fuzzing (`regression-export-behind-a-class-file`): the scan
    /// reads an export between a class file and a zip archive, and the check
    /// asked for it from the first byte of the file too. It still asks where
    /// the export comes first.
    #[test]
    fn an_export_behind_another_format_is_no_disagreement() {
        // An empty class (24 bytes), the export, a zip archive of one file.
        let class = &include_bytes!("../../../fuzz/corpus/kms_json/regression-export-behind-a-class-file")[..];
        let first = &class[24..];
        assert!(first.starts_with(b"{\"KeyMetadata\""));
        let store = [&b"\xfe\xed\xfe\xed\0\0\0\x02"[..], &[0; 24], first].concat();
        for (file, another) in [(class, true), (&store, true), (first, false)] {
            let mut session = crate::binary::Session::new(NOW, false, crate::binary::Limits::default());
            let found = scan_in("fuzz.json", file, &mut ScanStats::default(), &mut session);
            assert_eq!(found.iter().filter(|f| f.detector == "kms-cli.aws").count(), 1, "{found:?} {:?}", session.warnings);
            assert_eq!(starts_as_another_format(file), another);
            fuzz_kms_json(file);
        }
    }

    /// A text can be an export from its first byte and have the mark of a tar
    /// at byte 257. Both reads find its keys then, and are compared (B-50 of
    /// the review of 2026-12-31).
    #[test]
    fn an_export_with_the_mark_of_a_tar_is_compared() {
        let key = |text: &str| format!("{{\"KeyMetadata\":{{\"KeyId\":\"k\",\"KeySpec\":\"RSA_2048\",\"Description\":\"{text}\"}}}}");
        let start = key("").len() - 3;
        let file = key(&format!("{}ustar", "x".repeat(257 - start)));
        assert!(file[257..].starts_with("ustar") && starts_as_another_format(file.as_bytes()));
        let mut session = crate::binary::Session::new(NOW, false, crate::binary::Limits::default());
        let named = crate::kms::cli_json::scan_export("fuzz.out", file.as_bytes(), &mut session).scanned.expect("an export");
        assert_eq!(named.findings.len(), 1);
        fuzz_kms_json(file.as_bytes());
    }

    /// Found by fuzzing (`regression-long-word-with-a-digit`): `SHA1` and a
    /// long row of `y` is a word to the redaction, and stays. The check asked
    /// for the older rule, that any 24 characters with a digit are masked.
    #[test]
    fn a_long_word_with_a_digit_is_no_secret_and_what_redaction_masks_is() {
        use aegisq_core::untrusted::redact;
        fuzz_ast_csharp(include_bytes!("../../../fuzz/corpus/ast_csharp/regression-long-word-with-a-digit"));
        assert_eq!(unredacted(&format!("x = SHA1{}.Create()", "y".repeat(60))), None);
        let (hex, base64) = ("0123456789abcdef", "MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v");
        for run in [hex, "DEADBEEF00DEADBEEF00", base64, "q7Xz2LpV9m/Kd4RtYb8W+sNc3HfJg6Z"] {
            for text in [format!("x = SHA1({run})"), format!("MD5 {run},{run} AES"), format!("RSA \"{run}\" + \"{run}\"")] {
                assert_eq!(unredacted(&text), Some(run), "{text}");
                assert_eq!(unredacted(&redact(&text)), None, "{text}");
            }
        }
        // Cut at 160 characters in the middle of a word: not a whole run.
        let long = format!("{} SomeLongIdentifier4x7Zq9Kd2Provider", "a ".repeat(70));
        assert_eq!(unredacted(&redact(&long)), None);
    }

    /// Found by fuzzing, one input each: the parser of a broken f-string
    /// gives an empty part where the next one starts, and the lookup of
    /// strings missed that one; a long line after a comment with wide
    /// characters was cut inside one of them, which ended the scan; a key in
    /// DER form in a PEM block of an executable, and masked parts of the
    /// label of a key, were right and the checks were not.
    #[test]
    fn the_inputs_found_on_the_third_candidate_pass() {
        #[cfg(feature = "ast")]
        fuzz_ast_python(include_bytes!("../../../fuzz/corpus/ast_python/regression-empty-string-part"));
        fuzz_suppress(include_bytes!("../../../fuzz/corpus/suppress_apply/regression-long-line-after-a-comment"));
        fuzz_elf_pe(include_bytes!("../../../fuzz/corpus/elf_pe/regression-der-key-in-a-pem-block"));
        fuzz_jar(include_bytes!("../../../fuzz/corpus/jar/regression-masked-word-in-a-label"));
        fuzz_jar(include_bytes!("../../../fuzz/corpus/jar/regression-header-inside-a-label"));
    }

    /// Found by fuzzing (`regression-zip-member-label`): a zip whose name
    /// ends in `.json` is walked like any other archive, so a warning about
    /// a member starts with the member's name, up to 512 bytes of it, which
    /// the check's bound for a plain file did not allow for. For the same
    /// reason an export inside the zip is a finding at the member, not a
    /// second reading of the file that disagrees with the first.
    #[test]
    fn the_kms_json_target_accepts_a_zip_named_as_an_export() {
        fuzz_kms_json(include_bytes!("../../../fuzz/corpus/kms_json/regression-zip-member-label"));
        let export = br#"{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}"#;
        let zip = crate::binary::archive::tests::zip_of(&[("export.json", export, false)]);
        let mut session = binary::Session::new(NOW, false, binary::Limits::default());
        let found = super::scan_in("fuzz.json", &zip, &mut ScanStats::default(), &mut session);
        assert!(found.iter().any(|f| f.detector == "kms-cli.aws" && f.location.path == "fuzz.json!export.json"), "{found:?}");
        fuzz_kms_json(&zip);
    }

    /// Negative controls: a warning that repeats a line of a key's body, one
    /// with a control character, and one without bound are caught.
    #[test]
    fn the_warning_check_catches_leaks_control_characters_and_length() {
        let body = "MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v";
        let text = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        check_warnings(&["f.tar: stopped".into(), format!("f.tar!{}: skipped", "n".repeat(515))], "f.tar", &text);
        for bad in
            [format!("f.tar: numeric field was not a number: {body}"), "f.tar: \u{1b}[2J".into(), format!("f.tar: {}", "x".repeat(300))]
        {
            let caught = std::panic::catch_unwind(|| check_warnings(std::slice::from_ref(&bad), "f.tar", &text));
            assert!(caught.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn body_lines_are_only_key_like_lines_inside_private_key_blocks() {
        let text = "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v\nshort1\n-----END RSA PRIVATE KEY-----\nZZZZowIBAAKCAQEA7bq9x0aZ3kq2c4v1\n";
        assert_eq!(private_key_body_lines(text), ["MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v"]);
        // A line that also occurs outside the block is not attributed to the key.
        let twice =
            "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v\n-----END PRIVATE KEY-----\nMIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v\n";
        assert_eq!(copied(twice, &private_key_body_lines(twice), twice), None);
        assert_eq!(copied(text, &private_key_body_lines(text), text), Some("MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v"));
    }

    /// Negative control: a finding that did copy a body line is caught.
    #[test]
    #[should_panic(expected = "reached a finding")]
    fn the_body_check_catches_a_leak() {
        let body = "MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v";
        let mut leaked =
            Finding::new(AssetKind::Algorithm, None, Usage::Unknown, Location { path: "k".into(), line: Some(1) }, "pem.private-key");
        // Set afterwards: `Finding::new` masks it.
        leaked.asset = AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: body.into() };
        check_no_body_leak(&format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"), &[leaked]);
    }

    /// Negative control: unredacted evidence is caught.
    #[test]
    #[should_panic(expected = "not redacted")]
    fn the_evidence_check_catches_unredacted_evidence() {
        let mut f = Finding::new(AssetKind::Algorithm, None, Usage::Unknown, Location { path: "k".into(), line: Some(1) }, "fuzz");
        f.evidence = "key = MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v".into();
        check_findings(&[f]);
    }

    /// A class file that refers to `javax/crypto/Cipher` and holds the string
    /// constant `DES`, which gives a finding without a line.
    const CLASS: &[u8] = b"\xca\xfe\xba\xbe\0\0\0\x34\0\x05\x01\0\x13javax/crypto/Cipher\x07\0\x01\x01\0\x03DES\x08\0\x03";

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        let mut session = crate::binary::Session::new(NOW, false, JAR_LIMITS);
        assert_eq!(crate::binary::jar::class_file("A.class", CLASS, &mut session).unwrap().0.len(), 1);
        for data in [
            &b""[..],
            b"\0",
            b"\xff\xfe",
            b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----",
            b"\xfe\xed\xfe\xed\0\0\0\x02body",
            CLASS,
        ] {
            fuzz_pem(data);
            fuzz_der(data);
            fuzz_ssh_public_keys(data);
            fuzz_config_tls(data);
            fuzz_config_ssh(data);
            fuzz_manifest(data);
            fuzz_suppress(data);
            fuzz_ast_ts(data);
            fuzz_ast_csharp(data);
            fuzz_ast_rust(data);
            fuzz_ast_wrappers(data);
            fuzz_ast_python(data);
            fuzz_ast_java(data);
            fuzz_ast_go(data);
            fuzz_jar(data);
            fuzz_oci(data);
            fuzz_elf_pe(data);
        }
    }

    /// An executable inside a JAR goes through `binary::elf_pe`, whose PEM
    /// findings name the section and offset before the header line; the
    /// JAR checks accept that evidence and still see header-only keys.
    #[test]
    fn jar_target_accepts_executable_members() {
        let elf = include_bytes!("../../../examples/artefacts/bin/openssl-keygen");
        let jar = crate::binary::archive::tests::zip_of(&[("lib/openssl-keygen", elf, true)]);
        fuzz_jar(&jar);
        let mut session = binary::Session::new(NOW, false, JAR_LIMITS);
        let findings = super::scan_in("fuzz.jar", &jar, &mut ScanStats::default(), &mut session);
        let key = findings.iter().find(|f| f.detector == "pem.private-key").expect("the fixture's PEM header");
        assert!(key.evidence.contains(" at offset 0x") && key.evidence.ends_with("PRIVATE KEY-----"), "{}", key.evidence);
        assert!(findings.iter().any(|f| f.detector == crate::binary::elf_pe::DETECTOR_LIBRARY), "{findings:?}");
    }

    /// The JAR fixture passes the checks and yields class, key-store and
    /// text-member findings, so the target reaches every member path.
    #[test]
    fn jar_target_reaches_every_kind_of_member() {
        let jar = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/artefacts/jar/bank-payments.jar")).unwrap();
        fuzz_jar(&jar);
        let mut session = binary::Session::new(NOW, false, JAR_LIMITS);
        let findings = super::scan_in("fuzz.jar", &jar, &mut ScanStats::default(), &mut session);
        for detector in ["jar.class-constant", "jar.keystore", "pem.private-key"] {
            assert!(findings.iter().any(|f| f.detector == detector), "no {detector} finding");
        }
        // A truncated archive and a bare class header fail cleanly.
        fuzz_jar(&jar[..jar.len() / 2]);
        fuzz_jar(b"\xca\xfe\xba\xbe\0\0\0\x34\0\x05\x01\0\x03RSA");
    }

    /// Both image fixtures pass the checks and yield findings from config
    /// files, certificates, the JAR and the ELF, so the target reaches layer
    /// members of every kind; truncated and gzip-wrapped forms fail cleanly.
    #[test]
    fn oci_target_reaches_layer_members() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/artefacts/oci/");
        for name in ["bank-image.oci.tar", "bank-image.docker.tar"] {
            let image = std::fs::read(format!("{dir}{name}")).unwrap();
            fuzz_oci(&image);
            let mut session = binary::Session::new(NOW, false, JAR_LIMITS);
            let findings = super::scan_in("fuzz.tar", &image, &mut ScanStats::default(), &mut session);
            for detector in ["jar.class-constant", "pem.private-key", crate::binary::elf_pe::DETECTOR_LIBRARY] {
                assert!(findings.iter().any(|f| f.detector == detector), "{name}: no {detector} finding");
            }
            fuzz_oci(&image[..image.len() / 2]);
            fuzz_oci(&crate::binary::oci::tests::gz(&image));
        }
    }

    /// Negative control: a private-key finding from another detector is caught.
    #[test]
    #[should_panic(expected = "private-key finding from detector")]
    fn the_jar_check_catches_a_private_key_from_a_constant() {
        let f = Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#8".into() },
            None,
            Usage::Unknown,
            Location { path: "fuzz.jar!A.class".into(), line: None },
            "jar.class-constant",
        );
        check_jar_findings(&[f]);
    }

    /// The ELF and PE target on the fixtures, whole and cut short, and on
    /// headers alone.
    #[test]
    fn the_elf_pe_target_accepts_the_fixtures_and_their_truncations() {
        let fixtures: [&[u8]; 4] = [
            include_bytes!("../../../examples/artefacts/bin/openssl-keygen"),
            include_bytes!("../../../examples/artefacts/bin/plain"),
            include_bytes!("../../../examples/artefacts/bin/cng-keygen.exe"),
            include_bytes!("../../../examples/artefacts/bin/plain.exe"),
        ];
        for bytes in fixtures {
            for len in (0..bytes.len()).step_by(97).chain([bytes.len()]) {
                fuzz_elf_pe(&bytes[..len]);
            }
        }
        fuzz_elf_pe(b"\x7fELF\x02\x01\x01\0");
        fuzz_elf_pe(&crate::binary::tests::pe_header());
    }

    /// Negative control: a binary finding that copied a body line is caught.
    #[test]
    #[should_panic(expected = "reached a finding")]
    fn the_elf_pe_body_check_catches_a_leak() {
        // Read-only data holding a private key, whose body a (hypothetical)
        // bug copied into a library finding's note.
        let body = "MIIEowIBAAKCAQEA7bq9x0aZ3kq2c4v";
        let text = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        let mut leaked = Finding::new(
            AssetKind::Algorithm,
            None,
            Usage::Unknown,
            Location { path: "k".into(), line: None },
            crate::binary::elf_pe::DETECTOR_LIBRARY,
        );
        // Not through `with_note`, which masks it.
        leaked.notes.push(format!("imports: {body}"));
        check_binary_findings(&text, &[leaked]);
    }

    /// Each grammar of `fuzz_ast_wrappers` is reached, and a wrapper called
    /// with a literal and a constant is resolved where syntax analysis runs.
    #[test]
    fn ast_wrappers_picks_each_grammar_and_resolves_a_wrapper() {
        let python = b"BITS = 1024\ndef make_key(bits):\n    return rsa.generate_private_key(key_size=bits)\nk = make_key(BITS)\nj = make_key(512)\n";
        let mut data = vec![0u8];
        data.extend_from_slice(python);
        fuzz_ast_wrappers(&data);
        for pick in 1..WRAPPER_FILES.len() as u8 {
            let mut data = vec![pick];
            data.extend_from_slice(python);
            fuzz_ast_wrappers(&data);
        }
        let mut stats = ScanStats::default();
        let f = crate::scan_bytes_with("fuzz.py", python, NOW, true, &mut stats);
        let mut names: Vec<(usize, String)> = f.into_iter().filter_map(|f| Some((f.location.line?, f.algorithm?.name))).collect();
        names.sort();
        if cfg!(feature = "ast") {
            assert_eq!(stats.syntax_analysed, 1);
            let want = [(3, "RSA"), (4, "RSA-1024"), (5, "RSA-512")].map(|(l, n)| (l, n.to_string()));
            assert_eq!(names, want);
        }
    }

    /// Negative control: a resolved value that is not text of the file is caught.
    #[cfg(feature = "ast")]
    #[test]
    #[should_panic(expected = "is not in the file")]
    fn the_resolved_check_catches_a_made_up_value() {
        let src = "def make_key(bits):\n    return rsa.generate_private_key(key_size=bits)\nmake_key(1024)\n";
        let mut a = ast::analyze(ast::Grammar::Python, src).expect("parses");
        let c = a.calls.values_mut().flatten().find(|c| !c.resolved.is_empty()).expect("a wrapper line");
        c.resolved[0].value = "4096".into();
        check_resolved(&a, src);
    }

    #[test]
    fn the_csharp_target_scans_with_syntax_analysis() {
        let src = b"class A { const int B = 1024; void F() { var r = RSA.Create(\n B); var s = \"MD5.Create()\"; } }\n";
        fuzz_ast_csharp(src);
        let mut stats = ScanStats::default();
        let f = crate::scan_bytes_with("Fuzz.cs", src, NOW, true, &mut stats);
        let names: Vec<String> = f.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect();
        if cfg!(feature = "ast") {
            assert_eq!(stats.syntax_analysed, 1);
            assert_eq!(names, ["RSA-1024"]);
        }
    }

    #[test]
    fn the_rust_target_scans_with_syntax_analysis() {
        let src = b"const B: usize = 1024;\nfn f() { let k = RsaPrivateKey::new(\n &mut rng, B); let s = \"md5::compute(x)\"; }\n";
        fuzz_ast_rust(src);
        let mut stats = ScanStats::default();
        let f = crate::scan_bytes_with("fuzz.rs", src, NOW, true, &mut stats);
        let names: Vec<String> = f.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect();
        if cfg!(feature = "ast") {
            assert_eq!(stats.syntax_analysed, 1);
            assert_eq!(names, ["RSA-1024"]);
        }
    }

    /// The Python, Java and Go targets each scan their own grammar with
    /// syntax analysis on, and find the algorithm of a call split over lines.
    #[test]
    fn the_python_java_and_go_targets_scan_with_syntax_analysis() {
        type Case = (fn(&[u8]), &'static str, &'static [u8], &'static str);
        let cases: [Case; 3] = [
            (fuzz_ast_python, "fuzz.py", b"BITS = 1024\nk = rsa.generate_private_key(\n    key_size=BITS)\ns = \"hashlib.md5(x)\"\n", "RSA-1024"),
            (
                fuzz_ast_java,
                "Fuzz.java",
                b"class A {\n  static final int B = 1024;\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(\n      B);\n  }\n}\n",
                "RSA",
            ),
            (fuzz_ast_go, "fuzz.go", b"package a\nconst b = 1024\nfunc f() { rsa.GenerateKey(\n rand.Reader, b) }\nvar s = \"md5.Sum(x)\"\n", "RSA-1024"),
        ];
        for (run, name, src, want) in cases {
            run(src);
            let mut stats = ScanStats::default();
            let f = crate::scan_bytes_with(name, src, NOW, true, &mut stats);
            let names: Vec<String> = f.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect();
            if cfg!(feature = "ast") {
                assert_eq!(stats.syntax_analysed, 1, "{name}");
                assert_eq!(names, [want], "{name}");
            }
        }
    }

    /// The seeds of `fuzz_ast_answer` hold what the parser process answers
    /// today, so a run starts from answers that are taken; the one with a
    /// place outside the file is refused.
    #[cfg(feature = "ast")]
    #[test]
    fn the_answer_seeds_are_answers() {
        let scan = |data: &[u8], name: &str, taken: Option<ast::Grammar>| {
            fuzz_ast_answer(data);
            let (src, answer) = data[3..].split_at(u16::from_le_bytes([data[1], data[2]]).into());
            if let Some(g) = taken {
                let made = ast::analyze(g, std::str::from_utf8(src).unwrap());
                assert_eq!(serde_json::from_slice::<Option<ast::Analysis>>(answer).unwrap(), made, "{name}");
            }
            let mut session = binary::Session::new(NOW, true, JAR_LIMITS);
            session.parser = Some(ast::process::Parser::that_answers(answer.to_vec()));
            let mut stats = ScanStats::default();
            let found = super::scan_in(name, src, &mut stats, &mut session);
            assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks), if taken.is_some() { (1, 0) } else { (0, 1) }, "{name}");
            found.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect::<Vec<_>>()
        };
        let py = include_bytes!("../../../fuzz/corpus/ast_answer/seed-constant.py");
        assert_eq!(scan(py, "fuzz.py", Some(ast::Grammar::Python)), ["RSA-1024"]);
        let js = include_bytes!("../../../fuzz/corpus/ast_answer/seed-wrapper.js");
        scan(js, "fuzz.js", Some(ast::Grammar::JavaScript));
        scan(include_bytes!("../../../fuzz/corpus/ast_answer/seed-outside.py"), "fuzz.py", None);
        scan(include_bytes!("../../../fuzz/corpus/ast_answer/seed-unsorted.py"), "fuzz.py", None);
        scan(include_bytes!("../../../fuzz/corpus/ast_answer/seed-none.go"), "fuzz.go", None);
    }

    /// Every number of an answer, one at a time, at every value up to the
    /// length of the file: also a wrong answer that gets through is used
    /// without a panic, and its findings lie in the file.
    #[cfg(feature = "ast")]
    #[test]
    fn a_wrong_answer_about_places_in_the_file_harms_nothing() {
        let digits = regex::bytes::Regex::new(r"[:\[,][0-9]+").unwrap();
        for seed in [
            &include_bytes!("../../../fuzz/corpus/ast_answer/seed-constant.py")[..],
            include_bytes!("../../../fuzz/corpus/ast_answer/seed-wrapper.js"),
        ] {
            let length = usize::from(u16::from_le_bytes([seed[1], seed[2]]));
            let (head, answer) = seed.split_at(3 + length);
            let places: Vec<_> = digits.find_iter(answer).map(|m| m.start() + 1..m.end()).collect();
            assert!(places.len() >= 20, "{}", places.len());
            for r in places {
                for n in 0..=length {
                    fuzz_ast_answer(&[head, &answer[..r.start], n.to_string().as_bytes(), &answer[r.end..]].concat());
                }
            }
        }
    }

    /// Each grammar of `fuzz_ast_ts` is reached, and real TS/JS input yields
    /// rendered lines and findings that pass the checks.
    #[test]
    fn ast_ts_picks_each_grammar_and_checks_real_input() {
        let src = b"const BITS = 1024;\ngenerateKeyPairSync('rsa', {\n  modulusLength: BITS,\n});\nconst e = <p>{createHash('md5')}</p>;\n";
        for pick in 0..TS_FILES.len() as u8 {
            let mut data = vec![pick];
            data.extend_from_slice(src);
            fuzz_ast_ts(&data);
        }
    }

    /// Negative control: a rendered line placed past the end of the file is caught.
    #[cfg(feature = "ast")]
    #[test]
    #[should_panic(expected = "rendered line at row")]
    fn the_analysis_check_catches_a_line_outside_the_file() {
        let a = ast::analyze(ast::Grammar::JavaScript, "f(\n1)\n").expect("parses");
        check_analysis(&a, 0);
    }

    #[test]
    fn suppression_never_marks_a_private_key() {
        // pick 4 = fuzz.pem: a real private-key header with an ignore on its line.
        let mut data = vec![4u8];
        data.extend_from_slice(b"-----BEGIN RSA PRIVATE KEY----- # aegisq:ignore test\nx\n-----END RSA PRIVATE KEY-----\n");
        fuzz_suppress(&data);
    }
}
