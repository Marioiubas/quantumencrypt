//! Helper following (DA step 5b): a call to a function whose body uses a
//! cryptographic algorithm is reported as a use of that algorithm at the
//! call site, one level deep, in the same file or across files.
//!
//! ```text
//! function _sha1() { var sha = forge.md.sha1.create(); ... }   // SHA-1, line 230
//! var padding = _sha1(privbuffer.bytes());                      // SHA-1 here too
//! ```
//!
//! Wrapper following (`ast/wrappers.rs`) already handles a wrapper whose
//! parameter decides the algorithm (`make_key(1024)`). A helper is the
//! other case: the body names the algorithm itself, so every caller uses it,
//! whatever it passes. Those callers are where a migration has to change
//! code, and the corpus labels them as uses.
//!
//! **What is a helper.** A function definition the syntax analysis found
//! (`crate::ast::Function`) whose body holds at least one finding, and
//! findings of at most [`MAX_ALGORITHMS`] algorithms: a function that uses
//! many is a dispatcher, and reporting all of them at every call would say
//! nothing about the call. A finding belongs to the innermost definition
//! around its line. Only findings of the rules themselves count, never one
//! reported through another helper: following stops at one level.
//!
//! **What is a call.** A bare call `name(` on a physical line, whose name is
//! not in a string literal or comment, not qualified (`obj.name(`,
//! `a::name(`: a method of some other object may share the name), not the
//! definition itself and not inside the helper's own body. In the same
//! file the name must be a helper of that file. In another file it must be
//! a name the file imports (module `imports`), and the import's module must
//! be the helper's file: its stem (`ring_like.rs`, `jwt/utils.py`), or its
//! directory for `mod.rs`, `__init__.py` and `index.js`. A name defined in
//! two files with the same stem is ambiguous and not followed.
//!
//! **What is reported.** At the call's line, each algorithm of the helper's
//! body that the line does not already report, at Medium confidence at
//! most, with the line as evidence and a note naming the helper and its
//! line. The helper's own findings are unchanged.
//!
//! **Not followed:** method calls through a receiver (`self.sign(`), Java,
//! Go and C# across files (their calls name a class or package, which this
//! table does not resolve), calls inside archives and image layers across
//! members, and anything more than one level deep.
//!
//! **Bounds.** At most [`MAX_HELPERS`] helpers and [`MAX_CALLS`] cross-file
//! call sites per file.

use super::imports::Imports;
use super::{Lang, LineState};
use aegisq_core::untrusted::Context;
use aegisq_core::{Confidence, Finding};
use std::collections::{HashMap, HashSet};

/// The most distinct algorithms a helper's body may report.
pub const MAX_ALGORITHMS: usize = 4;
/// The most helpers kept for one file.
pub const MAX_HELPERS: usize = 1024;
/// A name defined more often than this in one file is not a helper.
pub const MAX_DEFINITIONS: usize = 16;
/// The most cross-file call sites kept for one file.
pub const MAX_CALLS: usize = 4096;

/// A function of a file whose body reports algorithms.
#[derive(Clone, Debug)]
pub struct Helper {
    pub name: String,
    /// 1-based line of the definition.
    pub line: usize,
    /// The body's findings, as found there.
    pub found: Vec<Finding>,
}

/// A bare call, in one file, of a name that file imports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSite {
    /// The name as the module exports it.
    pub name: String,
    /// The module's last path segment, as the import wrote it.
    pub qualifier: String,
    /// 1-based line of the call.
    pub line: usize,
    /// The line as written, less its secrets.
    pub evidence: String,
}

/// What a source scan found, and what other files may need from it.
#[derive(Debug, Default)]
pub struct SourceScan {
    pub findings: Vec<Finding>,
    /// The file's helpers, for calls from other files.
    pub helpers: Vec<Helper>,
    /// Bare calls of imported names, for helpers in other files.
    pub calls: Vec<CallSite>,
    /// Whether part of the file was not matched in full: its imported names
    /// stand for much longer ones on too many lines (module `imports`).
    pub incomplete: bool,
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// The bare calls on `line`: `(name, byte offset)` of each identifier
/// directly followed by `(` that is not qualified and not a definition.
pub(super) fn bare_calls(line: &str) -> Vec<(&str, usize)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_' || b[i] == b'$') || (i > 0 && is_ident(b[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_ident(b[i]) {
            i += 1;
        }
        let mut j = i;
        while j < b.len() && b[j] == b' ' {
            j += 1;
        }
        if j >= b.len() || b[j] != b'(' {
            continue;
        }
        let before = line[..start].trim_end();
        if before.ends_with('.') || before.ends_with("::") || before.ends_with("->") {
            continue;
        }
        let keyword = before.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or("");
        if matches!(keyword, "def" | "function" | "fn" | "func" | "new" | "class") {
            continue;
        }
        let name = &line[start..i];
        if matches!(
            name,
            "if" | "while"
                | "for"
                | "switch"
                | "match"
                | "return"
                | "catch"
                | "elif"
                | "not"
                | "and"
                | "or"
                | "await"
                | "typeof"
                | "sizeof"
        ) {
            continue;
        }
        out.push((name, start));
    }
    out
}

/// The helpers of a file: its functions whose bodies hold findings.
pub(super) fn helpers(functions: &[crate::ast::Function], found: &[Finding]) -> Vec<Helper> {
    let mut by_fn: Vec<Vec<&Finding>> = vec![Vec::new(); functions.len()];
    // An algorithm name the identifier vocabulary matched (a JOSE name, a
    // constant) maps names; it is not a use the caller makes.
    let mut lines: Vec<(usize, &Finding)> =
        found.iter().filter(|f| !f.detector.starts_with("vocab.")).filter_map(|f| Some((f.location.line?.checked_sub(1)?, f))).collect();
    lines.sort_by_key(|(l, _)| *l);
    // The innermost definition around each line: one sweep over the bodies
    // in order of start (the longer first at the same start), with a stack
    // of the open ones, so the work stays linear however many definitions
    // nest.
    let mut order: Vec<usize> = (0..functions.len()).collect();
    order.sort_by_key(|&i| (*functions[i].body.start(), std::cmp::Reverse(*functions[i].body.end())));
    let mut open: Vec<usize> = Vec::new();
    let mut next = 0;
    for (line, f) in lines {
        while next < order.len() && *functions[order[next]].body.start() <= line {
            open.push(order[next]);
            next += 1;
        }
        while open.last().is_some_and(|&t| *functions[t].body.end() < line) {
            open.pop();
        }
        if let Some(&t) = open.last() {
            by_fn[t].push(f);
        }
    }
    let mut count: HashMap<&str, usize> = HashMap::new();
    for d in functions {
        *count.entry(d.name.as_str()).or_default() += 1;
    }
    let mut out = Vec::new();
    for (d, fs) in functions.iter().zip(by_fn) {
        let names: HashSet<&str> = fs.iter().filter_map(|f| f.algorithm.as_ref().map(|a| a.name.as_str())).collect();
        if names.is_empty() || names.len() > MAX_ALGORITHMS || out.len() >= MAX_HELPERS || count[d.name.as_str()] > MAX_DEFINITIONS {
            continue;
        }
        out.push(Helper { name: d.name.clone(), line: d.line + 1, found: fs.into_iter().cloned().collect() });
    }
    out
}

/// What each line already reports, so a helper does not report it again.
#[derive(Default)]
pub(super) struct Reported(HashMap<usize, LineState>);

impl Reported {
    pub(super) fn new(found: &[Finding]) -> Reported {
        let mut r = Reported::default();
        for f in found {
            if let (Some(l), Some(a)) = (f.location.line, &f.algorithm) {
                r.0.entry(l).or_default().names.insert(a.name.clone());
            }
        }
        r
    }

    /// The helper's findings, placed at the call on 1-based `line`, less
    /// what the line reports already.
    pub(super) fn through(&mut self, h: &Helper, path: &str, line: usize, evidence: &str, note: &str) -> Vec<Finding> {
        let mut out: Vec<Finding> = Vec::new();
        // A line that names an algorithm itself is not given the helper's:
        // what the line says is more specific than what the helper may do.
        let st = self.0.entry(line).or_default();
        if !st.names.is_empty() {
            return out;
        }
        for f in &h.found {
            let Some(a) = &f.algorithm else { continue };
            if st.covers(a) {
                continue;
            }
            st.names.insert(a.name.clone());
            st.seen.push(a.clone());
            let mut g = f.clone().with_evidence(evidence);
            g.location.path = path.to_string();
            g.location.line = Some(line);
            g.suppressed = None;
            if g.confidence == Confidence::High {
                g.confidence = Confidence::Medium;
            }
            g.notes.push(note.to_string());
            out.push(g);
        }
        out
    }
}

/// Follow the file's own helpers to their calls in the file, and list
/// the bare calls of imported names for helpers elsewhere.
pub(super) fn follow(
    rel_path: &str,
    text: &str,
    syntax: &crate::ast::Analysis,
    imports: &Imports,
    context: &Context,
    scan: &mut SourceScan,
) {
    let helpers = helpers(&syntax.functions, &scan.findings);
    let by_name: HashMap<&str, &Helper> = helpers.iter().map(|h| (h.name.as_str(), h)).collect();
    // Every definition of each helper's name (at most MAX_DEFINITIONS:
    // `helpers` drops names defined more often).
    let mut definitions: HashMap<&str, Vec<&crate::ast::Function>> = HashMap::new();
    for f in &syntax.functions {
        if by_name.contains_key(f.name.as_str()) {
            definitions.entry(f.name.as_str()).or_default().push(f);
        }
    }
    let defined: HashSet<&str> = syntax.functions.iter().map(|f| f.name.as_str()).collect();
    let mut reported = Reported::new(&scan.findings);
    let mut added = Vec::new();
    let mut offset = 0;
    for (idx, raw) in text.split_inclusive('\n').enumerate() {
        let line_start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        if line.len() > 2000 {
            continue;
        }
        for (name, at) in bare_calls(line) {
            // A parameter or a local of that name is not the helper.
            if syntax.is_inert(line_start + at) || syntax.is_shadowed(name, line_start + at) {
                continue;
            }
            if let Some(h) = by_name.get(name) {
                // Not the definition, its own body, or an overload's
                // (`f(a)` calling `f(a, b)`): every definition of the name.
                if definitions.get(name).is_some_and(|ds| ds.iter().any(|f| f.line == idx || f.body.contains(&idx))) {
                    continue;
                }
                let note = format!("syntax analysis followed helper {} (line {}), one level", h.name, h.line);
                added.extend(reported.through(h, rel_path, idx + 1, &context.redact(line, line_start, 0), &note));
            } else if !defined.contains(name) && scan.calls.len() < MAX_CALLS {
                for (qualifier, original) in imports.imported(name) {
                    scan.calls.push(CallSite {
                        name: original.to_string(),
                        qualifier: qualifier.to_string(),
                        line: idx + 1,
                        evidence: context.redact(line, line_start, 0),
                    });
                }
            }
        }
    }
    scan.findings.extend(added);
    scan.helpers = helpers;
}

/// Helpers and imported-name calls collected over a scan, to follow
/// helpers across files once every file has been read.
#[derive(Debug, Default)]
pub struct CrossFile {
    /// (language, module name, helper name) → the file and helper, or
    /// `None` when two files define it (ambiguous, not followed).
    helpers: HashMap<(Lang, String, String), Option<(String, Helper)>>,
    /// Calls of imported names: language, file, call, and the reason of an
    /// `aegisq:ignore` covering the call's line.
    calls: Vec<(Lang, String, CallSite, Option<String>)>,
}

impl CrossFile {
    /// Record what one file's source scan offers and needs.
    pub fn add(&mut self, lang: Lang, rel_path: &str, scan: &mut SourceScan, mut reason: impl FnMut(usize) -> Option<String>) {
        if let Some(module) = module_name(rel_path) {
            for h in std::mem::take(&mut scan.helpers) {
                self.helpers
                    .entry((lang, module.to_string(), h.name.clone()))
                    .and_modify(|e| *e = None)
                    .or_insert(Some((rel_path.to_string(), h)));
            }
        }
        for c in std::mem::take(&mut scan.calls) {
            let r = reason(c.line);
            self.calls.push((lang, rel_path.to_string(), c, r));
        }
    }

    /// The findings of helper calls across files, less what each call's
    /// line already reports in `found`. A call covered by `aegisq:ignore`
    /// is suppressed when `honor_suppressions` is set.
    pub fn follow(self, found: &[Finding], honor_suppressions: bool) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut reported: HashMap<&str, Reported> = HashMap::new();
        for (lang, path, call, reason) in &self.calls {
            let key = (*lang, call.qualifier.clone(), call.name.clone());
            let Some(Some((def_path, h))) = self.helpers.get(&key) else { continue };
            if def_path == path {
                continue;
            }
            let r = reported
                .entry(path.as_str())
                .or_insert_with(|| Reported::new(&found.iter().filter(|f| f.location.path == *path).cloned().collect::<Vec<_>>()));
            let note = format!(
                "syntax analysis followed helper {} ({def_path}:{}), imported here from {}, one level",
                h.name, h.line, call.qualifier
            );
            for mut f in r.through(h, path, call.line, &call.evidence, &note) {
                if honor_suppressions {
                    f.suppressed.clone_from(reason);
                }
                out.push(f);
            }
        }
        out
    }
}

/// The module name another file imports `rel_path` by: the file stem, or
/// the directory for a package's index file.
pub fn module_name(rel_path: &str) -> Option<&str> {
    let mut parts = rel_path.rsplit(['/', '\\']);
    let file = parts.next()?;
    let stem = file.split('.').next()?;
    let stem = if matches!(stem, "mod" | "lib" | "main" | "__init__" | "index") { parts.next()? } else { stem };
    (!stem.is_empty()).then_some(stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_calls_skip_methods_paths_and_definitions() {
        fn names(l: &str) -> Vec<&str> {
            bare_calls(l).into_iter().map(|(n, _)| n).collect()
        }
        assert_eq!(names("x = _sha1(a, b(c))"), ["_sha1", "b"]);
        assert!(names("x = obj.sha1(a) + m::f(b) + p->g(c)").is_empty());
        assert!(names("def sha1(x): function f(y) fn g(z) new K(1)").is_empty());
        assert_eq!(names("if (ok) return h (x)"), ["h"]);
    }

    #[test]
    fn module_names() {
        assert_eq!(module_name("src/ring_like.rs"), Some("ring_like"));
        assert_eq!(module_name("src/crypto/mod.rs"), Some("crypto"));
        assert_eq!(module_name("jwt/__init__.py"), Some("jwt"));
        assert_eq!(module_name("lib/util.min.js"), Some("util"));
        assert_eq!(module_name("index.js"), None);
    }

    /// A source scan of `src` with helper following applied directly
    /// (whatever the `experimental-helpers` feature says).
    #[cfg(feature = "ast")]
    fn followed(ext: &str, path: &str, src: &str) -> SourceScan {
        let g = crate::ast::Grammar::for_extension(ext).unwrap();
        let lang = Lang::from_extension(ext).unwrap();
        let a = crate::ast::analyze(g, src).expect("parses");
        let mut scan = SourceScan { findings: super::super::scan_source_with(lang, path, src, Some(&a)), ..SourceScan::default() };
        let imports = Imports::read(lang, src, Some(&a));
        follow(path, src, &a, &imports, &Context::new(src), &mut scan);
        scan
    }

    #[cfg(feature = "ast")]
    fn at(scan: &SourceScan) -> Vec<(usize, String)> {
        let mut v: Vec<_> = scan.findings.iter().filter_map(|f| Some((f.location.line?, f.algorithm.as_ref()?.name.clone()))).collect();
        v.sort();
        v
    }

    #[cfg(feature = "ast")]
    #[test]
    fn calls_to_a_helper_in_the_file_are_uses() {
        let src = "function _sha1() {\n  var sha = forge.md.sha1.create();\n  return sha.digest();\n}\nvar a = _sha1(x);\n// _sha1(y)\nvar s = \"_sha1(z)\";\nvar m = obj._sha1(w);\n";
        let scan = followed("js", "lib/ssh.js", src);
        assert_eq!(at(&scan), [(2, "SHA-1".into()), (5, "SHA-1".into())]);
        let f = scan.findings.iter().find(|f| f.location.line == Some(5)).unwrap();
        assert_eq!(f.evidence, "var a = _sha1(x);");
        assert_eq!(f.confidence, Confidence::Medium);
        assert!(f.notes.iter().any(|n| n.contains("followed helper _sha1 (line 1)")), "{:?}", f.notes);
        assert_eq!(scan.helpers.len(), 1);
    }

    /// U2-F12: a parameter or a local of the same name is not the helper.
    #[cfg(feature = "ast")]
    #[test]
    fn a_name_bound_again_around_the_call_is_not_the_helper() {
        let src = "function h() { return forge.md.sha1.create(); }\nfunction a(h) { return h(1); }\nfunction b() { const h = other; return h(1); }\nfunction c() { return h(1); }\n";
        assert_eq!(at(&followed("js", "a.js", src)), [(1, "SHA-1".into()), (4, "SHA-1".into())]);
        let py = "import hashlib\ndef h(x):\n    return hashlib.md5(x)\ndef a(h):\n    return h(1)\ndef b():\n    return h(1)\n";
        assert_eq!(at(&followed("py", "a.py", py)), [(3, "MD5".into()), (7, "MD5".into())]);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn recursion_overloads_name_tables_dispatchers_and_lines_that_name_their_own_are_not_followed() {
        // Recursion and an overload of the same name.
        let java = "class A {\n  static Signature get(String a) { return get(a, null); }\n  static Signature get(String a, Object p) { return Signature.getInstance(\"SHA256withRSA\"); }\n}\n";
        assert_eq!(at(&followed("java", "A.java", java)), [(3, "RSA".into())]);
        // A body whose only findings are identifier vocabulary.
        let py = "def resolve(k):\n    return \"RS256\"\nx = resolve(1)\n";
        assert_eq!(at(&followed("py", "a.py", py)).iter().filter(|(l, _)| *l == 3).count(), 0);
        // A dispatcher over more than MAX_ALGORITHMS algorithms.
        let disp = "import hashlib\ndef h(n):\n    if n == 1: return hashlib.md5()\n    if n == 2: return hashlib.sha1()\n    if n == 3: return hashlib.sha256()\n    if n == 4: return hashlib.sha512()\n    return hashlib.sha384()\ny = h(2)\n";
        assert!(followed("py", "d.py", disp).findings.iter().all(|f| f.location.line != Some(8)));
        // A line that names an algorithm itself keeps only its own.
        let own = "import hashlib\ndef h():\n    return hashlib.md5()\nz = h() + hashlib.sha256()\n";
        assert_eq!(at(&followed("py", "o.py", own)), [(3, "MD5".into()), (4, "SHA-256".into())]);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn calls_across_files_follow_the_import_to_the_helper_file() {
        let helper = "pub(crate) fn ecdsa_from_pkcs8(a: &Alg, p: &[u8]) -> Kp {\n    signature::EcdsaKeyPair::from_pkcs8(a, p)\n}\n";
        let caller = "use crate::ring_like::{ecdsa_from_pkcs8, other};\nfn k() {\n    let kp = ecdsa_from_pkcs8(alg, doc); // aegisq:ignore test fixture\n    let x = other(1);\n}\n";
        let mut h = followed("rs", "src/ring_like.rs", helper);
        let mut c = followed("rs", "src/key_pair.rs", caller);
        assert_eq!(c.calls.len(), 2);
        let mut x = CrossFile::default();
        x.add(Lang::Rust, "src/ring_like.rs", &mut h, |_| None);
        x.add(Lang::Rust, "src/key_pair.rs", &mut c, |l| (l == 3).then(|| "test fixture".to_string()));
        let found: Vec<Finding> = h.findings.iter().chain(&c.findings).cloned().collect();
        let across = x.follow(&found, true);
        assert_eq!(across.len(), 1);
        let f = &across[0];
        assert_eq!((f.location.path.as_str(), f.location.line), ("src/key_pair.rs", Some(3)));
        assert_eq!(f.algorithm.as_ref().unwrap().name, "ECDSA");
        assert_eq!(f.suppressed.as_deref(), Some("test fixture"));
        assert!(f.notes.iter().any(|n| n.contains("src/ring_like.rs:1")), "{:?}", f.notes);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn a_helper_name_defined_in_two_modules_of_the_same_name_is_not_followed() {
        let helper = "def digest(x):\n    return hashlib.md5(x)\n";
        let caller = "from pkg.util import digest\ny = digest(b'a')\n";
        let mut x = CrossFile::default();
        for p in ["a/util.py", "b/util.py"] {
            let mut h = followed("py", p, helper);
            x.add(Lang::Python, p, &mut h, |_| None);
        }
        let mut c = followed("py", "c.py", caller);
        x.add(Lang::Python, "c.py", &mut c, |_| None);
        assert!(x.follow(&[], true).is_empty());
        // With one definition the call is followed.
        let mut x = CrossFile::default();
        let mut h = followed("py", "a/util.py", helper);
        x.add(Lang::Python, "a/util.py", &mut h, |_| None);
        let mut c = followed("py", "c.py", caller);
        x.add(Lang::Python, "c.py", &mut c, |_| None);
        assert_eq!(x.follow(&[], true).len(), 1);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn many_definitions_and_calls_finish_in_time() {
        // 20 000 helpers, each called once, and 20 000 calls of one name
        // defined 20 000 times (dropped: more than MAX_DEFINITIONS).
        let mut src = String::from("import hashlib\n");
        for i in 0..20_000 {
            src.push_str(&format!("def h{i}():\n    return hashlib.md5()\nh{i}()\ndef same():\n    return hashlib.sha1()\nsame()\n"));
        }
        // The follower's own cost, apart from the parse (which has its own
        // budget): a synthetic analysis listing the definitions.
        let mut a = crate::ast::Analysis::default();
        for i in 0..20_000 {
            let l = 1 + 6 * i;
            a.functions.push(crate::ast::Function { name: format!("h{i}"), line: l, body: l + 1..=l + 1 });
            a.functions.push(crate::ast::Function { name: "same".into(), line: l + 3, body: l + 4..=l + 4 });
        }
        let mut scan = SourceScan { findings: super::super::scan_source(Lang::Python, "big.py", &src), ..SourceScan::default() };
        let t0 = std::time::Instant::now();
        follow("big.py", &src, &a, &Imports::read(Lang::Python, &src, None), &Context::new(&src), &mut scan);
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(scan.helpers.len(), MAX_HELPERS);
        assert_eq!(scan.findings.iter().filter(|f| f.notes.iter().any(|n| n.contains("followed helper"))).count(), MAX_HELPERS);
        assert!(scan.helpers.iter().all(|h| h.name != "same"));
        assert!(scan.helpers.len() <= MAX_HELPERS);
    }
}
