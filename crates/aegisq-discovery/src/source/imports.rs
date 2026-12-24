//! Imported-name resolution (DA step 5a): a name a file imports from a
//! module is matched as if it were written with the module's name in front.
//!
//! Library rules are qualified by the module a call comes from
//! (`ec.ECDSA(`, `crypto.createHash(`, `signature::ED25519`), because a bare
//! name such as `ECDSA` or `createHash` says little on its own. A file that
//! imports the name directly loses that qualifier:
//!
//! ```text
//! from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
//! key.sign(msg, ECDSA(hashes.SHA256()))        # matched as ec.ECDSA(
//!
//! const { createHash } = require("node:crypto");
//! createHash("md5")                             // matched as crypto.createHash(
//! ```
//!
//! This module reads each file's import statements into a table of local
//! names, then renders a physical line with every imported name qualified by
//! the last segment of its module path (and every module alias replaced by
//! that segment). The line's rules run on the rendered text a second time,
//! and a match counts only if it **starts in a qualifier this module put
//! there**: what the plain line already matched is not matched again, and
//! the rendered text cannot create a match anywhere else. The start of the
//! match is mapped back to the imported name in the source, so a name in a
//! comment or string literal stays inert exactly as it would unqualified.
//!
//! **Languages.** Python (`from m import a, b as c`, parenthesised lists,
//! `import a.b as c`), JavaScript and TypeScript (named, namespace and
//! default `import`s, and `require` bound to a name or destructured), and
//! Rust (`use` paths, brace groups, `as` renames). Go, Java and C# name the
//! package or class at every use already, so they need no table.
//!
//! **Not resolved** (each a documented limit, not a silent guess):
//! - names imported from a relative module with no name of its own
//!   (`from . import x`), wildcard imports and `self`/`super`/`crate`
//!   qualifiers;
//! - a name that is rebound later in the file, or shadowed in a function:
//!   the table is per file and flow-insensitive, as the import says nothing
//!   about later bindings;
//! - logical lines (multi-line calls rendered by the syntax analysis): only
//!   physical lines are qualified;
//! - the module a qualifier names is not checked against a list of crypto
//!   libraries: the rules decide what a qualified name means, as they do for
//!   code that writes the qualifier itself;
//! - project-local modules are named by their file stem; what the module
//!   defines is not read (cross-file definitions are step 5b).
//!
//! **Bounds.** At most [`MAX_NAMES`] names and aliases per file; further
//! imports are ignored.

use super::Lang;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

/// The most imported names (and module aliases) kept for one file.
pub(super) const MAX_NAMES: usize = 1024;

/// One imported name or module alias.
#[derive(Clone, Debug, PartialEq)]
struct Import {
    /// The qualifier the name is rendered with: the last segment of the
    /// module path.
    qualifier: String,
    /// The name as the module exports it (differs from the local name after
    /// `as`).
    name: String,
    /// The module path as written.
    module: String,
    /// 0-based line of the import statement.
    line: usize,
}

/// The import table of one file.
#[derive(Debug, Default)]
pub(super) struct Imports {
    /// Local name → the import that binds it.
    names: HashMap<String, Import>,
    /// Local alias of a module → the module.
    aliases: HashMap<String, Import>,
    /// 0-based lines covered by import statements, which are never
    /// rendered.
    statement_lines: HashSet<usize>,
    /// The separator between a qualifier and a name.
    sep: &'static str,
}

/// A physical line with its imported names qualified.
#[derive(Debug)]
pub(super) struct Qualified {
    pub(super) text: String,
    /// Inserted ranges of `text`, each with the byte offset (in the
    /// physical line) of the name it qualifies.
    spans: Vec<(Range<usize>, usize)>,
    /// What was resolved, for the finding's note.
    pub(super) note: String,
}

impl Qualified {
    /// The offset in the physical line of the imported name whose
    /// qualifier contains byte `s` of the rendered text, if one does.
    pub(super) fn origin(&self, s: usize) -> Option<usize> {
        self.spans.iter().find(|(r, _)| r.contains(&s)).map(|(_, o)| *o)
    }

    /// The same for a match that starts at the name after the qualifier.
    pub(super) fn qualified(&self, s: usize) -> Option<usize> {
        let dot = |r: &Range<usize>| r.end + 1 == s && self.text.as_bytes()[r.end] == b'.';
        self.spans.iter().find(|(r, _)| r.end == s || dot(r)).map(|(_, o)| *o)
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Whether `s` is a plain identifier.
fn identifier(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && is_ident_start(b[0]) && b.iter().all(|c| is_ident(*c))
}

/// Byte offsets of the line breaks of a file, to find the line of an
/// offset by binary search (one pass over the file, however many imports).
struct Lines(Vec<usize>);

impl Lines {
    fn new(text: &str) -> Lines {
        Lines(text.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i).collect())
    }

    /// 0-based line of byte `o`.
    fn of(&self, o: usize) -> usize {
        self.0.partition_point(|nl| *nl < o)
    }
}

static PY_FROM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^\n#;]+))").unwrap());
static PY_IMPORT_AS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+(\w+)").unwrap());
static JS_NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bimport\s+(?:type\s+)?(?:([\w$]+)\s*,\s*)?\{([^{}]*)\}\s*from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_NAMESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bimport\s+\*\s+as\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_DEFAULT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bimport\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_REQUIRE_NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap());
static JS_REQUIRE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap());
static RS_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]+);").unwrap());

impl Imports {
    /// Read the import statements of `text`.
    pub(super) fn read(lang: Lang, text: &str) -> Imports {
        let mut t = Imports { sep: if lang == Lang::Rust { "::" } else { "." }, ..Imports::default() };
        if !matches!(lang, Lang::Python | Lang::Js | Lang::Rust) {
            return t;
        }
        let lines = Lines::new(text);
        match lang {
            Lang::Python => t.python(text, &lines),
            Lang::Js => t.javascript(text, &lines),
            _ => t.rust(text, &lines),
        }
        t
    }

    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.aliases.is_empty()
    }

    /// The qualifier and exported name of imported local name `local`.
    pub(super) fn imported(&self, local: &str) -> Option<(&str, &str)> {
        self.names.get(local).map(|i| (i.qualifier.as_str(), i.name.as_str()))
    }

    fn full(&self) -> bool {
        self.names.len() + self.aliases.len() >= MAX_NAMES
    }

    fn statement(&mut self, lines: &Lines, r: Range<usize>) -> usize {
        let (a, b) = (lines.of(r.start), lines.of(r.end.saturating_sub(1).max(r.start)));
        self.statement_lines.extend(a..=b);
        a
    }

    fn add_name(&mut self, local: &str, name: &str, qualifier: &str, module: &str, line: usize) {
        if self.full() || !identifier(local) || !identifier(name) || !identifier(qualifier) {
            return;
        }
        let imp = Import { qualifier: qualifier.into(), name: name.into(), module: module.into(), line };
        self.names.insert(local.into(), imp);
    }

    fn add_alias(&mut self, alias: &str, qualifier: &str, module: &str, line: usize) {
        if self.full() || !identifier(alias) || !identifier(qualifier) || alias == qualifier {
            return;
        }
        let imp = Import { qualifier: qualifier.into(), name: String::new(), module: module.into(), line };
        self.aliases.insert(alias.into(), imp);
    }

    fn python(&mut self, text: &str, lines: &Lines) {
        for c in PY_FROM.captures_iter(text) {
            let m = c.get(0).unwrap();
            let line = self.statement(lines, m.range());
            let module = &c[1];
            let Some(q) = module.trim_start_matches('.').rsplit('.').next().filter(|q| !q.is_empty()) else { continue };
            let list = c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str());
            for item in list.lines().map(|l| l.split('#').next().unwrap_or("")).flat_map(|l| l.split(',')) {
                let item = item.trim().trim_end_matches('\\').trim();
                let (name, local) = match item.split_once(" as ") {
                    Some((n, l)) => (n.trim(), l.trim()),
                    None => (item, item),
                };
                self.add_name(local, name, q, module, line);
            }
        }
        for c in PY_IMPORT_AS.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            let module = &c[1];
            if let Some(q) = module.rsplit('.').next() {
                self.add_alias(&c[2], q, module, line);
            }
        }
    }

    /// The qualifier of a JavaScript module specifier: its last path
    /// segment without a `node:` scheme or file extension
    /// (`node:crypto` → `crypto`, `@noble/hashes/sha256` → `sha256`).
    fn js_qualifier(spec: &str) -> Option<&str> {
        let s = spec.strip_prefix("node:").unwrap_or(spec);
        let last = s.rsplit('/').next()?;
        let stem = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"].iter().find_map(|e| last.strip_suffix(e)).unwrap_or(last);
        identifier(stem).then_some(stem)
    }

    fn javascript(&mut self, text: &str, lines: &Lines) {
        for c in JS_NAMED.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            let module = &c[3];
            let Some(q) = Self::js_qualifier(module) else { continue };
            if let Some(d) = c.get(1) {
                self.add_alias(d.as_str(), q, module, line);
            }
            for item in c[2].split(',') {
                let item = item.trim();
                let item = item.strip_prefix("type ").unwrap_or(item).trim();
                let (name, local) = match item.split_once(" as ") {
                    Some((n, l)) => (n.trim(), l.trim()),
                    None => (item, item),
                };
                self.add_name(local, name, q, module, line);
            }
        }
        for (re, alias, spec) in [(&*JS_NAMESPACE, 1, 2), (&*JS_DEFAULT, 1, 2), (&*JS_REQUIRE, 1, 2)] {
            for c in re.captures_iter(text) {
                let line = self.statement(lines, c.get(0).unwrap().range());
                let module = &c[spec];
                if let Some(q) = Self::js_qualifier(module) {
                    self.add_alias(&c[alias], q, module, line);
                }
            }
        }
        for c in JS_REQUIRE_NAMED.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            let module = &c[2];
            let Some(q) = Self::js_qualifier(module) else { continue };
            for item in c[1].split(',') {
                let (name, local) = match item.split_once(':') {
                    Some((n, l)) => (n.trim(), l.trim()),
                    None => (item.trim(), item.trim()),
                };
                self.add_name(local, name, q, module, line);
            }
        }
    }

    fn rust(&mut self, text: &str, lines: &Lines) {
        for c in RS_USE.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            let tree: String = c[1].split_whitespace().collect::<Vec<_>>().join(" ");
            self.rust_tree(&[], &tree, line, 0);
        }
    }

    /// One `use` tree (`a::b::{c, d as e}`) under the path `prefix`.
    fn rust_tree(&mut self, prefix: &[&str], tree: &str, line: usize, depth: usize) {
        if depth > 8 {
            return;
        }
        let tree = tree.trim();
        if let Some(open) = tree.find('{') {
            let Some(inner) = tree[open + 1..].strip_suffix('}') else { return };
            let mut path: Vec<&str> = prefix.to_vec();
            path.extend(tree[..open].trim_end_matches("::").split("::").map(str::trim).filter(|s| !s.is_empty()));
            for item in split_top(inner) {
                self.rust_tree(&path, item, line, depth + 1);
            }
            return;
        }
        let (p, local) = match tree.split_once(" as ") {
            Some((p, l)) => (p.trim(), Some(l.trim())),
            None => (tree, None),
        };
        let mut path: Vec<&str> = prefix.to_vec();
        path.extend(p.split("::").map(str::trim).filter(|s| !s.is_empty()));
        let [.., q, name] = path.as_slice() else { return };
        if matches!(*q, "self" | "super" | "crate") || matches!(*name, "self" | "*" | "_") {
            return;
        }
        let module = path[..path.len() - 1].join("::");
        self.add_name(local.unwrap_or(name), name, q, &module, line);
    }

    /// `line` (0-based `idx`) with its imported names qualified, or `None`
    /// if it names none or is part of an import statement.
    pub(super) fn qualify(&self, line: &str, idx: usize) -> Option<Qualified> {
        if self.is_empty() || self.statement_lines.contains(&idx) {
            return None;
        }
        let b = line.as_bytes();
        let sep = self.sep.as_bytes();
        let mut out = String::with_capacity(line.len() + 32);
        let mut spans = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let (mut i, mut copied) = (0, 0);
        while i < b.len() {
            if !is_ident_start(b[i]) || (i > 0 && is_ident(b[i - 1])) {
                i += 1;
                continue;
            }
            let start = i;
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
            let word = &line[start..i];
            // Already qualified (`x.ECDSA`, `a::B`): leave it.
            if line[..start].ends_with('.') || line[..start].ends_with("::") {
                continue;
            }
            // A module alias is replaced where it qualifies something; an
            // imported name is qualified wherever it stands. The span a
            // match may start in is the inserted qualifier, and the name too
            // when the import renamed it (`ED25519 as Ed`).
            let (text, span_len, imp) = match (self.aliases.get(word), self.names.get(word)) {
                (Some(imp), _) if b[i..].starts_with(sep) => (imp.qualifier.clone(), imp.qualifier.len(), imp),
                (_, Some(imp)) => {
                    let text = format!("{}{}{}", imp.qualifier, self.sep, imp.name);
                    let len = if imp.name == word { imp.qualifier.len() + self.sep.len() } else { text.len() };
                    (text, len, imp)
                }
                _ => continue,
            };
            out.push_str(&line[copied..start]);
            let at = out.len();
            out.push_str(&text);
            spans.push((at..at + span_len, start));
            copied = i;
            let what = if imp.name.is_empty() {
                format!("{word} = module {} (line {})", imp.module, imp.line + 1)
            } else {
                format!("{word} = {}{}{} (line {})", imp.module, self.sep, imp.name, imp.line + 1)
            };
            if !notes.contains(&what) {
                notes.push(what);
            }
        }
        if spans.is_empty() {
            return None;
        }
        out.push_str(&line[copied..]);
        Some(Qualified { text: out, spans, note: format!("resolved imported name {}", notes.join(", ")) })
    }
}

/// Split a brace group's contents at top-level commas.
fn split_top(s: &str) -> Vec<&str> {
    let (mut depth, mut from, mut out) = (0usize, 0, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out.into_iter().map(str::trim).filter(|s| !s.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(lang: Lang, src: &str, line: usize) -> Option<String> {
        let t = Imports::read(lang, src);
        t.qualify(src.lines().nth(line).unwrap(), line).map(|q| q.text)
    }

    #[test]
    fn python_from_imports_and_aliases() {
        let src = "from cryptography.hazmat.primitives.asymmetric.ec import (\n    ECDSA,  # sig\n    SECP256R1 as Curve,\n)\nimport hashlib as hl\nsig = k.sign(m, ECDSA(h))\nc = Curve()\nd = hl.md5(x)\ny = obj.ECDSA(z)\n";
        assert_eq!(q(Lang::Python, src, 5).as_deref(), Some("sig = k.sign(m, ec.ECDSA(h))"));
        assert_eq!(q(Lang::Python, src, 6).as_deref(), Some("c = ec.SECP256R1()"));
        assert_eq!(q(Lang::Python, src, 7).as_deref(), Some("d = hashlib.md5(x)"));
        assert_eq!(q(Lang::Python, src, 8), None, "an attribute is not an imported name");
        assert_eq!(q(Lang::Python, src, 1), None, "import statements are not rendered");
    }

    #[test]
    fn python_relative_and_wildcard_imports_are_skipped() {
        let src = "from . import utils\nfrom .ec import *\nutils.x()\n";
        let t = Imports::read(Lang::Python, src);
        assert!(t.names.is_empty() && t.aliases.is_empty(), "{t:?}");
    }

    #[test]
    fn javascript_imports_and_requires() {
        let src = "import { createHash as h, type X } from 'node:crypto';\nimport * as nc from \"crypto\";\nconst { createHmac, randomBytes: rb } = require('crypto');\nconst cr = require('node:crypto');\nh('md5');\nnc.createCipheriv(a);\ncreateHmac('sha1', k);\ncr.createHash('sha1');\n";
        assert_eq!(q(Lang::Js, src, 4).as_deref(), Some("crypto.createHash('md5');"));
        assert_eq!(q(Lang::Js, src, 5).as_deref(), Some("crypto.createCipheriv(a);"));
        assert_eq!(q(Lang::Js, src, 6).as_deref(), Some("crypto.createHmac('sha1', k);"));
        assert_eq!(q(Lang::Js, src, 7).as_deref(), Some("crypto.createHash('sha1');"));
        assert_eq!(Imports::js_qualifier("@noble/hashes/sha256.js"), Some("sha256"));
        assert_eq!(Imports::js_qualifier("crypto-js"), None);
    }

    #[test]
    fn rust_use_trees() {
        let src = "use ring::signature::{self, EcdsaKeyPair, ED25519 as Ed};\nuse ring::{agreement::{X25519, ECDH_P256}, rand};\nuse super::Bar;\nlet k = EcdsaKeyPair::generate_pkcs8(a, r);\nlet a = &Ed;\nlet x = (X25519, ECDH_P256);\n";
        assert_eq!(
            q(Lang::Rust, src, 3).as_deref(),
            Some("let k = signature::EcdsaKeyPair::generate_pkcs8(a, r);"),
            "a type used as a path head"
        );
        assert_eq!(q(Lang::Rust, src, 4).as_deref(), Some("let a = &signature::ED25519;"));
        assert_eq!(q(Lang::Rust, src, 5).as_deref(), Some("let x = (agreement::X25519, agreement::ECDH_P256);"));
        let t = Imports::read(Lang::Rust, src);
        assert!(!t.names.contains_key("self"));
        assert_eq!(t.names["rand"].qualifier, "ring");
        assert!(!t.names.contains_key("Bar"), "a super:: qualifier names no module");
    }

    #[test]
    fn origins_map_back_to_the_name() {
        let src = "from x.ec import ECDSA\na = ECDSA(1)\n";
        let t = Imports::read(Lang::Python, src);
        let r = t.qualify("a = ECDSA(1)", 1).unwrap();
        assert_eq!(r.text, "a = ec.ECDSA(1)");
        assert_eq!(r.origin(4), Some(4));
        assert_eq!(r.origin(6), Some(4));
        assert_eq!(r.origin(7), None, "the name itself is not inserted text");
        let r = Imports::read(Lang::Python, "from x.ec import ECDSA as E\na = E(1)\n").qualify("a = E(1)", 1).unwrap();
        assert_eq!(r.origin(7), Some(4), "a renamed name is part of the inserted text");
        assert!(r.note.contains("x.ec.ECDSA (line 1)"), "{}", r.note);
    }

    #[test]
    fn names_are_capped() {
        let mut src = String::from("from m.ec import (");
        for i in 0..MAX_NAMES + 10 {
            src.push_str(&format!("n{i}, "));
        }
        src.push_str(")\n");
        let t = Imports::read(Lang::Python, &src);
        assert_eq!(t.names.len(), MAX_NAMES);
    }

    #[test]
    fn other_languages_have_no_table() {
        assert!(Imports::read(Lang::Go, "import \"crypto/md5\"\n").is_empty());
        assert!(Imports::read(Lang::Jvm, "import javax.crypto.Cipher;\n").is_empty());
    }

    #[test]
    fn many_imports_are_read_in_linear_time() {
        let src = "from m.ec import a\n".repeat(200_000);
        let t0 = std::time::Instant::now();
        let t = Imports::read(Lang::Python, &src);
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(t.statement_lines.len(), 200_000);
        assert_eq!(t.names["a"].line, 199_999);
    }
}
