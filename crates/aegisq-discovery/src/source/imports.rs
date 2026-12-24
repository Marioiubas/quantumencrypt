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
//! `import a.b as c, d as e`, also after a `;` or `:` on a line), JavaScript and
//! TypeScript (named, namespace and default `import`s, and `require` or
//! `await import` bound to a name or destructured), Rust (`use` paths, brace
//! groups, `as` renames), Go (`import md "crypto/md5"`), Kotlin
//! (`import java.security.MessageDigest as MD`) and C#
//! (`using H = System.Security.Cryptography.MD5;`). An import that keeps the
//! package's or class's own name needs no entry in the last three: every use
//! names it already. A Go dot import and a C# `using static` bring in names
//! without saying which: those of a fixed list of cryptographic packages and
//! classes are known ([`GO_DOT`], [`CS_STATIC`]).
//!
//! C#'s target-typed `RSACng r = new(1024)` is read here as well: it names its
//! class in the declaration, as a renaming import names it elsewhere.
//!
//! **Not resolved** (each a documented limit, not a silent guess):
//! - names imported from a relative module with no name of its own
//!   (`from . import x`), wildcard imports and `self`/`super`/`crate`
//!   qualifiers;
//! - a name that is rebound later in the file, or shadowed in a function:
//!   the table is per file and flow-insensitive, as the import says nothing
//!   about later bindings;
//! - a target-typed `new(…)` whose class is not in a declaration on the same
//!   line (a return value, an argument);
//! - the module a qualifier names is not checked against a list of crypto
//!   libraries: the rules decide what a qualified name means, as they do for
//!   code that writes the qualifier itself;
//! - project-local modules are named by their file stem; what the module
//!   defines is not read (cross-file definitions are step 5b).
//!
//! **Bounds.** At most [`MAX_NAMES`] names and aliases per file. Every statement is read once, however it goes on. A
//! short name can stand for a long one, so the qualified lines of a file may
//! hold at most twice its size and [`MAX_QUALIFIED`] more; past that the rest is
//! not qualified. A file that reaches either bound counts as not fully analysed
//! ([`Imports::ran_out`]).

use super::{lexical, Lang};
use regex::Regex;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

/// The most imported names (and module aliases) kept for one file.
pub(super) const MAX_NAMES: usize = 1024;
/// What the qualified lines of a file may hold besides twice its size.
const MAX_QUALIFIED: usize = 256 * 1024;
/// The longest name that is kept. No library has one near it.
const MAX_IDENTIFIER: usize = 256;
/// The most segments of a module path that are kept, from its end.
const MAX_SEGMENTS: usize = 8;
/// The most names a note lists.
const MAX_NOTED: usize = 8;

/// The names that Go code uses bare after a dot import of a package.
const GO_DOT: &[(&str, &[&str])] = &[
    ("md4", &["New"]),
    ("md5", &["New", "Sum"]),
    ("sha1", &["New", "Sum"]),
    ("ripemd160", &["New"]),
    ("des", &["NewCipher", "NewTripleDESCipher"]),
    ("rc4", &["NewCipher"]),
    ("aes", &["NewCipher"]),
    (
        "rsa",
        &[
            "GenerateKey",
            "SignPKCS1v15",
            "SignPSS",
            "VerifyPKCS1v15",
            "VerifyPSS",
            "EncryptOAEP",
            "EncryptPKCS1v15",
            "DecryptOAEP",
            "DecryptPKCS1v15",
        ],
    ),
    ("ecdsa", &["GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1"]),
    ("ed25519", &["GenerateKey", "Sign", "NewKeyFromSeed", "Verify", "VerifyWithOptions"]),
    ("ecdh", &["X25519", "P256", "P384", "P521"]),
    ("sha256", &["New", "New224", "Sum224", "Sum256"]),
    ("sha512", &["New", "New384", "Sum384", "Sum512"]),
];

/// The names that C# code uses bare after `using static` of a class.
const CS_STATIC: &[(&str, &[&str])] = &[
    ("MD5", &["Create", "HashData"]),
    ("SHA1", &["Create", "HashData"]),
    ("SHA256", &["Create", "HashData"]),
    ("SHA384", &["Create", "HashData"]),
    ("SHA512", &["Create", "HashData"]),
    ("HMACMD5", &["HashData"]),
    ("HMACSHA1", &["HashData"]),
    ("DES", &["Create"]),
    ("TripleDES", &["Create"]),
    ("RC2", &["Create"]),
    ("Aes", &["Create"]),
    ("RSA", &["Create"]),
    ("DSA", &["Create"]),
    ("ECDsa", &["Create"]),
    ("ECDiffieHellman", &["Create"]),
];

/// One imported name or module alias.
#[derive(Clone, Debug, PartialEq)]
struct Import {
    /// The qualifier the name is rendered with: the last segment of the
    /// module path. Empty for a C# alias, which stands for the class itself.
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
#[derive(Debug)]
pub(super) struct Imports {
    lang: Lang,
    /// Local name → the import that binds it.
    names: HashMap<String, Import>,
    /// Local alias of a module → the module.
    aliases: HashMap<String, Import>,
    /// The parts of 0-based lines that import statements cover, which are
    /// never rendered.
    statement_lines: HashMap<usize, Vec<Range<usize>>>,
    /// The separator between a qualifier and a name.
    sep: &'static str,
    /// How many bytes the qualified lines may still hold.
    spare: Cell<usize>,
    /// Whether that was not enough, or there were too many names.
    ran_out: Cell<bool>,
}

/// A line with its imported names qualified, and its calls in one piece
/// ([`lexical::tight`]).
#[derive(Debug)]
pub(super) struct Qualified {
    pub(super) text: String,
    /// Inserted ranges of `text`, in order, each with the byte offset (in the
    /// physical line) of the name it qualifies.
    spans: Vec<(Range<usize>, usize)>,
    /// What was resolved, for the finding's note.
    pub(super) note: String,
}

impl Qualified {
    /// The offset in the physical line of the imported name whose
    /// qualifier contains byte `s` of the rendered text, if one does.
    pub(super) fn origin(&self, s: usize) -> Option<usize> {
        let i = self.spans.partition_point(|(r, _)| r.end <= s);
        self.spans.get(i).filter(|(r, _)| r.start <= s).map(|(_, o)| *o)
    }

    /// The offset in the line as written of the imported name that a match
    /// starting at byte `s` belongs to, if it belongs to one.
    pub(super) fn place(&self, s: usize) -> Option<usize> {
        self.origin(s).or_else(|| self.qualified(s))
    }

    /// The same as [`Self::origin`] for a match that starts at the name after the
    /// qualifier.
    fn qualified(&self, s: usize) -> Option<usize> {
        let dot = |r: &Range<usize>| r.end + 1 == s && self.text.as_bytes()[r.end] == b'.';
        let i = self.spans.partition_point(|(r, _)| r.end <= s).checked_sub(1)?;
        self.spans.get(i).filter(|(r, _)| r.end == s || dot(r)).map(|(_, o)| *o)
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
    !b.is_empty() && b.len() <= MAX_IDENTIFIER && is_ident_start(b[0]) && b.iter().all(|c| is_ident(*c))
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

    /// Where 0-based line `n` starts.
    fn start(&self, n: usize) -> usize {
        n.checked_sub(1).and_then(|n| self.0.get(n)).map_or(0, |nl| nl + 1)
    }
}

/// Reads the parts of an import statement, one after another and each once: a
/// regular expression for a whole statement can look at the rest of the file for
/// every `from a import (`.
struct Reader<'a> {
    lang: Lang,
    text: &'a str,
    at: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.text.as_bytes()[self.at..]
    }

    /// Skip spaces and comments, also over line breaks if `lines`.
    fn skip(&mut self, lines: bool) {
        loop {
            let rest = self.rest();
            let line = || rest.iter().position(|c| *c == b'\n').unwrap_or(rest.len());
            self.at += match rest {
                [b' ' | b'\t' | b'\r', ..] => 1,
                [b'\n', ..] if lines => 1,
                [b'\\', b'\n', ..] if self.lang == Lang::Python => 2,
                [b'#', ..] if self.lang == Lang::Python && lines => line(),
                [b'/', b'/', ..] if self.lang == Lang::Go && lines => line(),
                _ => return,
            };
        }
    }

    /// The longest run of bytes that `of` accepts.
    fn run(&mut self, of: impl Fn(u8) -> bool) -> &'a str {
        let from = self.at;
        self.at += self.rest().iter().take_while(|c| of(**c)).count();
        &self.text[from..self.at]
    }

    fn word(&mut self) -> &'a str {
        self.run(|c| is_ident(c) || c >= 0x80)
    }

    fn path(&mut self) -> &'a str {
        self.run(|c| is_ident(c) || c >= 0x80 || c == b'.')
    }

    fn take(&mut self, c: u8) -> bool {
        let found = self.rest().first() == Some(&c);
        self.at += usize::from(found);
        found
    }

    /// `keyword`, as a word of its own.
    fn keyword(&mut self, keyword: &str) -> bool {
        let from = self.at;
        let found = self.word() == keyword;
        if !found {
            self.at = from;
        }
        found
    }
}

static PY_HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)(?:^|[;:])[ \t]*(?P<kind>from|import)\b").unwrap());
static GO_HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*import\b").unwrap());
static KT_IMPORT_AS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+(\w+)").unwrap());
static CS_USING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:global[ \t]+)?using[ \t]+(?:static[ \t]+(?:global::)?([\w.]+)|(\w+)[ \t]*=[ \t]*(?:global::)?([\w.]+))[ \t]*;",
    )
    .unwrap()
});
/// What stands before the `new` of a target-typed creation: `RSACng r = `,
/// `private RSACng Key { get; } = `, `RSACng Make() => `.
static CS_DECLARED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^\w.])(?:\w+(?:\.|::))*(\w+)\??\s+\w+\s*(?:\([^()]*\)\s*|\{[^{}]*\}\s*)?=>?\s*$").unwrap());
static JS_NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bimport\s+(?:type\s+)?(?:([\w$]+)\s*,\s*)?\{([^{}]*)\}\s*from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_NAMESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bimport\s+\*\s+as\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_DEFAULT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bimport\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_REQUIRE_NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(?:require|await\s+import)\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap()
});
static JS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\b(?:const|let|var|import)\s+|,\s*)([\w$]+)\s*=\s*(?:require|await\s+import)\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap()
});
static RS_USE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)(?:^|[;{}])[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]+);").unwrap());

impl Imports {
    /// Read the import statements of `text`.
    pub(super) fn read(lang: Lang, text: &str) -> Imports {
        let mut t = Imports {
            lang,
            names: HashMap::new(),
            aliases: HashMap::new(),
            statement_lines: HashMap::new(),
            sep: if lang == Lang::Rust { "::" } else { "." },
            spare: Cell::new(2 * text.len() + MAX_QUALIFIED),
            ran_out: Cell::new(false),
        };
        let lines = match lang {
            Lang::Python | Lang::Js | Lang::Rust | Lang::Go | Lang::Jvm | Lang::CSharp => Lines::new(text),
            _ => return t,
        };
        match lang {
            Lang::Python => t.python(text, &lines),
            Lang::Js => t.javascript(text, &lines),
            Lang::Go => t.go(text, &lines),
            Lang::Jvm => t.kotlin(text, &lines),
            Lang::CSharp => t.csharp(text, &lines),
            _ => t.rust(text, &lines),
        }
        t
    }

    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.aliases.is_empty()
    }

    /// Whether some names or lines were left out, because there were too many
    /// names or the lines had grown too much.
    pub(super) fn ran_out(&self) -> bool {
        self.ran_out.get()
    }

    /// The qualifier and exported name of imported local name `local`.
    pub(super) fn imported(&self, local: &str) -> Option<(&str, &str)> {
        self.names.get(local).map(|i| (i.qualifier.as_str(), i.name.as_str()))
    }

    /// Whether there is room for no other name; the file is then not
    /// followed in full.
    fn full(&self) -> bool {
        let full = self.names.len() + self.aliases.len() >= MAX_NAMES;
        if full {
            self.ran_out.set(true);
        }
        full
    }

    /// Record the statement at bytes `r`, and return its first line.
    fn statement(&mut self, lines: &Lines, r: Range<usize>) -> usize {
        let (a, b) = (lines.of(r.start), lines.of(r.end.saturating_sub(1).max(r.start)));
        for n in a..=b {
            let start = lines.start(n);
            let end = if n == b { r.end - start } else { usize::MAX };
            self.statement_lines.entry(n).or_default().push(r.start.saturating_sub(start)..end);
        }
        a
    }

    fn add_name(&mut self, local: &str, name: &str, qualifier: &str, module: &str, line: usize) {
        let qualified = identifier(qualifier) || (qualifier.is_empty() && self.lang == Lang::CSharp);
        if self.full() || !identifier(local) || !identifier(name) || !qualified {
            return;
        }
        let imp = Import { qualifier: qualifier.into(), name: name.into(), module: shown(module).into(), line };
        self.names.insert(local.into(), imp);
    }

    fn add_alias(&mut self, alias: &str, qualifier: &str, module: &str, line: usize) {
        if self.full() || !identifier(alias) || !identifier(qualifier) || alias == qualifier {
            return;
        }
        let imp = Import { qualifier: qualifier.into(), name: String::new(), module: shown(module).into(), line };
        self.aliases.insert(alias.into(), imp);
    }

    fn python(&mut self, text: &str, lines: &Lines) {
        let mut done = 0;
        for c in PY_HEAD.captures_iter(text) {
            let kind = c.name("kind").expect("in every match");
            if kind.start() < done {
                continue;
            }
            let mut r = Reader { lang: Lang::Python, text, at: kind.end() };
            r.skip(false);
            let line = lines.of(kind.start());
            if kind.as_str() == "import" {
                loop {
                    let module = r.path();
                    r.skip(false);
                    if r.keyword("as") {
                        r.skip(false);
                        let alias = r.word();
                        if let Some(q) = module.rsplit('.').next() {
                            self.add_alias(alias, q, module, line);
                        }
                        r.skip(false);
                    }
                    if module.is_empty() || !r.take(b',') {
                        break;
                    }
                    r.skip(false);
                }
            } else {
                let module = r.path();
                r.skip(false);
                if !r.keyword("import") {
                    continue;
                }
                r.skip(false);
                let list = r.take(b'(');
                let q = module.trim_start_matches('.').rsplit('.').next().unwrap_or("");
                loop {
                    r.skip(list);
                    let name = r.word();
                    r.skip(list);
                    let local = if r.keyword("as") {
                        r.skip(list);
                        r.word()
                    } else {
                        name
                    };
                    self.add_name(local, name, q, module, line);
                    r.skip(list);
                    if name.is_empty() || !r.take(b',') {
                        break;
                    }
                }
                if list {
                    r.take(b')');
                }
            }
            done = r.at;
            self.statement(lines, kind.start()..r.at);
        }
    }

    /// `import md "crypto/md5"`, alone or in a list.
    fn go(&mut self, text: &str, lines: &Lines) {
        for m in GO_HEAD.find_iter(text) {
            let mut r = Reader { lang: Lang::Go, text, at: m.end() };
            r.skip(false);
            let list = r.take(b'(');
            loop {
                r.skip(list);
                let start = r.at;
                let dot = r.take(b'.');
                let name = r.word();
                r.skip(false);
                let quote = match r.rest().first() {
                    Some(q @ (b'"' | b'`')) => *q,
                    _ => break,
                };
                r.at += 1;
                let path = r.run(|c| c != quote && c != b'\n');
                if !r.take(quote) {
                    break;
                }
                // `math/rand/v2` is package `rand`.
                let mut segments = path.rsplit('/').filter(|s| !s.strip_prefix('v').is_some_and(|v| v.bytes().all(|c| c.is_ascii_digit())));
                let package = segments.next().unwrap_or("");
                let line = self.statement(lines, start..r.at);
                if dot {
                    for name in GO_DOT.iter().filter(|(p, _)| *p == package).flat_map(|(_, names)| *names) {
                        self.add_name(name, name, package, path, line);
                    }
                } else if !name.is_empty() {
                    self.add_alias(name, package, path, line);
                }
                r.skip(false);
                if !list {
                    break;
                }
                r.take(b';');
            }
        }
    }

    fn kotlin(&mut self, text: &str, lines: &Lines) {
        for c in KT_IMPORT_AS.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            if let Some((module, name)) = c[1].rsplit_once('.') {
                self.add_name(&c[2], name, module.rsplit('.').next().unwrap_or(""), module, line);
            }
        }
    }

    fn csharp(&mut self, text: &str, lines: &Lines) {
        for c in CS_USING.captures_iter(text) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            if let Some(class) = c.get(1) {
                let name = class.as_str().rsplit('.').next().unwrap_or("");
                for member in CS_STATIC.iter().filter(|(n, _)| *n == name).flat_map(|(_, members)| *members) {
                    self.add_name(member, member, name, class.as_str(), line);
                }
            } else if let Some((module, name)) = c[3].rsplit_once('.') {
                if c[2] != *name {
                    self.add_name(&c[2], name, "", module, line);
                }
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
            // A path can be as long as the file, and every item has it.
            path.drain(..path.len().saturating_sub(MAX_SEGMENTS));
            if path.iter().any(|s| s.len() > MAX_IDENTIFIER) {
                return;
            }
            for item in split_top(inner) {
                if self.full() {
                    return;
                }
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
        let module = path[path.len().saturating_sub(MAX_SEGMENTS + 1)..path.len() - 1].join("::");
        self.add_name(local.unwrap_or(name), name, q, &module, line);
    }

    /// `line` (0-based `idx`) with its imported names qualified, or `None`
    /// if it names none outside its import statements.
    pub(super) fn qualify(&self, line: &str, idx: usize) -> Option<Qualified> {
        self.render(line, self.statement_lines.get(&idx).map_or(&[], Vec::as_slice))
    }

    /// The same for a call that was rendered as one line.
    pub(super) fn qualify_call(&self, text: &str) -> Option<Qualified> {
        self.render(text, &[])
    }

    fn render(&self, line: &str, statements: &[Range<usize>]) -> Option<Qualified> {
        if self.is_empty() && self.lang != Lang::CSharp {
            return None;
        }
        let tight = lexical::tight(self.lang, line);
        let line: &str = &tight.text;
        let b = line.as_bytes();
        let sep = self.sep.as_bytes();
        let mut out = String::new();
        let mut spans = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let mut noted: HashSet<&str> = HashSet::new();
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
            if (line[..start].ends_with('.') && !line[..start].ends_with("..")) || line[..start].ends_with("::") {
                continue;
            }
            let created =
                (self.lang == Lang::CSharp && word == "new" && b.get(i) == Some(&b'(')).then(|| declared(&line[..start])).flatten();
            // A module alias is replaced where it qualifies something; an
            // imported name is qualified wherever it stands. The span a
            // match may start in is the inserted qualifier, and the name too
            // when the import renamed it (`ED25519 as Ed`).
            let (text, span_len, imp) = match (self.aliases.get(word), self.names.get(word)) {
                _ if created.is_some() => {
                    let text = format!("new {}", created.unwrap_or(""));
                    let len = text.len();
                    (text, len, None)
                }
                (Some(imp), _) if b[i..].starts_with(sep) => (imp.qualifier.clone(), imp.qualifier.len(), Some(imp)),
                (_, Some(imp)) if imp.qualifier.is_empty() => (imp.name.clone(), imp.name.len(), Some(imp)),
                (_, Some(imp)) => {
                    let text = format!("{}{}{}", imp.qualifier, self.sep, imp.name);
                    let len = if imp.name == word { imp.qualifier.len() + self.sep.len() } else { text.len() };
                    (text, len, Some(imp))
                }
                _ => continue,
            };
            let from = tight.origin(start);
            if statements.iter().any(|r| r.contains(&from)) {
                continue;
            }
            // C#'s `new H()` is one name for the rules.
            let new = (self.lang == Lang::CSharp).then(|| line[copied..start].trim_end()).filter(|l| l.ends_with("new"));
            let lead = new.map_or(0, |l| start - copied - l.len() + 3);
            out.push_str(&line[copied..start]);
            let at = out.len();
            out.push_str(&text);
            spans.push((at - lead..at + span_len, tight.origin(start - lead)));
            copied = i;
            if out.len() > self.spare.get() {
                break;
            }
            if !noted.insert(word) {
                continue;
            }
            if notes.len() == MAX_NOTED {
                notes.push("and more".into());
            } else if notes.len() < MAX_NOTED {
                notes.push(match imp {
                    None => format!("new(...) = {text}(...)"),
                    Some(imp) if imp.name.is_empty() => format!("{word} = module {} (line {})", imp.module, imp.line + 1),
                    Some(imp) => format!("{word} = {}{}{} (line {})", imp.module, self.sep, imp.name, imp.line + 1),
                });
            }
        }
        if spans.is_empty() {
            return None;
        }
        out.push_str(&line[copied..]);
        // A short name can stand for a long one on every line.
        match self.spare.get().checked_sub(out.len()) {
            Some(left) => self.spare.set(left),
            None => {
                self.spare.set(0);
                self.ran_out.set(true);
                return None;
            }
        }
        Some(Qualified { text: out, spans, note: format!("resolved imported name {}", notes.join(", ")) })
    }
}

/// The class that a declaration ending in `before` gives a target-typed
/// `new(…)` after it.
fn declared(before: &str) -> Option<&str> {
    let mut from = before.len().saturating_sub(MAX_IDENTIFIER);
    while !before.is_char_boundary(from) {
        from += 1;
    }
    let class = CS_DECLARED.captures(&before[from..])?.get(1)?.as_str();
    identifier(class).then_some(class)
}

/// The end of module path `module` that notes show.
fn shown(module: &str) -> &str {
    let mut from = module.len().saturating_sub(MAX_IDENTIFIER);
    while !module.is_char_boundary(from) {
        from += 1;
    }
    &module[from..]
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
        assert!(t.ran_out(), "the names left out are counted");
    }

    /// U2b-3: a statement is read once, whether it ends or not, and a long
    /// path is not copied for each name.
    #[test]
    fn statements_that_do_not_end_are_read_in_linear_time() {
        let sources = [
            (Lang::Python, "from a import (\n".repeat(130_000)),
            (Lang::Python, "from a import (".repeat(130_000)),
            (Lang::Python, format!("import {}", "a,".repeat(1_000_000))),
            (Lang::Rust, format!("use {}{{{}}};", "a::".repeat(300_000), "b,".repeat(500_000))),
            (Lang::Go, "import (\n".repeat(200_000)),
            (Lang::Js, "import {".repeat(200_000)),
            (Lang::CSharp, "using H = ".repeat(200_000)),
        ];
        for (lang, src) in sources {
            let t0 = std::time::Instant::now();
            let t = Imports::read(lang, &src);
            assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{lang:?} {:?}: {:?}", &src[..12], t0.elapsed());
            assert!(t.names.len() <= MAX_NAMES);
        }
    }

    /// Only the statement is left as it is, not the code after it.
    #[test]
    fn code_on_the_line_of_an_import_is_qualified() {
        let src = "from hashlib import md5; md5(x)\n";
        let q = Imports::read(Lang::Python, src).qualify(src.trim_end(), 0).unwrap();
        assert_eq!(q.text, "from hashlib import md5;hashlib.md5(x)".replace(";h", "; h"));
        assert_eq!(q.origin(25), Some(25));
        let src = "from hashlib import (md5,  # not )\n    sha1 as s, )\n";
        let t = Imports::read(Lang::Python, src);
        assert_eq!((t.imported("md5"), t.imported("s")), (Some(("hashlib", "md5")), Some(("hashlib", "sha1"))));
    }

    #[test]
    fn a_target_typed_new_gets_the_class_of_its_declaration() {
        let t = Imports::read(Lang::CSharp, "");
        let text = |line: &str| t.qualify(line, 0).map(|q| q.text);
        assert_eq!(text("RSACng r = new(1024);").as_deref(), Some("RSACng r = new RSACng(1024);"));
        assert_eq!(text("Sys.X.RSACng? K { get; } = new (1024);").as_deref(), Some("Sys.X.RSACng? K { get; } = new RSACng(1024);"));
        assert_eq!(text("r = new(1024);"), None);
        assert_eq!(text("Use(new(1024));"), None);
    }

    #[test]
    fn other_languages_have_no_table() {
        assert!(Imports::read(Lang::Go, "import \"crypto/md5\"\n").is_empty());
        assert!(Imports::read(Lang::Go, "import _ \"crypto/md5\"\n").imported("_").is_none());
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
