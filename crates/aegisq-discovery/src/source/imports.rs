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
//! An import statement in a comment, a string or a docstring imports nothing
//! ([`code_of`]): they are blanked before the statements are looked for, as the
//! syntax analysis tells them apart or, without it, as [`lexical::texts`] does.
//!
//! **A name that is imported more than once** keeps every reading, as in
//! `try: from hashlib import md5` / `except ImportError: from md5 import new as
//! md5`: which one runs is not known here, so a line that uses the name is
//! rendered once for each of them ([`Imports::qualify`]), up to
//! [`MAX_READINGS`]; a name with more counts as not fully followed.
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
//! - a name that Python reads as another one ([`has_other_form`]), or one outside
//!   ASCII in a file with a letter that has two spellings ([`has_two_forms`]):
//!   the file counts as not fully analysed, and the name is followed as it is
//!   written. A letter of another form in a use alone
//!   (`hashlib.\u{ff4d}d5` after `import hashlib`) is read as another name;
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
//! **Bounds.** At most [`MAX_NAMES`] names and aliases per file. Every
//! statement is read once, however it goes on. A short name can stand for a
//! long one, so the qualified lines of a file may hold at most twice its size
//! and [`MAX_QUALIFIED`] more; past that the rest is not qualified. A file that reaches either bound counts as not fully analysed
//! ([`Imports::ran_out`]).

use super::{lexical, Lang};
use regex::Regex;
use std::borrow::Cow;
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
/// The most different imports that are kept of one name.
const MAX_READINGS: usize = 8;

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
    /// Local name → the imports that bind it, each once.
    names: HashMap<String, Vec<Import>>,
    /// Local alias of a module → the modules it stands for, each once.
    aliases: HashMap<String, Vec<Import>>,
    /// How many imports `names` and `aliases` hold.
    kept: usize,
    /// The parts of 0-based lines that import statements cover, in order and
    /// apart from each other, which are never rendered.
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

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Whether `c` can be in a name: a letter, a digit or a mark of any script.
fn in_name(c: char) -> bool {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w").expect("compiles"));
    match u8::try_from(c) {
        Ok(b) if b.is_ascii() => is_ident(b),
        _ => c.is_alphanumeric() || WORD.is_match(c.encode_utf8(&mut [0; 4])),
    }
}

/// Where the name that starts at `from` ends, `from` itself if none does. It is
/// asked for every name of every line, so ASCII is read byte by byte.
fn name_end(line: &str, from: usize) -> usize {
    let b = line.as_bytes();
    let mut i = from;
    while i < b.len() {
        if b[i].is_ascii() {
            if !is_ident(b[i]) {
                break;
            }
            i += 1;
        } else {
            match line[i..].chars().next() {
                Some(c) if in_name(c) => i += c.len_utf8(),
                _ => break,
            }
        }
    }
    i
}

/// Where the next name at or after `from` starts, the end of the line if there
/// is none.
fn name_start(line: &str, from: usize) -> usize {
    let b = line.as_bytes();
    let mut i = from;
    while i < b.len() {
        if b[i].is_ascii() {
            if is_ident(b[i]) {
                break;
            }
            i += 1;
        } else {
            match line[i..].chars().next() {
                Some(c) if !in_name(c) => i += c.len_utf8(),
                _ => break,
            }
        }
    }
    i
}

/// Whether `s` is a plain identifier.
fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_IDENTIFIER && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(in_name)
}

/// Whether `s` is a name that code can use and that is not followed: it is too
/// long, or has a character that no name is known to have.
fn unfollowed(s: &str) -> bool {
    !s.is_empty() && !identifier(s) && s.chars().all(|c| !c.is_ascii() || in_name(c))
}

/// Whether Python can read `s` as another name, in ASCII: it takes `\u{ff4d}d5`,
/// with a letter of full width, for `md5`.
fn has_other_form(s: &str) -> bool {
    // The blocks with letters and digits that have an ASCII form.
    let other = |c: char| {
        matches!(u32::from(c), 0xaa | 0xba | 0x132..=0x133 | 0x17f | 0x1c4..=0x1cc | 0x1f1..=0x1f3 | 0x2b0..=0x2b8 | 0x2e0..=0x2e4
            | 0x1d2c..=0x1dbf | 0x2070..=0x218b | 0x2c7c..=0x2c7d | 0xfb00..=0xfb06 | 0xff00..=0xffef | 0x1d400..=0x1d7ff
            | 0x1fbf0..=0x1fbf9)
    };
    s.chars().any(other)
}

/// Whether `text` has a character for which Unicode has another spelling: Python
/// takes `é` and `e` with an accent after it for one letter. Every mark counts,
/// and every block with letters that stand for others.
fn has_two_forms(text: &str) -> bool {
    static MARK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\p{M}").expect("compiles"));
    let other = |c: char| {
        matches!(u32::from(c), 0x374 | 0x37e | 0x387 | 0x1100..=0x11ff | 0x1f00..=0x1fff | 0x3130..=0x318f | 0x3200..=0x33ff
            | 0xa960..=0xa97f | 0xd7b0..=0xd7ff | 0xf900..=0xfdff | 0xfe70..=0xfefe | 0x2f800..=0x2fa1f)
    };
    has_other_form(text) || text.chars().any(other) || MARK.is_match(text)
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
                [b'\\', b'\r', b'\n', ..] if self.lang == Lang::Python => 3,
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

/// What can stand before the first word of a line: any white space, a form feed
/// for one, and a byte-order mark, which files that were joined have inside.
macro_rules! lead {
    () => {
        r"[\s\x{feff}&&[^\n]]*"
    };
}
static PY_HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(concat!(r"(?m)(?:^|[;:])", lead!(), r"(?P<kind>from|import)\b")).unwrap());
static GO_HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(concat!(r"(?m)^", lead!(), r"import\b")).unwrap());
static JVM_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(r"(?m)(?:^|;)", lead!(), r"import[ \t]+(?:static[ \t]+)?([\w.]+)(?:[ \t]+as[ \t]+(\w+))?")).unwrap()
});
/// The names that `from hashlib import *` brings into scope, and the same for
/// the digests of `cryptography`.
const PY_STAR: &[(&str, &[&str])] = &[
    ("hashlib", &["new", "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "pbkdf2_hmac", "file_digest"]),
    ("hashes", &["MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512"]),
];
/// The digests that `import static org.apache.commons.codec.digest.DigestUtils.*;`
/// brings into scope, and Guava's.
const JVM_STATIC: &[(&str, &[&str])] = &[
    ("DigestUtils", &["md2", "md2Hex", "md5", "md5Hex", "sha", "shaHex", "sha1", "sha1Hex", "sha256", "sha256Hex", "sha512", "sha512Hex"]),
    ("Hashing", &["md5", "sha1", "sha256", "sha512", "hmacMd5", "hmacSha1"]),
];
static CS_USING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^",
        lead!(),
        r"(?:global[ \t]+)?using[ \t]+(?:static[ \t]+(?:global::)?([\w.]+)|(\w+)[ \t]*=[ \t]*(?:global::)?([\w.]+))[ \t]*;",
    ))
    .unwrap()
});
/// What stands before the `new` of a target-typed creation: `RSACng r = `,
/// `private RSACng Key { get; } = `, `RSACng Make() => `, `RSACng r = c ? `.
static CS_DECLARED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^|[^\w.])(?:\w+(?:\.|::))*(\w+)\??\s+\w+\s*(?:\([^()]*\)\s*|\{[^{}]*\}\s*)?=>?\s*",
        // `c ? new(1024) : `, but not `F(size: `.
        r"(?:(?:[^;{}()]|\((?:[^()]|\([^()]*\))*\))*[?:]\s*)?\(*\s*$",
    ))
    .unwrap()
});
/// The algorithms that have a module of their own in `crypto-js`, by the names
/// they have in the whole library.
const CRYPTO_JS: &[&str] = &["MD5", "SHA1", "SHA256", "SHA512", "AES", "TripleDES", "RC4", "HmacMD5", "HmacSHA1", "HmacSHA256"];
/// What stands for the modules of npm that export one digest: rule
/// `js.npm.digest`.
const NPM_DIGEST: &str = "npm_digest";
/// Bundlers leave out every space they can: `import{createHash as h}from"crypto"`.
static JS_NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bimport(?:\s+type)?(?:\s+([\w$]+)\s*,)?\s*\{([^{}]*)\}\s*from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_NAMESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bimport(?:\s+type)?(?:\s+([\w$]+)\s*,)?\s*\*\s*as\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_DEFAULT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bimport\s+([\w$]+)\s+from\s*['"]([^'"]+)['"]"#).unwrap());
static JS_REQUIRE_NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\b(?:const|let|var)|[,(])\s*\{([^{}]*)\}\s*=\s*(?:require|await\s+import)\s*\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap()
});
/// A module, or one member of it: `const h = require("crypto").createHash`.
static JS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\b(?:const|let|var|import)\s+|,\s*)([\w$]+)\s*=\s*(?:require|await\s+import)\s*\(\s*['"]([^'"]+)['"]\s*\)(?:\s*\.\s*([\w$]+)\s*(?:[;,\n]|$))?"#,
    )
    .unwrap()
});
static RS_USE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(concat!(r"(?m)(?:^|[;{}])", lead!(), r"(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]+);")).unwrap());

/// The bytes of `text` that are code: comments blanked, and strings too. Of a
/// string that can be the module of an import (JavaScript, Go) the quotes stay,
/// and its text is read from `text` at the same place.
fn code_of<'a>(lang: Lang, text: &'a str, texts: &[(Range<usize>, bool)]) -> Cow<'a, str> {
    lexical::blank(text, texts, matches!(lang, Lang::Js | Lang::Go))
}

/// Sort `ranges` and join those that overlap.
fn apart(ranges: &mut Vec<Range<usize>>) {
    ranges.sort_by_key(|r| (r.start, r.end));
    ranges.dedup_by(|next, last| {
        let overlap = next.start <= last.end;
        if overlap {
            last.end = last.end.max(next.end);
        }
        overlap
    });
}

impl Imports {
    /// Read the import statements of `text`, but not those in its comments and
    /// strings.
    pub(super) fn read(lang: Lang, text: &str, syntax: Option<&crate::ast::Analysis>) -> Imports {
        let mut t = Imports::none(lang, text.len());
        let words: &[&str] = match lang {
            Lang::Python | Lang::Go | Lang::Jvm => &["import"],
            Lang::Js => &["import", "require"],
            Lang::CSharp => &["using"],
            Lang::Rust => &["use"],
            _ => return t,
        };
        if !words.iter().any(|w| text.contains(w)) {
            return t;
        }
        let lines = Lines::new(text);
        let texts = match syntax {
            Some(a) => a.texts(),
            None => lexical::texts(lang, text),
        };
        let code = code_of(lang, text, &texts);
        t.statements(&code, text, &lines);
        // What looks like a statement in a string or comment is one of its
        // text: the names in it are not uses. (With a syntax tree, no match in
        // them is.)
        if syntax.is_none() && matches!(code, Cow::Owned(_)) {
            let mut all = Imports::none(lang, text.len());
            all.statements(text, text, &lines);
            for (n, ranges) in all.statement_lines {
                let start = lines.start(n);
                for r in ranges {
                    let from = start + r.start;
                    let (within, _) = &texts[texts.partition_point(|(t, _)| t.end <= from).min(texts.len() - 1)];
                    if within.contains(&from) {
                        let end = r.end.min(within.end.saturating_sub(start));
                        t.statement_lines.entry(n).or_default().push(r.start..end);
                    }
                }
            }
        }
        t.statement_lines.values_mut().for_each(apart);
        if lang == Lang::Python && t.names.keys().chain(t.aliases.keys()).any(|n| !n.is_ascii()) && has_two_forms(text) {
            t.ran_out.set(true);
        }
        t
    }

    fn none(lang: Lang, size: usize) -> Imports {
        Imports {
            lang,
            names: HashMap::new(),
            aliases: HashMap::new(),
            kept: 0,
            statement_lines: HashMap::new(),
            sep: if lang == Lang::Rust { "::" } else { "." },
            spare: Cell::new(2 * size + MAX_QUALIFIED),
            ran_out: Cell::new(false),
        }
    }

    /// Read the statements in `code`, which is `text` or [`code_of`] it.
    fn statements(&mut self, code: &str, text: &str, lines: &Lines) {
        match self.lang {
            Lang::Python => self.python(code, lines),
            Lang::Js => self.javascript(code, text, lines),
            Lang::Go => self.go(code, text, lines),
            Lang::Jvm => self.jvm(code, lines),
            Lang::CSharp => self.csharp(code, lines),
            _ => self.rust(code, lines),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.aliases.is_empty()
    }

    /// Whether some names or lines were left out, because there were too many
    /// names or the lines had grown too much.
    pub(super) fn ran_out(&self) -> bool {
        self.ran_out.get()
    }

    /// The qualifier and exported name of each import of local name `local`.
    pub(super) fn imported<'a>(&'a self, local: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.names.get(local).into_iter().flatten().map(|i| (i.qualifier.as_str(), i.name.as_str()))
    }

    /// Whether there is room for no other name; the file is then not
    /// followed in full.
    fn full(&self) -> bool {
        let full = self.kept >= MAX_NAMES;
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

    /// Keep `imp` as another reading of `local`, unless it says what one that
    /// is kept says.
    fn keep(&mut self, alias: bool, local: &str, imp: Import) {
        let table = if alias { &mut self.aliases } else { &mut self.names };
        if let Some(readings) = table.get_mut(local) {
            if let Some(same) = readings.iter().position(|i| i.qualifier == imp.qualifier && i.name == imp.name) {
                readings.remove(same);
                readings.push(imp);
                return;
            }
            if readings.len() >= MAX_READINGS {
                self.ran_out.set(true);
                return;
            }
        }
        if !self.full() {
            self.kept += 1;
            let table = if alias { &mut self.aliases } else { &mut self.names };
            table.entry(local.into()).or_default().push(imp);
        }
    }

    fn add_name(&mut self, local: &str, name: &str, qualifier: &str, module: &str, line: usize) {
        if self.lang == Lang::Python && [local, name, qualifier].into_iter().any(has_other_form) {
            self.ran_out.set(true);
        }
        let qualified = identifier(qualifier) || (qualifier.is_empty() && self.lang == Lang::CSharp);
        if !identifier(local) || !identifier(name) || !qualified {
            if [local, name, qualifier].into_iter().any(unfollowed) {
                self.ran_out.set(true);
            }
            return;
        }
        self.keep(false, local, Import { qualifier: qualifier.into(), name: name.into(), module: shown(module).into(), line });
    }

    fn add_alias(&mut self, alias: &str, qualifier: &str, module: &str, line: usize) {
        if self.lang == Lang::Python && [alias, qualifier].into_iter().any(has_other_form) {
            self.ran_out.set(true);
        }
        if !identifier(alias) || !identifier(qualifier) || alias == qualifier {
            if unfollowed(alias) || (unfollowed(qualifier) && alias != qualifier) {
                self.ran_out.set(true);
            }
            return;
        }
        self.keep(true, alias, Import { qualifier: qualifier.into(), name: String::new(), module: shown(module).into(), line });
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
                if r.take(b'*') {
                    for name in PY_STAR.iter().filter(|(m, _)| *m == q).flat_map(|(_, names)| *names) {
                        self.add_name(name, name, q, module, line);
                    }
                }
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
    fn go(&mut self, code: &str, text: &str, lines: &Lines) {
        let mut done = 0;
        for m in GO_HEAD.find_iter(code) {
            if m.start() < done {
                continue;
            }
            let mut r = Reader { lang: Lang::Go, text: code, at: m.end() };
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
                let from = r.at;
                r.run(|c| c != quote && c != b'\n');
                let path = &text[from..r.at];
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
            done = r.at;
        }
    }

    fn jvm(&mut self, text: &str, lines: &Lines) {
        for c in JVM_IMPORT.captures_iter(text) {
            let Some((module, name)) = c[1].rsplit_once('.') else { continue };
            let class = module.rsplit('.').next().unwrap_or("");
            let member = name.starts_with(|c: char| c.is_lowercase()) && class.starts_with(|c: char| c.is_uppercase());
            let all = if name.is_empty() { JVM_STATIC.iter().find(|(n, _)| *n == class) } else { None };
            // Another import names a class, which is written the same without it.
            if c.get(2).is_none() && !member && all.is_none() {
                continue;
            }
            let line = self.statement(lines, c.get(0).unwrap().range());
            for member in all.map_or(&[][..], |(_, members)| members) {
                self.add_name(member, member, class, module, line);
            }
            self.add_name(c.get(2).map_or(name, |m| m.as_str()), name, class, module, line);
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
        if s == "crypto-js" {
            return Some("CryptoJS");
        }
        let last = s.rsplit('/').next()?;
        let stem = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"].iter().find_map(|e| last.strip_suffix(e)).unwrap_or(last);
        identifier(stem).then_some(stem)
    }

    /// What the rules call the algorithm that is all that module `spec` exports:
    /// `import MD5 from "crypto-js/md5"`, `const md5 = require("md5")`.
    fn js_function(spec: &str) -> Option<(&'static str, &'static str)> {
        let spec = spec.strip_suffix(".js").unwrap_or(spec);
        if let Some(name) = spec.strip_prefix("crypto-js/") {
            return CRYPTO_JS.iter().find(|n| n.eq_ignore_ascii_case(&name.replace('-', ""))).map(|n| ("CryptoJS", *n));
        }
        match spec {
            "md5" | "js-md5" | "blueimp-md5" => Some((NPM_DIGEST, "md5")),
            "sha1" | "js-sha1" => Some((NPM_DIGEST, "sha1")),
            _ => None,
        }
    }

    /// The names in `list`, as `{ a, b as c }` or, with `:` for `as`, as
    /// `{ a, b: c }`.
    fn js_list(&mut self, list: &str, mark: &str, qualifier: &str, module: &str, line: usize) {
        for item in list.split(',') {
            let spaced = if mark == ":" { item.replace(':', " : ") } else { item.to_string() };
            let mut parts: Vec<&str> = spaced.split_whitespace().collect();
            if parts.len() > 1 && parts[0] == "type" && parts[1] != mark {
                parts.remove(0);
            }
            match parts[..] {
                [name] => self.add_name(name, name, qualifier, module, line),
                [name, m, local] if m == mark => self.add_name(local, name, qualifier, module, line),
                _ => {}
            }
        }
    }

    fn javascript(&mut self, code: &str, text: &str, lines: &Lines) {
        for (re, named) in [(&*JS_NAMED, true), (&*JS_NAMESPACE, false)] {
            for c in re.captures_iter(code) {
                let line = self.statement(lines, c.get(0).unwrap().range());
                let module = &text[c.get(3).unwrap().range()];
                let Some(q) = Self::js_qualifier(module) else { continue };
                if let Some(d) = c.get(1) {
                    self.add_alias(d.as_str(), q, module, line);
                }
                match named {
                    true => self.js_list(&c[2], "as", q, module, line),
                    false => self.add_alias(&c[2], q, module, line),
                }
            }
        }
        for re in [&*JS_DEFAULT, &*JS_REQUIRE] {
            for c in re.captures_iter(code) {
                let line = self.statement(lines, c.get(0).unwrap().range());
                let module = &text[c.get(2).unwrap().range()];
                if let Some((q, name)) = Self::js_function(module).filter(|_| c.get(3).is_none()) {
                    self.add_name(&c[1], name, q, module, line);
                }
                let Some(q) = Self::js_qualifier(module) else { continue };
                match c.get(3) {
                    Some(member) => self.add_name(&c[1], member.as_str(), q, module, line),
                    None => self.add_alias(&c[1], q, module, line),
                }
            }
        }
        for c in JS_REQUIRE_NAMED.captures_iter(code) {
            let line = self.statement(lines, c.get(0).unwrap().range());
            let module = &text[c.get(2).unwrap().range()];
            if let Some(q) = Self::js_qualifier(module) {
                self.js_list(&c[1], ":", q, module, line);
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
            self.ran_out.set(true);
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
                self.ran_out.set(true);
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

    /// `line` (0-based `idx`) with its imported names qualified: once, or, if
    /// a name on it was imported more than once, once for each reading. Empty if
    /// it names none outside its import statements.
    pub(super) fn qualify(&self, line: &str, idx: usize) -> Vec<Qualified> {
        self.readings(line, self.statement_lines.get(&idx).map_or(&[], Vec::as_slice))
    }

    /// Whether offset `at` of `text`, on 0-based line `idx`, is in an import
    /// statement: a name there is no use of it. For lines that were joined.
    pub(super) fn covers(&self, text: &str, at: usize, idx: usize) -> bool {
        let Some(ranges) = self.statement_lines.get(&idx) else { return false };
        let start = text.as_bytes()[..at].iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        ranges.get(ranges.partition_point(|r| r.end <= at - start)).is_some_and(|r| r.contains(&(at - start)))
    }

    /// [`Imports::qualify`] for a call that was rendered as one line.
    pub(super) fn qualify_call(&self, text: &str) -> Vec<Qualified> {
        self.readings(text, &[])
    }

    fn readings(&self, line: &str, statements: &[Range<usize>]) -> Vec<Qualified> {
        let mut out: Vec<Qualified> = Vec::new();
        if !self.may_name(line) {
            return out;
        }
        let mut most = 1;
        for nth in 0.. {
            if nth >= most {
                break;
            }
            let Some(q) = self.render(line, statements, nth, &mut most) else { break };
            out.push(q);
        }
        out
    }

    /// Whether a word of `line` is one that [`Imports::render`] replaces, wherever
    /// it stands. Most lines have none and need not be read further. The text
    /// that is read there has no other words: [`lexical::tight`] joins no two.
    fn may_name(&self, line: &str) -> bool {
        if self.is_empty() {
            return self.lang == Lang::CSharp && line.contains("new");
        }
        let mut i = 0;
        while i < line.len() {
            let start = name_start(line, i);
            i = name_end(line, start);
            let word = &line[start..i];
            if self.aliases.contains_key(word) || self.names.contains_key(word) || (word == "new" && self.lang == Lang::CSharp) {
                return true;
            }
        }
        false
    }

    /// The rendering of `line` with reading `nth` of each name, the last
    /// import first (its only one, if it has no more). `most` is raised to the
    /// number of readings that the names on the line have.
    fn render(&self, line: &str, statements: &[Range<usize>], nth: usize, most: &mut usize) -> Option<Qualified> {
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
            let start = name_start(line, i);
            i = name_end(line, start);
            let word = &line[start..i];
            if word.is_empty() || b[start].is_ascii_digit() {
                continue;
            }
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
            let as_module = self.aliases.get(word).filter(|_| b[i..].starts_with(sep));
            let count = as_module.map_or(0, Vec::len) + self.names.get(word).map_or(0, Vec::len);
            let mut read = as_module.into_iter().flatten().rev().map(|i| (i, true));
            let mut read = read.by_ref().chain(self.names.get(word).into_iter().flatten().rev().map(|i| (i, false)));
            let (text, span_len, imp) = match read.nth(nth.min(count.saturating_sub(1))) {
                _ if created.is_some() => {
                    let text = format!("new {}", created.unwrap_or(""));
                    let len = text.len();
                    (text, len, None)
                }
                Some((imp, true)) => (imp.qualifier.clone(), imp.qualifier.len(), Some(imp)),
                Some((imp, false)) if imp.qualifier.is_empty() => (imp.name.clone(), imp.name.len(), Some(imp)),
                Some((imp, false)) => {
                    let text = format!("{}{}{}", imp.qualifier, self.sep, imp.name);
                    let len = if imp.name == word { imp.qualifier.len() + self.sep.len() } else { text.len() };
                    (text, len, Some(imp))
                }
                None => continue,
            };
            let from = tight.origin(start);
            if statements.get(statements.partition_point(|r| r.end <= from)).is_some_and(|r| r.start <= from) {
                continue;
            }
            *most = count.max(*most);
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
    use aegisq_core::Finding;

    fn q(lang: Lang, src: &str, line: usize) -> Option<String> {
        only(&read(lang, src), src.lines().nth(line).unwrap(), line).map(|q| q.text)
    }

    /// As a file without a syntax tree is read.
    fn read(lang: Lang, src: &str) -> Imports {
        Imports::read(lang, src, None)
    }

    /// The one rendering of a line whose names were each imported once.
    fn only(t: &Imports, line: &str, idx: usize) -> Option<Qualified> {
        let mut all = t.qualify(line, idx);
        assert!(all.len() <= 1, "{all:?}");
        all.pop()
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
        let t = read(Lang::Python, src);
        assert!(t.names.is_empty() && t.aliases.is_empty(), "{t:?}");
    }

    /// LEAD-1: a name that is not followed because it is too long makes the
    /// file count as not read in full.
    #[test]
    fn a_name_that_is_too_long_is_not_dropped_in_silence() {
        for len in [MAX_IDENTIFIER, MAX_IDENTIFIER + 1, 5000] {
            let n = "n".repeat(len);
            for (lang, src) in [
                (Lang::Python, format!("from hashlib import md5 as {n}\n{n}(x)\n")),
                (Lang::Python, format!("import hashlib as {n}\n{n}.md5(x)\n")),
                (Lang::Js, format!("import {{ createHash as {n} }} from 'crypto';\n{n}('md5');\n")),
                (Lang::Js, format!("import {n} from 'crypto';\n{n}.createHash('md5');\n")),
                (Lang::Go, format!("import {n} \"crypto/md5\"\nvar h = {n}.New()\n")),
                (Lang::Jvm, format!("import java.security.MessageDigest as {n}\n{n}.getInstance(\"MD5\")\n")),
                (Lang::CSharp, format!("using {n} = System.Security.Cryptography.MD5;\n{n}.Create();\n")),
                (Lang::Rust, format!("use openssl::rsa::Rsa as {n};\nlet r = {n}::generate(1024);\n")),
            ] {
                let scanned = crate::source::scan_source_full(lang, "x", &src, None);
                assert_eq!(scanned.incomplete, len > MAX_IDENTIFIER, "{lang:?} {len}");
                assert!(scanned.incomplete || !scanned.findings.is_empty(), "{lang:?} {len}");
            }
        }
    }

    /// The ways of [`name_end`] and [`name_start`] through ASCII end where the
    /// plain ones do.
    #[test]
    fn names_start_and_end_where_their_characters_do() {
        let parts = [
            "a",
            "Z9",
            "_",
            "$",
            "7",
            " ",
            ".",
            "(",
            "\u{fc}",
            "\u{6697}",
            "\u{308}",
            "\u{661}",
            "\u{2764}",
            "\u{3000}",
            "\u{1d41d}",
            "\0",
            "\u{7f}",
        ];
        for a in parts {
            for b in parts {
                for c in parts {
                    let line = format!("{a}{b}{c}");
                    for from in (0..=line.len()).filter(|i| line.is_char_boundary(*i)) {
                        let plain: usize = line[from..].chars().take_while(|c| in_name(*c)).map(char::len_utf8).sum();
                        assert_eq!(name_end(&line, from), from + plain, "{line:?} from {from}");
                        let plain: usize = line[from..].chars().take_while(|c| !in_name(*c)).map(char::len_utf8).sum();
                        assert_eq!(name_start(&line, from), from + plain, "{line:?} from {from}");
                    }
                }
            }
        }
    }

    /// A line that [`Imports::may_name`] rules out has nothing to replace: the
    /// text without gaps and comments has no word that the line has not.
    #[test]
    fn a_line_without_a_known_word_is_not_read_for_nothing() {
        let files = [
            (Lang::Python, "from hashlib import md5 as h\nimport hashlib as hl\n"),
            (Lang::Js, "import { createHash as h } from 'crypto';\nimport * as hl from 'crypto';\n"),
            (Lang::Go, "import hl \"crypto/md5\"\n"),
            (Lang::Jvm, "import java.security.MessageDigest as h\n"),
            (Lang::Rust, "use openssl::rsa::Rsa as h;\nuse openssl::hash as hl;\n"),
            (Lang::CSharp, "using h = System.Security.Cryptography.MD5;\n"),
            (Lang::CSharp, "int a;\n"),
        ];
        let parts = [
            "h",
            "hl",
            "new",
            "x",
            "7",
            "ne",
            "w",
            ".",
            "::",
            "->",
            "?.",
            "!",
            "(",
            ")",
            ",",
            "=",
            " ",
            "\n",
            "/* c */",
            "/*",
            "// h\n",
            "\"h\"",
            "\"",
            "System.Security.Cryptography.",
            "global::",
            "MD5 d = ",
            "\u{fc}",
        ];
        let (mut named, mut ruled_out) = (0, 0);
        for (lang, src) in files {
            let imports = read(lang, src);
            for n in 0..parts.len().pow(4) {
                // Every line of up to three parts, and a share of those of four.
                if n >= parts.len().pow(3) && n % 11 != 0 {
                    continue;
                }
                let (mut line, mut rest) = (String::new(), n);
                while rest > 0 {
                    line.push_str(parts[rest % parts.len()]);
                    rest /= parts.len();
                }
                let full = imports.render(&line, &[], 0, &mut 1).is_some();
                assert!(imports.may_name(&line) || !full, "{lang:?} {line:?}");
                named += usize::from(full);
                ruled_out += usize::from(!imports.may_name(&line));
            }
        }
        assert!(named > 1000 && ruled_out > 1000, "{named} {ruled_out}");
    }

    /// U2A-3: a name with letters outside ASCII is followed as any other. It
    /// does not make the scan incomplete, and hides nothing. In Python a letter
    /// with two spellings does: a use in the other one is not seen (SA-2).
    #[test]
    fn a_name_with_letters_outside_ascii_is_followed() {
        for n in ["pr\u{fc}fung", "gr\u{f6}\u{df}e", "\u{e9}", "\u{6697}\u{53f7}", "pru\u{308}fung", "\u{939}\u{93f}\u{902}", "a\u{661}"] {
            for (lang, src) in [
                (Lang::Python, format!("from hashlib import md5 as {n}\nx = {n}(x)\n")),
                (Lang::Python, format!("import hashlib as {n}\nx = {n}.md5(x)\n")),
                (Lang::Js, format!("import {{ createHash as {n} }} from 'crypto';\n{n}('md5');\n")),
                (Lang::Js, format!("import {n} from 'crypto';\n{n}.createHash('md5');\n")),
                (Lang::Js, format!("const {{ createHash: {n} }} = require('crypto');\n{n}('md5');\n")),
                (Lang::Go, format!("import {n} \"crypto/md5\"\nvar h = {n}.New()\n")),
                (Lang::Jvm, format!("import java.security.MessageDigest as {n}\n{n}.getInstance(\"MD5\")\n")),
                (Lang::CSharp, format!("using {n} = System.Security.Cryptography.MD5;\n{n}.Create();\n")),
                (Lang::Rust, format!("use openssl::rsa::Rsa as {n};\nlet r = {n}::generate(1024);\n")),
            ] {
                let scanned = crate::source::scan_source_full(lang, "x", &src, None);
                let two = lang == Lang::Python && has_two_forms(&src);
                assert!(scanned.incomplete == two && scanned.findings.len() == 1, "{lang:?} {n}: {scanned:?}");
                // The name as the end of another one is not the import.
                let other = src.replace(&format!("\n{n}"), &format!("\n\u{fc}{n}")).replace(&format!("= {n}"), &format!("= \u{fc}{n}"));
                let scanned = crate::source::scan_source_full(lang, "x", &other, None);
                let resolved = |f: &Finding| f.notes.iter().any(|n| n.starts_with("resolved imported name"));
                assert!(scanned.incomplete == two && !scanned.findings.iter().any(resolved), "{lang:?} {n}: {scanned:?}");
            }
            for (lang, src) in [
                (Lang::Python, format!("from messung import {n}\nimport {n}\nfrom {n} import a\n")),
                (Lang::Js, format!("import {n} from './abc.js';\nimport {{ {n} }} from './{n}.js';\n")),
                (Lang::Go, format!("import p \"firma/{n}\"\n")),
                (Lang::Rust, format!("use firma::{n};\nuse {n}::a;\n")),
            ] {
                let two = lang == Lang::Python && has_two_forms(&src);
                assert_eq!(crate::source::scan_source_full(lang, "x", &src, None).incomplete, two, "{lang:?} {n}");
            }
        }
        // Python takes this for `md5`, which is not followed, and the last one is
        // not a letter.
        for n in ["\u{ff4d}d5", "m\u{1d41d}5", "a\u{2764}b"] {
            assert!(read(Lang::Python, &format!("from hashlib import {n}\n")).ran_out(), "{n:?}");
        }
        // SA-2: one name in two spellings, either way round.
        let spellings = [("caf\u{e9}", "cafe\u{301}"), ("\u{d55c}", "\u{1112}\u{1161}\u{11ab}"), ("\u{f900}", "\u{8c48}")];
        for (a, b) in spellings.into_iter().flat_map(|(a, b)| [(a, b), (b, a)]) {
            for head in ["from hashlib import md5 as", "import hashlib as"] {
                assert!(read(Lang::Python, &format!("{head} {a}\n{b}(x)\n")).ran_out(), "{head} {a:?}");
            }
        }
        assert!(!read(Lang::Python, "from hashlib import md5 as m\nm(x) # cafe\u{301}\n").ran_out());
    }

    /// XA-1: the backslash that continues a line, before either line end.
    #[test]
    fn a_continued_import_is_read_with_either_line_end() {
        for src in ["from hashlib import sha256, \\\n    md5\nx = md5(y)\n", "import os, \\\n    hashlib as h\nx = h.md5(y)\n"] {
            for src in [src.to_string(), src.replace('\n', "\r\n")] {
                let found = crate::source::scan_source_full(Lang::Python, "x", &src, None).findings;
                assert_eq!(found.len(), 1, "{src:?}: {found:?}");
            }
        }
    }

    #[test]
    fn javascript_imports_and_requires() {
        let src = "import { createHash as h, type X } from 'node:crypto';\nimport * as nc from \"crypto\";\nconst { createHmac, randomBytes: rb } = require('crypto');\nconst cr = require('node:crypto');\nh('md5');\nnc.createCipheriv(a);\ncreateHmac('sha1', k);\ncr.createHash('sha1');\n";
        assert_eq!(q(Lang::Js, src, 4).as_deref(), Some("crypto.createHash('md5');"));
        assert_eq!(q(Lang::Js, src, 5).as_deref(), Some("crypto.createCipheriv(a);"));
        assert_eq!(q(Lang::Js, src, 6).as_deref(), Some("crypto.createHmac('sha1', k);"));
        assert_eq!(q(Lang::Js, src, 7).as_deref(), Some("crypto.createHash('sha1');"));
        assert_eq!(Imports::js_qualifier("@noble/hashes/sha256.js"), Some("sha256"));
        assert_eq!(Imports::js_qualifier("crypto-js"), Some("CryptoJS"));
        assert_eq!(Imports::js_qualifier("./crypto-js.min"), None);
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
        let t = read(Lang::Rust, src);
        assert!(!t.names.contains_key("self"));
        assert_eq!(t.names["rand"][0].qualifier, "ring");
        assert!(!t.names.contains_key("Bar"), "a super:: qualifier names no module");
    }

    #[test]
    fn origins_map_back_to_the_name() {
        let src = "from x.ec import ECDSA\na = ECDSA(1)\n";
        let t = read(Lang::Python, src);
        let r = only(&t, "a = ECDSA(1)", 1).unwrap();
        assert_eq!(r.text, "a = ec.ECDSA(1)");
        assert_eq!(r.origin(4), Some(4));
        assert_eq!(r.origin(6), Some(4));
        assert_eq!(r.origin(7), None, "the name itself is not inserted text");
        let r = only(&read(Lang::Python, "from x.ec import ECDSA as E\na = E(1)\n"), "a = E(1)", 1).unwrap();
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
        let t = read(Lang::Python, &src);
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
            let t = read(lang, &src);
            assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{lang:?} {:?}: {:?}", &src[..12], t0.elapsed());
            assert!(t.names.len() <= MAX_NAMES);
        }
    }

    /// Only the statement is left as it is, not the code after it.
    #[test]
    fn code_on_the_line_of_an_import_is_qualified() {
        let src = "from hashlib import md5; md5(x)\n";
        let q = only(&read(Lang::Python, src), src.trim_end(), 0).unwrap();
        assert_eq!(q.text, "from hashlib import md5;hashlib.md5(x)".replace(";h", "; h"));
        assert_eq!(q.origin(25), Some(25));
        let src = "from hashlib import (md5,  # not )\n    sha1 as s, )\n";
        let t = read(Lang::Python, src);
        assert_eq!(t.imported("md5").chain(t.imported("s")).collect::<Vec<_>>(), [("hashlib", "md5"), ("hashlib", "sha1")]);
    }

    #[test]
    fn a_target_typed_new_gets_the_class_of_its_declaration() {
        let t = read(Lang::CSharp, "");
        let text = |line: &str| only(&t, line, 0).map(|q| q.text);
        assert_eq!(text("RSACng r = new(1024);").as_deref(), Some("RSACng r = new RSACng(1024);"));
        assert_eq!(text("Sys.X.RSACng? K { get; } = new (1024);").as_deref(), Some("Sys.X.RSACng? K { get; } = new RSACng(1024);"));
        assert_eq!(text("r = new(1024);"), None);
        assert_eq!(text("Use(new(1024));"), None);
    }

    #[test]
    fn other_languages_have_no_table() {
        assert!(read(Lang::Go, "import \"crypto/md5\"\n").is_empty());
        assert!(read(Lang::Go, "import _ \"crypto/md5\"\n").imported("_").next().is_none());
        assert!(read(Lang::Jvm, "import javax.crypto.Cipher;\n").is_empty());
    }

    #[test]
    fn many_imports_are_read_in_linear_time() {
        let src = "from m.ec import a\n".repeat(200_000);
        let t0 = std::time::Instant::now();
        let t = read(Lang::Python, &src);
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(t.statement_lines.len(), 200_000);
        assert_eq!(t.names["a"][0].line, 199_999);
    }
}
