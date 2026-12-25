//! Runtime-selected algorithms (COMPLETENESS_MATRIX C16): calls that take
//! the algorithm as a value the scan cannot resolve, such as
//! `hashlib.new(name)`, `Cipher.getInstance(alg)`, `crypto.createHash(a)`
//! or `EVP_get_digestbyname(s)`.
//!
//! Such a call uses *some* algorithm, chosen at run time: the scan can say
//! neither which one nor that it is safe. It is reported as an uncertainty
//! record, never as a finding, so the classification table (G-CRYPTO) is
//! unchanged, and never dropped, so a scan with no findings does not read
//! as a scan with nothing unresolved. A call whose argument the line rules
//! or syntax analysis resolved has a finding on its line and no record.
//!
//! The patterns are a fixed list of selection APIs; a selection API not on
//! the list is not reported (see the matrix, C16).

use super::{lexical, Lang};
use regex::Regex;
use serde::Serialize;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::LazyLock;

/// One call that selects an algorithm at run time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeSelection {
    /// Stable: `runtime-selected-algorithm`.
    pub kind: &'static str,
    pub path: String,
    /// 1-based.
    pub line: usize,
    /// The selection API, as written in the pattern list (`hashlib.new`).
    pub api: &'static str,
    /// The line, trimmed, with secrets masked and cut at 160 characters.
    pub evidence: String,
}

/// The record kind.
pub const KIND: &str = "runtime-selected-algorithm";

struct Pattern {
    lang: Lang,
    api: &'static str,
    /// Matches the callee up to and including its opening parenthesis.
    re: &'static str,
    /// The 0-based argument that selects the algorithm.
    arg: usize,
    /// Its name, for a call that can give it by name; `""` if there is none.
    name: &'static str,
}

const fn p(lang: Lang, api: &'static str, re: &'static str, arg: usize) -> Pattern {
    Pattern { lang, api, re, arg, name: "" }
}

const fn named(api: &'static str, re: &'static str, arg: usize, name: &'static str) -> Pattern {
    Pattern { lang: Lang::Python, api, re, arg, name }
}

const PATTERNS: &[Pattern] = &[
    named("hashlib.new", r"\bhashlib\.new\(", 0, "name"),
    named("hashlib.pbkdf2_hmac", r"\bhashlib\.pbkdf2_hmac\(", 0, "hash_name"),
    named("AES.new", r"\bAES\.new\(", 1, "mode"),
    named("jwt.encode", r"\bjwt\.encode\(", 2, "algorithm"),
    p(
        Lang::Jvm,
        "JCA getInstance",
        r"\b(?:Cipher|Signature|KeyAgreement|KEM|KeyPairGenerator|KeyGenerator|MessageDigest|Mac|SecretKeyFactory|KeyFactory)\.getInstance\(",
        0,
    ),
    // Qualified by the module: a bare `createHash(` is matched only when
    // the file imports it from `crypto` (module `imports`), so a helper of
    // the same name (Auth.js's `createHash(message)`) is not.
    p(
        Lang::Js,
        "node:crypto",
        r#"(?:\bcrypto|\b(?:require|import)\(\s*['"](?:node:)?crypto['"]\s*\)\s*\)?)\.(?:createHash|hash|createHmac|createCipheriv|createDecipheriv|createSign|createVerify|generateKeyPairSync|generateKeyPair|generateKeySync|generateKey|hkdfSync|hkdf)\("#,
        0,
    ),
    p(Lang::Js, "WebCrypto", r"\bsubtle\.(?:digest|generateKey|deriveKey|deriveBits|sign|verify|encrypt|decrypt)\(", 0),
    p(Lang::Js, "WebCrypto", r"\bsubtle\.importKey\(", 2),
    p(Lang::Js, "WebCrypto", r"\bsubtle\.(?:wrapKey|unwrapKey)\(", 3),
    p(Lang::C, "OpenSSL by name", r"\b(?:EVP_get_digestbyname|EVP_get_cipherbyname|OBJ_txt2nid|OBJ_sn2nid|OBJ_ln2nid)\(", 0),
    p(
        Lang::C,
        "OpenSSL fetch",
        r"\b(?:EVP_MD_fetch|EVP_CIPHER_fetch|EVP_MAC_fetch|EVP_KDF_fetch|EVP_SIGNATURE_fetch|EVP_KEM_fetch|EVP_KEYEXCH_fetch|EVP_PKEY_CTX_new_from_name)\(",
        1,
    ),
    p(
        Lang::CSharp,
        ".NET Create by name",
        r"\b(?:HashAlgorithm|KeyedHashAlgorithm|HMAC|SymmetricAlgorithm|AsymmetricAlgorithm)\.Create\(",
        0,
    ),
    p(Lang::CSharp, ".NET Create by name", r"\bCryptoConfig\.CreateFromName\(", 0),
    p(Lang::Ruby, "OpenSSL::Digest/Cipher.new", r"\bOpenSSL::(?:Digest|Cipher)\.new\(|\bOpenSSL::PKey\.generate_key\(", 0),
    p(Lang::Ruby, "OpenSSL::HMAC", r"\bOpenSSL::HMAC\.new\(", 1),
    p(Lang::Ruby, "OpenSSL::HMAC", r"\bOpenSSL::HMAC\.(?:digest|hexdigest|base64digest)\(", 0),
    p(Lang::Php, "hash()", r"(?:^|[^\w>:$.])(?:hash|hash_hmac|hash_init|hash_file|hash_pbkdf2)\(", 0),
    p(Lang::Php, "openssl_encrypt()", r"(?:^|[^\w>:$.])(?:openssl_encrypt|openssl_decrypt|openssl_digest)\(", 1),
];

static COMPILED: LazyLock<Vec<(&'static Pattern, Regex)>> =
    LazyLock::new(|| PATTERNS.iter().map(|p| (p, Regex::new(p.re).expect("runtime-selection pattern compiles"))).collect());

static WEB_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bname\s*:\s*(?:'[^']*'|"[^"]*")\s*(?:[,}]|$)"#).expect("compiles"));

/// Argument `n` of the call whose list starts after `open` in `text`,
/// trimmed: `Some("")` if the list ends first (a default, not a
/// selection), `None` if the line ends first.
fn argument(text: &str, open: usize, n: usize) -> Option<&str> {
    let b = text.as_bytes();
    let (mut depth, mut k, mut start, mut quote, mut escaped) = (0usize, 0usize, open, None::<u8>, false);
    for (i, &c) in b.iter().enumerate().skip(open) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            b'"' | b'\'' | b'`' => quote = Some(c),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            b')' | b']' | b'}' => return (k == n).then(|| text[start..i].trim()).or(Some("")),
            b',' if depth == 0 => {
                if k == n {
                    return Some(text[start..i].trim());
                }
                k += 1;
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// The most arguments of a call that are looked at for one given by its name.
const MAX_NAMED: usize = 16;

/// The argument of `p` in the call whose list starts after `open`, by its name
/// if it is given so. As [`argument`] otherwise.
fn selecting<'t>(p: &Pattern, text: &'t str, open: usize) -> Option<&'t str> {
    if p.name.is_empty() {
        return argument(text, open, p.arg);
    }
    let name_and_value = |arg: &'t str| {
        let (name, value) = arg.split_once('=')?;
        (!value.starts_with('=') && name.trim_end().bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
            .then(|| (name.trim_end(), value.trim_start()))
    };
    let mut nth = Some("");
    for n in 0..MAX_NAMED {
        let arg = argument(text, open, n)?;
        match name_and_value(arg) {
            Some((name, value)) if name == p.name => return Some(value),
            // `**options` can hold it.
            _ if arg.starts_with("**") => return Some(arg),
            None if n == p.arg => nth = Some(arg),
            _ if arg.is_empty() => break,
            _ => {}
        }
    }
    nth
}

/// Whether `arg`, a call's selecting argument, is a literal the line rules
/// read or no argument at all, rather than a value chosen at run time. The
/// text is normalised (module `lexical`), so a literal is one pair of plain
/// quotes around all of `arg`: an interpolated string (`f"..."`,
/// `` `${x}` ``, `"$x"` in PHP), a literal with something added to it
/// (`"AES" + mode`) and any form the rules do not read are chosen at run
/// time.
fn is_literal(lang: Lang, arg: &str) -> bool {
    // A mode of PyCryptodome, by its name or its number.
    if lang == Lang::Python {
        let mode = arg.rsplit('.').next().is_some_and(|m| m.starts_with("MODE_"));
        if mode || arg.bytes().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    let Some(c) = arg.chars().next() else { return true };
    match c {
        '\'' | '"' => {
            let interpolated = c == '"' && ((lang == Lang::Php && arg.contains('$')) || (lang == Lang::Ruby && arg.contains("#{")));
            let mut escaped = false;
            let close = arg[1..].find(|d| {
                let end = d == c && !escaped;
                escaped = d == '\\' && !escaped;
                end
            });
            !interpolated && close == Some(arg.len() - 2)
        }
        // WebCrypto's algorithm object: fixed when its `name` is a literal.
        '{' if lang == Lang::Js => WEB_NAME.is_match(arg),
        _ => false,
    }
}

/// Whether the match at `start` is a definition of a function of that
/// name rather than a call (`function createHash(alg)`, `def new(`).
pub(super) fn is_definition(line: &str, start: usize) -> bool {
    let before = line[..start].trim_end();
    ["function", "function*", "def", "fn", "func", "sub"].iter().any(|k| before.ends_with(k))
}

/// What the patterns decide for one segment of normalised text: the API and offset
/// of a call whose selecting argument is not a literal, `Some(None)` if every call
/// found was decided as literal, `None` if none was found or decided.
/// `accept(s)` says whether a match starting at byte `s` counts.
///
/// The text is read with its calls in one piece; offsets are those of `text`.
fn decide(lang: Lang, text: &str, accept: &dyn Fn(usize) -> bool) -> Option<Option<(&'static str, usize)>> {
    let mut decided = None;
    let tight = lexical::tight(lang, text);
    let text: &str = &tight.text;
    for (p, re) in COMPILED.iter().filter(|(p, _)| p.lang == lang) {
        for m in re.find_iter(text) {
            let call = m.start() + m.as_str().len() - m.as_str().trim_start_matches(|c: char| !c.is_alphanumeric()).len();
            let place = tight.origin(call);
            if !accept(place) || is_definition(text, call) {
                continue;
            }
            match selecting(p, text, m.end()) {
                Some(a) if !is_literal(lang, a) => return Some(Some((p.api, place))),
                Some(_) => decided = Some(None),
                None => {}
            }
        }
    }
    decided
}

/// The runtime selections in `text`, a file in `lang`. `lines_with_findings`
/// (1-based) are lines where a finding was reported: their selection was
/// resolved and is not recorded. With a syntax analysis, calls rendered on
/// one logical line are read whole, and matches in comments and string
/// literals are discarded.
pub fn scan(
    lang: Lang,
    rel_path: &str,
    text: &str,
    syntax: Option<&crate::ast::Analysis>,
    lines_with_findings: &std::collections::BTreeSet<usize>,
) -> Vec<RuntimeSelection> {
    let text: &str = &super::line_ends(text);
    let mut out = Vec::new();
    let mut offset = 0;
    let imports = super::imports::Imports::read(lang, text, syntax);
    let mut comments = lexical::Comments::default();
    let context = aegisq_core::untrusted::Context::new(text);
    for (idx, raw) in text.split_inclusive('\n').enumerate() {
        let line_start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        let code = match syntax {
            Some(_) => (!trimmed.is_empty() && !lexical::is_label(lang, trimmed)).then_some(Cow::Borrowed(line)),
            None => comments.strip(lang, line),
        };
        let Some(code) = code.filter(|_| !lines_with_findings.contains(&(idx + 1))) else { continue };
        // Read once for the line, however many calls it holds.
        let quotes = OnceCell::new();
        let live = |s: usize| match syntax {
            Some(a) => !a.is_inert(line_start + s),
            None => !quotes.get_or_init(|| lexical::Quotes::new(lang, &code)).inside(s),
        };
        let mut found = None;
        // Whether a call that spans lines was found to pass a literal.
        let mut literal = false;
        // Logical lines first: they hold every argument of a call that
        // spans lines, with constants resolved.
        for call in syntax.and_then(|a| a.calls.get(&idx)).into_iter().flatten() {
            if let Some(d) = decide(lang, &lexical::normalise(lang, &call.text), &|s| call.accepts(s)) {
                literal |= d.is_none();
                found = found.or(d);
                continue;
            }
            for q in imports.qualify_call(&call.text) {
                let accept = |s: usize| q.origin(s).is_some_and(|o| call.accepts(o));
                if let Some(d) = decide(lang, &lexical::normalise(lang, &q.text), &accept) {
                    literal |= d.is_none();
                    found = found.or(d);
                }
            }
        }
        let matched = lexical::normalise(lang, &code);
        // A long line is read in windows (DA-8), with the evidence cut
        // around the call.
        let mut at = None;
        if found.is_none() {
            // Without what stands between the parts of a call, which could
            // fill a window.
            let tight = (line.len() > super::MAX_LINE).then(|| lexical::tight(lang, &matched));
            let origin = |o: usize| tight.as_ref().map_or(o, |t| t.origin(o));
            for (ws, w) in super::windows(tight.as_ref().map_or(&matched, |t| &t.text)) {
                if let Some((api, o)) = decide(lang, w, &|s| live(origin(ws + s))).flatten() {
                    found = Some((api, origin(ws + o)));
                    at = tight.is_some().then_some(origin(ws + o));
                    break;
                }
            }
        }
        if found.is_none() && !literal && line.len() <= super::MAX_LINE {
            // Wrapped at the dot: the call starts on this line, and what
            // starts on a later one is read there.
            if let Some(j) = lexical::joined(lang, &code, raw.len(), &text[offset..]) {
                found = decide(lang, &lexical::normalise(lang, &j.text), &|s| j.origin(s).1 == 0 && live(s)).flatten();
                if found.is_none() {
                    found = imports.qualify_call(&j.text).iter().find_map(|q| {
                        let accept = |s: usize| q.origin(s).is_some_and(|o| j.origin(o).1 == 0 && live(o));
                        decide(lang, &lexical::normalise(lang, &q.text), &accept).flatten()
                    });
                }
            }
        }
        if found.is_none() {
            found = imports.qualify(&code, idx).iter().find_map(|q| {
                let text = lexical::normalise(lang, &q.text);
                let found = super::windows(&text).find_map(|(ws, w)| {
                    let (api, o) = decide(lang, w, &|s| q.origin(ws + s).is_some_and(live)).flatten()?;
                    Some((api, q.origin(ws + o)?))
                })?;
                at = (line.len() > super::MAX_LINE).then_some(found.1);
                Some(found)
            });
        }
        if let Some((api, _)) = found {
            let evidence = context.redact(line, line_start, at.map_or(0, super::excerpt_start));
            out.push(RuntimeSelection { kind: KIND, path: rel_path.to_string(), line: idx + 1, api, evidence });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn apis(lang: Lang, src: &str) -> Vec<(usize, &'static str)> {
        scan(lang, "x", src, None, &BTreeSet::new()).into_iter().map(|r| (r.line, r.api)).collect()
    }

    #[test]
    fn values_chosen_at_run_time_are_recorded_and_literals_are_not() {
        let py = "import hashlib\nh = hashlib.new(name)\nh = hashlib.new('md5')\nh = hashlib.new(f\"sha{n}\")\nh = hashlib.new(b'md5')\n# hashlib.new(name)\n";
        assert_eq!(apis(Lang::Python, py), [(2, "hashlib.new"), (4, "hashlib.new")]);
        let java = "Cipher c = Cipher.getInstance(alg);\nCipher d = Cipher.getInstance(\"AES/GCM/NoPadding\");\nMessageDigest m = MessageDigest.getInstance(cfg.digest(), p);\n";
        assert_eq!(apis(Lang::Jvm, java), [(1, "JCA getInstance"), (3, "JCA getInstance")]);
        let js = "crypto.createHash(a)\ncrypto.createHash('md5')\ncrypto.createHash(`sha${n}`)\ncrypto.createHash(`md5`)\nfunction createHash(alg) {}\nawait crypto.subtle.digest(alg, data)\ncreateHash(`${t}${secret}`)\nk.generateKey(pw, salt)\nsubtle.importKey(fmt, raw, { name: 'AES-GCM' }, false, u)\nsubtle.importKey('raw', raw, alg, false, u)\nsubtle.sign({ name: algName }, k, d)\n";
        assert_eq!(apis(Lang::Js, js), [(1, "node:crypto"), (3, "node:crypto"), (6, "WebCrypto"), (10, "WebCrypto"), (11, "WebCrypto")]);
        // A name imported from `crypto` is the module's.
        let imported = "const { createHash } = require('node:crypto');\ncreateHash(alg);\ncreateHash('md5');\n";
        assert_eq!(apis(Lang::Js, imported), [(2, "node:crypto")]);
        let c = "const EVP_MD *md = EVP_get_digestbyname(name);\nmd = EVP_MD_fetch(NULL, alg, NULL);\nmd = EVP_MD_fetch(NULL, \"SHA256\", NULL);\n";
        assert_eq!(apis(Lang::C, c), [(1, "OpenSSL by name"), (2, "OpenSSL fetch")]);
        let cs = "var h = HashAlgorithm.Create(name);\nvar d = HashAlgorithm.Create(\"SHA256\");\nvar o = CryptoConfig.CreateFromName(n);\nvar e = HashAlgorithm.Create();\n";
        assert_eq!(apis(Lang::CSharp, cs), [(1, ".NET Create by name"), (3, ".NET Create by name")]);
        let rb = "d = OpenSSL::Digest.new(alg)\nd = OpenSSL::Digest.new('SHA256')\nh = OpenSSL::HMAC.digest(d, key, data)\nh = OpenSSL::HMAC.digest('SHA256', key, data)\n";
        assert_eq!(apis(Lang::Ruby, rb), [(1, "OpenSSL::Digest/Cipher.new"), (3, "OpenSSL::HMAC")]);
        let php = "$h = hash($algo, $d);\n$h = hash('md5', $d);\n$h = hash(\"sha$n\", $d);\n$o->hash($a);\n$c = openssl_encrypt($d, $method, $k);\n";
        assert_eq!(apis(Lang::Php, php), [(1, "hash()"), (3, "hash()"), (5, "openssl_encrypt()")]);
        // Go and Rust have no pattern yet (matrix row C16).
        assert!(apis(Lang::Go, "h := crypto.Hash(id).New()\n").is_empty());
    }

    #[test]
    fn without_syntax_analysis_quoted_text_is_not_a_call() {
        assert!(apis(Lang::Js, "const s = \"crypto.createHash(x)\";\nlog('a \\' crypto.createHash(y)');\n").is_empty());
        assert_eq!(apis(Lang::Js, "log(\"a\\\"\", crypto.createHash(y));\n"), [(1, "node:crypto")]);
    }

    #[test]
    fn long_lines_are_read_in_windows() {
        let line = format!("{}crypto.createHash(alg);{}\n", "var a=1;".repeat(400), "b();".repeat(400));
        let r = scan(Lang::Js, "m.js", &line, None, &BTreeSet::new());
        assert_eq!(r.len(), 1);
        assert!(r[0].evidence.contains("crypto.createHash(alg)") && r[0].evidence.chars().count() <= 201, "{}", r[0].evidence);
    }

    #[test]
    fn a_resolved_line_is_not_recorded_again() {
        let src = "d = 'md5'\nh = hashlib.new(d)\n";
        let resolved: BTreeSet<usize> = [2].into();
        assert!(scan(Lang::Python, "x", src, None, &resolved).is_empty());
        let r = scan(Lang::Python, "a.py", src, None, &BTreeSet::new());
        assert_eq!(
            r,
            [RuntimeSelection { kind: KIND, path: "a.py".into(), line: 2, api: "hashlib.new", evidence: "h = hashlib.new(d)".into() }]
        );
    }

    #[test]
    fn every_pattern_compiles_and_ends_at_its_parenthesis() {
        for (p, re) in COMPILED.iter() {
            assert!(p.re.ends_with(r"\(") && re.captures_len() == 1, "{}", p.api);
        }
    }

    #[test]
    fn arguments_are_split_at_top_level_commas() {
        let t = "f(a(b, c), [1, 2], 'x,y', {k: 1})";
        assert_eq!([0, 1, 2, 3].map(|n| argument(t, 2, n)), [Some("a(b, c)"), Some("[1, 2]"), Some("'x,y'"), Some("{k: 1}")]);
        assert_eq!(argument(t, 2, 4), Some(""), "past the last argument: none");
        assert_eq!(argument("f()", 2, 0), Some(""));
        assert_eq!(argument("f(a,", 2, 1), None, "the line ends first");
    }
}
