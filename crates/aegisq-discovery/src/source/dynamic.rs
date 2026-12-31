//! Runtime-selected algorithms (COMPLETENESS_MATRIX C16): calls that take
//! the algorithm as a value the scan cannot resolve, such as
//! `hashlib.new(name)`, `Cipher.getInstance(alg)`, `crypto.createHash(a)`
//! or `EVP_get_digestbyname(s)`.
//!
//! Such a call uses *some* algorithm, chosen at run time: the scan can say
//! neither which one nor that it is safe. It is reported as an uncertainty
//! record, never as a finding, so the classification table (G-CRYPTO) is
//! unchanged, and never dropped, so a scan with no findings does not read
//! as a scan with nothing unresolved.
//!
//! **Each call is judged by itself**, by where it stands in the file and not by
//! its line: minified code is one line, and one literal in it says nothing about
//! the other calls. There is one record for each call, also for several on one
//! line. A call has none if its argument is a literal, a constant that syntax
//! analysis followed, or an expression that itself names an algorithm
//! (`OpenSSL::Digest::SHA256.new`). A literal counts only if a rule reads it:
//! a call in a form that no rule knows has a record. Without syntax analysis
//! constants are not followed. A call whose arguments are too long to read
//! ([`MAX_ARGUMENTS`], [`WORK`]), or are on lines that nothing reads together,
//! has a record: too many are better than too few.
//!
//! The patterns are a fixed list of selection APIs; a selection API not on
//! the list is not reported (see the matrix, C16).

use super::{lexical, Lang};
use regex::Regex;
use serde::Serialize;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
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
    /// Matches the callee up to and including its opening parenthesis, or, in
    /// Ruby, the space that stands for it.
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
    named("hashlib.file_digest", r"\bhashlib\.file_digest\(", 1, "digest"),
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
    p(Lang::Ruby, "OpenSSL::Digest/Cipher.new", r"\bOpenSSL::(?:Digest|Cipher)\.new(?:\(| +)|\bOpenSSL::PKey\.generate_key(?:\(| +)", 0),
    p(Lang::Ruby, "OpenSSL::HMAC", r"\bOpenSSL::HMAC\.new(?:\(| +)", 1),
    p(Lang::Ruby, "OpenSSL::HMAC", r"\bOpenSSL::HMAC\.(?:digest|hexdigest|base64digest)(?:\(| +)", 0),
    p(Lang::Php, "hash()", r"(?:^|[^\w>:$.])(?i:hash|hash_hmac|hash_init|hash_file|hash_pbkdf2|hash_hkdf)\(", 0),
    p(Lang::Php, "openssl_encrypt()", r"(?:^|[^\w>:$.])(?i:openssl_encrypt|openssl_decrypt|openssl_digest)\(", 1),
];

static COMPILED: LazyLock<Vec<(&'static Pattern, Regex)>> =
    LazyLock::new(|| PATTERNS.iter().map(|p| (p, Regex::new(p.re).expect("runtime-selection pattern compiles"))).collect());

/// The words of which one is where a call of [`PATTERNS`] starts; none for PHP,
/// whose names have no case.
fn words(lang: Lang) -> &'static [&'static str] {
    match lang {
        Lang::Python => &["hashlib", "AES", "jwt"],
        Lang::Jvm => &["Cipher", "Signature", "KeyAgreement", "KEM", "Generator", "MessageDigest", "Mac", "KeyFactory"],
        Lang::Js => &["crypto", "require", "import", "subtle"],
        Lang::C => &["EVP_", "OBJ_"],
        Lang::CSharp => &["Algorithm", "HMAC", "CryptoConfig"],
        Lang::Ruby => &["OpenSSL"],
        _ => &[],
    }
}

/// Whether a call of the list can start in `text`. A quick look that saves the
/// reading of most lines. What follows joins no two words to one, but for a
/// backslash at the end of a line, so such a line is let through.
fn may_call(lang: Lang, text: &str) -> bool {
    let words = words(lang);
    words.is_empty() || words.iter().any(|w| text.contains(w)) || text.trim_end().ends_with('\\')
}

static WEB_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\bname\s*:\s*(?:'[^']*'|"[^"]*")\s*(?:[,}]|$)"#).expect("compiles"));

/// How far the arguments of one call are read.
const MAX_ARGUMENTS: usize = super::MAX_LINE;
/// The most arguments of a call that are looked at for one given by its name.
const MAX_NAMED: usize = 16;
/// How many times over the bytes of a file may be read for the arguments of its
/// calls, which can be nested in each other, besides [`SPARE_WORK`] bytes.
const WORK: usize = 16;
const SPARE_WORK: usize = 64 * 1024;

/// How the reading of an argument list ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// At its closing bracket, or at the last argument that was asked for.
    Closed,
    /// With the text.
    Text,
    /// It is too long.
    Limit,
}

/// The first `most` arguments of the call whose list starts after `open` in
/// `text`, trimmed, and how the reading ended. `work` is what may still be read.
fn arguments<'t>(text: &'t str, open: usize, most: usize, work: &mut usize) -> (Vec<&'t str>, End) {
    let b = text.as_bytes();
    let limit = open.saturating_add(MAX_ARGUMENTS.min(*work)).min(b.len());
    let mut out = Vec::new();
    let (mut depth, mut start, mut quote, mut escaped) = (0usize, open, None::<u8>, false);
    for (i, &c) in b[..limit].iter().enumerate().skip(open) {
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
        let closed = match c {
            b'"' | b'\'' | b'`' => {
                quote = Some(c);
                continue;
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                continue;
            }
            b')' | b']' | b'}' if depth > 0 => {
                depth -= 1;
                continue;
            }
            b')' | b']' | b'}' => true,
            b',' if depth == 0 => false,
            _ => continue,
        };
        out.push(text[start..i].trim());
        start = i + 1;
        if closed || out.len() == most {
            *work -= i - open;
            return (out, End::Closed);
        }
    }
    *work -= limit - open;
    (out, if limit < b.len() { End::Limit } else { End::Text })
}

/// The argument of `p` that selects the algorithm in the call whose list starts
/// after `open`, by its name if it is given so: `Ok("")` if the list ends first (a
/// default, not a selection), and how the reading ended if that is not known.
fn selecting<'t>(p: &Pattern, text: &'t str, open: usize, work: &mut usize) -> Result<&'t str, End> {
    let (args, end) = arguments(text, open, if p.name.is_empty() { p.arg + 1 } else { MAX_NAMED }, work);
    let nth = |n: usize| args.get(n).copied().or((end == End::Closed).then_some("")).ok_or(end);
    if p.name.is_empty() {
        return nth(p.arg);
    }
    let name_and_value = |arg: &'t str| {
        let (name, value) = arg.split_once('=')?;
        (!value.starts_with('=') && name.trim_end().bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
            .then(|| (name.trim_end(), value.trim_start()))
    };
    let mut positional = Ok("");
    for n in 0..MAX_NAMED {
        let arg = nth(n)?;
        match name_and_value(arg) {
            Some((name, value)) if name == p.name => return Ok(value),
            // `**options` can hold it.
            _ if arg.starts_with("**") => return Ok(arg),
            None if n == p.arg => positional = Ok(arg),
            _ if arg.is_empty() => break,
            _ => {}
        }
    }
    positional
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
            // A quotation mark alone is a literal that goes on after the text.
            !interpolated && close.is_some_and(|close| close + 2 == arg.len())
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

/// The longest argument that is looked at for the name of an algorithm.
const MAX_NAMING: usize = 200;
/// The most different ones in a file.
const MAX_NAMINGS: usize = 4096;
/// The most excerpts of long lines in a file. Each is read for secrets, which is
/// slow; past it the evidence is the name of the API.
const MAX_EXCERPTS: usize = 200;

/// What is known of the argument of a call.
#[derive(Debug, PartialEq)]
enum Choice {
    /// A literal that a rule reads, or none.
    Fixed,
    /// It is not in this text, but may be in another reading of the call.
    Later,
    /// A value, with its text if that may name an algorithm all the same.
    Value(Option<String>),
    /// Some of what it can be is in a part of the file that no reading takes.
    Unread,
}

/// One call of the list.
#[derive(Debug)]
struct Call {
    api: &'static str,
    choice: Choice,
    /// The last byte of its argument, or of what was read for it.
    end: usize,
}

impl Call {
    /// With what another reading of the same call says: one that knows more of
    /// its argument (a constant that was followed) decides, but not where another
    /// says that a part of the argument is not read.
    fn merge(&mut self, other: Call) {
        match (&self.choice, &other.choice) {
            (Choice::Fixed, Choice::Unread) => *self = other,
            (_, Choice::Later) | (Choice::Unread | Choice::Fixed, _) | (Choice::Value(Some(_)), Choice::Value(_)) => {}
            _ => *self = other,
        }
    }
}

/// Where the statement ends that goes on at `from` in a line of Ruby, or
/// `Limit` if that is further than one call is read. `work` is what may still
/// be read, as in [`arguments`].
fn statement(lang: Lang, text: &str, from: usize, work: &mut usize) -> Result<usize, End> {
    const ENDS: [&str; 10] = [";", "#", "}", " if ", " unless ", " do ", " do\n", " and ", " or ", " ? "];
    let rest = &text[from..];
    let most = MAX_ARGUMENTS.min(*work);
    // A little at first: most statements are short, and a line can have many.
    let mut read = 128;
    loop {
        let mut end = read.min(most).min(rest.len());
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let part = &rest[..end];
        let quotes = lexical::Quotes::new(lang, part);
        let found = ENDS.iter().filter_map(|e| part.match_indices(e).map(|(i, _)| i).find(|i| !quotes.inside(*i))).min();
        if let Some(i) = found.or((end == rest.len()).then_some(end)) {
            *work -= i;
            return Ok(from + i);
        }
        if read >= most {
            *work -= end;
            return Err(End::Limit);
        }
        read *= 2;
    }
}

/// The selecting argument of `p` in `list`, a list without brackets, or `None`
/// if it has fewer arguments.
fn last_argument<'t>(p: &Pattern, list: &'t str) -> Option<&'t str> {
    let mut work = list.len();
    let (args, _) = arguments(list, 0, p.arg, &mut work);
    if args.len() < p.arg {
        return Some("");
    }
    let from = args.last().map_or(0, |a| a.as_ptr() as usize - list.as_ptr() as usize + a.len());
    Some(list[from..].trim_start_matches([' ', ',']).trim())
}

/// Whether a rule reads an algorithm from `call`, the start of a call up to its
/// literal argument. A form that no rule knows must not pass for a call without
/// a weak algorithm.
fn is_read(lang: Lang, call: &str) -> bool {
    let masked = super::Masked::new(lang, call);
    let found = super::LangRules::of(lang)
        .matching(&masked)
        .any(|c| masked.captures(c).iter().any(|caps| !super::algorithms_for(c, lang, call, caps).is_empty()));
    found
}

/// The calls of the list in `text` (a line, or a call rendered as one) that
/// start where `accept` says, with their offsets. The argument of a call that
/// goes on after the text is on a later line, unless the text was `cut` short.
///
/// The text is read with its calls in one piece; offsets are those of `text`.
fn calls_in(lang: Lang, text: &str, cut: bool, work: &mut usize, accept: &dyn Fn(usize) -> bool) -> Vec<(usize, Call)> {
    if !may_call(lang, text) {
        return Vec::new();
    }
    let text = lexical::normalise(lang, text);
    let tight = lexical::tight(lang, &text);
    let text: &str = &tight.text;
    let mut out = Vec::new();
    for (p, re) in COMPILED.iter().filter(|(p, _)| p.lang == lang) {
        for m in re.find_iter(text) {
            let call = m.start() + m.as_str().len() - m.as_str().trim_start_matches(|c: char| !c.is_alphanumeric()).len();
            let place = tight.origin(call);
            if !accept(place) || is_definition(text, call) {
                continue;
            }
            // Without brackets the arguments end with the statement.
            let bare = match (!m.as_str().ends_with('(')).then(|| statement(lang, text, m.end(), work)).transpose() {
                Ok(bare) => bare,
                Err(_) => {
                    out.push((place, Call { api: p.api, choice: Choice::Value(None), end: place }));
                    continue;
                }
            };
            if bare.is_some_and(|end| text[m.end()..end].trim().is_empty()) {
                continue;
            }
            let selected = selecting(p, &text[..bare.unwrap_or(text.len())], m.end(), work);
            let selected = match (selected, bare) {
                // Not after a comma, or another sign that the next line goes on.
                (Err(End::Text), Some(end)) if !text[..end].trim_end().ends_with([',', '\\']) => {
                    last_argument(p, &text[m.end()..end]).ok_or(End::Text)
                }
                (selected, _) => selected,
            };
            let last = match selected {
                // No argument: the bracket after it.
                Ok("") => text.as_bytes()[m.end()..].iter().take(MAX_NAMING).position(|c| *c == b')').map_or(m.end(), |n| m.end() + n + 1),
                Ok(a) => a.as_ptr() as usize - text.as_ptr() as usize + a.len(),
                Err(_) => text.len(),
            };
            let choice = match selected {
                Ok("") => Choice::Fixed,
                Ok(a) if is_literal(lang, a) => {
                    // With the character after it, which some rules want.
                    let end = a.as_ptr() as usize - text.as_ptr() as usize + a.len();
                    let end = (end + 1..=text.len()).find(|i| text.is_char_boundary(*i)).unwrap_or(text.len());
                    if is_read(lang, &text[m.start()..end]) {
                        Choice::Fixed
                    } else {
                        Choice::Value(None)
                    }
                }
                Ok(a) => Choice::Value((a.len() <= MAX_NAMING).then(|| a.to_string())),
                Err(End::Text) if !cut => Choice::Later,
                Err(_) => Choice::Value(None),
            };
            out.push((place, Call { api: p.api, choice, end: tight.origin(last.max(call + 1) - 1) }));
        }
    }
    out
}

/// Whether the argument `arg`, which is not a literal, names an algorithm that
/// has a finding: `OpenSSL::Digest::SHA256.new`, or an imported constant.
fn names_algorithm(lang: Lang, arg: &str, imports: &super::imports::Imports) -> bool {
    let word = arg.strip_prefix("new ").unwrap_or(arg);
    if !word.starts_with(|c: char| c.is_alphabetic() || c == '_') {
        return false;
    }
    let qualified = imports.qualify_call(arg);
    // A name alone says nothing.
    let member = word.contains(['.', ':', '(']) && super::is_named(lang, arg);
    member || qualified.iter().any(|q| super::is_named(lang, &q.text))
}

/// The runtime selections in `text`, a file in `lang`: one for each call of the
/// list whose argument was not resolved, whatever else its line holds. With a
/// syntax analysis, calls rendered on one logical line are read whole and with
/// their constants, and matches in comments and string literals are discarded.
pub fn scan(lang: Lang, rel_path: &str, text: &str, syntax: Option<&crate::ast::Analysis>) -> Vec<RuntimeSelection> {
    if !COMPILED.iter().any(|(p, _)| p.lang == lang) {
        return Vec::new();
    }
    let text: &str = &super::line_ends(text);
    let imports = super::imports::Imports::read(lang, text, syntax);
    // The calls by where they start in the file. The same call can be read as
    // it stands, as part of several rendered ones, and with its imported names.
    let mut calls: BTreeMap<usize, Call> = BTreeMap::new();
    let add = |calls: &mut BTreeMap<usize, Call>, at: usize, call: Call| match calls.entry(at) {
        Entry::Occupied(mut e) => e.get_mut().merge(call),
        Entry::Vacant(e) => drop(e.insert(call)),
    };
    // Those in the body of a wrapper, read with the values that a call to it
    // passes: by the line of that call.
    let mut passed: Vec<(usize, Call)> = Vec::new();
    // As in `super::scan_source_full`.
    let branches = super::code::Code::branches(lang, text);
    // The calls as each of them has it.
    let mut apart: Vec<BTreeMap<usize, Call>> = branches.iter().map(|_| BTreeMap::new()).collect();
    let mut work = text.len().saturating_mul(WORK).saturating_add(SPARE_WORK).saturating_mul(1 + branches.len());
    let mut starts = Vec::new();
    let mut offset = 0;
    let mut comments = lexical::Comments::default();
    let whole = super::code::Code::read(lang, text, syntax);
    for (idx, raw) in text.split_inclusive('\n').enumerate() {
        aegisq_core::clock::tick();
        let line_start = offset;
        starts.push(line_start);
        offset += raw.len();
        // Logical lines: they hold every argument of a call that spans lines.
        for call in syntax.and_then(|a| a.calls.get(&idx)).into_iter().flatten() {
            let mut found = calls_in(lang, &call.text, call.cut, &mut work, &|s| call.accepts(s));
            for q in imports.qualify_call(&call.text) {
                let accept = |s: usize| q.origin(s).is_some_and(|o| call.accepts(o));
                let more = calls_in(lang, &q.text, call.cut, &mut work, &accept);
                found.extend(more.into_iter().filter_map(|(s, c)| Some((q.origin(s)?, c))));
            }
            for (s, c) in found {
                match call.origin(s) {
                    Some(at) => add(&mut calls, at, c),
                    None => passed.push((idx, c)),
                }
            }
        }
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        let code = match syntax {
            Some(_) => (!trimmed.is_empty() && !lexical::is_label(lang, trimmed)).then_some(Cow::Borrowed(line)),
            None => comments.strip(lang, line),
        };
        // As `super::scan_source_full` does: both readings of the line.
        let own = whole.as_ref().map(|w| w.line(lang, line_start..offset)).filter(|own| !own.is_empty());
        let same = code.as_ref().zip(own).is_some_and(|(code, own)| code.starts_with(own));
        let parts = branches.iter().map(|w| (Some(w), Some(w.line(lang, line_start..offset)).filter(|own| !own.is_empty())));
        let readings = [(None, code), (whole.as_ref(), own.map(Cow::Borrowed))];
        for (n, (by_file, code)) in readings.into_iter().chain(parts.map(|(w, own)| (w, own.map(Cow::Borrowed)))).enumerate() {
            let Some(code) = code else { continue };
            let part = by_file.filter(|_| n > 1);
            let again = n == 1 && same;
            let calls = n.checked_sub(2).map_or(&mut calls, |n| &mut apart[n]);
            // Read once for the line, however many calls it holds.
            let quotes = OnceCell::new();
            let live = |s: usize| match syntax {
                _ if part.is_some_and(|w| w.string_at(line_start + s).is_none()) => true,
                _ if part.is_some() => false,
                Some(a) => !a.is_inert(line_start + s),
                None => !quotes.get_or_init(|| lexical::Quotes::new(lang, &code)).inside(s),
            };
            if !again {
                for (s, c) in calls_in(lang, &code, false, &mut work, &live) {
                    add(calls, line_start + s, c);
                }
                for q in imports.qualify(&code, idx) {
                    for (s, c) in calls_in(lang, &q.text, false, &mut work, &|s| q.origin(s).is_some_and(live)) {
                        add(calls, line_start + q.origin(s).unwrap_or(0), c);
                    }
                }
            }
            // Wrapped at the dot: the call starts on this line, and what starts on
            // a later one is read there.
            let wrapped = line.len() <= super::MAX_LINE && (!imports.is_empty() || may_call(lang, &code));
            let joined = match by_file {
                _ if !wrapped => None,
                Some(w) => (syntax.is_none() || part.is_some()).then(|| w.joined(lang, line_start)).flatten(),
                _ => lexical::joined(lang, &code, raw.len(), &text[offset..], syntax.is_none(), None),
            };
            if let Some(j) = joined {
                let mut add = |at: usize, end: Option<usize>, mut c: Call| {
                    let at = line_start + at;
                    if part.zip(end).is_some_and(|(w, end)| w.skips_in(at..line_start + j.origin(end).0)) {
                        c.choice = Choice::Unread;
                    }
                    add(calls, at, c);
                };
                let here = |s: usize| Some(j.origin(s)).filter(|(at, line)| *line == 0 && live(*at)).map(|(at, _)| at);
                for (s, c) in calls_in(lang, &j.text, false, &mut work, &|s| here(s).is_some()) {
                    add(here(s).unwrap_or(0), Some(c.end), c);
                }
                for q in imports.qualify_call(&j.text) {
                    let place = |s: usize| q.origin(s).and_then(here).filter(|at| !imports.covers(text, line_start + at, idx));
                    for (s, c) in calls_in(lang, &q.text, false, &mut work, &|s| place(s).is_some()) {
                        // The argument is no inserted text, so it has no place: at
                        // most to the end of what was joined.
                        let end = q.origin(c.end).or(j.text.len().checked_sub(1));
                        add(place(s).unwrap_or(0), end, c);
                    }
                }
            }
        }
    }
    // Two readings that differ are of two arguments, and each counts. Where they
    // agree, the tree can know more of the one argument.
    let mut calls: BTreeMap<usize, Vec<Call>> = calls.into_iter().map(|(at, c)| (at, vec![c])).collect();
    let mut places: Vec<usize> = apart.iter().flat_map(|calls| calls.keys().copied()).collect();
    places.sort_unstable();
    places.dedup();
    for at in places {
        let mut each: Vec<Call> = apart.iter_mut().filter_map(|calls| calls.remove(&at)).collect();
        each.dedup_by(|a, b| a.choice == b.choice);
        if let (1, Some(all)) = (each.len(), calls.get_mut(&at)) {
            all.iter_mut().zip(each).for_each(|(c, other)| c.merge(other));
        } else {
            calls.insert(at, each);
        }
    }
    let mut known: HashMap<String, bool> = HashMap::new();
    let mut chosen = |c: Call| match c.choice {
        Choice::Fixed => None,
        Choice::Value(None) | Choice::Later | Choice::Unread => Some(c.api),
        Choice::Value(Some(arg)) => {
            let named = match known.get(&arg) {
                Some(named) => *named,
                None if known.len() >= MAX_NAMINGS => false,
                None => {
                    let named = names_algorithm(lang, &arg, &imports);
                    known.insert(arg, named);
                    named
                }
            };
            (!named).then_some(c.api)
        }
    };
    // By line, and where on it, if that is known.
    let mut found: Vec<(usize, usize, &'static str)> = Vec::new();
    for (at, each) in calls {
        if let Some(api) = each.into_iter().find_map(&mut chosen) {
            let idx = starts.partition_point(|s| *s <= at).saturating_sub(1);
            found.push((idx, at - starts[idx], api));
        }
    }
    found.extend(passed.into_iter().filter_map(|(idx, c)| Some((idx, 0, chosen(c)?))));
    found.sort_by_key(|(idx, at, _)| (*idx, *at));
    let context = aegisq_core::untrusted::Context::with(text, branches.iter().map(super::code::Code::text).collect());
    let mut excerpts = 0;
    // The evidence of a line that is shown from its start.
    let mut whole: Option<(usize, String)> = None;
    let mut out = Vec::with_capacity(found.len());
    for (idx, at, api) in found {
        // Not looked for: a line can be the whole file, and hold many calls.
        let end = starts.get(idx + 1).map_or(text.len(), |next| *next);
        let line = text[starts[idx]..end].trim_end_matches(['\n', '\r']);
        let evidence = if line.len() <= super::MAX_LINE {
            if whole.as_ref().is_none_or(|(of, _)| *of != idx) {
                whole = Some((idx, context.redact(line, starts[idx], 0)));
            }
            whole.as_ref().map_or_else(String::new, |(_, e)| e.clone())
        } else if excerpts < MAX_EXCERPTS {
            excerpts += 1;
            context.redact(line, starts[idx], super::excerpt_start(at))
        } else {
            api.to_string()
        };
        out.push(RuntimeSelection { kind: KIND, path: rel_path.to_string(), line: idx + 1, api, evidence });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apis(lang: Lang, src: &str) -> Vec<(usize, &'static str)> {
        scan(lang, "x", src, None).into_iter().map(|r| (r.line, r.api)).collect()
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
        // A literal that starts at the end of a line without brackets.
        let rb = "d = OpenSSL::Digest.new '\nh = OpenSSL::HMAC.new k, \"\nMD5\"\nd = OpenSSL::Digest.new ''\n";
        assert_eq!(apis(Lang::Ruby, rb)[..2], [(1, "OpenSSL::Digest/Cipher.new"), (2, "OpenSSL::HMAC")]);
        // Go and Rust have no pattern yet (matrix row C16).
        assert!(apis(Lang::Go, "h := crypto.Hash(id).New()\n").is_empty());
    }

    /// The quick look lets every word through that a pattern starts with, also
    /// where it is written in another way.
    #[test]
    fn the_quick_look_misses_no_start_of_a_call() {
        let mut starts = 0;
        for p in PATTERNS {
            let re = p.re.replace(r"\b", " ").replace("(?i:", " ").replace("(?:", " ");
            let start = &re[..[r"\.", r"\(", "::"].iter().filter_map(|e| re.find(e)).min().unwrap()];
            for word in start.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| w.len() > 1) {
                assert!(may_call(p.lang, word), "{}: {word}", p.api);
                starts += 1;
            }
        }
        assert!(starts > 40, "{starts}");
        for lang in [Lang::Python, Lang::Jvm, Lang::Js, Lang::C, Lang::CSharp, Lang::Ruby] {
            assert!(!may_call(lang, "x = f(a, b)"), "{lang:?}");
        }
        assert_eq!(apis(Lang::C, "x = f(EV\\\nP_get_digestbyname(name));\n"), [(1, "OpenSSL by name")]);
        assert_eq!(
            apis(Lang::CSharp, "using System.Security.Cryptography;\nvar h = HashAlgorithm\n  .Create(name);\n"),
            [(2, ".NET Create by name")]
        );
    }

    #[test]
    fn without_syntax_analysis_quoted_text_is_not_a_call() {
        assert!(apis(Lang::Js, "const s = \"crypto.createHash(x)\";\nlog('a \\' crypto.createHash(y)');\n").is_empty());
        assert_eq!(apis(Lang::Js, "log(\"a\\\"\", crypto.createHash(y));\n"), [(1, "node:crypto")]);
    }

    #[test]
    fn long_lines_are_read_in_windows() {
        let line = format!("{}crypto.createHash(alg);{}\n", "var a=1;".repeat(400), "b();".repeat(400));
        let r = scan(Lang::Js, "m.js", &line, None);
        assert_eq!(r.len(), 1);
        assert!(r[0].evidence.contains("crypto.createHash(alg)") && r[0].evidence.chars().count() <= 201, "{}", r[0].evidence);
    }

    /// Each call without brackets read the rest of its line, ten times over.
    #[test]
    fn calls_without_brackets_on_one_line_are_read_in_linear_time() {
        for piece in
            ["OpenSSL::Digest.new \"", "OpenSSL::Digest.new \"md5\" ", "OpenSSL::HMAC.new k, 'md5'; ", "OpenSSL::Cipher.new \u{e9} "]
        {
            crate::growth::assert_linear(piece, 4_000, |n| piece.repeat(n), |s| _ = scan(Lang::Ruby, "a.rb", s, None));
        }
        // What is too far to be read is not taken for a literal, and the first
        // statement ends where it did.
        let far = format!("OpenSSL::Digest.new x{} if y", " + x".repeat(MAX_ARGUMENTS));
        assert_eq!(apis(Lang::Ruby, &far), [(1, "OpenSSL::Digest/Cipher.new")]);
        for size in [1, 60, 61, 62, 63, 64, 125, 126, 127, 128, 300] {
            let name = "\u{e9}".repeat(size);
            assert_eq!(apis(Lang::Ruby, &format!("OpenSSL::HMAC.new '{name} if ', 'md5' if a")), [], "{size}");
            assert_eq!(apis(Lang::Ruby, &format!("OpenSSL::HMAC.new '{name} if ', b if a")), [(1, "OpenSSL::HMAC")], "{size}");
        }
    }

    #[test]
    fn a_resolved_line_is_not_recorded_again() {
        let src = "d = 'md5'\nh = hashlib.new(d)\n";
        #[cfg(feature = "ast")]
        {
            let analysis = crate::ast::analyze(crate::ast::Grammar::Python, src).unwrap();
            assert!(scan(Lang::Python, "a.py", src, Some(&analysis)).is_empty());
        }
        // Without syntax analysis the constant is not followed.
        let r = scan(Lang::Python, "a.py", src, None);
        assert_eq!(
            r,
            [RuntimeSelection { kind: KIND, path: "a.py".into(), line: 2, api: "hashlib.new", evidence: "h = hashlib.new(d)".into() }]
        );
    }

    #[test]
    fn every_pattern_compiles_and_ends_at_its_parenthesis() {
        for (p, re) in COMPILED.iter() {
            let end = if p.lang == Lang::Ruby { r"(?:\(| +)" } else { r"\(" };
            assert!(p.re.ends_with(end) && re.captures_len() == 1, "{}", p.api);
        }
    }

    #[test]
    fn arguments_are_split_at_top_level_commas() {
        let read = |text, open, most| arguments(text, open, most, &mut 10_000);
        let t = "f(a(b, c), [1, 2], 'x,y', {k: 1})";
        assert_eq!(read(t, 2, 9), (vec!["a(b, c)", "[1, 2]", "'x,y'", "{k: 1}"], End::Closed));
        assert_eq!(read(t, 2, 1), (vec!["a(b, c)"], End::Closed));
        assert_eq!(read("f()", 2, 1), (vec![""], End::Closed));
        assert_eq!(read("f(a,", 2, 2), (vec!["a"], End::Text), "the text ends first");
        let long = format!("f({})", "a".repeat(MAX_ARGUMENTS));
        assert_eq!(read(&long, 2, 1), (vec![], End::Limit));
        let mut work = 3;
        assert_eq!((arguments(t, 2, 1, &mut work), work), ((vec![], End::Limit), 0));
    }
}
