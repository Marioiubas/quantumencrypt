//! What a line looks like to the rules: the literal forms of each language
//! brought to one spelling, comments at the start of a line, and calls
//! wrapped at the dot.
//!
//! The rules read a quoted string as `"…"` or `'…'` and a key size as three
//! to five decimal digits. Languages write both in more ways, and a form the
//! rules do not read used to leave no trace at all: `` createHash(`md5`) ``,
//! `hashlib.new(u"md5")`, `GetCipher(@"DES")`, `Rsa::generate(1_024)`,
//! `RSA.Create(0x400)`, `RSA.generate(4096 // 4)`. [`normalise`] rewrites them
//! **in place**: the result has the length of the input, and every other
//! byte is where it was, so an offset in one is an offset in the other.
//! Only what the rules match changes, never the evidence of a finding.
//!
//! This is a scanner for one line (or one rendered call), not a parser: it
//! does not know whether the line starts inside a string that an earlier
//! line opened. When it misjudges one, a literal keeps its own form, and a
//! selection API called with it is recorded as chosen at run time (module
//! `dynamic`), because a form the rules do not read never counts as a
//! literal there.

use super::Lang;
use std::borrow::Cow;
use std::ops::Range;

/// How many times over the bytes of a text may be read, for text that nests
/// interpolated strings. Past it the rest keeps its own form.
const WORK: usize = 16;
/// How deep interpolated strings are followed into each other.
const DEPTH: usize = 16;
/// The most lines a call wrapped at the dot is read over.
const JOINED_LINES: usize = 16;

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Languages whose comments are `//` and `/* */`.
fn slashes(lang: Lang) -> bool {
    !matches!(lang, Lang::Python | Lang::Ruby)
}

fn find(b: &[u8], from: usize, end: usize, what: &[u8]) -> Option<usize> {
    b.get(from..end)?.windows(what.len()).position(|w| w == what).map(|p| from + p)
}

/// How a string literal is delimited, as [`Lexer::string_end`] reads it.
#[derive(Clone, Copy)]
struct Delimiter<'a> {
    close: &'a [u8],
    /// `\` escapes the next character.
    escapes: bool,
    /// A doubled quote stands for a quote (C# `@"…"`).
    doubled: bool,
    /// What opens interpolated code, up to its `}`.
    hole: Option<&'a [u8]>,
}

struct Lexer<'a> {
    lang: Lang,
    b: &'a [u8],
    /// The rewritten bytes, once something was rewritten.
    out: Option<Vec<u8>>,
    /// Bytes that may still be read.
    work: usize,
}

impl Lexer<'_> {
    /// Replace `r`, which holds ASCII only, by `with`, padded with spaces:
    /// in front if `right`, else behind. Leaves `r` alone if it is too short.
    fn put(&mut self, r: Range<usize>, with: &[u8], right: bool) {
        if with.len() > r.len() || !self.b[r.clone()].is_ascii() {
            return;
        }
        let pad = r.len() - with.len();
        let out = self.out.get_or_insert_with(|| self.b.to_vec());
        out[r.clone()].fill(b' ');
        let at = r.start + if right { pad } else { 0 };
        out[at..at + with.len()].copy_from_slice(with);
    }

    /// The end of the string literal whose text starts at `i`: where its
    /// closing delimiter starts, and the ranges of interpolated code in it.
    /// `None` if it does not close before `end`.
    fn string_end(&mut self, mut i: usize, end: usize, d: Delimiter<'_>, depth: usize) -> Option<(usize, Vec<Range<usize>>)> {
        let mut holes = Vec::new();
        while i < end {
            self.work = self.work.checked_sub(1)?;
            let rest = &self.b[i..end];
            if d.escapes && rest[0] == b'\\' {
                i += 2;
            } else if rest.starts_with(d.close) {
                if d.doubled && rest.get(1) == Some(&rest[0]) {
                    i += 2;
                } else {
                    return Some((i, holes));
                }
            } else if let Some(h) = d.hole.filter(|h| rest.starts_with(h)) {
                if h == b"{" && rest.get(1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                let from = i + h.len();
                i = self.hole_end(from, end, depth + 1)?;
                holes.push(from..i);
                i += 1;
            } else {
                i += 1;
            }
        }
        None
    }

    /// The `}` that ends the interpolated code starting at `i`.
    fn hole_end(&mut self, mut i: usize, end: usize, depth: usize) -> Option<usize> {
        let mut open = 0usize;
        while i < end {
            self.work = self.work.checked_sub(1)?;
            match self.b[i] {
                b'{' => open += 1,
                b'}' if open == 0 => return Some(i),
                b'}' => open -= 1,
                q @ (b'"' | b'\'' | b'`') => {
                    if depth > DEPTH {
                        return None;
                    }
                    let hole: Option<&[u8]> = (q == b'`' && self.lang == Lang::Js).then_some(b"${");
                    let d = Delimiter { close: &[q], escapes: true, doubled: false, hole };
                    if let Some((close, _)) = self.string_end(i + 1, end, d, depth) {
                        i = close;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// Read the string literal whose prefix starts at `start` and whose
    /// opening quotes start at `quote`, give it plain quotes if it has other
    /// delimiters, and return where it ends and the code interpolated in it.
    fn string(&mut self, start: usize, quote: usize, end: usize) -> Option<(usize, Vec<Range<usize>>)> {
        let q = self.b[quote];
        let prefix = &self.b[start..quote];
        let has = |c: u8| prefix.iter().any(|p| p.eq_ignore_ascii_case(&c));
        let triple = self.b[quote..end].starts_with(&[q, q, q])
            && (self.lang == Lang::Python || (q == b'"' && matches!(self.lang, Lang::Jvm | Lang::CSharp)));
        // C# raw strings, and Rust's, close with what they opened with.
        let hashes = prefix.iter().filter(|c| **c == b'#').count();
        let open = if triple { self.b[quote..end].iter().take_while(|c| **c == q).count() } else { 1 };
        let open = if triple && self.lang != Lang::CSharp { 3 } else { open };
        let mut close = vec![q; open];
        close.resize(open + hashes, b'#');
        let hole: Option<&[u8]> = match self.lang {
            Lang::Js if q == b'`' => Some(b"${"),
            Lang::Python if has(b'f') || has(b't') => Some(b"{"),
            Lang::CSharp if has(b'$') => Some(b"{"),
            Lang::Jvm if q == b'"' => Some(b"${"),
            Lang::Ruby if q == b'"' => Some(b"#{"),
            _ => None,
        };
        let doubled = self.lang == Lang::CSharp && has(b'@');
        let raw = doubled
            || (self.lang == Lang::CSharp && triple)
            || (self.lang == Lang::Rust && has(b'r'))
            || (self.lang == Lang::Go && q == b'`');
        let body = quote + open;
        let (at, holes) = self.string_end(body, end, Delimiter { close: &close, escapes: !raw, doubled, hole }, 0)?;
        let after = at + close.len();
        let plain = start == quote && open == 1 && q != b'`';
        let text = &self.b[body..at];
        // A shell command in Ruby and PHP, not a string.
        let string = q != b'`' || matches!(self.lang, Lang::Js | Lang::Go);
        let to = [match q {
            b'`' if self.lang == Lang::Go => b'"',
            b'`' => b'\'',
            _ => q,
        }];
        if !plain && string && holes.is_empty() && !text.iter().any(|c| matches!(c, b'"' | b'\'')) {
            self.put(start..body, &to, true);
            self.put(at..after, &to, false);
        }
        Some((after, holes))
    }

    /// The integer literal at `i`: its value, its end, and whether it is
    /// written as plain decimal digits. `None` if it is no integer.
    fn integer(&self, i: usize, end: usize) -> Option<(u64, usize, bool)> {
        let b = &self.b[..end];
        let radix = match b.get(i + 1).map(u8::to_ascii_lowercase) {
            _ if b[i] != b'0' => 10,
            Some(b'x') => 16,
            Some(b'b') => 2,
            Some(b'o') => 8,
            // A leading zero: octal, but in C# and Rust.
            Some(b'0'..=b'9' | b'_') if !matches!(self.lang, Lang::CSharp | Lang::Rust) => 8,
            _ => 10,
        };
        let prefixed = radix != 10 && !b[i + 1].is_ascii_digit() && b[i + 1] != b'_';
        let mut k = i + if prefixed { 2 } else { 0 };
        let (mut value, mut digits, mut plain) = (0u64, 0usize, radix == 10);
        while let Some(&c) = b.get(k) {
            if let Some(d) = (c as char).to_digit(radix) {
                value = value.checked_mul(u64::from(radix))?.checked_add(u64::from(d))?;
                digits += 1;
            } else if c == b'_' || (c == b'\'' && self.lang == Lang::C && b.get(k + 1).is_some_and(|n| n.is_ascii_hexdigit())) {
                plain = false;
            } else {
                break;
            }
            k += 1;
        }
        let suffix = k;
        while b.get(k).is_some_and(|c| is_ident(*c)) {
            k += 1;
        }
        let suffix = std::str::from_utf8(&b[suffix..k]).ok()?;
        let known = match self.lang {
            Lang::Rust => ["u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"].contains(&suffix),
            Lang::Jvm | Lang::Python => suffix.eq_ignore_ascii_case("l"),
            Lang::Js => suffix == "n",
            Lang::C | Lang::CSharp => suffix.len() <= 3 && suffix.bytes().all(|c| matches!(c.to_ascii_lowercase(), b'u' | b'l' | b'z')),
            _ => false,
        };
        let float = b.get(k) == Some(&b'.') && b.get(k + 1).is_some_and(u8::is_ascii_digit);
        (digits > 0 && !float && (suffix.is_empty() || known)).then_some((value, k, plain && suffix.is_empty()))
    }

    /// Rewrite the integer at `i`, and the arithmetic on integers it starts
    /// when nothing stands before it that belongs to the same expression
    /// (`first`), as one decimal number. Returns where to read on.
    fn number(&mut self, i: usize, end: usize, first: bool) -> usize {
        let word_end = || i + self.b[i..end].iter().take_while(|c| is_ident(**c)).count();
        let Some((value, after, plain)) = self.integer(i, end) else { return word_end() };
        let mut terms = vec![value];
        let mut ops: Vec<&'static str> = Vec::new();
        let mut last = after;
        while first && ops.len() < 8 {
            let at = last + self.b[last..end].iter().take_while(|c| **c == b' ').count();
            let Some(op) = operator(&self.b[at..end], self.lang) else { break };
            let at = at + op.len();
            let at = at + self.b[at..end].iter().take_while(|c| **c == b' ').count();
            if !self.b[at..end].first().is_some_and(u8::is_ascii_digit) {
                break;
            }
            let Some((v, k, _)) = self.integer(at, end) else { break };
            terms.push(v);
            ops.push(op);
            last = k;
        }
        // Part of a longer expression: its value is not known.
        if !ops.is_empty() && !continues(&self.b[last..end], self.lang) {
            if let Some(v) = evaluate(terms, ops, self.lang) {
                self.put(i..last, v.to_string().as_bytes(), true);
                return last;
            }
        }
        if !plain {
            self.put(i..after, value.to_string().as_bytes(), true);
        }
        after
    }

    fn run(&mut self) {
        // Plain code still to read: the whole text, then interpolated code.
        let mut ranges = Vec::new();
        ranges.push(0..self.b.len());
        while let Some(r) = ranges.pop() {
            let (mut i, end) = (r.start, r.end);
            // The last byte read that is not a space, and the one before.
            let (mut prev, mut before) = (b'(', b' ');
            while i < end {
                if self.work == 0 {
                    return;
                }
                self.work -= 1;
                let c = self.b[i];
                let next = self.b[i + 1..end].first().copied().unwrap_or(b' ');
                let from = i;
                match c {
                    b'/' if slashes(self.lang) && next == b'/' => i = find(self.b, i, end, b"\n").unwrap_or(end),
                    b'/' if slashes(self.lang) && next == b'*' => i = find(self.b, i + 2, end, b"*/").map_or(end, |e| e + 2),
                    b'/' if self.lang == Lang::Js && b"(,=:[!&|?{};\n".contains(&prev) => i = self.regex_end(i + 1, end).unwrap_or(i + 1),
                    b'#' if matches!(self.lang, Lang::Python | Lang::Ruby) => i = find(self.b, i, end, b"\n").unwrap_or(end),
                    b'"' | b'\'' | b'`' => match self.string(i, i, end) {
                        Some((after, holes)) => {
                            ranges.extend(holes);
                            i = after;
                        }
                        None => i += 1,
                    },
                    b'@' | b'$' if self.lang == Lang::CSharp => {
                        let quote = i + self.b[i..end].iter().take_while(|c| matches!(c, b'@' | b'$')).count();
                        match (self.b[quote..end].first() == Some(&b'"')).then(|| self.string(i, quote, end)).flatten() {
                            Some((after, holes)) => {
                                ranges.extend(holes);
                                i = after;
                            }
                            None => i = quote,
                        }
                    }
                    _ if c.is_ascii_digit() && prev == b'.' && from > 0 && self.b[from - 1] == b'.' => {
                        i += self.b[i..end].iter().take_while(|c| is_ident(**c)).count();
                    }
                    _ if c.is_ascii_digit() => {
                        let first = b"(,=:[{;?\n".contains(&prev) || (prev == b'>' && before == b'=');
                        i = self.number(i, end, first);
                    }
                    _ if is_ident(c) => {
                        i += self.b[i..end].iter().take_while(|c| is_ident(**c)).count();
                        if let Some(quote) = self.prefix(from, i, end) {
                            if let Some((after, holes)) = self.string(from, quote, end) {
                                ranges.extend(holes);
                                i = after;
                            }
                        }
                    }
                    _ => i += 1,
                }
                if c != b' ' && c != b'\t' {
                    before = if i - from > 1 { self.b[i - 2] } else { prev };
                    prev = self.b[i - 1];
                }
            }
        }
    }

    /// Where the quotes of a string start if the word at `from..to` is the
    /// prefix of one (`b"…"`, `r#"…"#`, `u8"…"`).
    fn prefix(&self, from: usize, to: usize, end: usize) -> Option<usize> {
        let word = std::str::from_utf8(&self.b[from..to]).ok()?;
        let known = match self.lang {
            Lang::Python => word.len() <= 2 && word.bytes().all(|c| matches!(c.to_ascii_lowercase(), b'b' | b'r' | b'u' | b'f' | b't')),
            Lang::Rust => matches!(word, "b" | "c" | "r" | "br" | "cr"),
            Lang::C => matches!(word, "L" | "u" | "U" | "u8"),
            Lang::Php => word.eq_ignore_ascii_case("b"),
            _ => false,
        };
        if !known {
            return None;
        }
        let hashes =
            if self.lang == Lang::Rust && word.ends_with('r') { self.b[to..end].iter().take_while(|c| **c == b'#').count() } else { 0 };
        let quote = to + hashes;
        match self.b[quote..end].first() {
            Some(b'"') => Some(quote),
            Some(b'\'') if matches!(self.lang, Lang::Python | Lang::Php) => Some(quote),
            _ => None,
        }
    }

    /// The end of the regular-expression literal whose text starts at `i`.
    fn regex_end(&mut self, mut i: usize, end: usize) -> Option<usize> {
        let mut class = false;
        while i < end {
            self.work = self.work.checked_sub(1)?;
            match self.b[i] {
                b'\\' => i += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => return Some(i + 1),
                b'\n' => return None,
                _ => {}
            }
            i += 1;
        }
        None
    }
}

/// The arithmetic operator `rest` starts with, if it does.
fn operator(rest: &[u8], lang: Lang) -> Option<&'static str> {
    let two = rest.get(..2).unwrap_or(rest);
    match two {
        b"**" => return Some("**"),
        b"<<" => return Some("<<"),
        b">>" => return Some(">>"),
        b"//" => return (lang == Lang::Python).then_some("//"),
        b"/*" | b"&&" | b"||" | b"->" => return None,
        _ => {}
    }
    // `|`, `&` and `^` do not make key sizes; they only end the known part.
    ["+", "-", "*", "/", "%", "^", "|", "&"].into_iter().find(|o| rest.starts_with(o.as_bytes()))
}

/// Whether the expression a number belongs to goes on in `rest`, the text
/// just after it: more digits, a member, an operator. What the whole is worth
/// is then not known.
pub(super) fn continues(rest: &[u8], lang: Lang) -> bool {
    match rest.first() {
        Some(c) if is_ident(*c) || *c == b'.' => true,
        Some(b'\'') => lang == Lang::C && rest.get(1).is_some_and(u8::is_ascii_digit),
        _ => {
            let at = rest.iter().take_while(|c| **c == b' ').count();
            // `2048 if strong else 1024`
            let word =
                matches!(lang, Lang::Python | Lang::Ruby) && [&b"if "[..], b"or ", b"and "].iter().any(|w| rest[at..].starts_with(w));
            word || operator(&rest[at..], lang).is_some()
        }
    }
}

/// The value of `terms` joined by `ops`, with the precedence of `lang`: Go
/// shifts bind as tightly as `*`, elsewhere they come last. `None` for what
/// is not a whole number in every language, or does not fit.
fn evaluate(mut terms: Vec<u64>, mut ops: Vec<&'static str>, lang: Lang) -> Option<u64> {
    // Right to left: powers bind tighter on their right.
    while let Some(i) = ops.iter().rposition(|o| *o == "**") {
        terms[i] = terms[i].checked_pow(u32::try_from(terms[i + 1]).ok()?)?;
        terms.remove(i + 1);
        ops.remove(i);
    }
    let levels: [&[&str]; 3] = match lang {
        Lang::Go => [&["*", "/", "%", "<<", ">>"], &["+", "-"], &[]],
        _ => [&["*", "/", "//", "%"], &["+", "-"], &["<<", ">>"]],
    };
    for level in levels {
        while let Some(i) = ops.iter().position(|o| level.contains(o)) {
            let (a, b) = (terms[i], terms[i + 1]);
            terms[i] = match ops[i] {
                "*" => a.checked_mul(b)?,
                // Exact, so that it does not matter how a language rounds.
                "/" | "//" if b != 0 && a % b == 0 => a / b,
                "%" if b != 0 => a % b,
                "+" => a.checked_add(b)?,
                "-" => a.checked_sub(b)?,
                "<<" => a.checked_shl(u32::try_from(b).ok()?).filter(|v| v >> b == a)?,
                ">>" => a.checked_shr(u32::try_from(b).ok()?)?,
                _ => return None,
            };
            terms.remove(i + 1);
            ops.remove(i);
        }
    }
    ops.is_empty().then(|| terms[0])
}

/// `text` (a line, or a call rendered as one) with its string and integer
/// literals in the forms the rules read. As long as `text`, and equal to it
/// outside those literals.
pub(crate) fn normalise(lang: Lang, text: &str) -> Cow<'_, str> {
    if !text.bytes().any(|b| b.is_ascii_digit() || matches!(b, b'"' | b'\'' | b'`')) {
        return Cow::Borrowed(text);
    }
    if lang == Lang::Jvm && text.contains("\\u") {
        if let Cow::Owned(t) = java_escapes(text) {
            return Cow::Owned(normalise(lang, &t).into_owned());
        }
    }
    let mut l = Lexer { lang, b: text.as_bytes(), out: None, work: text.len().saturating_mul(WORK) };
    l.run();
    match l.out.map(String::from_utf8) {
        Some(Ok(s)) => Cow::Owned(s),
        // Only whole ASCII ranges are rewritten, so the bytes stay UTF-8.
        _ => Cow::Borrowed(text),
    }
}

/// Java reads `\u0022` as a quote and `\u000a` as a line break before it
/// looks for strings and comments (JLS 3.3), so text that seems to be in a
/// comment can be code. `text` with the escapes of the characters that
/// delimit strings, comments and lines replaced, padded to the same length.
pub(crate) fn java_escapes(text: &str) -> Cow<'_, str> {
    let b = text.as_bytes();
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while let Some(at) = find(b, i, b.len(), b"\\") {
        let slashes = b[at..].iter().take_while(|c| **c == b'\\').count();
        i = at + slashes;
        // After an even number of backslashes the last one is itself escaped.
        if slashes % 2 == 0 {
            continue;
        }
        let us = b[i..].iter().take_while(|c| **c == b'u').count();
        let hex = b.get(i + us..i + us + 4).and_then(|h| std::str::from_utf8(h).ok()).filter(|_| us > 0);
        let Some(code) = hex.filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit())).and_then(|h| u8::from_str_radix(h, 16).ok()) else {
            continue;
        };
        let start = i - 1;
        let end = i + us + 4;
        i = end;
        let c = match code {
            b'\r' | b'\n' => b'\n',
            b'"' | b'\'' | b'*' | b'/' | b'\\' => code,
            _ => continue,
        };
        let out = out.get_or_insert_with(|| b.to_vec());
        let prev = start.checked_sub(1).map_or(b' ', |p| out[p]);
        // Next to what it belongs with: `/` and `*` of one comment
        // delimiter, a closing quote after the text it closes.
        let behind = match c {
            b'"' | b'\'' => is_ident(prev),
            b'/' => matches!(prev, b'*' | b'/'),
            b'*' => prev == b'/',
            _ => false,
        };
        out[start..end].fill(b' ');
        out[if behind { start } else { end - 1 }] = c;
    }
    match out.map(String::from_utf8) {
        Some(Ok(s)) => Cow::Owned(s),
        _ => Cow::Borrowed(text),
    }
}

/// `text` with every lone carriage return, which Python, Java, JavaScript, C#
/// and C end a line at, replaced by a line feed. The grammars and
/// [`str::lines`] know only `\n` and `\r\n`, so code after a comment that ends
/// in a lone `\r` would count as part of the comment.
pub(crate) fn line_ends(text: &str) -> Cow<'_, str> {
    let b = text.as_bytes();
    let lone = |i: usize| b[i] == b'\r' && b.get(i + 1) != Some(&b'\n');
    let Some(first) = (0..b.len()).find(|i| lone(*i)) else { return Cow::Borrowed(text) };
    let mut out = b.to_vec();
    for (i, c) in out.iter_mut().enumerate().skip(first) {
        if lone(i) {
            *c = b'\n';
        }
    }
    String::from_utf8(out).map_or(Cow::Borrowed(text), Cow::Owned)
}

/// Whether `rest`, the start of a line of code, is a C# preprocessor line
/// that holds only text (`#region`, `#error`). Not if it has a quote: it may
/// then end a string that spans lines, with code after it.
fn is_label(lang: Lang, rest: &str) -> bool {
    let Some(d) = rest.strip_prefix('#').filter(|_| lang == Lang::CSharp && !rest.contains('"')) else { return false };
    let word: &str = d.trim_start().split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("");
    matches!(word, "region" | "endregion" | "error" | "warning" | "pragma")
}

/// Tracks block comments from line to line, for files scanned without a
/// syntax tree.
#[derive(Default)]
pub(super) struct Comments {
    /// Whether the next line starts inside a block comment.
    open: bool,
}

impl Comments {
    /// `line` with the comments it starts with blanked out, or `None` if it
    /// holds nothing else. Lines are to be passed in order.
    ///
    /// Only the start of a line is looked at. A line counts as the inside of
    /// a block comment if one is open and the line starts with `*`, as doc
    /// comments are written: an opening that was misread (`"src/*"`) then
    /// hides nothing but such lines.
    pub(super) fn strip<'a>(&mut self, lang: Lang, line: &'a str) -> Option<Cow<'a, str>> {
        let mut code = line.len() - line.trim_start().len();
        let was_open = self.open;
        self.track(lang, line);
        if was_open && line[code..].starts_with('*') && slashes(lang) {
            code = code + line[code..].find("*/")? + 2;
        }
        loop {
            code += line[code..].len() - line[code..].trim_start().len();
            let rest = &line[code..];
            let hash = match lang {
                Lang::Python | Lang::Ruby => rest.starts_with('#'),
                Lang::Php => rest.starts_with('#') && !rest.starts_with("#["),
                _ => false,
            };
            if rest.is_empty() || hash || is_label(lang, rest) {
                return None;
            } else if slashes(lang) && rest.starts_with("/*") {
                code = code + 2 + rest[2..].find("*/")? + 2;
            } else if slashes(lang) && rest.starts_with("//") {
                // A Java escape can end the line, and the comment, early.
                let end = (lang == Lang::Jvm && rest.contains("\\u")).then(|| java_escapes(rest).find('\n')).flatten()?;
                code += end + 1;
            } else {
                break;
            }
        }
        if line[..code].trim_start().is_empty() {
            return Some(Cow::Borrowed(line));
        }
        Some(Cow::Owned(format!("{}{}", " ".repeat(code), &line[code..])))
    }

    fn track(&mut self, lang: Lang, line: &str) {
        if !slashes(lang) {
            return;
        }
        let mut at = 0;
        loop {
            if self.open {
                let Some(end) = line[at..].find("*/") else { return };
                at += end + 2;
                self.open = false;
            }
            let Some(start) = line[at..].find("/*") else { return };
            let before = &line[at..at + start];
            if before.contains("//") && !before.contains("://") {
                return;
            }
            at += start + 2;
            self.open = !in_quotes(lang, before);
        }
    }
}

/// Without a syntax tree: whether the end of `before` is inside the text of
/// a quoted string that opened on this line (a guess: it does not see
/// strings that span lines). Code interpolated in a string is not its text.
pub(super) fn in_quotes(lang: Lang, before: &str) -> bool {
    let b = before.as_bytes();
    // The open strings: quote, what opens interpolated code, and how many
    // braces are open in the code being read (0 in the text itself).
    let mut open: Vec<(u8, &[u8], usize)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match open.last_mut() {
            Some((_, hole, 0)) if !hole.is_empty() && b[i..].starts_with(hole) => {
                if *hole == b"{" && b.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                i += hole.len();
                open.last_mut().expect("just seen").2 = 1;
                continue;
            }
            Some((_, _, 0)) if c == b'\\' => i += 1,
            Some((q, _, 0)) if *q == c => _ = open.pop(),
            Some((_, _, 0)) => {}
            Some((_, _, n)) if c == b'{' => *n += 1,
            Some((_, _, n)) if c == b'}' => *n -= 1,
            _ if matches!(c, b'"' | b'\'' | b'`') => {
                let word = b[..i].iter().rev().take_while(|c| is_ident(**c) || **c == b'@').count();
                let prefix = &b[i - word..i];
                let hole: &[u8] = match lang {
                    Lang::Js if c == b'`' => b"${",
                    Lang::Python if prefix.len() <= 2 && prefix.iter().any(|p| b"fFtT".contains(p)) => b"{",
                    Lang::CSharp if prefix.contains(&b'$') => b"{",
                    Lang::Jvm if c == b'"' => b"${",
                    Lang::Ruby if c == b'"' => b"#{",
                    _ => b"",
                };
                if open.len() < DEPTH {
                    open.push((c, hole, 0));
                }
            }
            _ => {}
        }
        i += 1;
    }
    open.last().is_some_and(|(_, _, n)| *n == 0)
}

/// What a line ends or the next one starts with when a call is wrapped
/// between a receiver and its member.
fn joins(before: &str, after: &str) -> bool {
    let member = |s: &str| s.starts_with('.') && !s.starts_with("..");
    member(after)
        || after.starts_with("?.")
        || after.starts_with("::")
        || after.starts_with("->")
        || after.starts_with("&.")
        || (before.ends_with('.') && !before.ends_with(".."))
        || before.ends_with("::")
        || before.ends_with("->")
}

/// A line without a comment at its end, or the backslash that continues it.
fn without_tail(lang: Lang, line: &str) -> &str {
    let mark = if slashes(lang) { "//" } else { "#" };
    let mut line = line;
    if let Some((at, _)) = line.match_indices(mark).find(|(at, _)| !in_quotes(lang, &line[..*at])) {
        line = &line[..at];
    }
    line.trim_end().trim_end_matches('\\').trim_end()
}

/// Lines joined into one: see [`joined`].
pub(super) struct Joined {
    pub(super) text: String,
    /// Where each line's part of `text` starts: the offset in `text`, the
    /// offset from the start of the first line, and the number of lines after
    /// it.
    parts: Vec<(usize, usize, usize)>,
}

impl Joined {
    /// Where offset `at` of the text is from: the offset from the start of
    /// the first line, and the number of lines after it.
    pub(super) fn origin(&self, at: usize) -> (usize, usize) {
        let (start, from, line) = self.parts[self.parts.partition_point(|p| p.0 <= at).max(1) - 1];
        (from + (at - start), line)
    }

    /// Whether `r` lies on more than one line: what is on one was read there.
    pub(super) fn spans(&self, r: &Range<usize>) -> bool {
        self.origin(r.start).1 != self.origin(r.end.max(r.start + 1) - 1).1
    }

    /// How many lines after the first one the last one is.
    pub(super) fn last(&self) -> usize {
        self.parts.last().map_or(0, |p| p.2)
    }
}

/// `line` joined with the lines after it (`rest`, the text that follows its
/// `raw` bytes) as long as the call is wrapped at the dot, as in
///
/// ```text
/// MessageDigest
///     .getInstance("MD5")
/// ```
///
/// It serves files without a syntax tree, and names that are not calls in the
/// others. `None` if the line is not wrapped.
pub(super) fn joined(lang: Lang, line: &str, raw: usize, rest: &str) -> Option<Joined> {
    let next = rest.split_inclusive('\n').next()?.trim();
    // Cheap for the many lines that are not wrapped.
    if next.is_empty()
        || !(b".?:-&/#".contains(&next.as_bytes()[0]) || line.trim_end().ends_with(['.', ':', '>', '\\']) || line.contains("//"))
    {
        return None;
    }
    let first = without_tail(lang, line);
    if first.trim().is_empty() {
        return None;
    }
    let mut out = Joined { text: first.to_string(), parts: vec![(0, 0, 0)] };
    let mut offset = raw;
    for (i, raw) in rest.split_inclusive('\n').take(JOINED_LINES).enumerate() {
        if raw.len() > super::MAX_LINE {
            break;
        }
        let next = without_tail(lang, raw);
        let from = offset + (next.len() - next.trim_start().len());
        let next = next.trim_start();
        offset += raw.len();
        // A comment between the parts.
        if next.is_empty() && !raw.trim().is_empty() {
            continue;
        }
        if next.is_empty() || out.text.len() + next.len() > super::MAX_LINE || !joins(&out.text, next) {
            break;
        }
        out.parts.push((out.text.len(), from, i + 1));
        out.text.push_str(next);
    }
    (out.parts.len() > 1).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LANGS: [Lang; 10] =
        [Lang::Python, Lang::Jvm, Lang::Go, Lang::Js, Lang::Rust, Lang::C, Lang::CSharp, Lang::Solidity, Lang::Ruby, Lang::Php];

    #[test]
    fn literals_are_rewritten_in_place() {
        let cases = [
            (Lang::Js, "f(`md5`, `a${b}`, `it's`)", "f('md5', `a${b}`, `it's`)"),
            (Lang::Js, "x = /`/; f(`md5`)", "x = /`/; f('md5')"),
            (Lang::Js, "`${f(`md5`)} 0x400`", "`${f('md5')} 0x400`"),
            (Lang::Js, "f(1_024n) // 0x400", "f(  1024) // 0x400"),
            (Lang::Go, "f(`md5`)", "f(\"md5\")"),
            (Lang::CSharp, "f(@\"DES\", $\"{g(@\"DES\")}\")", "f( \"DES\", $\"{g( \"DES\")}\")"),
            (Lang::CSharp, "f(@\"a\"\"b\", \"\"\"DES\"\"\")", "f(@\"a\"\"b\",   \"DES\"  )"),
            (Lang::CSharp, "a.B(0x400); id_0x400", "a.B( 1024); id_0x400"),
            (Lang::Python, "f(b'md5', '''md5''', rb\"x\")", "f( 'md5',   'md5'  ,   \"x\")"),
            (Lang::Python, "f'{RSA.generate(1_024)}'", "f'{RSA.generate( 1024)}'"),
            (Lang::Python, "f(4096 // 4) # 0x400", "f(     1024) # 0x400"),
            (Lang::Python, "f(4096 // n, 4096 / 3)", "f(4096 // n, 4096 / 3)"),
            (Lang::Rust, "f(r#\"DES\"#, 1024u32, 'a', &'a x)", "f(  \"DES\" ,    1024, 'a', &'a x)"),
            (Lang::Go, "f(02000, 1<<10)", "f( 1024,  1024)"),
            // Shifts come first in Go, last elsewhere.
            (Lang::Go, "f(1<<10+1)", "f(   1025)"),
            (Lang::C, "f(1<<10+1)", "f(   2048)"),
            (Lang::C, "f(L\"DES\", 0x400UL, 1'024)", "f( \"DES\",    1024,  1024)"),
            (Lang::Jvm, "f(\\u0022MD5\\u0022, 1024L)", "f(     \"MD5\"     ,  1024)"),
            (Lang::Js, "f(99999999999999999999999, 0x, 1.5)", "f(99999999999999999999999, 0x, 1.5)"),
        ];
        for (lang, src, want) in cases {
            assert_eq!(normalise(lang, src), want, "{lang:?}");
        }
    }

    /// Offsets into the result are offsets into the text, whatever it holds.
    #[test]
    fn rewriting_keeps_lengths_and_character_boundaries() {
        let parts = [
            "'", "\"", "`", "${", "{", "}", "\\", "\\u0022", "\\u000a", "é", "漢", "/*", "*/", "//", "#", "r#", "@", "$", "f", "b", "0x4",
            "1_0", "9", "<<", "**", "/", "(", ")", "\n", " ", ".", "\r", "a",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..4000 {
            let mut src = String::new();
            for _ in 0..(seed % 24) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                src.push_str(parts[(seed % parts.len() as u64) as usize]);
            }
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            for lang in LANGS {
                for got in [normalise(lang, &src), java_escapes(&src), line_ends(&src)] {
                    assert_eq!(got.len(), src.len(), "{lang:?}: {src:?}");
                    assert!((0..=src.len()).all(|i| src.is_char_boundary(i) == got.is_char_boundary(i)), "{lang:?}: {src:?}");
                }
                let mut c = Comments::default();
                for line in src.lines() {
                    if let Some(code) = c.strip(lang, line) {
                        assert_eq!(code.len(), line.len(), "{lang:?}: {src:?}");
                    }
                }
                let _ = in_quotes(lang, &src);
                let first = src.lines().next().unwrap_or("");
                if let Some(j) =
                    joined(lang, first, src.split_inclusive('\n').next().unwrap_or("").len(), src.split_once('\n').map_or("", |s| s.1))
                {
                    // Every offset maps to the byte it came from.
                    for (i, b) in j.text.bytes().enumerate() {
                        assert_eq!(src.as_bytes()[j.origin(i).0], b, "{lang:?}: {src:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_number_that_goes_on_is_not_the_size() {
        for (lang, rest, want) in [
            (Lang::Python, " // n)", true),
            (Lang::Js, " // bits", false),
            (Lang::Js, " / n)", true),
            (Lang::Js, " /* bits */)", false),
            (Lang::Rust, "u32)", true),
            (Lang::Python, " if x else 512)", true),
            (Lang::Python, ")", false),
            (Lang::Go, "", false),
            (Lang::CSharp, ", x)", false),
            (Lang::Js, ".5", true),
        ] {
            assert_eq!(continues(rest.as_bytes(), lang), want, "{lang:?} {rest}");
        }
    }

    #[test]
    fn only_the_comment_at_the_start_of_a_line_is_removed() {
        let strip = |lang, src: &str| {
            let mut c = Comments::default();
            src.lines().map(|l| c.strip(lang, l).map(|s| s.trim().to_string())).collect::<Vec<_>>()
        };
        assert_eq!(
            strip(Lang::Js, "/* a */ f()\n/*\n * g()\n */ h()\n* i()"),
            [Some("f()".to_string()), None, None, Some("h()".into()), Some("* i()".into())]
        );
        // An opening in a string opens nothing.
        assert_eq!(strip(Lang::Js, "x = 'src/*'\n* f()"), [Some("x = 'src/*'".to_string()), Some("* f()".into())]);
        assert_eq!(strip(Lang::Php, "# f()\n#[A] f()"), [None, Some("#[A] f()".to_string())]);
        assert_eq!(strip(Lang::Rust, "#[a] f()\n// f()"), [Some("#[a] f()".to_string()), None]);
    }

    #[test]
    fn code_in_an_interpolated_string_is_not_quoted() {
        assert!(in_quotes(Lang::Js, "x = 'a "));
        assert!(!in_quotes(Lang::Js, "x = 'a' + "));
        assert!(!in_quotes(Lang::Js, "x = `a ${"));
        assert!(in_quotes(Lang::Js, "x = `a ${b} "));
        assert!(!in_quotes(Lang::Python, "x = f'{"));
        assert!(in_quotes(Lang::Python, "x = f'{{"));
        assert!(in_quotes(Lang::Python, "x = '{"));
        assert!(!in_quotes(Lang::CSharp, "x = $\"{"));
    }

    #[test]
    fn lone_carriage_returns_end_lines() {
        assert_eq!(line_ends("a\rb\r\nc\r"), "a\nb\r\nc\n");
        assert!(matches!(line_ends("a\r\nb"), Cow::Borrowed(_)));
    }
}
