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
//! Every language also allows spaces, line breaks and comments between the
//! parts of a call (`MessageDigest . getInstance ("MD5")`, `md5.New ()`, GNU C's
//! `EVP_md5 ()`), and some read a member only if its object is not null
//! (`crypto?.subtle`). The rules are written for a call in one piece, so
//! [`tight`] gives them the text without what is between the parts, and the way
//! back to the offsets of the text as written. It is the one place for this: no
//! rule has to allow for a space.
//!
//! This is a scanner for one line (or one rendered call), not a parser: it
//! does not know whether the line starts inside a string that an earlier
//! line opened. When it misjudges one, a literal keeps its own form, and a
//! selection API called with it is recorded as chosen at run time (module
//! `dynamic`), because a form the rules do not read never counts as a
//! literal there.

use super::Lang;
use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

/// How many times over the bytes of a text may be read, for text that nests
/// interpolated strings. Past it the rest keeps its own form.
const WORK: usize = 16;
/// How deep interpolated strings are followed into each other.
const DEPTH: usize = 16;
/// How many lines a name is wrapped over, blank ones not counted: `OpenSSL`,
/// `::HMAC` and `.new(`.
const NAME_LINES: usize = 3;
/// How far from its start an excerpt of a joined text still shows a call: it is
/// cut after 160 characters.
const SEEN: usize = 120;
/// How much of a joined text before an excerpt decides what is masked in it.
const BEFORE: usize = 512;
/// The most lines after its first one that a call is read over.
const JOINED_LINES: usize = 16;

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Languages whose comments are `//` and `/* */`.
fn slashes(lang: Lang) -> bool {
    !matches!(lang, Lang::Python | Lang::Ruby)
}

/// Whether a comment that ends with its line starts `rest`, in code. It is the
/// one place that says so: PHP has `#` as well as `//`, but `#[` is an attribute.
fn line_comment(lang: Lang, rest: &[u8]) -> bool {
    match rest {
        [b'#', next @ ..] => matches!(lang, Lang::Python | Lang::Ruby) || (lang == Lang::Php && next.first() != Some(&b'[')),
        [b'/', b'/', ..] => slashes(lang),
        _ => false,
    }
}

/// How far around a comment of PHP is looked for its tags.
const TAG: usize = 256;

/// Whether what stands before `at` in its line is of a page, and not code of PHP:
/// `<h1>C# <?php` and `// see <?php` have the sign of a comment before a tag.
/// `None` when nothing tells.
fn in_page(b: &[u8], at: usize) -> Option<bool> {
    let before = &b[at.saturating_sub(TAG)..at];
    let before = before.rsplit(|c| *c == b'\n').next().unwrap_or_default();
    if let Some(tag) = before.windows(2).rev().find(|w| matches!(*w, b"?>" | b"<?")) {
        return Some(tag == b"?>".as_slice());
    }
    // `<h1>`, `</a>`, `<!--`, but not `"<b>"` or `$i<count(`.
    let element = |i: usize| i == 0 || matches!(before[i - 1], b' ' | b'\t' | b'>');
    if before.windows(2).enumerate().any(|(i, w)| w[0] == b'<' && (w[1].is_ascii_alphabetic() || matches!(w[1], b'/' | b'!')) && element(i))
    {
        return Some(true);
    }
    let last = *before.trim_ascii_end().last()?;
    // `Total $5, #<?php`, `Order&nbsp;#<?php` and `url(//<?=` end like code: what
    // follows has to tell.
    (!(before.contains(&b'$') || matches!(last, b';' | b'{' | b'}' | b'(' | b')' | b','))).then_some(true)
}

/// Where the comment that starts at `at` and ends with its line ends. In PHP,
/// also where its code ends, or where that of a page starts: `color: #fff` in a
/// page is no comment, and `// see <?php` in code is one up to its end.
fn comment_end(lang: Lang, b: &[u8], at: usize, end: usize) -> usize {
    // `#fff`, `//cdn.example`: what goes on without a space can be of the page.
    let of_page = !b.get(at + 1 + usize::from(b[at] == b'/')).is_none_or(u8::is_ascii_whitespace);
    // `$h = hash( // see <?php foo();` goes on after its line. With nothing
    // before the comment, there is nothing that could.
    let alone = || b[..at].iter().rev().take(TAG).take_while(|c| **c != b'\n').all(u8::is_ascii_whitespace);
    // Nothing tells where the comment is: whether what follows is code.
    let code = |i: usize| {
        let line = b[i..end.min(i + TAG)].split(|c| *c == b'\n').next().unwrap_or_default();
        let call = || {
            let blank = |c: &u8| matches!(c, b' ' | b'\t' | b'/');
            line.iter()
                .enumerate()
                .any(|(i, c)| *c == b'(' && line[..i].iter().rev().find(|c| !blank(c)).is_some_and(|c| is_ident(*c) || *c == b'*'))
        };
        line.windows(2).any(|w| w == b"?>") || (of_page || alone() && line.trim_ascii_end().ends_with(b";")) && call()
    };
    // Asked once for a comment, and only if there is a tag in it.
    let mut page = None;
    let mut tag = |i: usize| match b.get(i..i + 2) {
        Some(b"?>") => lang == Lang::Php,
        Some(b"<?") if lang == Lang::Php => page.get_or_insert_with(|| in_page(b, at)).unwrap_or_else(|| code(i + 2)),
        _ => false,
    };
    (at..end).find(|i| b[*i] == b'\n' || tag(*i)).unwrap_or(end)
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
    /// Known to be Java, and not another language of its machine.
    java: bool,
    b: &'a [u8],
    /// The rewritten bytes, once something was rewritten.
    out: Option<Vec<u8>>,
    /// Bytes that may still be read.
    work: usize,
    /// The strings (without the code interpolated in them) and the comments
    /// read so far, and whether each is a comment.
    texts: Vec<(Range<usize>, bool)>,
}

impl<'a> Lexer<'a> {
    fn new(lang: Lang, text: &'a str) -> Lexer<'a> {
        Lexer { lang, java: false, b: text.as_bytes(), out: None, work: text.len().saturating_mul(WORK), texts: Vec::new() }
    }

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

    /// How many quotes like the one at `i` stand there in a row.
    fn quotes(&self, i: usize, end: usize) -> usize {
        self.b[i..end].iter().take_while(|c| **c == self.b[i]).count()
    }

    /// Read the string literal whose prefix starts at `start` and whose
    /// opening quotes start at `quote`, give it plain quotes if it has other
    /// delimiters, and return where it ends and the code interpolated in it.
    fn string(&mut self, start: usize, quote: usize, end: usize) -> Option<(usize, Vec<Range<usize>>)> {
        let q = self.b[quote];
        let prefix = &self.b[start..quote];
        let has = |c: u8| prefix.iter().any(|p| p.eq_ignore_ascii_case(&c));
        // `@"""a"` is a C# verbatim string that starts with a quote.
        let triple = self.b[quote..end].starts_with(&[q, q, q])
            && !(self.lang == Lang::CSharp && has(b'@'))
            && (self.lang == Lang::Python || (q == b'"' && matches!(self.lang, Lang::Jvm | Lang::CSharp)));
        // C# raw strings, and Rust's, close with what they opened with.
        let hashes = prefix.iter().filter(|c| **c == b'#').count();
        let open = match (triple, self.lang) {
            (false, _) => 1,
            (true, Lang::CSharp) => self.quotes(quote, end),
            (true, _) => 3,
        };
        let mut close = vec![q; open];
        close.resize(open + hashes, b'#');
        let hole: Option<&[u8]> = match self.lang {
            Lang::Js if q == b'`' => Some(b"${"),
            Lang::Python if has(b'f') || has(b't') => Some(b"{"),
            Lang::CSharp if has(b'$') => Some(b"{"),
            Lang::Jvm if q == b'"' && !self.java => Some(b"${"),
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
        let mut from = start;
        for h in &holes {
            self.texts.push((from..h.start, false));
            from = h.end;
        }
        self.texts.push((from..after, false));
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
                    b'/' | b'#' if line_comment(self.lang, &self.b[i..end]) => i = comment_end(self.lang, self.b, i, end),
                    b'/' if slashes(self.lang) && next == b'*' => i = find(self.b, i + 2, end, b"*/").map_or(end, |e| e + 2),
                    b'/' if self.lang == Lang::Js && b"(,=:[!&|?{};\n".contains(&prev) => i = self.regex_end(i + 1, end).unwrap_or(i + 1),
                    b'"' | b'\'' | b'`' => match self.string(i, i, end) {
                        Some((after, holes)) => {
                            ranges.extend(holes);
                            i = after;
                        }
                        // A raw string of C# that does not close: past all of
                        // its quotes, or each of them would count the rest.
                        None if self.lang == Lang::CSharp && c == b'"' => {
                            let n = self.quotes(i, end);
                            i += if n >= 3 { n } else { 1 };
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
                let comment = c == b'#' || (c == b'/' && matches!(next, b'/' | b'*'));
                if comment && i - from > 1 {
                    self.texts.push((from..i, true));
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
/// is then not known. `4096 && 1024` is 1024 and `1024 ? a : b` is neither;
/// `4096 || x` and `4096 ?? x` are 4096.
pub(super) fn continues(rest: &[u8], lang: Lang) -> bool {
    match rest.first() {
        Some(c) if is_ident(*c) || *c == b'.' => true,
        Some(b'\'') => lang == Lang::C && rest.get(1).is_some_and(u8::is_ascii_digit),
        _ => {
            let mut at = 0;
            loop {
                at += rest[at..].iter().take_while(|c| c.is_ascii_whitespace()).count();
                match (slashes(lang) && rest[at..].starts_with(b"/*")).then(|| find(rest, at + 2, rest.len(), b"*/")).flatten() {
                    Some(end) => at = end + 2,
                    None => break,
                }
            }
            let after = rest.get(at + 1);
            let logic = match rest.get(at) {
                Some(b'&' | b'=') => after == rest.get(at),
                Some(b'!') => after == Some(&b'='),
                Some(b'?') => !matches!(after, Some(b'?' | b'>' | b'.')),
                _ => false,
            };
            if logic {
                return true;
            }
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
    let mut l = Lexer::new(lang, text);
    l.run();
    match l.out.map(String::from_utf8) {
        Some(Ok(s)) => Cow::Owned(s),
        // Only whole ASCII ranges are rewritten, so the bytes stay UTF-8.
        _ => Cow::Borrowed(text),
    }
}

/// The strings (without the code interpolated in them) and the comments of a
/// whole file, in order, and whether each is a comment: for files without a
/// syntax tree.
///
/// A quote that does not close, on its line where the language says so, opens
/// nothing: a file that is misread here loses no more than that, and an
/// apostrophe in the text of a page does not hide the code after it.
pub(super) fn texts(lang: Lang, text: &str) -> Vec<(Range<usize>, bool)> {
    texts_of(lang, false, text)
}

/// The same. `java` says that the text is known to be Java: unlike others that
/// run on its machine, it neither nests comments nor has code in its strings.
fn texts_of(lang: Lang, java: bool, text: &str) -> Vec<(Range<usize>, bool)> {
    let mut l = Lexer { java, ..Lexer::new(lang, text) };
    // Kotlin, Scala and Rust nest block comments.
    let mut nested = matches!(lang, Lang::Jvm | Lang::Rust) && !java;
    let (b, len) = (text.as_bytes(), text.len());
    let line_end = |from: usize| {
        let mut at = from;
        loop {
            match find(b, at, len, b"\n") {
                // A backslash continues the line, but not in C#.
                Some(end) if lang != Lang::CSharp && b[from..end].strip_suffix(b"\r").unwrap_or(&b[from..end]).ends_with(b"\\") => {
                    at = end + 1
                }
                end => return end.unwrap_or(len),
            }
        }
    };
    // Where the line ends, and up to where a delimiter is known not to close.
    let (mut end, mut dead) = (0, HashMap::<(u8, usize), usize>::new());
    // Where the text in a pair of brackets starts and ends, on lines with one of
    // Ruby's `%(` that does not close.
    let mut pairs = HashMap::new();
    let (mut i, mut prev) = (0, b'\n');
    while i < len {
        let from = i;
        aegisq_core::clock::tick();
        if i >= end {
            end = line_end(i);
        }
        let (c, next) = (b[i], b.get(i + 1).copied().unwrap_or(b' '));
        match c {
            b'#' if prev == b'\n' && lang == Lang::CSharp => i = end,
            b'/' | b'#' if line_comment(lang, &b[i..]) => i = comment_end(lang, b, i, len),
            b'%' if lang == Lang::Ruby => {
                let close = percent(b, i, prev).filter(|(at, _)| *at < end).and_then(|(at, open)| {
                    if dead.get(&(open, PERCENT)).is_some_and(|d| *d > i) {
                        return pairs.get(&at).copied();
                    }
                    let closed = percent_end(b, at, open, end, &mut pairs);
                    if closed.is_none() {
                        dead.insert((open, PERCENT), end);
                    }
                    closed
                });
                match close {
                    Some(after) => {
                        l.texts.push((i..after, false));
                        i = after;
                    }
                    None => i += 1,
                }
            }
            b'/' if slashes(lang) && next == b'*' && !dead.contains_key(&(b'/', 0)) => {
                let whole = nested.then(|| nested_end(b, i)).flatten();
                // Java does not nest them; and what does not balance here is not
                // counted again from each comment after it.
                nested &= whole.is_some();
                match whole.or_else(|| find(b, i + 2, len, b"*/").map(|at| at + 2)) {
                    Some(after) => i = after,
                    None => {
                        dead.insert((b'/', 0), len);
                        i += 1;
                    }
                }
            }
            b'/' if lang == Lang::Js && b"(,=:[!&|?{};\n".contains(&prev) && dead.get(&(b'/', 1)).is_none_or(|d| *d <= i) => {
                match l.regex_end(i + 1, end) {
                    Some(after) => {
                        l.texts.push((i..after, false));
                        i = after;
                    }
                    None => {
                        dead.insert((b'/', 1), end);
                        i += 1;
                    }
                }
            }
            // A lifetime or a label, unless it closes after one character.
            b'\'' if lang == Lang::Rust => {
                let one = b[i + 1..].iter().skip(1).take_while(|c| (0x80..0xc0).contains(*c)).count();
                let close = if next == b'\\' { find(b, i + 3, (i + 14).min(len), b"'") } else { Some(i + 2 + one) };
                match close.filter(|at| b.get(*at) == Some(&b'\'')) {
                    Some(at) => {
                        l.texts.push((i..at + 1, false));
                        i = at + 1;
                    }
                    None => i += 1,
                }
            }
            _ if matches!(c, b'"' | b'\'' | b'`' | b'@' | b'$') || is_ident(c) => {
                let word = b[i..].iter().take_while(|c| is_ident(**c)).count();
                let quote = match c {
                    b'"' | b'\'' | b'`' => Some(i),
                    b'@' | b'$' if lang == Lang::CSharp => {
                        let quote = i + b[i..].iter().take_while(|c| matches!(c, b'@' | b'$')).count();
                        // The run is counted once, and not again from each sign of it.
                        if b.get(quote) != Some(&b'"') {
                            i = quote;
                            prev = b[i - 1];
                            continue;
                        }
                        Some(quote)
                    }
                    _ => l.prefix(i, i + word, len),
                };
                let Some(quote) = quote else {
                    i += word.max(1);
                    prev = b[i - 1];
                    continue;
                };
                let q = b[quote];
                let verbatim = lang == Lang::CSharp && b[i..quote].contains(&b'@');
                // `'''` is no quote of C#: counted from each sign of a run of them, it
                // would take the square of its length.
                let known = matches!((lang, q), (Lang::Python | Lang::Jvm, b'"' | b'\'') | (Lang::CSharp, b'"'));
                let triple = known && !verbatim && b[quote..].starts_with(&[q, q, q]);
                // C# closes a raw string with as many quotes as open it.
                let run = match triple {
                    true if lang == Lang::CSharp => l.quotes(quote, len),
                    true => 3,
                    false => 1,
                };
                let lines = triple || verbatim || q == b'`' || lang == Lang::Rust;
                let hashes = b[i..quote].iter().filter(|c| **c == b'#').count();
                let kind = (q, 2 * (run + hashes) + usize::from(verbatim));
                let last = if lines { len } else { end };
                let after = match dead.get(&kind) {
                    Some(d) if *d > i => None,
                    // Groovy's `'''`, which the rules do not read.
                    _ if triple && lang == Lang::Jvm && q == b'\'' => find(b, quote + 3, len, b"'''").map(|at| {
                        l.texts.push((i..at + 3, false));
                        at + 3
                    }),
                    _ => l.string(i, quote, last).map(|(after, _)| after),
                };
                match after {
                    Some(after) => i = after,
                    None => {
                        dead.insert(kind, last);
                        i = quote + run;
                    }
                }
            }
            _ => i += 1,
        }
        // What stands before a comment also stands before what follows it.
        let comment = i > from + 1 && (c == b'#' || (c == b'/' && matches!(next, b'/' | b'*')));
        if comment {
            l.texts.push((from..i, true));
        }
        if c != b' ' && c != b'\t' && !comment {
            prev = b[i - 1];
        }
    }
    let mut texts = l.texts;
    texts.sort_by_key(|(r, _)| (r.start, r.end));
    texts
}

/// The kind of a delimiter in [`texts`] that is one of a `%` literal.
const PERCENT: usize = usize::MAX;

/// Where the text of the literal of Ruby starts whose `%` is at `i` (`%q(a)`,
/// `%w[a b]`, `%(a)`), and its delimiter, if it can be one. `prev` is what stands
/// before it: after a value, `%` divides.
fn percent(b: &[u8], i: usize, prev: u8) -> Option<(usize, u8)> {
    let kind = b.get(i + 1).is_some_and(|c| b"qQwWiIrxs".contains(c));
    let value = is_ident(prev) || matches!(prev, b')' | b']' | b'}');
    let at = i + 1 + usize::from(kind);
    let open = *b.get(at).filter(|c| c.is_ascii_punctuation())?;
    // `puts %q(a)`: a name that is no value, with a blank before the sign only.
    if value && !(kind && i > 0 && matches!(b[i - 1], b' ' | b'\t')) || !kind && !matches!(open, b'(' | b'[' | b'{' | b'<') {
        return None;
    }
    Some((at + 1, open))
}

/// The end of that literal, if it is before `end`. If not, `pairs` gets where the
/// text of each pair of the same brackets after it starts and where it ends, so
/// that none of them is looked for again.
fn percent_end(b: &[u8], mut at: usize, open: u8, end: usize, pairs: &mut HashMap<usize, usize>) -> Option<usize> {
    let close = match open {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        _ => open,
    };
    let (mut starts, mut closed) = (vec![at], Vec::new());
    while at < end {
        match b[at] {
            b'\\' => at += 1,
            c if c == close => {
                let start = starts.pop()?;
                if starts.is_empty() {
                    return Some(at + 1);
                }
                closed.push((start, at + 1));
            }
            c if c == open => starts.push(at + 1),
            _ => {}
        }
        at += 1;
    }
    pairs.extend(closed);
    None
}

/// The end of the block comment that starts at `i`, with the ones nested in it.
fn nested_end(b: &[u8], i: usize) -> Option<usize> {
    let (mut depth, mut at) = (1usize, i + 2);
    while at + 1 < b.len() {
        match &b[at..at + 2] {
            b"/*" => (depth, at) = (depth + 1, at + 2),
            b"*/" => {
                (depth, at) = (depth - 1, at + 2);
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => at += 1,
        }
    }
    None
}

/// `text` with `ranges` of it (as [`texts`] gives them) blanked, but for line
/// breaks and, if `quotes`, the quotes that delimit a string: every other byte
/// is where it was.
pub(crate) fn blank<'a>(text: &'a str, ranges: &[(Range<usize>, bool)], quotes: bool) -> Cow<'a, str> {
    if ranges.is_empty() {
        return Cow::Borrowed(text);
    }
    let b = text.as_bytes();
    let mut out = b.to_vec();
    for (r, comment) in ranges {
        let Some(part) = out.get_mut(r.clone()) else { continue };
        part.iter_mut().filter(|c| **c != b'\n').for_each(|c| *c = b' ');
        for at in [r.start, r.end.saturating_sub(1)] {
            if quotes && !comment && b.get(at).is_some_and(|c| matches!(c, b'"' | b'\'' | b'`')) {
                out[at] = b[at];
            }
        }
    }
    String::from_utf8(out).map_or(Cow::Borrowed(text), Cow::Owned)
}

/// Text without what stands between the parts of its calls: see [`tight`].
pub(super) struct Tight<'a> {
    pub(super) text: Cow<'a, str>,
    /// Where something was left out: the offset in `text` of what follows it,
    /// and how many bytes were left out up to there.
    cuts: Vec<(usize, usize)>,
}

impl Tight<'_> {
    /// The offset in the text as written of offset `at` of `text`.
    pub(super) fn origin(&self, at: usize) -> usize {
        let i = self.cuts.partition_point(|c| c.0 <= at);
        at + i.checked_sub(1).map_or(0, |i| self.cuts[i].1)
    }

    /// The same for a range that is not empty.
    pub(super) fn range(&self, r: Range<usize>) -> Range<usize> {
        let end = if r.end > r.start { self.origin(r.end - 1) + 1 } else { self.origin(r.start) };
        self.origin(r.start)..end
    }
}

/// How many bytes at the start of `rest` join a receiver, type or module and
/// its member, with what marks the receiver as possibly null: the number of
/// bytes of that mark, and of the joint after it.
fn joint(rest: &[u8], lang: Lang) -> Option<(usize, usize)> {
    let mark = match (rest, lang) {
        // `a?.b`, but not `a?.5:1`.
        ([b'?', b'.', c, ..], Lang::Js | Lang::Jvm | Lang::CSharp) if !c.is_ascii_digit() => 1,
        ([b'?', b'-', b'>', ..], Lang::Php) | ([b'&', b'.', ..], Lang::Ruby) => 1,
        ([b'!', b'!', b'.', ..], Lang::Jvm) => 2,
        ([b'!', b'.', ..], Lang::Js | Lang::CSharp) => 1,
        _ => 0,
    };
    let len = match rest.get(mark..).unwrap_or_default() {
        [b'.', b'.', ..] => return None,
        // `x ? .5 : 1`
        [b'.', c, ..] if c.is_ascii_digit() => return None,
        // PHP joins strings with one dot.
        [b'.', ..] if lang != Lang::Php => 1,
        [b':', b':', ..] => 2,
        [b'-', b'>', ..] if matches!(lang, Lang::C | Lang::Php) => 2,
        _ => return None,
    };
    Some((mark, len))
}

const CS_NAMESPACE: &str = "System.Security.Cryptography.";

/// Whether [`tight`] can have something to leave out of `b`. One look at
/// every byte, since most lines have nothing.
fn has_gap(b: &[u8]) -> bool {
    let gap = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_whitespace() || *c == b'/');
    b.iter().enumerate().any(|(i, c)| match c {
        b'(' => i > 0 && (gap(b.get(i - 1)) || b[i - 1] == b'!'),
        b'.' => gap(b.get(i + 1)) || (i > 0 && (gap(b.get(i - 1)) || matches!(b[i - 1], b'?' | b'!' | b'&'))),
        b':' => b.get(i + 1) == Some(&b':') && (gap(b.get(i + 2)) || (i > 0 && gap(b.get(i - 1)))),
        b'>' => i > 0 && b[i - 1] == b'-' && (gap(b.get(i + 1)) || (i > 1 && (gap(b.get(i - 2)) || b[i - 2] == b'?'))),
        // A comment, which can stand around an argument.
        b'*' => i > 0 && b[i - 1] == b'/',
        _ => false,
    })
}

/// `text` (a line, or a call rendered as one) with its calls in one piece: the
/// spaces, line breaks and comments around the joint of a receiver and its
/// member and in front of an argument list are left out, and so is the mark of
/// a receiver that may be null (`?.` reads as `.`, `f?.(x)` as `f(x)`). So is a
/// comment at either end of an argument (`f(/* don't */ "DES")`), whose quotes
/// and brackets are not the code's. Strings and other comments keep their text.
///
/// C#'s `System.Security.Cryptography.` in front of a class is left out too: the
/// rules know the classes by their own names.
pub(super) fn tight(lang: Lang, text: &str) -> Tight<'_> {
    let b = text.as_bytes();
    let qualified = lang == Lang::CSharp && text.contains(CS_NAMESPACE);
    if !has_gap(b) && !qualified {
        return Tight { text: Cow::Borrowed(text), cuts: Vec::new() };
    }
    let mut lexer = Lexer::new(lang, text);
    lexer.run();
    let mut texts = lexer.texts;
    texts.sort_by_key(|(r, _)| (r.start, r.end));
    let mut texts = texts.into_iter().peekable();
    let mut drop: Vec<Range<usize>> = Vec::new();
    let (mut i, mut gap) = (0, None::<usize>);
    // Whether the gap holds a comment that is closed.
    let mut comment_in_gap = false;
    // The end of the last part of the code, and whether it was a joint.
    let (mut end, mut joined) = (0, false);
    while i < b.len() {
        while texts.next_if(|(r, _)| r.end <= i).is_some() {}
        if let Some((r, comment)) = texts.peek().filter(|(r, _)| r.start <= i) {
            if *comment {
                gap.get_or_insert(i);
                comment_in_gap |= b[..r.end].ends_with(b"*/");
            } else {
                if let Some(g) = gap.take().filter(|_| comment_in_gap && end > 0 && b"([{,=:".contains(&b[end - 1])) {
                    drop.push(g..r.start);
                }
                (joined, comment_in_gap) = (false, false);
                end = r.end;
            }
            i = r.end;
            continue;
        }
        if b[i].is_ascii_whitespace() {
            gap.get_or_insert(i);
            i += 1;
            continue;
        }
        if qualified && (i == 0 || !(is_ident(b[i - 1]) || b[i - 1] == b'.')) {
            let rest = b[i..].strip_prefix(b"global::").unwrap_or(&b[i..]);
            if rest.starts_with(CS_NAMESPACE.as_bytes()) {
                let from = i;
                i = b.len() - rest.len() + CS_NAMESPACE.len();
                drop.push(from..i);
                (gap, joined, comment_in_gap, end) = (None, false, false, i);
                continue;
            }
        }
        let here = joint(&b[i..], lang);
        // `f (x)`, `new F<T> (x)`; not `=> (x)`.
        let callee = end > 0 && (is_ident(b[end - 1]) || (b[end - 1] == b'>' && !(end > 1 && matches!(b[end - 2], b'=' | b'-' | b'>'))));
        if let Some(g) = gap.take().filter(|_| end > 0) {
            // Python's `from . import x` names no member.
            let word = b[..end].iter().rev().take_while(|c| is_ident(**c)).count();
            let relative = lang == Lang::Python && (b[end - word..end] == *b"from" || b[i..].starts_with(b"import"));
            let argument = comment_in_gap && (b"([{,=:".contains(&b[end - 1]) || b")]},".contains(&b[i]));
            if !relative && (here.is_some() || (joined && is_ident(b[i])) || (b[i] == b'(' && callee) || argument) {
                drop.push(g..i);
            }
        }
        comment_in_gap = false;
        match here {
            Some((mark, len)) => {
                // `f?.(x)`
                let all = mark > 0 && len == 1 && b.get(i + mark + len) == Some(&b'(');
                if mark > 0 {
                    drop.push(i..i + mark + if all { len } else { 0 });
                }
                i += mark + len;
                joined = !all;
            }
            None => {
                // TypeScript's `f!(x)`
                if lang == Lang::Js && end == i && b[i..].starts_with(b"!(") && i > 0 && is_ident(b[i - 1]) {
                    drop.push(i..i + 1);
                    i += 1;
                    continue;
                }
                i += 1;
                joined = false;
            }
        }
        end = i;
    }
    if drop.is_empty() {
        return Tight { text: Cow::Borrowed(text), cuts: Vec::new() };
    }
    let mut out = String::with_capacity(text.len());
    let mut cuts: Vec<(usize, usize)> = Vec::with_capacity(drop.len());
    let (mut from, mut cut) = (0, 0);
    for r in drop {
        out.push_str(&text[from..r.start]);
        cut += r.len();
        match cuts.last_mut().filter(|c| c.0 == out.len()) {
            Some(c) => c.1 = cut,
            None => cuts.push((out.len(), cut)),
        }
        from = r.end;
    }
    out.push_str(&text[from..]);
    Tight { text: Cow::Owned(out), cuts }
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
/// then end a string that spans lines, with code after it; nor with a brace,
/// which has code in it in such a string.
pub(super) fn is_label(lang: Lang, rest: &str) -> bool {
    let Some(d) = rest.strip_prefix('#').filter(|_| lang == Lang::CSharp) else { return false };
    let word: &str = d.trim_start().split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("");
    matches!(word, "region" | "endregion" | "error" | "warning" | "pragma" | "nullable" | "line") && !rest.contains(['"', '{'])
}

/// `text` without what the grammar takes for the start of a comment, or for a line
/// that goes on, where there is none, and the code after it for its text:
///
/// - a line of the C# preprocessor (`#region src/*.cs`, `#region src/`, `#warning`),
///   which holds no code, is made a comment, and of `#if`, `#elif`, `#else` and
///   `#endif` what follows a `/*`;
/// - `/*` and `//` in a text block of Java, where a part of its text starts: after
///   the quotes, an escape or the end of an interpolation, and blanks.
///
/// No byte is moved, and all but those of such signs stay.
pub(crate) fn without_false_comments(lang: Lang, java: bool, text: &str) -> Cow<'_, str> {
    let b = text.as_bytes();
    let mut out: Vec<(usize, u8)> = Vec::new();
    let directive = |line: &str| line.trim_start().starts_with('#');
    if lang == Lang::CSharp && text.split('\n').any(directive) {
        let mut texts = texts(lang, text).into_iter().peekable();
        let mut end = 0;
        for line in text.split_inclusive('\n') {
            let start = end;
            end += line.len();
            let (code, last) = (end - line.trim_start().len(), start + line.trim_end_matches(['\r', '\n']).len());
            while texts.next_if(|(r, _)| r.end <= code).is_some() {}
            if !directive(line) {
                continue;
            }
            match texts.peek().filter(|(r, _)| r.start < code) {
                // Code from the end of a comment or a string on.
                Some((r, _)) if r.end < end => {}
                // All text. It may be none, after `it's @"` in a part that `#if`
                // leaves out, so it is not to read on for the grammar.
                Some(_) => {
                    out.extend(text[code..last].match_indices("/*").map(|(at, _)| (code + at + 1, b' ')));
                    out.extend(matches!(b[last - 1], b'/' | b'\\').then_some((last - 1, b' ')));
                }
                None => {
                    let rest = &text[code..last];
                    let word = rest[1..].trim_start().split(|c: char| !c.is_ascii_alphabetic()).next();
                    let from = match word {
                        // After a `//` nothing is read, but for a backslash at the end.
                        Some("if" | "elif" | "else" | "endif") => rest.find("/*").filter(|at| !rest[..*at].contains("//")),
                        _ => Some(0),
                    };
                    match from.map(|at| code + at) {
                        Some(at) if last > at + 1 && b[at + 1].is_ascii() => out.extend([(at, b'/'), (at + 1, b'/')]),
                        Some(at) => out.push((at, b' ')),
                        None => {}
                    }
                    out.extend((b[last - 1] == b'\\').then_some((last - 1, b' ')));
                }
            }
        }
    }
    if java && text.contains("\"\"\"") {
        for (r, comment) in texts_of(lang, true, text) {
            if comment || !b[r.clone()].starts_with(b"\"\"\"") {
                continue;
            }
            // Whether a part of the text starts here.
            let (mut start, mut i) = (true, r.start + 3);
            while i < r.end {
                match b[i] {
                    b'\\' => (start, i) = (true, i + 1),
                    b'}' => start = true,
                    b'/' if start && matches!(b.get(i + 1), Some(b'/' | b'*')) => out.push((i, b' ')),
                    // An octal escape has up to three digits, and `\uuuu0041` four.
                    c if start && (c == b'u' || c.is_ascii_hexdigit()) && escaped(b, i) => {}
                    c => start &= c.is_ascii_whitespace(),
                }
                i += 1;
            }
        }
    }
    if out.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut with = b.to_vec();
    out.into_iter().for_each(|(at, c)| with[at] = c);
    String::from_utf8(with).map_or(Cow::Borrowed(text), Cow::Owned)
}

/// Whether the digit or `u` at `i` is of an escape: a backslash is a few bytes
/// before it, with nothing but such between them.
fn escaped(b: &[u8], i: usize) -> bool {
    let run = b[i.saturating_sub(12)..i].iter().rev().take_while(|c| **c == b'u' || c.is_ascii_hexdigit()).count();
    i > run && b[i - run - 1] == b'\\'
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
            // `#{` at the start of a line of Ruby is mostly code in a text of
            // several lines. The other reading knows where it is none.
            let code_in_text = lang == Lang::Ruby && rest.starts_with("#{");
            let hash = rest.starts_with('#') && line_comment(lang, rest.as_bytes()) && !code_in_text;
            if lang == Lang::Php && (hash || rest.starts_with("//")) {
                // The code of a page can start on this line.
                let end = comment_end(lang, line.as_bytes(), code, line.len());
                code = Some(end).filter(|end| *end < line.trim_end().len())?;
                if line[code..].starts_with("?>") {
                    break;
                }
                continue;
            }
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
            self.open = !if lang == Lang::Php { in_text(lang, before) } else { in_quotes(lang, before) };
        }
    }
}

/// Without a syntax tree: whether the end of `before` is inside the text of
/// a quoted string that opened on this line (a guess: it does not see
/// strings that span lines). Code interpolated in a string is not its text.
pub(super) fn in_quotes(lang: Lang, before: &str) -> bool {
    let mut inside = false;
    quoted(lang, before.as_bytes(), false, &mut |_, now| inside = now);
    inside
}

/// The same, but also whether it is inside a comment that starts in `before`.
pub(super) fn in_text(lang: Lang, before: &str) -> bool {
    let mut inside = false;
    quoted(lang, before.as_bytes(), true, &mut |_, now| inside = now);
    inside
}

/// Which bytes of one line are inside the text of a quoted string, as
/// [`in_quotes`] says for each: read once, however many places are asked for.
pub(super) struct Quotes {
    /// Where the answer changes. Outside before the first.
    turns: Vec<usize>,
}

impl Quotes {
    pub(super) fn new(lang: Lang, line: &str) -> Quotes {
        let mut turns = Vec::new();
        quoted(lang, line.as_bytes(), false, &mut |at, _| turns.push(at));
        Quotes { turns }
    }

    /// Whether offset `at` of the line is inside.
    pub(super) fn inside(&self, at: usize) -> bool {
        self.turns.partition_point(|t| *t <= at) % 2 == 1
    }
}

/// `text` with `_` for every bracket and comma in its strings and comments, or
/// `None` if there is none.
pub(super) fn without_brackets(lang: Lang, text: &str) -> Option<String> {
    let b = text.as_bytes();
    let marks = |c: &u8| matches!(c, b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',');
    if !b.iter().any(|c| matches!(c, b'"' | b'\'' | b'`' | b'/' | b'#')) || !b.iter().any(marks) {
        return None;
    }
    let mut turns = Vec::new();
    quoted(lang, b, true, &mut |at, inside| turns.push((at, inside)));
    let mut out = b.to_vec();
    let mut changed = false;
    for (n, (at, inside)) in turns.iter().enumerate() {
        let end = turns.get(n + 1).map_or(b.len(), |(end, _)| *end).min(b.len());
        for c in out[(*at).min(end)..end].iter_mut().filter(|c| *inside && marks(c)) {
            *c = b'_';
            changed = true;
        }
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Reads `b` once and calls `turn` with each offset from which on the text is
/// inside a quoted string (or, with `comments`, a comment), or no longer is.
/// With `comments`, returns where the comment starts that ends with `b`, if it
/// is not a block comment.
fn quoted(lang: Lang, b: &[u8], comments: bool, turn: &mut dyn FnMut(usize, bool)) -> Option<usize> {
    // The open strings: quote, what opens interpolated code, and how many
    // braces are open in the code being read (0 in the text itself).
    let mut open: Vec<(u8, &[u8], usize)> = Vec::new();
    let mut i = 0;
    let mut was = false;
    while i < b.len() {
        // Most bytes change nothing: on to the next one that can.
        let skip = match open.last() {
            None => b[i..].iter().position(|c| matches!(c, b'"' | b'\'' | b'`' | b'/' | b'#')),
            Some((q, hole, 0)) => b[i..].iter().position(|c| *c == *q || *c == b'\\' || hole.first() == Some(c)),
            Some(_) => Some(0),
        };
        let Some(skip) = skip else { break };
        i += skip;
        let c = b[i];
        match open.last_mut() {
            Some((_, hole, n @ 0)) if !hole.is_empty() && b[i..].starts_with(hole) => {
                if *hole == b"{" && b.get(i + 1) == Some(&b'{') {
                    i += 1;
                } else {
                    i += hole.len() - 1;
                    *n = 1;
                }
            }
            Some((_, _, 0)) if c == b'\\' => i += 1,
            Some((q, _, 0)) if *q == c => _ = open.pop(),
            Some((_, _, 0)) => {}
            Some((_, _, n)) if c == b'{' => *n += 1,
            Some((_, _, n)) if c == b'}' => *n -= 1,
            _ if comments && line_comment(lang, &b[i..]) => {
                turn(i + 1, true);
                let end = comment_end(lang, b, i, b.len());
                if end == b.len() {
                    return Some(i);
                }
                turn(end, false);
                i = end;
            }
            _ if comments && slashes(lang) && b[i..].starts_with(b"/*") => {
                turn(i + 1, true);
                let end = find(b, i + 2, b.len(), b"*/")?;
                turn(end + 2, false);
                i = end + 1;
            }
            // A lifetime or a label, not a character.
            _ if c == b'\'' && lang == Lang::Rust && b.get(i + 1) != Some(&b'\\') && b.get(i + 2) != Some(&b'\'') => {}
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
        let now = open.last().is_some_and(|(_, _, n)| *n == 0);
        if now != was {
            turn(i, now);
            was = now;
        }
    }
    None
}

/// Whether the key size that ends just before `rest` can be replaced by what
/// follows it in the same option bag: `{ modulusLength: 4096, ...opts }`.
pub(super) fn overridden(lang: Lang, rest: &str) -> bool {
    if !matches!(lang, Lang::Js | Lang::Php) || !rest.contains("...") {
        return false;
    }
    let quotes = Quotes::new(lang, rest);
    let b = rest.as_bytes();
    let mut depth = 0usize;
    for (i, c) in b.iter().enumerate() {
        match c {
            _ if quotes.inside(i) => {}
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => return false,
            b')' | b']' | b'}' => depth -= 1,
            b'.' if depth == 0 && b[i..].starts_with(b"...") => return true,
            _ => {}
        }
    }
    false
}

/// How many round brackets are open after `line`, with `open` before it, and the
/// fewest that were on the way. Those in a comment count for nothing: with
/// `inside`, the line starts in one. (In JavaScript `/*` can be in a regular
/// expression, so what follows it counts.)
fn open_brackets(lang: Lang, line: &str, inside: bool, open: usize) -> (usize, usize) {
    let line = match line.find("*/") {
        Some(at) if inside => &line[at + 2..],
        None if inside => return (open, open),
        _ => line,
    };
    let line = without_tail(lang, line);
    let mut turns = Vec::new();
    quoted(lang, line.as_bytes(), lang != Lang::Js, &mut |at, _| turns.push(at));
    let quotes = Quotes { turns };
    line.bytes().enumerate().filter(|(i, c)| matches!(c, b'(' | b')') && !quotes.inside(*i)).fold((open, open), |(open, least), (_, c)| {
        match c {
            b'(' => (open + 1, least),
            _ => (open.saturating_sub(1), least.min(open.saturating_sub(1))),
        }
    })
}

/// What a line ends or the next one starts with when a call is wrapped
/// between a receiver and its member, before its argument list, or after `new`.
fn joins(lang: Lang, before: &str, after: &str) -> bool {
    let before = without_comment(lang, before);
    let after = after.strip_prefix("/*").and_then(|a| a.split_once("*/")).map_or(after, |(_, a)| a.trim_start());
    wraps(before, after, || in_text(lang, before))
}

/// The same of two lines without comments. `text`: whether the first one ends in
/// a string.
pub(super) fn wraps(before: &str, after: &str, text: impl Fn() -> bool) -> bool {
    let member = |s: &str| s.starts_with('.') && !s.starts_with("..");
    member(after.trim_start_matches('!'))
        || after.starts_with("?.")
        || after.starts_with("::")
        || after.starts_with("->")
        || after.starts_with("&.")
        || (before.ends_with('.') && !before.ends_with(".."))
        || before.ends_with("::")
        || before.ends_with("->")
        || (after.starts_with('(') && before.bytes().last().is_some_and(is_ident))
        || (after.starts_with(|c: char| c.is_alphabetic() || c == '_') && ends_with_new(before) && !text())
}

/// Whether `before` ends with the keyword `new`, and not with a member of that
/// name (`Digest.new` in Ruby).
fn ends_with_new(before: &str) -> bool {
    let of = |b: u8| is_ident(b) || matches!(b, b'.' | b':' | b'$' | b'@' | b'>');
    before.strip_suffix("new").is_some_and(|b| !b.bytes().last().is_some_and(of))
}

/// `line` without the block comments at its end, the last one closed or not.
fn without_comment(lang: Lang, line: &str) -> &str {
    let mut line = line.trim_end();
    let mut open = open_comment(lang, line);
    while open || slashes(lang) && line.ends_with("*/") {
        let Some(at) = last_block(line) else { break };
        line = line[..at].trim_end();
        open = false;
    }
    line
}

/// Where the last `/*` of `line` is. It is asked of every line, and most have no
/// `*`: a search for one byte is much faster than one for the two.
fn last_block(line: &str) -> Option<usize> {
    let mut end = line.len();
    loop {
        let star = line[..end].rfind('*')?;
        if line[..star].ends_with('/') {
            return Some(star - 1);
        }
        end = star;
    }
}

/// Whether a block comment that `line` opens goes on after it.
fn open_comment(lang: Lang, line: &str) -> bool {
    // `/[/*]/` in JavaScript is a regular expression, and `a + '/x'; [b /*` is not.
    let in_class = |before: &str| {
        let regex = |r: &str| !r.starts_with([' ', '\t']) && !r.contains(['"', '\'', '`', ';']);
        let class = |at: usize| !before[at..].contains(']') && before[..at].rfind('/').is_some_and(|slash| regex(&before[slash + 1..at]));
        lang == Lang::Js && before.rfind('[').is_some_and(class)
    };
    // The apostrophe in a comment before it opens no string. JavaScript has
    // regular expressions with the signs of a comment in them.
    let in_text = |before: &str| if lang == Lang::Js { in_quotes(lang, before) } else { in_text(lang, before) };
    slashes(lang) && last_block(line).is_some_and(|at| !line[at + 2..].contains("*/") && !in_class(&line[..at]) && !in_text(&line[..at]))
}

/// A line without a comment at its end, or the backslash that continues it. An
/// address in a comment before that (`/* https://x */`) starts none.
fn without_tail(lang: Lang, line: &str) -> &str {
    let mut line = line.trim_end_matches(['\n', '\r']);
    if line.contains("//") || line.contains('#') {
        if let Some(at) = quoted(lang, line.as_bytes(), true, &mut |_, _| {}) {
            line = &line[..at];
        }
    }
    line.trim_end().trim_end_matches('\\').trim_end()
}

/// Whether two lines would be read as something else if nothing stood between
/// them: two words as one (`input` and `DigestUtils`), a word and a string as a
/// string with a prefix, two strings as one, or two operators as a comment. A
/// line break counts as a space in the code of every language, but the rules do
/// not know one in the middle of a call.
pub(super) fn runs_together(before: &str, after: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '"' | '\'' | '`');
    match (before.chars().next_back(), after.chars().next()) {
        (Some('/'), Some('/' | '*')) | (Some('*'), Some('/')) => true,
        (Some(a), Some(b)) => part(a) && part(b),
        _ => false,
    }
}

/// Whether the backslash at the end of `line` joins it to `next` with nothing
/// between them: in C everywhere (`EVP_\` and `md5()`), elsewhere in a string.
pub(super) fn spliced(lang: Lang, text: &str, line: &str, next: &str) -> bool {
    let line = line.trim_end_matches(['\n', '\r']);
    line.strip_suffix('\\').is_some_and(|l| !l.ends_with(char::is_whitespace))
        && !next.starts_with(char::is_whitespace)
        && (lang == Lang::C || in_quotes(lang, text))
}

/// Lines joined into one: see [`joined`].
#[derive(Default)]
pub(super) struct Joined {
    pub(super) text: String,
    /// Where each line's part of `text` starts: the offset in `text`, the
    /// offset from the start of the first line, and the number of lines after
    /// it. A space that was put before a part belongs to it, in the place of the
    /// character before it.
    parts: Vec<(usize, usize, usize)>,
    /// How many lines after the first one the lines are to be joined again.
    pub(super) next: usize,
    /// How many brackets are open where that line starts, and whether it starts in
    /// a comment.
    pub(super) open: (usize, bool),
}

impl Joined {
    /// Adds `code`, which is `from` bytes after the start of the first line and
    /// `line` lines after it, and a space before it if `space`.
    pub(super) fn push(&mut self, code: &str, from: usize, line: usize, space: bool) {
        if code.is_empty() {
            return;
        }
        self.parts.push((self.text.len(), from - usize::from(space), line));
        self.text.extend(space.then_some(' '));
        self.text.push_str(code);
    }

    /// Whether it is of more than one line.
    pub(super) fn spans_lines(&self) -> bool {
        self.parts.first().zip(self.parts.last()).is_some_and(|(first, last)| first.2 != last.2)
    }

    /// Where offset `at` of the text is from: the offset from the start of
    /// the first line, and the number of lines after it.
    pub(super) fn origin(&self, at: usize) -> (usize, usize) {
        let (start, from, line) = self.parts[self.parts.partition_point(|p| p.0 <= at).max(1) - 1];
        (from + (at - start), line)
    }

    /// The excerpt for offset `at`: the part of the text to cut it from, where
    /// that part is from the start of the first line, and where in the part the
    /// excerpt starts. It is the start of the text, or for what is more than
    /// [`SEEN`] bytes from there, that of its line; the part then starts
    /// [`BEFORE`] bytes earlier, for the rules that mask. A text joined again
    /// starts in the `middle` of a call: that line is only shown for what is on
    /// it, since its literals can belong to a name that is not in the text.
    pub(super) fn excerpt(&self, at: usize, middle: bool) -> (&str, usize, usize) {
        let part = |at: usize| self.parts[self.parts.partition_point(|p| p.0 <= at).max(1) - 1];
        let own = part(at).0;
        // An excerpt is short, and what comes long after it is not in it.
        let end = self.parts.iter().map(|p| p.0).find(|p| *p > own + super::MAX_LINE).unwrap_or(self.text.len());
        if own <= if middle { 0 } else { SEEN } {
            return (&self.text[..end], 0, 0);
        }
        let (start, from, _) = part(own.saturating_sub(BEFORE));
        (&self.text[start..end], from, own - start)
    }

    /// Whether `r` lies on more than one line: what is on one was read there.
    pub(super) fn spans(&self, r: &Range<usize>) -> bool {
        self.origin(r.start).1 != self.origin(r.end.max(r.start + 1) - 1).1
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
/// or before the argument list, as GNU C does. It serves files without a syntax
/// tree, and names that are not calls in the others. In the first ones
/// (`arguments`) a call goes on as long as its argument list is open too. `None`
/// if the line is not wrapped.
///
/// A call is read over [`JOINED_LINES`] lines and [`super::MAX_LINE`] bytes. With
/// `all`, so is each call that starts on one of these lines: if one is open where
/// the text would end ([`Joined::next`]), it goes on up to its end, for as much
/// again at most. Joined again from there, with the brackets that are open there
/// ([`Joined::open`]) as `all`, no call is cut because of the line that it starts
/// on.
pub(super) fn joined(lang: Lang, line: &str, raw: usize, rest: &str, arguments: bool, all: Option<(usize, bool)>) -> Option<Joined> {
    let next = rest.split_inclusive('\n').next()?.trim();
    // Cheap for the many lines that are not wrapped.
    let (open, middle) = all.unwrap_or_default();
    // A line that starts in a comment is read with a start of one before it.
    let started = if middle { format!("/*{line}") } else { String::new() };
    let line = if middle { &started } else { line };
    let mut brackets = if arguments && (open > 0 || line.contains('(')) { open_brackets(lang, line, false, open).0 } else { 0 };
    if brackets == 0
        && (next.is_empty()
            || !(b".?:-&/#(!".contains(&next.as_bytes()[0])
                || line.trim_end().ends_with(['.', ':', '>', '\\'])
                || (line.contains('*') && without_comment(lang, line).ends_with(['.', ':', '>']))
                || line.contains("//")
                || (line.contains('#') && matches!(lang, Lang::Php | Lang::Ruby))
                || open_comment(lang, line)))
    {
        return None;
    }
    let first = without_tail(lang, line);
    if first.trim().is_empty() {
        return None;
    }
    let mut out = Joined { text: first.to_string(), parts: vec![(0, 0, 0)], next: 0, open: (open, middle) };
    out.parts.extend(middle.then_some((2, 0, 0)));
    let one = out.parts.len();
    let mut offset = raw;
    let mut last = line;
    let times = if all.is_some() { 2 } else { 1 };
    let mut next_start = None;
    // The brackets that were open on each line after the first one: what is
    // open above that is a call that starts on one of these lines.
    let mut outer = usize::MAX;
    for (i, raw) in rest.split_inclusive('\n').take(times * JOINED_LINES).enumerate() {
        if raw.len() > super::MAX_LINE {
            break;
        }
        let before = std::mem::replace(&mut last, raw);
        // The rest of a comment between the parts, up to its line's code.
        let inside = open_comment(lang, &out.text);
        let next = match raw.find("*/").filter(|_| inside) {
            Some(end) => &raw[..end + 2 + without_tail(lang, &raw[end + 2..]).len()],
            None if inside => raw.trim_end(),
            None => without_tail(lang, raw),
        };
        let from = offset + (next.len() - next.trim_start().len());
        let next = next.trim_start();
        offset += raw.len();
        // A comment between the parts.
        if next.is_empty() && (inside || !raw.trim().is_empty()) {
            continue;
        }
        // A blank line in an argument list, or one that a directive takes.
        if brackets > 0 && !inside && (next.is_empty() || (lang == Lang::C && next.starts_with('#'))) {
            continue;
        }
        if next.is_empty() || !(inside || brackets > 0 || joins(lang, &out.text, next)) {
            break;
        }
        let space = runs_together(&out.text, next) && !spliced(lang, &out.text, before, raw);
        let size = out.text.len() + usize::from(space) + next.len();
        if i >= JOINED_LINES || size > super::MAX_LINE {
            // From the last line that was within, or from this one if only the
            // first one was: the next text must not start where this one does.
            if next_start.is_none() && out.parts.len() == one {
                out.open = (brackets, inside);
            }
            let last = out.parts.last().map_or(0, |p| p.2);
            let (_, until) = *next_start.get_or_insert((if last == 0 { i + 1 } else { last }, out.parts.len() + NAME_LINES));
            // Nothing is cut there, but for a name wrapped at its dots.
            if brackets <= outer && out.parts.len() >= until {
                break;
            }
        }
        if size > times * super::MAX_LINE {
            break;
        }
        if next_start.is_none() {
            out.open = (brackets, inside);
        }
        if arguments {
            let least;
            (brackets, least) = open_brackets(lang, next, inside, brackets);
            if next_start.is_none() {
                outer = outer.min(least);
            }
        }
        // Never at the start of the file: `from` is on a later line.
        out.parts.push((out.text.len(), from - usize::from(space), i + 1));
        out.text.extend(space.then_some(' '));
        out.text.push_str(next);
    }
    out.next = next_start.map(|n| n.0).or(out.parts.last().map(|p| p.2)).unwrap_or(0);
    (out.parts.len() > one).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LANGS: [Lang; 10] =
        [Lang::Python, Lang::Jvm, Lang::Go, Lang::Js, Lang::Rust, Lang::C, Lang::CSharp, Lang::Solidity, Lang::Ruby, Lang::Php];

    /// Quotes in a row are counted once, not again from each of them, and
    /// what follows a string that does not close is still read.
    #[test]
    fn long_runs_of_quotes_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        for lang in LANGS {
            for quote in ["\"", "'", "`", "$\"", "@\"", "r\"", "\"\"\"a"] {
                let run = quote.repeat(1 << 20);
                assert_eq!(normalise(lang, &run).len(), run.len());
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
        // An open raw string of four quotes; `0x400` after it is rewritten.
        let text = format!("{} f(0x400)", "\"".repeat(4));
        assert_eq!(normalise(Lang::CSharp, &text), format!("{} f( 1024)", "\"".repeat(4)));
        // One that does close, with three quotes in it.
        let closed = "f(\"\"\"\"a\"\"\"b\"\"\"\", 0x400)";
        assert_eq!(normalise(Lang::CSharp, closed), closed.replace("0x400", " 1024"));
    }

    /// XA-2, XA-5: what starts a comment, wherever it is asked: `#` in PHP, and
    /// not the `//` of an address in a comment.
    #[test]
    fn a_comment_at_the_end_of_a_line_is_known_in_every_language() {
        for (lang, line, want) in [
            (Lang::Php, "$s, # sig :(", "$s,"),
            (Lang::Php, "$s, // sig :(", "$s,"),
            (Lang::Php, "#[Attribute] f(", "#[Attribute] f("),
            (Lang::Php, "f('#a', \"//b\") # c", "f('#a', \"//b\")"),
            (Lang::Php, "<b style=color:#fff><?= md5($x) ?>", "<b style=color:#fff><?= md5($x) ?>"),
            (Lang::Jvm, "/* https://x.y */", "/* https://x.y */"),
            (Lang::C, "f(NULL, /* don't, see https://x.y */ // z", "f(NULL, /* don't, see https://x.y */"),
            (Lang::C, "#include <a.h>", "#include <a.h>"),
            (Lang::Js, "this.#key = f( // c", "this.#key = f("),
            (Lang::Python, "f(a // b, # c", "f(a // b,"),
            (Lang::Ruby, "f(\"#{x}\") # c", "f(\"#{x}\")"),
        ] {
            assert_eq!(without_tail(lang, line), want, "{lang:?}");
            let shown = tight(lang, line);
            assert_eq!(shown.text.contains(" c"), line.contains(" c"), "{line}");
        }
        let blanked = |text: &str| blank(text, &texts(Lang::Php, text), false).into_owned();
        assert_eq!(blanked("a # b\nc").trim_end_matches('c').trim(), "a");
        assert!(blanked("color:#fff <?= md5($x) ?>").contains("md5($x)"));
        let started = std::time::Instant::now();
        texts(Lang::Php, &"#<?".repeat(300_000));
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    /// U2b-1: a call in one piece, and where each part of it stands.
    #[test]
    fn what_stands_between_the_parts_of_a_call_is_left_out() {
        let cases = [
            (Lang::Jvm, "a . b /* ( */ (c d)", "a.b(c d)"),
            (Lang::Js, "a?.b?.(c) ? .5 : (d)", "a.b(c) ? .5 : (d)"),
            (Lang::Js, "f('a . b (c)') // a . b", "f('a . b (c)') // a . b"),
            (Lang::Rust, "A :: b (c)", "A::b(c)"),
            (Lang::Python, "from . import x (y)", "from . import x(y)"),
            // String concatenation.
            (Lang::Php, "$a . $b . md5 ($c)", "$a . $b . md5($c)"),
            (Lang::C, "a -> b (c)", "a->b(c)"),
        ];
        for (lang, text, want) in cases {
            let t = tight(lang, text);
            assert_eq!(t.text, want, "{lang:?}");
            for (at, c) in t.text.char_indices().filter(|(_, c)| c.is_alphanumeric()) {
                assert!(text[t.origin(at)..].starts_with(c), "{lang:?} {text:?} at {at}");
            }
        }
    }

    /// One pass over a line gives the same answers as a pass for each place.
    #[test]
    fn quotes_agree_with_a_reading_up_to_each_place() {
        // Rust's `'a` is a lifetime until its end is seen.
        for lang in LANGS.into_iter().filter(|l| *l != Lang::Rust) {
            let line = r#"f('a\'b', "c${d('e')}", g) /* 'x */ + `h` + it's("i"#;
            let quotes = Quotes::new(lang, line);
            for at in 0..line.len() {
                assert_eq!(quotes.inside(at), in_quotes(lang, &line[..at]), "{lang:?} at {at}");
            }
        }
    }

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
                let (raw, rest) = (src.split_inclusive('\n').next().unwrap_or("").len(), src.split_once('\n').map_or("", |s| s.1));
                let each = [
                    (false, None),
                    (true, None),
                    (false, Some((0, false))),
                    (true, Some((0, false))),
                    (true, Some((2, false))),
                    (true, Some((1, true))),
                ];
                for j in each.into_iter().filter_map(|(arguments, all)| joined(lang, first, raw, rest, arguments, all)) {
                    // Every offset maps to the byte it came from, but for the
                    // spaces that were put between lines, and the start of a comment.
                    let started = if j.parts.get(1).is_some_and(|p| *p == (2, 0, 0)) { 2 } else { 0 };
                    for (i, b) in j
                        .text
                        .bytes()
                        .enumerate()
                        .skip(started)
                        .filter(|(i, _)| !(*i > 0 && j.text.as_bytes()[*i] == b' ' && j.parts.iter().any(|p| p.0 == *i)))
                    {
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
