//! Splits configuration files into directives and their arguments, once for
//! each syntax: nginx, Apache httpd, and the `key = value` lines of OpenSSL.
//!
//! Each reader goes over the text once, also on a file of another syntax or
//! on text that is no configuration, and keeps the arguments of the
//! directives the caller wants. Every character of an argument remembers
//! where in the file it was, so that a finding gets the right line.

use std::cell::Cell;

/// A file, with the start of each line.
pub(super) struct Text<'a> {
    text: &'a str,
    starts: Vec<usize>,
    first_line: usize,
    masked: Cell<usize>,
}

/// How many excerpts may begin in the middle of a line of one file. Each reads
/// thousands of bytes around it to mask secrets, which a file with a hundred
/// thousand directives on one line would do half a minute long.
const MAX_MASKED: usize = 2_000;

impl<'a> Text<'a> {
    pub fn new(text: &'a str) -> Self {
        let starts = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect();
        Text { text, starts, first_line: 1, masked: Cell::new(0) }
    }

    /// One line that is number `line` of something that is not a file.
    pub fn line(text: &'a str, line: usize) -> Self {
        Text { text, starts: vec![0], first_line: line, masked: Cell::new(0) }
    }

    /// Whether another excerpt may begin in the middle of a line.
    pub fn may_mask(&self) -> bool {
        self.masked.set(self.masked.get() + 1);
        self.masked.get() <= MAX_MASKED
    }

    pub fn whole(&self) -> &'a str {
        self.text
    }

    fn index(&self, at: usize) -> usize {
        self.starts.partition_point(|s| *s <= at) - 1
    }

    /// Where the line with byte `at` starts.
    pub fn line_start(&self, at: usize) -> usize {
        self.starts[self.index(at)]
    }

    /// The number of the line with byte `at`.
    pub fn line_no(&self, at: usize) -> usize {
        self.first_line + self.index(at)
    }

    /// The line with byte `at`, and where in it that byte is: 0 if only white
    /// space comes before it.
    pub fn line_at(&self, at: usize) -> (&'a str, usize) {
        let i = self.index(at);
        let end = self.starts.get(i + 1).copied().unwrap_or(self.text.len());
        let line = self.text[self.starts[i]..end].trim_end_matches(['\n', '\r']);
        let column = (at - self.starts[i]).min(line.len());
        (line, if line[..column].trim().is_empty() { 0 } else { column })
    }

    /// The lines, each with its offset.
    pub fn lines(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        self.starts.iter().map(|&start| {
            let end = self.text[start..].find('\n').map_or(self.text.len(), |n| start + n);
            (start, self.text[start..end].trim_end_matches('\r'))
        })
    }
}

/// An argument without its quotes and escapes.
#[derive(Clone, Default, Debug)]
pub(super) struct Value {
    pub text: String,
    /// Positions in `text` from which on it follows the file at an offset.
    anchors: Vec<(usize, usize)>,
}

impl Value {
    pub fn push(&mut self, c: char, at: usize) {
        if self.anchors.last().is_none_or(|(position, offset)| offset + self.text.len() - position != at) {
            self.anchors.push((self.text.len(), at));
        }
        self.text.push(c);
    }

    /// The offset in the file of byte `position` of `text`.
    pub fn at(&self, position: usize) -> usize {
        match self.anchors.partition_point(|(p, _)| *p <= position) {
            0 => 0,
            n => self.anchors[n - 1].1 + position - self.anchors[n - 1].0,
        }
    }

    /// The parts between separators, each with its offset; no empty ones.
    pub fn split<'b>(&'b self, separator: impl Fn(char) -> bool + 'b) -> impl Iterator<Item = (&'b str, usize)> + 'b {
        let start = |part: &str| part.as_ptr() as usize - self.text.as_ptr() as usize;
        self.text.split(separator).filter(|p| !p.is_empty()).map(move |p| (p, self.at(start(p))))
    }
}

/// A directive.
#[derive(Debug)]
pub(super) struct Statement {
    /// Its name in lower case.
    pub key: String,
    /// Where it starts.
    pub at: usize,
    pub args: Vec<Value>,
    /// It ends at a `{`: part of it is a block or a template.
    pub opens: bool,
}

/// The directives of an nginx configuration that `wanted` names. `known` are
/// those that no argument is called: one at the start of a line begins a new
/// directive, even when a `;` or a quote is missing before it.
///
/// A quote that a wanted directive stands in may be a stray one, and gives a
/// statement without a key at that place.
pub(super) fn nginx(text: &str, wanted: impl Fn(&str) -> bool, known: impl Fn(&str) -> bool) -> Vec<Statement> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut current: Option<Statement> = None;
    let mut expect_key = true;
    let mut first_on_line = true;
    // No closing quote follows any more, `'` and `"`.
    let mut unclosed = [false; 2];
    // In the words of a `content_by_lua_block`, and whether every such block
    // so far has an end.
    let (mut lua, mut lua_ends) = (false, true);
    let mut strays = Vec::new();
    let mut close = |current: &mut Option<Statement>, complete: bool, opens: bool| {
        let Some(mut s) = current.take() else { return };
        if !complete {
            // Without its `;` only the line it is on is certain.
            let end = text[s.at..].find('\n').map_or(text.len(), |n| s.at + n);
            s.args.retain(|a| a.at(0) < end);
        }
        s.opens = opens;
        out.push(s);
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\n' => {
                first_on_line = true;
                i += 1;
            }
            c if c.is_ascii_whitespace() => i += 1,
            c @ (b';' | b'{' | b'}') => {
                close(&mut current, true, c == b'{');
                expect_key = true;
                first_on_line = false;
                i += 1;
                if std::mem::take(&mut lua) && c == b'{' && lua_ends {
                    match lua_block_end(text, i) {
                        Some(end) => i = end,
                        None => lua_ends = false,
                    }
                }
            }
            b'#' => i = text[i..].find('\n').map_or(b.len(), |n| i + n),
            c => {
                let quoted = matches!(c, b'"' | b'\'').then(|| closing_quote(text, i, &mut unclosed, &known)).flatten();
                let (from, to, next) = match quoted {
                    Some(end) => {
                        strays.extend(directive_in(&text[i + 1..end], &wanted).map(|at| Statement {
                            key: String::new(),
                            at: i + 1 + at,
                            args: Vec::new(),
                            opens: false,
                        }));
                        (i + 1, end, end + 1)
                    }
                    None => {
                        let end = nginx_word_end(b, i);
                        (i, end, end)
                    }
                };
                let word = &text[from..to];
                let restart = std::mem::take(&mut first_on_line) && known(&word.to_ascii_lowercase());
                if expect_key || restart {
                    close(&mut current, expect_key, false);
                    let key = word.to_ascii_lowercase();
                    lua = key.ends_with("_by_lua_block");
                    current = wanted(&key).then(|| Statement { key, at: i, args: Vec::new(), opens: false });
                    expect_key = false;
                } else if let Some(s) = &mut current {
                    s.args.push(unescaped(text, from, to));
                }
                i = next;
            }
        }
    }
    close(&mut current, false, false);
    out.extend(strays);
    out
}

/// Where the `}` is behind which the Lua code from `from` on ends. nginx does not
/// read it by its own rules: a quote in a comment there quotes nothing.
fn lua_block_end(text: &str, from: usize) -> Option<usize> {
    let b = text.as_bytes();
    // `[[`, `[==[`: the number of `=`, if one opens at `i`.
    let long = |i: usize| {
        let level = b.get(i + 1..)?.iter().take_while(|c| **c == b'=').count();
        (b[i] == b'[' && b.get(i + 1 + level) == Some(&b'[')).then_some(level)
    };
    let close_long = |i: usize, level: usize| {
        let end = format!("]{}]", "=".repeat(level));
        let start = i + level + 2;
        text.get(start..)?.find(&end).map(|n| start + n + end.len())
    };
    let mut depth = 0usize;
    let mut i = from;
    while i < b.len() {
        match b[i] {
            b'{' => depth += 1,
            b'}' if depth == 0 => return Some(i + 1),
            b'}' => depth -= 1,
            b'[' => {
                if let Some(level) = long(i) {
                    i = close_long(i, level)?;
                    continue;
                }
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i = match b.get(i + 2).and_then(|_| long(i + 2)) {
                    Some(level) => close_long(i + 2, level)?,
                    None => i + text[i..].find('\n')?,
                };
                continue;
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                // Not over the end of a line, as in Lua.
                while i < b.len() && b[i] != quote && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Where in a quoted text a directive that is wanted stands, if the text is
/// more than one value.
fn directive_in(text: &str, wanted: &impl Fn(&str) -> bool) -> Option<usize> {
    if !text.contains(['\n', ';']) {
        return None;
    }
    let of_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '-' | '.');
    let mut words = text.split(|c| !of_word(c)).map(|w| (w.as_ptr() as usize - text.as_ptr() as usize, w));
    // Its value follows; a variable (`$ssl_ciphers`) is no directive.
    words
        .find(|(at, w)| w.contains('_') && text[at + w.len()..].starts_with(char::is_whitespace) && wanted(&w.to_ascii_lowercase()))
        .map(|(at, _)| at)
}

/// Where the quote at `open` closes. `None` when it does not, or when a
/// directive starts a line in between: then the quote is a stray one.
fn closing_quote(text: &str, open: usize, unclosed: &mut [bool; 2], known: &impl Fn(&str) -> bool) -> Option<usize> {
    let b = text.as_bytes();
    let quote = b[open];
    let none_left = &mut unclosed[usize::from(quote == b'"')];
    if *none_left {
        return None;
    }
    let mut i = open + 1;
    while i < b.len() && b[i] != quote {
        i += if b[i] == b'\\' { 2 } else { 1 };
    }
    if i >= b.len() {
        *none_left = true;
        return None;
    }
    let first_word =
        |line: &str| line.trim_start().split(|c: char| c.is_whitespace() || c == ';').next().unwrap_or("").to_ascii_lowercase();
    let stray = text[open + 1..i].split('\n').skip(1).any(|line| known(&first_word(line)));
    (!stray).then_some(i)
}

fn nginx_word_end(b: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b';' && b[i] != b'{' {
        // `\;` and the brace of `${variable}` do not end it.
        i += if b[i] == b'\\' || b[i] == b'$' && b.get(i + 1) == Some(&b'{') { 2 } else { 1 };
    }
    i.min(b.len())
}

/// The text from `from` to `to` without the escapes of quotes and `\`.
fn unescaped(text: &str, from: usize, to: usize) -> Value {
    let mut v = Value::default();
    let mut chars = text[from..to].char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match chars.peek() {
            Some(&(j, next @ ('"' | '\'' | '\\' | ';'))) if c == '\\' => {
                v.push(next, from + j);
                chars.next();
            }
            _ => v.push(c, from + i),
        }
    }
    v
}

/// The directives of an Apache httpd configuration that `wanted` names. A
/// `\` at the end of a line continues it, also when it is a comment.
pub(super) fn apache(text: &Text, wanted: impl Fn(&str) -> bool) -> Vec<Statement> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some((mut start, mut line)) = lines.next() {
        // A line with nothing but the `\` is the start of the next one.
        while line.trim() == "\\" {
            let Some(next) = lines.next() else { return out };
            (start, line) = next;
        }
        let body = line.trim_start();
        let at = start + line.len() - body.len();
        let key = body.split(|c: char| c.is_whitespace() || c == '\\').next().unwrap_or("").to_ascii_lowercase();
        let mut value = wanted(&key).then(Value::default);
        let mut from = at + key.len();
        loop {
            let continued = line.strip_suffix('\\');
            if let Some(v) = &mut value {
                let end = start + continued.unwrap_or(line).len();
                for (i, c) in text.text[from.min(end)..end].char_indices() {
                    v.push(c, from + i);
                }
            }
            match continued.and_then(|_| lines.next()) {
                Some(next) => (start, line) = next,
                None => break,
            }
            from = start;
        }
        if let Some(v) = value {
            out.push(Statement { key, at, args: apache_words(&v), opens: false });
        }
    }
    out
}

/// The words of an Apache directive, up to a comment.
fn apache_words(line: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut chars = line.text.char_indices().peekable();
    while let Some(&(_, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let quote = matches!(c, '"' | '\'').then_some(c);
        if quote.is_some() {
            chars.next();
        }
        let mut word = Value::default();
        while let Some((i, c)) = chars.next() {
            if quote.map_or(c.is_whitespace(), |q| c == q) {
                break;
            }
            match chars.peek() {
                Some(&(j, next)) if c == '\\' && quote == Some(next) => {
                    word.push(next, line.at(j));
                    chars.next();
                }
                _ => word.push(c, line.at(i)),
            }
        }
        out.push(word);
    }
    out
}

/// The `key = value` lines that `wanted` names, by the rules of OpenSSL's
/// config(5): quotes anywhere, `#` for a comment, `\` before a character or
/// at the end of a line that goes on. `wanted` gets the key and whether a `=`
/// follows it. The value is the only argument.
pub(super) fn ini(text: &Text, wanted: impl Fn(&str, bool) -> bool) -> Vec<Statement> {
    let mut out = Vec::new();
    // Lines that belong to the value before them.
    let mut skip_to = 0;
    for (start, line) in text.lines() {
        let body = line.trim_start();
        if start < skip_to || body.is_empty() || body.starts_with(['#', ';', '[']) {
            continue;
        }
        let at = start + line.len() - body.len();
        let name = body.split(|c: char| c.is_whitespace() || c == '=').next().unwrap_or("");
        let rest = body[name.len()..].trim_start();
        let assigned = rest.starts_with('=');
        let key = name.to_ascii_lowercase();
        if !wanted(&key, assigned) {
            continue;
        }
        let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        let from = start + line.len() - rest.len();
        let mut value = Value::default();
        let mut quote = None;
        let mut chars = text.text[from..].char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '\n' => break,
                '\\' => {
                    let next = chars.next();
                    let line_end = match next {
                        Some((_, '\n')) => true,
                        Some((_, '\r')) => chars.next_if(|(_, c)| *c == '\n').is_some(),
                        _ => false,
                    };
                    match next {
                        // The value goes on in the next line.
                        _ if line_end => {}
                        Some((j, escaped)) => value.push(escaped, from + j),
                        None => break,
                    }
                }
                '"' | '\'' if quote == Some(c) => quote = None,
                '"' | '\'' if quote.is_none() => quote = Some(c),
                '#' if quote.is_none() => break,
                '\r' => {}
                _ => value.push(c, from + i),
            }
        }
        skip_to = chars.peek().map_or(text.text.len(), |(i, _)| from + i);
        out.push(Statement { key, at, args: vec![value], opens: false });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(found: Vec<Statement>) -> Vec<(String, Vec<String>)> {
        found.into_iter().map(|s| (s.key, s.args.into_iter().map(|a| a.text).collect())).collect()
    }

    fn row(key: &str, args: &[&str]) -> (String, Vec<String>) {
        (key.to_string(), args.iter().map(|a| a.to_string()).collect())
    }

    fn any(k: &str) -> bool {
        matches!(k, "a" | "b")
    }

    #[test]
    fn nginx_syntax() {
        let of = |text: &str| read(nginx(text, any, any));
        assert_eq!(of("x { a 1; b 2; }"), [row("a", &["1"]), row("b", &["2"])]);
        assert_eq!(of("a 'x;{} #y' \"z\\\"\" ${v}w a#b; # b 3;"), [row("a", &["x;{} #y", "z\"", "${v}w", "a#b"])]);
        assert_eq!(of("a 1\n  2 # b 3;\n  '4\n5';"), [row("a", &["1", "2", "4\n5"])]);
        // A missing `;` and a stray quote cost at most that directive.
        assert_eq!(of("a 1\nb 2;"), [row("a", &["1"]), row("b", &["2"])]);
        assert_eq!(of("a 1\nzz 2"), [row("a", &["1"])]);
        assert_eq!(of("c 'open;\nb 2;\nc '';"), [row("b", &["2"])]);
        assert_eq!(of("a 'x"), [row("a", &["'x"])]);
        assert_eq!(of("\"a\" 1;"), [row("a", &["1"])]);
        assert_eq!(of("a {{ v }};"), [row("a", &[])]);
        assert!(nginx("a {{ v }};", any, any)[0].opens);
        for text in ["", "a", "a \\", "'", "a '\\", "a é\\é;", "a $"] {
            of(text);
        }
    }

    #[test]
    fn apache_syntax() {
        let of = |text: &str| read(apache(&Text::new(text), any));
        assert_eq!(of("A 1 \"2 3\" '4' # b\n  b 5\\6\n"), [row("a", &["1", "2 3", "4"]), row("b", &["5\\6"])]);
        assert_eq!(of("a 1:\\\n  2 \\\r\n3\nb 4"), [row("a", &["1:", "2", "3"]), row("b", &["4"])]);
        assert_eq!(of("# a \\\na 1\nb 2"), [row("b", &["2"])]);
        assert_eq!(of("\\\na 1"), [row("a", &["1"])]);
        assert_eq!(of("a \"1\\\"2"), [row("a", &["1\"2"])]);
        for text in ["", "a", "a \\", "\\", "\\\n\\", "a '"] {
            of(text);
        }
    }

    #[test]
    fn ini_syntax() {
        let of = |text: &str| read(ini(&Text::new(text), |k, _| any(k)));
        assert_eq!(of("[a]\na = 1 2 # b\n;b = 1\n b=\"x#\"'y' \\#z"), [row("a", &["1 2 "]), row("b", &["x#y #z"])]);
        assert_eq!(of("a = 1:\\\n b = 2\nb = 3"), [row("a", &["1: b = 2"]), row("b", &["3"])]);
        assert_eq!(of("a = 1:\\\r\n2\r\nb = 3\r\n"), [row("a", &["1:2"]), row("b", &["3"])]);
        for text in ["", "a", "a=", "a = \\", "a = '", "=", "a = \\é"] {
            of(text);
        }
    }

    #[test]
    fn a_value_knows_its_lines() {
        let text = "x;\na 'k\nl:m';";
        let t = Text::new(text);
        let s = &nginx(text, any, any)[0];
        let parts: Vec<_> = s.args[0].split(|c| c == ':' || c.is_whitespace()).map(|(p, at)| (p, t.line_no(at))).collect();
        assert_eq!(parts, [("k", 2), ("l", 3), ("m", 3)]);
        assert_eq!(t.line_at(s.at), ("a 'k", 0));
        assert_eq!(Text::new("z; a 1;").line_at(3), ("z; a 1;", 3));
        let continued = "a 1\\\n2\\\n 3";
        let t = Text::new(continued);
        let words = &apache(&t, any)[0].args;
        assert_eq!(words.iter().map(|w| (w.text.as_str(), t.line_no(w.at(0)))).collect::<Vec<_>>(), [("12", 1), ("3", 3)]);
    }
}
