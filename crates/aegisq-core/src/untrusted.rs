//! Text that comes from outside (scanned files, servers, vector files, other
//! tools' reports), made safe to store and to show.
//!
//! Two things must not leave AegisQ: a secret that sits next to the
//! cryptography in a file, and a character that changes how a terminal, a
//! Markdown viewer or a log shows the text around it. Every excerpt, name and
//! message passes one of these functions, and there is no second copy of the
//! rules:
//!
//! | For | Use |
//! |---|---|
//! | a name (key format, server, scope, directive) | [`safe_name`] |
//! | an identifier that may hold a hash (certificate subject, package version) | [`safe_identifier`] |
//! | a path or other text of known size | [`safe_text`] |
//! | an excerpt of a file (`Finding::evidence`) | [`redact`], [`redact_from`] |
//! | a note, warning or error message | [`safe_message`], [`safe_warning`] |
//! | text or code in a Markdown report | [`markdown_text`], [`markdown_code`] |
//! | text in a SARIF message | [`sarif_text`] |
//! | a whole JSON document, or a terminal report, as a last step | [`json_document`], [`terminal_document`] |
//!
//! # What counts as a secret
//!
//! [`mask_secrets`] replaces with `[REDACTED]`, without decoding anything:
//!
//! 1. what follows a private key's PEM header;
//! 2. API keys and tokens with a known prefix, JSON web tokens, and the user
//!    and password of a URL;
//! 3. the value given to a name that says it is secret (`password = "x"`,
//!    `"d": "..."` in a JWK), whatever it looks like;
//! 4. literals in the arguments of a call that takes a key (`hmac.new("x"`),
//!    unless they name an algorithm or an encoding;
//! 5. random-looking text of 16 or more characters: base64, base64url,
//!    base32, hexadecimal with and without separators, lists of byte values,
//!    also when quotes, concatenation or escaped line ends split it.
//!
//! Text made of algorithm names, words and sizes stays, since hiding the
//! algorithm of a finding would be a fault too. The limit: a short or
//! word-like secret that nothing marks as one (rules 1 to 4) is not
//! recognised.

use std::borrow::Cow;
use std::ops::Range;

/// The most characters [`safe_name`] keeps.
pub const MAX_NAME: usize = 256;
/// The most characters [`safe_message`] keeps.
pub const MAX_MESSAGE: usize = 2000;
/// The most characters [`redact`] keeps.
pub const MAX_EXCERPT: usize = 160;
/// What stands in for a secret.
pub const REDACTED: &str = "[REDACTED]";

/// How much text the secret rules read for an excerpt, and how much of it
/// before the excerpt's start: the cost does not depend on the line's length.
const MAX_READ: usize = 4096;
const CONTEXT: usize = 512;

/// Whether `c` can change how the text around it is shown: a control
/// character (terminal escapes, line breaks), a bidirectional control or
/// another invisible format character.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// `s` with a space for every [`is_unsafe_char`], cut at `max` characters
/// (the last is then `…`). Reads no more of `s` than it keeps. It masks no
/// secrets: for paths and for text AegisQ wrote itself.
pub fn safe_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for (n, c) in s.chars().enumerate() {
        if n == max {
            out.pop();
            out.push('…');
            break;
        }
        out.push(if is_unsafe_char(c) { ' ' } else { c });
    }
    out
}

/// An untrusted name, safe to store and to print: secrets masked, control
/// and bidirectional characters and line breaks replaced with a space, at
/// most [`MAX_NAME`] characters. Markdown and SARIF need their own escaping
/// on top ([`markdown_text`], [`sarif_text`]).
pub fn safe_name(s: &str) -> String {
    safe_field(s, MAX_NAME)
}

/// [`safe_name`] with another length limit, for a field that can hold more
/// than a name (a list of cipher suites).
pub fn safe_field(s: &str, max: usize) -> String {
    let head = head(s, max.saturating_mul(4).max(MAX_READ));
    safe_text(&mask_secrets(head), max)
}

/// An untrusted identifier in which a hash or another random-looking part is
/// expected and no secret: the subject of a certificate, a package's version
/// or address. As [`safe_field`], but only rule 2 applies (known tokens, and
/// credentials in a URL), so that two identifiers stay two.
pub fn safe_identifier(s: &str, max: usize) -> String {
    let head = head(s, max.saturating_mul(4).max(MAX_READ));
    let mut spans = Vec::new();
    known_tokens(head, &runs(head), &mut spans);
    url_credentials(head, &mut spans);
    safe_text(&render(head, 0, &merged(spans)), max)
}

/// A note, warning or error message that may quote untrusted text: as
/// [`safe_name`], but it keeps `sha256:` digests, which name an image layer
/// or a policy file, and up to [`MAX_MESSAGE`] characters.
pub fn safe_message(s: &str) -> String {
    let head = head(s, MAX_MESSAGE * 4);
    safe_text(&mask(head, true), MAX_MESSAGE)
}

/// A warning of the form `path: message`. The path is shown as it is but for
/// unsafe characters, since a hash in a file's name is not a secret; the
/// message is a [`safe_message`].
pub fn safe_warning(s: &str) -> String {
    match s.split_once(": ") {
        Some((path, message)) if !path.contains("://") && !path.contains("-----") => {
            format!("{}: {}", safe_text(path, MAX_MESSAGE), safe_message(message))
        }
        _ => safe_message(s),
    }
}

/// An excerpt of an untrusted file, as evidence: trimmed, secrets masked,
/// unsafe characters replaced, at most [`MAX_EXCERPT`] characters.
pub fn redact(s: &str) -> String {
    redact_from(s, 0)
}

/// [`redact`] for the part of `s` from byte `start` on (moved to a character
/// boundary). What stands before `start` decides with it: when the excerpt
/// begins in the middle of a secret, the rest of the secret is masked too.
pub fn redact_from(s: &str, start: usize) -> String {
    let start = boundary(s, start.min(s.len()));
    let start = start + (s[start..].len() - s[start..].trim_start().len());
    let from = boundary(s, start.saturating_sub(CONTEXT));
    let mut read = head(&s[from..], start - from + MAX_READ);
    if read.len() < s.len() - from {
        // Cut in the middle of a word: the part that is left could be the
        // start of a secret too short to be recognised.
        let end = read.trim_end_matches(is_run_char).len();
        read = &read[..end.max(start - from)];
        if end <= start - from {
            return REDACTED.to_string();
        }
    }
    let spans = secret_spans(read, false);
    let out = render(read, start - from, &spans);
    let out = out.trim_end();
    let mut out = safe_text(out, usize::MAX);
    if out.chars().count() > MAX_EXCERPT {
        out = out.chars().take(MAX_EXCERPT - 3).collect::<String>() + "...";
    }
    out
}

/// `s` with every secret replaced by [`REDACTED`] (see the module
/// documentation). Unsafe characters stay: the functions above remove them.
pub fn mask_secrets(s: &str) -> Cow<'_, str> {
    mask(s, false)
}

fn mask(s: &str, keep_digests: bool) -> Cow<'_, str> {
    let spans = secret_spans(s, keep_digests);
    if spans.is_empty() {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(render(s, 0, &spans))
    }
}

/// `s` for the text of a Markdown document: a [`safe_text`] in which no
/// character opens a link, an image, emphasis, code, HTML, a heading or a
/// table cell, and no address becomes a live link by itself.
pub fn markdown_text(s: &str) -> String {
    let s = safe_text(s, MAX_MESSAGE);
    let mut out = String::with_capacity(s.len() + 8);
    let mut before = "";
    for (i, c) in s.char_indices() {
        let escape = match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '!' | '|' | '~' | '&' => true,
            // GitHub makes a link of `https://…`, `www.…` and `a@b` alone.
            ':' => s[i..].starts_with("://"),
            '.' => before.len() >= 3 && before.as_bytes()[before.len() - 3..].eq_ignore_ascii_case(b"www"),
            '@' => true,
            _ => false,
        };
        if escape {
            out.push('\\');
        }
        out.push(c);
        before = &s[..i + c.len_utf8()];
    }
    out
}

/// `s` as inline code in Markdown, also in a table cell: a [`safe_text`]
/// between more backticks than it holds, so that it cannot end the code.
pub fn markdown_code(s: &str) -> String {
    let s = safe_text(s, MAX_MESSAGE).replace('|', "\\|");
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    if s.is_empty() {
        String::new()
    } else if longest > 0 {
        format!("{fence} {s} {fence}")
    } else {
        format!("{fence}{s}{fence}")
    }
}

/// `s` for a SARIF message, where `[text](target)` is a link (SARIF 2.1.0,
/// section 3.11.6): a [`safe_text`] with brackets escaped.
pub fn sarif_text(s: &str) -> String {
    safe_text(s, MAX_MESSAGE).replace('\\', "\\\\").replace('[', "\\[").replace(']', "\\]")
}

/// A serialised JSON document with every unsafe character that JSON lets
/// through (C1 controls, bidirectional controls and other invisible ones)
/// written as a `\u` escape. The document means the same; `cat report.json`
/// shows no more than its text.
pub fn json_document(s: String) -> String {
    if s.is_ascii() && !s.contains('\u{7f}') {
        return s;
    }
    let mut out = String::with_capacity(s.len());
    let mut units = [0u16; 2];
    for c in s.chars() {
        if c >= '\u{7f}' && is_unsafe_char(c) {
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A finished text or Markdown document for a terminal or a file, with a
/// space for every unsafe character but line feeds. The writers clean each
/// name already; this is the last step, for one that was missed.
pub fn terminal_document(s: String) -> String {
    if !s.contains(|c| c != '\n' && is_unsafe_char(c)) {
        return s;
    }
    s.chars().map(|c| if c != '\n' && is_unsafe_char(c) { ' ' } else { c }).collect()
}

/// The first `max` bytes of `s`, or a little less.
fn head(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn boundary(s: &str, mut at: usize) -> usize {
    while !s.is_char_boundary(at) {
        at += 1;
    }
    at
}

fn render(s: &str, from: usize, spans: &[Range<usize>]) -> String {
    let mut out = String::with_capacity((s.len() - from).min(MAX_READ));
    let mut at = from;
    for r in spans {
        if r.end <= at {
            continue;
        }
        out.push_str(&s[at..r.start.max(at)]);
        out.push_str(REDACTED);
        at = r.end;
    }
    out.push_str(&s[at..]);
    out
}

// ------------------------------------------------------------ secret rules

/// A character of base64, base64url, hexadecimal or an identifier. `=` ends
/// a run, except as padding ([`runs`]).
fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_')
}

fn is_run_byte(b: u8) -> bool {
    is_run_char(char::from(b))
}

/// The byte ranges of `s` that hold a secret, in order and disjoint. All
/// ends are next to ASCII characters or at a literal's quote, so they are
/// character boundaries. Linear in the length of `s`.
fn secret_spans(s: &str, keep_digests: bool) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    // Every rule needs one of these: most names have none and stop here.
    if s.len() < 4 {
        return spans;
    }
    let runs = runs(s);
    after_private_headers(s, &runs, &mut spans);
    known_tokens(s, &runs, &mut spans);
    url_credentials(s, &mut spans);
    named_values(s, &mut spans);
    key_arguments(s, &mut spans);
    random_runs(s, &runs, keep_digests, &mut spans);
    byte_lists(s, &mut spans);
    merged(spans)
}

/// `spans` in order, with those that touch made one.
fn merged(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for r in spans {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// The runs of [`is_run_char`] in `s`, each with its `=` padding. An escaped
/// `\/`, as JSON may write it, is part of a run.
fn runs(s: &str) -> Vec<Range<usize>> {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        // The letter of an escaped line end is not the start of a run.
        if b[i] == b'\\' {
            let slashes = b[i..].iter().take_while(|&&c| c == b'\\').count();
            i += slashes;
            if matches!(b.get(i), Some(b'n' | b'r' | b't')) {
                i += 1;
            }
            continue;
        }
        if !is_run_byte(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && (is_run_byte(b[i]) || (b[i] == b'\\' && b.get(i + 1) == Some(&b'/'))) {
            i += 1;
        }
        let pad = b[i..].iter().take_while(|&&c| c == b'=').count();
        if (1..=2).contains(&pad)
            && !b.get(i + pad).is_some_and(|&c| is_run_byte(c) || matches!(c, b'"' | b'\'' | b' ' | b'>') && i - start < 8)
        {
            i += pad;
        }
        // An operator between two literals is no run: `"a" + "b"`.
        if b[start..i].iter().any(u8::is_ascii_alphanumeric) {
            out.push(start..i);
        }
    }
    out
}

/// How two neighbouring runs hang together.
#[derive(Clone, Copy, PartialEq)]
enum Joint {
    /// Not at all.
    None,
    /// One value written in parts: `"a" + "b"`, `"a" "b"`, an escaped or
    /// real line end.
    Concat,
    /// Two literals in a list: `"a", "b"`.
    List,
}

fn joint(between: &str) -> Joint {
    if between.is_empty() || between.len() > 64 {
        return Joint::None;
    }
    let t = between.replace("\\n", "\n").replace("\\r", "\n").replace("\\t", "\n").replace('\\', "");
    if t.chars().all(|c| c.is_control() || c == ' ') && t.contains(char::is_control) {
        return Joint::Concat;
    }
    let quotes = t.matches(['"', '\'', '`']).count();
    if quotes < 2 || t.starts_with(' ') {
        return Joint::None;
    }
    let mut kind = Joint::Concat;
    for c in t.chars() {
        match c {
            '"' | '\'' | '`' | '+' | '.' | '&' | '@' | '$' | '(' | ')' => {}
            ',' => kind = Joint::List,
            c if c.is_whitespace() || c.is_control() => {}
            _ => return Joint::None,
        }
    }
    kind
}

/// `runs[i]` and the runs after it as long as `Concat` joins them (and, with
/// `lists`, `List`). A one- or two-letter literal prefix (`b"`, `f"`)
/// between two quotes belongs to the joint, not to the value.
fn chain(s: &str, runs: &[Range<usize>], i: usize, lists: bool) -> (Vec<usize>, usize) {
    let (mut members, mut next) = (vec![i], i + 1);
    let mut end = runs[i].end;
    while next < runs.len() {
        let r = &runs[next];
        let b = s.as_bytes();
        let prefix =
            r.len() <= 2 && matches!(b.get(r.end), Some(b'"' | b'\'')) && next + 1 < runs.len() && runs[next + 1].start == r.end + 1;
        let (to, skip) = if prefix { (next + 1, 2) } else { (next, 1) };
        let between = if prefix { format!("{}{}", &s[end..r.start], &s[r.end..r.end + 1]) } else { s[end..r.start].to_string() };
        match joint(&between) {
            Joint::Concat => {}
            Joint::List if lists => {}
            _ => break,
        }
        members.push(to);
        end = runs[to].end;
        next += skip;
    }
    (members, next)
}

/// Rule 1: the body after `-----BEGIN ... PRIVATE KEY-----`, up to the END
/// line, or as far as it goes on when that is missing.
fn after_private_headers(s: &str, runs: &[Range<usize>], spans: &mut Vec<Range<usize>>) {
    let mut from = 0;
    // Where the next END line is, once looked up: a file of headers without
    // one must not be searched to its end for each.
    let mut next_end = Some(0);
    while let Some(at) = s[from..].find("PRIVATE KEY").map(|i| i + from) {
        from = at + "PRIVATE KEY".len();
        let tail = s[from..].strip_prefix(" BLOCK").unwrap_or(&s[from..]);
        let dashes = tail.len() - tail.trim_start_matches('-').len();
        let label = boundary(s, at.saturating_sub(128));
        let line = s[label..at].contains("BEGIN ");
        if dashes < 4 || !line {
            continue;
        }
        let body = s.len() - tail.len() + dashes;
        if next_end.is_some_and(|e| e < body) {
            next_end = s[body..].find("-----END ").map(|e| e + body);
        }
        if let Some(end) = next_end {
            if s[body..end].contains(|c: char| c.is_ascii_alphanumeric()) {
                // The quote or line end next to the header stays readable.
                let start = body + s[body..end].find(is_run_char).unwrap_or(0);
                spans.push(start..end);
            }
            from = end;
            continue;
        }
        let mut end = body;
        for r in &runs[runs.partition_point(|r| r.start < body)..] {
            let gap = &s[end..r.start];
            let goes_on = gap.is_empty()
                || matches!(joint(gap), Joint::Concat)
                || gap.replace("\\n", "").replace("\\r", "").chars().all(|c| c == ' ' || c == ':' || c.is_control());
            if !goes_on {
                break;
            }
            spans.push(r.clone());
            end = r.end;
        }
        from = end;
    }
}

/// Prefixes of API keys and tokens, with whether what follows may only be
/// masked when it does not read as words (`sk-ssh-ed25519` is a key type).
const TOKEN_PREFIXES: &[(&str, bool)] = &[
    ("sk-ant-", false),
    ("sk-proj-", false),
    ("sk-svcacct-", false),
    ("sk-admin-", false),
    ("sk-or-", false),
    ("sk-", true),
    ("sk_live_", false),
    ("sk_test_", false),
    ("rk_live_", false),
    ("rk_test_", false),
    ("whsec_", false),
    ("ghp_", false),
    ("gho_", false),
    ("ghu_", false),
    ("ghs_", false),
    ("ghr_", false),
    ("github_pat_", false),
    ("glpat-", false),
    ("gldt-", false),
    ("glrt-", false),
    ("xoxb-", false),
    ("xoxp-", false),
    ("xoxa-", false),
    ("xoxr-", false),
    ("xoxs-", false),
    ("xapp-", false),
    ("AKIA", true),
    ("ASIA", true),
    ("AIza", true),
    ("GOCSPX-", false),
    ("ya29", true),
    ("npm_", true),
    ("pypi-", true),
    ("hf_", true),
    ("gsk_", true),
    ("r8_", true),
    ("xai-", true),
    ("pplx-", true),
    ("nvapi-", false),
    ("dop_v1_", false),
    ("shpat_", false),
    ("shpss_", false),
    ("sq0atp-", false),
    ("sq0csp-", false),
    ("tskey-", true),
    ("lin_api_", false),
    ("dapi", true),
    ("SG", true),
    ("hvs", true),
    ("hvb", true),
    ("eyJ", true),
    ("AGE-SECRET-KEY-", false),
];

/// Rule 2, first part: known prefixes, JSON web tokens and the like, with
/// the parts after a dot.
fn known_tokens(s: &str, runs: &[Range<usize>], spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < runs.len() {
        let r = runs[i].clone();
        i += 1;
        // A key can follow a path or an operator inside its run (`/sk-…`).
        let text = &s[r.clone()];
        let hit = std::iter::once(0)
            .chain(text.match_indices(['/', '+']).map(|(k, _)| k + 1).take(8))
            .find(|&k| TOKEN_PREFIXES.iter().any(|(p, words)| is_token(s, &text[k..], r.end, p, *words)));
        let bearer = || {
            let before = s[..r.start].trim_end_matches(' ');
            let word = ["bearer", "basic"].iter().any(|w| {
                before.len() >= w.len()
                    && before.is_char_boundary(before.len() - w.len())
                    && before[before.len() - w.len()..].eq_ignore_ascii_case(w)
            });
            word && before.len() < r.start && r.len() >= 6 && (text.contains(|c: char| c.is_ascii_digit()) || text.ends_with('='))
        };
        let Some(k) = hit.or_else(|| bearer().then_some(0)) else { continue };
        let mut end = r.end;
        while i < runs.len() && runs[i].start == end + 1 && b[end] == b'.' && runs[i].len() >= 4 {
            end = runs[i].end;
            i += 1;
        }
        spans.push(r.start + k..end);
    }
}

fn is_token(s: &str, text: &str, end: usize, prefix: &str, words: bool) -> bool {
    let Some(rest) = text.strip_prefix(prefix) else { return false };
    // `SG.`, `hvs.`, `ya29.` and a JSON web token go on after a dot.
    if matches!(prefix, "SG" | "hvs" | "hvb" | "ya29") {
        return rest.is_empty() && s[end..].strip_prefix('.').is_some_and(|t| t.chars().take_while(|c| is_run_char(*c)).count() >= 16);
    }
    if prefix == "eyJ" {
        return rest.len() >= 8 && !is_words(rest);
    }
    // An AWS access key ID is capitals and digits, and nothing more.
    if matches!(prefix, "AKIA" | "ASIA") {
        return rest.len() == 16 && rest.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    rest.len() >= if words { 16 } else { 8 } && !(words && is_words(rest) && rest.len() < 30)
}

/// Rule 2, second part: `scheme://user:password@host`, and a long user name
/// alone, which is a token (`https://ghp_…@github.com`).
fn url_credentials(s: &str, spans: &mut Vec<Range<usize>>) {
    let mut from = 0;
    while let Some(at) = s[from..].find("://").map(|i| i + from + 3) {
        let len = s[at..]
            .find(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '/' | '"' | '\'' | '`' | '<' | '>'))
            .unwrap_or(s.len() - at);
        if let Some(user) = s[at..at + len].rfind('@') {
            let info = &s[at..at + user];
            if info.contains(':') || info.contains("%3") || info.len() >= 16 {
                spans.push(at..at + user);
            }
        }
        from = at + len;
    }
}

/// Lower-case words of an identifier: split at anything but a letter or a
/// digit, and where the case changes.
fn name_words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for w in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        out.extend(segments(w).map(str::to_ascii_lowercase));
    }
    out
}

/// Names whose value is a secret whatever it looks like.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passwort",
    "pwd",
    "pass",
    "passphrase",
    "passcode",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "mnemonic",
    "apikey",
    "seed",
    "pin",
    "authorization",
    "authtoken",
    "cookie",
    "pepper",
];
/// Last words that say the value describes the secret and is not it.
const ABOUT_WORDS: &[&str] = &[
    "algorithm",
    "algorithms",
    "alg",
    "algo",
    "type",
    "types",
    "size",
    "sizes",
    "length",
    "len",
    "bits",
    "bytes",
    "name",
    "names",
    "url",
    "uri",
    "path",
    "file",
    "dir",
    "count",
    "class",
    "kind",
    "method",
    "methods",
    "version",
    "format",
    "header",
    "curve",
    "ttl",
    "expiry",
    "expires",
    "usage",
    "usages",
    "ops",
    "spec",
    "policy",
    "exchange",
    "endpoint",
    "encoding",
    "field",
    "label",
    "provider",
    "id",
    "ids",
    "store",
    "manager",
    "generator",
    "factory",
    "agreement",
    "bit",
    "schedule",
    "cipher",
    "mode",
];
/// Words before `key` that make it no secret.
const OPEN_KEY_WORDS: &[&str] = &["public", "pub", "primary", "foreign", "sort", "partition", "cache", "unique", "index", "translation"];
/// The private members of a JSON Web Key (RFC 7518, RFC 8037, RFC 9964).
const JWK_PRIVATE: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

#[derive(Clone, Copy, PartialEq)]
enum Named {
    No,
    /// `key`, or a JWK member: a literal that only names an algorithm stays.
    Key,
    Secret,
}

fn named_secret(name: &str) -> Named {
    if JWK_PRIVATE.contains(&name) {
        return Named::Key;
    }
    let words = name_words(name);
    let Some(last) = words.iter().rev().find(|w| !w.bytes().all(|b| b.is_ascii_digit())) else { return Named::No };
    // `TLS_RSA_WITH_SEED_CBC_SHA` is a cipher suite.
    if ABOUT_WORDS.contains(&last.as_str()) || words.iter().any(|w| w == "with") {
        return Named::No;
    }
    let flat = words.concat();
    if words.iter().any(|w| SECRET_WORDS.contains(&w.as_str()))
        || ["password", "passwd", "secret", "apikey"].iter().any(|w| flat.contains(w))
    {
        return Named::Secret;
    }
    let key = matches!(last.as_str(), "key" | "keys") || last.ends_with("key");
    if key && !words.iter().any(|w| OPEN_KEY_WORDS.contains(&w.as_str())) && !["publickey", "pubkey"].iter().any(|w| flat.ends_with(w)) {
        return Named::Key;
    }
    Named::No
}

/// The end of the string literal whose opening quote is at `open`: the
/// position of its closing quote, or the end of the text.
fn literal_end(b: &[u8], open: usize) -> usize {
    let q = b[open];
    // Three quotes open a long literal in Python, Java and others.
    let triple = q != b'`' && b[open..].starts_with(&[q, q, q]);
    let mut i = open + if triple { 3 } else { 1 };
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == q && (!triple || b[i..].starts_with(&[q, q, q])) {
            return i;
        }
        i += 1;
    }
    b.len()
}

/// The first quote of the literal that starts at `at`, past a prefix of at
/// most two letters (`b"`, `rb'`, `@"`).
fn literal_at(b: &[u8], at: usize) -> Option<usize> {
    let quote = |i: usize| matches!(b.get(i), Some(b'"' | b'\'' | b'`'));
    (at..at + 3).find(|&i| quote(i)).filter(|&i| b[at..i].iter().all(|c| c.is_ascii_alphabetic() || matches!(c, b'@' | b'$')))
}

fn skip_spaces(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    i
}

/// The length of a `-----BEGIN ...-----` line at the start of `s`, with an
/// escaped line end after it.
fn pem_header(s: &str) -> usize {
    let Some(label) = s.strip_prefix("-----BEGIN ").and_then(|t| t[..boundary(t, t.len().min(128))].find("-----")) else { return 0 };
    let end = "-----BEGIN ".len() + label + "-----".len();
    end + if s[end..].starts_with("\\n") { 2 } else { 0 }
}

/// Mask the literal that opens at `open`, and the ones concatenated to it.
fn mask_literals(s: &str, open: usize, named: Named, spans: &mut Vec<Range<usize>>) -> usize {
    let b = s.as_bytes();
    let mut open = open;
    loop {
        let end = literal_end(b, open);
        let content = (open + b[open..end].iter().take_while(|&&c| c == b[open]).count().clamp(1, 3)).min(end);
        // A PEM header says what the literal is and holds nothing of it.
        let content = content + pem_header(&s[content..end]);
        let text = &s[content..end];
        if !text.is_empty() && !(named == Named::Key && is_algorithm_text(text)) {
            spans.push(content..end);
        }
        let after = end + b[end..].iter().take_while(|&&c| c == b[open]).count().min(3);
        let mut next = skip_spaces(b, after);
        while matches!(b.get(next), Some(b'+' | b'.' | b'&' | b'\\')) {
            next += 1;
        }
        match literal_at(b, skip_spaces(b, next)) {
            Some(o) if after < b.len() => open = o,
            _ => return after.max(open + 1),
        }
    }
}

/// Rule 3: values of names that say what they are.
fn named_values(s: &str, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'$');
    let mut i = 0;
    // The end of the last unquoted value, which holds for what is inside it.
    let mut value_end = 0;
    while i < b.len() {
        if !ident(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && ident(b[i]) {
            i += 1;
        }
        let name = &s[start..i];
        if name.len() > 128 {
            continue;
        }
        // The name can be quoted or indexed (`"d":`, `cfg["secret"] =`).
        let mut at = i;
        while matches!(b.get(at), Some(b'"' | b'\'' | b'`' | b']')) {
            at += 1;
        }
        let after_name = at;
        // A type between the name and `=`: `char key[] =`, `var key string =`.
        if let Some(eq) = after_type(b, at) {
            at = eq;
        }
        at = skip_spaces(b, at);
        let op = b[at..].iter().take_while(|&&c| matches!(c, b'=' | b':' | b'>' | b'!' | b'~')).count();
        if op == 0 || op > 3 || !b[at..at + op].iter().any(|c| matches!(c, b'=' | b':')) || b[at..].starts_with(b"://") {
            continue;
        }
        // Not `Secret::new(`.
        if &b[at..at + op] == b"::" {
            continue;
        }
        let named = named_secret(name);
        if named == Named::No {
            continue;
        }
        let env = at == after_name && b[at] == b'=';
        at += op;
        // `key: &str = "..."`, `key: string = "..."`.
        if let Some(eq) = Some(at).filter(|_| b[at - 1] == b':').and_then(|t| after_type(b, t)) {
            at = eq + 1;
        }
        at = skip_spaces(b, at);
        // Around a literal: `[]byte("x")`, `new SecretKeySpec("x"`, `Some("x")`.
        let mut value = at;
        for _ in 0..3 {
            if literal_at(b, value).is_some() {
                break;
            }
            let call = value
                + b[value..].iter().take(64).take_while(|&&c| ident(c) || matches!(c, b'.' | b':' | b'[' | b']' | b'&' | b' ')).count();
            if b.get(call) != Some(&b'(') {
                break;
            }
            value = skip_spaces(b, call + 1);
        }
        if let Some(open) = literal_at(b, value) {
            // A dot after `name` or a `key` word: `k = "aes"` stays.
            i = mask_literals(s, open, named, spans).max(i);
            continue;
        }
        if named != Named::Secret && !(env && name.len() > 1 && !name.bytes().any(|c| c.is_ascii_lowercase())) {
            continue;
        }
        // An unquoted value, as in an environment file or YAML. Code has
        // expressions there: those keep their names.
        if value_end <= at {
            let stop = |c: char| c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | ')' | '}' | '"' | '\'' | '<');
            value_end = at + s[at..].find(stop).unwrap_or(s.len() - at);
        }
        let end = value_end;
        let text = &s[at..end];
        let expression = text.contains(['(', '[', '{']) || text.contains("::") || text.starts_with(['$', '&', '*', '@', '.']);
        let alone = s[end..].trim_start_matches([' ', '\t']).starts_with(['\r', '\n', '#']) || s[end..].trim_start().is_empty();
        let word = text.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.'));
        if text.is_empty() || expression || (word && !(env || alone && !is_type_word(text))) || is_algorithm_text(text) {
            continue;
        }
        spans.push(at..end);
        i = end;
    }
}

/// The position of the `=` that a type at `at` ends with, if there is one.
fn after_type(b: &[u8], at: usize) -> Option<usize> {
    let of_type = |c: u8| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'[' | b']' | b' ' | b'&' | b'*' | b'<' | b'>' | b'?' | b'.' | b':' | b'|' | b'\'')
    };
    let eq = at + b[at..].iter().take(48).take_while(|&&c| of_type(c)).count();
    (eq > at && b.get(eq) == Some(&b'=') && !matches!(b.get(eq + 1), Some(b'=' | b'>')) && !b[at..eq].ends_with(b":")).then_some(eq)
}

fn is_type_word(s: &str) -> bool {
    [
        "str",
        "string",
        "bytes",
        "bytearray",
        "buffer",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "optional",
        "any",
        "undefined",
        "unknown",
        "uint8array",
    ]
    .contains(&s.to_ascii_lowercase().as_str())
        || s.contains(['_', '.'])
}

/// Parts of the names of calls that take a key as a literal.
const KEYED_CALLS: &[&str] = &[
    "hmac",
    "jwt",
    "cipher",
    "encrypt",
    "decrypt",
    "secretkey",
    "fernet",
    "pbkdf",
    "scrypt",
    "hkdf",
    "argon",
    "bcrypt",
    "signwith",
    "importkey",
    "keyspec",
    "blowfish",
    "chacha",
    "aes",
    "des",
    "hs256",
    "hs384",
    "hs512",
    "secretbox",
    "unseal",
    "derivekey",
];

/// Rule 4: literals in the arguments of a call that takes a key. A literal
/// that names an algorithm, an encoding or a provider stays, and so do
/// property names.
fn key_arguments(s: &str, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let (mut i, mut name) = (0, 0);
    // The depth of the innermost keyed call that is still open.
    let (mut depth, mut keyed) = (0usize, None::<usize>);
    while i < b.len() {
        match b[i] {
            // A Rust lifetime.
            b'\'' if i > 0 && matches!(b[i - 1], b'&' | b'<') => {}
            b'"' | b'\'' | b'`' => {
                let end = literal_end(b, i);
                if keyed.is_some() {
                    let content = (i + b[i..end].iter().take_while(|&&c| c == b[i]).count().clamp(1, 3)).min(end);
                    let text = &s[content..end];
                    let after = skip_spaces(b, (end + 1).min(b.len()));
                    let property = b.get(after) == Some(&b':') || (b.get(after) == Some(&b'=') && b.get(after + 1) == Some(&b'>'));
                    if text.len() >= 4 && !property && !is_algorithm_text(text) {
                        spans.push(content..end);
                    }
                }
                i = end + 1;
                name = i;
                continue;
            }
            b'(' => {
                depth += 1;
                let callee = s[name.min(i)..i].to_ascii_lowercase();
                if keyed.is_none() && KEYED_CALLS.iter().any(|k| callee.contains(k)) {
                    keyed = Some(depth);
                }
                name = i + 1;
            }
            b')' => {
                if keyed == Some(depth) {
                    keyed = None;
                }
                depth = depth.saturating_sub(1);
            }
            c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'>' | b'-' | b'$') || !c.is_ascii() => {}
            _ => name = i + 1,
        }
        i += 1;
    }
}

/// Rule 5: random-looking runs, alone or in parts.
fn random_runs(s: &str, runs: &[Range<usize>], keep_digests: bool, spans: &mut Vec<Range<usize>>) {
    let plain = |r: &Range<usize>| s[r.clone()].replace('\\', "");
    let digest = |r: &Range<usize>| {
        keep_digests
            && [("sha256:", 64), ("sha384:", 96), ("sha512:", 128), ("sha256/", 64)]
                .iter()
                .any(|(p, n)| (s[..r.start].ends_with(p) && r.len() == *n) || (r.len() == n + p.len() && s[r.clone()].starts_with(p)))
    };
    for r in runs {
        if r.len() >= MIN_RANDOM && !digest(r) && is_random(&plain(r)) {
            // In a path of words with one random part, only that part.
            let (mut at, mut parts) = (r.start, Vec::new());
            let path = s[r.clone()].split('/').all(|p| {
                let part = at..at + p.len();
                at = part.end + 1;
                let random = p.len() >= MIN_RANDOM && is_random(p);
                if random {
                    parts.push(part);
                }
                random || is_words(p)
            });
            if path && !parts.is_empty() {
                spans.append(&mut parts);
            } else {
                spans.push(r.clone());
            }
        }
    }
    for lists in [false, true] {
        let mut i = 0;
        while i < runs.len() {
            let (members, next) = chain(s, runs, i, lists);
            i = next;
            if members.len() < 2 {
                continue;
            }
            let parts: Vec<String> = members.iter().map(|&m| plain(&runs[m])).collect();
            let joined = parts.concat();
            if joined.len() < MIN_RANDOM || !is_random(&joined) {
                continue;
            }
            // In a list, only what is not a word by itself is the secret.
            let long = |p: &str| p.len() >= MIN_RANDOM && is_random(p);
            let one_long = lists && parts.iter().any(|p| long(p));
            for (m, p) in members.iter().zip(&parts) {
                let mask = if lists { !one_long && !is_words(p) } else { !is_algorithm_text(p) || p.len() < 4 };
                if mask {
                    spans.push(runs[*m].clone());
                }
            }
        }
    }
}

/// Rule 5 for key bytes written one by one: `07:08:09…`, `0x07, 0x08…`,
/// `\x07\x08…`, `7, 8, 9…`. Eight or more in a row, two of them with a
/// digit; six are a hardware address.
fn byte_lists(s: &str, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let mut i = 0;
    // The list so far: its start, end, bytes, and the bytes with a digit.
    let mut list: Option<(usize, usize, usize, usize)> = None;
    let mut close = |l: Option<(usize, usize, usize, usize)>| {
        if let Some((start, end, n, digits)) = l {
            if n >= 8 && digits >= 2 {
                spans.push(start..end);
            }
        }
    };
    while i < b.len() {
        let word_before = i > 0 && b[i - 1].is_ascii_alphanumeric() && !(b[i] == b'\\');
        let item = if word_before { None } else { byte_item(&b[i..]) };
        match item {
            Some(len) => {
                let digits = usize::from(b[i..i + len].iter().any(u8::is_ascii_digit));
                list = Some(match list {
                    Some((start, _, n, d)) => (start, i + len, n + 1, d + digits),
                    None => (i, i + len, 1, digits),
                });
                i += len;
            }
            None => {
                let separator = matches!(b[i], b',' | b':' | b' ' | b'-' | b'\n' | b'\r' | b'\t');
                let goes_on = list.is_some_and(|(_, end, ..)| separator && i - end < 4);
                if !goes_on {
                    close(list.take());
                }
                i += 1;
            }
        }
    }
    close(list);
}

/// The length of the byte value at the start of `b`: `0x7f`, `\x7f`, two hex
/// digits, or a decimal number up to 255.
fn byte_item(b: &[u8]) -> Option<usize> {
    let hex = |b: &[u8]| b.iter().take(4).take_while(|c| c.is_ascii_hexdigit()).count();
    if b.starts_with(b"\\x") {
        return (hex(&b[2..]) >= 2).then_some(4);
    }
    let ends = |n: usize| !b.get(n).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'));
    if b.starts_with(b"0x") || b.starts_with(b"0X") {
        let n = 2 + hex(&b[2..]);
        let suffix = usize::from(matches!(b.get(n), Some(b'u' | b'U')));
        return ((3..=4).contains(&n) && ends(n + suffix)).then_some(n + suffix);
    }
    let digits = b.iter().take(4).take_while(|c| c.is_ascii_digit()).count();
    if (1..=3).contains(&digits) && ends(digits) && b[..digits].iter().fold(0u32, |v, c| v * 10 + u32::from(c - b'0')) <= 255 {
        return Some(digits);
    }
    (hex(b) == 2 && ends(2)).then_some(2)
}

// --------------------------------------------------- words and algorithms

/// The shortest text that can count as random.
const MIN_RANDOM: usize = 16;

/// Names of algorithms, protocols, modes, encodings and providers, lower
/// case, without their sizes. A text made of these is shown whatever name it
/// is given ([`is_algorithm_text`]).
const ALGORITHM_WORDS: &[&str] = &[
    "aead",
    "aeadwith",
    "aes",
    "aesni",
    "and",
    "anon",
    "anonymous",
    "ansi",
    "argon",
    "aria",
    "ascii",
    "base",
    "bc",
    "bcfips",
    "bcrypt",
    "bf",
    "bike",
    "blake",
    "blowfish",
    "bouncycastle",
    "brainpool",
    "brainpoolp",
    "camellia",
    "cast",
    "cbc",
    "ccm",
    "cfb",
    "chacha",
    "cipher",
    "classic",
    "cmac",
    "conscrypt",
    "crystals",
    "cshake",
    "ctr",
    "curve",
    "default",
    "der",
    "des",
    "desede",
    "dh",
    "dhe",
    "diffie",
    "digest",
    "dilithium",
    "draft",
    "dsa",
    "dss",
    "dtls",
    "eax",
    "ecb",
    "ecc",
    "ecdh",
    "ecdhe",
    "ecdsa",
    "ecies",
    "ec",
    "ed",
    "ede",
    "eddsa",
    "edwards",
    "eecdh",
    "edh",
    "encryption",
    "exchange",
    "export",
    "falcon",
    "ffdhe",
    "ffdh",
    "fips",
    "fn",
    "fndsa",
    "frodo",
    "frodokem",
    "gcm",
    "gmac",
    "gost",
    "group",
    "hash",
    "hellman",
    "hex",
    "high",
    "hkdf",
    "hmac",
    "hqc",
    "hs",
    "hss",
    "id",
    "idea",
    "jce",
    "jwk",
    "kdf",
    "kem",
    "key",
    "kmac",
    "krb",
    "kw",
    "kwp",
    "kyber",
    "latin",
    "lms",
    "low",
    "mac",
    "mceliece",
    "md",
    "medium",
    "mgf",
    "ml",
    "mldsa",
    "mlkem",
    "modp",
    "montgomery",
    "nist",
    "nistp",
    "none",
    "nopadding",
    "ntru",
    "null",
    "oaep",
    "oaepwith",
    "ocb",
    "ofb",
    "oid",
    "openpgp",
    "openssh",
    "openssl",
    "padding",
    "parallel",
    "pbe",
    "pbes",
    "pbewith",
    "pbkdf",
    "pem",
    "pkcs",
    "plus",
    "poly",
    "prf",
    "prime",
    "pss",
    "psk",
    "raw",
    "rc",
    "rijndael",
    "ripemd",
    "rmd",
    "rsa",
    "rsaes",
    "rsassa",
    "salsa",
    "scrypt",
    "seclevel",
    "secp",
    "secret",
    "sect",
    "seed",
    "serpent",
    "sha",
    "shake",
    "sig",
    "sign",
    "siv",
    "slh",
    "slhdsa",
    "sm",
    "sntrup",
    "sphincs",
    "spki",
    "srp",
    "ssh",
    "ssl",
    "strength",
    "streebog",
    "suite",
    "sunec",
    "sunjce",
    "sunrsasign",
    "tdea",
    "tdes",
    "tls",
    "triple",
    "tripledes",
    "twofish",
    "utf",
    "whirlpool",
    "with",
    "withrsa",
    "wrap",
    "x",
    "xchacha",
    "xdh",
    "xmss",
    "xmssmt",
    "xof",
    "xsalsa",
    "xts",
    "xwing",
    "all",
    "any",
    "com",
    "org",
    "libssh",
    "cert",
    "ietf",
    "kex",
    "strict",
    "rsae",
    "scsv",
    "renegotiation",
    "fallback",
    "signature",
    "public",
    "private",
    "crypto",
    "pq",
    "hybrid",
    "alg",
    "asn",
    "es",
    "ps",
    "rs",
    "etm",
    "umac",
    "sk",
    "ike",
    "ikev",
    "hsm",
    "oct",
    "okp",
    "verify",
    "encrypt",
    "decrypt",
    "unwrap",
    "derive",
    "bits",
    "bytes",
    "simple",
    "tuple",
    "cts",
    "simon",
    "speck",
    "threefish",
    "skein",
    "tiger",
    "keccak",
    "lea",
    "ascon",
    "kangaroo",
    "turbo",
    "turboshake",
    "kmacxof",
    "isap",
    "rabbit",
    "hc",
    "grain",
    "trivium",
    "present",
    "present",
    "zuc",
    "elgamal",
    "ecmqv",
    "mqv",
    "hpke",
    "noise",
    "slip",
    "bip",
    "tdh",
    "gdh",
    "frp",
    "wtls",
    "curvesm",
    "snova",
    "mayo",
    "uov",
    "cross",
    "less",
    "hawk",
    "faest",
    "ryde",
    "mirath",
    "sqisign",
    "perk",
    "sdith",
    "mqom",
    "rainbow",
    "saber",
    "sike",
    "sidh",
    "csidh",
    "newhope",
    "picnic",
];

/// Words that are common in code and are short or have no vowel, so that
/// they would look like parts of random text.
const CODE_WORDS: &[&str] = &[
    "algorithms",
    "arn",
    "aws",
    "btn",
    "cfg",
    "cmd",
    "cms",
    "config",
    "crl",
    "crypt",
    "css",
    "csr",
    "ctx",
    "cvs",
    "dev",
    "dll",
    "drbg",
    "env",
    "err",
    "evp",
    "exec",
    "ext",
    "fmt",
    "gcp",
    "gpg",
    "grpc",
    "hsm",
    "html",
    "http",
    "https",
    "ids",
    "img",
    "impl",
    "init",
    "jdbc",
    "jose",
    "json",
    "jwa",
    "jwe",
    "jws",
    "jwt",
    "keys",
    "keyspec",
    "kms",
    "ldap",
    "len",
    "lib",
    "libs",
    "mgr",
    "mlx",
    "msg",
    "mtls",
    "mut",
    "npm",
    "nsa",
    "num",
    "ocsp",
    "otp",
    "param",
    "params",
    "pdf",
    "pgp",
    "pkey",
    "pki",
    "pkg",
    "pqc",
    "prng",
    "prod",
    "provider",
    "ptr",
    "pub",
    "pwd",
    "pypi",
    "req",
    "res",
    "rfc",
    "rng",
    "rpc",
    "rsp",
    "sql",
    "src",
    "srv",
    "starttls",
    "std",
    "str",
    "svc",
    "sync",
    "sys",
    "tcp",
    "tmp",
    "tpm",
    "txt",
    "url",
    "uri",
    "usr",
    "vec",
    "vms",
    "vpn",
    "xml",
    "yml",
    "of",
    "to",
    "in",
    "on",
    "by",
    "my",
    "is",
    "no",
    "if",
    "up",
    "os",
    "io",
    "ip",
    "ok",
    "or",
    "an",
    "at",
    "as",
    "be",
    "do",
    "it",
    "db",
    "js",
    "ts",
    "py",
    "rb",
    "go",
    "cs",
    "rx",
    "tx",
    "pk",
    "iv",
    "ns",
    "eq",
    "us",
    "eu",
    "ui",
    "vm",
    "jca",
    "jks",
    "mldsatls",
    "npx",
    "pct",
    "rustls",
    "tostring",
    "xhr",
];

/// The case-separated parts of a word: `SHA`, `256`, `with`, `ECDSA`;
/// `generate`, `Key`, `Pair`. A capital before small letters goes with them.
fn segments(word: &str) -> impl Iterator<Item = &str> {
    let b = word.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        let start = i;
        let first = *b.get(i)?;
        let class = |c: u8| (c.is_ascii_digit(), c.is_ascii_uppercase());
        i += 1;
        if first.is_ascii_uppercase() && b.get(i).is_some_and(u8::is_ascii_lowercase) {
            while b.get(i).is_some_and(u8::is_ascii_lowercase) {
                i += 1;
            }
            return Some(&word[start..i]);
        }
        while i < b.len() && class(b[i]) == class(first) {
            if first.is_ascii_uppercase() && b.get(i + 1).is_some_and(u8::is_ascii_lowercase) {
                break;
            }
            i += 1;
        }
        Some(&word[start..i])
    })
}

/// Whether `word` (lower case) is one or more of `ALGORITHM_WORDS` in a row
/// (`oaepwithsha`), without single letters.
fn is_algorithm_word(word: &str) -> bool {
    if word.len() > 64 {
        return false;
    }
    let mut reached = [false; 65];
    reached[0] = true;
    for i in 0..word.len() {
        if !reached[i] {
            continue;
        }
        for w in ALGORITHM_WORDS.iter().filter(|w| w.len() >= 2) {
            if word[i..].starts_with(w) {
                reached[i + w.len()] = true;
            }
        }
    }
    reached[word.len()]
}

/// Whether `s` holds nothing but names of algorithms, encodings and
/// providers with their sizes, versions and separators: `AES/GCM/NoPadding`,
/// `SHA256withECDSA`, `ECDHE-RSA-AES256-GCM-SHA384:!aNULL`, `utf-8`, `2048`.
pub fn is_algorithm_text(s: &str) -> bool {
    if s.is_empty() || s.len() > 2048 || !s.is_ascii() {
        return false;
    }
    let (mut words, mut letters) = (0usize, 0usize);
    for token in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        // Letters and digits in turn, whatever the case (`X25519MLKEM768`).
        let b = token.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let start = i;
            let digit = b[i].is_ascii_digit();
            while i < b.len() && b[i].is_ascii_digit() == digit {
                i += 1;
            }
            if digit {
                if i - start > 7 {
                    return false;
                }
            } else if i - start == 1 {
                // `P-256`, `r1`, `v1`, `128f`.
                letters += 1;
            } else {
                // `aNULL`, `kRSA`, `eNULL`: OpenSSL's class letters.
                let w = token[start..i].to_ascii_lowercase();
                let class = b[start].is_ascii_lowercase() && b[start + 1].is_ascii_uppercase();
                if !is_algorithm_word(&w) && !(class && is_algorithm_word(&w[1..])) {
                    return false;
                }
                words += 1;
            }
        }
    }
    if s.contains(|c: char| {
        c.is_ascii_punctuation() && !matches!(c, '-' | '_' | '/' | '.' | ':' | ',' | '+' | '!' | '@' | '=' | '(' | ')' | '*')
    }) {
        return false;
    }
    // A few single letters are parts of names; many are a random string.
    letters <= 1 + words && s.len() < 16 + 24 * words
}

/// How many parts of `s` are not words, and how many there are; the last is
/// the number of digit groups next to a part that is no word of the lists.
fn noise(s: &str) -> (usize, usize, usize) {
    let (mut noise, mut parts, mut mixed) = (0, 0, 0);
    for word in s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()) {
        let mut unknown_before = false;
        let mut digits_before = false;
        for seg in segments(word) {
            parts += 1;
            if seg.as_bytes()[0].is_ascii_digit() {
                noise += usize::from(seg.len() >= 6);
                mixed += usize::from(unknown_before);
                digits_before = !unknown_before;
                unknown_before = false;
                continue;
            }
            let l = seg.to_ascii_lowercase();
            let known = CODE_WORDS.contains(&l.as_str()) || is_algorithm_word(&l);
            unknown_before = !known;
            mixed += usize::from(!known && digits_before);
            digits_before = false;
            if known {
                continue;
            }
            let vowel = |c: u8| matches!(c, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
            if l.len() <= 2 {
                // A letter alone between separators is a name (`p/k`).
                noise += usize::from(seg != word || l != seg);
            } else if !l.bytes().any(vowel) {
                noise += 1;
            } else if l.as_bytes().split(|&c| vowel(c)).any(|c| c.len() >= 5) {
                noise += (l.len() / 4).max(1);
            }
        }
    }
    (noise, parts, mixed)
}

/// Whether `s` reads as words, names and sizes.
fn is_words(s: &str) -> bool {
    let (noise, _, mixed) = noise(s);
    (noise == 0 && mixed <= 1) || is_algorithm_text(s)
}

/// Whether most of `s` is words that a random string of its length would
/// hardly hold: `X509v3_KU_KEY_CERT_SIGN`, `X509PrivateKeyUsageFlags`,
/// `fipsmodule/aes/asm/aesv8-gcm-armv8`.
fn is_identifier(s: &str) -> bool {
    let vowel = |c: u8| matches!(c.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    let word = |w: &str, min: usize| {
        let l = w.to_ascii_lowercase();
        CODE_WORDS.contains(&l.as_str())
            || (l.len() >= 2 && is_algorithm_word(&l))
            || (w.len() >= min && w.len() <= 20 && w.bytes().any(vowel) && !w.as_bytes().split(|&c| vowel(c)).any(|c| c.len() >= 5))
    };
    // One case per part, joined by `_` or `/`; groups joined by `-` can be a
    // recovery code, so their words have to be longer.
    let min = if s.contains('-') { 5 } else { 3 };
    let parts: Vec<&str> = s.split(['_', '/', '-']).filter(|p| !p.is_empty()).collect();
    let good = |p: &&&str| {
        let letters = p.trim_end_matches(|c: char| c.is_ascii_digit());
        let one_case = letters.bytes().skip(1).all(|c| c.is_ascii_lowercase()) || letters.bytes().all(|c| c.is_ascii_uppercase());
        one_case && word(letters, min)
    };
    if parts.len() >= 3 && parts.iter().all(|p| p.len() <= 24) && parts.iter().filter(good).count() * 2 >= parts.len() {
        return true;
    }
    // Capitalised words (known ones, or four letters or more), for three
    // quarters of it.
    let (mut in_words, mut all) = (0, 0);
    for w in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        for seg in segments(w) {
            all += seg.len();
            let b = seg.as_bytes();
            if b.len() >= 3 && b[0].is_ascii_uppercase() && b[1].is_ascii_lowercase() && word(seg, 4) {
                in_words += seg.len();
            }
        }
    }
    in_words * 4 >= all * 3
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

/// Whether a run looks like key material. The thresholds were chosen on
/// random base64, base64url, base32 and hexadecimal text and on the
/// identifiers and paths of this repository; the tests hold both sides.
fn is_random(s: &str) -> bool {
    let (mut letters, mut digits) = (0, 0);
    for c in s.bytes() {
        letters += usize::from(c.is_ascii_alphabetic());
        digits += usize::from(c.is_ascii_digit());
    }
    if s.len() < MIN_RANDOM || letters + digits < 12 {
        return false;
    }
    // A UUID names a thing (a key in a KMS, a resource): look at the rest.
    if s.split('/').any(is_uuid) {
        return is_random(&s.split('/').filter(|p| !is_uuid(p)).collect::<Vec<_>>().join("/"));
    }
    if letters == 0 {
        return digits >= 20;
    }
    if digits > 0
        && s.split(|c: char| !c.is_ascii_hexdigit())
            .any(|h| h.len() >= MIN_RANDOM && h.bytes().any(|c| c.is_ascii_digit()) && h.bytes().any(|c| c.is_ascii_alphabetic()))
    {
        return true;
    }
    if is_algorithm_text(s) {
        return false;
    }
    if is_identifier(s) {
        return false;
    }
    let (noise, parts, mixed) = noise(s);
    if (mixed >= 3 && (mixed + noise) * 5 >= parts * 2) || (noise >= 3 && noise * 4 >= parts) || (noise >= 2 && noise * 3 >= parts) {
        return true;
    }
    // 24 characters of base64 with a letter and a digit were always masked;
    // now only when they do not read as words.
    noise + mixed >= 2
        && s.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/')))
            .any(|p| p.len() >= 24 && p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests;
